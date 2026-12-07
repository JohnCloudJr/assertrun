"""Regression coverage for review dispositions and bounded cleanup."""
import hashlib
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
from assertrun import core

class ReviewRegression(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.root = self.base / 'work'
        self.root.mkdir()
        self.manifest = self.base / 'manifest.json'
        self.cmd = [sys.executable, '-c', "from pathlib import Path; Path('out').write_text('ok')"]

    def capture(self):
        return core.record(self.root, self.manifest, [], ['out'], self.cmd)

    def test_null_and_traversal_rejected(self):
        for name in ('foo/bar\x00../baz', '../../outside', 'foo/../bar', '/absolute'):
            with self.subTest(name=name), self.assertRaises(core.EvidenceError):
                core.path_parts(name)
        fd = core.root_fd(self.root)
        try:
            with self.assertRaises(core.EvidenceError):
                core.snapshot_at(fd, '../outside')
        finally:
            os.close(fd)

    def test_nanosecond_file_stat_fields(self):
        path = self.root / 'file'
        path.write_bytes(b'fixture')
        st = path.stat()
        self.assertIsInstance(st.st_mtime_ns, int)
        self.assertIsInstance(st.st_ctime_ns, int)
        self.assertEqual(core.executable_snapshot(path)['sha256'], hashlib.sha256(b'fixture').hexdigest())

    def test_strict_timeout_types(self):
        for value in (True, False, 3.14, '3', 0, 3601):
            with self.subTest(value=value), self.assertRaises(core.EvidenceError):
                core.record(self.root, self.manifest, [], ['out'], self.cmd, timeout=value)
        self.assertFalse(self.manifest.exists())

    def test_manifest_types_and_utc(self):
        import copy
        report, _ = self.capture()
        for key, field, value in [('execution','returncode',False), ('execution','returncode','0'),
                                  ('execution','started_utc','2026-12-07T00:00:00+05:00'),
                                  ('execution','started_utc','2026-12-07T00:00:00.000'),
                                  ('runtime','machine','')]:
            with self.subTest(key=key,field=field,value=value):
                bad = copy.deepcopy(report); bad[key][field] = value
                data = core.canonical(bad); self.manifest.write_bytes(data)
                with self.assertRaises(core.EvidenceError):
                    core.verify(self.root, self.manifest, core.digest(data))

    def test_missing_digest_and_unknown_state_rejected(self):
        for value in ({'state':'present','size':0}, {'state':'unknown'}, {}, {'state':'unavailable','size':0}):
            with self.subTest(value=value), self.assertRaises(core.EvidenceError):
                core.validate_snapshot(value, ('present','unavailable'))

    def test_digest_type_and_mismatch(self):
        _, pin = self.capture()
        self.assertIsInstance(pin, str)
        for value in (pin.encode(), '0'*64, 123):
            with self.subTest(value=value), self.assertRaises(core.EvidenceError):
                core.verify(self.root, self.manifest, value)

    def test_cleanup_wait_failure_no_accepted_manifest(self):
        proc = mock.Mock(pid=12345)
        proc.wait.side_effect = subprocess.TimeoutExpired(self.cmd, 1)
        with mock.patch.object(core.subprocess,'Popen',return_value=proc), mock.patch.object(core.os,'killpg') as kill:
            with self.assertRaisesRegex(core.EvidenceError,'cleanup incomplete'):
                core.record(self.root,self.manifest,[],['out'],self.cmd,timeout=1)
        kill.assert_called_once_with(12345,signal.SIGKILL)
        self.assertEqual(proc.wait.call_args_list, [mock.call(timeout=1),mock.call(timeout=core.CLEANUP_WAIT_SECONDS)])
        self.assertEqual(self.manifest.read_bytes(), b'')

    def test_dev2_report_compatibility(self):
        report, _ = self.capture()
        for version in ('0.1.0.dev1','0.1.0.dev2','0.1.0rc1'):
            with self.subTest(version=version):
                report['recorder_version'] = version
                data=core.canonical(report); self.manifest.write_bytes(data)
                self.assertTrue(core.verify(self.root,self.manifest,core.digest(data))['accepted'])

if __name__ == '__main__':
    unittest.main()
