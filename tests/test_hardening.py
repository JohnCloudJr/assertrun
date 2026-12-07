"""Regression coverage for observed path replacement and capture failures."""
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock
from assertrun import core

class Hardening(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.root = self.base / 'work'
        self.root.mkdir()
        self.manifest = self.base / 'manifest.json'
        self.cmd = [sys.executable, '-c', "from pathlib import Path; Path('out').write_text('ok')"]

    def tearDown(self):
        self.tmp.cleanup()

    def capture(self, script):
        return core.record(self.root, self.manifest, [], ['out'], [sys.executable, '-c', script])

    def test_root_replacement_no_acceptance(self):
        with self.assertRaises(core.EvidenceError):
            self.capture("from pathlib import Path; Path('out').write_text('ok'); Path('../work').rename('../moved'); Path('../work').mkdir()")
        self.assertEqual(self.manifest.read_bytes(), b'')

    def test_manifest_replacement_preserves_replacement(self):
        with self.assertRaises(core.EvidenceError):
            self.capture("from pathlib import Path; Path('out').write_text('ok'); p=Path('../manifest.json'); p.unlink(); p.write_text('replacement')")
        self.assertEqual(self.manifest.read_text(), 'replacement')

    def test_manifest_reserved_content_not_overwritten(self):
        with self.assertRaises(core.EvidenceError):
            self.capture("from pathlib import Path; Path('out').write_text('ok'); Path('../manifest.json').write_text('other')")
        self.assertEqual(self.manifest.read_text(), 'other')

    def test_manifest_link_rejected(self):
        with self.assertRaises(core.EvidenceError):
            self.capture("import os; from pathlib import Path; Path('out').write_text('ok'); os.link('../manifest.json','../alias')")
        self.assertEqual(self.manifest.stat().st_nlink, 2)

    def test_special_file_not_opened(self):
        fifo = self.root / 'fifo'
        os.mkfifo(fifo)
        with mock.patch.object(core.os, 'open', wraps=os.open) as opened:
            with self.assertRaises(core.EvidenceError):
                core.open_regular(fifo)
            opened.assert_not_called()

    def test_dev1_report_compatibility(self):
        report, _ = core.record(self.root, self.manifest, [], ['out'], self.cmd)
        report['recorder_version'] = '0.1.0.dev1'
        data = core.canonical(report)
        self.manifest.write_bytes(data)
        self.assertTrue(core.verify(self.root, self.manifest, core.digest(data))['accepted'])
        report['recorder_version'] = 'unknown'
        data = core.canonical(report)
        self.manifest.write_bytes(data)
        with self.assertRaises(core.EvidenceError):
            core.verify(self.root, self.manifest, core.digest(data))

    def test_verify_root_replacement(self):
        _, pin = core.record(self.root, self.manifest, [], ['out'], self.cmd)
        original = core.snapshots
        def replacement(fd, names, **kw):
            if self.root.exists():
                self.root.rename(self.base / 'moved')
            return original(fd, names, **kw)
        with mock.patch.object(core, 'snapshots', side_effect=replacement):
            with self.assertRaises(OSError):
                core.verify(self.root, self.manifest, pin)

    def test_exact_aggregate_cap_accepts_empty_file(self):
        (self.root / 'a').write_bytes(b'1234')
        (self.root / 'b').touch()
        fd = core.root_fd(self.root)
        try:
            with mock.patch.object(core, 'MAX_TOTAL', 4):
                self.assertEqual(core.snapshots(fd, ['a','b'])['b']['size'], 0)
        finally:
            os.close(fd)

    def test_nonsequence_argv_rejected(self):
        with self.assertRaises(core.EvidenceError):
            core.record(self.root, self.manifest, [], ['out'], '/bin/true')

if __name__ == '__main__':
    unittest.main()
