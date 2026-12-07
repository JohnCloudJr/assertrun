import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from assertrun.core import EvidenceError, acceptable, canonical, digest, record, verify, declarations


class Tests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.base = Path(self.temp.name)
        self.root = self.base / 'work'
        self.root.mkdir()
        self.manifest = self.base / 'evidence.json'
        (self.root / 'input.txt').write_text('source\n')
        self.cmd = [sys.executable, '-c', "from pathlib import Path; Path('result.json').write_text('{\\\"value\\\":42}')"]

    def tearDown(self):
        self.temp.cleanup()

    def capture(self, cmd=None, **kw):
        return record(self.root, self.manifest, ['input.txt'], ['result.json'], self.cmd if cmd is None else cmd, **kw)

    def check(self, sha):
        return verify(self.root, self.manifest, sha)

    def test_happy_path(self):
        report, sha = self.capture()
        self.assertTrue(acceptable(report))
        self.assertTrue(self.check(sha)['accepted'])
        self.assertFalse(self.check(sha)['authentic_execution_proven'])
        self.assertEqual(self.manifest.stat().st_mode & 0o777, 0o600)

    def test_output_tamper(self):
        _, sha = self.capture()
        (self.root / 'result.json').write_text('changed')
        self.assertFalse(self.check(sha)['accepted'])

    def test_input_tamper(self):
        _, sha = self.capture()
        (self.root / 'input.txt').write_text('changed')
        self.assertFalse(self.check(sha)['accepted'])

    def test_manifest_tamper(self):
        _, sha = self.capture()
        self.manifest.write_bytes(self.manifest.read_bytes() + b' ')
        with self.assertRaises(EvidenceError):
            self.check(sha)

    def test_bad_pin(self):
        self.capture()
        with self.assertRaises(EvidenceError):
            self.check('not-a-hash')

    def test_input_mutation_during_run(self):
        report, sha = self.capture([sys.executable, '-c', "from pathlib import Path; Path('input.txt').write_text('changed'); Path('result.json').touch()"])
        self.assertFalse(acceptable(report))
        self.assertFalse(self.check(sha)['accepted'])

    def test_missing_output(self):
        report, sha = self.capture([sys.executable, '-c', 'pass'])
        self.assertFalse(acceptable(report))
        self.assertFalse(self.check(sha)['accepted'])

    def test_nonzero_exit(self):
        report, sha = self.capture([sys.executable, '-c', "from pathlib import Path; Path('result.json').touch(); raise SystemExit(7)"])
        self.assertEqual(report['execution']['returncode'], 7)
        self.assertFalse(self.check(sha)['accepted'])

    def test_timeout(self):
        report, sha = self.capture([sys.executable, '-c', 'import time; time.sleep(10)'], timeout=1)
        self.assertEqual(report['execution']['status'], 'timeout')
        self.assertFalse(self.check(sha)['accepted'])

    def test_preexisting_output(self):
        (self.root / 'result.json').touch()
        with self.assertRaises(EvidenceError):
            self.capture()
        self.assertFalse(self.manifest.exists())

    def test_existing_manifest(self):
        self.manifest.write_text('preserve')
        with self.assertRaises(FileExistsError):
            self.capture()
        self.assertEqual(self.manifest.read_text(), 'preserve')
        self.assertFalse((self.root / 'result.json').exists())

    def test_manifest_inside_workspace(self):
        with self.assertRaises(EvidenceError):
            record(self.root, self.root / 'manifest.json', [], ['result.json'], self.cmd)

    def test_invalid_declarations(self):
        for ins, outs in [(['../file'], ['result.json']), (['/abs'], ['result.json']), (['x'], ['x']), (['a','a-foo'], ['a/b']), ([], []), ([], ['a//b'])]:
            with self.subTest(ins=ins, outs=outs), self.assertRaises(EvidenceError):
                declarations(ins, outs)

    def test_symlink_input(self):
        (self.root / 'input.txt').unlink()
        (self.base / 'outside').write_text('outside')
        (self.root / 'input.txt').symlink_to(self.base / 'outside')
        with self.assertRaises(OSError):
            self.capture()
        self.assertFalse(self.manifest.exists())

    def test_symlink_parent(self):
        (self.root / 'nested').symlink_to(self.base, target_is_directory=True)
        with self.assertRaises(OSError):
            record(self.root, self.manifest, [], ['nested/out'], self.cmd)

    def test_symlink_output_after_run(self):
        report, sha = self.capture([sys.executable, '-c', "from pathlib import Path; Path('result.json').symlink_to('input.txt')"])
        self.assertEqual(report['outputs_after']['result.json']['state'], 'unavailable')
        self.assertFalse(self.check(sha)['accepted'])

    def test_fifo_input(self):
        (self.root / 'input.txt').unlink()
        os.mkfifo(self.root / 'input.txt')
        with self.assertRaises(EvidenceError):
            self.capture()

    def test_executable_absolute_required(self):
        with self.assertRaises(EvidenceError):
            self.capture(['python3', '-c', 'pass'])

    def test_no_raw_args_or_environment(self):
        os.environ['ASSERTRUN_TEST_SECRET'] = 'secret-environment-123'
        try:
            self.capture([*self.cmd, 'secret-argument-456'])
            data = self.manifest.read_text()
            self.assertNotIn('secret-environment-123', data)
            self.assertNotIn('secret-argument-456', data)
        finally:
            del os.environ['ASSERTRUN_TEST_SECRET']

    def test_malformed_manifest_with_matching_pin(self):
        report, _ = self.capture()
        report['execution']['returncode'] = False
        raw = canonical(report)
        self.manifest.write_bytes(raw)
        with self.assertRaises(EvidenceError):
            self.check(digest(raw))

    def test_noncanonical_matching_pin(self):
        report, _ = self.capture()
        raw = json.dumps(report, indent=2).encode()
        self.manifest.write_bytes(raw)
        with self.assertRaises(EvidenceError):
            self.check(digest(raw))

    def test_cli(self):
        args = [sys.executable, '-m', 'assertrun']
        p = subprocess.run(args + ['record', '--root', str(self.root), '--manifest', str(self.manifest), '--input', 'input.txt', '--output', 'result.json', '--', *self.cmd], capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        sha = json.loads(p.stderr)['manifest_sha256']
        p = subprocess.run(args + ['verify', '--root', str(self.root), '--manifest', str(self.manifest), '--expected-sha256', sha], capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertTrue(json.loads(p.stdout)['accepted'])


if __name__ == '__main__':
    unittest.main()
