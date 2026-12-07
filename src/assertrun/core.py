"""Bounded local observations, not sandboxing or authentic execution attestation."""
from __future__ import annotations
import errno
import hashlib
import hmac
import json
import os
import platform
import re
import signal
import stat
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from . import __version__

MAX_FILE = 1024**3
MAX_MANIFEST = 1024**2
MAX_PATHS = 64
MAX_TOTAL = 2 * MAX_FILE
SUPPORTED_RECORDERS = frozenset(('0.1.0.dev1', '0.1.0.dev2', '0.1.0rc1'))
CLEANUP_WAIT_SECONDS = 5
HEX = re.compile(r'[0-9a-f]{64}\Z')

class EvidenceError(ValueError):
    pass


def canonical(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(',', ':'), allow_nan=False) + '\n').encode('ascii')


def digest(data):
    return hashlib.sha256(data).hexdigest()


def is_digest(value):
    return isinstance(value, str) and HEX.fullmatch(value) is not None


def path_parts(name):
    if not isinstance(name, str) or not 1 <= len(name) <= 512 or '\\' in name or any(ord(c) < 32 or ord(c) == 127 for c in name):
        raise EvidenceError('invalid declared relative path')
    parts = name.split('/')
    if len(parts) > 32 or any(p in ('', '.', '..') for p in parts):
        raise EvidenceError('declared path must be normalized and relative')
    return parts


def declarations(inputs, outputs):
    if not isinstance(inputs, (list, tuple)) or not isinstance(outputs, (list, tuple)):
        raise EvidenceError('invalid declaration list')
    names = list(inputs) + list(outputs)
    if not outputs or len(names) > MAX_PATHS:
        raise EvidenceError('declare 1–64 paths including at least one output')
    for name in names:
        path_parts(name)
    if len(set(names)) != len(names):
        raise EvidenceError('duplicate or overlapping declarations')
    declared = set(names)
    if any('/'.join(name.split('/')[:i]) in declared for name in names for i in range(1, len(name.split('/')))):
        raise EvidenceError('nested declarations are not supported')
    return sorted(inputs), sorted(outputs)


def root_fd(root):
    if sys.platform != 'linux':
        raise EvidenceError('this experimental version requires Linux')
    return os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)


def same_inode(a, b):
    return (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino)


def assert_path_identity(path, fd, *, directory=False, single_link=False):
    current = os.stat(path, follow_symlinks=False)
    opened = os.fstat(fd)
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    if not kind(current.st_mode) or not same_inode(current, opened):
        raise EvidenceError('workspace or evidence path identity changed')
    if single_link and opened.st_nlink != 1:
        raise EvidenceError('evidence must have exactly one link')


def open_regular(path, *, dir_fd=None):
    # Precheck avoids opening known devices and FIFOs. The operator still must
    # exclude hostile concurrent path replacement; this is not a sandbox.
    before = os.stat(path, dir_fd=dir_fd, follow_symlinks=False)
    if stat.S_ISLNK(before.st_mode):
        raise OSError(errno.ELOOP, 'symbolic link not permitted')
    if not stat.S_ISREG(before.st_mode):
        raise EvidenceError('only regular files are supported')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dir_fd)
    try:
        after = os.fstat(fd)
        if not stat.S_ISREG(after.st_mode) or not same_inode(before, after):
            raise EvidenceError('file identity changed before observation')
        return fd
    except BaseException:
        os.close(fd)
        raise


def hash_fd(fd):
    before = os.fstat(fd)
    if not stat.S_ISREG(before.st_mode):
        raise EvidenceError('only regular files are supported')
    if before.st_size > MAX_FILE:
        raise EvidenceError('file exceeds 1 GiB observation limit')
    h = hashlib.sha256()
    count = 0
    while True:
        chunk = os.read(fd, 1024 * 1024)
        if not chunk:
            break
        count += len(chunk)
        if count > MAX_FILE:
            raise EvidenceError('file exceeds observation limit while reading')
        h.update(chunk)
    after = os.fstat(fd)
    signature = lambda x: (x.st_dev, x.st_ino, x.st_size, x.st_mtime_ns, x.st_ctime_ns)
    if signature(before) != signature(after) or count != before.st_size:
        raise EvidenceError('file changed during observation')
    return {'state': 'present', 'size': count, 'sha256': h.hexdigest()}


def snapshot_at(root, name):
    parts = path_parts(name)
    fd = os.dup(root)
    try:
        for part in parts[:-1]:
            new = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            os.close(fd)
            fd = new
        try:
            os.stat(parts[-1], dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            return {'state': 'absent'}
        leaf = open_regular(parts[-1], dir_fd=fd)
        try:
            return hash_fd(leaf)
        finally:
            os.close(leaf)
    finally:
        os.close(fd)


def snapshots(root, names, *, tolerate=False):
    result = {}
    total = 0
    for name in names:
        try:
            if total > MAX_TOTAL:
                raise EvidenceError('aggregate observation limit reached')
            item = snapshot_at(root, name)
            if item['state'] == 'present':
                total += item['size']
                if total > MAX_TOTAL:
                    raise EvidenceError('aggregate observation limit exceeded')
            result[name] = item
        except (OSError, EvidenceError):
            if not tolerate:
                raise
            result[name] = {'state': 'unavailable'}
    return result


def executable_snapshot(path):
    fd = open_regular(path)
    try:
        return hash_fd(fd)
    finally:
        os.close(fd)


def now():
    return datetime.now(timezone.utc).isoformat(timespec='milliseconds')


def acceptable(report):
    return (report['execution']['status'] == 'completed' and report['execution']['returncode'] == 0
            and report['executable']['before'] == report['executable']['after']
            and report['inputs_before'] == report['inputs_after']
            and all(v['state'] == 'present' for v in report['outputs_after'].values()))


def terminate_group(proc):
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    try:
        proc.wait(timeout=CLEANUP_WAIT_SECONDS)
    except subprocess.TimeoutExpired as exc:
        raise EvidenceError('direct process cleanup incomplete; no manifest accepted; inspect process state') from exc


def record(root, manifest, inputs, outputs, argv, timeout=30):
    inputs, outputs = declarations(inputs, outputs)
    if type(timeout) is not int or not 1 <= timeout <= 3600:
        raise EvidenceError('timeout must be an integer from 1 to 3600 seconds')
    if not isinstance(argv, (list, tuple)) or not argv or len(argv) > 128 or any(not isinstance(a, str) or len(a) > 8192 or '\0' in a for a in argv):
        raise EvidenceError('invalid command arguments')
    if not os.path.isabs(argv[0]):
        raise EvidenceError('explicit absolute executable path required')
    root = Path(root).absolute()
    if root.is_symlink():
        raise EvidenceError('workspace root must not be a symlink')
    root = root.resolve(strict=True)
    executable = Path(argv[0]).resolve(strict=True)
    if not os.access(executable, os.X_OK):
        raise EvidenceError('selected executable is not executable')
    manifest = Path(manifest).absolute()
    parent = manifest.parent.resolve(strict=True)
    if parent == root or root in parent.parents:
        raise EvidenceError('manifest must be outside the workload workspace')
    if manifest.name in ('', '.', '..'):
        raise EvidenceError('invalid manifest filename')
    manifest = parent / manifest.name
    fd = root_fd(root)
    try:
        assert_path_identity(root, fd, directory=True)
        pre = snapshots(fd, inputs)
        absent = snapshots(fd, outputs)
        if any(x['state'] != 'present' for x in pre.values()):
            raise EvidenceError('all declared inputs must exist')
        if any(x['state'] != 'absent' for x in absent.values()):
            raise EvidenceError('all declared outputs must be new')
        exe_before = executable_snapshot(executable)
        # Exclusive reservation: no overwrite of existing evidence or links.
        mfd = os.open(manifest, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        with os.fdopen(mfd, 'w+b') as stream:
            started = now()
            start_mono = time.monotonic_ns()
            status, rc = 'launch_error', None
            proc = None
            try:
                # Execute only an explicitly authorized, trusted command. No shell.
                proc = subprocess.Popen([str(executable), *argv[1:]], cwd=root,
                                        stdin=subprocess.DEVNULL, start_new_session=True,
                                        close_fds=True)
                try:
                    rc = proc.wait(timeout=timeout)
                    status = 'completed'
                except subprocess.TimeoutExpired:
                    terminate_group(proc)
                    rc, status = proc.returncode, 'timeout'
                except KeyboardInterrupt:
                    terminate_group(proc)
                    rc, status = proc.returncode, 'interrupted'
            except OSError:
                if proc is not None:
                    terminate_group(proc)
                rc = None if proc is None else proc.returncode
                status = 'launch_error' if proc is None else 'observation_error'
            duration = (time.monotonic_ns() - start_mono) // 1_000_000
            ended = now()
            post = snapshots(fd, inputs, tolerate=True)
            produced = snapshots(fd, outputs, tolerate=True)
            try:
                exe_after = executable_snapshot(executable)
            except (OSError, EvidenceError):
                exe_after = {'state': 'unavailable'}
            report = {
                'schema_version': 1, 'recorder_version': __version__,
                'scope': 'declared_local_observations_only',
                'runtime': {'system': platform.system(), 'machine': platform.machine(),
                            'kernel': platform.release(), 'recorder_python': platform.python_version()},
                'executable': {'name': executable.name, 'before': exe_before, 'after': exe_after},
                'command': {'argc': len(argv), 'argv_sha256': digest(canonical([str(executable), *argv[1:]]))},
                'execution': {'started_utc': started, 'ended_utc': ended, 'duration_ms': duration,
                              'timeout_seconds': timeout, 'status': status, 'returncode': rc},
                'inputs_before': pre, 'inputs_after': post, 'outputs_before': absent, 'outputs_after': produced,
            }
            assert_path_identity(root, fd, directory=True)
            assert_path_identity(manifest, stream.fileno(), single_link=True)
            if os.fstat(stream.fileno()).st_size != 0:
                raise EvidenceError('reserved evidence file was modified during execution')
            validate(report)
            data = canonical(report)
            if len(data) > MAX_MANIFEST:
                raise EvidenceError('manifest exceeds size limit')
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
            stream.seek(0)
            if stream.read(MAX_MANIFEST + 1) != data:
                raise EvidenceError('evidence readback mismatch')
            assert_path_identity(manifest, stream.fileno(), single_link=True)
            assert_path_identity(root, fd, directory=True)
        return report, digest(data)
    finally:
        os.close(fd)


def keys(obj, expected):
    if not isinstance(obj, dict) or set(obj) != set(expected):
        raise EvidenceError('invalid manifest object fields')


def integer(value, lo, hi):
    return type(value) is int and lo <= value <= hi


def validate_snapshot(value, allowed):
    if not isinstance(value, dict) or value.get('state') not in allowed:
        raise EvidenceError('invalid snapshot state')
    if value['state'] == 'present':
        keys(value, ('state', 'size', 'sha256'))
        if not integer(value['size'], 0, MAX_FILE) or not is_digest(value['sha256']):
            raise EvidenceError('invalid file size or digest')
    else:
        keys(value, ('state',))


def validate(report):
    keys(report, ('schema_version', 'recorder_version', 'scope', 'runtime', 'executable', 'command', 'execution',
                  'inputs_before', 'inputs_after', 'outputs_before', 'outputs_after'))
    if type(report['schema_version']) is not int or report['schema_version'] != 1 or report['recorder_version'] not in tuple(SUPPORTED_RECORDERS) or report['scope'] != 'declared_local_observations_only':
        raise EvidenceError('unsupported manifest schema, recorder or scope')
    runtime = report['runtime']
    keys(runtime, ('system', 'machine', 'kernel', 'recorder_python'))
    if runtime['system'] != 'Linux' or any(not isinstance(v, str) or not 1 <= len(v) <= 256 for v in runtime.values()):
        raise EvidenceError('invalid runtime observations')
    exe = report['executable']
    keys(exe, ('name', 'before', 'after'))
    if not isinstance(exe['name'], str) or len(path_parts(exe['name'])) != 1:
        raise EvidenceError('invalid executable name')
    validate_snapshot(exe['before'], ('present',))
    validate_snapshot(exe['after'], ('present', 'unavailable'))
    command = report['command']
    keys(command, ('argc', 'argv_sha256'))
    if not integer(command['argc'], 1, 128) or not is_digest(command['argv_sha256']):
        raise EvidenceError('invalid command fingerprint')
    e = report['execution']
    keys(e, ('started_utc', 'ended_utc', 'duration_ms', 'timeout_seconds', 'status', 'returncode'))
    for field in ('started_utc', 'ended_utc'):
        value = e[field]
        if not isinstance(value, str) or not 20 <= len(value) <= 40:
            raise EvidenceError('invalid timestamp')
        try:
            timestamp = datetime.fromisoformat(value)
        except ValueError as exc:
            raise EvidenceError('invalid timestamp') from exc
        if timestamp.utcoffset() is None or timestamp.utcoffset().total_seconds() != 0:
            raise EvidenceError('timestamp must be UTC')
    if not integer(e['duration_ms'], 0, 2**63-1) or not integer(e['timeout_seconds'], 1, 3600):
        raise EvidenceError('invalid execution timing')
    if e['status'] not in ('completed', 'timeout', 'interrupted', 'launch_error', 'observation_error'):
        raise EvidenceError('invalid execution status')
    if e['status'] == 'launch_error':
        if e['returncode'] is not None:
            raise EvidenceError('launch failure cannot have return code')
    elif not integer(e['returncode'], -255, 255):
        raise EvidenceError('invalid return code')
    for field in ('inputs_before', 'inputs_after', 'outputs_before', 'outputs_after'):
        if not isinstance(report[field], dict):
            raise EvidenceError('invalid declaration map')
    inputs, outputs = declarations(list(report['inputs_before']), list(report['outputs_before']))
    if set(report['inputs_after']) != set(inputs) or set(report['outputs_after']) != set(outputs):
        raise EvidenceError('snapshot declaration mismatch')
    for field, allowed in [('inputs_before', ('present',)), ('inputs_after', ('present', 'absent', 'unavailable')),
                           ('outputs_before', ('absent',)), ('outputs_after', ('present', 'absent', 'unavailable'))]:
        for value in report[field].values():
            validate_snapshot(value, allowed)
        if sum(v.get('size', 0) for v in report[field].values()) > MAX_TOTAL:
            raise EvidenceError('aggregate snapshot limit exceeded')


def verify(root, manifest, expected_sha256):
    if not is_digest(expected_sha256):
        raise EvidenceError('independently trusted SHA-256 required')
    fd = open_regular(manifest)
    with os.fdopen(fd, 'rb') as stream:
        assert_path_identity(manifest, fd)
        before = os.fstat(fd)
        data = stream.read(MAX_MANIFEST + 1)
        after = os.fstat(fd)
        if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            raise EvidenceError('manifest changed during read')
        assert_path_identity(manifest, fd)
    if len(data) > MAX_MANIFEST:
        raise EvidenceError('manifest size limit exceeded')
    if not hmac.compare_digest(digest(data), expected_sha256):
        raise EvidenceError('manifest digest mismatch')
    try:
        report = json.loads(data)
        validate(report)
        if canonical(report) != data:
            raise EvidenceError('manifest is not canonical')
    except (ValueError, TypeError, UnicodeError, RecursionError) as exc:
        raise EvidenceError('invalid manifest: ' + str(exc)) from exc
    fd = root_fd(root)
    try:
        assert_path_identity(root, fd, directory=True)
        actual_in = snapshots(fd, sorted(report['inputs_after']), tolerate=True)
        actual_out = snapshots(fd, sorted(report['outputs_after']), tolerate=True)
        assert_path_identity(root, fd, directory=True)
    finally:
        os.close(fd)
    matches = actual_in == report['inputs_after'] and actual_out == report['outputs_after']
    return {'manifest_sha256': expected_sha256, 'manifest_pin_match': True,
            'current_declared_files_match': matches, 'recorded_observations_acceptable': acceptable(report),
            'accepted': matches and acceptable(report), 'scope': 'declared_local_observations_only',
            'authentic_execution_proven': False}
