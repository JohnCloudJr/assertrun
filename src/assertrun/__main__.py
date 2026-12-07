import argparse
import json
import sys
from . import __version__
from .core import EvidenceError, acceptable, record, verify


def main(argv=None):
    parser = argparse.ArgumentParser(description='Experimental local execution evidence; not execution attestation.')
    parser.add_argument('--version', action='version', version=__version__)
    sub = parser.add_subparsers(dest='action', required=True)
    p = sub.add_parser('record')
    p.add_argument('--root', required=True)
    p.add_argument('--manifest', required=True)
    p.add_argument('--input', action='append', default=[])
    p.add_argument('--output', action='append', required=True)
    p.add_argument('--timeout', type=int, default=30)
    p.add_argument('command', nargs=argparse.REMAINDER)
    p = sub.add_parser('verify')
    p.add_argument('--root', required=True)
    p.add_argument('--manifest', required=True)
    p.add_argument('--expected-sha256', required=True)
    args = parser.parse_args(argv)
    try:
        if args.action == 'record':
            command = args.command
            if not command or command[0] != '--':
                raise EvidenceError('separate the explicitly authorized command with --')
            report, sha = record(args.root, args.manifest, args.input, args.output, command[1:], args.timeout)
            result = {'manifest_sha256': sha, 'recorded_observations_acceptable': acceptable(report),
                      'execution_status': report['execution']['status'], 'returncode': report['execution']['returncode']}
            # Child output goes to the terminal; recorder summary goes to stderr.
            print(json.dumps(result, sort_keys=True), file=sys.stderr)
            return 0 if acceptable(report) else 1
        result = verify(args.root, args.manifest, args.expected_sha256)
        print(json.dumps(result, sort_keys=True))
        return 0 if result['accepted'] else 1
    except (OSError, ValueError, RuntimeError) as exc:
        print(f'assertrun: {exc}', file=sys.stderr)
        return 2

if __name__ == '__main__':
    raise SystemExit(main())
