# AssertRun — local execution evidence

**Experimental release candidate `0.1.0rc1`.** Independent companion to AssertDeploy and AssertReason, maintained by John Cloud. MIT licensed. Linux, Python 3.11+, no third-party runtime dependencies. No background daemon, network requests from the recorder, database, or GPU requirement.

AssertRun runs an explicitly chosen trusted command and records observations of the selected executable, declared input/output files, timing, exit status, and limited recorder runtime context. The verifier requires a SHA-256 manifest pin obtained through a separately trusted channel. It checks canonical evidence and current declared file contents. It does not establish authentic execution, safety, reproducibility, a complete inventory, or model identity.

## Try the disposable fixture

From the extracted source root (no installation or sudo):

```sh
export PYTHONPATH="$PWD/src"
python3 -m unittest discover -s tests -v
python3 -m assertrun --help
cd "$HOME"
```

Run `bash demo.sh` from the extracted source root. It creates a disposable workspace in a temporary directory, runs a harmless Python fixture, verifies the pinned manifest, alters the fixture output and confirms verification fails. The script removes only its own temporary directory. No existing application is touched.

## CLI

`python3 -m assertrun record --root WORKSPACE --manifest NEW_EVIDENCE_FILE --input RELATIVE_INPUT --output RELATIVE_OUTPUT --timeout 30 -- /absolute/path/to/executable ARGUMENTS`

- Inputs must already exist; outputs must not exist. Declare at least one output. Parent directories must exist. Files only; no symlinks in declared path components, recursive directory inventories, or traversal paths. The explicit root and evidence directory must be trusted, quiescent, and operator-controlled. The manifest must be outside the workload root and must not exist.
- Execute only trusted software on authorized systems. No shell is invoked by the recorder; an explicitly selected command may itself execute arbitrary code, use the network, read inherited environment variables, or alter other files. AssertRun is **not a sandbox**. Use non-daemon workloads with no concurrent workspace changes. No privilege escalation is performed.
- The command's stdout/stderr go to the caller's terminal, stdin is `/dev/null`. The recorder emits a JSON summary to stderr with the manifest SHA-256 pin; keep this pin independently protected at capture. Never recompute an expected pin from potentially altered evidence.
- No raw argument list or environment dump is written, but argument fingerprint, executable basename, paths and platform metadata can still reveal information. Do not put secrets on command lines or declare secret files for a shareable report. Review any evidence before sharing.

`python3 -m assertrun verify --root WORKSPACE --manifest EVIDENCE_FILE --expected-sha256 TRUSTED_CAPTURE_PIN`

Exit `0`: recorded exit zero, observed executable and input hashes unchanged, all declared outputs present, and (verify only) the pinned canonical manifest and current declared file content match. Exit `1`: observations or verification conditions fail. Exit `2`: malformed input, evidence, digest mismatch, or recorder/verification error. No status is a security or authenticity certification. An interrupted/crashed recorder can leave an incomplete reserved evidence file; never accept it as a report.

See [trust model](docs/THREAT_MODEL.md), [interoperability](docs/INTEROPERABILITY.md), [prior art](docs/PRIOR_ART.md), and [security policy](SECURITY.md).

### Evidence boundaries

The recorder now rejects observed workspace/manifest identity changes and verifies the written manifest by readback. Known non-regular files are rejected before open. Schema 1 verification accepts known dev1, dev2 and rc1 recorder versions; older reports do not gain newer capture guarantees retroactively. These are boundary checks under the trusted/quiescent workspace assumption, not process isolation or protection against all races.

The process wait timeout is not a hard total runtime deadline. Cleanup sends SIGKILL to the original process group and allows up to five seconds for the direct process wait; an incomplete cleanup fails closed without an accepted manifest. Escaped descendants or blocked kernel I/O may persist. Use trusted non-daemon workloads only.

This project has not undergone an independent third-party security audit. A separate local model-assisted review returned partial, advisory output; engineering checks do not constitute such an audit.
