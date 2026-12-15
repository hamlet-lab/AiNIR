# Cross-platform output paths

AiNIR commands write demo and review artifacts to an output directory. Public examples use a temporary directory so generated files do not pollute the repository checkout.

On macOS / Linux:

```bash
python -m ainir demo --out-dir "${TMPDIR:-/tmp}/ainir_demo_results"
```

On Windows PowerShell:

```powershell
python -m ainir demo --out-dir "$env:TEMP\ainir_demo_results"
```

For built-in review scripts, you may omit `--out-dir`; defaults use `tempfile.gettempdir()` and can be overridden with `AINIR_TEMP_ROOT`.

```bash
python -m ainir conformance private-trial
python -m ainir conformance release-candidate
```

This repository should not commit generated result folders such as `demo_results`, `prelaunch_results`, or `review_results`.

## Avoid repo-local temp roots

For private-trial and release-candidate checks, keep `TMP`, `TEMP`, and
`AINIR_TEMP_ROOT` outside the repository checkout. A repo-local temp directory
can make a trial copy see its own generated output. The private-trial suite now
falls back to a sibling temp copy if the OS temp directory resolves inside the
repo, and it ignores common local temp folders such as `.codex_tmp/` and
`ainir_phase*_trial_*/`. Still, the recommended practice is to use the OS temp
directory or an explicit path outside the checkout.

Examples:

```bash
AINIR_TEMP_ROOT=/tmp/ainir python -m ainir conformance private-trial
```

```powershell
$env:AINIR_TEMP_ROOT = "$env:TEMP\ainir"
python -m ainir conformance private-trial
```
