# BurpAgent Authorization Intelligence

**Open-source local authorization analysis prototype (v5.4.3).**

BurpAgent analyzes structured authorization cases in a local workspace and helps reviewers evaluate **IDOR/BOLA**, broken function-level authorization, tenant boundaries, object sharing, and evidence quality. It combines a deterministic policy/evidence evaluator with **optional Qwen inference via LM Studio**, including per-observation references, consistency checks, and traceable retries.

> **Status:** early-stage public source release. The included cases are synthetic; no independently verified vulnerability finding or real-world detection-rate claim is made. This is an analyst-support tool, not an autonomous scanner or an exploitation platform.

## Features

- Policy matrix: principal × resource × action, with function-level and object-level permissions.
- Distinguishes `EXPECTED_ACCESS`, `SUPPORTED_POLICY_VIOLATION`, `DENIAL_OBSERVED`, `INSUFFICIENT_EVIDENCE`, and `CONFLICTING_EVIDENCE`.
- Evidence receipt and SHA-256 checks, control observations and missing-data tracking.
- Optional local Qwen review via LM Studio (`127.0.0.1:1234`), with structured references, retry history, and rule-based consistency checks.
- Offline HTML, JSON, CSV and Markdown reports, and a Tkinter research UI.
- Synthetic benchmark and unit tests; legacy V5.3 report-review components retained with notices.

## Requirements

- Windows 11, PowerShell 5.1, Python 3.10+ (standard library for the core).
- Optional LM Studio local server with a locally installed model such as `qwen3.5-9b`.
- No cloud AI API is required; offline mode does not call the model.

## Quick start (Windows PowerShell)

Clone this repository, then run from its top-level directory:

```powershell
py -3 -m unittest discover -s tests -p 'test_*.py'
py -3 authz54.py --root . doctor
py -3 authz54.py --root . demo
# Or: powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Launch.ps1 -Action gui
```

See [README_VI.md](README_VI.md) for the supported launcher, install instructions, sample-case schema and CLI usage. Run `Launch.ps1` directly from the source checkout, or use `authz54.py --root .`. The original binary-release installer is preserved under `packaging/` for reference only: it is pinned to release ZIP contents and must **not** be invoked from a Git clone. Do not run `authz_behavior.py` alone.

To run a local model, start the LM Studio API server and configure its model ID. Only provide cases you are permitted to analyze. Remove tokens, cookies, personal data, and sensitive headers before sharing captures.

## What the evaluation means

The repository contains fixtures and programmatic consistency tests, not proof of real-world security findings. On the author's six-case synthetic AuthorizationLab01, the model's **first-pass labels matched 3/6**, and **6/6 after rule-guided retries** in one recorded run. This is a limited demonstration of the assisted-review workflow, not a statistically valid generalization or a discovery accuracy metric. Lab01 is a separately distributed synthetic evaluation package; the core demo is included in `examples/demo`.

## Repository contents

| Path | Purpose |
| --- | --- |
| `authz_core.py`, `authz_behavior.py`, `authz_consistency.py`, `authz_transport.py` | Engine, model review and checks |
| `authz54.py`, `authz54_gui.py` | CLI and GUI |
| `Launch.ps1`, `packaging/` | Git checkout launcher; original ZIP installer reference |
| `examples/demo/`, `examples/analyst-template.json` | Synthetic case and reusable template |
| `tests/`, `benchmark_cases.py` | Regression tests and evaluation |
| `docs/` | Case schema and behavior notes |
| `legacy53/` | Legacy report-review prototype, with source notices |

## Privacy and limitations

- Do not commit real bug-bounty captures, sessions, authentication tokens, private program scope or local databases.
- `SUPPORTED_POLICY_VIOLATION` means the **submitted records** support a policy discrepancy; it is not a verified vulnerability.
- An HTTP 200 alone does not demonstrate access; distinguish content, permissions and session identity.
- Model agreement or valid JSON cannot establish security impact or source authenticity.
- No HTTP requests are sent to target applications by the offline evaluation.

## License and attribution

MIT License for the project-authored code included here; see [LICENSE](LICENSE) and [LICENSE-NOTICES.md](LICENSE-NOTICES.md). Reference projects and third-party runtimes have their own terms and are not bundled. If additional non-original code is added later, verify its license before distribution.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Please report issues without disclosing live credentials, private targets or sensitive user data.

## Releasing a new version

This is a source checkout, not a byte-identical release installer ZIP. Use the original signed/checksummed release package for in-place upgrades of existing Windows installations. Git checkout is usable directly with `--root .`; the `packaging/` installer must not be executed without a matching complete release manifest.
