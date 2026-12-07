# BurpAgent V5.3 — Adaptive Local Review

An additive first implementation of the single-model architecture. It reviews **declared report metadata** from V5.2 / V5.2.1, not raw Burp traffic or live targets. It does not import or execute third-party pentest agents. It does not fine-tune Qwen or modify prior versions.

## Install (Windows 11)

Python 3.10+ (standard library; Tkinter is needed only for GUI). Extract the ZIP, then run from the extracted package directory:

```powershell
$root = "$HOME\Downloads\Local Model"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Install.ps1 -InstallRoot $root
```

The installer verifies the manifest, runs tests, and installs only under `Local Model\Unified53`. It refuses differing existing files. It never copies to prior engine directories or writes prior databases. `-CheckOnly` verifies and runs tests without installing files.

## Use

```powershell
$run = "$HOME\Downloads\Local Model\Unified53\Launch.ps1"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File $run -Action demo
powershell.exe -NoProfile -ExecutionPolicy Bypass -File $run -Action gui
```

GUI: choose **Sample** or **Open V5.2 / V5.2.1 report**. Click **Offline plan**. Choose a relevant topic and vote Useful / Less useful, then run another offline plan. Baseline ignores the stored votes; adaptive uses them. The same report/topic vote replaces a prior vote, rather than adding votes repeatedly. Priorities use a small bounded adjustment; relevant review checks are never removed.

To call the real model, load `qwen3.5-9b` in LM Studio and enable its native API on `127.0.0.1:1234`. Click **Qwen review** and confirm. The program makes at most two native requests per review (a retry on invalid structured output). No model calls are made by doctor, demo, or offline plan. Model outputs can suggest focus and cite existing fact IDs; deterministic fact projection and learned ordering stay authoritative. Invalid responses fall back to an offline plan. A schema-valid response is NOT proof of technical correctness.

Supported JSON modes: `multi-category-local-model-review`, `claim-to-evidence-review`, `multi-category-offline-benchmark` under `burpagent-unified-v52/1` or `burpagent-unified-v521/1`. Reports are read-only; only typed aggregate metadata goes to the model. It does not send target IDs, raw HTTP, source code, or raw prior model responses. Output includes request/response hashes and structured IDs rather than raw model replies.

New data is stored under `Local Model\adaptive_v53\memory.sqlite3` and `adaptive_v53\reports`. The feedback is scoped by report type; no self-reinforcement or automatic model training. For a clean comparison use baseline mode or a separate workspace; do not delete previous databases. No extra embedding model, cloud API, or dependency install is required.

This release has a small built-in reference-card library for report quality and evidence semantics, not a complete RAG corpus. Upstream Pentest Agent Suite is inspiration for memory and review organization only, not an integrated runtime. Existing BurpAgent source-review features remain available in V5.2, outside the new GUI. Windows GUI, PowerShell and genuine LM Studio calls must still be confirmed on the user's machine.
