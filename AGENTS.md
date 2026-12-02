# AI Agent & Automation Guide — `BootW/bootwatch`

This repository hosts the open-source, MIT-licensed client tools for **Bootwatch** (`https://bootwatch.fun`):

1. **`bootwatch-probe` (repo root):** 100% offline, zero-network Windows hardware detector.
2. **`bw-run` ([`bw-run/`](./bw-run/)):** Non-invasive OS-level telemetry flight recorder (zero DLL injection; Authenticode-verified Intel PresentMon 2.6 ETW telemetry + client-cropped frames).

For the full Bootwatch live API index and proof submission contract, fetch:
- **Site LLM index:** `https://bootwatch.fun/llms.txt`
- **Agent proof & telemetry API spec:** `https://bootwatch.fun/agent-proof.md`
- **Detailed `bw-run` agent specification:** [`bw-run/AGENTS.md`](./bw-run/AGENTS.md)

---

## Quick Decision Table for Agents

| Goal | Tool / Endpoint | Command / Path |
| --- | --- | --- |
| Read local Windows GPU/VRAM/RAM/CPU JSON offline | `bootwatch-probe` | `bootwatch-probe.exe --json-only --no-pause` |
| Run an automated, non-interactive emulator/game benchmark | `bw-run --agent` | `bw-run --agent --project <slug> --console ps5 --active-duration 60s --max-total 15m --upload -- ./emulator.exe` |
| Record telemetry locally without touching the network | `bw-run --agent` | Omit `--upload` (writes `./bw-run-out/<run_id>/bootwatch-run-v1.json`) |
| Submit an official stage proof for human verification | `/api/v1/agent/proof` or `--promote-proof` | See `https://bootwatch.fun/agent-proof.md` |
| Read sanitized telemetry for a completed run | Read API | `GET https://bootwatch.fun/api/v1/runs/{shortId}.json` |
| Check rig compatibility against real telemetry | Read API | `GET https://bootwatch.fun/api/v1/rig-match.json?gpu=...&vram=12&ram=32` |

---

## Non-Negotiable Rules for Automated Agents

1. **Zero DLL Injection:** Never inject DLLs or hook game memory/swapchains. `bw-run` captures frametimes strictly via OS-level ETW (`PresentMon.exe`, Authenticode-verified via `WinVerifyTrust`).
2. **Truthfulness Firewall:** `telemetry_runs` immediately power `/runs/{shortId}`, per-commit FPS graphs, and VRAM-tier rig checks, but **never** auto-approve or advance the official homepage `Opens -> Menus -> Loads Map -> Playable -> Smooth 60` bar. Official milestones require human visual review (`--promote-proof` or `/api/v1/agent/proof`) and `visibility = "public_repo"`.
3. **Hard Privacy Scrubbing:** Never transmit local home directories (`C:\Users\...`, `/Users/...`, `/home/...`), OS usernames, wrapped CLI arguments, environment variables, installed apps, or HWIDs/MACs. `bw-run` scrubs all strings in `src/scrub.rs` and aborts serialization if any leak survives; the server also rejects unscrubbed paths with HTTP `422`.
4. **No Game Assets / Binaries:** Never upload or link copyrighted game files, keys, executables, or extracted assets.
5. **Respect Polling Limits:** Send `If-None-Match` on read APIs and poll no faster than once per 60 seconds.

See [`bw-run/AGENTS.md`](./bw-run/AGENTS.md) for the complete `bw-run` CLI flag table, environment variables, deterministic exit codes (`0/2/10/11/12/13`), exact stdout JSON schema, `bootwatch-run-v1` payload fields, and CI runner workflow examples.
