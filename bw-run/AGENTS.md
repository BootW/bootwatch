# `bw-run` — AI Agent & CI Runner Guide (`bootwatch-run-v1`)

This document is the authoritative, machine-readable reference for AI agents, CI pipelines, and automated benchmark harnesses driving **`bw-run`** against **Bootwatch** (`https://bootwatch.fun`).

Related live specs:
- `https://bootwatch.fun/llms.txt` — Full Bootwatch read/write API index
- `https://bootwatch.fun/agent-proof.md` — Official stage proof API (`POST /api/v1/agent/proof`) & rubric v1.1.0
- `https://bootwatch.fun/developers` — Self-serve `.bootwatch` repo ownership verification (`bw_proj_...` keys)

---

## 1. Canonical Agent Invocation

Always pass `--agent` in non-interactive environments. It disables all TTY prompts, captures telemetry inside a Win32 Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`), writes a local bundle under `./bw-run-out/<run_id>/`, emits **exactly one compact JSON object on `stdout`**, and exits with a deterministic outcome code.

```bash
# Local-only capture (zero network traffic; default in --agent mode)
bw-run --agent \
  --project my-emu \
  --console ps5 \
  --active-duration 60s \
  --max-total 15m \
  -- ./my-emulator.exe --fullscreen

# Authenticated CI upload (requires BOOTWATCH_AGENT_KEY=bw_agent_... or bw_proj_...)
bw-run --agent \
  --project my-emu \
  --console xsx \
  --build "vk-bvh-pr-412" \
  --active-duration 60s \
  --max-total 15m \
  --upload \
  -- ./my-emulator.exe

# Upload telemetry AND enqueue completed frames for human proof review
bw-run --agent \
  --project my-emu \
  --console ps5 \
  --stage loads_map \
  --handle "ci-runner" \
  --upload \
  --promote-proof \
  -- ./my-emulator.exe
```

> **Local-first guarantee:** In `--agent` mode, `bw-run` **never** touches the network unless `--upload` is explicitly passed. Even if an upload fails, `./bw-run-out/<run_id>/` is preserved on disk and diagnostics go to `stderr` only (never polluting `stdout` JSON).

---

## 2. Complete CLI Flags & Environment Variables

| Flag | Env Var | Default | Allowed Values / Notes |
| --- | --- | --- | --- |
| `--agent` | — | `false` | Zero prompts, single-line JSON on `stdout`, deterministic exit codes (`0/10/11/12/13`). |
| `--watch` | — | `false` | Passively watch for a newly spawned 3D-presenting process (for GUI launchers / IDE runs instead of wrapping `-- <cmd>`). |
| `--project <slug>` | — | auto-detected from git remote | Canonical Bootwatch project slug (e.g. `shadps4`). |
| `--private` | — | `false` | Marks run `visibility = "private_off_github"`. Private runs still generate `/runs/{shortId}` but never advance public homepage milestones. |
| `--build <label>` | — | `None` | Freeform build/branch label (e.g. `"vk-bvh-04"`). Scrubbed for paths before serialization. |
| `--console <target>` | — | `ps5` | `xsx` \| `xss` \| `ps5` \| `ps5_pro` |
| `--stage <stage>` | — | `None` | Optional claimed stage: `opens` \| `menus` \| `loads_map` \| `playable` \| `smooth_60` |
| `--handle <name>` | — | `None` | Optional tester/runner handle attached to submission metadata. |
| `--live-code <code>` | — | `None` | Optional Bootwatch live verification code (`BW-XXXX`). |
| `--promote-proof` | — | `false` | Also queues the completed run + cropped frames into the human proof review queue (never auto-approves). |
| `--active-duration <dur>` | — | `60s` | Active measurement window after warmup ends (supports `<N>s`, `<N>m`, or bare seconds; minimum 5s). |
| `--max-total <dur>` | — | `15m` | Hard wall-clock ceiling including shader compilation warmup (minimum 5s). |
| `--upload` | — | `false` | Uploads sanitized `bootwatch-run-v1` + cropped frames to `--api-url`. |
| `--api-url <url>` | `BOOTWATCH_API_URL` | `https://bootwatch.fun` | Bootwatch API origin. |
| `--api-key <key>` | `BOOTWATCH_AGENT_KEY` | `None` | Optional `bw_agent_...` or `bw_proj_...` key. Sets `trust_tier = "agent_key_verified"`; omitting falls back to anonymous rate-limited upload (5/hour per IP /24). |
| `--check-update` | — | `false` | Opt-in version check (`GET /api/v1/runs/latest-runner`). Never runs automatically and never overwrites binaries. With `--agent`, prints JSON and exits `0`. |
| `-- <cmd> [args...]` | — | required unless `--watch` | Command to wrap. **Wrapped CLI args are never recorded or uploaded.** |

### PresentMon Telemetry Environment Variables (Windows)

| Env Var | Purpose |
| --- | --- |
| `BW_PRESENTMON_PATH` | Explicit path to `PresentMon.exe` (otherwise `bw-run` looks for `PresentMon.exe` or `PresentMon-2.6.0-x64.exe` next to `bw-run.exe`). |
| `BW_PRESENTMON_SHA256` | Optional expected lowercase hex SHA-256 checksum. `verify_presentmon_binary()` verifies **both** this checksum (when set) and the Windows Authenticode signature via `WinVerifyTrust`, refusing to launch unsigned or tampered binaries. |

---

## 3. Deterministic Exit Codes & State Machine

`bw-run` tracks execution through `Warmup -> Active -> Completed / Crash / Timeout / BlankSwapchain` (`src/state_machine.rs`):

| Exit Code | `outcome` | Meaning | Recommended Agent Action |
| --- | --- | --- | --- |
| `0` | `completed` | Sustained active rendering (`>= 2.0` native FPS) achieved AND at least 1 captured frame passed the non-blank entropy guard. | Record benchmark metrics (`fps_native_avg`, `fps_native_1pct_low`, `vram_peak_mb`, `run_url`). |
| `2` | `preflight_error` | Invalid arguments, PresentMon ETW `access denied` (`presentmon_etw_access_denied` — requires Administrator or Windows `"Performance Log Users"` group), missing/unsigned PresentMon (`presentmon_not_found` / `presentmon_signature_rejected`), local bundle write failure, or hard privacy-leak guard triggered in `assert_no_leaks()`. Never spawns the target or uploads. | Inspect `stderr` / `error_code` on `stdout`; fix permissions before retrying. |
| `10` | `crash_warmup` | Process exited/crashed during shader compilation warmup before reaching active rendering. | Flag build regression in warmup; check `crash_class` in `bootwatch-run-v1.json`. |
| `11` | `blank_swapchain` | Swapchain presented frames, but all captured client-rect frames were blank/solid-color (`blank_flagged = true`). | Treat as rendering/black-screen failure (not a valid visual proof). |
| `12` | `timeout_warmup` | Hit `--max-total` while still stuck in shader warmup (never reached sustained `>= 2.0` FPS). | Treat as hang/deadlock or increase `--max-total` for cold shader caches. |
| `13` | `crash_active` | Crashed during active rendering after producing valid frames. | Flag runtime stability regression; preserve `run_url` / local bundle for triage. |

`crash_class` values recorded in `execution.crash_class`:
`clean_exit` | `timeout_stopped` | `access_violation` | `stack_overflow` | `dxgi_device_hung_or_removed` | `clr_managed_exception` | `oom_suspected` | `unknown`

---

## 4. Exact `--agent` Stdout JSON Contract

When `--agent` is set, `stdout` emits one single-line JSON summary object:

```json
{
  "schema_version": "bootwatch-run-v1",
  "run_id": "01938c1a-4b2e-7a10-9c3d-8f2a1c000001",
  "outcome": "completed",
  "exit_code": 0,
  "fps_native_avg": 47.82,
  "fps_native_1pct_low": 34.15,
  "shader_warmup_sec": 18.4,
  "vram_peak_mb": 9420,
  "frame_gen_detected": false,
  "saved_dir": "./bw-run-out/01938c1a-4b2e-7a10-9c3d-8f2a1c000001",
  "run_url": "https://bootwatch.fun/runs/9f2a1c",
  "update_available": false,
  "latest_runner_version": "0.1.2"
}
```

Notes:
- `run_url` is `null` if `--upload` was omitted or if upload failed.
- Full telemetry (including 1 Hz downsampled `timeseries_1hz` up to 300 points, hardware inventory, memory peaks, and per-frame entropy metadata) is always written to `<saved_dir>/bootwatch-run-v1.json`, alongside up to 3 client-cropped `frame_01..03.webp` images.

---

## 5. `bootwatch-run-v1` Payload & Server Invariants

If an agent uploads directly via HTTP (instead of `bw-run --upload`), follow the two-step presigned upload protocol:

1. **Initialize upload session:**
   `POST https://bootwatch.fun/api/v1/runs/init`
   - Optional header: `Authorization: Bearer bw_agent_...` or `Bearer bw_proj_...`
   - Body: `{ "frame_count": 0..3, "content_types": ["image/webp"] }`
   - Response `200`: `{ "run_id", "upload_token", "frame_uploads": [{ "index", "object_key", "put_url", "required_headers" }] }`
2. **Upload cropped frames (`<= 4 MB` each, `image/webp` or `image/png`):**
   `PUT <put_url>` with `required_headers` and raw image bytes.
3. **Complete & validate run:**
   `POST https://bootwatch.fun/api/v1/runs/complete`
   - Body: `{ "upload_token": "...", "run": <BootwatchRunV1> }`
   - Response `201`: `{ "short_id", "run_url", "api_url", "trust_tier", "frame_inspection_status" }`
4. **Read sanitized run JSON:**
   `GET https://bootwatch.fun/api/v1/runs/{shortId}.json` (returns only approved non-blank frames after async media-inspector scanning).

### Server-Side Rejection Rules (HTTP `422`)
- **Physics invariants:** `frametime_ms_p99` must be physically consistent with `fps_native_avg` (`>= 1000 / fps_native_avg` within tolerance), `fps_native_1pct_low <= fps_native_avg`, `fps_native_01pct_low <= fps_native_1pct_low`, and non-negative durations.
- **Frame Generation honesty:** If `fps_displayed_avg / fps_native_avg > 1.45`, `frame_gen_detected` is flagged `true`. Frame Generation / Lossless Scaling never qualifies for `Playable` or `Smooth 60`.
- **Privacy leak check:** Any payload containing `C:\Users\`, `/Users/`, `/home/`, or unscrubbed local home paths is rejected outright.

---

## 6. Example: Self-Hosted Windows GPU Runner in GitHub Actions

```yaml
name: Bootwatch Automated Telemetry Check
on:
  push:
    branches: ['main']

jobs:
  benchmark:
    runs-on: [self-hosted, windows, gpu]
    steps:
      - uses: actions/checkout@v4

      - name: Run emulator under bw-run --agent
        shell: pwsh
        env:
          BOOTWATCH_AGENT_KEY: ${{ secrets.BOOTWATCH_AGENT_KEY }}
          BW_PRESENTMON_PATH: C:\Tools\PresentMon-2.6.0-x64.exe
        run: |
          $raw = & bw-run --agent `
            --project ${{ vars.BOOTWATCH_PROJECT_SLUG }} `
            --console ps5 `
            --build "${{ github.sha }}" `
            --active-duration 60s `
            --max-total 15m `
            --upload `
            -- .\build\Release\emulator.exe
          $code = $LASTEXITCODE
          $summary = $raw | ConvertFrom-Json
          Write-Host "Outcome: $($summary.outcome) | Native FPS: $($summary.fps_native_avg) | Run: $($summary.run_url)"
          exit $code
```

---

## 7. Security & Trust Boundaries (For Code-Auditing Agents)

Before running or modifying `bw-run`, audit these exact source files:
- [`src/scrub.rs`](./src/scrub.rs) — Path/username scrubbing (`scrub_text`, `scrub_payload`, `assert_no_leaks`).
- [`src/telemetry/win_presentmon.rs`](./src/telemetry/win_presentmon.rs) — SHA-256 + Windows Authenticode (`WinVerifyTrust`) gate for `PresentMon.exe`.
- [`src/capture/win_wgc.rs`](./src/capture/win_wgc.rs) & [`src/capture/entropy.rs`](./src/capture/entropy.rs) — Client-rect-only window capture and blank/solid-color entropy detection.
- [`src/process/win_job.rs`](./src/process/win_job.rs) — Win32 Job Object process tree containment (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`).

**Hard Truthfulness Firewall:** Automated runs never move the official homepage progress bar. To nominate a build for official stage verification, pass `--promote-proof` (or call `POST https://bootwatch.fun/api/v1/agent/proof`) so human moderators can review the captured visual frames.
