# `bw-run` — Bootwatch Non-Invasive Telemetry Flight Recorder

`bw-run` is an open-source, MIT-licensed Rust CLI that records OS-level frametime, shader-warmup, and VRAM/RAM telemetry for PC compatibility builds without ever injecting DLLs or hooking game memory/swapchains.

- **Zero DLL Injection:** Captures frametimes strictly via OS-level ETW/telemetry (**Authenticode-verified Intel PresentMon 2.6** on Windows; adapter-ready for MangoHud on Linux and Metal HUD on macOS).
- **Works without admin:** when PresentMon cannot run (not elevated, not in "Performance Log Users", missing) or records nothing for the title, bw-run measures the target window's displayed frames with **Windows.Graphics.Capture** (`telemetry_backend: wgc-window-capture`, capped at the display refresh rate). Every upload carries a `diagnostics` block that says which frame source was used and why.
- **Local-First Default:** Always writes `./bw-run-out/<run_id>/bootwatch-run-v1.json` and client-cropped `frame_01..03.webp` locally first. Never touches the network unless `--upload` is passed or the human explicitly confirms `[y/N]`.
- **Hard Privacy Contract:** Never collects or transmits local file paths (`C:\Users\...`, `/Users/...`, `/home/...`), OS usernames, wrapped CLI arguments, environment variables, installed apps, or HWIDs/MAC addresses.
- **Zero Packers / Zero Obfuscation:** Deterministic release builds (`cargo build --release --locked`), PDB symbols published alongside binaries, SHA256SUMS + SLSA build provenance.

---

## Quick Audit Guide

Inspect these two security-critical modules directly before running or building:

1. **Privacy Scrubber ([`src/scrub.rs`](./src/scrub.rs)):**
   - `scrub_text()` (lines 12–42): strips Windows/Unix home directories, absolute file paths, and usernames.
   - `scrub_payload()` & `assert_no_leaks()` (lines 45–98): recursively sanitizes every string field in `BootwatchRunV1` and rejects serialization if any home path survives.
2. **PresentMon 2.6 Authenticode & SHA-256 Gate ([`src/telemetry/win_presentmon.rs`](./src/telemetry/win_presentmon.rs)):**
   - `verify_presentmon_binary()` (lines 38–96): verifies both SHA-256 checksum (when pinned via `BW_PRESENTMON_SHA256`) and Windows Authenticode signature via `WinVerifyTrust` (`WINTRUST_ACTION_GENERIC_VERIFY_V2`). Refuses to spawn unsigned or tampered binaries.

---

## Build from Source

```bash
cd packages/bw-run
cargo test
cargo build --release --locked
```

---

## Usage Modes

### 1. Wrap Mode (Default — Win32 Job Object Process Tree)
```bash
bw-run --project my-emu --console ps5 -- ./my-emulator.exe --fullscreen
```
- Launches inside a Win32 Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`), tracks child/grandchild PIDs, locks PresentMon + client-cropped capture onto whichever child begins presenting 3D frames, writes `./bw-run-out/<run_id>/`, and prompts `[y/N]` before uploading.

### 2. Watch Mode (GUI Launchers / Visual Studio F5 / Private Builds)
```bash
bw-run --watch --private --build "dev-vk-bvh-04" --console xsx
```

### 3. Agent / CI Mode (Zero Prompts, Deterministic Exit Codes)
```bash
bw-run --agent --active-duration 60s --max-total 15m --upload -- ./emulator.exe
```

Prints a single compact JSON summary object to `stdout` and exits with:
- `0`: `completed` — Active rendering (`>= 2.0` native FPS) achieved + >= 1 non-blank frame verified
- `10`: `crash_warmup` — Exited/crashed during shader warmup before active rendering
- `11`: `blank_swapchain` — Swapchain presented frames, but all captured frames failed the blank/solid-color entropy guard
- `12`: `timeout_warmup` — Exceeded `--max-total` during warmup
- `13`: `crash_active` — Crashed during active gameplay after rendering frames

---

## Package Manager Manifests

- **winget:** [`manifests/winget/Bootwatch.bw-run.yaml`](./manifests/winget/Bootwatch.bw-run.yaml)
- **scoop:** [`manifests/scoop/bw-run.json`](./manifests/scoop/bw-run.json)
