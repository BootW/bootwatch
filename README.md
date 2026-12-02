# bootwatch-probe

A tiny, **100% offline, zero-network** Windows CLI utility that reads your basic PC hardware specs (GPU, VRAM, RAM, CPU, Windows version) and opens `https://bootwatch.fun/hardware?probe=...` so you can check GTA VI PC compatibility in one click.

## Strict Privacy & Anti-AV-False-Positive Design
- **Zero network stack:** Never links `ws2_32`, `winhttp`, `wininet`, or any socket/HTTP crate. It is physically incapable of making an outbound network request.
- **Zero third-party dependencies:** Pure standard-library Rust (`[dependencies]` is empty) with zero UPX packing.
- **Zero PII:** Never reads Windows usernames, computer names, MAC addresses, IP addresses, disk serials, hardware UUIDs, Steam/Rockstar folders, or running processes.
- **Full visual transparency:** Prints the exact JSON payload and target URL to the terminal and asks `[Y/n]` before launching your default browser.

## Exact Win32 APIs Called (Read-Only)
1. **GPU & VRAM (`dxgi.dll`):** `CreateDXGIFactory1` → `IDXGIFactory1::EnumAdapters1` → `IDXGIAdapter1::GetDesc1` (reads adapter description, 4-char PCI Vendor/Device IDs, and dedicated VRAM; skips Microsoft Basic Render Driver `0x1414`).
2. **System RAM (`kernel32.dll`):** `GlobalMemoryStatusEx` (`ullTotalPhys` rounded to nearest standard GB tier).
3. **CPU (`__cpuid` + `kernel32.dll`):** CPUID leaves `0x80000002`–`0x80000004` (brand string) + `GetSystemInfo` (logical core count).
4. **Windows Version (`ntdll.dll`):** `RtlGetVersion` (`Windows 11` for build `>= 22000`, `Windows 10` otherwise + exact build number).
5. **Browser Launch (`shell32.dll`):** `ShellExecuteW("open", url)` only when you confirm `[Y/n]` (or pass `--open`).

## Build From Source Locally (1 Command)
```powershell
cargo build --release
```
Binary output: `target\release\bootwatch-probe.exe`

### CLI Flags
- `--json-only` — Prints the detected hardware JSON to `stdout` and exits immediately without opening a browser.
- `--open` — Opens `bootwatch.fun/hardware?probe=...` immediately without prompting.
- `--no-pause` — Exits without waiting for Enter.

## Open-Source Code Signing Note
Official release binaries include GitHub SLSA Build Provenance (`actions/attest@v4`), `SHA256SUMS.txt`, and VirusTotal v3 scan links. Once this repository is published publicly, we plan to apply for free open-source Authenticode signing via the [SignPath Foundation](https://signpath.org/) to eliminate Windows SmartScreen warnings completely.

---

## `bw-run` — Non-Invasive Telemetry Flight Recorder

This repository also hosts [`bw-run`](./bw-run/), the MIT-licensed Rust CLI flight recorder for [bootwatch.fun](https://bootwatch.fun).

- **Zero DLL Injection:** Captures frametimes via Authenticode-verified Intel PresentMon 2.6 ETW telemetry (with adapter stubs for Linux MangoHud and macOS Metal HUD).
- **Local-First & Privacy-Scrubbed:** Writes `./bw-run-out/<run_id>/bootwatch-run-v1.json` and client-cropped `.webp` frames locally first, strips local paths/usernames/CLI args/HWIDs, and never uploads without `--upload` or explicit `[y/N]` confirmation.
- **Build & Test:**
  ```powershell
  cd bw-run
  cargo test --locked
  cargo build --release --locked
  ```
- See [`bw-run/README.md`](./bw-run/README.md) for usage modes, audit guide (`src/scrub.rs`, `src/telemetry/win_presentmon.rs`), and winget/scoop manifests.
- **AI Agents & CI Runners:** See [`AGENTS.md`](./AGENTS.md) and [`bw-run/AGENTS.md`](./bw-run/AGENTS.md) (plus [`https://bootwatch.fun/llms.txt`](https://bootwatch.fun/llms.txt) and [`https://bootwatch.fun/agent-proof.md`](https://bootwatch.fun/agent-proof.md)).
