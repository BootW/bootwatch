# Security Policy

## Architecture Guarantees
- `bootwatch-probe` is a **100% offline, zero-network** Windows CLI executable.
- It links zero networking libraries (`ws2_32`, `winhttp`, `wininet`) and zero third-party crates.
- It never reads usernames, computer names, MAC addresses, IP addresses, disk serials, hardware UUIDs, installed game directories, or running processes.
- Official release binaries are built directly by GitHub Actions with SLSA Build Provenance (`actions/attest@v4`), published `SHA256SUMS.txt`, and VirusTotal v3 scan links.

## Reporting a Vulnerability
Please open a GitHub Security Advisory on this repository for any security concern or unexpected API behavior.
