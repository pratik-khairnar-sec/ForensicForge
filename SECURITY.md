# Security Policy

## Supported Versions

| Version | Status | Notes |
| :--- | :--- | :--- |
| `5.1.x` | Supported | Active branch (security fixes, recovery accuracy, NIST SP 800-88 Rev. 1) |
| `5.0.x` | End of life | Upgrade to `5.1.5` |
| `2.0.x` – `4.0.x` | End of life | Upgrade to `5.1.5` |

## Reporting a Vulnerability

If you discover a security flaw in ForensicForge (Web UI auth/path bypass, parser crash/DoS, sanitization guard bypass, or custody-seal integrity flaw):

1. **Do not** open a public GitHub issue containing working exploit details.
2. Report privately via **GitHub Security Advisories** (`Security` tab → `Report a vulnerability`) or contact **Pratik Sanjay Khairnar (`@pratikkhairnarsec`)**.
3. Include the affected version or commit hash, minimal reproduction steps, and observed vs. expected behavior.

## Built-In Safety Boundaries

- **Read-Only Recovery Defaults:** Recovery workflows treat source media read-only. `--mode verify` never moves, renames, or mutates files. `--mode repair` preserves originals by default (`--dry-run` supported) and logs dual `original_sha256` / `repaired_sha256` hashes in `Repair History.json`.
- **Host vs. Image Scope Isolation:** `--scope {auto,image-only,volume-only,physical-disk,live-triage,case-review}` prevents local host live/VSS triage from contaminating disk-image cases.
- **Secure Erase Interlocks (`--mode sanitize`):** Permanently destroys data and is excluded from the startup recovery wizard. It permanently blocks OS/system targets (`C:`, `C:\`, `\\.\C:`, `\\.\PhysicalDrive0`, `/`, `/dev/sda`, `/dev/nvme0n1`, `/dev/vda`, and live Linux `/proc/mounts` root devices/parent disks), defaults to `no`, requires explicit `CONFIRM_ERASE` (or legacy CLI `CONFIRM_SANITIZE`), runs multi-point zero + residual-signature verification (`0%`, `25%`, `50%`, `75%`, `100%`) **before** optional formatting, and emits a `Sanitization Certificate *.json`.
  - **SSD/NVMe Hardware Note:** Flash wear-leveling and over-provisioned blocks cannot be addressed solely by logical LBA overwrites. For physical-cell erasure on SSDs/NVMe drives, also run controller-level `NVMe Format (--ses=1)` or `ATA Secure Erase`.
- **Local Web UI Hardening (`--mode web`):** Binds strictly to `127.0.0.1` (default port `8787`, never `8080`), enforces a per-launch CSPRNG `X-ForensicForge-Token`, `Host`/`Origin` checks, `64 KB` POST body cap, and `os.path.commonpath()` path confinement.
- **Secret Redaction:** `--mode cloud-audit` redacts secret values in reports as `<REDACTED sha256:... len:...>`.
