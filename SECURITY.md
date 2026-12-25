# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `5.0.x` | Yes |
| `2.0.x` – `4.0.x` | Upgrade to `5.0.x` |

## Reporting a Vulnerability

If you discover a security issue in ForensicForge (such as Web UI auth/path bypass, parser crash/DoS, or custody-seal integrity flaw):

1. **Do not** open a public GitHub issue with working exploit details.
2. Report privately via **GitHub Security Advisories** (`Security` tab → `Report a vulnerability`) or reach out to **Pratik Sanjay Khairnar (`@pratikkhairnarsec`)**.
3. Include affected version/commit, minimal reproduction steps, and observed vs. expected behavior.

## Safe Evidence & Usage Boundaries

- Always operate on verified forensic copies and write recovered artifacts to a separate destination.
- `--mode sanitize` permanently destroys media data — double-check target device identifiers and never run it on evidence or OS drives.
- `--mode web` binds strictly to `127.0.0.1` with a per-launch CSPRNG `X-ForensicForge-Token`, `Host`/`Origin` validation, `64 KB` POST limit, and `os.path.commonpath` path confinement.
