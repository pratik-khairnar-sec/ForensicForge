<p align="center">
  <img src="assets/forensicforge.webp" width="100%" alt="ForensicForge — a disk platter with recovered sectors lit in turquoise">
</p>

<p align="center">
  <a href="https://github.com/pratik-khairnar-sec/ForensicForge/actions/workflows/ci.yml"><img src="https://github.com/pratik-khairnar-sec/ForensicForge/actions/workflows/ci.yml/badge.svg?branch=main" alt="ForensicForge CI on main"></a>
  <a href="https://github.com/pratik-khairnar-sec/ForensicForge/releases/latest"><img src="https://img.shields.io/github/v/release/pratik-khairnar-sec/ForensicForge?color=087e83" alt="Latest GitHub release"></a>
  <a href="#quick-start"><img src="https://img.shields.io/badge/Python-3.10%2B-326787" alt="Python 3.10 or newer"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-425568" alt="MIT license"></a>
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="docs/RECOVERY.md">Recovery guide</a> ·
  <a href="docs/REFERENCE.md">Command reference</a> ·
  <a href="docs/VALIDATION.md">Tests and benchmarks</a> ·
  <a href="CHANGELOG.md">Changelog</a>
</p>

# ForensicForge

**Recover files from disk images, check what survived, and package the results for review.** ForensicForge runs from one Python file. The core recovery tools use the standard library.

Use filesystem records when names and timestamps matter. If those records are gone, try carving files from their contents. Run verification on the recovered folder to see which files passed a format check, which may be repairable, and which still need review.

> [!IMPORTANT]
> Keep the source image unchanged. Work on a verified copy and write each run to a fresh folder on separate storage. For a disk image, use [image-only scope](docs/RECOVERY.md#choose-the-input). If a previous release reported completion after a read error and cancellation, [recheck that range](docs/RECOVERY.md#recover-by-content) in a fresh folder.

## Quick start

Use Python 3.10 or newer. Substitute `python3` for `python` where needed. No installer or elevated permissions are needed for the example below.

```sh
git clone https://github.com/pratik-khairnar-sec/ForensicForge.git
cd ForensicForge
python ForensicForge.py --mode audit --no-banner
```

**Windows download** · The [v5.1.6 release](https://github.com/pratik-khairnar-sec/ForensicForge/releases/tag/v5.1.6) includes `ForensicForge.exe` and `SHA256SUMS.txt`. Compare the downloaded executable's SHA-256 with the published value before launching it. [Windows, Linux, WSL2 and Docker notes](docs/REFERENCE.md#installation-options)

### Try a nine-byte recovery

This example creates a JSON array followed by two stray zero bytes. Start in a directory with no existing `ff-demo` folder or `ff-demo.zip`.

```sh
python -c "from pathlib import Path; d=Path('ff-demo'); d.mkdir(); (d/'events.json').write_bytes(b'[1,2,3]\x00\x00')"
python ForensicForge.py --mode verify --out ff-demo --no-banner
python ForensicForge.py --mode repair --out ff-demo --dry-run --no-banner
```

Both checks should show `Scanned=1` and `REPAIRED=1`. **No repaired copy has been saved yet.** Verification writes a JSON report. The dry run previews the repair without saving a copy.

```sh
python ForensicForge.py --mode repair --out ff-demo --no-banner
python ForensicForge.py --mode archive --out ff-demo --archive-name ff-demo.zip --no-banner
```

| What to inspect | Expected result |
| --- | --- |
| `ff-demo/events.json` | The original still contains all 9 bytes. |
| `ff-demo/Repaired Openable/events.json` | The 7-byte copy contains `[1,2,3]`. |
| `ff-demo/Repair History.json` | The repair action and both SHA-256 digests appear together. |
| `ff-demo.zip` and `ff-demo SHA256.txt` | The ZIP contains five files. Its companion manifest reports zero skipped files. |

[Check the exact hashes and archive contents](docs/VALIDATION.md#reproduce-the-quick-start)

### What changed in 5.1.6

Imaging now reports how much of the source was acquired. Repeating an acquisition or export selects a new filename. Carved files record the input and output hashes, and interrupted reads can be retried. The [validation results](docs/VALIDATION.md#integration-checks) document the original cancellation issue and the [source fix](docs/VALIDATION.md#read-error-followed-by-cancellation).

## Choose a workflow

| I want to… | Start with | What to check |
| --- | --- | --- |
| Recover a deleted file by name | [`fs` and `undelete`](docs/RECOVERY.md#recover-by-name) | Surviving NTFS, FAT32 or exFAT records |
| Find files when directory records are missing | [`carve`](docs/RECOVERY.md#recover-by-content) | File boundaries, detected types and source offsets |
| Inspect a virtual disk | [`vdisk`](docs/REFERENCE.md#input-and-recovery) | Container structure and supported filesystem metadata |
| Check or repair existing files | [`verify` and `repair`](docs/RECOVERY.md#interpret-the-results) | Status, action, saved output and original hash |
| Check an acquisition | [`image` reports](docs/RECOVERY.md#check-an-acquisition) | Byte counts, unreadable sectors and read-back hash |
| Review or hand off a case | [`dashboard`, `seal` and `archive`](docs/RECOVERY.md#package-a-case) | Included reports, inventory, skipped files and hashes |

The terminal wizard opens with `python ForensicForge.py`. Press **H** for the offline manual. The [interface guide](docs/REFERENCE.md#interfaces) covers the desktop GUI, local web interface and CLI.

> [!WARNING]
> **Secure Erase & Format** is a separate, destructive operation. Keep it out of evidence workflows. The recovery examples retain their source folders. Review the [handling notes](SECURITY.md#handling-evidence) before using options that move or delete files.

## What the results mean

- **Validation depends on the format.** A ZIP can pass CRC checks while a document inside it remains unusable. Unsupported files receive `UNVERIFIED`. [Eight statuses](docs/RECOVERY.md#interpret-the-results) · [Format checks](docs/RECOVERY.md#what-a-format-check-covers)
- **Recovery has size and layout limits.** Directory verification skips files over 64 MiB. NTFS and FAT32 undelete cap individual files at 128 MiB, and exFAT at 256 MiB. [Filesystem coverage](docs/RECOVERY.md#coverage-and-limits)
- **Keep the original image.** Inline repair can change extracted bytes before the first saved copy. Identical files at different offsets can share one saved result. [Trace a file back to its source](docs/RECOVERY.md#trace-a-file-to-its-source)

## Project

The [v5.1.6 release](https://github.com/pratik-khairnar-sec/ForensicForge/releases/tag/v5.1.6) includes 24 runtime engines and 43 CLI modes. [Validation notes](docs/VALIDATION.md) distinguish the automated test results from local measurements and list reproducible checks for the next release.

[Contribute](CONTRIBUTING.md) · [Report a bug](https://github.com/pratik-khairnar-sec/ForensicForge/issues/new/choose) · [Report a security concern privately](SECURITY.md) · [Roadmap](docs/VALIDATION.md#roadmap)

**Container package** · [Run the versioned image](docs/REFERENCE.md#docker) · [GitHub Packages](https://github.com/users/pratik-khairnar-sec/packages/container/package/forensicforge)

Created by [Pratik Sanjay Khairnar](https://github.com/pratik-khairnar-sec) · [Portfolio](https://pratikkhairnarsec.web.app/) · [X](https://x.com/PratikSec) · [MIT license](LICENSE)
