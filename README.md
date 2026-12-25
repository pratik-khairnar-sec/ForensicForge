![ForensicForge — Digital Forensics & Raw Data Recovery](assets/banner.png)

# ForensicForge v5.1

<p align="center">
  <img src="https://img.shields.io/badge/Version-v5.1-8b5cf6?style=for-the-badge" alt="Version">
  <img src="https://img.shields.io/badge/Author-Pratik_Khairnar-38bdf8?style=for-the-badge&logo=github" alt="Author">
  <img src="https://img.shields.io/badge/Signatures-136_Binary_%C2%B7_74_Leads-10b981?style=for-the-badge" alt="Signatures">
  <img src="https://img.shields.io/badge/Engines-24%2F24_Embedded-f59e0b?style=for-the-badge" alt="Engines">
  <img src="https://img.shields.io/badge/Platforms-Kali_%C2%B7_WSL2_%C2%B7_Windows_%C2%B7_macOS-0284c7?style=for-the-badge" alt="Platforms">
  <img src="https://img.shields.io/badge/Tests-57%2F57_Passing-22c55e?style=for-the-badge&logo=python&logoColor=white" alt="Tests">
  <img src="https://img.shields.io/badge/License-MIT-64748b?style=for-the-badge" alt="MIT License">
</p>

<p align="center">
  <a href="https://github.com/pratik-khairnar-sec/ForensicForge/actions/workflows/ci.yml"><img src="https://github.com/pratik-khairnar-sec/ForensicForge/actions/workflows/ci.yml/badge.svg" alt="CI Status"></a>
  <a href="https://github.com/pratik-khairnar-sec/ForensicForge/releases/latest"><img src="https://img.shields.io/github/v/release/pratik-khairnar-sec/ForensicForge?color=8b5cf6" alt="Latest Release"></a>
</p>

<p align="center">
  <a href="#whats-new-in-v51-auto-repair--original-name-recovery">v5.1</a> ·
  <a href="#whats-new-in-v50-100-additive--all-v1v4-features-preserved">v5.0</a> ·
  <a href="#whats-new-in-v40-100-additive--all-v1v3-features-preserved">v4.0</a> ·
  <a href="#whats-new-in-v30-100-additive--all-v20-features-preserved">v3.0</a> ·
  <a href="#forensicforge-v20-vs-industry-dfir--recovery-tools">Comparison</a> ·
  <a href="#architecture--6-stage-pipeline">Architecture</a> ·
  <a href="#installation--quick-start">Installation</a> ·
  <a href="#verification--automated-tests">Verification</a> ·
  <a href="CHANGELOG.md">Changelog</a> ·
  <a href="SECURITY.md">Security</a>
</p>

> **Single-File Digital Forensics, Memory Triage & Raw Data Recovery Suite**  
> Zero sidecar dependencies · Real-time `0.5s` terminal telemetry · Collision-safe recovery · NIST SP 800-88 Rev. 1 sanitization

---

## Executive Summary

**ForensicForge v2.0** is a self-contained, single-file (`ForensicForge.py`) digital forensics and raw sector recovery workstation engineered by **[Pratik Khairnar (@pratikkhairnarsec)](https://github.com/pratik-khairnar-sec)** for incident responders, forensic investigators, and security researchers.

It unifies filesystem-aware undelete (`NTFS $MFT`, `$I30` INDX slack, `exFAT`, `FAT32`), TRIM-aware raw carving with inline `SHA-256` deduplication and collision-preserving writes, NAND wrap-around fake-capacity probing, `.evtx`/memory/SQLite artifact extraction, and NIST SP 800-88 Rev. 1 media sanitization behind an interactive `[Y/n]` Kali terminal wizard, direct CLI, desktop GUI (`--gui`), and local web inspector (`--mode web`).

> **Preserve the source.** Work on a verified copy and save results to a separate destination. Record source hashes before and after analysis. Sanitization overwrites data permanently—never run it on evidence.

---

## ForensicForge v2.0 vs. Industry DFIR & Recovery Tools

| Capability | **ForensicForge v2.0** | **PhotoRec / TestDisk** | **Autopsy / SleuthKit** | **Foremost / Scalpel** | **Bulk Extractor** |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Single-File Standalone (`ForensicForge.py`)** | **Yes** | No | No (Heavy JVM/GUI) | No | No |
| **Interactive `[Y/n]` Terminal Wizard + Live ETA** | **Yes (`0.5s` live)** | Basic Curses | GUI Only | CLI Only | CLI Only |
| **Cross-OS (Kali / WSL2 Bridge / Win / macOS)** | **Yes** | Yes | Windows / Linux | Linux Only | Linux / macOS |
| **WSL2 → Windows Single-Pass Raw Bridge (`\\.\F:`)** | **Yes** | No | No | No | No |
| **Fragmented NTFS `$MFT` + `$I30` INDX Slack** | **Yes** | Partial (TestDisk) | Yes (`fls`) | No | No |
| **TRIM Zero-Block Fast-Skip Carving** | **Yes** | No | No | No | No |
| **Inline `SHA-256` Dedup + Collision Suffixing** | **Yes** | Post-scan only | Post-ingest | No | Partial |
| **Magic-Byte Verification + Corrupt Quarantine** | **Yes (`Corrupt Or Partial`)** | Partial | Via Modules | No | No |
| **Original Name & Metadata Title/EXIF Restore** | **Yes** | No (`f00123.ext`) | Yes (FS only) | No (`00001.ext`) | No |
| **Fake-Capacity / NAND Wrap-Around Probe** | **Yes (`--mode probe`)** | No | No | No | No |
| **Shannon Entropy + LUKS / BitLocker Detection** | **Yes** | No | Partial | No | Histogram only |
| **NIST SP 800-88 Rev. 1 Sanitize (`clear`/`purge`)** | **Yes (OS-Drive Guard)** | No | No | No | No |
| **Built-in `.DD` Imager + `SHA-256` Manifest + HTML** | **Yes** | No | Separate / Heavy | No | No |

---

## Architecture & 6-Stage Pipeline

```mermaid
flowchart LR
    A["Targets: /dev/sdX · /dev/nvme* · \\\\.\\F: · PhysicalDriveN · .img/.dd · ADB/MTP"] --> B["1. Partition & FS Inspector (GPT/MBR · NTFS $MFT/$I30 · exFAT · FAT32 · ext4)"]
    B --> C["2. Deleted Record Undelete (Original Filenames & Timestamps)"]
    C --> D["3. Shannon Entropy & Encrypted Container Scan (LUKS / BitLocker)"]
    D --> E["4. TRIM-Skip Raw Carver (136 Signatures + SHA-256 Dedup + Collision-Safe Save)"]
    E --> F["5. DFIR Triage (SQLite Deleted Strings · EVTX · YARA · Volatility3 · IOCs)"]
    F --> G["6. Magic-Byte Verify · Evidence Manifest · MACB SuperTimeline · HTML Report"]
```

<p align="center">
  <img src="assets/poster.png" alt="ForensicForge v2.0 Architecture & Capabilities Poster" width="100%">
</p>

### 12 Embedded Internal Engines (`--mode audit`)

| Engine | Responsibility |
| :--- | :--- |
| `forensic_deep_engines` | Cross-filesystem deleted-record undelete (`exFAT`, `FAT32`), Shannon entropy scanner, LUKS/BitLocker detector, browser SQLite & HTML Executive Report |
| `forensic_advanced_dfir` | GPT/MBR partition & SMART inspection, NTFS `$I30` INDX slack carver, `.evtx` Security Event extractor, `.lnk`/Prefetch, MACB SuperTimeline CSV |
| `forensic_turbo_scanner` | High-speed C-regex pass scanning 136 binary signatures and 74 credential/cloud/secret lead patterns |
| `forensic_signature_db` | 136 real binary magic-byte header/footer definitions across archives, documents, media, databases, executables, and forensic artifacts |
| `forensic_redteam_leads` | 74 cloud/API/SSH/DB credential & secret lead extractors with JSON + Markdown reporting |
| `forensic_evidence_analyzer` | `SHA-256`/`MD5` Chain-of-Custody Manifest CSV, PE/ELF packing & suspicious API triage, EXIF/steganography inspection, metadata batch renamer |
| `forensic_container_extractor` | Headerless `.py`/`.js`/`.sql`/`.csv`/`.md` recovery, orphan exFAT/NTFS record carving, ZIP fragment stitcher, SQLite deleted string extractor |
| `forensic_extra_carvers` | Extended carvers for `.pcap`, `.bz2`, `.xz`, `.reg`, `.lnk`, `.mkv`/`.webm`, `.eml`, `.json`, `.xml` |
| `forensic_live_os` | Live OS artifact triage & YARA-style pattern scanning |
| `forensic_enterprise_bridges` | Bit-for-bit `.dd` forensic imager with `.sha256`, Volatility 3, and SleuthKit (`fls`) / PhotoRec bridges |
| `forensic_mobile_connector` | Android (`ADB`/`MTP`) & iOS (`MTP`) discovery, `Manifest.db` path restorer, `.apk` permission auditor |
| `forensic_sanitizer` | NIST SP 800-88 Rev. 1 `clear` & multi-pass `purge` media sanitization with strict OS-drive safety blocks |

---

## Installation & Quick Start

### Kali Linux / Debian / Ubuntu / WSL2
```bash
git clone https://github.com/pratik-khairnar-sec/ForensicForge.git
cd ForensicForge
chmod +x install.sh && ./install.sh

# Launch interactive terminal wizard
forensicforge

# Or with root for raw block devices (/dev/sdX, /dev/nvmeXnY)
sudo forensicforge
```

### Windows (Python 3.10+, Run as Administrator for raw physical disks)
```powershell
git clone https://github.com/pratik-khairnar-sec/ForensicForge.git
cd ForensicForge

# Interactive terminal wizard
python ForensicForge.py

# Optional Desktop GUI
python ForensicForge.py --gui
```

---

## CLI Reference & Clean Output Structure

### Direct CLI Examples
```bash
# List all detected drives & raw devices
python3 ForensicForge.py --mode drives

# Audit all 12 internal engines & external DFIR tools on PATH
python3 ForensicForge.py --mode audit

# Probe USB/SD card for fake capacity or NAND wrap-around
python3 ForensicForge.py --device /dev/sdb --mode probe --end-gb 32

# Single-pass batch pipeline (works natively or via WSL2 -> Windows raw bridge)
python3 ForensicForge.py --device F: --mode batch --batch-ops fs,undelete,carve,verify --start-gb 0 --end-gb 29

# Acquire bit-for-bit .dd image with SHA-256 verification
python3 ForensicForge.py --device /dev/sdb --mode image --end-gb 32

# NIST SP 800-88 Rev. 1 sanitization (removable media only)
python3 ForensicForge.py --device /dev/sdb --mode sanitize --wipe-method purge --wipe-passes 1 --confirm-wipe CONFIRM_SANITIZE
```

### Output Vault Layout (Auto-Detected `Downloads/Recovered Forensics Output`)
```text
Downloads/Recovered Forensics Output/
├── NTFS Undeleted/                  # Original filenames & timestamps preserved
├── Carved Files/
│   ├── Images/                      # EXIF-safe .jpg, .png, .gif, .webp
│   ├── Documents/                   # .pdf, .docx, .pptx, .xlsx (metadata-titled)
│   ├── Archives/                    # .zip, .7z, .rar, .gz, .apk
│   ├── Media/                       # .mp4, .mov, .mkv, .wav, .mp3
│   └── Databases Code Keys/         # .sqlite, .py, .html, .pem, .exe
├── Corrupt Or Partial/              # Quarantined truncated/invalid files
├── Forensic_Evidence_Manifest.csv   # Inventory & hashes of recovered artifacts
├── Forensic_MACB_SuperTimeline.csv  # File timestamps & event order
├── Forensic_Executive_Report.html   # Summary for case review
└── Forensic Recovery Report.txt     # Counts, elapsed time & IOC summary
```

When two different recovered files share the same destination path, `save_dedup` adds a numeric suffix (`_1`, `_2`, ...) to preserve both files without overwriting.

---

## Verification & Automated Tests

```bash
python -m unittest -v test_recovery
python ForensicForge.py --mode audit
python -c "import ForensicForge, forensic_integrations_and_tests as fit; fit.run_synthetic_self_test()"
```

- **`test_recovery`:** Verifies collision preservation, `SHA-256` deduplication, unaligned `512`-byte sector `read_at()` offset restoration, and `128 MB` read-size bounds (`MemoryError` guard).
- **Synthetic E2E Self-Test:** Creates temporary `.png`, `.pdf`, `.docx`, `.json`, `.txt`, `$I30` INDX slack, and `.evtx` fixtures, verifies carving + integrity checks + `Forensic_Evidence_Manifest.csv` + `Forensic_MACB_SuperTimeline.csv` + `Forensic_Executive_Report.html`, and cleans up automatically. *(Fragmented files or damaged headers can still produce partial results on real media.)*

---

## What's New in v5.1 (Auto-Repair & Original-Name Recovery)

Added **Engine #24 (`forensic_v5_repair_and_names`)** — 100% additive, zero v1–v5 features removed:

- **Binary Auto-Repair Engine (`--mode repair`, auto-runs inside `--mode verify` / `full` / `batch`):**
  - Strips leading/trailing junk & recovers shifted headers (up to `256 KB`).
  - **PDF:** Rebuilds broken/missing `xref` table, `trailer`, `startxref`, and `%%EOF` from intact `N G obj` offsets.
  - **ZIP / DOCX / XLSX / PPTX / APK:** Rebuilds missing Central Directory (`PK\x01\x02`) + EOCD (`PK\x05\x06`) from intact Local File Headers (`PK\x03\x04`) with CRC-32 verification; strict main-XML detection (`word/document.xml`, `xl/workbook.xml`, `ppt/presentation.xml`).
  - **PNG / JPEG / GIF / BMP / WebP / WAV / AVI / MP4:** PNG CRC-32 chunk walk + bifragment gap stitch + missing `IEND`; JPEG marker walk + missing `FF D9` EOI (Pillow `Image.open().verify()` when available); RIFF size fix; ISOBMFF box trimming.
  - **GZIP / BZ2 / XZ / SQLite / ELF:** Exact decompressor EOF trimming, SQLite header page-size slack trimming + read-only `PRAGMA quick_check(1)`, and strict ELF32/ELF64 header + section/program-header trimming.
- **Original-Name Restoration:**
  - Windows Recycle Bin `$I*` → `$R*` metadata pairing (exact original filename).
  - NTFS `$MFT` namespace priority **`Win32 (1) > Win32+DOS (3) > POSIX (0) > DOS (2)`** (prevents `OW510~1.PDF` / `PANCAR~1.JPG` DOS 8.3 truncation).
  - Embedded metadata title upgrade (PDF `/Title`, OOXML `<dc:title>`, HTML `<title>`, EML `Subject:`, Markdown H1, EXIF date) for generic `Carved` / `Recovered File` names.
- **NTFS Undelete & FS Inspector Root-Cause Fixes:**
  - Added Update Sequence Array (USA) sector fixup (`_apply_ntfs_fixup`), signed `vbr[13]` cluster sizing, sparse run preservation `(0, rlen)`, unnamed primary `$DATA` filtering (ignores ADS `:Zone.Identifier`), resident `$DATA` recovery, EFS skip, pure-Python LZNT1 decompression, live openable/repair/cross-type-salvage gating, and extensionless raw/git blob filtering (`include_noext=False` default).
  - Fixed `run_fs_inspect` blank-keyword scan bug (`keyword=""` now walks `1024`-byte `FILE` records cleanly).
  - Cross-type reused-cluster salvage places valid misnamed files into `Reused Cluster Salvaged/` with original stem + true extension instead of mislabeling overwritten data.

---

## What's New in v5.0 (100% Additive — All v1–v4 Features Preserved)

Four more zero-dependency embedded engines bring ForensicForge to **`23/23` embedded modules**, expose **all v3–v5 modes inside the hardened Web UI**, and compile cleanly with **zero Python 3.14 warnings**:

| Engine | CLI Mode / Web Button | Capability |
| :--- | :--- | :--- |
| **`forensic_v5_win_linux_artifacts`** | `--mode recycle`, `--mode linux-audit` | Windows Recycle Bin `$I` (v1/v2) metadata parser + Linux/macOS SSH `authorized_keys`, `cron`, `systemd`, `auth.log`, shell history & `LaunchAgents` `.plist` auditor |
| **`forensic_v5_doc_email_ransom`** | `--mode doc-triage`, `--mode email`, `--mode ransom` | Malicious PDF/OOXML macro & external template triage, `.eml` `SPF`/`DKIM`/`DMARC` + spoofing/attachment `SHA-256`, and ransomware note/extension/entropy blast-radius detector |
| **`forensic_v5_cloud_container`** | `--mode cloud-audit` | Cloud/container secret & `overlay2` auditor with **strict value redaction** (`<REDACTED sha256:...>`) |
| **`forensic_v5_case_report`** | `--mode dashboard` | Unified offline, XSS-escaped **`ForensicForge v5.0 Master Dashboard.html`** aggregating all 16 JSON reports |

---

## What's New in v4.0 (100% Additive — All v1–v3 Features Preserved)

Three more embedded engines bring ForensicForge to **`19/19` embedded modules** (`install.ps1` adds Windows DFIR tools + User `PATH`; `.github/workflows/ci.yml` runs a 3-OS matrix):

| Engine | CLI Mode / Flag | Capability |
| :--- | :--- | :--- |
| **`forensic_v4_crypto_and_pcap`** | `--mode keygen-ed25519`, `--mode seal-ed25519`, `--mode verify-ed25519`, `--mode pcap` | Publicly verifiable **Ed25519** Merkle-root custody signatures (`cryptography`) + pure-Python **`PCAP`/`PCAPNG`** DNS, HTTP, TLS `SNI` & cleartext auth extractor |
| **`forensic_v4_windows_and_usn`** | `--mode usn`, `--mode triage`, `--mode yara-gen`, `--mode john` | **`NTFS $UsnJrnl:$J`** v2/v3 parser, `UserAssist` ROT13, `Amcache`/`Shimcache` triage, **`KAPE`-style** targeted ZIP collector, **Auto-`YARA`** `.yar` rule generator, and **`WSL2 Kali John`** auto-bridge |
| **`forensic_v4_browser_wal`** | `--mode wal`, `--mode browser-audit` | **SQLite `-wal`** frame parser (uncommitted URLs/emails) + locked-safe Chromium `History` & high-risk extension permission auditor |

```powershell
# Windows automated DFIR tool installer (smartctl, photorec_win, fls, vol3, hashcat, winpmem, pyinstaller)
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

---

## What's New in v3.0 (100% Additive — All v2.0 Features Preserved)

Four new zero-dependency embedded engines brought ForensicForge to `16/16` in v3.0 (now `19/19` in v4.0) while keeping single-file standalone execution intact:

| Engine / Upgrade | CLI Mode / Flag | Capability |
| :--- | :--- | :--- |
| **Hardened Local Web UI** | `--mode web --web-root <dir>` | Per-launch CSPRNG `X-ForensicForge-Token`, `Host`/`Origin` validation (DNS-rebinding & CSRF defense), `64 KB` POST cap, `os.path.commonpath` traversal/prefix-confusion guard, security headers |
| **`forensic_checkpoint`** | `--mode carve --resume` | SQLite WAL checkpoint (`ForensicForge Checkpoint.sqlite3`) persisting completed 2 GB blocks & SHA-256 `seen_hashes` for zero-duplicate resume |
| **`forensic_intel_and_custody`** | `--mode sigma`, `--mode stix`, `--mode seal`, `--mode verify-seal` | Built-in + custom `.yml` Sigma rule engine with MITRE ATT&CK tags, deterministic UUIDv5 `STIX 2.1` + `case.json` export, and SHA-256 Merkle-root + optional HMAC-SHA256 Custody Seal |
| **`forensic_vdisk_and_fs`** | `--mode vdisk --device <img/vhdx>` | Pure-Python read-only `QCOW2` (sparse L1/L2 reader), `VMDK`, `VHDX` (active sequence + Region Table + Metadata + BAT), `AFF4`, `ext4` deleted Group-0 inodes (`dtime != 0`), and `Btrfs` superblock inspector |
| **`forensic_parallel_and_stitch`** | `--mode parallel-carve --workers N`, `--mode stitch` | Overlapping-chunk parallel carver (boundary-safe + SHA-256 dedup), IEEE CRC-32 `PNG` gap-skipping chunk stitcher, `PDF` `startxref`/`%%EOF` validator, and `JPEG` marker-walked `EOI` trimmer |

```bash
# Resume interrupted carve cleanly
python3 ForensicForge.py --device /dev/sdb --mode carve --resume --out ./CaseOut

# Sigma ATT&CK scan, STIX 2.1 bundle & HMAC-signed Merkle Custody Seal
python3 ForensicForge.py --mode sigma --out ./CaseOut --rules-dir ./sigma_rules
python3 ForensicForge.py --mode stix --out ./CaseOut
python3 ForensicForge.py --mode seal --out ./CaseOut --custody-key "YOUR_KEY"
python3 ForensicForge.py --mode verify-seal --out ./CaseOut --custody-key "YOUR_KEY"

# Virtual disk / modern FS inspection (QCOW2, VMDK, VHDX, AFF4, ext4, Btrfs)
python3 ForensicForge.py --mode vdisk --device ./kali.vhdx --out ./CaseOut

# Parallel overlapping carve & PNG bifragment gap stitch
python3 ForensicForge.py --mode parallel-carve --device ./disk.img --workers 6 --out ./CaseOut
python3 ForensicForge.py --mode stitch --device ./damaged.bin --out ./CaseOut
```

---

## Author

**Pratik Sanjay Khairnar** (`@pratikkhairnarsec`)  
Portfolio: [pratikkhairnarsec.web.app](https://pratikkhairnarsec.web.app/) · GitHub: [@pratik-khairnar-sec](https://github.com/pratik-khairnar-sec) · X: [@PratikSec](https://x.com/PratikSec)
