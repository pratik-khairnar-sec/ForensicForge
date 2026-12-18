![ForensicForge — Digital Forensics & Raw Data Recovery](assets/banner.png)

# ForensicForge v2.0

<p align="center">
  <img src="https://img.shields.io/badge/Version-v2.0-8b5cf6?style=for-the-badge" alt="Version">
  <img src="https://img.shields.io/badge/Author-Pratik_Khairnar-38bdf8?style=for-the-badge&logo=github" alt="Author">
  <img src="https://img.shields.io/badge/Signatures-136_Binary_%C2%B7_74_Leads-10b981?style=for-the-badge" alt="Signatures">
  <img src="https://img.shields.io/badge/Engines-12%2F12_Embedded-f59e0b?style=for-the-badge" alt="Engines">
  <img src="https://img.shields.io/badge/Platforms-Kali_%C2%B7_WSL2_%C2%B7_Windows_%C2%B7_macOS-0284c7?style=for-the-badge" alt="Platforms">
  <img src="https://img.shields.io/badge/Tests-Unit_%2B_E2E_Verified-22c55e?style=for-the-badge&logo=python&logoColor=white" alt="Tests">
</p>

<p align="center">
  <a href="#forensicforge-v20-vs-industry-dfir--recovery-tools">Comparison</a> ·
  <a href="#architecture--6-stage-pipeline">Architecture</a> ·
  <a href="#12-embedded-internal-engines">Engines</a> ·
  <a href="#installation--quick-start">Installation</a> ·
  <a href="#verification--automated-tests">Verification</a> ·
  <a href="CHANGELOG.md">Changelog</a>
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

## Author

**Pratik Sanjay Khairnar** (`@pratikkhairnarsec`)  
Portfolio: [pratikkhairnarsec.web.app](https://pratikkhairnarsec.web.app/) · GitHub: [@pratik-khairnar-sec](https://github.com/pratik-khairnar-sec) · X: [@PratikSec](https://x.com/PratikSec)
