# ForensicForge v2.0

<p align="center">
  <img src="https://img.shields.io/badge/Version-v2.0-8b5cf6?style=for-the-badge" alt="Version">
  <img src="https://img.shields.io/badge/Author-Pratik_Khairnar-38bdf8?style=for-the-badge&logo=github" alt="Author">
  <img src="https://img.shields.io/badge/Signatures-136_Binary_%C2%B7_74_Leads-10b981?style=for-the-badge" alt="Signatures">
  <img src="https://img.shields.io/badge/Engines-12%2F12_Embedded-f59e0b?style=for-the-badge" alt="Engines">
  <img src="https://img.shields.io/badge/Platforms-Kali_%C2%B7_WSL2_%C2%B7_Windows_%C2%B7_macOS-0284c7?style=for-the-badge" alt="Platforms">
  <img src="https://img.shields.io/badge/Architecture-Single--File_Standalone-6366f1?style=for-the-badge&logo=python&logoColor=white" alt="Architecture">
</p>

<p align="center">
  <a href="https://pratikkhairnarsec.web.app/"><img src="https://img.shields.io/badge/Portfolio-pratikkhairnarsec-38bdf8?style=for-the-badge" alt="Portfolio"></a>
  <a href="https://x.com/PratikSec"><img src="https://img.shields.io/badge/X-@PratikSec-000000?style=for-the-badge&logo=x" alt="X"></a>
  <a href="https://discord.com/users/1531910259080167494"><img src="https://img.shields.io/badge/Discord-pratik.khairnar.sec-5865F2?style=for-the-badge&logo=discord&logoColor=white" alt="Discord"></a>
</p>

> **Single-File Digital Forensics, Memory Triage & Raw Data Recovery Suite**  
> Zero sidecar dependencies · Real-time `0.5s` terminal telemetry · Original filename & metadata restoration · NIST SP 800-88 Rev. 1 sanitization

---

## Executive Summary

**ForensicForge v2.0** is a self-contained, single-file (`ForensicForge.py`) digital forensics and raw sector recovery workstation engineered by **[Pratik Khairnar (@pratikkhairnarsec)](https://github.com/pratik-khairnar-sec)** for incident responders, forensic investigators, and security engineers.

Rather than scattering logic across dozens of fragile scripts or heavy JVM GUIs, ForensicForge embeds **all 12 DFIR, carving, triage, and sanitization engines** inside one portable Python file. It bridges filesystem-aware undelete (`NTFS $MFT`, `$I30` INDX slack, `exFAT`, `FAT32`), TRIM-aware raw carving with inline `SHA-256` deduplication, NAND wrap-around fake-capacity detection, `.evtx`/memory/SQLite artifact extraction, and NIST SP 800-88 Rev. 1 media sanitization behind an interactive `[Y/n]` Kali terminal wizard, a direct CLI, an optional desktop GUI (`--gui`), and a local web inspector (`--mode web`).

---

## ForensicForge v2.0 vs. Industry DFIR & Recovery Tools

| Capability | **ForensicForge v2.0** | **PhotoRec / TestDisk** | **Autopsy / SleuthKit** | **Foremost / Scalpel** | **Bulk Extractor** |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Single-File Standalone (`1` `.py` file)** | **Yes** | No | No (Heavy JVM/GUI) | No | No |
| **Interactive `[Y/n]` Terminal Wizard + Live ETA** | **Yes (`0.5s` live)** | Basic Curses | GUI Only | CLI Only | CLI Only |
| **Cross-OS (Kali / WSL2 Bridge / Win / macOS)** | **Yes** | Yes | Windows / Linux | Linux Only | Linux / macOS |
| **WSL2 → Windows Single-Pass Raw Bridge (`\\.\F:`)** | **Yes** | No | No | No | No |
| **Fragmented NTFS `$MFT` + `$I30` INDX Slack** | **Yes** | Partial (TestDisk) | Yes (`fls`) | No | No |
| **TRIM Zero-Block Fast-Skip Carving** | **Yes** | No | No | No | No |
| **Inline `SHA-256` Deduplication During Carve** | **Yes** | Post-scan only | Post-ingest | No | Partial |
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
    A["Target Media: /dev/sdX · /dev/nvme* · \\\\.\\F: · PhysicalDriveN · .img/.dd · ADB/MTP"] --> B["1. Partition & FS Inspector (GPT/MBR · NTFS $MFT/$I30 · exFAT · FAT32 · ext4)"]
    B --> C["2. Deleted Record Undelete (Original Filenames & Timestamps)"]
    C --> D["3. Shannon Entropy & Encrypted Container Scan (LUKS / BitLocker)"]
    D --> E["4. TRIM-Skip Raw Carver (136 Signatures + SHA-256 Dedup + Metadata Rename)"]
    E --> F["5. DFIR Triage (SQLite Deleted Strings · EVTX · YARA · Volatility3 · IOCs)"]
    F --> G["6. Magic-Byte Integrity Check · MACB Timeline · HTML Report"]
```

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

## Core Technical Capabilities

- **Interactive Kali Terminal Wizard (`forensicforge`):**
  - **Real Drive Auto-Detection:** Displays only real local/removable media (`lsblk` + `/proc/partitions` on Linux, `diskutil` on macOS, `Get-Volume` + unformatted `PhysicalDrive*` in WSL2, `A:`–`Z:` + `Get-Disk` on Windows) plus `[M]` for `.img`/`.dd`/`.raw` and `[R]` to refresh.
  - **Auto-Detected `Downloads` Output Vault:** Automatically resolves your OS `Downloads/Recovered Forensics Output` directory across Kali, WSL2, Windows, and macOS.
  - **One-by-One `[Y/n]` Pipeline Builder:** Prompts cleanly through all 10 modules, wraps your execution plan cleanly, and runs everything in a **single pass** with a real-time `0.5s` progress bar (`%`, `GB covered`, `MB/s`, `ETA`, `Files`).
- **Original Filename & Metadata Restoration:**
  - Filesystem undelete (`NTFS Undeleted` / `exFAT` / `FAT32`) restores **real original filenames** and `os.utime` timestamps.
  - Raw sector carving extracts internal metadata (PDF `/Title` + `/CreationDate`, Office `docProps/core.xml`, EXIF `DateTimeOriginal`) into clean, underscore-free Title-Case filenames.
- **Fake-Capacity Flash & NAND Wrap-Around Probe (`--mode probe`):**
  - Samples 4 MB windows across every GB boundary, hashes sector blocks, detects identical wrap-around regions (`[DUP of X GB]`), and separates real NAND capacity from spoofed firmware.
- **NIST SP 800-88 Rev. 1 Sanitization (`--mode sanitize`):**
  - Supports `clear` (zero-fill) and `purge` (multi-pass cryptographic/random + zero overwrite) with mandatory `CONFIRM_SANITIZE` token and automatic blocking of active OS drives (`C:`, `/`, boot disks).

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

### Windows (Run as Administrator for raw physical disks)
```powershell
git clone https://github.com/pratik-khairnar-sec/ForensicForge.git
cd ForensicForge

# Interactive terminal wizard
python ForensicForge.py

# Optional Desktop GUI
python ForensicForge.py --gui
```

---

## CLI Reference & Output Structure

### Direct CLI Examples
```bash
# List all detected drives & raw devices
forensicforge --mode drives

# Audit all 12 internal engines & external DFIR tools on PATH
forensicforge --mode audit

# Probe USB/SD card for fake capacity or NAND wrap-around
forensicforge --device /dev/sdb --mode probe --end-gb 32

# Single-pass batch pipeline (works natively or via WSL2 -> Windows raw bridge)
forensicforge --device F: --mode batch --batch-ops fs,undelete,carve,verify --start-gb 0 --end-gb 29

# Acquire bit-for-bit .dd image with SHA-256 verification
forensicforge --device /dev/sdb --mode image --end-gb 32

# NIST SP 800-88 Rev. 1 sanitization (removable media only)
forensicforge --device /dev/sdb --mode sanitize --wipe-method purge --wipe-passes 1 --confirm-wipe CONFIRM_SANITIZE
```

### Clean Output Vault Structure (Zero Underscores)
```text
Downloads/Recovered Forensics Output/
├── NTFS Undeleted/                 # Original filenames & timestamps preserved
├── Carved Files/
│   ├── Images/                     # EXIF-safe .jpg, .png, .gif, .webp
│   ├── Documents/                  # .pdf, .docx, .pptx, .xlsx (metadata-titled)
│   ├── Archives/                   # .zip, .7z, .rar, .gz, .apk
│   ├── Media/                      # .mp4, .mov, .mkv, .wav, .mp3
│   └── Databases Code Keys/        # .sqlite, .py, .html, .pem, .exe
├── Corrupt Or Partial/             # Quarantined truncated/invalid files
└── Forensic Recovery Report.txt    # Counts, elapsed time & IOC summary
```

---

## Automated Verification

```bash
python3 -c "import ForensicForge, forensic_integrations_and_tests as fit; fit.run_synthetic_self_test()"
```

Builds a synthetic raw disk image containing valid `.png`, `.pdf`, `.docx`, `.json`, `.txt`, `$I30` INDX slack, and `.evtx` Event Log records, runs the full carve + integrity verification + MACB SuperTimeline + HTML Report + sanitizer self-check, and asserts `FULL E2E SELF-TEST PASSED!`.

---

## Author

**Pratik Sanjay Khairnar** (`@pratikkhairnarsec`)  
Portfolio: [pratikkhairnarsec.web.app](https://pratikkhairnarsec.web.app/) · GitHub: [@pratik-khairnar-sec](https://github.com/pratik-khairnar-sec) · X: [@PratikSec](https://x.com/PratikSec)
