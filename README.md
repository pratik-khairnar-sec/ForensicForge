# ForensicForge v2.0

> **Single-File Digital Forensics, Memory Triage & Raw Data Recovery Suite**  
> **136 Binary Signatures · 12 Integrated DFIR Engines · Kali Linux, WSL2, Windows & macOS**

ForensicForge is a self-contained, single-file (`ForensicForge.py`) digital forensics and raw sector recovery suite engineered for incident responders, forensic analysts, and security researchers. It combines filesystem-level undelete (`NTFS $MFT`, `$I30` INDX slack, `exFAT`, `FAT32`), TRIM-aware raw carving with `SHA-256` deduplication, fake-capacity flash probing, `.evtx`/memory triage, and NIST SP 800-88 Rev. 1 media sanitization inside one portable tool.

---

## ForensicForge vs. Other DFIR & Recovery Tools

| Capability | **ForensicForge v2.0** | **PhotoRec / TestDisk** | **Autopsy / SleuthKit** | **Foremost / Scalpel** | **Bulk Extractor** |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Single-File Standalone (`1` `.py` file)** | **Yes** | No | No (Heavy JVM/GUI) | No | No |
| **Interactive `[Y/n]` Terminal Wizard + Live ETA** | **Yes (`0.5s` live)** | Basic Curses | GUI Only | CLI Only | CLI Only |
| **Cross-OS (Kali / WSL2 Bridge / Win / macOS)** | **Yes** | Yes | Windows / Linux | Linux Only | Linux / macOS |
| **WSL2 → Windows Raw USB/Disk Bridge (`\\.\F:`)** | **Yes (Single-Pass)** | No | No | No | No |
| **Fragmented NTFS `$MFT` + `$I30` INDX Slack** | **Yes** | Partial (TestDisk) | Yes (`fls`) | No | No |
| **TRIM Zero-Block Fast-Skip Carving** | **Yes** | No | No | No | No |
| **Inline `SHA-256` Deduplication During Carve** | **Yes** | Post-scan only | Post-ingest | No | Partial |
| **Magic-Byte Verification + Fragment Quarantine** | **Yes (`Corrupt Or Partial`)** | Partial | Via Modules | No | No |
| **Original Name & Metadata Title/EXIF Restore** | **Yes** | No (`f00123.ext`) | Yes (FS only) | No (`00001.ext`) | No |
| **Fake-Capacity / NAND Wrap-Around Probe** | **Yes (`--mode probe`)** | No | No | No | No |
| **Shannon Entropy + LUKS / BitLocker Detection** | **Yes** | No | Partial | No | Histogram only |
| **NIST SP 800-88 Rev. 1 Sanitize (`clear`/`purge`)** | **Yes (OS-Drive Guard)** | No | No | No | No |
| **Built-in `.DD` Imager + `SHA-256` Manifest + HTML** | **Yes** | No | Separate / Heavy | No | No |

---

## Architecture

```mermaid
flowchart LR
    A["Target Media: /dev/sdX · /dev/nvme* · \\\\.\\F: · PhysicalDriveN · .img/.dd · ADB/MTP"] --> B["1. Partition & FS Inspector (GPT/MBR · NTFS $MFT/$I30 · exFAT · FAT32 · ext4)"]
    B --> C["2. Deleted Record Undelete (Original Filenames & Timestamps)"]
    C --> D["3. Shannon Entropy & Encrypted Container Scan (LUKS / BitLocker)"]
    D --> E["4. TRIM-Skip Raw Carver (136 Signatures + SHA-256 Dedup + Metadata Rename)"]
    E --> F["5. DFIR Triage (SQLite Deleted Strings · EVTX · YARA · Volatility3 · IOCs)"]
    F --> G["6. Magic-Byte Integrity Check · MACB Timeline · HTML Report"]
```

---

## Key Features

- **100% Portable Single-File Core (`ForensicForge.py`):** All 12 internal DFIR engines (`deep_engines`, `live_os`, `extra_carvers`, `bridges`, `evidence`, `adv_dfir`, `integrations`, `container`, `mobile`, `turbo`, `redteam_leads`, `sanitizer`) are bundled into one standalone Python file with zero local sidecar dependencies.
- **Interactive Kali Terminal Wizard (`forensicforge`):**
  1. **Auto-Detects Real Drives:** Displays actual local/removable disks (`lsblk`, `/proc/partitions`, `diskutil`, or Windows/USB volumes in WSL2) + `[M]` to mount `.img`/`.dd`/`.raw`.
  2. **Auto-Detects `Downloads` Vault:** Defaults cleanly to your OS `Downloads/Recovered Forensics Output` folder.
  3. **One-by-One `[Y/n]` Module Selection:** Enables/disables each stage cleanly, then executes in a single pass with a real-time `0.5s` progress bar (`%`, `GB covered`, `MB/s`, `ETA`, `Files`).
- **Original Name & Metadata Restoration:**
  - `NTFS Undeleted` / `exFAT` / `FAT32` preserve original filesystem filenames and `mtime`.
  - Raw-carved files extract internal metadata (PDF `/Title`, Office `docProps/core.xml`, EXIF `DateTimeOriginal`) into clean, underscore-free filenames.
- **NIST SP 800-88 Rev. 1 Sanitization (`--mode sanitize`):** Supports `clear` and multi-pass `purge` with strict OS-drive protection and explicit `CONFIRM_SANITIZE` authorization.
- **Optional Desktop GUI (`--gui`) & Web Console (`--mode web`):** Full dark-mode desktop interface (`tkinter`) and local browser inspector.

---

## Quick Start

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
# Interactive terminal wizard
python ForensicForge.py

# Optional Desktop GUI
python ForensicForge.py --gui

# Direct CLI examples
python ForensicForge.py --mode drives
python ForensicForge.py --device \\.\F: --mode batch --batch-ops fs,undelete,carve,verify --start-gb 0 --end-gb 29
```

---

## CLI Modes & Verification

```bash
# Audit all 12 internal engines and external DFIR tools on PATH
forensicforge --mode audit

# Probe a USB/flash drive for fake capacity or NAND wrap-around
forensicforge --device /dev/sdb --mode probe --end-gb 32

# Run synthetic end-to-end verification (carving, $I30, EVTX, MACB, HTML, sanitizer)
python3 -c "import ForensicForge, forensic_integrations_and_tests as fit; fit.run_synthetic_self_test()"
```

---

## Author

**Pratik Sanjay Khairnar** (`@pratikkhairnarsec`)
