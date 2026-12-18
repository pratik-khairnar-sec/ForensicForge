# ⚔️ ForensicForge

> **Enterprise Cross-Platform Digital Forensics, Memory Triage & Raw Data Recovery Suite (Windows & Kali Linux) — v1.0.0**

ForensicForge is a zero-dependency-core, Red Team-themed DFIR and raw sector recovery framework built for **incident responders, forensic investigators, and security researchers**. It supports Windows (`A:`–`Z:`, `\\.\PhysicalDriveN`, `MTP`/`ADB` mobile) and Kali Linux (`/dev/sd*`, `/dev/nvme*`, `/dev/mmcblk*`, `.dd`/`.img`/`.E01`).

---

## Architecture

```mermaid
flowchart LR
    A["Targets: Drives A-Z / PhysicalDriveN / /dev/sdX / .img / .dd / MTP / ADB"] --> B["1. FS & Partition Probe (GPT/MBR/NTFS/exFAT/FAT32/ext4/APFS)"]
    B --> C["2. Deleted-Entry Undelete (NTFS $MFT / exFAT / FAT32 + Orphan Subdirs)"]
    C --> D["3. Entropy & Crypto Scan (Shannon >7.98 / LUKS / BitLocker)"]
    D --> E["4. Single-Pass 30+ Format SHA-256 Deduplicated Carver + Metadata/mtime"]
    E --> F["5. DFIR Triage (SQLite, YARA, Volatility3, Malware, EXIF/Stego, IOCs)"]
    F --> G["6. Verify, Manifest CSV, MACB SuperTimeline & Red Team HTML Report"]
```

---

## Key Capabilities

- **Dual Red Team Interfaces:**
  - **Desktop GUI (`tkinter`):** One-click drive/image/mobile selector, `[Y/N]` stage toggles, live type counters, and auto-UAC elevation.
  - **Web Dashboard (`--mode web` on `http://127.0.0.1:8787`):** Live progress bar, custom `.yar` folder & `VT_API_KEY` inputs, inline image preview, and `xxd`-style Hex+ASCII viewer.
- **30+ SHA-256 Deduplicated Carvers (`--mode carve` / `--mode full`):**
  - **Archives & Containers:** POSIX `ustar` tar trees, `.zip`, `.docx`, `.pptx`, `.xlsx`, `.apk`, `.7z`, `.rar`, `.gz`, `.bz2`, `.xz`
  - **Media & Images:** EXIF-safe `.jpg`, `.png`, `.gif`, `.webp`, `.psd`, `.mp4`/`.mov` (ISOBMFF), `.mkv`/`.webm`, `.avi`, `.wav`, `.mp3`, `.flac`, `.ogg`
  - **Documents & Databases:** `.pdf` (last `%%EOF` + `/Root` check), `.sqlite`, `.rtf`, `.eml`, `.json`, `.xml`
  - **Forensic & Code:** `.exe`/`.dll` (PE COFF), `.elf`, `.evtx`, `.pcap`, `.reg`, `.lnk`, `.pf` (Prefetch), plus headerless `.py`/`.js`/`.sql`/`.csv`/`.md`
- **Original Filename & Timestamp Restoration (`os.utime`):** Restores tar `mtime`, filesystem names, EXIF `DateTimeOriginal`, PDF `/Title` & `/CreationDate`, and Office `docProps/core.xml` titles.
- **Mobile & Enterprise Bridges:** Android (`MTP`/`ADB`) & iPhone (`MTP`) extraction, iOS `Manifest.db` path restorer, `.apk` permission auditor, bit-for-bit `.dd` imager with `.sha256`, Volatility 3, SleuthKit (`fls`), and `$UsnJrnl` parser.

---

## Quick Start

### Windows (Run as Administrator for raw disk access)
```powershell
# Desktop Red Team UI
.\Launch_Forensic_GUI.bat

# Red Team Web Dashboard (http://127.0.0.1:8787)
.\Launch_Forensic_Web_UI.bat

# CLI Examples
python "Universal Forensic Recovery Suite.py" --mode drives
python "Universal Forensic Recovery Suite.py" --mode full --device \\.\F: --out C:\Forensics_Out
```

### Kali Linux
```bash
chmod +x install_kali.sh && ./install_kali.sh
sudo python3 "Universal Forensic Recovery Suite.py" --mode web
```

---

## Verification & Self-Test

```bash
python forensic_integrations_and_tests.py
```
Runs an automated synthetic `.img` end-to-end test verifying carving, integrity validation, `Forensic_Evidence_Manifest.csv`, `Forensic_MACB_SuperTimeline.csv`, and `Forensic_Executive_Report.html`.
