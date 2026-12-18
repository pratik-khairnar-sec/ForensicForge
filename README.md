# Red Team Universal Forensic Recovery & DFIR Suite

Cross-platform (**Windows** & **Kali Linux**) Digital Forensics, Incident Response (DFIR), Memory Triage, and Raw Data Recovery Suite with a Red Team Crimson/Obsidian Desktop GUI, Web Dashboard, and CLI.

## Architecture & Modules

| Module | Purpose |
|---|---|
| `Universal Forensic Recovery Suite.py` | Core Desktop (`tkinter`), Web UI (`--mode web` on `127.0.0.1:8787`), CLI (`--mode full`, `scan-all`, `probe`, `fs`, `carve`, `verify`, `mem`, `organize`, `image`, `drives`), Y/N toggles, 15+ core SHA-256 deduplicated carvers, metadata/timestamp restoration (`os.utime`). |
| `forensic_deep_engines.py` | `exFAT`/`FAT32` deleted-entry undelete, Shannon entropy & `LUKS`/`BitLocker` detection, SQLite browser history timeline, HTML Executive Report (`Forensic_Executive_Report.html`). |
| `forensic_extra_carvers.py` | Extended carvers: `.pcap`, `.bz2`, `.xz`, `.mkv`/`.webm`, `.reg` hives, `.lnk`, `.eml`, `.json`, `.xml`, `.rtf`, `.mp3`, `.flac`, `.ogg`, `.psd`, `.pf` (Windows Prefetch). |
| `forensic_container_extractor.py` | Headerless `.py`/`.js`/`.sql`/`.csv`/`.md` sector carver, nested Office/EML attachment unpacker, SQLite freeblock string extractor, Orphan `exFAT`/`FAT32`/`NTFS` cross-format directory carvers, ZIP fragment stitcher. |
| `forensic_live_os.py` | Live OS/Process/Network/USB/Volume Shadow Copy triage + YARA-style secret/keyword scanner (`PEM`, `AWS`, `GitHub`, `JWT`). |
| `forensic_enterprise_bridges.py` | Bit-for-bit `.dd` imager with `.sha256`, multiprocessing parallel carver, Volatility 3 RAM bridge, NTFS `$UsnJrnl` (`USN_RECORD_V2`) parser, `.E01` (`pyewf`), SleuthKit (`fls`) bridge. |
| `forensic_evidence_analyzer.py` | SHA-256/MD5 chain-of-custody manifest (`Forensic_Evidence_Manifest.csv`), PE/ELF packing & API triage, EXIF/stego trailing-byte analyzer, WinPmem/LiME RAM dumper wrapper, retroactive metadata renamer & folder deduplicator. |
| `forensic_advanced_dfir.py` | GPT/MBR/ext4/APFS/SMART inspection, persistence & SSH/AWS/Kube secret collector, WhatsApp/Cookies/Bookmarks parser, Crypto/PCAP HTTP extractor, `MACB` Super-Timeline CSV. |
| `forensic_mobile_connector.py` | Android (`MTP` + `ADB`) & iPhone (`MTP`) auto-detection/extraction, iOS `Manifest.db` path restorer, Android `.apk` high-risk permission auditor. |
| `forensic_integrations_and_tests.py` | Custom `.yar` rule loader, optional VirusTotal v3 enrichment (`VT_API_KEY`), encrypted archive flagger, and automated synthetic `.img` end-to-end self-test. |

## Quick Start

### Windows (Run as Administrator for raw disk access)
```powershell
# Desktop Red Team UI
.\Launch_Forensic_GUI.bat

# Red Team Web Dashboard (http://127.0.0.1:8787)
.\Launch_Forensic_Web_UI.bat

# Automated Synthetic .img Self-Test
python forensic_integrations_and_tests.py
```

### Kali Linux
```bash
sudo python3 "Universal Forensic Recovery Suite.py" --mode drives
sudo python3 "Universal Forensic Recovery Suite.py" --mode web
```
