# Changelog

## [1.0.0] - 2026-12-18
### Added
- **Cross-Platform Red Team UI:** Desktop (`tkinter`) and Web Dashboard (`--mode web` at `http://127.0.0.1:8787`) with `[Y/N]` pipeline toggles, live `MB/s` + `ETA` telemetry, and inline image/`xxd` hex previewer.
- **Multi-Source Discovery:** Windows `A:`–`Z:` volumes, raw `\\.\PhysicalDriveN`, Kali Linux `/dev/sd*`/`nvme*`/`mmcblk*`, `.img`/`.dd`/`.raw`/`.E01` images, plus Android (`MTP` + `ADB`) and iPhone (`MTP`) devices.
- **30+ SHA-256 Deduplicated Carvers:** POSIX `ustar` tar trees, EXIF-safe `.jpg`, `.png`, `.gif`, `.mp4`/`.mov`, `.mkv`/`.webm`, `.wav`/`.avi`/`.webp`, `.mp3`, `.flac`, `.ogg`, `.psd`, `.7z`, `.rar`, `.bz2`, `.xz`, `.gz`, `.sqlite`, `.pdf`, `.docx`/`.pptx`/`.xlsx`/`.apk`/`.zip`, `.exe`/`.dll`, `.elf`, `.evtx`, `.pcap`, `.reg`, `.lnk`, `.eml`, `.json`, `.xml`, `.rtf`, `.pf`, and headerless `.py`/`.js`/`.sql`/`.csv`/`.md`.
- **Filesystem & Cross-Format Undelete:** `NTFS $MFT`, `exFAT` (`0x05`), `FAT32` (`0xE5`), plus orphan subdirectory cluster carvers and ZIP fragment stitcher.
- **DFIR & Threat Intel:** `MACB` Super-Timeline CSV, SHA-256/MD5 Chain-of-Custody Manifest, PE/ELF packing & API triage, EXIF/stego check, SQLite browser timeline, YARA/VT/John integrations, Volatility 3 & SleuthKit bridges, and Red Team HTML Executive Report.
- **Automated Verification:** Synthetic `.img` end-to-end self-test (`forensic_integrations_and_tests.py`).
