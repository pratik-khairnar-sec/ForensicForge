# Changelog

## [2.0.0] - 2026-12-18
### Added & Changed
- **Single-File Standalone Architecture:** Consolidated all 12 internal DFIR, carving, triage, and sanitization engines into one self-contained `ForensicForge.py`.
- **Interactive Kali Terminal Wizard:** Aesthetic rounded-box `[Y/n]` step-by-step wizard with real-time `0.5s` progress bar (`%`, `GB covered`, `MB/s`, `ETA`, `Files`) and zero raw dict clutter.
- **Universal Device & OS Support:** Native Kali/Linux (`lsblk` + `/proc/partitions`), WSL2-to-Windows single-pass raw bridge (`\\.\F:`, `PhysicalDriveN`), Windows, macOS (`diskutil`), `.img`/`.dd`/`.raw`, and `ADB`/`MTP`.
- **Auto-Detected Downloads Vault & Clean Output:** Defaults to OS `Downloads/Recovered Forensics Output`, preserves original filesystem filenames, restores PDF/Office/EXIF metadata titles, and uses clean Title-Case folders with zero underscores.
- **Advanced DFIR & Wipe Engines:** Fragmented NTFS `$MFT` run-following, `$I30` INDX slack parser, `.evtx` Security Event extractor, TRIM zero-block fast-skip carving, and NIST SP 800-88 Rev. 1 `clear`/`purge` sanitization with OS-drive protection.
- **Clean Kali Installer (`install.sh`):** Installs `sleuthkit`, `smartmontools`, `adb`, `testdisk` (`photorec`), and configures `/usr/local/bin/forensicforge`.

## [1.0.0] - 2026-12-18
### Added
- **Desktop & Web Interfaces:** `tkinter` Desktop GUI (`--gui`) and local Web Console (`--mode web` on `http://127.0.0.1:8787`) with `[Y/N]` pipeline toggles, `MB/s` + `ETA` telemetry, and inline image/hex previewer.
- **30+ SHA-256 Deduplicated Carvers:** POSIX `ustar` tar trees, EXIF-safe `.jpg`, `.png`, `.gif`, `.mp4`/`.mov`, `.mkv`/`.webm`, `.wav`/`.avi`/`.webp`, `.mp3`, `.flac`, `.ogg`, `.psd`, `.7z`, `.rar`, `.bz2`, `.xz`, `.gz`, `.sqlite`, `.pdf`, `.docx`/`.pptx`/`.xlsx`/`.apk`/`.zip`, `.exe`/`.dll`, `.elf`, `.evtx`, `.pcap`, `.reg`, `.lnk`, `.eml`, `.json`, `.xml`, `.rtf`, `.pf`, and headerless `.py`/`.js`/`.sql`/`.csv`/`.md`.
- **Filesystem & Cross-Format Undelete:** `NTFS $MFT`, `exFAT` (`0x05`), `FAT32` (`0xE5`), plus orphan subdirectory cluster carvers and ZIP fragment stitcher.
- **DFIR & Threat Intel:** `MACB` Super-Timeline CSV, SHA-256/MD5 Chain-of-Custody Manifest, PE/ELF packing triage, EXIF/stego check, SQLite browser timeline, YARA/VT/John integrations, Volatility 3 & SleuthKit bridges, and HTML Executive Report.
