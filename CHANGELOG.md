# Changelog

## Unreleased

- Keep the earliest unread position when a scan stops after a read error. Retry outstanding ranges from interrupted v5.1.6 checkpoints and report premature end of input on regular images.
- Record additional raw carving locations by digest while keeping one saved file and the primary CSV position.
- Forward the requested carve resume and full scan scope options through the WSL bridge. Match the local container version to the source.
- Test recovery after interruption, repeated file locations, web repair with a preserved original, bridge arguments and the Dockerfile label.

## [5.1.6] - 2026-12-25
### Fixed (Evidence Integrity, Reliability & CI Hardening — All P0/P1 Findings from `docs/VALIDATION.md`)
- **Collision-Safe Disk Imaging & Whole-Source Coverage (`forensic_enterprise_bridges`):** `acquire_forensic_dd_image()` now reserves unique `.dd` filenames (`_1`, `_2`, ...) via `O_EXCL`, writes to `.part` until finalize so cancelling a second acquisition can never truncate an earlier image, and reports `source_size_bytes`, `range_status` (`RANGE_COMPLETED` vs `COMPLETED`), `whole_source_covered`, `range_coverage_pct`, and honest `source_completeness` (`COMPLETE` vs `PARTIAL`).
- **Exact Resume After Read Errors (`run_carve` + `forensic_checkpoint`):** Read errors (`OSError` / `MemoryError`) now persist `failed_ranges`, mark the block incomplete at the first failed offset (`status='completed_with_errors'`), never skip failed blocks on resume, and clear resolved failed ranges once retried cleanly. Fixed checkpoint `seen_hashes` hex-to-bytes restore.
- **True Pre-Repair SHA-256 & `repair_applied` Flag (`save_dedup` + PDF Carver):** Computes `original_sha256` before inline auto-repair, writes distinct `original_sha256` vs `sha256`, preserves `repair_applied=True` across missing-`%%EOF` PDF carves, and passes explicit `meta_root=out_dir` across all 14 carver paths.
- **JSONL ↔ CSV Manifest Synchronization (`forensic_evidence_analyzer` + `_infer_vault_root`):** Fixed nested-vs-single-level vault-root inference (so `Repaired Openable/` metadata lands inside `out_dir`, not one folder above) and normalized path separators in `generate_evidence_manifest()`.
- **Complete `image-only` Scope Isolation (`run_full_scan`):** Gated `fad.collect_persistence_and_secrets()` behind `eff_scope == "live-triage"` so host `~/.ssh`, `/etc/crontab`, and `/var/log/auth.log` are never touched during image/volume analysis.
- **Web UI `Auto-Repair + Names` Button Fix:** Split `verify` (`read_only=True`) from `repair` (`read_only=False, preserve_originals=True`) inside `build_web_server()`.
- **Collision-Safe Evidence Archives (`create_evidence_archive_zip`):** Allocates unique `_1`, `_2`, ... archive + manifest paths instead of overwriting an existing `.zip`.
- **Centralized Version Management:** Added `APP_VERSION = "5.1.6"` and aligned `WEB_HTML`, banner, TUI, and Help manual labels.
- **3-OS CI Matrix + Automated GHCR Publishing:** Upgraded `.github/workflows/ci.yml` to `ubuntu`/`windows`/`macos` × (`minimal` + `full` with `cryptography`) and added `.github/workflows/publish-ghcr.yml` for automated `ghcr.io/pratik-khairnar-sec/forensicforge` container releases. Expanded `test_recovery.py` to **`79`** regression tests.

## [5.1.5] - 2026-12-25
### Added & Changed (Secure Erase & Format — NIST SP 800-88 Rev. 1)
- **Unrecoverable Multi-Pass Sanitization (`forensic_sanitizer`):** Renamed `HARD RESET / FACTORY WIPE` → **`SECURE ERASE & FORMAT (NIST SP 800-88 Rev. 1)`** across TUI, GUI Tab 3, CLI, and Help manual.
- **DoD 5220.22-M (`--wipe-method dod3`):** Fixed 4-stage `0x00 → 0xFF → CSPRNG → final 0x00` overwrite (plus `clear` and `purge` finishing with a verified zero-fill pass).
- **Multi-Point Anti-Recovery Read-Back Verification:** Checks `0%`, `25%`, `50%`, `75%`, and `100%` (including backup NTFS/GPT tail sectors) for **both** `all_zero` bytes AND **zero residual signatures** (`NTFS`, `EXFAT`, `FAT32`, `%PDF-`, `PNG`, `JPEG`, `PK\x03\x04`, `SQLite`, `RAR`, `7z`).
- **Windows Volume Lock & Exact Device Sizing:** Uses `IOCTL_DISK_GET_LENGTH_INFO` / `BLKGETSIZE64` for exact sector-aligned raw sizing, `FSCTL_LOCK_VOLUME` + `FSCTL_DISMOUNT_VOLUME` on Windows mounted volumes, short-write-safe `_write_all()`, and live Linux `/proc/mounts` root-device blocking.
- **Optional Post-Erase Clean Format & Certificate:** Added `--post-format {none,exfat,ntfs,fat32}` + `--volume-label` (executed **only after** verified overwrite) and `Sanitization Certificate YYYYMMDD HHMMSS.json` export, plus honest SSD/NVMe wear-leveling guidance (`NVMe Format --ses=1` / `ATA Secure Erase`).
- **Confirmation Token Upgrade:** TUI/GUI require **`CONFIRM_ERASE`** (CLI/API remain backwards compatible with legacy `CONFIRM_SANITIZE`). Updated GUI Tab 4 stale label `12/12` → `24/24`. Expanded to **`43` CLI modes** and **`71/71`** local tests.
- **Built-In Evidence Archive Packaging (`--mode archive`):** Added `create_evidence_archive_zip()` (CLI `--mode archive`, `--archive-name`, `--delete-source`, post-run TUI prompt & GUI Tab 2 button) producing a CRC-32 verified ZIP64 archive + `SHA-256`/`SHA-1`/`MD5` `.txt` manifest, with guarded `--delete-source` (runs only after `testzip()` passes, 0 skips, manifest written, never deletes roots/home/`Downloads`).

## [5.1.4] - 2026-12-25
### Added
- **Separate In-Depth Help & Manual Box (`[ H] [DOC]`):** Added standalone purple `HELP & IN-DEPTH GUIDE (SEPARATE MODE)` box + interactive `_show_help_guide()` covering 7 deep sections (Quick Start & Workflows, Output Folders & Reports, 8-Status Taxonomy & SSD TRIM, Inline Auto-Repair & Original Names, All 24 Engines & CLI Cheatsheet, Evidence Integrity/Scope/Imaging, and Hard Reset Safety & Troubleshooting) with `[1-7]` topic jump and `[A]` show-all mode (**`68/68`** local tests).

## [5.1.3] - 2026-12-25
### Changed
- **Separate Red Box for Hard Reset / Factory Wipe:** Split `[ W] [RST]` out of `STEP 1`'s blue drive-selection box into its own standalone red `HARD RESET / FACTORY WIPE (SEPARATE MODE)` box with dedicated `_run_hard_reset_wizard()` workflow (zero overlap with Recovery Steps 1–3).
- **Windows Privilege Hint Fix:** Windows banner now displays `(Run as Admin for raw \\.\)` instead of `(sudo for raw /dev/sdX)`.

## [5.1.2] - 2026-12-25
### Changed
- **Hard Reset / Wipe Menu Moved Exclusively to `STEP 1`:** Added `[ W] [RST] Hard Reset / Wipe Drive (NIST SP 800-88 clear/purge · OS-drive protected)` directly inside `STEP 1 :: SELECT TARGET DRIVE OR MEDIA` (with `C:` block, `(no/clear/purge) [no]`, passes, and `CONFIRM_SANITIZE` guard) and removed all wipe logic from `STEP 3`. Added regression test `test_hard_reset_option_only_in_step1_tui` (**`67/67`** local tests).

## [5.1.1] - 2026-12-25
### Added (Evidence Integrity, Inline Repair & Performance Hardening)
- **Inline Extraction-Time Auto-Repair:** Wired `forensic_v5_repair_and_names` directly into `save_dedup()` (all 15+ carvers, tar, extra carvers, headerless carvers), `undelete_exfat_entries()`, and `undelete_fat32_entries()`. Missing-`%%EOF` PDF carve candidates now pass directly to `repair_pdf()`.
- **Evidence-Preserving Read-Only `--mode verify` & Parallel `--mode repair`:**
  - `--mode verify` is now strictly read-only (zero file moves, renames, or mutations; outputs `ForensicForge Verification Report.json`).
  - `--mode repair` defaults to `preserve_originals=True`, runs across CPU cores with `ThreadPoolExecutor`, supports `--dry-run` and optional `--quarantine`, and logs dual `original_sha256` + `repaired_sha256` in `Repair History.json`.
- **Honest 8-Status Taxonomy:** Unsupported extensions return `UNVERIFIED` instead of `True, "unchecked_ext"`. Every artifact receives `VERIFIED`, `REPAIRED`, `PARTIAL`, `CORRUPTED`, `UNVERIFIED`, `TYPE_MISMATCH`, `READ_ERROR`, or `EMPTY`.
- **Structured Artifact Metadata Manifest:** Writes `ForensicForge Artifact Metadata.jsonl` at extraction time (`artifact_id`, `source_image`, `source_offset`, `recovery_method`, `validation_status`, `sha256`); `generate_evidence_manifest()` reads it instead of broken filename regex `r"_(\d+)\."`.
- **Host vs. Image Scope Separation (`--scope`):** Added `--scope {auto, image-only, volume-only, physical-disk, live-triage, case-review}`. Default image/volume runs never execute host live triage or VSS/browser collection.
- **Bad-Sector `.dd` Imager + Read-Back SHA-256:** Progressive retry (`4 MB → 64 KB → 4 KB → sector_size`), `*.badsectors.json`, `*.report.json` with UTC start/end timestamps, independent read-back SHA-256 verification, and `COMPLETED` / `COMPLETED_WITH_ERRORS` / `CANCELLED_PARTIAL` status.
- **JSON & Text Trailing-Null Auto-Repair:** Added `json.JSONDecoder().raw_decode()` trimming and trailing null stripping for HTML/XML/TXT/MD/PY/JS/CSS/CSV.
### Fixed
- **Checkpoint/Resume Accuracy:** Job-scoped `seen_hashes` (`WHERE job_key=?`), `source_identity` mismatch rejection, `incomplete_blocks` exact byte-offset tracking, `conn.close()` on mismatch error, and guard preventing `mark_block_done()` when interrupted by `stop_ev`.
- **NTFS Undelete & Carve Speed:** Enforced `fixup_ok`, restored `$STANDARD_INFORMATION` `mtime`/`atime` timestamps, removed catastrophic `(?:\x00|^)` backtracking in `run_carve()` `#13`/`#15`, replaced 8-byte Python loop in `parse_ntfs_usnjrnl_records()` with C-level `buf.find()`, and added zero-block skipping in `turbo_scan_and_hunt()`.
- **E2E Self-Test & Polish:** Replaced dummy PNG bytes with a real CRC-32 `1×1` PNG and excluded `Corrupt Or Partial` / `Quarantine`. Cleaned opening module docstring, `WEB_HTML` `v5.1.1` labels, README (`24` engines, live `1–5 GB` benchmarks, honest Ubuntu CI note), and expanded `test_recovery.py` to **`66`** tests (`66/66` local Win/Kali).

## [5.1.0] - 2026-12-25
### Added (Engine #24 — 100% Additive, Zero v1–v5 Features Removed)
- **Auto-Repair, Real-Open Validator & Original-Name Engine (`forensic_v5_repair_and_names`, `--mode repair`):**
  - 25+ format real-open structural validation (optional Pillow `Image.open().verify()`, SQLite `PRAGMA quick_check(1)`, ZIP CRC-32 + strict OOXML XML checks, PDF `startxref`/`xref`/`%%EOF`, GZIP/BZ2/XZ EOF, strict ELF32/ELF64 section/program-header bounds, PE/COFF, MPEG-TS).
  - Binary auto-repair: leading/trailing junk stripping, PDF `xref` + `trailer` + `startxref` + `%%EOF` rebuilder, ZIP/OOXML Central Directory + EOCD rebuilder, PNG CRC-32 bifragment gap stitcher + missing `IEND` restore, JPEG marker walk + missing `FF D9` EOI restore, GZIP/BZ2/XZ stream trim, SQLite slack trim, GIF/RIFF/MP4/ELF repair.
  - Original-name restoration: Windows Recycle Bin `$I*` → `$R*` pairing, NTFS Win32 long-name priority over DOS 8.3 (`~1`), and embedded metadata title upgrade for generic carved names.
  - Cross-type reused-cluster salvage (`Reused Cluster Salvaged/`), clean collision-safe quarantine (`Corrupt Or Partial/`), and `ForensicForge Repair Report.json`.
  - Wired into `run_verify`, `full`, `batch`, CLI `--mode repair`, Web UI (`Auto-Repair + Names`), and `audit` (**`24/24`**).
### Fixed
- **NTFS Undelete (`run_ntfs_undelete`):** Added USA sector fixup, signed `vbr[13]` cluster sizing, sparse run `(0, rlen)` preservation, ADS (`:Zone.Identifier`) exclusion, Win32 filename priority, resident `$DATA` recovery, EFS skip, pure-Python LZNT1 decompression, live openable/repair/salvage gating, and default skipping of extensionless hash blobs (unless real binary magic is present).
- **FS Inspector (`run_fs_inspect`):** Fixed `keyword=""` matching every byte offset; now walks `1024`-byte `FILE` records with USA fixup, Win32 names, and ADS exclusion.
- **Strict OOXML & ELF Checks:** `_detect_ooxml_ext()` now requires exact `word/document.xml` / `xl/workbook.xml` / `ppt/presentation.xml`; `_parse_valid_elf_size()` rejects fake headers and trims trailing slack.
- **Tests:** Expanded `test_recovery.py` from `41` → **`57`** passing unit tests on Windows 11 and WSL2 Kali Linux.

## [5.0.2] - 2026-12-25
### Fixed
- **WSL → Windows Bridge `--wipe-method no` Error:** `_wsl_bridge_if_needed()` now forwards `--wipe-method`, `--wipe-passes`, and `--confirm-wipe` only when `wipe_method` is `clear`/`purge` AND `sanitize` is actually requested. CLI `--wipe-method` also accepts `no` as its safe default (`choices=["no", "clear", "purge"]`, `default="no"`).
- **Updated Banner & Live Engine Count:** `print_cli_banner()` and TUI header now display `ForensicForge v5.0` and live loaded count (`23/23 Engines Ready`) instead of stale `v2.0` / `12/12`.
- **Regression Test:** Added `test_wsl_bridge_omits_wipe_method_when_no` (**`41/41`** tests passing).

## [5.0.1] - 2026-12-25
### Changed (Safer Recovery Defaults — Zero Features Removed)
- **Removed Destructive Wipe Step from Startup Wizard:** Normal `forensicforge` TUI now shows `[1/9]`–`[9/9]` read-only/recovery modules only (no wipe/sanitize prompt at startup). Sanitization remains available via explicit `--mode sanitize` or GUI Tab 3.
- **Safe `no` Default on Wipe Method Prompt:** Any interactive wipe-method prompt now offers `(no/clear/purge) [no]` and cancels immediately on Enter or `no`.
- **Blank Default FS/`$MFT` Keyword Filter:** Removed hardcoded `"Cybersecurity"` default from TUI, CLI (`--keyword`), GUI, Web UI, `run_full_scan`, and `run_scan_all_external` (blank = scan all files).

## [5.0.0] - 2026-12-25
### Added (100% Additive — Zero v1–v4 Features Removed)
- **Windows Recycle Bin (`$I`) & Linux/macOS DFIR Triage (`forensic_v5_win_linux_artifacts`):**
  - `--mode recycle`: Parses Win7/8 v1 (`544 B`) & Win10/11 v2 (`$I*`) metadata (original path, byte size, UTC deletion time).
  - `--mode linux-audit`: Scans SSH `authorized_keys`, `cron`, suspicious `systemd` services, `auth.log`/`secure` SSH login events, `.bash_history`/`.zsh_history`, and macOS `LaunchAgents`/`LaunchDaemons` `.plist` files.
- **Malicious Document, Email & Ransomware Triage (`forensic_v5_doc_email_ransom`):**
  - `--mode doc-triage`: PDF (`/JavaScript`, `/JS`, `/OpenAction`, `/AA`, `/Launch`, `/EmbeddedFile`, `/XFA`, `/URI`) & OOXML Office (`vbaProject.bin`, external template injection `TargetMode="External"`, embedded OLE, `DDEAUTO`) risk scorer.
  - `--mode email`: `.eml` parser (`From`/`Reply-To` spoofing mismatch, relay hop chain, `SPF`/`DKIM`/`DMARC` verdicts, URLs, attachment `SHA-256`).
  - `--mode ransom`: Ransom note filename detection, known ransomware extension bursts (`.lockbit`, `.akira`, `.alphv`, `.blackcat`, etc.), and Shannon entropy spikes.
- **Cloud & Container Secret Auditor (`forensic_v5_cloud_container`, `--mode cloud-audit`):** Detects exposed AWS/GitHub/private-key/kubeconfig/DB secrets and container `overlay2` markers with **strict value redaction** (`<REDACTED sha256:... len:...>`).
- **Unified Offline Master Dashboard (`forensic_v5_case_report`, `--mode dashboard`):** Aggregates all 16 JSON report artifacts into one XSS-escaped, zero-CDN HTML case dashboard (`ForensicForge v5.0 Master Dashboard.html`).
- **Full Web UI v5 Control Bar & TCP RST Fix:** Exposed all v3–v5 modes as authenticated buttons in `--mode web` (`X-ForensicForge-Token` + `Host`/`Origin` + `safe_resolve_under_root` preserved); added POST body drain + `Connection: close` + `Content-Length` to prevent Windows TCP RST (`WinError 10053`) on rejected `403`/`413` responses.
- **Zero-Warning Polish:** Fixed the 2 Python 3.14 regex escape `SyntaxWarning`s in `forensic_mobile_connector` (zero behavior change). Expanded `test_recovery.py` from `30` → **`39`** automated tests.

## [4.0.0] - 2026-12-25
### Added (100% Additive — Zero v1–v3 Features Removed)
- **Ed25519 Asymmetric Custody Seal (`forensic_v4_crypto_and_pcap`):** `--mode keygen-ed25519`, `--mode seal-ed25519 --ed25519-priv`, and `--mode verify-ed25519 --ed25519-pub` using optional `cryptography` (signs SHA-256 Merkle root for third-party verifiable custody).
- **Offline `PCAP` / `PCAPNG` Protocol Extractor (`--mode pcap`):** Pure-Python Ethernet/IPv4/TCP/UDP parser extracting DNS queries, HTTP hosts/URIs, TLS ClientHello `SNI`, and cleartext `HTTP Basic` / `FTP` / `SMTP` auth leads.
- **Windows Execution Artifacts, `NTFS $UsnJrnl`, `KAPE` Triage, Auto-`YARA` & `WSL2 John` Bridge (`forensic_v4_windows_and_usn`):**
  - `--mode usn`: `NTFS $UsnJrnl:$J` v2/v3 parser with `FILETIME` → UTC & reason bitmask decoding, plus `UserAssist` ROT13 decoder and `Amcache`/`Shimcache` UTF-16LE exe/SHA-1 extractor.
  - `--mode triage`: Targeted ZIP collector (`Prefetch`, `EVTX`, `.ssh`, `PSReadLine`) with `triage_manifest.json` SHA-256 inventory.
  - `--mode yara-gen`: Distinctive high-entropy string + header hex `.yar` auto-rule generator.
  - `--mode john`: Auto-routes to native `john` or WSL2 Kali `john` with `/mnt/<drive>/` translation.
- **SQLite `-wal` Frame Parser & Browser Auditor (`forensic_v4_browser_wal`):** `--mode wal` extracts uncommitted URLs/emails directly from WAL frames; `--mode browser-audit` safely copies locked Chromium `History` DBs and flags high-risk extension permissions (`<all_urls>`, `cookies`, `webRequestBlocking`, `debugger`, `proxy`, etc.).
- **Windows Installer (`install.ps1`), Dual-Layer `--mode audit` & 3-OS CI Matrix:** `install.ps1` installs `volatility3`, `pyinstaller`, `Pillow`, `smartmontools 7.5`, `TestDisk/PhotoRec 7.3`, `sleuthkit 4.15.0`, `hashcat 8.1.0`, and `go-winpmem`, wiring User `PATH`. `--mode audit` now reports `19/19` embedded engines, Windows `PATH` tools, and WSL2 Kali tools. `.github/workflows/ci.yml` upgraded to `ubuntu-latest` / `windows-latest` / `macos-latest` matrix.
- **Verification Suite (`test_recovery.py`):** Expanded from `24` → **`30`** automated tests (all v1–v3 tests intact).

## [3.0.0] - 2026-12-25
### Added (100% Additive — Zero v2.0 Features Removed)
- **Web UI P0 Security Hardening (`--mode web`, `--web-root`):** Per-launch CSPRNG `X-ForensicForge-Token` auth, exact `Host` & `Origin` validation (DNS rebinding & CSRF defense), `64 KB` POST payload cap, `os.path.realpath` + `os.path.commonpath` traversal/prefix-confusion guard (`safe_resolve_under_root`), and security headers (`nosniff`, `DENY`, `no-referrer`, `no-store`).
- **SQLite WAL Checkpoint & Resume (`forensic_checkpoint`, `--resume`):** Persists completed 2 GB blocks and SHA-256 `seen_hashes` in `ForensicForge Checkpoint.sqlite3` so interrupted multi-hundred-GB carves resume cleanly without duplicating files.
- **Sigma Rule Engine, STIX 2.1 & Merkle Custody Seal (`forensic_intel_and_custody`):** Built-in MITRE ATT&CK rules (`.evtx`, CSV, JSON, text) + custom `.yml`/`.yaml` loader (`--mode sigma --rules-dir`), deterministic UUIDv5 `STIX 2.1` + `case.json` export (`--mode stix`), and SHA-256 Merkle-root + optional HMAC-SHA256 tamper-evident Chain-of-Custody seal & verifier (`--mode seal`, `--mode verify-seal --custody-key`).
- **Virtual Disk & Modern FS Inspector (`forensic_vdisk_and_fs`, `--mode vdisk`):** Pure-Python read-only parsers for `QCOW2` (with sparse L1/L2 logical reads), `VMDK` (`KDMV` sparse + descriptor), `VHDX` (active sequence header + Region Table + Metadata + BAT allocation map), `AFF4` ZIP container inventory, `ext4` superblock + deleted Group-0 inode (`dtime != 0`) triage, and `Btrfs` superblock (`_BHRfS_M` at `0x10040`).
- **Parallel Overlapping Carver & Bifragment Gap Stitcher (`forensic_parallel_and_stitch`):** Multi-worker overlapping-chunk carver (`--mode parallel-carve --workers N`, SHA-256 dedup, boundary-safe), IEEE CRC-32 `PNG` chunk walker & gap-skipping `IDAT` stitcher (`--mode stitch`), `PDF` `startxref`/`%%EOF` validator, and `JPEG` marker-walked `EOI` trimmer.
- **Expanded Verification Suite (`test_recovery.py`):** Expanded from `5` to **`24`** automated tests covering Web UI HTTP security, checkpoint persistence, Sigma/STIX/Merkle tamper detection, synthetic `QCOW2`/`VMDK`/`VHDX`/`AFF4`/`ext4`/`Btrfs` images, parallel carving, PNG gap stitching, and `16/16` embedded engines (`0` resource warnings).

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
