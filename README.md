![ForensicForge — Digital Forensics & Raw Data Recovery](assets/banner.png)

# ForensicForge v5.1.1

<p align="center">
  <img src="https://img.shields.io/badge/Version-v5.1.1-8b5cf6?style=for-the-badge" alt="Version">
  <img src="https://img.shields.io/badge/Author-Pratik_Khairnar-38bdf8?style=for-the-badge&logo=github" alt="Author">
  <img src="https://img.shields.io/badge/Signatures-136_Binary_%C2%B7_74_Leads-10b981?style=for-the-badge" alt="Signatures">
  <img src="https://img.shields.io/badge/Engines-24%2F24_Embedded-f59e0b?style=for-the-badge" alt="Engines">
  <img src="https://img.shields.io/badge/Platforms-Kali_%C2%B7_WSL2_%C2%B7_Windows_%C2%B7_macOS-0284c7?style=for-the-badge" alt="Platforms">
  <img src="https://img.shields.io/badge/Tests-66_Local_%C2%B7_CI_Verified-22c55e?style=for-the-badge&logo=python&logoColor=white" alt="Tests">
  <img src="https://img.shields.io/badge/License-MIT-64748b?style=for-the-badge" alt="MIT License">
</p>

<p align="center">
  <a href="https://github.com/pratik-khairnar-sec/ForensicForge/actions/workflows/ci.yml"><img src="https://github.com/pratik-khairnar-sec/ForensicForge/actions/workflows/ci.yml/badge.svg" alt="CI Status"></a>
  <a href="https://github.com/pratik-khairnar-sec/ForensicForge/releases/latest"><img src="https://img.shields.io/github/v/release/pratik-khairnar-sec/ForensicForge?color=8b5cf6" alt="Latest Release"></a>
</p>

<p align="center">
  <a href="#whats-new-in-v511--evidence-integrity-inline-repair--speed">v5.1.1</a> ·
  <a href="#all-24-embedded-engines---mode-audit">24 Engines</a> ·
  <a href="#live-15-gb-benchmark-results-measured">Benchmarks</a> ·
  <a href="#forensicforge-v511-vs-industry-dfir--recovery-tools">Comparison</a> ·
  <a href="#installation--quick-start">Quick Start</a> ·
  <a href="#known-limitations--v520-roadmap">Roadmap</a> ·
  <a href="CHANGELOG.md">Changelog</a> ·
  <a href="SECURITY.md">Security</a>
</p>

> **Single-File Digital Forensics, Inline Auto-Repair, Memory Triage & Raw Data Recovery Suite**  
> **24 embedded engines** · **Zero mandatory sidecar dependencies** · **Evidence-preserving read-only `--mode verify`** · **Parallel multi-core `--mode repair`** · **NIST SP 800-88 Rev. 1 sanitization**

---

## Executive Summary

**ForensicForge v5.1.1** is a self-contained, single-file (`ForensicForge.py`) digital forensics, incident triage, and raw sector recovery suite engineered by **[Pratik Khairnar (@pratikkhairnarsec)](https://github.com/pratik-khairnar-sec)**.

It unifies filesystem-aware undelete (`NTFS $MFT` with USA fixup, sparse runs, Win32 priority, resident `$DATA`, LZNT1 & Recycle Bin `$I*` pairing; plus `exFAT`, `FAT32`, `ext4`, `Btrfs`), TRIM-aware raw carving with **inline binary auto-repair at extraction time**, job-isolated exact byte-offset checkpoint/resume, bad-sector-aware `.dd` imaging with **independent read-back SHA-256 verification**, strict **host-vs-image scope separation** (`--scope`), structured JSONL artifact metadata manifests, `Sigma` / `STIX 2.1` / Merkle-HMAC / `Ed25519` chain-of-custody sealing, and an offline XSS-escaped HTML Master Dashboard — accessible via interactive `[Y/n]` terminal wizard, direct CLI, desktop GUI (`--gui`), and token-authenticated local web UI (`--mode web`).

> **Forensic Integrity Rule:** Preserve the source media. Run `--mode verify` first (strictly read-only — zero moves, renames, or mutations). Use `--mode repair --dry-run` to preview repairs; by default `--mode repair` leaves original recovered files untouched and records both `original_sha256` and `repaired_sha256` in `Repair History.json`. Sanitization (`--mode sanitize`) overwrites data permanently and is never included in the default startup wizard.

---

## What's New in v5.1.1 — Evidence Integrity, Inline Repair & Speed

All 7 static-review findings resolved alongside live `1–5 GB` performance hardening:

| Area | Fix Shipped in v5.1.1 |
| :--- | :--- |
| **Inline Extraction-Time Repair** | `save_dedup()` (covering all 15+ carvers, tar, extra carvers, headerless carvers), `undelete_exfat_entries()`, `undelete_fat32_entries()`, and `run_ntfs_undelete()` now validate, auto-repair, and restore metadata/original names **at write time** — plus PDF carver routes missing-`%%EOF` candidates straight to `repair_pdf()`. |
| **Evidence-Preserving Verify & Repair** | `--mode verify` is now **strictly read-only** (writes `ForensicForge Verification Report.json` only; zero file moves/renames). `--mode repair` defaults to `preserve_originals=True`, runs across CPU cores with `ThreadPoolExecutor`, supports `--dry-run` and optional `--quarantine`, and writes `Repair History.json` with independent `original_sha256` and `repaired_sha256`. |
| **Honest 8-Status Taxonomy** | Eliminated false `"unchecked_ext" -> True` success. Every file receives an exact status: `VERIFIED`, `REPAIRED`, `PARTIAL`, `CORRUPTED`, `UNVERIFIED`, `TYPE_MISMATCH`, `READ_ERROR`, or `EMPTY`. Unsupported extensions are reported strictly as `UNVERIFIED`. |
| **Exact Resume & Job Isolation** | `CheckpointStore` now scopes `seen_hashes` per `job_key`, stores `source_identity` (`size:header_sha256`) to reject mismatched images, tracks `incomplete_blocks` with exact byte offsets, and `run_carve()` never calls `mark_block_done()` when interrupted by `stop_ev`. |
| **Bad-Sector `.dd` Imaging + Read-Back** | `acquire_forensic_dd_image()` retries progressively (`4 MB → 64 KB → 4 KB → sector_size`), logs `*.badsectors.json` + `*.report.json` with UTC start/end timestamps and zero-filled bytes, performs **independent read-back SHA-256 verification**, and reports `COMPLETED`, `COMPLETED_WITH_ERRORS`, or `CANCELLED_PARTIAL`. |
| **Structured Artifact Metadata Manifest** | Replaced broken filename regex (`_(\d+)\.`) with real `ForensicForge Artifact Metadata.jsonl` recorded at extraction time (`artifact_id`, `source_image`, `source_offset`, `original_name`, `recovered_name`, `recovery_method`, `validation_status`, `repair_applied`, `sha256`). Collision suffixes (`_1`) and years (`Invoice_2025.pdf`) are never mistaken for disk offsets. |
| **Host vs. Image Scope Separation** | Added `--scope {auto, image-only, volume-only, physical-disk, live-triage, case-review}`. Default image/volume runs never execute host `collect_live_system_triage()` or `extract_windows_vss_browser_reg()`. |
| **NTFS, Speed & E2E Fixes** | Enforced `fixup_ok` in `run_ntfs_undelete()`, restored `$STANDARD_INFORMATION` `mtime`/`atime` timestamps, eliminated catastrophic regex backtracking in `run_carve()` (`#13`/`#15`), switched `parse_ntfs_usnjrnl_records()` to C-level `buf.find()`, added zero-block skipping to `turbo_scan_and_hunt()`, and fixed the synthetic E2E test to exclude `Corrupt Or Partial` / `Quarantine` using a real CRC-32 `1×1` PNG fixture. |

---

## Live 1–5 GB Benchmark Results (Measured)

Measured directly on **Windows 11 (`Python 3.14.7`)** against live `\\.\J:` (`476 GB` NTFS SSD, `5.23 GB` `$MFT` with `5,357,568` records) and a clean `2,667`-file binary vault carved from `1 -> 5 GB` (`Images` + `Documents` + `Archives` + inline `Repaired Openable`):

| Mode / Test | Target | Time | Result |
| :--- | :--- | ---: | :--- |
| `--mode audit` | Host + WSL2 Kali | `0.79s` | **`24/24`** embedded · **`9/10`** Windows `PATH` · **`8/9`** WSL2 Kali |
| `--mode fs` (blank keyword) | `\\.\J:` NTFS `$MFT` | `0.54s` | `40` clean `1024 B` records, Win32 names, USA fixup |
| `--mode fs --keyword pdf` | `\\.\J:` NTFS `$MFT` | `0.51s` | Instant UTF-16LE match (`WASC WAF Evaluation Criteria.pdf`, etc.) |
| `--mode probe --end-gb 5` | `\\.\J:` (`0–5 GB`) | `0.53s` | Hash wrap-around + magic histogram (`png`, `jpg`, `mkv`, `mp4`, `elf`) |
| `--mode entropy --end-gb 5` | `\\.\J:` (`0–5 GB`) | `0.47s` | Shannon entropy zones, `LUKS=[]`, `BitLocker=[]` |
| `--mode mem` (`1–5 GB`) | `\\.\J:` (`4 GB` slice) | `13.32s` | **`565`** unique email IOC artifacts extracted |
| `--mode carve` (`1–5 GB`) | `\\.\J:` (`4 GB` slice) | *(see note)* | **`13,018`** carved + **`959`** inline-repaired `.png` + `313 KB` JSONL metadata |
| `--mode verify` (read-only) | `2,667`-file binary vault | `6.99s` | **`1,705 / 1,705` (`100%`) `VERIFIED`** · `0` corrupted · `0` mutated |
| `--mode repair --dry-run` | `2,667`-file binary vault | `2.40s` | **`1,705 / 1,705` `VERIFIED`** · `0` disk writes |
| `--mode repair` (`Workers=4`) | `2,667`-file binary vault | `2.51s` | **`1,705 / 1,705` `VERIFIED`** · originals preserved + `Repair History.json` |
| `--mode sigma` | `2,667`-file vault | `4.02s` | **`15`** ATT&CK alerts across `126,636` lines (`8` rules) |
| `--mode stix` | `2,667`-file vault | `0.55s` | `STIX 2.1` bundle + `case.json` generated |
| `--mode doc-triage` | `75` PDF/Office docs | `0.74s` | **`5`** high/critical risk docs flagged |
| `--mode ransom` | `2,667`-file vault | `0.58s` | `35` high-entropy indicators flagged |
| `--mode cloud-audit` | `2,667`-file vault | `0.49s` | Redacted secret scanner (`0` findings in binary vault) |
| `--mode seal` | `2,676` files | `15.48s` | Merkle root + `HMAC-SHA256` custody seal created |
| `--mode verify-seal` | `2,676` files | `1.03s` | **`VALID`** (`missing=0`, `modified=0`, `extra=0`, `hmac_ok=True`) |
| `--mode dashboard` | `6/16` JSON reports | `0.46s` | Offline XSS-escaped `ForensicForge v5.1 Master Dashboard.html` |
| `--mode sanitize --wipe-method no` | `\\.\J:` | `0.43s` | Safe cancellation verified (zero writes) |
| Real Vault `--mode repair` | `Downloads` (`29,189` old files) | `6m43s` | **`4,998`** `VERIFIED`, **`2/2`** (`100%`) `REPAIRED`, **`55/55`** (`100%`) salvaged, `24,134` quarantined |

> **Benchmark Note:** On Windows 11 with Real-Time Protection enabled, carving security-research drives that contain Exploit-DB `.md`/`.html`/`.py` PoCs triggers Windows Defender `Errno 22` locks/scans on extracted text exploits (slowing `carve` on `10,463` text files). On clean binary media or Linux/Kali, raw carving avoids Defender lock contention. On `\\.\J:` (`1–5 GB`), `--mode turbo` timed out at `180s` prior to the v5.1.1 zero-block skip patch (single-pass compiled regex optimization for the 74-lead loop is planned for `v5.2.0`).

---

## ForensicForge v5.1.1 vs. Industry DFIR & Recovery Tools

| Capability | **ForensicForge v5.1.1** | **PhotoRec / TestDisk** | **Autopsy / SleuthKit** | **Foremost / Scalpel** | **Bulk Extractor** |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Single-File Standalone (`ForensicForge.py`)** | **Yes (`24` engines)** | No | No (Heavy JVM/GUI) | No | No |
| **Interactive `[Y/n]` Wizard + CLI + GUI + Web UI** | **Yes (`0.5s` ETA)** | Basic Curses | GUI Only | CLI Only | CLI Only |
| **WSL2 → Windows Single-Pass Raw Bridge (`\\.\F:`)** | **Yes** | No | No | No | No |
| **Inline Auto-Repair (PDF xref / ZIP CD / PNG / JPEG / GZ / SQLite / ELF)** | **Yes** | No | No | No | No |
| **Read-Only Verify + Original-Hash Preservation** | **Yes (`--mode verify`)** | N/A | Partial | No | No |
| **Original Names (Win32 MFT + Recycle `$I*` + Metadata)** | **Yes** | No (`f00123.ext`) | Yes (FS only) | No (`00001.ext`) | No |
| **TRIM Zero-Block Skip + Exact Checkpoint/Resume** | **Yes** | Partial | No | No | No |
| **Structured JSONL Metadata Manifest + Merkle / Ed25519 Seal** | **Yes** | No | Case DB | No | No |
| **Bad-Sector `.dd` Imager + Read-Back SHA-256** | **Yes** | No | Via Guymager/FTK | No | No |
| **Sigma / STIX 2.1 / PCAP / USN / WAL / Ransom / Cloud** | **Yes** | No | Plugins | No | Partial |
| **Host-vs-Image Scope Isolation (`--scope`)** | **Yes** | Yes | Yes | Yes | Yes |
| **NIST SP 800-88 Rev. 1 Sanitize (OS-Drive Guard)** | **Yes** | No | No | No | No |

---

## Architecture & 6-Stage Pipeline

```mermaid
flowchart LR
    A["Targets: /dev/sdX · /dev/nvme* · \\\\.\\F: · .img/.dd/.vhdx · ADB/MTP"] --> B["1. Scope Gate & FS Inspector (GPT/MBR · NTFS $MFT/$I30 · exFAT · FAT32 · ext4/Btrfs)"]
    B --> C["2. Undelete + Inline Repair (USA Fixup · Win32 Names · Recycle $I* · Resident $DATA)"]
    C --> D["3. Shannon Entropy & Encrypted Volume Scan (LUKS / BitLocker)"]
    D --> E["4. TRIM-Skip Carver (136 Sigs · Inline Auto-Repair · JSONL Source Offsets · SHA-256 Dedup)"]
    E --> F["5. DFIR Triage (Sigma · STIX · PCAP · USN · WAL · Doc/Email/Ransom · Cloud Redacted)"]
    F --> G["6. Read-Only Verify (8-Status) · Parallel Repair · Merkle/Ed25519 Seal · HTML Dashboard"]
```

<p align="center">
  <img src="assets/poster.png" alt="ForensicForge Architecture & Capabilities Poster" width="100%">
</p>

### All 24 Embedded Engines (`--mode audit`)

| # | Engine Module | Responsibility |
| :-: | :--- | :--- |
| 1 | `forensic_signature_db` | 136 binary magic-byte signatures & 35 core credential/IOC lead regexes |
| 2 | `forensic_redteam_leads` | 74 categorized cloud/AI/SaaS/DB/offensive credential leads (`JSON` + `MD`) |
| 3 | `forensic_deep_engines` | `exFAT`/`FAT32` undelete (with inline repair), entropy/LUKS/BitLocker, browser SQLite & HTML Executive Report |
| 4 | `forensic_live_os` | Explicit `live-triage` OS/VSS/browser/registry collection & YARA-style pattern scan |
| 5 | `forensic_extra_carvers` | Extended carvers (`.pcap`, `.bz2`, `.xz`, `.reg`, `.lnk`, `.mkv`/`.webm`, `.eml`, `.json`, `.xml`, `.webp`, `.vcf`, `ext4` journal) |
| 6 | `forensic_enterprise_bridges` | Bad-sector `.dd` imager + read-back SHA-256, Volatility 3, SleuthKit (`fls`) / PhotoRec bridges |
| 7 | `forensic_evidence_analyzer` | JSONL-backed `SHA-256`/`MD5` manifest CSV, PE/ELF triage, EXIF/stego, metadata rename & dedup |
| 8 | `forensic_advanced_dfir` | GPT/MBR/SMART, `$I30` INDX slack, fast `$UsnJrnl` (`buf.find()`), `.evtx`, `.lnk`/Prefetch, MACB timeline |
| 9 | `forensic_container_extractor` | Headerless code/CSV/MD carving, orphan exFAT/FAT32/NTFS recovery, nested unpacking, ZIP stitch |
| 10 | `forensic_mobile_connector` | Android (`ADB`/`MTP`) & iOS backup `Manifest.db`, `.apk` DEX intel, SQLite WAL/freelist, thumbdata |
| 11 | `forensic_turbo_scanner` | Single-pass compiled C-regex 136-signature + 74-lead scanner (with zero-block fast skip) |
| 12 | `forensic_sanitizer` | NIST SP 800-88 Rev. 1 `clear`/`purge` sanitization with OS-drive safety blocks |
| 13 | `forensic_integrations_and_tests` | YARA runner, locked archive flagger & synthetic E2E self-test (quarantine-excluded, CRC-32 PNG) |
| 14 | `forensic_checkpoint` | SQLite WAL checkpoint/resume (per-job `seen_hashes`, `incomplete_blocks`, `source_identity`, `failed_ranges`) |
| 15 | `forensic_intel_and_custody` | Built-in + custom YAML Sigma ATT&CK scanner, `STIX 2.1` bundle & Merkle/HMAC Custody Seal |
| 16 | `forensic_vdisk_and_fs` | Read-only `QCOW2`, `VMDK`, `VHDX`, `AFF4`, `ext4` deleted inodes & `Btrfs` superblock inspector |
| 17 | `forensic_parallel_and_stitch` | Overlapping-chunk parallel carver, PNG CRC-32 bifragment gap stitcher, PDF/JPEG validators |
| 18 | `forensic_v4_crypto_and_pcap` | `Ed25519` Merkle custody signatures (`cryptography` optional) & pure-Python `PCAP`/`PCAPNG` extractor |
| 19 | `forensic_v4_windows_and_usn` | `NTFS $UsnJrnl:$J` v2/v3, `UserAssist` ROT13, `Amcache`/`Shimcache`, KAPE-style triage ZIP, Auto-YARA, WSL2 John |
| 20 | `forensic_v4_browser_wal` | SQLite `-wal` frame parser & Chromium `History` / risky extension auditor |
| 21 | `forensic_v5_win_linux_artifacts` | Windows Recycle Bin `$I` (v1/v2) metadata parser & Linux/macOS SSH/cron/systemd/auth/LaunchAgents audit |
| 22 | `forensic_v5_doc_email_ransom` | Malicious PDF/OOXML macro triage, `.eml` `SPF`/`DKIM`/`DMARC` spoofing & ransomware entropy detector |
| 23 | `forensic_v5_cloud_container` | Cloud/container secret & `overlay2` auditor with strict `<REDACTED sha256:...>` output |
| 24 | `forensic_v5_case_report` | Unified offline XSS-escaped HTML Master Dashboard (`ForensicForge v5.1 Master Dashboard.html`) |
| *+1* | `forensic_v5_repair_and_names` | **Engine #24 (v5.1.1):** 25+ format real-open validator (8-status taxonomy), parallel binary auto-repair (`PDF`/`ZIP`/`OOXML`/`PNG`/`JPEG`/`GZ`/`BZ2`/`XZ`/`SQLite`/`ELF`/`GIF`/`RIFF`/`MP4`/`JSON`), Recycle `$I*` + Win32 MFT original names, `read_only` verify & `Repair History.json` |

*(Count note: `forensic_signature_db` & `forensic_redteam_leads` are bundled vault specs; `audit` reports **24/24** runtime engines.)*

---

## Installation & Quick Start

### Kali Linux / Debian / Ubuntu / WSL2
```bash
git clone https://github.com/pratik-khairnar-sec/ForensicForge.git
cd ForensicForge
chmod +x install.sh && ./install.sh
forensicforge          # Interactive wizard (no wipe prompt at startup)
sudo forensicforge     # Raw Linux block devices (/dev/sdX, /dev/nvmeXnY)
```

### Windows (Python 3.10+ · Portable `ForensicForge.exe` on [Releases](https://github.com/pratik-khairnar-sec/ForensicForge/releases/latest))
```powershell
git clone https://github.com/pratik-khairnar-sec/ForensicForge.git
cd ForensicForge
powershell -ExecutionPolicy Bypass -File .\install.ps1   # Optional external DFIR tools + PATH
python ForensicForge.py                                  # Interactive wizard
python ForensicForge.py --gui                            # Desktop GUI
python ForensicForge.py --mode web --web-root .\CaseOut  # Token-authenticated local Web UI
```

---

## CLI Reference & Output Vault Structure

```bash
# Audit all 24 embedded engines & external DFIR tools (Windows + WSL2 Kali)
python3 ForensicForge.py --mode audit

# Strictly read-only 8-status verification (zero moves, renames, or edits)
python3 ForensicForge.py --mode verify --out ./CaseOut

# Preview auto-repair without modifying disk, then run parallel preserve-originals repair
python3 ForensicForge.py --mode repair --dry-run --out ./CaseOut
python3 ForensicForge.py --mode repair --out ./CaseOut            # Keeps originals untouched + Repair History.json
python3 ForensicForge.py --mode repair --quarantine --out ./CaseOut # Moves unrecoverable files to Corrupt Or Partial/

# Scope-isolated full pipeline (never mixes host live triage into disk images)
python3 ForensicForge.py --device ./disk.img --mode full --scope image-only --out ./CaseOut

# Exact byte-offset resumable carve with inline repair
python3 ForensicForge.py --device /dev/sdb --mode carve --resume --start-gb 0 --end-gb 32 --out ./CaseOut

# Bad-sector-aware .dd image with independent read-back SHA-256 verification
python3 ForensicForge.py --device /dev/sdb --mode image --end-gb 32 --out ./CaseOut

# Sigma ATT&CK, STIX 2.1, Custody Seal & Unified HTML Dashboard
python3 ForensicForge.py --mode sigma --out ./CaseOut
python3 ForensicForge.py --mode stix --out ./CaseOut
python3 ForensicForge.py --mode seal --out ./CaseOut --custody-key "YOUR_SECRET"
python3 ForensicForge.py --mode verify-seal --out ./CaseOut --custody-key "YOUR_SECRET"
python3 ForensicForge.py --mode dashboard --out ./CaseOut
```

```text
Downloads/Recovered Forensics Output/
├── NTFS Undeleted/                           # Verified deleted files (Win32 + Recycle $I* original names)
├── Carved Files/                             # Images · Documents · Archives · Media · Databases Code Keys
├── Repaired Openable/                        # Inline/parallel auto-repaired openable files (original names)
├── Reused Cluster Salvaged/                  # Cross-type reused-cluster valid files (original stem + true ext)
├── Corrupt Or Partial/                       # Quarantined unrecoverable files (when --quarantine is used)
├── ForensicForge Artifact Metadata.jsonl     # Structured per-artifact source_offset, method, status & SHA-256
├── Forensic_Evidence_Manifest.csv            # Inventory & hashes backed by JSONL metadata
├── ForensicForge Verification Report.json    # Read-only 8-status verification summary & hashes
├── ForensicForge Repair Report.json          # Parallel repair summary & per-file status
├── Repair History.json                       # Action log with independent original_sha256 & repaired_sha256
└── ForensicForge v5.1 Master Dashboard.html  # Offline XSS-escaped case dashboard
```

---

## Verification & CI Status

```bash
python -m unittest -v test_recovery.py
python ForensicForge.py --mode audit
python -c "import ForensicForge as ff; ff.fit.run_synthetic_self_test()"
```

- **Local Test Suite:** **`66 / 66`** passing on **Windows 11 (`Python 3.14.7`)** and **WSL2 Kali Linux (`Python 3.13`)**, including collision preservation, USA fixup, sparse runs, Win32-over-DOS priority, ADS exclusion, inline `save_dedup()` repair, read-only `--mode verify`, `UNVERIFIED` status integrity, job-isolated checkpoint/resume, source identity mismatch guard, `.dd` read-back verification + cancel status, JSONL manifest offsets, `--scope` host isolation, `--dry-run`, and `Repair History.json` dual hashes.
- **Synthetic E2E Self-Test:** Passes with a real CRC-32 `1×1` PNG fixture, excluding `Corrupt Or Partial` / `Quarantine`.
- **GitHub Actions CI (`.github/workflows/ci.yml`):** Currently runs on **Ubuntu (`Python 3.12`)** with minimal dependencies (`cryptography` optional, so `test_ed25519_keygen_seal_verify_and_tamper` skips cleanly on minimal CI — **`65 passed, 1 skipped, 0 failed`**). A 3-OS (`ubuntu` / `windows` / `macos`) full+minimal matrix workflow is prepared and ready to push once the `workflow` OAuth scope is granted.

---

## Known Limitations & v5.2.0 Roadmap

### Current Honest Limitations
- **Physics of SSD TRIM & Cluster Reuse:** If a deleted file's blocks were zeroed by SSD TRIM or completely overwritten by another file, no tool can reconstruct the lost bytes — ForensicForge detects, flags (`EMPTY` / `PARTIAL` / `CORRUPTED` / `TYPE_MISMATCH`), and isolates them cleanly instead of pretending they open.
- **Single-File Maintenance & Large Files:** Embedded engine sources stay single-file for portability (`470 KB`). Non-resident undelete currently caps at `128 MB` (`256 MB` exFAT, `64 MB` directory repair) pending streaming recovery.
- **FAT32 / exFAT Depth:** Currently inspects limited initial root-directory clusters without full FAT cluster-chain walking.
- **Windows Defender & Exploit Drives:** Real-time antivirus may intercept carved text exploit PoCs (`Errno 22`).

### Planned Next (`v5.2.0` → `v6.0.0`)
- **`v5.2.0`:** Full original **NTFS directory tree reconstruction** (`parent_ref` mapping), `$ATTRIBUTE_LIST` fragmented MFT support, recursive **FAT32 / exFAT cluster-chain walking**, and **streaming >1 GB–50 GB** large-file recovery.
- **`v5.3.0`:** Interactive **Recovery Inspector** (preview, original-vs-repaired diff, hex viewer, filters, case SQLite DB).
- **`v5.4.0`:** Multi-fragment JPEG/MP4/SQLite/ZIP member reconstruction & single-pass combined regex optimization for `--mode turbo`.
- **`v6.0.0`:** Modular `src/` repository with automated `build_single_file.py` release artifact generator and 200+ benchmark-backed regression tests.

---

## Author

**Pratik Sanjay Khairnar** (`@pratikkhairnarsec`)  
Portfolio: [pratikkhairnarsec.web.app](https://pratikkhairnarsec.web.app/) · GitHub: [@pratik-khairnar-sec](https://github.com/pratik-khairnar-sec) · X: [@PratikSec](https://x.com/PratikSec)
