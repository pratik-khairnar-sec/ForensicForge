![ForensicForge — Digital Forensics, Inline Auto-Repair, Secure Erase & Raw Data Recovery](assets/banner.png)

# ForensicForge v5.1.5

<p align="center">
  <img src="https://img.shields.io/badge/Version-v5.1.5-8b5cf6?style=for-the-badge" alt="Version">
  <img src="https://img.shields.io/badge/Author-Pratik_Khairnar-38bdf8?style=for-the-badge&logo=github" alt="Author">
  <img src="https://img.shields.io/badge/Engines-24_Runtime_%C2%B7_136_Sigs-10b981?style=for-the-badge" alt="Engines">
  <img src="https://img.shields.io/badge/CLI_Modes-43-f59e0b?style=for-the-badge" alt="CLI Modes">
  <img src="https://img.shields.io/badge/Sanitization-NIST_800--88_%2B_DoD_3--Pass-dc2626?style=for-the-badge" alt="NIST 800-88">
  <img src="https://img.shields.io/badge/Tests-71%2F71_Local-22c55e?style=for-the-badge&logo=python&logoColor=white" alt="Tests">
  <img src="https://img.shields.io/badge/License-MIT-64748b?style=for-the-badge" alt="MIT License">
</p>

<p align="center">
  <a href="https://github.com/pratik-khairnar-sec/ForensicForge/actions/workflows/ci.yml"><img src="https://github.com/pratik-khairnar-sec/ForensicForge/actions/workflows/ci.yml/badge.svg" alt="CI Status"></a>
  <a href="https://github.com/pratik-khairnar-sec/ForensicForge/releases/latest"><img src="https://img.shields.io/github/v/release/pratik-khairnar-sec/ForensicForge?color=8b5cf6" alt="Latest Release"></a>
</p>

<p align="center">
  <a href="#whats-new-in-v515">v5.1.5</a> ·
  <a href="#architecture--embedded-engines">Architecture</a> ·
  <a href="#secure-erase--format-nist-sp-800-88-rev-1">Secure Erase</a> ·
  <a href="#measured-15-gb-benchmarks">Benchmarks</a> ·
  <a href="#comparison-with-industry-tools">Comparison</a> ·
  <a href="#installation--quick-start">Quick Start</a> ·
  <a href="#cli-reference-42-modes">CLI Reference</a> ·
  <a href="#limitations--roadmap">Roadmap</a> ·
  <a href="CHANGELOG.md">Changelog</a> ·
  <a href="SECURITY.md">Security</a>
</p>

> **Single-file cross-platform Digital Forensics, Inline Auto-Repair, NIST SP 800-88 Rev. 1 Secure Erase & Raw Data Recovery Suite**  
> **24 runtime engines + 136-signature vault** · **43 CLI modes** · **Zero mandatory third-party dependencies** · **Portable Windows `.exe` on Releases**

---

## Executive Summary

**ForensicForge v5.1.5** is a self-contained, single-file (`ForensicForge.py`) digital forensics, incident triage, raw sector recovery, and media sanitization suite built by **[Pratik Sanjay Khairnar (@pratikkhairnarsec)](https://github.com/pratik-khairnar-sec)**.

Core recovery and DFIR capabilities run on the Python 3.10+ standard library across **Windows 11, Kali Linux, WSL2, and macOS**, accessible through four interfaces: a 3-box color-coded **Interactive Terminal Wizard**, a **43-mode CLI**, a **Desktop GUI** (`--gui`), and a **token-authenticated local Web UI** (`--mode web`, default `127.0.0.1:8787` — never occupies Burp Suite's port `8080`).

- **Evidence-first defaults:** Recovery workflows never prompt to wipe media. `--mode verify` is strictly read-only. `--mode repair` preserves originals by default with dual `original_sha256` / `repaired_sha256` history logs and `--dry-run`.
- **Honest validation:** Unsupported formats are reported as `UNVERIFIED` rather than falsely counted as `VERIFIED`. Every artifact is assigned one of 8 verifiable states (`VERIFIED`, `REPAIRED`, `PARTIAL`, `CORRUPTED`, `UNVERIFIED`, `TYPE_MISMATCH`, `READ_ERROR`, `EMPTY`).
- **Scope isolation:** `--scope {auto, image-only, volume-only, physical-disk, live-triage, case-review}` prevents host live/VSS artifacts from contaminating disk-image cases.
- **Unrecoverable media sanitization:** Standalone **`SECURE ERASE & FORMAT (NIST SP 800-88 Rev. 1)`** supports `clear`, `purge`, and `dod3` (DoD 5220.22-M 4-stage), multi-point residual-signature verification (`0/25/50/75/100%`), optional clean post-erase format (`exFAT`/`NTFS`/`FAT32`), and JSON Sanitization Certificates.

---

## What's New in v5.1.5

| Release | Key Engineering Changes |
| :--- | :--- |
| **`v5.1.5`** *(current)* | **Secure Erase & Format (`NIST SP 800-88 Rev. 1`):** Renamed from `HARD RESET / FACTORY WIPE`; added **`dod3`** (DoD 5220.22-M `0x00 → 0xFF → CSPRNG → final 0x00`); **multi-point read-back verification** at `0%/25%/50%/75%/100%` (checks `all_zero` + zero residual signatures across `NTFS`, `EXFAT`, `FAT32`, `PDF`, `PNG`, `JPEG`, `ZIP`, `SQLite`, `RAR`, `7z`); Windows `FSCTL_LOCK_VOLUME`/`FSCTL_DISMOUNT_VOLUME` + `IOCTL_DISK_GET_LENGTH_INFO` exact sizing; live Linux `/proc/mounts` root-device blocking; optional post-erase clean **`exFAT`/`NTFS`/`FAT32` format**; **`Sanitization Certificate *.json`**; **`CONFIRM_ERASE`** token (backwards compatible with `CONFIRM_SANITIZE`); fixed `is_safe_target("/")` and prevented false blocking of regular files inside `C:\`; updated GUI Tab 3/4, `SECURITY.md`, `CONTRIBUTING.md`, `Dockerfile`, `install.sh`, `install.ps1`, and **`71/71`** tests. |
| **`v5.1.4`** | Added standalone purple **`[ H] [DOC]` Help & In-Depth Manual** box (`7` interactive sections + `[A]` show-all) inside the TUI. |
| **`v5.1.3`** | Separated **`[ W] [ERS]`** Secure Erase out of `STEP 1` into its own standalone red box + fixed Windows privilege hint (`Run as Admin for raw \\.\`). |
| **`v5.1.2`** | Moved wipe workflow out of `STEP 3` recovery modules exclusively to `STEP 1` separate option. |
| **`v5.1.1`** | Resolved all 7 external static-review findings: inline `save_dedup()`/`exFAT`/`FAT32` auto-repair, read-only `--mode verify`, parallel `--mode repair` (`preserve_originals=True`, `Repair History.json`), 8-status taxonomy, job-isolated `CheckpointStore` with `source_identity` + `incomplete_blocks`, bad-sector `.dd` imager + read-back SHA-256, `ForensicForge Artifact Metadata.jsonl` offsets, `--scope` isolation, NTFS `fixup_ok` + `$STANDARD_INFORMATION` timestamps, regex backtracking fix, C-level `buf.find()` `$UsnJrnl`, and `turbo` zero-block skipping. |
| **`v5.1.0`** | Added Engine #24 (`forensic_v5_repair_and_names`): 25+ format real-open validation, binary auto-repair (`PDF` xref/EOF, `ZIP` CD, `PNG` CRC-32 gap stitch, `JPEG` EOI, `GZ`/`BZ2`/`XZ`, `SQLite`, `ELF`, `JSON`), Win32 + Recycle `$I*` original names, cross-type salvage, and clean quarantine. |

---

## Interactive TUI Overview (3 Separate Boxes)

Launching `ForensicForge` (or `ForensicForge.exe`) opens a clean, separated workflow:

1. **Blue Box — `STEP 1 :: SELECT TARGET DRIVE OR MEDIA`**  
   Select live disk/volume (`[1..N]`), mount any forensic image (`[M]`), or refresh drives (`[R]`). Recovery Steps 2–3 are read-only on source media and contain **zero** wipe prompts.
2. **Red Box — `SECURE ERASE & FORMAT (NIST SP 800-88 Rev. 1)`** (`[ W] [ERS]`)  
   Dedicated destructive sanitization workflow isolated from recovery. Defaults to `no`, permanently blocks OS/root drives, runs multi-point signature verification, optionally formats cleanly, and outputs a JSON certificate.
3. **Purple Box — `HELP & IN-DEPTH GUIDE (SEPARATE MODE)`** (`[ H] [DOC]`)  
   Offline 7-topic reference covering workflows, output folders, 8-status codes, SSD TRIM physics, inline auto-repair, all 24 engines / CLI flags, scope isolation, and troubleshooting.

---

## Secure Erase & Format (NIST SP 800-88 Rev. 1)

| Method | CLI Flag | Overwrite Sequence | Post-Overwrite Verification |
| :--- | :--- | :--- | :--- |
| **Quick Clear** | `--wipe-method clear` | `1+` pass `0x00` zero-fill | `0%`, `25%`, `50%`, `75%`, `100%` (`all_zero` + `0` residual signatures) |
| **Cryptographic Purge** | `--wipe-method purge` | `N` pass CSPRNG random + final `0x00` | `0%`, `25%`, `50%`, `75%`, `100%` (`all_zero` + `0` residual signatures) |
| **DoD 5220.22-M** | `--wipe-method dod3` | `0x00 → 0xFF → CSPRNG → final 0x00` (`4` stages) | `0%`, `25%`, `50%`, `75%`, `100%` (`all_zero` + `0` residual signatures) |

**Safety & Output Guarantees**
- Blocks `C:`, `C:\`, `\\.\C:`, `\\.\PhysicalDrive0`, `/`, `/dev/sda`, `/dev/nvme0n1`, `/dev/vda`, and live Linux `/` mount devices and parent disks resolved from `/proc/mounts`.
- Locks & dismounts mounted Windows raw volumes (`FSCTL_LOCK_VOLUME` / `FSCTL_DISMOUNT_VOLUME`) and queries exact sector-aligned length (`IOCTL_DISK_GET_LENGTH_INFO` / `BLKGETSIZE64`).
- Writes `Sanitization Certificate YYYYMMDD HHMMSS.json` capturing timestamps (UTC), pass sequence, per-offset sample read-back results, residual signature hits (`0` required for pass), format status, and hardware note.
- `--post-format {none,exfat,ntfs,fat32}` runs **only after** verification passes. Raw `PhysicalDriveN` targets must be partitioned before OS formatting; select the mounted drive letter (e.g., `\\.\E:`) for single-step erase + format.

> **SSD / NVMe Hardware Physics Note:** Logical LBA overwrites erase controller-mapped blocks, but flash wear-leveling and over-provisioned cells may retain historical data at the NAND level. For physical-cell erasure guarantees on SSDs/NVMe drives, also run controller-level **`NVMe Format (--ses=1)`** or **`ATA Secure Erase`**.

---

## Architecture & Embedded Engines

```mermaid
flowchart LR
    A["Targets: /dev/sdX · /dev/nvme* · \\\\.\\E: · .img/.dd/.vhdx · ADB"] --> B["1. Scope Gate & FS Inspector (GPT/MBR · NTFS $MFT/$I30 · exFAT · FAT32 · ext4/Btrfs)"]
    B --> C["2. Undelete + Inline Repair (USA Fixup · Win32 Names · Recycle $I* · Resident $DATA)"]
    C --> D["3. Shannon Entropy & Encrypted Container Scan (LUKS / BitLocker)"]
    D --> E["4. TRIM-Skip Carver (136 Sigs · Inline Auto-Repair · JSONL Offsets · SHA-256 Dedup)"]
    E --> F["5. DFIR Triage (Sigma · STIX · PCAP · USN · WAL · Doc/Email/Ransom · Cloud Redacted)"]
    F --> G["6. Read-Only Verify (8-Status) · Parallel Repair · Merkle/Ed25519 Seal · HTML Dashboard"]
```

<p align="center">
  <img src="assets/poster.png" alt="ForensicForge Architecture & Capabilities Poster" width="100%">
</p>

### 24 Runtime Engines (`--mode audit` → `24/24`)

| # | Module Name | Primary Responsibility |
| :-: | :--- | :--- |
| 1 | `forensic_deep_engines` | `exFAT`/`FAT32` undelete (inline repair), entropy/LUKS/BitLocker, browser SQLite & HTML Executive Report |
| 2 | `forensic_live_os` | Explicit `live-triage` OS/VSS/browser/registry collection & YARA-style pattern scan |
| 3 | `forensic_extra_carvers` | Extended carvers (`.pcap`, `.bz2`, `.xz`, `.reg`, `.lnk`, `.mkv`/`.webm`, `.eml`, `.json`, `.xml`, `.webp`, `.vcf`, `ext4` journal) |
| 4 | `forensic_enterprise_bridges` | Bad-sector `.dd` imager + read-back SHA-256, Volatility 3, SleuthKit (`fls`) / PhotoRec bridges |
| 5 | `forensic_evidence_analyzer` | JSONL-backed `SHA-256`/`MD5` manifest CSV, PE/ELF triage, EXIF/stego, metadata rename & dedup |
| 6 | `forensic_advanced_dfir` | GPT/MBR/SMART, `$I30` INDX slack, fast `$UsnJrnl` (`buf.find()`), `.evtx`, `.lnk`/Prefetch, MACB timeline |
| 7 | `forensic_container_extractor` | Headerless code/CSV/MD carving, orphan exFAT/FAT32/NTFS recovery, nested unpacking, ZIP stitch |
| 8 | `forensic_mobile_connector` | Android (`ADB`/`MTP`) & iOS backup `Manifest.db`, `.apk` DEX intel, SQLite WAL/freelist, thumbdata |
| 9 | `forensic_turbo_scanner` | Compiled 136-signature + 74-lead scanner with zero-block fast skip |
| 10 | `forensic_redteam_leads` | 74 categorized cloud/AI/SaaS/DB/offensive credential lead patterns (`JSON` + `MD`) |
| 11 | `forensic_sanitizer` | **NIST SP 800-88 Rev. 1** `clear` / `purge` / `dod3` erase, multi-point sig-verify, clean format & certificate JSON |
| 12 | `forensic_integrations_and_tests` | YARA runner, locked archive flagger & synthetic `.img` E2E self-test (quarantine-excluded, CRC-32 PNG) |
| 13 | `forensic_checkpoint` | SQLite WAL checkpoint/resume (per-job `seen_hashes`, `incomplete_blocks`, `source_identity`, `failed_ranges`) |
| 14 | `forensic_intel_and_custody` | Built-in + custom YAML Sigma ATT&CK scanner, `STIX 2.1` bundle & Merkle/HMAC Custody Seal |
| 15 | `forensic_vdisk_and_fs` | Read-only `QCOW2`, `VMDK`, `VHDX`, `AFF4`, `ext4` deleted inodes & `Btrfs` superblock inspector |
| 16 | `forensic_parallel_and_stitch` | Overlapping-chunk parallel carver, PNG CRC-32 bifragment gap stitcher, PDF/JPEG validators |
| 17 | `forensic_v4_crypto_and_pcap` | `Ed25519` Merkle custody signatures (`cryptography` optional) & pure-Python `PCAP`/`PCAPNG` extractor |
| 18 | `forensic_v4_windows_and_usn` | `NTFS $UsnJrnl:$J` v2/v3, `UserAssist` ROT13, `Amcache`/`Shimcache`, KAPE-style triage ZIP, Auto-YARA, WSL2 John |
| 19 | `forensic_v4_browser_wal` | SQLite `-wal` frame parser & Chromium `History` / risky extension auditor |
| 20 | `forensic_v5_win_linux_artifacts` | Windows Recycle Bin `$I` (v1/v2) metadata parser & Linux/macOS SSH/cron/systemd/auth/LaunchAgents audit |
| 21 | `forensic_v5_doc_email_ransom` | Malicious PDF/OOXML macro triage, `.eml` `SPF`/`DKIM`/`DMARC` spoofing & ransomware entropy detector |
| 22 | `forensic_v5_cloud_container` | Cloud/container secret & `overlay2` auditor with strict `<REDACTED sha256:...>` output |
| 23 | `forensic_v5_case_report` | Unified offline XSS-escaped HTML Master Dashboard |
| 24 | `forensic_v5_repair_and_names` | 25+ format real-open validator (8-status taxonomy), parallel binary auto-repair, Win32/Recycle `$I*` original names, read-only verify & `Repair History.json` |

*Embedded signature vault spec (25th module entry in `ForensicForge.py`): `forensic_signature_db` — 136 binary magic-byte signatures & 35 core IOC/credential regexes.*

---

## Measured 1–5 GB Benchmarks

Measured on **Windows 11 (`Python 3.14.7`)** against live `\\.\J:` (`476 GB` NTFS SSD, `5.23 GB` `$MFT` / `5,357,568` records) and a clean `2,667`-file binary vault carved from `1 → 5 GB`:

| Mode / Workflow | Target | Elapsed | Measured Outcome |
| :--- | :--- | ---: | :--- |
| `--mode audit` | Host + WSL2 Kali | `0.79s` | **`24/24`** runtime · **`9/10`** Windows `PATH` · **`8/9`** WSL2 Kali |
| `--mode fs` (blank keyword) | `\\.\J:` NTFS `$MFT` | `0.54s` | `40` clean `1024 B` records, Win32 names, USA fixup |
| `--mode fs --keyword pdf` | `\\.\J:` NTFS `$MFT` | `0.51s` | Exact UTF-16LE filename matches |
| `--mode probe --end-gb 5` | `\\.\J:` (`0–5 GB`) | `0.53s` | Hash wrap-around + magic histogram (`png`, `jpg`, `mkv`, `mp4`, `elf`) |
| `--mode entropy --end-gb 5` | `\\.\J:` (`0–5 GB`) | `0.47s` | Shannon entropy zones, `LUKS=[]`, `BitLocker=[]` |
| `--mode mem` (`1–5 GB`) | `\\.\J:` (`4 GB` slice) | `13.32s` | **`565`** unique email IOC artifacts extracted |
| `--mode carve` (`1–5 GB`) | `\\.\J:` (`4 GB` slice) | *(see note)* | **`13,018`** carved + **`959`** inline-repaired `.png` + `313 KB` JSONL metadata |
| `--mode verify` (read-only) | `2,667`-file binary vault | `6.99s` | **`1,705 / 1,705` (`100%`) `VERIFIED`** · `0` corrupted · `0` mutated |
| `--mode repair --dry-run` | `2,667`-file binary vault | `2.40s` | **`1,705 / 1,705` `VERIFIED`** · `0` disk writes |
| `--mode repair` (`Workers=4`) | `2,667`-file binary vault | `2.51s` | **`1,705 / 1,705` `VERIFIED`** · originals preserved + `Repair History.json` |
| `--mode sigma` | `2,667`-file vault | `4.02s` | **`15`** ATT&CK alerts across `126,636` lines (`8` rules) |
| `--mode stix` | `2,667`-file vault | `0.55s` | `STIX 2.1` bundle + `case.json` |
| `--mode doc-triage` | `75` PDF/Office docs | `0.74s` | **`5`** high/critical risk docs flagged |
| `--mode ransom` | `2,667`-file vault | `0.58s` | `35` high-entropy indicators |
| `--mode seal` / `verify-seal` | `2,676` files | `15.48s` / `1.03s` | **`VALID`** (`missing=0`, `modified=0`, `extra=0`, `hmac_ok=True`) |
| `--mode dashboard` | `6/16` JSON reports | `0.46s` | Offline XSS-escaped HTML Master Dashboard |
| `--mode sanitize --wipe-method dod3` | Synthetic `128 KB` image | `0.03s` | `4/4` passes, `5` samples, `0` residual signatures + Cert JSON |
| Real Vault `--mode repair` | `Downloads` (`29,189` old files) | `6m43s` | **`4,998`** `VERIFIED`, **`2/2`** `REPAIRED`, **`55/55`** salvaged, `24,134` quarantined |

> **Benchmark Notes:** On Windows 11 with Real-Time Protection enabled, carving security-research drives containing Exploit-DB `.md`/`.html`/`.py` PoCs triggers Windows Defender `Errno 22` locks/scans on extracted text exploits. On clean binary media or Linux/Kali, raw carving avoids Defender contention. On `\\.\J:` (`1–5 GB`), `--mode turbo` exceeded `180s` prior to the zero-block skip optimization; single-pass combined regex compilation is scheduled for `v5.2.0`.

---

## Comparison with Industry Tools

| Capability | **ForensicForge v5.1.5** | **PhotoRec / TestDisk** | **Autopsy / SleuthKit** | **Foremost / Scalpel** | **Bulk Extractor** |
| :--- | :---: | :---: | :---: | :---: | :---: |
| Single-file portable (`ForensicForge.py` / `.exe`) | **Yes (`24` engines)** | No | No (JVM/GUI) | No | No |
| 3-box TUI + 43-mode CLI + GUI + Token Web UI | **Yes** | Basic Curses | GUI Only | CLI Only | CLI Only |
| WSL2 → Windows single-pass raw bridge (`\\.\E:`) | **Yes** | No | No | No | No |
| Inline binary auto-repair (`PDF`/`ZIP`/`PNG`/`JPEG`/`GZ`/`SQLite`/`ELF`) | **Yes** | No | No | No | No |
| Read-only verify + original-hash preservation | **Yes (`8` statuses)** | N/A | Partial | No | No |
| Original names (Win32 MFT + Recycle `$I*` + metadata) | **Yes** | No | Yes (FS only) | No | No |
| Job-isolated byte-offset checkpoint/resume | **Yes** | Partial | No | No | No |
| Bad-sector `.dd` imager + read-back SHA-256 | **Yes** | No | External tool | No | No |
| Sigma / STIX 2.1 / Merkle / Ed25519 / PCAP / USN / WAL | **Yes** | No | Plugins | No | Partial |
| Host-vs-image scope isolation (`--scope`) | **Yes** | Yes | Yes | Yes | Yes |
| NIST SP 800-88 Rev. 1 + DoD 3-Pass Secure Erase & Format | **Yes (+ Cert JSON)** | No | No | No | No |

---

## Installation & Quick Start

### Windows (Portable `.exe` or Python 3.10+)
Download **`ForensicForge.exe`** + **`SHA256SUMS.txt`** from [GitHub Releases](https://github.com/pratik-khairnar-sec/ForensicForge/releases/latest), or run from source:

```powershell
git clone https://github.com/pratik-khairnar-sec/ForensicForge.git
cd ForensicForge
powershell -ExecutionPolicy Bypass -File .\install.ps1   # Optional DFIR tools + cryptography + PATH
python ForensicForge.py                                  # Interactive 3-box wizard (no wipe at startup)
python ForensicForge.py --gui                            # Desktop GUI
python ForensicForge.py --mode web --web-root .\CaseOut  # Token-authenticated local Web UI (127.0.0.1:8787)
```

### Kali Linux / Debian / Ubuntu / WSL2
```bash
git clone https://github.com/pratik-khairnar-sec/ForensicForge.git
cd ForensicForge
chmod +x install.sh && ./install.sh
forensicforge          # Interactive 3-box wizard (auto-bridges \\.\X: on WSL2)
sudo forensicforge     # Raw Linux block devices (/dev/sdX, /dev/nvmeXnY)
```

### Docker
```bash
docker build -t forensicforge:5.1.5 .
docker run --rm forensicforge:5.1.5 --mode audit --no-banner
```

---

## CLI Reference (43 Modes)

All modes accept `--mode <name>`:
`drives`, `full`, `scan-all`, `probe`, `fs`, `undelete`, `entropy`, `carve`, `verify`, `mem`, `web`, `organize`, `image`, `turbo`, `sanitize`, `batch`, `audit`, `sigma`, `stix`, `seal`, `verify-seal`, `vdisk`, `parallel-carve`, `stitch`, `pcap`, `usn`, `triage`, `yara-gen`, `wal`, `browser-audit`, `keygen-ed25519`, `seal-ed25519`, `verify-ed25519`, `john`, `recycle`, `linux-audit`, `doc-triage`, `email`, `ransom`, `cloud-audit`, `dashboard`, `repair`, `archive`.

```bash
# Audit & discovery
python3 ForensicForge.py --mode audit
python3 ForensicForge.py --mode drives

# Evidence-preserving verification & parallel auto-repair
python3 ForensicForge.py --mode verify --out ./CaseOut
python3 ForensicForge.py --mode repair --dry-run --out ./CaseOut
python3 ForensicForge.py --mode repair --out ./CaseOut                # Originals preserved + Repair History.json
python3 ForensicForge.py --mode repair --quarantine --out ./CaseOut     # Moves unrecoverable files to Corrupt Or Partial/

# Scope-isolated full pipeline & exact byte-offset resumable carving
python3 ForensicForge.py --device ./disk.img --mode full --scope image-only --out ./CaseOut
python3 ForensicForge.py --device /dev/sdb --mode carve --resume --start-gb 0 --end-gb 32 --out ./CaseOut
python3 ForensicForge.py --device /dev/sdb --mode image --end-gb 32 --out ./CaseOut

# DFIR triage, custody sealing & offline master dashboard
python3 ForensicForge.py --mode sigma --out ./CaseOut
python3 ForensicForge.py --mode stix --out ./CaseOut
python3 ForensicForge.py --mode seal --out ./CaseOut --custody-key "SECRET"
python3 ForensicForge.py --mode verify-seal --out ./CaseOut --custody-key "SECRET"
python3 ForensicForge.py --mode keygen-ed25519 --out ./Keys
python3 ForensicForge.py --mode seal-ed25519 --out ./CaseOut --ed25519-priv ./Keys/forensicforge_ed25519_priv.pem
python3 ForensicForge.py --mode dashboard --out ./CaseOut

# NIST SP 800-88 Rev. 1 / DoD 5220.22-M Secure Erase & Format (OS drives blocked)
python3 ForensicForge.py --device /dev/sdb --mode sanitize --wipe-method dod3 \
  --post-format exfat --volume-label CLEAN --confirm-wipe CONFIRM_ERASE --out ./Certs
```

### Output Vault Layout
```text
Recovered Forensics Output/
├── NTFS Undeleted/                              # Verified deleted files (Win32 + Recycle $I* original names)
├── Carved Files/                                # Images · Documents · Archives · Media · Databases Code Keys
├── Repaired Openable/                           # Auto-repaired openable files (original names)
├── Reused Cluster Salvaged/                     # Cross-type salvaged valid files (original stem + true ext)
├── Corrupt Or Partial/                          # Quarantined unrecoverable files (--quarantine)
├── ForensicForge Artifact Metadata.jsonl        # Exact source_offset, method, status & SHA-256
├── Forensic_Evidence_Manifest.csv               # Inventory & hashes backed by JSONL metadata
├── ForensicForge Verification Report.json       # Read-only 8-status verification summary
├── ForensicForge Repair Report.json             # Parallel repair summary & per-file status
├── Repair History.json                          # Action log with dual original_sha256 & repaired_sha256
├── Sanitization Certificate YYYYMMDD HHMMSS.json # NIST 800-88 / DoD 3-Pass multi-point verification cert
└── ForensicForge v5.1 Master Dashboard.html     # Offline XSS-escaped case dashboard
```

### Built-In Evidence Archive Packaging (`--mode archive`)
Package any completed vault into a CRC-32 verified ZIP64 archive with a companion `SHA-256` / `SHA-1` / `MD5` `.txt` manifest — also available as an optional post-run TUI prompt and GUI Tab 2 button:

```bash
python3 ForensicForge.py --mode archive --out ./CaseOut
python3 ForensicForge.py --mode archive --out ./CaseOut --archive-name ./Evidence.zip --delete-source
```

`--delete-source` executes **only after** `zipfile.testzip()` passes, `0` files were skipped, and the `.txt` manifest is written (refuses OS roots, user home, and `Downloads`).

---

## Verification & CI Status

```bash
python -m py_compile ForensicForge.py test_recovery.py
python -m unittest -v test_recovery.py
python ForensicForge.py --mode audit --no-banner
python -c "import ForensicForge as ff; ff.fit.run_synthetic_self_test()"
```

- **Local Verification:** **`71 / 71`** unit & regression tests passing on **Windows 11 (`Python 3.14.7`)** and **WSL2 Kali Linux (`Python 3.13`)**, Synthetic `.img` E2E self-test `PASSED`, CLI `dod3` + certificate smoke test `PASSED`, and standalone **`ForensicForge.exe`** verified `24/24` via `--mode audit`.
- **GitHub Actions CI (`.github/workflows/ci.yml`):** Runs on **Ubuntu (`Python 3.12`)** with minimal dependencies (`cryptography` is optional, so `test_ed25519_keygen_seal_verify_and_tamper` skips cleanly in minimal CI: **`70 passed, 1 skipped, 0 failed`**).

---

## Limitations & Roadmap

### Honest Limitations
- **SSD TRIM & Cluster Reuse:** Overwritten or TRIM-zeroed clusters cannot be recreated by software. ForensicForge identifies and quarantines them (`EMPTY` / `PARTIAL` / `CORRUPTED` / `TYPE_MISMATCH`) instead of reporting false success.
- **SSD Wear-Leveling during Sanitization:** Software LBA overwrites cannot reach unmapped NAND spare blocks; pair with controller `NVMe Format (--ses=1)` or `ATA Secure Erase` when physical-cell guarantees are required.
- **Large-File Streaming Caps:** Non-resident undelete currently caps at `128 MB` (`256 MB` exFAT, `64 MB` directory repair) pending streaming recovery.
- **FAT32 / exFAT Depth:** Currently inspects limited initial root-directory clusters without full FAT cluster-chain walking.

### Roadmap (`v5.2.0` → `v6.0.0`)
- **`v5.2.0`:** Full NTFS directory-tree reconstruction (`parent_ref`), `$ATTRIBUTE_LIST` fragmented MFT support, recursive FAT32/exFAT cluster-chain walking, and streaming `1–50 GB` recovery.
- **`v5.3.0`:** Interactive **Recovery Inspector** (preview, original-vs-repaired diff, hex viewer, filters, SQLite case DB).
- **`v5.4.0`:** Multi-fragment JPEG/MP4/SQLite/ZIP member reconstruction & single-pass combined regex compilation for `--mode turbo`.
- **`v6.0.0`:** Modular `src/` codebase with automated single-file release bundler and `200+` regression tests.

---

## License & Author

Released under the [MIT License](LICENSE).  
Engineered by **Pratik Sanjay Khairnar (`@pratikkhairnarsec`)** — [Portfolio](https://pratikkhairnarsec.web.app/) · [GitHub](https://github.com/pratik-khairnar-sec) · [X](https://x.com/PratikSec)
