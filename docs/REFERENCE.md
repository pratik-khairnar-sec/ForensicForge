# Command reference

[ForensicForge](../README.md) · [Recovery guide](RECOVERY.md) · [Validation notes](VALIDATION.md)

This reference covers v5.1.6. Run `python ForensicForge.py --help` for the installed build's full set of 43 modes and available flags.

## Installation options

The core recovery path uses the Python 3.10+ standard library. Start with the [source quick start](../README.md#quick-start) or download the [release files](https://github.com/pratik-khairnar-sec/ForensicForge/releases/tag/v5.1.6). The included [requirements list](../requirements.txt) describes optional integrations. For example, Pillow adds image checks, and `cryptography` enables Ed25519 signing and verification.

### Windows

Download `ForensicForge.exe` and `SHA256SUMS.txt` from the same release. Run the following in PowerShell from the download directory and compare the full digest for `ForensicForge.exe`. If it differs, stop and check the download.

```powershell
Get-FileHash -Algorithm SHA256 .\ForensicForge.exe
Get-Content .\SHA256SUMS.txt
```

Once checked, use `.\ForensicForge.exe --mode audit --no-banner`. When following the source examples, replace `python ForensicForge.py` with `.\ForensicForge.exe`. The [optional Windows installer](../install.ps1) and [executable build script](../build_exe.ps1) are separate from the Python quick start.

### Linux, WSL2 and macOS

Run `python3 ForensicForge.py --mode audit --no-banner` from the checkout. The [Linux installer](../install.sh) is intended for Debian-based systems. The desktop interface also requires Tk. Some commands depend on platform tools.

On WSL2, selected Windows drive targets can be forwarded to Windows Python. The current bridge forwards `--resume` for `carve` and an explicit `--scope` for `full`. The original v5.1.6 release omitted both options when forwarding. Regular image files use the direct CLI.

### Docker

Use the versioned package for a repeatable command. The [release workflow](https://github.com/pratik-khairnar-sec/ForensicForge/actions/runs/51822551886) publishes the image and runs an engine audit on the `latest` tag.

```sh
docker run --rm ghcr.io/pratik-khairnar-sec/forensicforge:5.1.6 --mode audit --no-banner
```

For a local build, check out the desired revision first and run these commands from the repository root.

```sh
docker build -t forensicforge:5.1.6 .
docker run --rm forensicforge:5.1.6 --mode audit --no-banner
```

The [Dockerfile](../Dockerfile) in the current source sets the local image version label to `5.1.6` to match `APP_VERSION`. Record the source commit or published digest in your notes. The audit checks loaded modules in the container. It needs no case folders or device mounts.

## Interfaces

| Interface | Launch | Useful detail |
| --- | --- | --- |
| Terminal wizard | `python ForensicForge.py` | Press `H` for the offline manual and `M` for an image path. Secure Erase & Format has its own destructive menu. |
| Command line | `python ForensicForge.py --help` | Use explicit input and output paths for repeatable work. |
| Desktop | `python ForensicForge.py --gui` | Requires Tk and a graphical session. |
| Local web | `python ForensicForge.py --mode web --web-root ./CaseOut` | Start with an existing working folder. Open the loopback URL printed by the program. The default port is 8787. |

The web **Verify** action checks files. **Auto-Repair + Names** uses the repair path with original preservation enabled. For a preview, use [CLI repair](RECOVERY.md#save-a-repair) with `--dry-run`.

## Input and recovery

The CLI uses `--device` for a source path. Provide it explicitly whenever a command reads a source. Use `--out` for a dedicated case folder. For folder-oriented modes such as `verify` and `repair`, `--out` also identifies the folder being examined.

| Mode | Input or purpose | Result |
| --- | --- | --- |
| `audit` | Current installation | Loaded runtime engines and available external tools |
| `drives` | Current host | Detected devices and volumes |
| `fs` | Volume or volume image | Filesystem observations and a limited sample of records |
| `probe`, `entropy` | Selected input range | Sampled signatures, repetition or entropy observations |
| `vdisk` | Virtual disk or filesystem image | `Virtual Disk And FS Report.json` |
| `image` | Authorized source | Raw `.dd`, write digest, read-back report and bad-sector map |
| `undelete` | NTFS, exFAT or FAT32 volume | Files recovered from surviving directory records |
| `carve` | Raw image | Files identified by signatures, optionally with a checkpoint |
| `parallel-carve` | Regular file | Overlapping parallel search for PNG, JPEG and PDF candidates |
| `stitch` | Damaged PNG candidate | `Stitched Output.png` if reconstruction succeeds |
| `batch` | Selected operations | Executes the requested steps in order |
| `full` | Selected source | Combined inspection, recovery, triage and reporting. Review [scope limits](RECOVERY.md#choose-the-input) first. |

### Flags that change the result

| Option | Applies to | Behavior |
| --- | --- | --- |
| `--start-gb`, `--end-gb` | Standard carving | Integer boundaries in units of 1,024³ bytes. Defaults are 0 and 120. Candidate reads can extend beyond a search boundary. |
| `--resume` | CLI `carve` | Loads or creates a checkpoint for this job. Include it on the first run. |
| `--reverse` | Standard carving | Reverses the order of scan blocks. |
| `--keyword` | `fs` | Filters NTFS inspection. The direct undelete command uses a blank keyword. |
| `--workers` | `parallel-carve`, `verify`, `repair` | Controls worker count. The CLI default is four. |
| `--scope` | CLI `full` | Accepts `auto`, `image-only`, `volume-only`, `physical-disk`, `live-triage` or `case-review`. Live OS, VSS and host persistence collection require `live-triage`. |
| `--dry-run` | Direct CLI `verify` or `repair` | Prints the analysis without saving reports or changing artifacts. |
| `--quarantine` | Direct CLI `repair` | Allows moving originals and renaming files. Leave it unset when preserving the folder. |
| `--archive-name` | `archive` | Sets the output ZIP path. A repeat export uses a numbered name when the destination exists. |

## Review and export

| Mode | Read first | Output or behavior |
| --- | --- | --- |
| `verify` | Recovered folder | `ForensicForge Verification Report.json` by default |
| `repair` | Recovered folder | `ForensicForge Repair Report.json`, `Repair History.json` and any repaired or reclassified copies |
| `recycle`, `usn`, `wal` | Corresponding artifact set | Recycle Bin, NTFS change journal or SQLite write-ahead log observations |
| `doc-triage`, `email`, `ransom` | Authorized document or case data | Review indicators against the original artifacts |
| `sigma`, `stix` | Case folder | Rule matches or an exported STIX bundle |
| `dashboard` | Existing case reports | `ForensicForge v5.1 Master Dashboard.html` |
| `seal`, `verify-seal` | Completed case folder | File inventory seal and change check |
| `keygen-ed25519`, `seal-ed25519`, `verify-ed25519` | Optional signing workflow | Signed inventory checks with `cryptography`. Store private keys separately from evidence exports. |
| `archive` | Completed case folder | ZIP with ZIP64 support and a companion hash manifest |

### What can change files

- `verify` normally adds or replaces its report. Its `--dry-run` option suppresses that write.
- The directory repair workflow preserves input files by default. Inline repair occurs earlier, while some files are being extracted.
- `organize` can rename files and remove duplicate copies. Run it only on a separate working copy.
- `archive` retains the case by default. The optional `--delete-source` setting can remove the source folder. Leave it off for evidence.
- `sanitize` can overwrite and format media. Keep it separate from recovery, testing and export. See [handling evidence](../SECURITY.md#handling-evidence).

## What the audit counts

The [single-file distribution](../ForensicForge.py) embeds 24 runtime modules plus a separate signature database. The audit counts modules that loaded. Optional dependencies, external programs and individual format capabilities need their own checks.

| Area | Runtime modules | Coverage |
| --- | ---: | --- |
| Filesystem recovery and acquisition | 5 | Deep engines, enterprise bridges, virtual disks, mobile acquisition and media management |
| Scanning and reconstruction | 6 | Extra carvers, containers, turbo scanner, checkpoints, parallel stitching and repair |
| Investigation and triage | 9 | Live OS, advanced DFIR, pattern review, network records, Windows artifacts, browser WAL, platform logs, documents, cloud and container reports |
| Integrity and reporting | 4 | Evidence analysis, integration tests, intelligence and custody, case dashboard |

The turbo scanner registers 136 signature entries. Entries can share a byte pattern, and individual carvers implement different format checks. Use the [validation guide](VALIDATION.md) to measure recovery on a known sample.
