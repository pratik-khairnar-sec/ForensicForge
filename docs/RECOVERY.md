# Recovery guide

[ForensicForge](../README.md) · [Command reference](REFERENCE.md) · [Validation notes](VALIDATION.md)

This guide follows one working copy through recovery, validation and export in v5.1.6. The examples use files. Replace `volume.img` with a copy you are authorized to examine. Record its size and SHA-256 before starting, keep the source separate, and choose a new output directory for each run.

## Choose the input

```mermaid
flowchart TD
    A["What do you have?"] --> B["Volume image"]
    A --> C["Virtual disk"]
    A --> D["Recovered folder"]
    B --> E["Inspect filesystem records"]
    E --> F["Recover deleted entries"]
    B --> G["Carve by file signature"]
    C --> H["Inspect container metadata"]
    F --> I["Verify recovered files"]
    G --> I
    D --> I
    I --> J["Review the report"]
    J --> K["Repair selected copies"]
    J --> L["Export the case"]
    K --> L
```

| Input | First step | Interpretation |
| --- | --- | --- |
| NTFS, FAT32 or exFAT volume image | `fs` | The filesystem boot record must be at the start of the supplied volume. |
| Whole-disk raw image | `carve`, or supply a separate volume image to `fs` | A partition table at byte zero is different from a filesystem boot record. Record the volume's base offset when tracing a file back to the whole disk. |
| Virtual disk or filesystem image | `vdisk` | Inspect metadata for VHDX, QCOW2, VMDK, AFF4, ext4 or Btrfs. A format match alone does not establish that all guest data was decoded. |
| Existing output folder | `verify` | Pass the folder as `--out`. The verifier reads existing files there and writes its report there. |

> [!IMPORTANT]
> For a disk image, set `--scope image-only` on the direct `full` command. In v5.1.6 the live OS, Windows VSS and host persistence collectors require `live-triage`. The [scope test](VALIDATION.md#integration-checks) checks those three calls. Keep host observations and image results in separate folders.

## Recover by name

Use a volume image when the filename or filesystem record is important.

```sh
python ForensicForge.py --mode fs --device volume.img
python ForensicForge.py --mode undelete --device volume.img --out case-by-name
```

NTFS recovery prefers long Win32 names over DOS aliases. Some valid entries also have modification and access times restored. Check `NTFS Undelete Triage Log.json` for skipped records and the names it could resolve. A zero result from the inspector can reflect the input layout or inspection limits.

For FAT32 and exFAT, inspect `_FAT32_Undeleted` or `_exFAT_Undeleted`. Check large and fragmented files against independent records where available.

## Recover by content

The standard carver searches for file signatures. This example requests the first 4 GiB of a working image.

```sh
python ForensicForge.py --mode carve --device volume.img --start-gb 0 --end-gb 4 --resume --out case-by-content
```

- Use `--resume` on the first run to create `ForensicForge Checkpoint.sqlite3`. To continue, use the same file, output path, range and direction.
- A checkpoint records progress and a source identity check based on the file size and a prefix of the data. Record a separate digest of the entire source.
- If you stop after a read failure, the current source keeps the earliest failed position in that block. A clean retry clears the failed ranges. Compare the recovered file hashes with a fresh scan.
- The carver may repair bytes before saving or omit candidates that fail validation. Preserve the original image for independent extraction.

For a separate PNG, JPEG and PDF pass, `parallel-carve` works on a regular file and writes into `Parallel Carved Files`. It uses a different scanner from `carve`.

> [!WARNING]
> **Older checkpoints.** Preserve the original log and checkpoint. The current source retries pending read errors even when a stopped v5.1.6 checkpoint points past them. If that version already marked the block complete and cleared its errors, rescan the affected range in a fresh folder. See the [comparison](VALIDATION.md#read-error-followed-by-cancellation).

## Interpret the results

```sh
python ForensicForge.py --mode verify --out case-by-content
python ForensicForge.py --mode repair --out case-by-content --dry-run
```

Start with `summary.status_breakdown` and `summary.skipped_oversized` in `ForensicForge Verification Report.json`. The detailed `records` array is capped at 5,000 entries. The verifier excludes several tool-generated folders, including `Repaired Openable` and `Reused Cluster Salvaged`. For a separate check of an output file, copy it into a fresh review folder.

| Status | How to read it |
| --- | --- |
| `VERIFIED` | The file passed the available checks for its format. Check that the expected content is present. |
| `REPAIRED` | The engine produced a repair candidate. In verification or preview mode, it exists only during analysis. |
| `TYPE_MISMATCH` | The contents suggest another file type. Review the detected extension and any reassignment. |
| `UNVERIFIED` | No suitable validator accepted the declared type. Preserve the file for another reader. |
| `PARTIAL` | The validator found signs of incomplete data, such as an all-zero header followed by data. |
| `CORRUPTED` | The available checks and repair attempts did not produce a usable result. |
| `READ_ERROR` | The file could not be read. Check access and storage before assessing its contents. |
| `EMPTY` | The input was empty or entirely zero-filled. This result alone cannot identify the cause. |

### Save a repair

```sh
python ForensicForge.py --mode repair --out case-by-content
```

By default, directory repair retains the files it examines. Look in `Repaired Openable` and `Reused Cluster Salvaged`. Check the action, original hash, output hash and actual saved path in `Repair History.json`. An alternate name inferred from a document title is a suggestion. A matching filesystem record provides stronger evidence.

Save the verification report and repair history before repeating a run. The next run replaces the reports and can create additional numbered copies. The optional `--quarantine` setting permits moves and renames. Use it only on a disposable working folder.

### What a format check covers

| Format | What the engine can check or repair | What to inspect afterward |
| --- | --- | --- |
| PDF | Checks the catalog, end marker and cross-reference location. Can rebuild a cross-reference table from surviving objects. | Compare the page count and inspect the first and last pages. |
| PNG | Checks chunk CRCs and image data. Can bridge some gaps and restore a missing end chunk. | Check dimensions and inspect the full image for missing regions. |
| JPEG | Checks structural markers and can restore an end marker. Pillow adds an optional verification pass. | Confirm a full decode. An intact header can coexist with missing scan data. |
| ZIP and Office documents | Tests member CRCs and looks for key Office entries. Can reconstruct the central directory from surviving local headers. | Compare the member list with what you expected. An incomplete package can still contain readable entries. |
| SQLite | Checks page-size consistency and runs `PRAGMA quick_check(1)` on a temporary copy. | Compare the schema and row counts with the reference. Keep any companion WAL separately. |
| MP4 and MOV | Checks box boundaries and looks for media and movie metadata. Can trim trailing data. | Verify duration and playback at multiple positions. |
| JSON | Parses the data and can retain the first complete JSON value when extra bytes follow. | Inspect what was removed, especially with multi-record inputs. |

Use a controlled review environment for untrusted files. A structural check does not establish that a recovered file is safe to open.

## Trace a file to its source

| Record | Use | Check before relying on it |
| --- | --- | --- |
| `ForensicForge Artifact Metadata.jsonl` | Extraction records for saved files | For standard carving, check the case root for the source offset, `original_sha256`, `sha256` and `repair_applied`. |
| `Forensic_Evidence_Manifest.csv` | Inventory and file hashes generated in the full workflow | Match the relative path, offset and status to the JSONL record. Older cases may have metadata nested under `Carved Files`. |
| `Repair History.json` | Actions and before/after hashes from directory repair | For an inline repair during carving, look in the artifact JSONL instead. |
| `Forensic_MACB_SuperTimeline.csv` | Timestamps on files in the output directory | Correlate with the original filesystem. Copying, restoring and reading files can affect these times. |

Compare the input digest against the exact byte range read for that candidate. A damaged PDF with no end marker can include trailing padding in its input digest. Compare the saved digest against the output file. Keep any missing offset as unknown.

The standard raw carver saves a file once. The primary JSONL and CSV keep its first recorded position. For [repeated content](VALIDATION.md#duplicate-file-locations), join the extra rows in `ForensicForge Additional Locations.jsonl` by `sha256`. Each row includes the image, byte offset and digest before repair. The recovery report lists raw carving occurrences separately from unique hashes. Other recovery methods may lack offset data.

## Check an acquisition

For a `.dd` acquisition, read its companion `.report.json` and `.badsectors.json` files before using the image. Keep the `.sha256` alongside them.

1. Check `source_size_bytes` against an independent measurement and compare it with `acquired_bytes`. The CLI defaults to a 120 GiB limit for `image`.
2. Read `range_status`, `whole_source_covered` and `source_completeness` together. A completed range can cover only a prefix of the input.
3. Review `unreadable_sectors` and `zero_filled_bytes`. Mark the offsets of any substitutions.
4. Compare `write_stream_sha256` with `readback_sha256`. A match confirms that the saved bytes match the written stream, including any substituted zeros.

| Example from a 2,048-byte source | Range status | Coverage by length | Source completeness |
| --- | --- | ---: | --- |
| All bytes read | `COMPLETED` | 100% | `COMPLETE` |
| Requested the first 1,024 bytes | `RANGE_COMPLETED` | 50% | `PARTIAL` |
| One 512-byte sector replaced with zeros | `COMPLETED_WITH_ERRORS` | 100% | `PARTIAL` |
| Cancelled before the first read | `CANCELLED_PARTIAL` | 0% | `PARTIAL` |

All four outputs passed read-back in the [synthetic checks](VALIDATION.md#integration-checks). Keep the report with each image. A second acquisition in the same second receives a separate filename.

## Package a case

Finish writing reports first. `dashboard` summarizes selected report types that already exist. The verification and repair JSON files are outside its current 16-report list. A dashboard showing zero loaded reports can coexist with a completed repair.

```sh
python ForensicForge.py --mode dashboard --out case-by-content
python ForensicForge.py --mode seal --out case-by-content
python ForensicForge.py --mode verify-seal --out case-by-content
python ForensicForge.py --mode archive --out case-by-content --archive-name case-by-content-v1.zip
```

Keep the ZIP outside the case. If the ZIP, its temporary file or its companion manifest already exists, a repeat export chooses a numbered name. Check the actual output paths printed for that run. Keep the source folder. Compare the archive's member list with your inventory, check the skipped count in `case-by-content-v1 SHA256.txt` and independently verify the ZIP digest. Preserve the manifest separately. The default seal supports change detection. Establishing who signed a case requires a trusted signing and verification process.

## Coverage and limits

| Area | v5.1.6 behavior |
| --- | --- |
| NTFS inspection | Samples up to 40 hits using 1,024-byte records. The undelete path handles additional record sizes. |
| NTFS undelete | Skips non-resident files over 128 MiB. A zero first sector can exclude a file with data later in the stream. |
| FAT32 / exFAT | Scans the first eight root-directory clusters and assumes sequential file data. Limits are 128 MiB for FAT32 and 256 MiB for exFAT. |
| Standard carving | Candidate windows include 8 MiB for JPEG and PNG, 24 MiB for PDF, and 32 MiB for ZIP. Alignment and fragmentation affect discovery. |
| Directory verification and repair | Skips individual files over 64 MiB. Large batches can hold many file buffers in memory. Review smaller batches when memory is limited. |

Read the [validation notes](VALIDATION.md) for specific test cases and open engineering work.
