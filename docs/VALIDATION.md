# Validation and benchmarks

[ForensicForge](../README.md) · [Recovery guide](RECOVERY.md) · [Command reference](REFERENCE.md)

The results here refer to [v5.1.5 at `36fd2bf`](https://github.com/pratik-khairnar-sec/ForensicForge/commit/36fd2bfde637b9b77820bfd5212637aeb0af4901). The [current CI workflow](../.github/workflows/ci.yml) and [regression suite](../test_recovery.py) are available for inspection.

## Reproduce the quick start

Run the [nine-byte example](../README.md#try-a-nine-byte-recovery) in a fresh workspace. It writes the seven ASCII bytes `[1,2,3]` followed by two zero bytes, with no newline.

| Stage | Expected observation |
| --- | --- |
| Verify | The report contains `verify_detected_repairable`. The original is 9 bytes and no repaired file has been saved. |
| Preview | `REPAIRED=1` appears in the console. The preview adds no file to the folder. |
| Repair | `Repair History.json` records `repaired_copy_created` and `json_trimmed_trailing_2B`. The original remains in place. |
| Archive | The ZIP contains both files, the verification report, the repair report and the history. The companion manifest records five archived files and zero skipped files. |

### Expected SHA-256 digests

| File | SHA-256 |
| --- | --- |
| `ff-demo/events.json` | `fa19b7dd1ab66c9c449a8218cbf1413f7ae0496247f3b906e565276fa701c93d` |
| `ff-demo/Repaired Openable/events.json` | `a615eeaee21de5179de080de8c3052c8da901138406ba71c38c032845f7d54f4` |

Check these values independently of the history report.

```sh
python -c "from pathlib import Path; import hashlib; print(hashlib.sha256(Path('ff-demo/events.json').read_bytes()).hexdigest())"
python -c "from pathlib import Path; import hashlib; print(hashlib.sha256(Path('ff-demo/Repaired Openable/events.json').read_bytes()).hexdigest())"
python -m zipfile -t ff-demo.zip
python -m zipfile -l ff-demo.zip
```

The ZIP digest varies with timestamps and report content. Compare it to your own `ff-demo SHA256.txt`. The two file digests above are deterministic.

## Automated checks

| Environment | Result | Evidence |
| --- | --- | --- |
| GitHub Actions, Ubuntu, Python 3.12 | 70 passed, 1 skipped, 0 failed. Compilation, 24-module audit and synthetic image test passed. | [Release workflow run #74](https://github.com/pratik-khairnar-sec/ForensicForge/actions/runs/51819583647) |
| Linux, Python 3.12.16, Pillow 13.0.0 and cryptography 50.0.0 | 39 selected regression tests passed, including the optional Ed25519 test. | [Test selection below](#focused-local-check) |
| Windows 11 and WSL2 Kali | The maintainer reported 71 passing tests locally. | [Original release notes and measurements](https://github.com/pratik-khairnar-sec/ForensicForge/blob/36fd2bfde637b9b77820bfd5212637aeb0af4901/README.md#verification--ci-status) |

The minimal CI environment skips the Ed25519 test when `cryptography` is missing. A successful CI run covers the workflow's selected platform and dependencies. The audit prints loaded modules. The synthetic image test checks a small set of files and report outputs.

### Focused local check

From the checkout, run these groups to reproduce the 39-test selection. The Ed25519 case needs the optional `cryptography` package.

```sh
python -m unittest -v test_recovery.RecoveryTests test_recovery.CheckpointTests
python -m unittest -v test_recovery.VDiskAndFSTests test_recovery.ParallelAndStitchTests
python -m unittest -v test_recovery.V51RepairAndNTFSNameTests
python -m unittest -v test_recovery.V4EngineTests.test_ed25519_keygen_seal_verify_and_tamper
python -m unittest -v test_recovery.V511EvidenceIntegrityTests.test_verify_readonly_preserves_paths_and_hashes
python -m unittest -v test_recovery.V511EvidenceIntegrityTests.test_unverified_extension_not_counted_as_verified
python -m unittest -v test_recovery.V511EvidenceIntegrityTests.test_checkpoint_job_isolation_incomplete_offset_and_source_identity
python -m unittest -v test_recovery.V511EvidenceIntegrityTests.test_dd_imager_readback_verify_and_cancel_status
python -m unittest -v test_recovery.V511EvidenceIntegrityTests.test_manifest_uses_jsonl_source_offset_not_filename_regex
python -m unittest -v test_recovery.V511EvidenceIntegrityTests.test_repair_dry_run_and_preserve_originals_history
```

## Integration checks

These observations come from disposable synthetic files and simulated I/O. They describe how components work together in the release build. No physical media was tested.

| Check | Observed result in v5.1.5 | Acceptance criterion for a future regression test |
| --- | --- | --- |
| Recover a PNG at byte 512, then generate the manifest | The nested metadata records 512. The case-level CSV reports `unknown`. | The CSV and JSONL agree on relative path, offset and status. |
| Save a repairable PDF through the inline writer | The input and output differ. Both JSONL digest fields contain the output hash. | Hash the original before repair and track both the original and the saved copy. |
| Carve a PDF with a missing end marker | A readable structure is rebuilt. The later save step records `repair_applied=false`. | Preserve the repair action across both steps. |
| Simulate a read error on the first scan chunk | The block is marked complete. Resuming misses a PNG that a clean scan finds. | Retain failed ranges and retry them. Compare recovered hashes with an uninterrupted run. |
| Simulate a single unreadable sector during imaging | One 512-byte range is zero-filled. The report shows `COMPLETED_WITH_ERRORS` and a matching read-back hash. | Preserve separate read-back and acquisition-completeness fields. |
| Limit acquisition to half of a synthetic file | The requested prefix is saved and the report says `COMPLETE`. | Distinguish completed range from whole-source coverage. |
| Start two acquisitions in one second using a fixed clock | Both runs select the same output path. Cancelling the second can truncate the first. | Allocate a unique path for every image and its reports. |
| Run `full` with `image-only` and mocked collectors | Live OS and VSS calls stay off. A separate persistence collector is still invoked. | Verify that every host collector stays off during image analysis. |

## Maintainer measurements

The [original benchmark table](https://github.com/pratik-khairnar-sec/ForensicForge/blob/36fd2bfde637b9b77820bfd5212637aeb0af4901/README.md#measured-15-gb-benchmarks) reports Windows 11, Python 3.14.7 and a 476 GB NTFS SSD. These are observations from that setup. The synthetic checks above use different inputs.

| Operation | Input | Reported elapsed time | Reported outcome |
| --- | --- | ---: | --- |
| Module audit | Windows and WSL2 | 0.79 s | 24 runtime modules |
| NTFS inspection | Sample of the MFT | 0.54 s | 40 records |
| Carving | 1–5 GB range | Unreported | 13,018 carved files and 959 inline PNG repairs |
| Verification | 2,667-file folder | 6.99 s | 1,705 files reported as verified |
| Repair preview | Same folder | 2.40 s | 1,705 verified |
| Directory repair | Same folder, four workers | 2.51 s | 1,705 verified |
| Dashboard | Six reports present | 0.46 s | Offline HTML generated |

The difference between the 2,667 files in the folder and the 1,705 verified files is 962. The published figures do not give a complete breakdown for those 962 files. A recovery rate requires a known set of originals and a result for each one.

### How to publish a comparable run

1. Build a synthetic image from known files and save their sizes, hashes, paths and offsets separately. Include duplicates, fragmented examples and empty files.
2. Record the commit, OS, Python version, optional packages, storage type, image hash, range, worker count and whether the cache is warm.
3. Run each method in a new folder. Record actual bytes read, wall time, peak memory, read failures and skipped files.
4. Compare recovered bytes with the reference hashes. Count byte-exact matches, usable repairs, false matches, missing files and duplicate instances separately.
5. Publish the fixture recipe, raw counts and median of repeated runs. Include the number of eligible inputs beside each percentage.

## Roadmap

The following items reflect the project's published plans. Versions indicate targets.

| Target | Work |
| --- | --- |
| 5.2 | NTFS parent directories and fragmented records, FAT chain traversal and streaming recovery |
| 5.3 | Recovery Inspector with previews, filters, a case database and original-versus-repaired comparisons |
| 5.4 | Multi-fragment reconstruction and scanner performance work |
| 6.0 | Modular development sources with a single-file release build and broader regression coverage |

See [Contributing](../CONTRIBUTING.md) for the information to include with a test case.
