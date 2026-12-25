# Validation and benchmarks

[ForensicForge](../README.md) · [Recovery guide](RECOVERY.md) · [Command reference](REFERENCE.md)

The release results below refer to [v5.1.6 at `11f854e`](https://github.com/pratik-khairnar-sec/ForensicForge/commit/11f854eda036f666f3cbd2fb808de94b5d580c82). The [current CI workflow](../.github/workflows/ci.yml) and [regression suite](../test_recovery.py) are available for inspection.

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

The [v5.1.6 CI run](https://github.com/pratik-khairnar-sec/ForensicForge/actions/runs/51822551880) defines six jobs on Python 3.12. Each job checks compilation, runs the regression suite, audits embedded engines and runs the synthetic image test. The full profile adds `cryptography` for Ed25519. The minimal profile can skip that test.

| Verification | Observed result |
| --- | --- |
| Full profile | [Ubuntu](https://github.com/pratik-khairnar-sec/ForensicForge/actions/runs/51822551880/job/160212631550), [Windows](https://github.com/pratik-khairnar-sec/ForensicForge/actions/runs/51822551880/job/160212631893) and [macOS](https://github.com/pratik-khairnar-sec/ForensicForge/actions/runs/51822551880/job/160212631905) each passed 79 tests. |
| Minimal profile | [Ubuntu](https://github.com/pratik-khairnar-sec/ForensicForge/actions/runs/51822551880/job/160212631843) and [Windows](https://github.com/pratik-khairnar-sec/ForensicForge/actions/runs/51822551880/job/160212631894) each passed 78 with one skip. See the [macOS job](https://github.com/pratik-khairnar-sec/ForensicForge/actions/runs/51822551880/job/160212631960) for its current result. |
| Local recovery checks | 47 selected tests passed on Linux with Python 3.12.16, Pillow 13.0.0 and cryptography 50.0.0. All 24 embedded modules loaded. |
| Published container | [Package workflow](https://github.com/pratik-khairnar-sec/ForensicForge/actions/runs/51822551886) published version 5.1.6. The audit on the matching `latest` digest loaded 24 modules. |

### Release identifiers

These identifiers come from the [release metadata](https://github.com/pratik-khairnar-sec/ForensicForge/releases/tag/v5.1.6) and container publishing log. Check the identity of the artifact you actually use.

| Artifact | SHA-256 |
| --- | --- |
| Windows `ForensicForge.exe` | `238bfc15264c32f0069982411b813106217086eec5656ec6bc6f87cd38262f5e` |
| Container manifest list | `753dfea1e1aba86dfd420b6966b886ad334b1ae4ac698d3941aba8b4bd7da2db` |

The local checks used the Python source and disposable files. They did not run the Windows executable, access physical media or measure device throughput.

### Focused local check

Run these groups from the repository root to reproduce the 47-test selection. The last group contains eight v5.1.6 regression tests. Install the optional `cryptography` dependency for the Ed25519 case.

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
python -m unittest -v test_recovery.V516ReliabilityRegressionTests
```

## Integration checks

The [v5.1.5 observations](https://github.com/pratik-khairnar-sec/ForensicForge/blob/2e4d765c0f5b4290fa317d73d29902931357cd1e/docs/VALIDATION.md#integration-checks) provide the baseline. These v5.1.6 checks use synthetic inputs, a fixed clock and simulated I/O where indicated.

| Check | Result in 5.1.6 |
| --- | --- |
| Two acquisitions with the same timestamp | The second used a different name. Cancelling it left the first 2,048 bytes and their digest intact. |
| Read 1,024 of 2,048 bytes | The report recorded `RANGE_COMPLETED`, 50% coverage and `PARTIAL` source completeness. |
| Simulate one unreadable sector | 512 bytes were zero-filled. Length coverage was 100%, read-back was `VERIFIED` and the source was `PARTIAL`. |
| First read fails, scan finishes, then resume | One failed range was recorded. The retry cleared it and recovered the same PNG digest as a fresh scan. See the separate cancellation case below. |
| PNG found at byte 512 | Metadata and the case CSV both identified offset 512. |
| PDF missing its end marker | The recorded input digest covered the original candidate including padding. The saved digest differed, `repair_applied` was true and the CSV recorded the repair. |
| Direct `full` with `image-only` | None of the three mocked collectors for live OS, VSS and host persistence ran. |
| Export the same ZIP twice | Both `ff-demo.zip` and `ff-demo_1.zip` contained five members, passed CRC checks and matched their own SHA-256 manifests. |
| Web repair control | The regression test inspects the handler source for separate verify and repair branches. A browser click followed by a file comparison would provide stronger coverage. |

## Recovery regression checks

### Read error followed by cancellation

In the v5.1.6 release a stopped scan could resume past an unreadable range and report completion with files missing. The current source retries the earliest pending position. A checkpoint that has already lost the error record still requires a fresh scan.

1. Create a disposable image with 512 zero bytes, the test suite's synthetic PNG and 4,096 trailing zero bytes. Run a clean forward carve with checkpoints and keep the PNG digest as a reference.
2. Use a second output folder. Simulate one read error on the first large scan read. Set the stop event on that same error, before the next iteration. Leave the source unchanged.
3. Confirm the checkpoint reports `stopped` and one failed range. Resume with normal reads, the same range, direction and destination.
4. Compare the file count and digests with the reference. Repeat once more in a separate folder with the read error alone as a control.

| Path | Final job state | Failed ranges | Saved PNGs |
| --- | --- | ---: | ---: |
| Clean scan | `completed` | 0 | 1 |
| Read error, finish, resume | `completed` | 0 | 1 |
| Read error, cancel, resume in v5.1.6 | `completed` | 0 | 0 |
| Read error, cancel, resume with current source | `completed` | 0 | 1 |

**Acceptance test.** The stopped block must retain the earliest unresolved read position. After a successful retry the PNG digest must match the clean scan. An unreadable range must stay visible until a successful read covers it.

### Duplicate file locations

Two identical PNGs started at offsets 512 and 4,608 in a synthetic image. The v5.1.6 release retained only the first location. With the current source, the primary JSONL and CSV retain 512. The additional locations JSONL records 4,608 with the same SHA-256 digest. Replaying the block still produces one file and two locations.

**Acceptance test.** Store the bytes once and retain both source offsets as occurrences associated with the same digest. Report unique files and source occurrences separately.

### Reproduce the source checks

```sh
python -m unittest -v test_recovery.ImageResumeTests test_recovery.DistributionTests
python -m unittest -v test_recovery.WebSecurityTests.test_web_repair_preserves_original_and_writes_history
```

The repair test submits a request to the local web handler, compares the original and repaired files and verifies both hashes in the history. The drive test captures the forwarded command with a mock. The version test compares the Dockerfile label with the source.

### Remaining checks

- **Web repair.** Compare the original file and the saved copy after a real button click. Verify the history and the paths reported by the UI.
- **WSL drive forwarding.** Confirm `--resume` and `--scope` on a real WSL2 host using disposable media.
- **Releases.** Check the image label after a local build and verify the next published digest.

## Maintainer measurements

These figures come from v5.1.5. Use them as a historical baseline.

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
