# Contributing to ForensicForge

A small example with a known result makes a recovery change easier to review. Start with a synthetic input that another contributor can recreate.

## Report a problem

Use the [issue templates](https://github.com/pratik-khairnar-sec/ForensicForge/issues/new/choose) for reproducible bugs and feature ideas. Follow the [security policy](SECURITY.md) for sensitive reports.

Include the release or commit, operating system, Python version, interface, optional dependencies and exact mode. Remove personal paths, device identifiers and private information. For recovery discrepancies, include the expected byte count, observed status and source of the expected result.

| Area | Helpful evidence |
| --- | --- |
| File recovery | Synthetic image layout, known offsets, expected recovered hashes and missing files |
| Repair or verification | Before/after hashes, reported action, actual files created and whether the original stayed in place |
| Checkpoints | Where the run stopped, which ranges failed and how the final inventory compares with a clean run |
| Imaging | Expected size, captured length, read-back result and simulated unreadable ranges |
| Performance | Input size, filesystem, storage type, worker count and repeatable timings |

## Prepare a change

1. Keep the core usable with Python 3.10+ and the standard library. Handle optional packages gracefully when they are missing.
2. Preserve the single-file distribution, existing CLI modes and safety interlocks. Describe any proposed compatibility change explicitly.
3. Use temporary directories and synthetic files for tests. Keep the original source unchanged. Exercise cancellation, read errors and filename collisions where relevant.
4. Add a regression case to [test_recovery.py](test_recovery.py). For a multi-stage change, exercise the path from input to report. For example, compare a carved file's actual offset with its final CSV row.
5. Update the [command reference](docs/REFERENCE.md), [recovery guide](docs/RECOVERY.md), [changelog](CHANGELOG.md) and safety notes where the behavior changes.

## Check locally

From the repository root in a disposable development environment, run the project checks.

```sh
python -m py_compile ForensicForge.py test_recovery.py
python -m unittest -v test_recovery
python ForensicForge.py --mode audit --no-banner
python -c "import ForensicForge as ff; ff.fit.run_synthetic_self_test()"
```

Record passed, skipped and failed tests separately. The [workflow](.github/workflows/ci.yml) runs Python 3.12 on Ubuntu, Windows and macOS. Automatic runs use macOS 26 on Intel. Select **Use Apple silicon** in a manual workflow run to exercise the ARM runner pool. Each OS has a minimal configuration and a full configuration that installs `cryptography`. Both macOS checks run on the same machine. The minimal check uses `python -S` to exclude site packages. Include the platform and dependency set with each result. The [validation guide](docs/VALIDATION.md) includes a smaller recovery-focused selection and benchmark procedure.

## Open a pull request

- Explain which user-visible result changes and how you confirmed it. Check [recovery regression checks](docs/VALIDATION.md#recovery-regression-checks) for an example of a measurable acceptance test.
- Include test output or the relevant CI run. State what you could not verify.
- For documentation, run examples against synthetic inputs and check links and images in the rendered page.
- Exclude private evidence, credentials, local machine paths, generated case reports and build products.
