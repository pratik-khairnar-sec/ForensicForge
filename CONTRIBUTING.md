# Contributing to ForensicForge

Contributions that improve recovery accuracy, filesystem depth, validation honesty, performance, or security are welcome.

## Engineering Principles

- **Zero mandatory external dependencies for core features:** Keep the core suite running on Python 3.10+ standard library. Optional packages (`cryptography`, `Pillow`, `yara-python`, `pyewf-python`, `volatility3`) must degrade gracefully when absent.
- **Additive & backwards-compatible:** Do not remove existing CLI modes, embedded engines, or safety interlocks.
- **Evidence-preserving defaults:** Treat source media read-only, avoid destructive mutations in verification modes, preserve originals during repair, use collision-safe writes (`save_dedup()`), and redact exposed secrets (`cloud-audit`).
- **Honest status reporting:** Never classify unsupported or unreadable artifacts as `VERIFIED`. Use the 8-status taxonomy (`VERIFIED`, `REPAIRED`, `PARTIAL`, `CORRUPTED`, `UNVERIFIED`, `TYPE_MISMATCH`, `READ_ERROR`, `EMPTY`).

## Local Verification

```bash
python -m py_compile ForensicForge.py test_recovery.py
python -m unittest -v test_recovery.py
python ForensicForge.py --mode audit --no-banner
python -c "import ForensicForge as ff; ff.fit.run_synthetic_self_test()"
```

## Pull Request Checklist

- All unit & security regression tests in `test_recovery.py` pass on Python 3.10+ (Windows and Linux/WSL2 when possible).
- No hardcoded user paths, credentials, tokens, or binary build outputs committed.
- `CHANGELOG.md`, `README.md`, and `SECURITY.md` updated for new modes, flags, or behavioral changes.
- Any destructive mode (`sanitize`) retains OS-drive blocks, explicit confirmation tokens, and safe `no` defaults.
