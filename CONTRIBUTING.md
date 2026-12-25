# Contributing to ForensicForge

Contributions that improve DFIR accuracy, format coverage, performance, or security are welcome.

## Guiding Principles

- **Zero mandatory external deps for core suite:** Keep core functionality working on Python 3.10+ standard library. Optional packages (`cryptography`, `Pillow`, `yara-python`, `pyewf-python`, `volatility3`) must degrade gracefully when absent.
- **Additive & backwards-compatible:** Do not remove existing CLI modes, engines, or safety guards without clear justification.
- **Evidence-preserving defaults:** Read-only on sources, collision-safe writes (`save_dedup`), and strict value redaction for secrets (`cloud-audit`).

## Local Verification

```bash
python -m py_compile ForensicForge.py
python -m unittest -v test_recovery
python ForensicForge.py --mode audit --no-banner
python -c "import ForensicForge, forensic_integrations_and_tests as fit; fit.run_synthetic_self_test()"
```

## Pull Request Checklist

- All unit & security tests in `test_recovery.py` pass on Python 3.10+.
- No hardcoded user paths, credentials, tokens, or binary build outputs committed.
- Update `CHANGELOG.md` and `README.md` for new CLI modes or engines.
