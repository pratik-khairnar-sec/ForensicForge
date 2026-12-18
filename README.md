![ForensicForge — Digital Forensics and Memory Triage](assets/banner.png)

# ForensicForge

Recover files from disk images, inspect memory dumps and review recovered artifacts in a timeline. The Python entry point bundles the core modules. External tools are optional for the basic image test.

[Quick start](#quick-start) · [Installation](#installation--quick-start) · [Poster](assets/poster.png) · [Changelog](CHANGELOG.md)

## Quick start

Use Python 3.10+ from the repository root. On Linux, substitute `python3` for `python`.

```sh
python ForensicForge.py --mode audit
python -m unittest -v test_recovery
python -c "import ForensicForge, forensic_integrations_and_tests as fit; fit.run_synthetic_self_test()"
```

The audit shows which modules load and which external programs are available. The self-test creates temporary fixtures, checks recovery of PNG, PDF, DOCX and JSON samples, and checks for these reports.

| Output | What to review |
| --- | --- |
| `Forensic_Evidence_Manifest.csv` | Inventory of recovered artifacts |
| `Forensic_MACB_SuperTimeline.csv` | File timestamps and event order |
| `Forensic_Executive_Report.html` | Summary for case review |

The fixtures are removed when the test ends. A passing test covers these examples only. Fragmented files and damaged headers can produce partial or misleading results.

> **Preserve the source.** Work on a verified copy and save results to a separate destination. Record source hashes before and after analysis. Sanitization overwrites data. Never run it on evidence.

## Installation & Quick Start

### Kali Linux / Debian / Ubuntu / WSL2
```bash
git clone https://github.com/pratik-khairnar-sec/ForensicForge.git
cd ForensicForge
chmod +x install.sh && ./install.sh

# Launch interactive terminal wizard
forensicforge

# Or with root for raw block devices (/dev/sdX, /dev/nvmeXnY)
sudo forensicforge
```

### Windows (Run as Administrator for raw physical disks)
```powershell
git clone https://github.com/pratik-khairnar-sec/ForensicForge.git
cd ForensicForge

# Interactive terminal wizard
python ForensicForge.py

# Optional Desktop GUI
python ForensicForge.py --gui
```

---

## Command reference

Run `python ForensicForge.py --help` for arguments and modes. Use a fresh output folder for each case. When two different recovered files share a destination, the recovery writer adds a numeric suffix to preserve the existing file.

## Author

**Pratik Sanjay Khairnar** (`@pratikkhairnarsec`)  
Portfolio: [pratikkhairnarsec.web.app](https://pratikkhairnarsec.web.app/) · GitHub: [@pratik-khairnar-sec](https://github.com/pratik-khairnar-sec) · X: [@PratikSec](https://x.com/PratikSec)
