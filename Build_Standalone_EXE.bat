@echo off
cd /d "%~dp0"
python -m PyInstaller --onefile --name "RedTeam_Forensic_Suite" "Universal Forensic Recovery Suite.py"
pause
