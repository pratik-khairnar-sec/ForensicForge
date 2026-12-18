#!/usr/bin/env bash
set -euo pipefail

echo "[*] Installing Kali Linux system forensic dependencies for ForensicForge..."
sudo apt-get update -y
sudo apt-get install -y python3 python3-tk python3-pip sleuthkit smartmontools android-tools-adb util-linux

echo "[*] Running ForensicForge self-test..."
python3 "forensic_integrations_and_tests.py"
echo "[+] Ready! Launch with: sudo python3 \"Universal Forensic Recovery Suite.py\" --mode web"
