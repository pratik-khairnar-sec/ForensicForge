#!/usr/bin/env bash
set -euo pipefail

echo "[*] Installing Kali Linux dependencies for ForensicForge..."
sudo apt-get update -y
sudo apt-get install -y python3 python3-tk python3-pip sleuthkit smartmontools android-tools-adb testdisk util-linux

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
sudo mkdir -p /opt/forensicforge
sudo cp "$SCRIPT_DIR/ForensicForge.py" /opt/forensicforge/ForensicForge.py
sudo chmod 755 /opt/forensicforge/ForensicForge.py

sudo tee /usr/local/bin/forensicforge >/dev/null <<'EOF'
#!/usr/bin/env bash
exec python3 /opt/forensicforge/ForensicForge.py "$@"
EOF
sudo chmod 755 /usr/local/bin/forensicforge

echo "[*] Verifying ForensicForge internal engines..."
forensicforge --mode audit
echo "[+] Ready! Launch APEX Kali GUI with: forensicforge   (or: sudo forensicforge)"
