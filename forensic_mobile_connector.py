r"""
Mobile Device Connector (Android MTP/ADB & iPhone MTP)
Companion to Universal Forensic Recovery Suite
"""

import os
import platform
import shutil
import sqlite3
import subprocess
import zipfile

IS_WIN = platform.system() == "Windows"


def list_mobile_devices():
    mobiles = []
    if IS_WIN:
        ps = (
            "$sh = New-Object -ComObject Shell.Application; "
            "$sh.Namespace(17).Items() | Where-Object { $_.Path -like '::*' -or $_.Type -like '*Phone*' -or $_.Type -like '*Portable*' -or $_.Name -match 'iPhone|Android|Vivo|Samsung|Pixel|OnePlus|Xiaomi|Redmi|Realme' } | "
            "ForEach-Object { $_.Name }"
        )
        try:
            out = subprocess.check_output(["powershell", "-NoProfile", "-Command", ps], text=True, timeout=6)
            for line in out.splitlines():
                name = line.strip()
                if name and name not in ("Linux", "Network"):
                    mobiles.append({"device": f"MTP:{name}", "label": f"MOBILE (MTP): {name}", "size_gb": 64})
        except Exception:
            pass
    adb = shutil.which("adb")
    if adb:
        try:
            out = subprocess.check_output([adb, "devices"], text=True, timeout=5)
            for line in out.splitlines()[1:]:
                if "\tdevice" in line:
                    serial = line.split("\t")[0].strip()
                    mobiles.append({"device": f"ADB:{serial}", "label": f"ANDROID (ADB): {serial}", "size_gb": 64})
        except Exception:
            pass
    return mobiles


def extract_mobile_device(device_id, out_dir, log_fn=print):
    os.makedirs(out_dir, exist_ok=True)
    if device_id.startswith("ADB:"):
        serial = device_id[4:]
        adb = shutil.which("adb")
        if not adb:
            log_fn("[MOBILE ADB] adb not found on PATH.")
            return 0
        for remote in ["/sdcard/DCIM", "/sdcard/Download", "/sdcard/Documents"]:
            dest = os.path.join(out_dir, "Mobile_ADB_" + os.path.basename(remote))
            log_fn(f"[MOBILE ADB] Pulling {remote} -> {dest}")
            try:
                subprocess.run([adb, "-s", serial, "pull", remote, dest], timeout=300, check=False)
            except Exception as e:
                log_fn(f"[MOBILE ADB] {remote} error: {e}")
        return 1

    if device_id.startswith("MTP:") and IS_WIN:
        dev_name = device_id[4:].replace("'", "''")
        dest_dir = os.path.join(out_dir, f"Mobile_MTP_{dev_name.replace(' ', '_')}")
        os.makedirs(dest_dir, exist_ok=True)
        ps = (
            f"$sh = New-Object -ComObject Shell.Application; "
            f"$dev = $sh.Namespace(17).Items() | Where-Object {{ $_.Name -eq '{dev_name}' }} | Select-Object -First 1; "
            f"if ($dev) {{ "
            f"  $dst = $sh.Namespace('{dest_dir}'); "
            f"  foreach ($sub in $dev.GetFolder.Items()) {{ "
            f"    foreach ($f in $sub.GetFolder.Items()) {{ "
            f"      if ($f.Name -match 'DCIM|Download|Documents|Pictures') {{ $dst.CopyHere($f, 16) }} "
            f"    }} "
            f"  }} "
            f"}}"
        )
        log_fn(f"[MOBILE MTP] Copying DCIM/Download/Documents/Pictures from {dev_name} -> {dest_dir}")
        try:
            subprocess.run(["powershell", "-NoProfile", "-Command", ps], timeout=600, check=False)
        except Exception as e:
            log_fn(f"[MOBILE MTP] Error: {e}")
        return 1
    return 0


def analyze_mobile_backups_and_apks(root_dir, log_fn=print):
    """Restores iOS Manifest.db filenames & audits extracted Android APKs for high-risk permissions."""
    rep = os.path.join(root_dir, "Forensic_Mobile_APK_And_iOS_Report.txt")
    lines = []
    sus_perms = [b"READ_SMS", b"RECORD_AUDIO", b"ACCESS_FINE_LOCATION", b"READ_CONTACTS", b"SYSTEM_ALERT_WINDOW", b"RECEIVE_BOOT_COMPLETED"]
    for dp, _, fns in os.walk(root_dir):
        for fn in fns:
            p = os.path.join(dp, fn)
            low = fn.lower()
            if low == "manifest.db":
                try:
                    con = sqlite3.connect(f"file:{p}?mode=ro", uri=True)
                    for file_id, domain, rel in con.execute("SELECT fileID, domain, relativePath FROM Files LIMIT 200"):
                        lines.append(f"[iOS_Manifest] {file_id} -> {domain}/{rel}")
                    con.close()
                except Exception:
                    pass
            elif low.endswith(".apk"):
                try:
                    with zipfile.ZipFile(p, "r") as zf:
                        if "AndroidManifest.xml" in zf.namelist():
                            raw = zf.read("AndroidManifest.xml")
                            found = [sp.decode() for sp in sus_perms if sp in raw]
                            if found:
                                lines.append(f"[APK_RISK] {fn} -> {found}")
                except Exception:
                    pass
    if lines:
        with open(rep, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        log_fn(f"[MOBILE FORENSICS] Logged {len(lines)} iOS/APK findings -> {rep}")
    return len(lines)
