r"""
Live OS, Shadow Copy & YARA-Style Artifact Triage Module
Companion to Universal Forensic Recovery Suite (Windows & Kali Linux)
"""

import os
import platform
import re
import subprocess
import time

IS_WIN = platform.system() == "Windows"


def collect_live_system_triage(out_dir, log_fn=print):
    os.makedirs(out_dir, exist_ok=True)
    rep = os.path.join(out_dir, "Forensic_Live_OS_Triage.txt")
    sections = []

    cmds = [
        ("SYSTEM_INFO", ["systeminfo"] if IS_WIN else ["uname", "-a"]),
        ("PROCESSES", ["tasklist", "/v"] if IS_WIN else ["ps", "auxww"]),
        ("NETWORK_CONNS", ["netstat", "-ano"] if IS_WIN else ["ss", "-tulnp"]),
        ("USB_AND_VOLUMES", ["powershell", "-NoProfile", "-Command",
                             "Get-Disk | Select Number,FriendlyName,BusType,SerialNumber,Size | Format-Table -AutoSize"]
         if IS_WIN else ["lsblk", "-o", "NAME,SIZE,FSTYPE,TRAN,SERIAL,MOUNTPOINT"]),
        ("SHADOW_COPIES", ["vssadmin", "list", "shadows"] if IS_WIN else ["df", "-h"]),
        ("USB_HISTORY", ["reg", "query", r"HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR"] if IS_WIN else ["lsusb"]),
    ]

    for title, cmd in cmds:
        try:
            out = subprocess.check_output(cmd, text=True, stderr=subprocess.STDOUT, timeout=15)
        except Exception as e:
            out = f"Error: {e}"
        sections.append(f"=== {title} ===\n{out.strip()}\n")
        log_fn(f"[LIVE TRIAGE] Collected {title}")

    with open(rep, "w", encoding="utf-8", errors="replace") as f:
        f.write(f"Generated: {time.strftime('%Y-%m-%d %H:%M:%S')}\n\n" + "\n".join(sections))
    log_fn(f"[LIVE TRIAGE] Saved -> {rep}")
    return rep


def scan_recovered_yara_style(root_dir, log_fn=print):
    rules = {
        "PEM_Private_Key": re.compile(rb"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
        "AWS_Access_Key": re.compile(rb"AKIA[0-9A-Z]{16}"),
        "GitHub_Token": re.compile(rb"gh[pousr]_[A-Za-z0-9_]{36,}"),
        "JWT_Token": re.compile(rb"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
        "Suspicious_Eval_Exec": re.compile(rb"(?:eval\(|exec\(|Runtime\.getRuntime\(\)\.exec|subprocess\.Popen)"),
        "Cyber_Keywords": re.compile(rb"(?i)(?:linkedin|cybersecurity|offensive|pentest|burpsuite|exploit|payload)"),
    }
    hits = []
    for dp, _, fns in os.walk(root_dir):
        if "_Corrupt_Or_Partial" in dp:
            continue
        for fn in fns:
            if fn.startswith("Forensic_"):
                continue
            p = os.path.join(dp, fn)
            try:
                if os.path.getsize(p) > 25 * 1024 * 1024:
                    continue
                with open(p, "rb") as f:
                    data = f.read()
                for rname, pat in rules.items():
                    if pat.search(data):
                        hits.append(f"[{rname}] {p}")
            except Exception:
                continue
    out_p = os.path.join(root_dir, "Forensic_YARA_Pattern_Hits.txt")
    with open(out_p, "w", encoding="utf-8") as f:
        f.write("\n".join(hits) + "\n")
    log_fn(f"[YARA-STYLE SCAN] {len(hits)} pattern hits -> {out_p}")
    return len(hits)
