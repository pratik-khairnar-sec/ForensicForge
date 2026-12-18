r"""
Evidence Integrity, Malware/Packing Triage, EXIF/Stego & Live RAM Acquisition Module
Companion to Universal Forensic Recovery Suite (Windows & Kali Linux)
"""

import csv
import hashlib
import math
import os
import platform
import re
import shutil
import subprocess
import time

IS_WIN = platform.system() == "Windows"


def _entropy(data):
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts if c)


def generate_evidence_manifest(out_dir, log_fn=print):
    csv_path = os.path.join(out_dir, "Forensic_Evidence_Manifest.csv")
    rows = []
    for dp, _, fns in os.walk(out_dir):
        if "_Corrupt_Or_Partial" in dp:
            continue
        for fn in fns:
            if fn.startswith("Forensic_"):
                continue
            p = os.path.join(dp, fn)
            try:
                sz = os.path.getsize(p)
                h_sha, h_md5 = hashlib.sha256(), hashlib.md5()
                with open(p, "rb") as f:
                    while True:
                        blk = f.read(1024 * 1024)
                        if not blk:
                            break
                        h_sha.update(blk)
                        h_md5.update(blk)
                m = re.search(r"_(\d+)\.", fn)
                raw_off = m.group(1) if m else "N/A"
                rows.append([os.path.relpath(p, out_dir), sz, raw_off, h_sha.hexdigest(), h_md5.hexdigest()])
            except Exception:
                continue
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["RelativePath", "Bytes", "SourceOffset", "SHA256", "MD5"])
        w.writerows(rows)
    log_fn(f"[CHAIN OF CUSTODY] Hashed {len(rows)} files -> {csv_path}")
    return len(rows)


def triage_pe_elf_malware(out_dir, log_fn=print):
    rep = os.path.join(out_dir, "Forensic_Malware_Triage.txt")
    sus_apis = [b"VirtualAlloc", b"WriteProcessMemory", b"CreateRemoteThread", b"NtUnmapViewOfSection", b"LD_PRELOAD", b"ptrace"]
    findings = []
    for dp, _, fns in os.walk(out_dir):
        if "_Corrupt_Or_Partial" in dp:
            continue
        for fn in fns:
            if not fn.lower().endswith((".exe", ".dll", ".elf")):
                continue
            p = os.path.join(dp, fn)
            try:
                with open(p, "rb") as f:
                    data = f.read(16 * 1024 * 1024)
                ent = _entropy(data)
                hits = [a.decode() for a in sus_apis if a in data]
                if ent > 7.2 or hits:
                    findings.append(f"{os.path.relpath(p, out_dir)} | entropy={ent:.2f} {'[PACKED]' if ent > 7.2 else ''} | apis={hits}")
            except Exception:
                continue
    with open(rep, "w", encoding="utf-8") as f:
        f.write("\n".join(findings) + "\n")
    log_fn(f"[MALWARE TRIAGE] Flagged {len(findings)} binaries -> {rep}")
    return len(findings)


def extract_exif_and_stego(out_dir, log_fn=print):
    rep = os.path.join(out_dir, "Forensic_EXIF_Stego_Report.txt")
    lines = []
    for dp, _, fns in os.walk(out_dir):
        if "_Corrupt_Or_Partial" in dp:
            continue
        for fn in fns:
            if not fn.lower().endswith((".jpg", ".jpeg")):
                continue
            p = os.path.join(dp, fn)
            try:
                with open(p, "rb") as f:
                    data = f.read()
                has_exif = b"Exif\x00\x00" in data[:65536]
                eoi = data.rfind(b"\xff\xd9")
                trailing = (len(data) - (eoi + 2)) if eoi != -1 else 0
                if has_exif or trailing > 16:
                    lines.append(f"{os.path.relpath(p, out_dir)} | EXIF={has_exif} | trailing_bytes_after_EOI={trailing}")
            except Exception:
                continue
    with open(rep, "w", encoding="utf-8") as f:
        f.write("\n".join(lines[:5000]) + "\n")
    log_fn(f"[EXIF & STEGO] Analyzed JPGs, {len(lines)} hits -> {rep}")
    return len(lines)


def acquire_live_ram(out_dir, log_fn=print):
    os.makedirs(out_dir, exist_ok=True)
    out_raw = os.path.join(out_dir, f"Live_RAM_{time.strftime('%Y%m%d_%H%M%S')}.raw")
    if IS_WIN:
        winpmem = shutil.which("winpmem_mini_x64_rc2.exe") or shutil.which("winpmem.exe")
        if winpmem:
            subprocess.Popen([winpmem, out_raw])
            log_fn(f"[RAM ACQUISITION] Started WinPmem -> {out_raw}")
            return out_raw
        log_fn("[RAM ACQUISITION] Place winpmem.exe on PATH for Windows physical RAM capture.")
    else:
        log_fn("[RAM ACQUISITION] On Kali/Linux, load LiME kernel module or use AVML -> " + out_raw)
    return None


def batch_rename_with_metadata(root_dir, resolve_fn, log_fn=print):
    renamed = 0
    for dp, _, fns in os.walk(root_dir):
        if "_Corrupt_Or_Partial" in dp:
            continue
        for fn in fns:
            if not fn.startswith(("carved_", "ultra_", "img_")):
                continue
            p = os.path.join(dp, fn)
            try:
                with open(p, "rb") as f:
                    data = f.read(2 * 1024 * 1024)
                new_p, ts = resolve_fn(p, data)
                if new_p != p and not os.path.exists(new_p):
                    os.rename(p, new_p)
                    p = new_p
                    renamed += 1
                if ts and ts > 0:
                    os.utime(p, (ts, ts))
            except Exception:
                continue
    log_fn(f"[META ORGANIZER] Renamed & timestamped {renamed} recovered files in {root_dir}")
    return renamed


def dedup_existing_folder(root_dir, log_fn=print):
    seen, removed, saved_bytes = set(), 0, 0
    for dp, _, fns in os.walk(root_dir):
        if "_Corrupt_Or_Partial" in dp:
            continue
        for fn in fns:
            if fn.startswith("Forensic_"):
                continue
            p = os.path.join(dp, fn)
            try:
                sz = os.path.getsize(p)
                h = hashlib.sha256()
                with open(p, "rb") as f:
                    while True:
                        blk = f.read(1024 * 1024)
                        if not blk:
                            break
                        h.update(blk)
                dig = h.digest()
                if dig in seen:
                    os.remove(p)
                    removed += 1
                    saved_bytes += sz
                else:
                    seen.add(dig)
            except Exception:
                continue
    log_fn(f"[DEDUP CLEANER] Removed {removed} exact SHA-256 duplicates ({saved_bytes / (1024*1024):.2f} MB freed)")
    return removed, saved_bytes
