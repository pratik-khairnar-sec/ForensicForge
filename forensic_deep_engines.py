r"""
Deep DFIR Forensics Engines — Companion Module for Universal Forensic Recovery Suite
Includes:
  - exFAT & FAT32 Deleted Directory Entry Undelete Engines
  - Shannon Entropy & Hidden Encrypted Container (BitLocker/LUKS/VeraCrypt) Detector
  - PCAP / PCAPNG Packet Capture Carver & Header Walker
  - Carved SQLite Browser History / Downloads Timeline Extractor
  - Self-Contained HTML Executive Forensic Report Generator
"""

import html
import math
import os
import re
import sqlite3
import struct
import time


def shannon_entropy(data):
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    ent = 0.0
    for c in counts:
        if c:
            p = c / n
            ent -= p * math.log2(p)
    return ent


def detect_encrypted_containers(device, end_gb=120, log_fn=print, stop_ev=None):
    fd = os.open(device, os.O_RDONLY | getattr(os, "O_BINARY", 0))
    high_ent_zones = []
    luks_hits = []
    bitlocker_hits = []
    log_fn(f"=== Shannon Entropy & Encrypted Container Scan on {device} (0..{end_gb} GB) ===")
    for gb in range(0, end_gb + 1, 1):
        if stop_ev and stop_ev.is_set():
            break
        off = gb * 1024 * 1024 * 1024
        try:
            os.lseek(fd, off, os.SEEK_SET)
            buf = os.read(fd, 1024 * 1024)
        except Exception:
            break
        if not buf:
            break
        if b"LUKS\xba\xbe" in buf:
            luks_hits.append(gb)
            log_fn(f"[LUKS] Header detected near {gb} GB")
        if b"-FVE-FS-" in buf:
            bitlocker_hits.append(gb)
            log_fn(f"[BitLocker] FVE header detected near {gb} GB")
        ent = shannon_entropy(buf[:65536])
        if ent >= 7.98:
            high_ent_zones.append((gb, round(ent, 4)))
    os.close(fd)
    log_fn(f"High-entropy (>7.98) zones: {len(high_ent_zones)} GB markers | LUKS={luks_hits} | BitLocker={bitlocker_hits}")
    return {"high_entropy": high_ent_zones, "luks": luks_hits, "bitlocker": bitlocker_hits}


def undelete_exfat_entries(device, out_dir, log_fn=print):
    fd = os.open(device, os.O_RDONLY | getattr(os, "O_BINARY", 0))
    os.lseek(fd, 0, os.SEEK_SET)
    vbr = os.read(fd, 512)
    if vbr[3:11] != b"EXFAT   ":
        os.close(fd)
        return 0
    heap_off = struct.unpack_from("<I", vbr, 88)[0]
    root_cl = struct.unpack_from("<I", vbr, 96)[0]
    bps = 1 << vbr[108]
    csz = bps * (1 << vbr[109])
    undel_dir = os.path.join(out_dir, "_exFAT_Undeleted")
    os.makedirs(undel_dir, exist_ok=True)

    def cl_off(c):
        return (heap_off * bps) + ((c - 2) * csz)

    os.lseek(fd, cl_off(root_cl), os.SEEK_SET)
    rdata = os.read(fd, csz * 8)
    recovered = 0
    i = 0
    while i + 32 <= len(rdata):
        if rdata[i] == 0x05:  # Deleted File Entry
            sc = rdata[i + 1]
            parts, fc, dl = [], 0, 0
            for j in range(1, min(sc + 1, 20)):
                o = i + j * 32
                if o + 32 > len(rdata):
                    break
                if rdata[o] in (0x40, 0xC0):
                    fc = struct.unpack_from("<I", rdata, o + 20)[0]
                    dl = struct.unpack_from("<Q", rdata, o + 24)[0]
                elif rdata[o] in (0x41, 0xC1):
                    parts.append(rdata[o + 2:o + 32].decode("utf-16le", errors="ignore").rstrip("\x00"))
            name = re.sub(r'[<>:"/\\|?*]', "_", "".join(parts).strip())
            if name and fc >= 2 and 0 < dl <= 256 * 1024 * 1024:
                os.lseek(fd, cl_off(fc), os.SEEK_SET)
                head = os.read(fd, 512)
                if any(b != 0 for b in head):
                    dest = os.path.join(undel_dir, name)
                    if not os.path.exists(dest):
                        os.lseek(fd, cl_off(fc), os.SEEK_SET)
                        rem = dl
                        with open(dest, "wb") as out:
                            while rem > 0:
                                to_rd = min(4 * 1024 * 1024, ((rem + 511) // 512) * 512)
                                blk = os.read(fd, to_rd)
                                if not blk:
                                    break
                                out.write(blk[:rem])
                                rem -= len(blk[:rem])
                        recovered += 1
                        log_fn(f"[exFAT UNDELETE] {name} ({dl} bytes)")
            i += (sc + 1) * 32
            continue
        i += 32
    os.close(fd)
    return recovered


def undelete_fat32_entries(device, out_dir, log_fn=print):
    fd = os.open(device, os.O_RDONLY | getattr(os, "O_BINARY", 0))
    os.lseek(fd, 0, os.SEEK_SET)
    vbr = os.read(fd, 512)
    if b"FAT32" not in vbr[82:87]:
        os.close(fd)
        return 0
    bps = struct.unpack_from("<H", vbr, 11)[0]
    spc = vbr[13]
    resv = struct.unpack_from("<H", vbr, 14)[0]
    nfats = vbr[16]
    fatsz = struct.unpack_from("<I", vbr, 36)[0]
    root_cl = struct.unpack_from("<I", vbr, 44)[0]
    csz = bps * spc
    data_start = (resv + nfats * fatsz) * bps
    undel_dir = os.path.join(out_dir, "_FAT32_Undeleted")
    os.makedirs(undel_dir, exist_ok=True)

    def cl_off(c):
        return data_start + (c - 2) * csz

    os.lseek(fd, cl_off(root_cl), os.SEEK_SET)
    rdata = os.read(fd, csz * 8)
    recovered = 0
    for i in range(0, len(rdata), 32):
        ent = rdata[i:i + 32]
        if len(ent) < 32 or ent[0] != 0xE5 or ent[11] == 0x0F or (ent[11] & 0x18):
            continue
        base = ent[1:8].decode("ascii", errors="ignore").strip()
        ext = ent[8:11].decode("ascii", errors="ignore").strip()
        fname = f"_{base}.{ext}" if ext else f"_{base}"
        cl_hi = struct.unpack_from("<H", ent, 20)[0]
        cl_lo = struct.unpack_from("<H", ent, 26)[0]
        fc = (cl_hi << 16) | cl_lo
        sz = struct.unpack_from("<I", ent, 28)[0]
        if fc >= 2 and 0 < sz <= 128 * 1024 * 1024:
            os.lseek(fd, cl_off(fc), os.SEEK_SET)
            rem = sz
            dest = os.path.join(undel_dir, re.sub(r'[<>:"/\\|?*]', "_", fname))
            if not os.path.exists(dest):
                with open(dest, "wb") as out:
                    while rem > 0:
                        blk = os.read(fd, min(4 * 1024 * 1024, rem))
                        if not blk:
                            break
                        out.write(blk)
                        rem -= len(blk)
                recovered += 1
                log_fn(f"[FAT32 UNDELETE] {fname} ({sz} bytes)")
    os.close(fd)
    return recovered


def parse_pcap_size(buf):
    if len(buf) < 24:
        return None
    magic = buf[:4]
    if magic not in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4"):
        return None
    end = "<" if magic == b"\xd4\xc3\xb2\xa1" else ">"
    i, n, pkts = 24, len(buf), 0
    while i + 16 <= n:
        incl_len = struct.unpack_from(end + "I", buf, i + 8)[0]
        if incl_len > 65535 or i + 16 + incl_len > n:
            break
        i += 16 + incl_len
        pkts += 1
    return i if pkts >= 2 else None


def extract_browser_sqlite_artifacts(root_dir, log_fn=print):
    timeline_path = os.path.join(root_dir, "Forensic_Browser_Timeline.txt")
    entries = []
    for dp, _, fns in os.walk(root_dir):
        for fn in fns:
            if not fn.lower().endswith((".sqlite", ".db")):
                continue
            p = os.path.join(dp, fn)
            try:
                con = sqlite3.connect(f"file:{p}?mode=ro", uri=True)
                cur = con.cursor()
                tables = {r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                if "urls" in tables:
                    for url, title, vc in cur.execute("SELECT url, title, visit_count FROM urls ORDER BY visit_count DESC LIMIT 200"):
                        entries.append(f"[Chrome/Brave] ({vc}x) {title} -> {url}")
                if "moz_places" in tables:
                    for url, title, vc in cur.execute("SELECT url, title, visit_count FROM moz_places ORDER BY visit_count DESC LIMIT 200"):
                        entries.append(f"[Firefox] ({vc}x) {title} -> {url}")
                con.close()
            except Exception:
                continue
    if entries:
        with open(timeline_path, "w", encoding="utf-8") as f:
            f.write("\n".join(entries) + "\n")
        log_fn(f"[SQLite Browser Triage] Extracted {len(entries)} URLs -> {timeline_path}")
    return len(entries)


def generate_html_report(out_dir, device, entropy_info, log_fn=print):
    rep_html = os.path.join(out_dir, "Forensic_Executive_Report.html")
    ext_stats = {}
    total_files, total_bytes = 0, 0
    for dp, _, fns in os.walk(out_dir):
        if "_Corrupt_Or_Partial" in dp:
            continue
        for fn in fns:
            if fn.startswith("Forensic_"):
                continue
            p = os.path.join(dp, fn)
            sz = os.path.getsize(p)
            ext = os.path.splitext(fn)[1].lower() or "(none)"
            cnt, b = ext_stats.get(ext, (0, 0))
            ext_stats[ext] = (cnt + 1, b + sz)
            total_files += 1
            total_bytes += sz

    rows = "".join(
        f"<tr><td>{html.escape(ext)}</td><td>{cnt}</td><td>{b / (1024*1024):.2f} MB</td></tr>"
        for ext, (cnt, b) in sorted(ext_stats.items(), key=lambda x: x[1][1], reverse=True)
    )
    doc = f"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>Forensic Executive Report</title>
<style>
body{{font-family:'Segoe UI',sans-serif;background:#090407;color:#fee2e2;padding:28px}}
h1{{color:#ef4444}} .cards{{display:flex;gap:14px;margin:18px 0}}
.card{{background:#14080e;border:1px solid #3b111c;border-radius:10px;padding:16px;flex:1}}
.card b{{font-size:24px;color:#ef4444;display:block}}
table{{width:100%;border-collapse:collapse;background:#14080e;border-radius:10px;overflow:hidden}}
th,td{{padding:10px 14px;border-bottom:1px solid #3b111c;text-align:left}} th{{color:#ef4444}}
</style></head><body>
<h1>Universal Forensic Recovery — Executive Report</h1>
<p>Target: <code>{html.escape(device)}</code> | Generated: {time.strftime('%Y-%m-%d %H:%M:%S')}</p>
<div class="cards">
  <div class="card"><span>Total Valid Files</span><b>{total_files}</b></div>
  <div class="card"><span>Total Recovered Size</span><b>{total_bytes / (1024*1024):.2f} MB</b></div>
  <div class="card"><span>High-Entropy GB Zones</span><b>{len(entropy_info.get('high_entropy', []))}</b></div>
  <div class="card"><span>Encrypted Headers</span><b>LUKS:{len(entropy_info.get('luks',[]))} / BitLocker:{len(entropy_info.get('bitlocker',[]))}</b></div>
</div>
<table><thead><tr><th>Extension</th><th>Count</th><th>Total Size</th></tr></thead><tbody>{rows}</tbody></table>
</body></html>"""
    with open(rep_html, "w", encoding="utf-8") as f:
        f.write(doc)
    log_fn(f"[REPORT] Generated HTML Executive Report -> {rep_html}")
    return rep_html
