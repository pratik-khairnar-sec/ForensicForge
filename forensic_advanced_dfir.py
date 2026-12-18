r"""
Advanced DFIR Suite Module — Disk/Partition, Persistence, App/Mobile, Crypto, PCAP & Super-Timeline
Covers all 20 enterprise DFIR capabilities for Windows & Kali Linux.
"""

import csv
import os
import platform
import re
import shutil
import sqlite3
import struct
import subprocess
import time

IS_WIN = platform.system() == "Windows"


def inspect_partitions_and_smart(device, log_fn=print):
    # 1-5: MBR/GPT, ext4, APFS, SMART health
    fd = os.open(device, os.O_RDONLY | getattr(os, "O_BINARY", 0))
    os.lseek(fd, 0, os.SEEK_SET)
    sec0 = os.read(fd, 1024)
    os.lseek(fd, 512, os.SEEK_SET)
    sec1 = os.read(fd, 512)
    os.close(fd)
    if sec1.startswith(b"EFI PART"):
        log_fn("[PARTITION] GPT Header (EFI PART) detected.")
    elif len(sec0) >= 512 and sec0[510:512] == b"\x55\xaa":
        log_fn("[PARTITION] MBR Boot Signature (0x55AA) detected.")
    if len(sec0) >= 1024 and sec0[1080:1082] == b"\x53\xef":
        log_fn("[FS] Linux ext2/ext3/ext4 Superblock magic (0xEF53) detected.")
    if b"NXSB" in sec0 or b"APSB" in sec0:
        log_fn("[FS] Apple APFS container header detected.")
    smart = shutil.which("smartctl")
    if smart:
        try:
            out = subprocess.check_output([smart, "-H", device], text=True, stderr=subprocess.STDOUT, timeout=10)
            log_fn("[SMART] " + out.strip().splitlines()[-1])
        except Exception:
            pass


def collect_persistence_and_secrets(out_dir, log_fn=print):
    # 9-10, 14: Persistence artifacts & SSH/Cloud/Env secrets on live host
    rep = os.path.join(out_dir, "Forensic_Persistence_And_Secrets.txt")
    findings = []
    home = os.path.expanduser("~")
    secret_paths = [
        os.path.join(home, ".ssh"),
        os.path.join(home, ".aws"),
        os.path.join(home, ".kube"),
        os.path.join(home, ".bash_history"),
    ]
    for sp in secret_paths:
        if os.path.exists(sp):
            findings.append(f"[SECRET_PATH] {sp}")
    if IS_WIN:
        for cmd_name, cmd in [
            ("SCHTASKS", ["schtasks", "/query", "/fo", "LIST"]),
            ("SERVICES", ["sc", "query", "state=", "all"]),
        ]:
            try:
                out = subprocess.check_output(cmd, text=True, stderr=subprocess.STDOUT, timeout=15)
                findings.append(f"=== {cmd_name} (first 30 lines) ===\n" + "\n".join(out.splitlines()[:30]))
            except Exception:
                pass
    else:
        for lp in ["/var/log/auth.log", "/etc/crontab"]:
            if os.path.exists(lp):
                findings.append(f"[LINUX_ARTIFACT] {lp}")
    with open(rep, "w", encoding="utf-8", errors="replace") as f:
        f.write("\n".join(findings) + "\n")
    log_fn(f"[PERSISTENCE/SECRETS] Logged {len(findings)} items -> {rep}")


def parse_whatsapp_and_browser_extras(root_dir, log_fn=print):
    # 11-13: WhatsApp msgstore, Browser Cookies/Bookmarks
    out_p = os.path.join(root_dir, "Forensic_WhatsApp_Cookies_Bookmarks.txt")
    rows = []
    for dp, _, fns in os.walk(root_dir):
        for fn in fns:
            if not fn.lower().endswith((".sqlite", ".db")):
                continue
            p = os.path.join(dp, fn)
            try:
                con = sqlite3.connect(f"file:{p}?mode=ro", uri=True)
                cur = con.cursor()
                tabs = {r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                if "messages" in tabs:
                    for r in cur.execute("SELECT key_remote_jid, data FROM messages WHERE data IS NOT NULL LIMIT 100"):
                        rows.append(f"[WhatsApp] {r[0]}: {str(r[1])[:120]}")
                if "cookies" in tabs:
                    for r in cur.execute("SELECT host_key, name FROM cookies LIMIT 100"):
                        rows.append(f"[Cookie] {r[0]} -> {r[1]}")
                if "moz_bookmarks" in tabs:
                    for r in cur.execute("SELECT title FROM moz_bookmarks WHERE title IS NOT NULL LIMIT 100"):
                        rows.append(f"[Bookmark] {r[0]}")
                con.close()
            except Exception:
                continue
    if rows:
        with open(out_p, "w", encoding="utf-8", errors="replace") as f:
            f.write("\n".join(rows) + "\n")
        log_fn(f"[APP/BROWSER] Extracted {len(rows)} WhatsApp/Cookie/Bookmark records -> {out_p}")


def analyze_pcap_and_crypto(root_dir, log_fn=print):
    # 16-17: Crypto wallet / BIP39 / MetaMask + PCAP HTTP/DNS extraction
    out_p = os.path.join(root_dir, "Forensic_Crypto_And_PCAP_Intel.txt")
    hits = []
    http_re = re.compile(rb"(?:GET|POST|Host:|Authorization:) [^\r\n]{4,120}")
    wallet_sigs = [b"MetaMask", b"mnemonic", b"xprv", b"wallet.dat"]
    for dp, _, fns in os.walk(root_dir):
        if "_Corrupt_Or_Partial" in dp:
            continue
        for fn in fns:
            p = os.path.join(dp, fn)
            try:
                if os.path.getsize(p) > 32 * 1024 * 1024:
                    continue
                with open(p, "rb") as f:
                    data = f.read()
                if fn.lower().endswith(".pcap"):
                    for m in http_re.findall(data)[:50]:
                        hits.append(f"[PCAP_HTTP] {fn}: {m.decode('utf-8', errors='ignore')}")
                for ws in wallet_sigs:
                    if ws in data:
                        hits.append(f"[CRYPTO_HIT:{ws.decode()}] {os.path.relpath(p, root_dir)}")
            except Exception:
                continue
    if hits:
        with open(out_p, "w", encoding="utf-8") as f:
            f.write("\n".join(hits) + "\n")
        log_fn(f"[CRYPTO/PCAP] {len(hits)} findings -> {out_p}")


def build_macb_super_timeline(root_dir, log_fn=print):
    # 20: Unified MACB Super-Timeline CSV
    csv_p = os.path.join(root_dir, "Forensic_MACB_SuperTimeline.csv")
    rows = []
    for dp, _, fns in os.walk(root_dir):
        for fn in fns:
            if fn.startswith("Forensic_"):
                continue
            p = os.path.join(dp, fn)
            try:
                st = os.stat(p)
                rows.append([
                    time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(st.st_mtime)),
                    time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(st.st_ctime)),
                    time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(st.st_atime)),
                    st.st_size,
                    os.path.relpath(p, root_dir),
                ])
            except Exception:
                continue
    rows.sort(key=lambda r: r[0], reverse=True)
    with open(csv_p, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["Modified", "Created_Meta", "Accessed", "Bytes", "RelativePath"])
        w.writerows(rows)
    log_fn(f"[SUPER-TIMELINE] Built MACB CSV ({len(rows)} entries) -> {csv_p}")


def parse_lnk_and_prefetch_artifacts(root_dir, log_fn=print):
    """Extracts target paths & executed binary names from carved .lnk and .pf (Prefetch) files."""
    out_p = os.path.join(root_dir, "Forensic_Execution_And_LNK_Artifacts.txt")
    path_re = re.compile(rb"[A-Za-z]:\\[^\x00\r\n]{4,120}")
    exe_re = re.compile(rb"[A-Za-z0-9_.-]{2,48}\.(?:exe|EXE|dll|ps1|bat)")
    lines = []
    for dp, _, fns in os.walk(root_dir):
        for fn in fns:
            low = fn.lower()
            if not low.endswith((".lnk", ".pf")):
                continue
            p = os.path.join(dp, fn)
            try:
                with open(p, "rb") as f:
                    data = f.read(512 * 1024)
                paths = {m.decode("utf-8", errors="ignore") for m in path_re.findall(data)}
                exes = {m.decode("utf-8", errors="ignore") for m in exe_re.findall(data)}
                if paths or exes:
                    lines.append(f"[{fn}] paths={sorted(paths)[:5]} | bins={sorted(exes)[:8]}")
            except Exception:
                continue
    if lines:
        with open(out_p, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        log_fn(f"[EXEC/LNK PARSER] Parsed {len(lines)} LNK/Prefetch artifacts -> {out_p}")


def _filetime_to_str(ft):
    """Converts Windows 64-bit FILETIME (100ns intervals since 1601-01-01) to UTC string."""
    if ft <= 116444736000000000 or ft > 200000000000000000:
        return "N/A"
    unix_ts = (ft - 116444736000000000) / 10000000.0
    try:
        return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(unix_ts))
    except Exception:
        return "N/A"


def parse_ntfs_i30_indx_slack(buf, out_dir, log_fn=print):
    """Carves active & deleted-slack $FILE_NAME records from NTFS $I30 INDX directory allocation blocks."""
    out_p = os.path.join(out_dir, "Forensic_NTFS_I30_Slack.txt")
    found = []
    seen = set()
    pos = 0
    blen = len(buf)
    while True:
        idx = buf.find(b"INDX", pos)
        if idx == -1 or idx + 4096 > blen:
            break
        pos = idx + 512
        usa_off, usa_cnt = struct.unpack_from("<HH", buf, idx + 4)
        if not (0x20 <= usa_off <= 0x40 and 1 <= usa_cnt <= 32):
            continue
        blk = buf[idx:idx + 4096]
        # Scan both active index entries and unallocated slack space for $FILE_NAME structures
        cur = 0x40
        while cur + 0x54 <= 4096:
            # $FILE_NAME inside INDEX_ENTRY sits at +0x10 from entry start; check namespace & name_len
            name_len = blk[cur + 0x50]
            ns = blk[cur + 0x51]
            if 2 <= name_len <= 128 and ns in (0, 1, 2, 3) and cur + 0x52 + name_len * 2 <= 4096:
                raw_name = blk[cur + 0x52:cur + 0x52 + name_len * 2]
                try:
                    fname = raw_name.decode("utf-16-le")
                except UnicodeDecodeError:
                    cur += 8
                    continue
                if fname and all(32 <= ord(c) < 0xD800 and c not in '<>:"/\\|?*\x00' for c in fname):
                    mtime_ft, = struct.unpack_from("<Q", blk, cur + 0x20)
                    real_sz, = struct.unpack_from("<Q", blk, cur + 0x40)
                    if real_sz < (1 << 45):
                        mtime_str = _filetime_to_str(mtime_ft)
                        key = (fname, real_sz, mtime_str)
                        if key not in seen:
                            seen.add(key)
                            found.append(f"name={fname} | size={real_sz} | mtime_utc={mtime_str} | indx_off={idx}")
                        cur += max(8, ((0x52 + name_len * 2 + 7) // 8) * 8)
                        continue
            cur += 8
    if found:
        os.makedirs(out_dir, exist_ok=True)
        with open(out_p, "a", encoding="utf-8") as f:
            f.write("\n".join(found) + "\n")
        log_fn(f"[NTFS $I30 SLACK] Carved {len(found)} directory index entries -> {out_p}")
    return len(found)


def parse_evtx_security_events(root_dir, log_fn=print):
    """Extracts high-signal Security/System Event IDs (4624, 4625, 4688, 7045, 1102) from .evtx logs."""
    target_events = {
        4624: "Successful Logon",
        4625: "Failed Logon",
        4688: "Process Creation",
        7045: "New Service Installed",
        1102: "Audit Log Cleared",
    }
    out_p = os.path.join(root_dir, "Forensic_EVTX_Security_Events.txt")
    u16_str_re = re.compile(rb"(?:[A-Za-z0-9_\\.:/@ -]\x00){4,96}")
    hits = []
    for dp, _, fns in os.walk(root_dir):
        for fn in fns:
            p = os.path.join(dp, fn)
            try:
                with open(p, "rb") as f:
                    head = f.read(8)
                    if head != b"ElfFile\x00" and not fn.lower().endswith(".evtx"):
                        continue
                    f.seek(0)
                    data = f.read(16 * 1024 * 1024)
            except Exception:
                continue
            for eid, desc in target_events.items():
                eid_le = struct.pack("<H", eid)
                eid_ascii = str(eid).encode("ascii")
                eid_u16 = str(eid).encode("utf-16-le")
                matched_offsets = []
                for pat in (eid_u16, b">" + eid_ascii + b"<"):
                    pos = data.find(pat)
                    if pos != -1:
                        matched_offsets.append(pos)
                # Also check binary BinXml uint16 EventID within ElfChnk records
                if not matched_offsets and b"ElfChnk\x00" in data:
                    pos = 0
                    while len(matched_offsets) < 5:
                        idx = data.find(b"\x2a\x2a\x00\x00", pos)
                        if idx == -1 or idx + 512 > len(data):
                            break
                        rec_win = data[idx:idx + 512]
                        if eid_le in rec_win and (b"S\x00e\x00c\x00u\x00r\x00i\x00t\x00y\x00" in rec_win or b"S\x00e\x00r\x00v\x00i\x00c\x00e\x00" in rec_win):
                            matched_offsets.append(idx)
                        pos = idx + 32
                for off in matched_offsets[:5]:
                    win = data[max(0, off - 256):off + 512]
                    ctx = [m.decode("utf-16-le", errors="ignore").strip() for m in u16_str_re.findall(win)]
                    ctx = [c for c in dict.fromkeys(ctx) if len(c) >= 4][:8]
                    hits.append(f"[{fn}] EventID={eid} ({desc}) | context={ctx}")
    if hits:
        with open(out_p, "w", encoding="utf-8") as f:
            f.write("\n".join(hits) + "\n")
        log_fn(f"[EVTX EXTRACTOR] Extracted {len(hits)} Security/System events -> {out_p}")
    return len(hits)
    return len(lines)
