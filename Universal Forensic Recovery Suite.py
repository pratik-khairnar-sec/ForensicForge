r"""
Universal Forensic Recovery Suite — Kali Linux & Windows Edition
Location: C:\Users\prati\Documents\Memory Forensics\Universal Forensic Recovery Suite.py

Supports:
  - Windows Raw Volumes (\\.\C:, \\.\F:, SD Cards, Pendrives, SSDs) + UAC Elevate
  - Kali Linux Block Devices (/dev/sdX, /dev/nvmeXnY, /dev/mmcblkX) + lsblk + sudo
  - Forensic Disk Images (.dd, .img, .raw)
  - Reverse (End -> Start) & Forward (Start -> End) Raw Sector Scanning
  - Physical Wrap-Around / Duplicate / 20-Signature Probe
  - Filesystem Inspector (NTFS $MFT + TRIM, exFAT, FAT32, ext4 superblock check)
  - SHA-256 Deduplicated Carver + Live Type Counters + Integrity Verifier
"""

import argparse
import argparse
import ctypes
import datetime
import gc
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
import platform
import queue
import re
import shutil
import string
import struct
import subprocess
import sys
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext, ttk
import traceback
import zipfile
import zlib

try:
    import forensic_deep_engines as fde
except ImportError:
    fde = None

try:
    import forensic_live_os as flo
except ImportError:
    flo = None

try:
    import forensic_extra_carvers as fec
except ImportError:
    fec = None

try:
    import forensic_enterprise_bridges as feb
except ImportError:
    feb = None

try:
    import forensic_evidence_analyzer as fea
except ImportError:
    fea = None

try:
    import forensic_advanced_dfir as fad
except ImportError:
    fad = None

try:
    import forensic_integrations_and_tests as fit
except ImportError:
    fit = None

try:
    import forensic_container_extractor as fce
except ImportError:
    fce = None

try:
    import forensic_mobile_connector as fmc
except ImportError:
    fmc = None

try:
    import forensic_turbo_scanner as fts
except ImportError:
    fts = None

try:
    import forensic_redteam_leads as frl
except ImportError:
    frl = None

try:
    import forensic_sanitizer as fsz
except ImportError:
    fsz = None

IS_WIN = platform.system() == "Windows"
O_BIN = getattr(os, "O_BINARY", 0)
CHUNK = 8 * 1024 * 1024
SIGS_PROBE = {
    "ustar": b"ustar",
    "gzip": b"\x1f\x8b\x08",
    "xz": b"\xfd7zXZ\x00",
    "zstd": b"\x28\xb5\x2f\xfd",
    "bzip2": b"BZh",
    "7z": b"7z\xbc\xaf\x27\x1c",
    "rar": b"Rar!\x1a\x07",
    "zip": b"PK\x03\x04",
    "pdf": b"%PDF-",
    "png": b"\x89PNG\r\n\x1a\n",
    "jpg": b"\xff\xd8\xff\xe0",
    "jpg_e1": b"\xff\xd8\xff\xe1",
    "mkv": b"\x1a\x45\xdf\xa3",
    "mp4": b"ftyp",
    "elf": b"\x7fELF",
    "vhdx": b"vhdxfile",
    "vmdk": b"KDMV",
    "qcow2": b"QFI\xfb",
    "iso": b"CD001",
    "sqlite": b"SQLite format 3\x00",
}


def is_admin():
    try:
        if IS_WIN:
            return ctypes.windll.shell32.IsUserAnAdmin() != 0
        return os.geteuid() == 0
    except Exception:
        return False


def relaunch_as_admin():
    script = os.path.abspath(__file__)
    if IS_WIN:
        ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, f'"{script}"', None, 1)
    else:
        subprocess.Popen(["pkexec", sys.executable, script])


def list_all_drives():
    drives = []
    if IS_WIN:
        for letter in string.ascii_uppercase:
            p = f"{letter}:\\"
            if os.path.exists(p):
                try:
                    total, _, free = shutil.disk_usage(p)
                    drives.append({
                        "device": f"\\\\.\\{letter}:",
                        "label": f"{letter}: ({total/(1024**3):.2f} GB total, {free/(1024**3):.2f} GB free)",
                        "size_gb": max(1, int(round(total / (1024**3)))),
                    })
                except OSError:
                    drives.append({
                        "device": f"\\\\.\\{letter}:",
                        "label": f"{letter}: (Raw / Unmounted)",
                        "size_gb": 120,
                    })
        try:
            out = subprocess.check_output(
                ["powershell", "-NoProfile", "-Command",
                 "Get-Disk | Select-Object Number,FriendlyName,BusType,Size | ConvertTo-Json"],
                text=True, timeout=5
            )
            disks = json.loads(out) if out.strip() else []
            if isinstance(disks, dict):
                disks = [disks]
            for d in disks:
                gb = max(1, int(round((d.get("Size") or 0) / (1024**3))))
                drives.append({
                    "device": f"\\\\.\\PhysicalDrive{d['Number']}",
                    "label": f"PhysicalDrive{d['Number']}: {d.get('FriendlyName','Disk')} ({gb} GB, {d.get('BusType','')})",
                    "size_gb": gb,
                })
        except Exception:
            pass
    else:
        try:
            out = subprocess.check_output(["lsblk", "-b", "-J", "-o", "NAME,SIZE,FSTYPE,TRAN,MODEL"], text=True, timeout=5)
            data = json.loads(out)
            for dev in data.get("blockdevices", []):
                sz = int(dev.get("size") or 0)
                gb = max(1, int(round(sz / (1024**3))))
                model = (dev.get("model") or dev.get("tran") or "disk").strip()
                drives.append({
                    "device": f"/dev/{dev['name']}",
                    "label": f"/dev/{dev['name']} ({gb} GB - {model})",
                    "size_gb": gb,
                })
                for ch in dev.get("children", []):
                    csz = int(ch.get("size") or 0)
                    cgb = max(1, int(round(csz / (1024**3))))
                    fs = ch.get("fstype") or "raw"
                    drives.append({
                        "device": f"/dev/{ch['name']}",
                        "label": f"/dev/{ch['name']} ({cgb} GB [{fs}])",
                        "size_gb": cgb,
                    })
        except Exception:
            pass
    if fmc:
        drives.extend(fmc.list_mobile_devices())
    return drives


def read_at(fd, off, size):
    cur = os.lseek(fd, 0, os.SEEK_CUR)
    aligned = (off // 512) * 512
    skip = off - aligned
    os.lseek(fd, aligned, os.SEEK_SET)
    need = ((size + skip + 511) // 512) * 512
    chunks = []
    rem = need
    while rem > 0:
        b = os.read(fd, min(CHUNK, rem))
        if not b:
            break
        chunks.append(b)
        rem -= len(b)
    os.lseek(fd, (cur // 512) * 512, os.SEEK_SET)
    return b"".join(chunks)[skip:skip + size]


def parse_real_jpeg_end(buf):
    if len(buf) < 4 or buf[:2] != b"\xff\xd8":
        return None
    i, n, in_scan = 2, len(buf), False
    while i + 1 < n:
        if not in_scan:
            if buf[i] != 0xFF:
                i += 1
                continue
            while i < n and buf[i] == 0xFF:
                i += 1
            if i >= n:
                break
            marker = buf[i]
            i += 1
            if marker == 0xD9:
                return i
            if marker == 0x00 or (0xD0 <= marker <= 0xD8):
                continue
            if i + 2 > n:
                break
            seg_len = struct.unpack_from(">H", buf, i)[0]
            if seg_len < 2 or i + seg_len > n:
                break
            i += seg_len
            if marker == 0xDA:
                in_scan = True
        else:
            idx = buf.find(b"\xff", i)
            if idx == -1 or idx + 1 >= n:
                break
            nxt = buf[idx + 1]
            if nxt == 0x00 or (0xD0 <= nxt <= 0xD7) or nxt == 0xFF:
                i = idx + (2 if (nxt == 0x00 or (0xD0 <= nxt <= 0xD7)) else 1)
                continue
            if nxt == 0xD9:
                return idx + 2
            in_scan = False
            i = idx
    return None


def parse_mp4_size(buf):
    # Walk ISO BMFF top-level boxes (ftyp, moov, mdat, free, uuid, etc.)
    valid_boxes = {b"ftyp", b"moov", b"mdat", b"free", b"skip", b"wide", b"uuid", b"meta", b"udta", b"pdin"}
    i, n = 0, len(buf)
    seen_mdat_or_moov = False
    while i + 8 <= n:
        sz = struct.unpack_from(">I", buf, i)[0]
        btype = buf[i + 4:i + 8]
        if btype not in valid_boxes:
            break
        if sz == 1 and i + 16 <= n:
            sz = struct.unpack_from(">Q", buf, i + 8)[0]
        if sz < 8 or i + sz > n:
            break
        if btype in (b"moov", b"mdat"):
            seen_mdat_or_moov = True
        i += sz
    return i if (seen_mdat_or_moov and i > 1024) else None


def parse_elf_size(buf):
    if len(buf) < 64 or buf[:4] != b"\x7fELF":
        return None
    ei_class = buf[4]  # 1=32bit, 2=64bit
    ei_data = buf[5]   # 1=LE, 2=BE
    end = "<" if ei_data == 1 else ">"
    if ei_class == 2 and len(buf) >= 64:
        e_shoff = struct.unpack_from(end + "Q", buf, 40)[0]
        e_shentsize = struct.unpack_from(end + "H", buf, 58)[0]
        e_shnum = struct.unpack_from(end + "H", buf, 60)[0]
        sz = e_shoff + (e_shentsize * e_shnum)
        return sz if 64 <= sz <= len(buf) else None
    if ei_class == 1 and len(buf) >= 52:
        e_shoff = struct.unpack_from(end + "I", buf, 32)[0]
        e_shentsize = struct.unpack_from(end + "H", buf, 46)[0]
        e_shnum = struct.unpack_from(end + "H", buf, 48)[0]
        sz = e_shoff + (e_shentsize * e_shnum)
        return sz if 52 <= sz <= len(buf) else None
    return None


def parse_ntfs_runlist(buf):
    runs, pos, cur_lcn = [], 0, 0
    while pos < len(buf):
        hdr = buf[pos]
        if hdr == 0:
            break
        lsz, osz = hdr & 0x0F, (hdr >> 4) & 0x0F
        pos += 1
        if pos + lsz + osz > len(buf):
            break
        rlen = int.from_bytes(buf[pos:pos + lsz], "little", signed=False)
        pos += lsz
        if osz == 0:
            continue
        roff = int.from_bytes(buf[pos:pos + osz], "little", signed=True)
        pos += osz
        cur_lcn += roff
        runs.append((cur_lcn, rlen))
    return runs


def parse_pe_size(buf):
    if len(buf) < 512 or buf[:2] != b"MZ":
        return None
    e_lfanew = struct.unpack_from("<I", buf, 0x3C)[0]
    if e_lfanew < 64 or e_lfanew + 24 > len(buf) or buf[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
        return None
    num_sec = struct.unpack_from("<H", buf, e_lfanew + 6)[0]
    opt_sz = struct.unpack_from("<H", buf, e_lfanew + 20)[0]
    sec_off = e_lfanew + 24 + opt_sz
    if num_sec == 0 or num_sec > 64 or sec_off + num_sec * 40 > len(buf):
        return None
    max_end = sec_off + num_sec * 40
    for s in range(num_sec):
        so = sec_off + s * 40
        raw_sz = struct.unpack_from("<I", buf, so + 16)[0]
        raw_ptr = struct.unpack_from("<I", buf, so + 20)[0]
        if raw_ptr and raw_sz:
            max_end = max(max_end, raw_ptr + raw_sz)
    return max_end if 512 <= max_end <= len(buf) else None


def valid_tar_checksum(hdr):
    if len(hdr) < 512:
        return False
    try:
        stored = int(hdr[148:156].rstrip(b"\x00 "), 8)
    except ValueError:
        return False
    return stored == sum(hdr[:148]) + (8 * 32) + sum(hdr[156:512])


def safe_relpath(raw_name):
    name = raw_name.split(b"\x00", 1)[0].decode("utf-8", errors="replace").lstrip("./\\")
    parts = [re.sub(r'[<>:"|?*]', "_", p) for p in name.replace("\\", "/").split("/") if p and p != ".."]
    return os.path.join(*parts) if parts else None


def _resolve_carved_meta(dest, data):
    ext = os.path.splitext(dest)[1].lower()
    ts = None
    title = None
    try:
        if ext == ".jpg":
            m = re.search(rb"(\d{4}):(\d{2}):(\d{2}) (\d{2}):(\d{2}):(\d{2})", data[:65536])
            if m:
                dt = datetime.datetime(*map(int, m.groups()))
                ts = dt.timestamp()
        elif ext == ".pdf":
            tm = re.search(rb"/Title\s*\(([^)]{2,60})\)", data[:65536])
            if tm:
                title = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", tm.group(1).decode("utf-8", errors="ignore")).strip()
            dm = re.search(rb"/CreationDate\s*\(D:(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})", data[:65536])
            if dm:
                dt = datetime.datetime(*map(int, dm.groups()))
                ts = dt.timestamp()
        elif ext in (".docx", ".pptx", ".xlsx"):
            with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
                if "docProps/core.xml" in zf.namelist():
                    core = zf.read("docProps/core.xml").decode("utf-8", errors="ignore")
                    tm = re.search(r"<dc:title>([^<]{2,60})</dc:title>", core)
                    if tm:
                        title = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", tm.group(1)).strip()
                    dm = re.search(r"<dcterms:created[^>]*>(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})", core)
                    if dm:
                        dt = datetime.datetime(*map(int, dm.groups()))
                        ts = dt.timestamp()
    except Exception:
        pass
    parent, fname = os.path.split(dest)
    if ts or title:
        prefix = time.strftime("%Y-%m-%d_%H%M%S", time.localtime(ts)) + "_" if ts else ""
        tpart = (title[:40] + "_") if title else ""
        fname = f"{prefix}{tpart}{fname}"
    return os.path.join(parent, fname), ts


def save_dedup(dest, data, seen_hashes, mtime=None):
    if len(seen_hashes) > 100000:
        seen_hashes.clear()
    h = hashlib.sha256(data).digest()
    if h in seen_hashes:
        return False
    seen_hashes.add(h)
    ext = os.path.splitext(dest)[1].lower()
    sub = "Images" if ext in (".jpg", ".png", ".gif", ".webp") else \
          "Documents" if ext in (".pdf", ".docx", ".pptx", ".xlsx") else \
          "Archives" if ext in (".zip", ".7z", ".rar", ".gz", ".apk") else \
          "Media" if ext in (".mp4", ".wav", ".avi") else \
          "Databases_Code_Keys" if ext in (".sqlite", ".py", ".html", ".pem", ".exe") else ""
    if sub and "_Carved_All" in dest:
        parent, fname = os.path.split(dest)
        dest = os.path.join(parent, sub, fname)
        dest, meta_ts = _resolve_carved_meta(dest, data)
        if mtime is None:
            mtime = meta_ts
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    with open(dest, "wb") as out:
        out.write(data)
    if mtime and mtime > 0:
        try:
            os.utime(dest, (mtime, mtime))
        except Exception:
            pass
    return True


def run_probe(device, max_gb, log_fn=print, stop_ev=None):
    fd = os.open(device, os.O_RDONLY | O_BIN)
    seen = {}
    log_fn(f"=== Physical Wrap & Signature Probe: {device} (0..{max_gb} GB) ===")
    for gb in range(0, max_gb + 1, 2):
        if stop_ev and stop_ev.is_set():
            break
        off = gb * 1024 * 1024 * 1024
        try:
            os.lseek(fd, off, os.SEEK_SET)
            buf = os.read(fd, 4 * 1024 * 1024)
        except OSError as e:
            log_fn(f"{gb:3d} GB: READ ERROR ({e})")
            continue
        if not buf:
            break
        if all(b == 0 for b in buf[:65536]):
            log_fn(f"{gb:3d} GB: ALL_ZERO")
            continue
        h = hashlib.md5(buf[:65536]).hexdigest()[:12]
        dup = f" [DUP of {seen[h]} GB]" if h in seen else ""
        if h not in seen:
            seen[h] = gb
        hits = {k: buf.count(v) for k, v in SIGS_PROBE.items() if buf.count(v)}
        log_fn(f"{gb:3d} GB: hash={h}{dup} | hits={hits}")
    os.close(fd)
    log_fn("=== Probe Complete ===")


def run_fs_inspect(device, keyword, log_fn=print):
    fd = os.open(device, os.O_RDONLY | O_BIN)
    os.lseek(fd, 0, os.SEEK_SET)
    vbr = os.read(fd, 512)
    oem = vbr[3:11]
    log_fn(f"=== Filesystem Forensic Inspector: {device} | OEM={oem} ===")

    if oem == b"EXFAT   ":
        fat_off = struct.unpack_from("<I", vbr, 80)[0]
        fat_len = struct.unpack_from("<I", vbr, 84)[0]
        heap_off = struct.unpack_from("<I", vbr, 88)[0]
        root_cl = struct.unpack_from("<I", vbr, 96)[0]
        bps = 1 << vbr[108]
        csz = bps * (1 << vbr[109])
        root_off = (heap_off * bps) + ((root_cl - 2) * csz)
        os.lseek(fd, root_off, os.SEEK_SET)
        rdata = os.read(fd, csz * 4)
        i = 0
        while i + 32 <= len(rdata):
            et = rdata[i]
            if et in (0x85, 0x05):
                sc = rdata[i + 1]
                st = "ACTIVE" if et == 0x85 else "DELETED"
                parts, fc, dl = [], 0, 0
                for j in range(1, min(sc + 1, 20)):
                    o = i + j * 32
                    if o + 32 > len(rdata):
                        break
                    if rdata[o] in (0xC0, 0x40):
                        fc = struct.unpack_from("<I", rdata, o + 20)[0]
                        dl = struct.unpack_from("<Q", rdata, o + 24)[0]
                    elif rdata[o] in (0xC1, 0x41):
                        parts.append(rdata[o + 2:o + 32].decode("utf-16le", errors="ignore").rstrip("\x00"))
                log_fn(f"[{st}] {''.join(parts)!r} | cluster={fc} | bytes={dl}")
                i += (sc + 1) * 32
                continue
            i += 32
        os.lseek(fd, fat_off * bps, os.SEEK_SET)
        fb = os.read(fd, min(fat_len * bps, 32 * 1024 * 1024))
        nz = sum(1 for k in range(8, len(fb), 4) if struct.unpack_from("<I", fb, k)[0] != 0)
        log_fn(f"Non-zero FAT entries: {nz}")

    elif b"FAT32" in vbr[82:87] or b"FAT" in vbr[54:62]:
        bps = struct.unpack_from("<H", vbr, 11)[0]
        spc = vbr[13]
        resv = struct.unpack_from("<H", vbr, 14)[0]
        nfats = vbr[16]
        fatsz = struct.unpack_from("<I", vbr, 36)[0] or struct.unpack_from("<H", vbr, 22)[0]
        root_cl = struct.unpack_from("<I", vbr, 44)[0]
        log_fn(f"FAT/FAT32 bps={bps}, spc={spc}, reserved={resv}, fats={nfats}, fatsz={fatsz}, root_cluster={root_cl}")

    elif oem == b"NTFS    ":
        bps = struct.unpack_from("<H", vbr, 11)[0]
        csz = bps * vbr[13]
        mft_off = struct.unpack_from("<Q", vbr, 48)[0] * csz
        log_fn(f"NTFS cluster={csz}, $MFT offset={mft_off / (1024**3):.3f} GB, keyword={keyword!r}")
        os.lseek(fd, mft_off, os.SEEK_SET)
        target = keyword.encode("utf-16le")
        hits = 0
        for _ in range(32):
            data = os.read(fd, 16 * 1024 * 1024)
            if not data:
                break
            pos = 0
            while True:
                idx = data.find(target, pos)
                if idx == -1:
                    break
                rs = (idx // 1024) * 1024
                rec = data[rs:rs + 1024]
                if rec[:4] == b"FILE":
                    in_use = (struct.unpack_from("<H", rec, 22)[0] & 1) != 0
                    p, fname, runs, rsz = struct.unpack_from("<H", rec, 20)[0], "", [], 0
                    while p + 8 <= 1024:
                        at = struct.unpack_from("<I", rec, p)[0]
                        if at == 0xFFFFFFFF:
                            break
                        al = struct.unpack_from("<I", rec, p + 4)[0]
                        if al == 0 or p + al > 1024:
                            break
                        if at == 0x30:
                            co = struct.unpack_from("<H", rec, p + 20)[0]
                            nl = rec[p + co + 64]
                            fname = rec[p + co + 66:p + co + 66 + nl * 2].decode("utf-16le", errors="ignore")
                        elif at == 0x80 and rec[p + 8]:
                            rsz = struct.unpack_from("<Q", rec, p + 48)[0]
                            runs = parse_ntfs_runlist(rec[p + struct.unpack_from("<H", rec, p + 32)[0]:p + al])
                        p += al
                    nz = False
                    if runs and rsz > 0:
                        cur = os.lseek(fd, 0, os.SEEK_CUR)
                        samp = read_at(fd, runs[0][0] * csz, 512)
                        os.lseek(fd, cur, os.SEEK_SET)
                        nz = any(b != 0 for b in samp)
                    log_fn(f"MFT hit {fname!r} | in_use={in_use} | size={rsz} | nonzero={nz}")
                    hits += 1
                    if hits >= 40:
                        break
                pos = idx + 2
            if hits >= 40:
                break
    os.close(fd)
    log_fn("=== Inspection Complete ===")


def run_ntfs_undelete(device, out_dir, keyword="", log_fn=print):
    fd = os.open(device, os.O_RDONLY | O_BIN)
    fd_data = os.open(device, os.O_RDONLY | O_BIN)
    os.lseek(fd, 0, os.SEEK_SET)
    vbr = os.read(fd, 512)
    if vbr[3:11] != b"NTFS    ":
        os.close(fd)
        os.close(fd_data)
        return 0
    bps = struct.unpack_from("<H", vbr, 11)[0]
    csz = bps * vbr[13]
    mft_lcn = struct.unpack_from("<Q", vbr, 48)[0]
    mft_off = mft_lcn * csz
    undel_dir = os.path.join(out_dir, "_NTFS_Undeleted")
    os.makedirs(undel_dir, exist_ok=True)
    recovered = 0
    kw_u16 = keyword.encode("utf-16le") if keyword else b""

    def _parse_rec_runs(rec):
        p, fname, runs, rsz = struct.unpack_from("<H", rec, 20)[0], "", [], 0
        while p + 8 <= 1024:
            at = struct.unpack_from("<I", rec, p)[0]
            if at == 0xFFFFFFFF or at == 0:
                break
            al = struct.unpack_from("<I", rec, p + 4)[0]
            if al < 16 or p + al > 1024:
                break
            if at == 0x30 and rec[p + 8] == 0:
                co = struct.unpack_from("<H", rec, p + 20)[0]
                if p + co + 66 <= p + al:
                    nl = rec[p + co + 64]
                    if p + co + 66 + nl * 2 <= p + al:
                        fname = rec[p + co + 66:p + co + 66 + nl * 2].decode("utf-16le", errors="ignore")
            elif at == 0x80 and rec[p + 8]:
                rsz = struct.unpack_from("<Q", rec, p + 48)[0]
                runs = parse_ntfs_runlist(rec[p + struct.unpack_from("<H", rec, p + 32)[0]:p + al])
            p += al
        return fname, runs, rsz

    os.lseek(fd, mft_off, os.SEEK_SET)
    rec0 = os.read(fd, 1024)
    _, mft_runs, _ = _parse_rec_runs(rec0) if rec0[:4] == b"FILE" else ("", [], 0)
    if not mft_runs:
        mft_runs = [(mft_lcn, 65536)]

    for run_lcn, run_len in mft_runs:
        pos = 0
        run_bytes = run_len * csz
        while pos < run_bytes:
            try:
                os.lseek(fd, run_lcn * csz + pos, os.SEEK_SET)
                data = os.read(fd, min(4 * 1024 * 1024, run_bytes - pos))
            except OSError:
                break
            if len(data) < 1024:
                break
            for off in range(0, len(data), 1024):
                rec = data[off:off + 1024]
                if len(rec) < 1024 or rec[:4] != b"FILE":
                    continue
                flags = struct.unpack_from("<H", rec, 22)[0]
                if (flags & 1) or (flags & 2):
                    continue
                if kw_u16 and kw_u16 not in rec:
                    continue
                try:
                    fname, runs, rsz = _parse_rec_runs(rec)
                    if not fname or not runs or not (0 < rsz <= 128 * 1024 * 1024):
                        continue
                    first = read_at(fd_data, runs[0][0] * csz, 512)[:min(512, rsz)]
                    if not any(first):
                        continue
                    safe_fn = re.sub(r'[<>:"/\\|?*\x00-\x1f]', " ", fname).strip(" .") or "recovered_file"
                    dest = os.path.join(undel_dir, safe_fn)
                    if not os.path.exists(dest):
                        rem = rsz
                        with open(dest, "wb") as out:
                            for lcn, rlen in runs:
                                if rem <= 0 or lcn <= 0 or rlen <= 0:
                                    break
                                take = min(rem, rlen * csz)
                                aligned = ((take + 511) // 512) * 512
                                out.write(read_at(fd_data, lcn * csz, aligned)[:take])
                                rem -= take
                        recovered += 1
                        if recovered <= 40 or recovered % 50 == 0:
                            log_fn(f"[NTFS UNDELETE] {safe_fn} ({rsz} bytes)")
                except Exception:
                    continue
            pos += len(data)
    os.close(fd)
    os.close(fd_data)
    return recovered


def run_carve(device, out_dir, start_gb, end_gb, reverse=False, log_fn=print, prog_fn=None, stop_ev=None, collect_ioc=True):
    t0 = time.time()
    os.makedirs(out_dir, exist_ok=True)
    carve_dir = os.path.join(out_dir, "_Carved_All")
    os.makedirs(carve_dir, exist_ok=True)
    fd = os.open(device, os.O_RDONLY | O_BIN)
    exfat_heap, exfat_csz = 0, 0
    try:
        os.lseek(fd, 0, os.SEEK_SET)
        vbr0 = os.read(fd, 512)
        if vbr0[3:11] == b"EXFAT   ":
            exfat_heap = struct.unpack_from("<I", vbr0, 88)[0] * (1 << vbr0[108])
            exfat_csz = (1 << vbr0[108]) * (1 << vbr0[109])
    except Exception:
        pass
    counts = {"tar": 0, "zip": 0, "pdf": 0, "jpg": 0, "png": 0, "7z": 0, "sqlite": 0, "media": 0, "gz": 0, "exe": 0, "txt": 0}
    seen_off, seen_hash = set(), set()
    ioc_pats = {
        "URL": re.compile(rb"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{8,120}"),
        "JWT": re.compile(rb"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
        "AWS_KEY": re.compile(rb"AKIA[0-9A-Z]{16}"),
        "GH_TOKEN": re.compile(rb"gh[pousr]_[A-Za-z0-9_]{36,}"),
        "EMAIL": re.compile(rb"[A-Za-z0-9._%+-]{3,40}@[A-Za-z0-9.-]+\.[A-Za-z]{2,10}"),
    }
    iocs = {k: set() for k in ioc_pats}

    total_gb = max(1, end_gb - start_gb)
    gb_blocks = list(range(start_gb, end_gb, 2))
    if reverse:
        gb_blocks.reverse()
    mode_label = "REVERSE (End -> Start)" if reverse else "FORWARD (Start -> End)"
    log_fn(f"=== Ultra Carving {device} [{start_gb} -> {end_gb} GB] | {mode_label} ===")

    done_gb = 0
    try:
        for blk_gb in gb_blocks:
            if stop_ev and stop_ev.is_set():
                log_fn("Scan stopped by user.")
                break
            blk_start = max(0, blk_gb * 1024 * 1024 * 1024 - 65536)
            blk_end = min(end_gb * 1024 * 1024 * 1024, (blk_gb + 2) * 1024 * 1024 * 1024)
            offset = blk_start
            overlap = b""

            while offset < blk_end:
                if stop_ev and stop_ev.is_set():
                    break
                try:
                    os.lseek(fd, offset, os.SEEK_SET)
                    data = os.read(fd, CHUNK)
                except OSError as e:
                    log_fn(f"Read error at {offset / (1024**3):.2f} GB ({e}), skipping 1 MB...")
                    offset += 1024 * 1024
                    overlap = b""
                    continue
                if not data:
                    break
                if not any(data[:4096]) and not any(data):
                    offset += len(data)
                    overlap = b""
                    continue
                buf = overlap + data
                base_off = offset - len(overlap)

                # 1. POSIX ustar
                pos = 257
                while True:
                    idx = buf.find(b"ustar", pos)
                    if idx == -1:
                        break
                    hs = idx - 257
                    if hs >= 0 and hs + 512 <= len(buf) and valid_tar_checksum(buf[hs:hs + 512]):
                        hdr = buf[hs:hs + 512]
                        rel = safe_relpath(hdr[0:100])
                        if rel and hdr[156:157] in (b"0", b"\x00"):
                            try:
                                sz = int(hdr[124:136].rstrip(b"\x00 "), 8)
                                tar_mtime = int(hdr[136:148].rstrip(b"\x00 "), 8)
                            except ValueError:
                                sz, tar_mtime = 0, None
                            foff = base_off + hs + 512
                            if 0 < sz <= 512 * 1024 * 1024 and foff not in seen_off:
                                seen_off.add(foff)
                                dest = os.path.join(out_dir, rel)
                                if not os.path.exists(dest) and save_dedup(dest, read_at(fd, foff, sz), seen_hash, mtime=tar_mtime):
                                    counts["tar"] += 1
                    pos = idx + 1

                # 2. EXIF-safe JPEG
                p = 0
                while True:
                    idx = buf.find(b"\xff\xd8\xff", p)
                    if idx == -1:
                        break
                    ao = base_off + idx
                    if ao % 512 == 0 and ao not in seen_off and idx + 4 <= len(buf) and buf[idx + 3] in (0xE0, 0xE1, 0xE2, 0xDB):
                        sample = read_at(fd, ao, 8 * 1024 * 1024)
                        end = parse_real_jpeg_end(sample)
                        if end and 2048 < end <= 8 * 1024 * 1024 and b"\xff\xda" in sample[:end]:
                            seen_off.add(ao)
                            if save_dedup(os.path.join(carve_dir, f"carved_{ao}.jpg"), sample[:end], seen_hash):
                                counts["jpg"] += 1
                    p = idx + 3

                # 3. PNG
                p = 0
                while True:
                    idx = buf.find(b"\x89PNG\r\n\x1a\n", p)
                    if idx == -1:
                        break
                    ao = base_off + idx
                    if ao % 512 == 0 and ao not in seen_off:
                        sample = read_at(fd, ao, 8 * 1024 * 1024)
                        end = sample.find(b"IEND\xaeB`\x82", 8)
                        if end != -1:
                            seen_off.add(ao)
                            if save_dedup(os.path.join(carve_dir, f"carved_{ao}.png"), sample[:end + 8], seen_hash):
                                counts["png"] += 1
                    p = idx + 8

                # 4. GIF
                p = 0
                while True:
                    idx = buf.find(b"GIF89a", p)
                    if idx == -1:
                        idx = buf.find(b"GIF87a", p)
                    if idx == -1:
                        break
                    ao = base_off + idx
                    if ao % 512 == 0 and ao not in seen_off:
                        sample = read_at(fd, ao, 8 * 1024 * 1024)
                        end = sample.find(b"\x00\x3b", 16)
                        if end != -1:
                            seen_off.add(ao)
                            if save_dedup(os.path.join(carve_dir, f"carved_{ao}.gif"), sample[:end + 2], seen_hash):
                                counts["media"] += 1
                    p = idx + 6

                # 5. RIFF (WAV/AVI/WEBP)
                p = 0
                while True:
                    idx = buf.find(b"RIFF", p)
                    if idx == -1:
                        break
                    ao = base_off + idx
                    if ao % 512 == 0 and ao not in seen_off and idx + 12 <= len(buf):
                        rsz = struct.unpack_from("<I", buf, idx + 4)[0] + 8
                        tag = buf[idx + 8:idx + 12]
                        ext = ".wav" if tag == b"WAVE" else ".avi" if tag == b"AVI " else ".webp" if tag == b"WEBP" else None
                        if ext and 64 < rsz <= 128 * 1024 * 1024:
                            seen_off.add(ao)
                            if save_dedup(os.path.join(carve_dir, f"carved_{ao}{ext}"), read_at(fd, ao, rsz), seen_hash):
                                counts["media"] += 1
                    p = idx + 4

                # 6. 7z
                p = 0
                while True:
                    idx = buf.find(b"7z\xbc\xaf\x27\x1c", p)
                    if idx == -1:
                        break
                    ao = base_off + idx
                    if ao % 512 == 0 and ao not in seen_off and idx + 32 <= len(buf):
                        sz = 32 + struct.unpack_from("<Q", buf, idx + 12)[0] + struct.unpack_from("<Q", buf, idx + 20)[0]
                        if 64 < sz <= 256 * 1024 * 1024:
                            seen_off.add(ao)
                            if save_dedup(os.path.join(carve_dir, f"carved_{ao}.7z"), read_at(fd, ao, sz), seen_hash):
                                counts["7z"] += 1
                    p = idx + 6

                # 6b. RAR (Rar! 1a 07)
                p = 0
                while True:
                    idx = buf.find(b"Rar!\x1a\x07", p)
                    if idx == -1:
                        break
                    ao = base_off + idx
                    if ao % 512 == 0 and ao not in seen_off:
                        sample = read_at(fd, ao, 32 * 1024 * 1024)
                        end = sample.find(b"\xc4\x3d\x7b\x00\x40\x07\x00", 16)
                        sz = (end + 7) if end != -1 else min(len(sample), 4 * 1024 * 1024)
                        if sz > 64:
                            seen_off.add(ao)
                            if save_dedup(os.path.join(carve_dir, f"carved_{ao}.rar"), sample[:sz], seen_hash):
                                counts["zip"] += 1
                    p = idx + 6

                # 7. SQLite
                p = 0
                while True:
                    idx = buf.find(b"SQLite format 3\x00", p)
                    if idx == -1:
                        break
                    ao = base_off + idx
                    if ao % 512 == 0 and ao not in seen_off and idx + 32 <= len(buf):
                        pg_sz = struct.unpack_from(">H", buf, idx + 16)[0]
                        if pg_sz == 1:
                            pg_sz = 65536
                        sz = pg_sz * struct.unpack_from(">I", buf, idx + 28)[0]
                        if 4096 <= sz <= 128 * 1024 * 1024:
                            seen_off.add(ao)
                            if save_dedup(os.path.join(carve_dir, f"carved_{ao}.sqlite"), read_at(fd, ao, sz), seen_hash):
                                counts["sqlite"] += 1
                    p = idx + 16

                # 8. ZIP / Office / APK
                p = 0
                while True:
                    idx = buf.find(b"PK\x03\x04", p)
                    if idx == -1:
                        break
                    ao = base_off + idx
                    if ao % 512 == 0 and ao not in seen_off:
                        sample = read_at(fd, ao, 32 * 1024 * 1024)
                        pe = 30
                        while True:
                            eocd = sample.find(b"PK\x05\x06", pe)
                            if eocd == -1 or eocd + 22 > len(sample):
                                break
                            sz = eocd + 22 + struct.unpack_from("<H", sample, eocd + 20)[0]
                            try:
                                with zipfile.ZipFile(io.BytesIO(sample[:sz]), "r") as zf:
                                    if zf.testzip() is None:
                                        names = set(zf.namelist())
                                        ext = ".docx" if any(n.startswith("word/") for n in names) else \
                                              ".pptx" if any(n.startswith("ppt/") for n in names) else \
                                              ".xlsx" if any(n.startswith("xl/") for n in names) else \
                                              ".apk" if "AndroidManifest.xml" in names else ".zip"
                                        seen_off.add(ao)
                                        if save_dedup(os.path.join(carve_dir, f"carved_{ao}{ext}"), sample[:sz], seen_hash):
                                            counts["zip"] += 1
                                        break
                            except Exception:
                                pass
                            pe = eocd + 4
                    p = idx + 4

                # 9. PDF
                p = 0
                while True:
                    idx = buf.find(b"%PDF-", p)
                    if idx == -1:
                        break
                    ao = base_off + idx
                    if ao % 512 == 0 and ao not in seen_off:
                        sample = read_at(fd, ao, 24 * 1024 * 1024)
                        ns = len(sample)
                        for sig in (b"%PDF-", b"PK\x03\x04", b"\x00" * 4096):
                            si = sample.find(sig, 512)
                            if si != -1 and si < ns:
                                ns = si
                        win = sample[:ns]
                        eof = win.rfind(b"%%EOF")
                        if eof != -1 and eof > 512:
                            cand = win[:eof + 5]
                            if b"/Root" in cand or b"/Type" in cand or b"endobj" in cand:
                                seen_off.add(ao)
                                if save_dedup(os.path.join(carve_dir, f"carved_{ao}.pdf"), cand, seen_hash):
                                    counts["pdf"] += 1
                    p = idx + 5

                # 10. MP4 / MOV (ISOBMFF box walker)
                p = 0
                while True:
                    idx = buf.find(b"ftyp", p)
                    if idx == -1:
                        break
                    ao = base_off + idx - 4
                    if ao >= 0 and ao % 512 == 0 and ao not in seen_off and idx + 8 <= len(buf) and buf[idx + 4:idx + 8] in (b"isom", b"mp42", b"mp41", b"qt  ", b"M4V ", b"M4A ", b"avc1", b"3gp4", b"3gp5"):
                        sample = read_at(fd, ao, 64 * 1024 * 1024)
                        msz = parse_mp4_size(sample)
                        if msz:
                            seen_off.add(ao)
                            if save_dedup(os.path.join(carve_dir, f"carved_{ao}.mp4"), sample[:msz], seen_hash):
                                counts["media"] += 1
                    p = idx + 4

                # 11. GZIP / .tar.gz (zlib-validated exact stream end)
                p = 0
                while True:
                    idx = buf.find(b"\x1f\x8b\x08", p)
                    if idx == -1:
                        break
                    ao = base_off + idx
                    if ao % 512 == 0 and ao not in seen_off and idx + 10 <= len(buf) and (buf[idx + 3] & 0xE0) == 0:
                        sample = read_at(fd, ao, 16 * 1024 * 1024)
                        try:
                            d = zlib.decompressobj(16 + zlib.MAX_WBITS)
                            d.decompress(sample)
                            if d.eof:
                                gsz = len(sample) - len(d.unused_data)
                                if gsz > 32:
                                    seen_off.add(ao)
                                    if save_dedup(os.path.join(carve_dir, f"carved_{ao}.gz"), sample[:gsz], seen_hash):
                                        counts["gz"] += 1
                        except Exception:
                            pass
                    p = idx + 3

                # 12. PE / EXE / DLL (COFF section-table exact size)
                p = 0
                while True:
                    idx = buf.find(b"MZ", p)
                    if idx == -1:
                        break
                    ao = base_off + idx
                    if ao % 512 == 0 and ao not in seen_off and idx + 64 <= len(buf):
                        pe_off = struct.unpack_from("<I", buf, idx + 60)[0]
                        if 64 <= pe_off <= 4096 and idx + pe_off + 4 <= len(buf) and buf[idx + pe_off:idx + pe_off + 4] == b"PE\x00\x00":
                            sample = read_at(fd, ao, 16 * 1024 * 1024)
                            psz = parse_pe_size(sample)
                            if psz:
                                seen_off.add(ao)
                                if save_dedup(os.path.join(carve_dir, f"carved_{ao}.exe"), sample[:psz], seen_hash):
                                    counts["exe"] += 1
                    p = idx + 2

                # 12b. ELF Linux Binaries (section-header exact size)
                p = 0
                while True:
                    idx = buf.find(b"\x7fELF", p)
                    if idx == -1:
                        break
                    ao = base_off + idx
                    if ao % 512 == 0 and ao not in seen_off:
                        sample = read_at(fd, ao, 16 * 1024 * 1024)
                        esz = parse_elf_size(sample)
                        if esz:
                            seen_off.add(ao)
                            if save_dedup(os.path.join(carve_dir, f"carved_{ao}.elf"), sample[:esz], seen_hash):
                                counts["exe"] += 1
                    p = idx + 4

                # 12c. Windows EVTX Event Logs (ElfFile\x00)
                p = 0
                while True:
                    idx = buf.find(b"ElfFile\x00", p)
                    if idx == -1:
                        break
                    ao = base_off + idx
                    if ao % 512 == 0 and ao not in seen_off:
                        sample = read_at(fd, ao, 20 * 1024 * 1024)
                        seen_off.add(ao)
                        if save_dedup(os.path.join(carve_dir, f"carved_{ao}.evtx"), sample[:min(len(sample), 4 * 1024 * 1024)], seen_hash):
                            counts["txt"] += 1
                    p = idx + 8

                # 13. Plaintext / Code / Keys / HTML on sector boundaries (C-regex fast prefilter)
                for m_txt in re.finditer(rb"(?:\x00|^)(?:-----BEGIN |#!/|import |from |<!DOCTYPE html|<html)", buf):
                    sec_i = (m_txt.start() // 512) * 512
                    sec = buf[sec_i:sec_i + 512]
                    ao = base_off + sec_i
                    if ao in seen_off:
                        continue
                    ext = None
                    if sec.startswith(b"-----BEGIN "):
                        ext = ".pem"
                    elif sec.startswith((b"#!/", b"import ", b"from ")):
                        ext = ".py"
                    elif sec.startswith((b"<!DOCTYPE html", b"<html")):
                        ext = ".html"
                    if ext:
                        sample = read_at(fd, ao, 1024 * 1024)
                        end = sample.find(b"\x00")
                        txt_blk = sample[:end] if end != -1 else sample
                        if 32 <= len(txt_blk) <= 1024 * 1024:
                            seen_off.add(ao)
                            if save_dedup(os.path.join(carve_dir, f"carved_{ao}{ext}"), txt_blk, seen_hash):
                                counts["txt"] += 1

                # 14. Extended DFIR Formats (PCAP, BZ2, XZ, REG, LNK, MKV/WebM, EML, JSON, XML)
                if fec:
                    fec.carve_extra_formats(fd, buf, base_off, carve_dir, read_at, save_dedup, seen_off, seen_hash, counts)

                # 15. Headerless Code/CSV/Markdown/SQL + Orphan exFAT Subdirectory Carver (C-regex fast prefilter)
                if fce:
                    for m_hdr in re.finditer(rb"(?:\x00|^)(?:import |def |class |SELECT |CREATE TABLE |# [A-Za-z])", buf):
                        sec_i = (m_hdr.start() // 512) * 512
                        fce.carve_headerless_text_block(buf[sec_i:sec_i + 512], base_off + sec_i, carve_dir, read_at, fd, save_dedup, seen_off, seen_hash, counts)
                    if exfat_csz > 0:
                        counts["tar"] += fce.carve_orphan_exfat_dir_entries(buf, base_off, out_dir, fd, read_at, exfat_heap, exfat_csz, seen_off, log_fn)
                    fce.carve_orphan_ntfs_records(buf, log_fn)
                if fad and b"INDX" in buf:
                    fad.parse_ntfs_i30_indx_slack(buf, out_dir, log_fn)

                offset += len(data)
                overlap = data[-1024:] if len(data) >= 1024 else data
                if collect_ioc:
                    for k, pat in ioc_pats.items():
                        if len(iocs[k]) < 500:
                            for m in pat.findall(data):
                                iocs[k].add(m.decode("utf-8", errors="ignore"))

            done_gb += 2
            pct = min(100.0, done_gb * 100.0 / total_gb)
            el = max(0.1, time.time() - t0)
            mbps = (done_gb * 1024.0) / el
            rem_s = ((total_gb - done_gb) * 1024.0) / max(0.1, mbps)
            eta_m = int(rem_s // 60)
            log_fn(f"Block {blk_gb}->{blk_gb+2} GB ({pct:.1f}%) | {mbps:.1f} MB/s | ETA ~{eta_m}m | counts={counts}")
            if prog_fn:
                prog_fn(pct, counts)
            if len(seen_off) > 50000:
                seen_off.clear()
            gc.collect()
    except Exception:
        log_fn("CARVE ERROR:\n" + traceback.format_exc())

    os.close(fd)
    elapsed = time.time() - t0
    rep = os.path.join(out_dir, "Forensic_Recovery_Report.txt")
    with open(rep, "w", encoding="utf-8") as rf:
        rf.write(f"Device: {device} | Range: {start_gb}->{end_gb} GB | Reverse: {reverse} | Elapsed: {elapsed:.1f}s\n")
        rf.write(f"Counts: {counts}\nUnique SHA-256 hashes: {len(seen_hash)}\n\n")
        for k, vals in iocs.items():
            rf.write(f"=== {k} ({len(vals)}) ===\n" + "\n".join(sorted(vals)) + "\n\n")
    log_fn(f"DONE in {elapsed:.1f}s! Counts={counts} | Report -> {rep}")


def run_memory_triage(device, out_dir, start_gb, end_gb, log_fn=print, stop_ev=None):
    os.makedirs(out_dir, exist_ok=True)
    rep_path = os.path.join(out_dir, "Memory_Forensics_IOC_Report.txt")
    fd = os.open(device, os.O_RDONLY | O_BIN)
    start_off = max(0, start_gb * 1024 * 1024 * 1024)
    max_off = end_gb * 1024 * 1024 * 1024
    os.lseek(fd, start_off, os.SEEK_SET)
    offset = start_off
    patterns = {
        "URL": re.compile(rb"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{8,120}"),
        "JWT": re.compile(rb"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
        "AWS_KEY": re.compile(rb"AKIA[0-9A-Z]{16}"),
        "GH_TOKEN": re.compile(rb"gh[pousr]_[A-Za-z0-9_]{36,}"),
        "PEM_KEY": re.compile(rb"-----BEGIN [A-Z ]+PRIVATE KEY-----"),
        "EMAIL": re.compile(rb"[A-Za-z0-9._%+-]{3,40}@[A-Za-z0-9.-]+\.[A-Za-z]{2,10}"),
    }
    found = {k: set() for k in patterns}
    log_fn(f"=== Memory & Artifact IOC Triage: {device} ({start_gb}->{end_gb} GB) ===")
    while offset < max_off:
        if stop_ev and stop_ev.is_set():
            break
        try:
            data = os.read(fd, CHUNK)
        except OSError:
            offset += 1024 * 1024
            os.lseek(fd, offset, os.SEEK_SET)
            continue
        if not data:
            break
        for k, pat in patterns.items():
            if len(found[k]) < 500:
                for m in pat.findall(data):
                    found[k].add(m.decode("utf-8", errors="ignore"))
        offset += len(data)
    os.close(fd)
    with open(rep_path, "w", encoding="utf-8") as rf:
        for k, vals in found.items():
            rf.write(f"=== {k} ({len(vals)}) ===\n")
            for v in sorted(vals):
                rf.write(v + "\n")
            rf.write("\n")
            log_fn(f"  {k}: {len(vals)} unique artifacts")
    log_fn(f"Saved Memory IOC Report -> {rep_path}")


def run_full_scan(device, out_dir, start_gb, end_gb, reverse=False, keyword="Cybersecurity", log_fn=print, prog_fn=None, stop_ev=None, opts=None):
    if (device.startswith("MTP:") or device.startswith("ADB:")) and fmc:
        log_fn(f"=== Mobile Device Logical Extraction: {device} ===")
        fmc.extract_mobile_device(device, out_dir, log_fn)
        if opts and opts.get("verify", True):
            run_verify(out_dir, log_fn)
        fmc.analyze_mobile_backups_and_apks(out_dir, log_fn)
        log_fn("=== MOBILE EXTRACTION COMPLETE ===")
        return
    opts = opts or {"fs": True, "undelete": True, "entropy": True, "carve": True, "ioc": True, "browser": True, "verify": True}
    if opts.get("fs", True):
        log_fn("=== [1/6] Filesystem, Partition (GPT/MBR/ext4/APFS) & MFT Inspection ===")
        try:
            if fad:
                fad.inspect_partitions_and_smart(device, log_fn)
            run_fs_inspect(device, keyword, log_fn)
        except Exception as e:
            log_fn(f"FS inspect skipped: {e}")
    if stop_ev and stop_ev.is_set():
        return

    if opts.get("undelete", True):
        log_fn("=== [2/6] Deleted Record Undelete (NTFS / exFAT / FAT32) ===")
        try:
            u_ntfs = run_ntfs_undelete(device, out_dir, keyword="", log_fn=log_fn)
            u_exfat = fde.undelete_exfat_entries(device, out_dir, log_fn) if fde else 0
            u_fat32 = fde.undelete_fat32_entries(device, out_dir, log_fn) if fde else 0
            log_fn(f"Undeleted intact records: NTFS={u_ntfs}, exFAT={u_exfat}, FAT32={u_fat32}")
        except Exception as e:
            log_fn(f"Undelete skipped: {e}")
    if stop_ev and stop_ev.is_set():
        return

    ent_info = {}
    if opts.get("entropy", True):
        log_fn("=== [3/6] Shannon Entropy & Encrypted Volume Scan ===")
        try:
            ent_info = fde.detect_encrypted_containers(device, end_gb, log_fn, stop_ev) if fde else {}
        except Exception as e:
            log_fn(f"Entropy scan skipped: {e}")
    if stop_ev and stop_ev.is_set():
        return

    if opts.get("carve", True):
        log_fn("=== [4/6] Single-Pass 15-Format Ultra Carver + IOC Triage ===")
        run_carve(device, out_dir, start_gb, end_gb, reverse, log_fn, prog_fn, stop_ev, collect_ioc=opts.get("ioc", True))
    if stop_ev and stop_ev.is_set():
        return

    if opts.get("browser", True) or opts.get("ioc", True):
        log_fn("=== [5/6] Carved SQLite, Persistence, Crypto/PCAP, SleuthKit & YARA Triage ===")
        if opts.get("browser", True) and fde:
            fde.extract_browser_sqlite_artifacts(out_dir, log_fn)
        if fce:
            fce.unpack_nested_attachments(out_dir, log_fn)
            fce.extract_sqlite_deleted_strings(out_dir, log_fn)
        if fad:
            if opts.get("browser", True):
                fad.parse_whatsapp_and_browser_extras(out_dir, log_fn)
                fad.parse_lnk_and_prefetch_artifacts(out_dir, log_fn)
            if opts.get("ioc", True):
                fad.collect_persistence_and_secrets(out_dir, log_fn)
                fad.analyze_pcap_and_crypto(out_dir, log_fn)
                fad.parse_evtx_security_events(out_dir, log_fn)
        if opts.get("ioc", True) and flo:
            flo.scan_recovered_yara_style(out_dir, log_fn)
            flo.collect_live_system_triage(out_dir, log_fn)
        if opts.get("ioc", True) and frl:
            frl.hunt_redteam_leads_in_dir(out_dir, out_dir, log_fn)
        if fit:
            yar_dir = opts.get("yar_dir", "")
            if yar_dir:
                fit.load_and_run_yara_rules(yar_dir, out_dir, log_fn)
            fit.flag_locked_archives_for_cracking(out_dir, log_fn)
            if opts.get("vt_key"):
                os.environ["VT_API_KEY"] = opts["vt_key"]
        if feb:
            feb.run_sleuthkit_or_photorec(device, out_dir, log_fn)
            if device.lower().endswith((".vmem", ".dmp", ".raw")):
                feb.run_volatility3_triage(device, out_dir, log_fn)

    if opts.get("verify", True):
        log_fn("=== [6/6] Auto-Verify, Fragment Stitch, Manifest, Malware/EXIF Triage & HTML Report ===")
        run_verify(out_dir, log_fn)
        if fce:
            fce.stitch_orphan_zip_fragments(os.path.join(out_dir, "_Corrupt_Or_Partial"), out_dir, log_fn)
        if fea:
            fea.generate_evidence_manifest(out_dir, log_fn)
            fea.triage_pe_elf_malware(out_dir, log_fn)
            fea.extract_exif_and_stego(out_dir, log_fn)
        if fad:
            fad.build_macb_super_timeline(out_dir, log_fn)
        if fde:
            fde.generate_html_report(out_dir, device, ent_info, log_fn)
    log_fn("=== ALL-IN-ONE FULL RECOVERY COMPLETE ===")


def run_scan_all_external(out_dir, reverse=False, log_fn=print, prog_fn=None, stop_ev=None, opts=None):
    drives = [d for d in list_all_drives() if not d["device"].endswith("C:") and "PhysicalDrive" not in d["device"]]
    log_fn(f"=== SCAN-ALL QUEUE: {len(drives)} external/secondary volumes ===")
    for d in drives:
        if stop_ev and stop_ev.is_set():
            break
        tag = d["device"].replace("\\", "").replace(".", "").replace(":", "")
        sub_out = os.path.join(out_dir, f"Drive_{tag}")
        log_fn(f"--- Scanning {d['label']} -> {sub_out} ---")
        run_full_scan(d["device"], sub_out, 0, d["size_gb"], reverse, "Cybersecurity", log_fn, prog_fn, stop_ev, opts)
    log_fn("=== SCAN-ALL QUEUE COMPLETE ===")


def run_verify(root_dir, log_fn=print):
    corrupt_dir = os.path.join(root_dir, "_Corrupt_Or_Partial")
    os.makedirs(corrupt_dir, exist_ok=True)
    ok, bad = {}, {}
    for dp, _, fns in os.walk(root_dir):
        if "_Corrupt_Or_Partial" in dp:
            continue
        for fn in fns:
            p = os.path.join(dp, fn)
            ext = os.path.splitext(fn)[1].lower()
            valid = True
            if ext == ".jpg":
                with open(p, "rb") as f:
                    d = f.read()
                valid = len(d) >= 2048 and d.startswith(b"\xff\xd8\xff") and d.endswith(b"\xff\xd9") and b"\xff\xda" in d
            elif ext == ".png":
                with open(p, "rb") as f:
                    d = f.read()
                valid = d.startswith(b"\x89PNG\r\n\x1a\n") and d.endswith(b"IEND\xaeB`\x82")
            elif ext == ".pdf":
                with open(p, "rb") as f:
                    d = f.read()
                valid = len(d) > 512 and d.startswith(b"%PDF-") and b"%%EOF" in d[-2048:]
            elif ext in (".docx", ".pptx", ".xlsx", ".zip", ".apk"):
                try:
                    with zipfile.ZipFile(p, "r") as zf:
                        valid = zf.testzip() is None
                except Exception:
                    valid = False
            else:
                continue
            if valid:
                ok[ext] = ok.get(ext, 0) + 1
            else:
                bad[ext] = bad.get(ext, 0) + 1
                shutil.move(p, os.path.join(corrupt_dir, fn))
    log_fn(f"VERIFIED OPENABLE: {ok}\nISOLATED CORRUPT: {bad}")


WEB_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<title>ForensicForge v1.0 // APEX Red Team DFIR Console</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;700&family=Outfit:wght@400;600;700;800&display=swap" rel="stylesheet">
<style>
  :root{--bg:#05060a;--bg2:#0a0d14;--panel:rgba(15,19,29,.92);--border:rgba(239,68,68,.22);--red:#ef4444;--red2:#991b1b;--cyan:#00f0ff;--amber:#f59e0b;--green:#10b981;--text:#f8fafc;--muted:#94a3b8}
  *{box-sizing:border-box;margin:0;padding:0;font-family:'Outfit','Segoe UI',sans-serif}
  body{background:radial-gradient(circle at 85% 10%,rgba(239,68,68,.14),transparent 38%),var(--bg);color:var(--text);display:flex;min-height:100vh}
  .sidebar{width:255px;background:var(--bg2);border-right:1px solid var(--border);padding:20px 14px;display:flex;flex-direction:column;gap:8px;flex-shrink:0}
  .logo{font-size:19px;font-weight:800;color:var(--red);letter-spacing:1px;text-shadow:0 0 18px rgba(239,68,68,.4)}
  .logo-sub{font-size:11px;color:var(--cyan);font-family:'JetBrains Mono',monospace;margin-bottom:14px}
  .nav-btn{background:transparent;border:1px solid transparent;color:var(--muted);padding:11px 14px;border-radius:10px;text-align:left;font-weight:600;cursor:pointer;font-size:13px;transition:.15s}
  .nav-btn:hover,.nav-btn.active{background:rgba(239,68,68,.12);border-color:var(--border);color:#fff}
  .nav-btn.active{border-left:3px solid var(--red);color:var(--red)}
  .side-foot{margin-top:auto;font-size:11px;color:var(--muted);border-top:1px solid rgba(255,255,255,.06);padding-top:12px;font-family:'JetBrains Mono',monospace}
  .main{flex:1;padding:22px 26px;overflow:auto}
  .topbar{display:flex;justify-content:space-between;align-items:center;margin-bottom:18px}
  .pill{padding:6px 14px;border-radius:999px;font-size:12px;font-weight:700;background:var(--panel);border:1px solid var(--border)}
  .kpis{display:grid;grid-template-columns:repeat(6,1fr);gap:12px;margin-bottom:18px}
  .kpi{background:var(--panel);border:1px solid var(--border);border-radius:12px;padding:14px;position:relative;overflow:hidden}
  .kpi::after{content:"";position:absolute;top:0;left:0;right:0;height:2px;background:linear-gradient(90deg,var(--red),transparent)}
  .kpi span{font-size:11px;color:var(--muted);text-transform:uppercase;letter-spacing:.8px}
  .kpi b{display:block;font-size:24px;margin-top:4px;color:#fff;font-family:'JetBrains Mono',monospace}
  .card{background:var(--panel);border:1px solid var(--border);border-radius:14px;padding:18px;margin-bottom:16px;box-shadow:0 10px 30px rgba(0,0,0,.45)}
  .grid2{display:grid;grid-template-columns:1.1fr .9fr;gap:16px}
  label{display:block;font-size:12px;color:var(--muted);margin-bottom:5px}
  select,input{width:100%;padding:10px 12px;border-radius:8px;border:1px solid rgba(255,255,255,.1);background:var(--bg);color:#fff;margin-bottom:10px;font-size:13px}
  .row{display:flex;gap:10px;flex-wrap:wrap;align-items:center}
  .btn{border:0;border-radius:8px;padding:10px 16px;font-weight:700;cursor:pointer;color:#fff;font-size:13px;transition:.15s}
  .btn:hover{transform:translateY(-1px);box-shadow:0 0 18px rgba(239,68,68,.35)}
  .btn-primary{background:linear-gradient(135deg,#ef4444,#991b1b)}
  .btn-sec{background:#151b28;border:1px solid rgba(255,255,255,.12)}
  .btn-cyan{background:#0b2530;border:1px solid rgba(0,240,255,.4);color:var(--cyan)}
  .btn-stop{background:#450a0a;border:1px solid var(--red)}
  .sw-grid{display:grid;grid-template-columns:repeat(3,1fr);gap:8px;margin:8px 0 12px}
  .sw{display:flex;align-items:center;gap:8px;background:var(--bg);border:1px solid rgba(255,255,255,.08);padding:8px 10px;border-radius:8px;font-size:12px;cursor:pointer}
  .sw input{width:auto;margin:0;accent-color:var(--red)}
  .bar-wrap{height:10px;background:var(--bg);border-radius:999px;overflow:hidden;margin:12px 0;border:1px solid rgba(255,255,255,.08)}
  .bar{height:100%;width:0%;background:linear-gradient(90deg,#991b1b,#ef4444,#f59e0b);transition:width .3s}
  pre{background:#030407;border:1px solid var(--border);border-radius:10px;padding:14px;height:360px;overflow:auto;color:#fca5a5;font-family:'JetBrains Mono',monospace;font-size:12px;line-height:1.5}
  .tab{display:none}.tab.active{display:block}
  table{width:100%;border-collapse:collapse;font-size:12px}
  th,td{padding:9px 10px;border-bottom:1px solid rgba(255,255,255,.06);text-align:left}
  th{color:var(--red);text-transform:uppercase;font-size:11px}
  tr:hover{background:rgba(239,68,68,.08);cursor:pointer}
  .sev-CRITICAL{color:#ef4444;font-weight:800}.sev-HIGH{color:#f59e0b;font-weight:700}.sev-MEDIUM{color:#00f0ff}
</style>
</head>
<body>
  <aside class="sidebar">
    <div class="logo">⚔️ FORENSICFORGE</div>
    <div class="logo-sub">APEX RED TEAM DFIR v1.0</div>
    <button class="nav-btn active" onclick="showTab('mission',this)">01 // Mission Control</button>
    <button class="nav-btn" onclick="showTab('console',this)">02 // Live Terminal</button>
    <button class="nav-btn" onclick="showTab('evidence',this);loadFiles()">03 // Evidence Vault</button>
    <button class="nav-btn" onclick="showTab('leads',this);loadLeads()">04 // Red Team Leads</button>
    <div class="side-foot">
      Author: @pratikkhairnarsec<br/>
      136 C-Regex Signatures<br/>
      74 Red Team Lead Rules
    </div>
  </aside>

  <main class="main">
    <div class="topbar">
      <div style="font-size:14px;color:var(--muted)">Target Engine: <b style="color:#fff">Windows &amp; Kali Linux Raw Block / MTP / ADB</b></div>
      <div class="pill" id="adminBadge">Checking Privileges...</div>
    </div>

    <div class="kpis" id="stats"></div>

    <section id="tab-mission" class="tab active">
      <div class="grid2">
        <div class="card">
          <label>Target Disk / Partition / Mobile (MTP/ADB) / .img</label>
          <div class="row"><select id="device" style="flex:1"></select><button class="btn btn-sec" onclick="loadDrives()">Refresh</button></div>
          <label>Evidence Output Directory</label>
          <input id="out" value="C:\Users\prati\Documents\Recovered_Forensics_Output"/>
          <div class="row">
            <div style="flex:1"><label>Start GB</label><input id="sgb" type="number" value="0"/></div>
            <div style="flex:1"><label>End GB</label><input id="egb" type="number" value="120"/></div>
            <div style="flex:1"><label>Custom YARA Dir</label><input id="yar" placeholder="Optional .yar folder"/></div>
            <div style="flex:1"><label>VirusTotal Key</label><input id="vtk" type="password" placeholder="Optional VT_API_KEY"/></div>
          </div>
        </div>
        <div class="card">
          <label>Pipeline Stage Switches [Y/N]</label>
          <div class="sw-grid">
            <label class="sw"><input id="o_fs" type="checkbox" checked/> FS / MFT</label>
            <label class="sw"><input id="o_undel" type="checkbox" checked/> Undelete</label>
            <label class="sw"><input id="o_ent" type="checkbox" checked/> Entropy/LUKS</label>
            <label class="sw"><input id="o_carve" type="checkbox" checked/> 30+ Carver</label>
            <label class="sw"><input id="o_ioc" type="checkbox" checked/> IOC / YARA</label>
            <label class="sw"><input id="o_ver" type="checkbox" checked/> Verify+HTML</label>
            <label class="sw"><input id="rev" type="checkbox"/> Reverse Scan</label>
          </div>
          <div class="row">
            <button class="btn btn-primary" onclick="start('full')">ONE-CLICK FULL RECOVERY</button>
            <button class="btn btn-cyan" onclick="start('turbo')">TURBO 136-SIG + 74-LEADS</button>
            <button class="btn btn-sec" onclick="start('scan-all')">SCAN ALL DRIVES</button>
            <button class="btn btn-sec" onclick="start('probe')">Probe</button>
            <button class="btn btn-sec" onclick="start('fs')">FS/MFT</button>
            <button class="btn btn-sec" onclick="start('mem')">Mem/IOC</button>
            <button class="btn btn-sec" onclick="start('image')">.dd Image</button>
            <button class="btn btn-sec" onclick="start('organize')">Rename Meta/Date</button>
            <button class="btn btn-stop" onclick="fetch('/api/stop',{method:'POST'})">ABORT</button>
          </div>
          <div class="bar-wrap"><div class="bar" id="pbar"></div></div>
          <div id="statusTxt" style="font-size:12px;color:var(--cyan);font-family:'JetBrains Mono',monospace">STATUS: IDLE</div>
        </div>
      </div>
    </section>

    <section id="tab-console" class="tab">
      <div class="card"><label>Live Forensic Telemetry Stream</label><pre id="logs"></pre></div>
    </section>

    <section id="tab-evidence" class="tab">
      <div class="card">
        <div class="row" style="justify-content:space-between;margin-bottom:10px">
          <label style="margin:0;color:var(--cyan);font-weight:700">RECOVERED ARTIFACTS &amp; REPORTS</label>
          <button class="btn btn-cyan" onclick="loadFiles()">Refresh Vault</button>
        </div>
        <div style="max-height:240px;overflow:auto"><table><thead><tr><th>File</th><th>Size</th></tr></thead><tbody id="flist"></tbody></table></div>
        <img id="iprev" style="max-width:460px;max-height:300px;margin-top:12px;display:none;border:1px solid var(--red);border-radius:10px"/>
        <pre id="fprev" style="height:220px;margin-top:12px;display:none"></pre>
      </div>
    </section>

    <section id="tab-leads" class="tab">
      <div class="card">
        <div class="row" style="justify-content:space-between;margin-bottom:10px">
          <label style="margin:0;color:var(--red);font-weight:700">RED TEAM CREDENTIAL &amp; IOC LEADS</label>
          <button class="btn btn-primary" onclick="loadLeads()">Reload Leads</button>
        </div>
        <div style="max-height:420px;overflow:auto"><table><thead><tr><th>Severity</th><th>Rule</th><th>File</th><th>Match</th></tr></thead><tbody id="leadsTbl"></tbody></table></div>
      </div>
    </section>
  </main>

<script>
function showTab(id, btn){
  document.querySelectorAll('.tab').forEach(t=>t.classList.remove('active'));
  document.querySelectorAll('.nav-btn').forEach(b=>b.classList.remove('active'));
  document.getElementById('tab-'+id).classList.add('active');
  btn.classList.add('active');
}
async function loadDrives(){
  const r = await (await fetch('/api/drives')).json();
  const ab = document.getElementById('adminBadge');
  ab.textContent = r.admin ? 'PRIVILEGE: ADMIN / ROOT' : 'STANDARD USER (Elevate for Raw Disk)';
  ab.style.color = r.admin ? '#10b981' : '#f59e0b';
  const sel = document.getElementById('device'); sel.innerHTML = '';
  r.drives.forEach(d=>{ const o=document.createElement('option'); o.value=d.device; o.textContent=d.label; o.dataset.gb=d.size_gb; sel.appendChild(o); });
  if(r.drives.length) document.getElementById('egb').value = r.drives[0].size_gb;
  sel.onchange = ()=>{ const opt=sel.options[sel.selectedIndex]; if(opt) document.getElementById('egb').value=opt.dataset.gb; };
}
async function start(mode){
  await fetch('/api/start',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({
    mode, device:document.getElementById('device').value, out:document.getElementById('out').value,
    start_gb:+document.getElementById('sgb').value, end_gb:+document.getElementById('egb').value, reverse:document.getElementById('rev').checked,
    opts:{
      fs:document.getElementById('o_fs').checked, undelete:document.getElementById('o_undel').checked,
      entropy:document.getElementById('o_ent').checked, carve:document.getElementById('o_carve').checked,
      ioc:document.getElementById('o_ioc').checked, browser:document.getElementById('o_ioc').checked,
      verify:document.getElementById('o_ver').checked,
      yar_dir:document.getElementById('yar').value, vt_key:document.getElementById('vtk').value
    }
  })});
}
async function poll(){
  const s = await (await fetch('/api/status')).json();
  document.getElementById('pbar').style.width = s.pct + '%';
  document.getElementById('statusTxt').textContent = (s.running ? 'ACTIVE: ' : 'IDLE: ') + s.pct.toFixed(1) + '%';
  document.getElementById('logs').textContent = s.logs.join('\n');
  const keys = ['tar','jpg','pdf','zip','gz','exe'];
  document.getElementById('stats').innerHTML = keys.map(k=>`<div class="kpi"><span>${k}</span><b>${s.counts[k]||0}</b></div>`).join('');
}
async function loadFiles(){
  const r = await (await fetch('/api/files?out=' + encodeURIComponent(document.getElementById('out').value))).json();
  document.getElementById('flist').innerHTML = r.files.map(f=>`<tr onclick="previewFile('${encodeURIComponent(f.name)}')"><td>${f.name}</td><td>${(f.size/1024).toFixed(1)} KB</td></tr>`).join('') || '<tr><td colspan="2">No artifacts yet.</td></tr>';
}
async function previewFile(n){
  const el = document.getElementById('fprev'), img = document.getElementById('iprev');
  const url = '/api/preview?out=' + encodeURIComponent(document.getElementById('out').value) + '&name=' + n;
  const dec = decodeURIComponent(n).toLowerCase();
  if(dec.endsWith('.jpg')||dec.endsWith('.png')||dec.endsWith('.gif')||dec.endsWith('.webp')){
    el.style.display='none'; img.style.display='block'; img.src = url + '&raw=1';
  } else {
    img.style.display='none'; el.style.display='block';
    el.textContent = await (await fetch(url)).text();
  }
}
async function loadLeads(){
  const r = await (await fetch('/api/leads?out=' + encodeURIComponent(document.getElementById('out').value))).json();
  document.getElementById('leadsTbl').innerHTML = r.leads.map(l=>`<tr><td class="sev-${l.severity}">${l.severity}</td><td>${l.type}</td><td>${l.file}</td><td><code>${l.match}</code></td></tr>`).join('') || '<tr><td colspan="4">No leads report yet.</td></tr>';
}
loadDrives(); setInterval(poll, 1000);
</script>
</body>
</html>"""


def run_web_ui(port=8787):
    state = {"running": False, "pct": 0.0, "counts": {}, "logs": [], "stop": threading.Event()}

    def log_fn(m):
        state["logs"] = (state["logs"] + [str(m)])[-250:]

    def prog_fn(p, c):
        state["pct"] = p
        state["counts"] = dict(c)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _json(self, obj, code=200):
            b = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b)

        def do_GET(self):
            if self.path == "/":
                b = WEB_HTML.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write(b)
            elif self.path == "/api/drives":
                self._json({"admin": is_admin(), "drives": list_all_drives()})
            elif self.path == "/api/status":
                self._json({"running": state["running"], "pct": state["pct"], "counts": state["counts"], "logs": state["logs"]})
            elif self.path.startswith("/api/leads"):
                from urllib.parse import urlparse, parse_qs
                qs = parse_qs(urlparse(self.path).query)
                out_d = qs.get("out", [r"C:\Users\prati\Documents\Recovered_Forensics_Output"])[0]
                lp = os.path.join(out_d, "Forensic_RedTeam_Leads_Report.json")
                leads = []
                if os.path.isfile(lp):
                    with open(lp, "r", encoding="utf-8") as f:
                        leads = json.load(f)
                self._json({"leads": leads})
            elif self.path.startswith("/api/files"):
                from urllib.parse import urlparse, parse_qs
                qs = parse_qs(urlparse(self.path).query)
                out_d = qs.get("out", [r"C:\Users\prati\Documents\Recovered_Forensics_Output"])[0]
                items = []
                if os.path.isdir(out_d):
                    for dp, _, fns in os.walk(out_d):
                        for fn in fns[:50]:
                            p = os.path.join(dp, fn)
                            items.append({"name": os.path.relpath(p, out_d), "size": os.path.getsize(p)})
                        if len(items) >= 120:
                            break
                self._json({"files": items})
            elif self.path.startswith("/api/preview"):
                from urllib.parse import urlparse, parse_qs
                qs = parse_qs(urlparse(self.path).query)
                out_d = os.path.abspath(qs.get("out", [r"C:\Users\prati\Documents\Recovered_Forensics_Output"])[0])
                rel = qs.get("name", [""])[0]
                is_raw = qs.get("raw", ["0"])[0] == "1"
                target = os.path.abspath(os.path.join(out_d, rel))
                if target.startswith(out_d) and os.path.isfile(target):
                    if is_raw:
                        with open(target, "rb") as f:
                            b = f.read(16 * 1024 * 1024)
                        ctype = "image/png" if target.lower().endswith(".png") else "image/jpeg"
                        self.send_response(200)
                        self.send_header("Content-Type", ctype)
                        self.end_headers()
                        self.wfile.write(b)
                        return
                    with open(target, "rb") as f:
                        raw = f.read(8192)
                    if b"\x00" in raw[:512]:
                        lines = [f"{i:08x}  {' '.join(f'{x:02x}' for x in raw[i:i+16]):<48}  {''.join(chr(x) if 32<=x<127 else '.' for x in raw[i:i+16])}" for i in range(0, min(len(raw), 2048), 16)]
                        txt = "\n".join(lines)
                    else:
                        txt = raw.decode("utf-8", errors="replace")
                else:
                    txt = "Access denied or not found."
                b = txt.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.end_headers()
                self.wfile.write(b)
            else:
                self.send_error(404)

        def do_POST(self):
            ln = int(self.headers.get("Content-Length", 0))
            body = json.loads(self.rfile.read(ln) or b"{}") if ln else {}
            if self.path == "/api/stop":
                state["stop"].set()
                self._json({"ok": True})
            elif self.path == "/api/start" and not state["running"]:
                state["stop"].clear()
                state["running"] = True
                state["pct"] = 0.0
                state["logs"] = []

                def job():
                    try:
                        m, dev, out_d = body["mode"], body["device"], body["out"]
                        sgb, egb, rev = int(body["start_gb"]), int(body["end_gb"]), bool(body["reverse"])
                        if m == "full":
                            run_full_scan(dev, out_d, sgb, egb, rev, "Cybersecurity", log_fn, prog_fn, state["stop"], body.get("opts"))
                        elif m == "probe":
                            run_probe(dev, egb, log_fn, state["stop"])
                        elif m == "fs":
                            run_fs_inspect(dev, "Cybersecurity", log_fn)
                        elif m == "mem":
                            run_memory_triage(dev, out_d, sgb, egb, log_fn, state["stop"])
                        elif m == "verify":
                            run_verify(out_d, log_fn)
                        elif m == "organize" and fea:
                            fea.batch_rename_with_metadata(out_d, _resolve_carved_meta, log_fn)
                            fea.dedup_existing_folder(out_d, log_fn)
                        elif m == "scan-all":
                            run_scan_all_external(out_d, rev, log_fn, prog_fn, state["stop"], body.get("opts"))
                        elif m == "image" and feb:
                            feb.acquire_forensic_dd_image(dev, out_d, egb, log_fn, prog_fn, state["stop"])
                        elif m == "turbo" and fts:
                            fts.turbo_scan_and_hunt(dev, out_d, sgb, egb, log_fn, prog_fn, state["stop"])
                    except Exception:
                        log_fn(traceback.format_exc())
                    finally:
                        state["running"] = False

                threading.Thread(target=job, daemon=True).start()
                self._json({"ok": True})
            else:
                self._json({"ok": False}, 409)

    print(f"Web UI running at http://127.0.0.1:{port} (Press Ctrl+C to stop)")
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()


class ForensicGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("FORENSICFORGE v2.0 APEX — KALI & WINDOWS DFIR COMMAND CENTER")
        self.root.geometry("1200x800")
        self.root.minsize(1020, 680)
        self.root.configure(bg="#09090b")
        self.stop_ev = threading.Event()
        self.q = queue.Queue()
        self.drives = []
        self.nav_frames = {}
        self.nav_btns = {}
        self._build_ui()
        self.refresh_drives()
        self._poll_queue()

    def _open_path(self, path):
        if not os.path.exists(path):
            return
        if IS_WIN:
            os.startfile(path)
        else:
            subprocess.Popen(["xdg-open", path])

    def _switch_tab(self, name):
        for k, f in self.nav_frames.items():
            f.pack_forget()
            self.nav_btns[k].configure(bg="#111116", fg="#a1a1aa")
        self.nav_frames[name].pack(fill="both", expand=True)
        self.nav_btns[name].configure(bg="#dc2626", fg="#ffffff")

    def _build_ui(self):
        style = ttk.Style()
        style.theme_use("clam")
        style.configure("Apex.Horizontal.TProgressbar", troughcolor="#18181b", background="#dc2626", thickness=14, borderwidth=0)
        style.configure("TCombobox", fieldbackground="#18181b", background="#27272a", foreground="#f4f4f5")

        # Top Command Header Bar
        hdr = tk.Frame(self.root, bg="#111116", pady=10, padx=16, highlightthickness=1, highlightbackground="#27272a")
        hdr.pack(fill="x")
        tk.Label(hdr, text="FORENSICFORGE v2.0", font=("Consolas", 15, "bold"), fg="#ef4444", bg="#111116").pack(side="left")
        tk.Label(hdr, text="  APEX DFIR & RAW RECOVERY", font=("Segoe UI", 10, "bold"), fg="#e4e4e7", bg="#111116").pack(side="left")

        plat_lbl = f"OS: {'WINDOWS' if IS_WIN else 'KALI / LINUX'} | 12/12 ENGINES"
        tk.Label(hdr, text=plat_lbl, bg="#18181b", fg="#10b981", font=("Consolas", 9, "bold"), padx=10, pady=4).pack(side="right", padx=6)
        admin_txt = "PRIVILEGE: ROOT / ADMIN" if is_admin() else "ELEVATE TO ADMIN"
        admin_col = "#166534" if is_admin() else "#b45309"
        tk.Button(hdr, text=admin_txt, bg=admin_col, fg="#ffffff", font=("Segoe UI", 9, "bold"),
                  relief="flat", padx=12, pady=4, command=relaunch_as_admin).pack(side="right", padx=4)

        # Shared Target & Output Bar
        target_bar = tk.Frame(self.root, bg="#0d0d12", padx=16, pady=10, highlightthickness=1, highlightbackground="#1f1f27")
        target_bar.pack(fill="x", padx=12, pady=(10, 6))
        tk.Label(target_bar, text="TARGET MEDIA", fg="#ef4444", bg="#0d0d12", font=("Consolas", 9, "bold")).grid(row=0, column=0, sticky="w")
        self.drive_var = tk.StringVar()
        self.drive_cb = ttk.Combobox(target_bar, textvariable=self.drive_var, width=62, state="readonly")
        self.drive_cb.grid(row=0, column=1, padx=8, sticky="w")
        tk.Button(target_bar, text="Refresh Drives", bg="#27272a", fg="#f4f4f5", relief="flat", padx=10, pady=3, command=self.refresh_drives).grid(row=0, column=2, padx=4)
        tk.Button(target_bar, text="Mount .IMG / .DD", bg="#7f1d1d", fg="#ffffff", relief="flat", padx=10, pady=3, command=self.pick_image).grid(row=0, column=3, padx=4)

        tk.Label(target_bar, text="OUTPUT VAULT", fg="#38bdf8", bg="#0d0d12", font=("Consolas", 9, "bold")).grid(row=1, column=0, sticky="w", pady=(8, 0))
        default_out = r"C:\Users\prati\Documents\Recovered_Forensics_Output" if IS_WIN else os.path.expanduser("~/Recovered_Forensics_Output")
        self.out_var = tk.StringVar(value=default_out)
        tk.Entry(target_bar, textvariable=self.out_var, width=65, bg="#18181b", fg="#f4f4f5", insertbackground="#ef4444", relief="flat").grid(row=1, column=1, padx=8, pady=(8, 0), sticky="w")
        tk.Button(target_bar, text="Browse", bg="#27272a", fg="#f4f4f5", relief="flat", padx=10, pady=3, command=self.browse_out).grid(row=1, column=2, padx=4, pady=(8, 0))
        tk.Button(target_bar, text="Open Output", bg="#065f46", fg="#ffffff", relief="flat", padx=10, pady=3, command=lambda: self._open_path(self.out_var.get())).grid(row=1, column=3, padx=4, pady=(8, 0))

        # Body Split: Left Navigation Rail + Right Workspace
        body = tk.Frame(self.root, bg="#09090b")
        body.pack(fill="x", padx=12, pady=4)

        rail = tk.Frame(body, bg="#111116", width=190, highlightthickness=1, highlightbackground="#27272a")
        rail.pack(side="left", fill="y", padx=(0, 10))
        rail.pack_propagate(False)
        tk.Label(rail, text="MODULES", fg="#71717a", bg="#111116", font=("Consolas", 8, "bold"), pady=8).pack(anchor="w", padx=12)

        workspace = tk.Frame(body, bg="#111116", highlightthickness=1, highlightbackground="#27272a", padx=14, pady=10)
        workspace.pack(side="left", fill="both", expand=True)

        tabs = [
            ("recovery", "Recovery & Carve"),
            ("dfir", "Disk & FS Forensics"),
            ("mobile", "Mobile & Sanitize"),
            ("audit", "Engine Audit (12/12)"),
        ]
        for key, label in tabs:
            b = tk.Button(rail, text=f"  {label}", anchor="w", bg="#111116", fg="#a1a1aa",
                          font=("Segoe UI", 9, "bold"), relief="flat", pady=9, command=lambda k=key: self._switch_tab(k))
            b.pack(fill="x", padx=6, pady=2)
            self.nav_btns[key] = b
            self.nav_frames[key] = tk.Frame(workspace, bg="#111116")

        # Tab 1: Recovery & Carve
        t1 = self.nav_frames["recovery"]
        r1 = tk.Frame(t1, bg="#111116")
        r1.pack(fill="x", pady=(0, 6))
        tk.Label(r1, text="Start GB:", fg="#d4d4d8", bg="#111116", font=("Segoe UI", 9)).pack(side="left")
        self.start_gb = tk.IntVar(value=0)
        tk.Entry(r1, textvariable=self.start_gb, width=6, bg="#18181b", fg="#f4f4f5", relief="flat").pack(side="left", padx=6)
        tk.Label(r1, text="End GB:", fg="#d4d4d8", bg="#111116", font=("Segoe UI", 9)).pack(side="left")
        self.end_gb = tk.IntVar(value=120)
        tk.Entry(r1, textvariable=self.end_gb, width=6, bg="#18181b", fg="#f4f4f5", relief="flat").pack(side="left", padx=6)
        self.rev_var = tk.BooleanVar(value=False)
        tk.Checkbutton(r1, text="Reverse Sweep (End -> Start)", variable=self.rev_var,
                       bg="#111116", fg="#ef4444", selectcolor="#18181b", activebackground="#111116").pack(side="left", padx=12)

        yn = tk.Frame(t1, bg="#111116")
        yn.pack(fill="x", pady=4)
        self.yn_vars = {}
        for key, lbl in [("fs", "FS/MFT"), ("undelete", "Undelete"), ("entropy", "Entropy/LUKS"),
                         ("carve", "15-Carver"), ("ioc", "IOC/YARA"), ("browser", "BrowserDB"), ("verify", "Verify+HTML")]:
            v = tk.BooleanVar(value=True)
            self.yn_vars[key] = v
            tk.Checkbutton(yn, text=f"{lbl} [Y/N]", variable=v, bg="#111116", fg="#e4e4e7",
                           selectcolor="#18181b", activebackground="#111116").pack(side="left", padx=6)

        b1 = tk.Frame(t1, bg="#111116")
        b1.pack(fill="x", pady=(8, 2))
        for txt, col, cmd in [
            ("ONE-CLICK FULL RECOVERY", "#dc2626", lambda: self.launch("full")),
            ("FAST CARVE (TRIM SKIP)", "#b91c1c", lambda: self.launch("carve")),
            ("TURBO 136+74 ENGINE", "#991b1b", lambda: self.launch("turbo")),
            ("SCAN ALL EXTERNAL", "#7f1d1d", lambda: self.launch("scan-all")),
            ("STOP SCAN", "#3f3f46", self.stop_scan),
        ]:
            tk.Button(b1, text=txt, bg=col, fg="white", font=("Segoe UI", 9, "bold"), relief="flat", padx=12, pady=7, command=cmd).pack(side="left", padx=4)

        # Tab 2: Disk & FS Forensics
        t2 = self.nav_frames["dfir"]
        tk.Label(t2, text="Deep Filesystem, Metadata, Imaging & Verification Pipelines", fg="#a1a1aa", bg="#111116", font=("Segoe UI", 9)).pack(anchor="w", pady=(0, 8))
        b2 = tk.Frame(t2, bg="#111116")
        b2.pack(fill="x")
        for txt, col, cmd in [
            ("Inspect FS / $MFT / $I30", "#1d4ed8", lambda: self.launch("fs")),
            ("Probe Drive Noise / Fake Cap", "#0369a1", lambda: self.launch("probe")),
            ("Memory & IOC Triage", "#b91c1c", lambda: self.launch("mem")),
            ("Verify & Build HTML Report", "#047857", lambda: self.launch("verify")),
            ("Metadata Rename & Dedup", "#6d28d9", lambda: self.launch("organize")),
            ("Acquire .DD + SHA-256", "#b45309", lambda: self.launch("image")),
        ]:
            tk.Button(b2, text=txt, bg=col, fg="white", font=("Segoe UI", 9, "bold"), relief="flat", padx=10, pady=7, command=cmd).pack(side="left", padx=4, pady=4)

        # Tab 3: Mobile & Sanitize (NIST 800-88)
        t3 = self.nav_frames["mobile"]
        tk.Label(t3, text="Mobile ADB/MTP Extraction & NIST SP 800-88 Rev.1 Removable Media Sanitizer", fg="#a1a1aa", bg="#111116", font=("Segoe UI", 9)).pack(anchor="w", pady=(0, 8))
        srow = tk.Frame(t3, bg="#111116")
        srow.pack(fill="x", pady=4)
        tk.Label(srow, text="Wipe Mode:", fg="#e4e4e7", bg="#111116").pack(side="left")
        self.wipe_mode_var = tk.StringVar(value="purge")
        ttk.Combobox(srow, textvariable=self.wipe_mode_var, values=["clear", "purge"], width=10, state="readonly").pack(side="left", padx=6)
        tk.Label(srow, text="Passes:", fg="#e4e4e7", bg="#111116").pack(side="left")
        self.wipe_passes_var = tk.IntVar(value=1)
        tk.Entry(srow, textvariable=self.wipe_passes_var, width=4, bg="#18181b", fg="#f4f4f5", relief="flat").pack(side="left", padx=6)
        tk.Label(srow, text="Confirm Token (type CONFIRM_SANITIZE):", fg="#f59e0b", bg="#111116").pack(side="left", padx=(10, 4))
        self.wipe_confirm_var = tk.StringVar(value="")
        tk.Entry(srow, textvariable=self.wipe_confirm_var, width=20, bg="#18181b", fg="#f4f4f5", relief="flat").pack(side="left", padx=4)
        tk.Button(srow, text="RUN NIST 800-88 SANITIZE", bg="#dc2626", fg="white", font=("Segoe UI", 9, "bold"),
                  relief="flat", padx=12, pady=6, command=lambda: self.launch("sanitize")).pack(side="left", padx=8)

        # Tab 4: Module Audit
        t4 = self.nav_frames["audit"]
        tk.Label(t4, text="Verify All 12 Internal Forensic Engines & External DFIR Binaries on PATH", fg="#a1a1aa", bg="#111116", font=("Segoe UI", 9)).pack(anchor="w", pady=(0, 8))
        tk.Button(t4, text="RUN 12/12 ENGINE AUDIT", bg="#059669", fg="white", font=("Segoe UI", 9, "bold"),
                  relief="flat", padx=14, pady=7, command=lambda: self.launch("audit")).pack(anchor="w")

        self._switch_tab("recovery")

        # Telemetry Progress + KPI Bar
        tel = tk.Frame(self.root, bg="#09090b", padx=14, pady=6)
        tel.pack(fill="x")
        self.pbar = ttk.Progressbar(tel, orient="horizontal", mode="determinate", style="Apex.Horizontal.TProgressbar")
        self.pbar.pack(fill="x", pady=(0, 6))
        self.stats_var = tk.StringVar(value="TAR: 0 | JPG: 0 | PNG: 0 | PDF: 0 | OFFICE/ZIP: 0 | GZ: 0 | EXE: 0 | TXT: 0 | MEDIA: 0")
        tk.Label(tel, textvariable=self.stats_var, fg="#10b981", bg="#09090b", font=("Consolas", 9, "bold")).pack(side="left")
        tk.Button(tel, text="Clear Log", bg="#27272a", fg="#e4e4e7", relief="flat", padx=8, command=lambda: self.log_box.delete("1.0", "end")).pack(side="right")

        # Live Color-Tagged Console
        self.log_box = scrolledtext.ScrolledText(self.root, bg="#050507", fg="#e4e4e7", font=("Consolas", 9), relief="flat", padx=10, pady=8)
        self.log_box.pack(fill="both", expand=True, padx=14, pady=(0, 14))
        self.log_box.tag_config("ERR", foreground="#f87171")
        self.log_box.tag_config("OK", foreground="#34d399")
        self.log_box.tag_config("INFO", foreground="#38bdf8")

    def pick_image(self):
        img = filedialog.askopenfilename(title="Select Disk Image", filetypes=[("Disk Images", "*.img *.dd *.raw *.bin"), ("All Files", "*.*")])
        if img:
            gb = max(1, int(round(os.path.getsize(img) / (1024**3))))
            self.drives.append({"device": img, "label": f"IMAGE: {os.path.basename(img)} ({gb} GB)", "size_gb": gb})
            self.drive_cb["values"] = [d["label"] for d in self.drives]
            self.drive_cb.current(len(self.drives) - 1)
            self.end_gb.set(gb)

    def refresh_drives(self):
        self.drives = list_all_drives()
        self.drive_cb["values"] = [d["label"] for d in self.drives]
        if self.drives:
            self.drive_cb.current(0)
            self.end_gb.set(self.drives[0]["size_gb"])

    def browse_out(self):
        d = filedialog.askdirectory()
        if d:
            self.out_var.set(d)

    def stop_scan(self):
        self.stop_ev.set()
        self.q.put(("log", "Stopping scan cleanly..."))

    def launch(self, mode):
        if not is_admin() and mode in ("full", "probe", "fs", "carve", "mem", "turbo", "image", "sanitize"):
            if messagebox.askyesno("Admin Required", "Raw drive access requires Administrator/root privileges. Relaunch elevated now?"):
                relaunch_as_admin()
            return
        idx = self.drive_cb.current()
        if idx < 0 and mode not in ("verify", "organize", "audit", "scan-all"):
            return
        dev = self.drives[idx]["device"] if idx >= 0 else ""
        out_dir = self.out_var.get()
        sgb, egb, rev = self.start_gb.get(), self.end_gb.get(), self.rev_var.get()
        self.stop_ev.clear()
        self.pbar["value"] = 0

        def worker():
            try:
                log_fn = lambda m: self.q.put(("log", m))
                prog_fn = lambda p, c: self.q.put(("prog", (p, c)))
                if mode == "full":
                    opts = {k: v.get() for k, v in self.yn_vars.items()}
                    run_full_scan(dev, out_dir, sgb, egb, rev, "Cybersecurity", log_fn, prog_fn, self.stop_ev, opts)
                elif mode == "probe":
                    run_probe(dev, egb, log_fn, self.stop_ev)
                elif mode == "fs":
                    run_fs_inspect(dev, "Cybersecurity", log_fn)
                elif mode == "carve":
                    run_carve(dev, out_dir, sgb, egb, rev, log_fn, prog_fn, self.stop_ev)
                elif mode == "turbo" and fts:
                    fts.turbo_scan_and_hunt(dev, out_dir, sgb, egb, log_fn, prog_fn, self.stop_ev)
                elif mode == "scan-all":
                    run_scan_all_external(out_dir, rev, log_fn, prog_fn, self.stop_ev)
                elif mode == "verify":
                    run_verify(out_dir, log_fn)
                elif mode == "organize" and fea:
                    fea.batch_rename_with_metadata(out_dir, _resolve_carved_meta, log_fn)
                    fea.dedup_existing_folder(out_dir, log_fn)
                elif mode == "image" and feb:
                    feb.acquire_forensic_dd_image(dev, out_dir, egb, log_fn)
                elif mode == "mem":
                    run_memory_triage(dev, out_dir, sgb, egb, log_fn, self.stop_ev)
                elif mode == "sanitize" and fsz:
                    fsz.sanitize_device_nist800_88(
                        dev, size_gb=egb, passes=self.wipe_passes_var.get(),
                        mode=self.wipe_mode_var.get(), confirm_token=self.wipe_confirm_var.get(), log_fn=log_fn
                    )
                elif mode == "audit":
                    tools = ["vol", "vol3", "fls", "photorec", "smartctl", "adb", "john", "hashcat", "winpmem.exe", "pyinstaller"]
                    avail = {t: bool(shutil.which(t)) for t in tools}
                    mods = {"deep_engines": bool(fde), "live_os": bool(flo), "extra_carvers": bool(fec), "bridges": bool(feb),
                            "evidence": bool(fea), "adv_dfir": bool(fad), "integrations": bool(fit), "container": bool(fce),
                            "mobile": bool(fmc), "turbo": bool(fts), "redteam_leads": bool(frl), "sanitizer": bool(fsz)}
                    log_fn(f"Internal Modules (12/12): {mods}")
                    log_fn(f"External DFIR Tools on PATH: {avail}")
            except Exception:
                self.q.put(("log", traceback.format_exc()))

        threading.Thread(target=worker, daemon=True).start()

    def _poll_queue(self):
        while not self.q.empty():
            kind, val = self.q.get_nowait()
            if kind == "log":
                s = str(val)
                tag = "ERR" if ("ERROR" in s or "FAIL" in s or "BLOCKED" in s) else "OK" if ("DONE" in s or "COMPLETE" in s or "PASSED" in s) else "INFO" if s.startswith("[") else None
                self.log_box.insert("end", s + "\n", tag)
                self.log_box.see("end")
            elif kind == "prog":
                p, c = val
                self.pbar["value"] = p
                self.stats_var.set(
                    f"TAR: {c.get('tar',0)} | JPG: {c.get('jpg',0)} | PNG: {c.get('png',0)} | PDF: {c.get('pdf',0)} | "
                    f"OFFICE/ZIP: {c.get('zip',0)} | GZ: {c.get('gz',0)} | EXE: {c.get('exe',0)} | TXT: {c.get('txt',0)} | MEDIA: {c.get('media',0)}"
                )
        self.root.after(150, self._poll_queue)


def print_cli_banner():
    print(r"""
    ______                          _      ______                    
   / ____/___  ________  ____  _____(_)____/ ____/___  _________ ____ 
  / /_  / __ \/ ___/ _ \/ __ \/ ___/ / ___/ /_  / __ \/ ___/ __ `/ _ \
 / __/ / /_/ / /  /  __/ / / (__  ) / /__/ __/ / /_/ / /  / /_/ /  __/
/_/    \____/_/   \___/_/ /_/____/_/\___/_/    \____/_/   \__, /\___/ 
                                                         /____/       
  ForensicForge v1.0.0 — APEX Red Team DFIR & Raw Recovery Suite
  Author: @pratikkhairnarsec | 136 Signatures + 38 Leads | Windows & Kali
""")


def main():
    if len(sys.argv) == 1:
        root = tk.Tk()
        ForensicGUI(root)
        root.mainloop()
        return

    ap = argparse.ArgumentParser(description="ForensicForge — Universal Forensic Recovery Suite")
    ap.add_argument("--device", default=r"\\.\F:")
    ap.add_argument("--mode", choices=["drives", "full", "scan-all", "probe", "fs", "carve", "verify", "mem", "web", "organize", "image", "turbo", "sanitize", "audit"], required=True)
    ap.add_argument("--port", type=int, default=8787)
    ap.add_argument("--out", default=r"C:\Users\prati\Documents\Recovered_Forensics_Output")
    ap.add_argument("--start-gb", type=int, default=0)
    ap.add_argument("--end-gb", type=int, default=120)
    ap.add_argument("--reverse", action="store_true")
    ap.add_argument("--keyword", default="Cybersecurity")
    ap.add_argument("--log", default="")
    ap.add_argument("--confirm-wipe", default="")
    ap.add_argument("--wipe-passes", type=int, default=1)
    ap.add_argument("--wipe-method", choices=["clear", "purge"], default="purge")
    args = ap.parse_args()

    def _log(m):
        s = str(m)
        print(s)
        if args.log:
            with open(args.log, "a", encoding="utf-8", errors="replace") as lf:
                lf.write(s + "\n")
                lf.flush()

    if args.mode != "drives":
        print_cli_banner()
    if args.mode == "drives":
        for d in list_all_drives():
            print(d["device"], d["label"])
    elif args.mode == "full":
        run_full_scan(args.device, args.out, args.start_gb, args.end_gb, args.reverse, args.keyword, log_fn=_log)
    elif args.mode == "probe":
        run_probe(args.device, args.end_gb, log_fn=_log)
    elif args.mode == "fs":
        run_fs_inspect(args.device, args.keyword, log_fn=_log)
    elif args.mode == "carve":
        run_carve(args.device, args.out, args.start_gb, args.end_gb, args.reverse, log_fn=_log)
    elif args.mode == "verify":
        run_verify(args.out)
    elif args.mode == "mem":
        run_memory_triage(args.device, args.out, args.start_gb, args.end_gb)
    elif args.mode == "web":
        run_web_ui(args.port)
    elif args.mode == "organize" and fea:
        fea.batch_rename_with_metadata(args.out, _resolve_carved_meta)
        fea.dedup_existing_folder(args.out)
    elif args.mode == "scan-all":
        run_scan_all_external(args.out, args.reverse)
    elif args.mode == "image" and feb:
        feb.acquire_forensic_dd_image(args.device, args.out, args.end_gb)
    elif args.mode == "turbo" and fts:
        fts.turbo_scan_and_hunt(args.device, args.out, args.start_gb, args.end_gb, log_fn=_log)
    elif args.mode == "sanitize" and fsz:
        fsz.sanitize_device_nist800_88(args.device, size_gb=args.end_gb, passes=args.wipe_passes, mode=args.wipe_method, confirm_token=args.confirm_wipe, log_fn=_log)
    elif args.mode == "audit":
        tools = ["vol", "vol3", "fls", "photorec", "smartctl", "adb", "john", "hashcat", "winpmem.exe", "pyinstaller"]
        avail = {t: bool(shutil.which(t)) for t in tools}
        mods = {"deep_engines": bool(fde), "live_os": bool(flo), "extra_carvers": bool(fec), "bridges": bool(feb),
                "evidence": bool(fea), "adv_dfir": bool(fad), "integrations": bool(fit), "container": bool(fce),
                "mobile": bool(fmc), "turbo": bool(fts), "redteam_leads": bool(frl), "sanitizer": bool(fsz)}
        _log(f"Internal Modules (12/12): {mods}")
        _log(f"External DFIR Tools on PATH: {avail}")


if __name__ == "__main__":
    main()
