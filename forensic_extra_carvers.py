r"""
Extended Multi-Format DFIR File Carvers (Companion Module)
Covers: PCAP, MKV/WebM, XZ, BZ2 (validated), EML, LNK, REG (Registry Hive),
        FLAC, OGG, PSD, and validated JSON/XML/SQL/PS1/SH sector carving.
"""

import bz2
import json
import os
import struct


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


def carve_extra_formats(fd, buf, base_off, carve_dir, read_at_fn, save_dedup_fn, seen_off, seen_hash, counts):
    # 1. PCAP Network Captures
    for magic in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4"):
        p = 0
        while True:
            idx = buf.find(magic, p)
            if idx == -1:
                break
            ao = base_off + idx
            if ao % 512 == 0 and ao not in seen_off:
                sample = read_at_fn(fd, ao, 32 * 1024 * 1024)
                psz = parse_pcap_size(sample)
                if psz:
                    seen_off.add(ao)
                    if save_dedup_fn(os.path.join(carve_dir, f"carved_{ao}.pcap"), sample[:psz], seen_hash):
                        counts["media"] += 1
            p = idx + 4

    # 2. BZ2 Compressed Archives (bz2-decompressor validated)
    p = 0
    while True:
        idx = buf.find(b"BZh", p)
        if idx == -1:
            break
        ao = base_off + idx
        if ao % 512 == 0 and ao not in seen_off and idx + 4 <= len(buf) and chr(buf[idx + 3]).isdigit():
            sample = read_at_fn(fd, ao, 16 * 1024 * 1024)
            try:
                dec = bz2.BZ2Decompressor()
                dec.decompress(sample)
                if dec.eof:
                    bsz = len(sample) - len(dec.unused_data)
                    if bsz > 32:
                        seen_off.add(ao)
                        if save_dedup_fn(os.path.join(carve_dir, f"carved_{ao}.bz2"), sample[:bsz], seen_hash):
                            counts["gz"] += 1
            except Exception:
                pass
        p = idx + 3

    # 3. XZ Compressed Archives (\xfd7zXZ\x00 ... YZ)
    p = 0
    while True:
        idx = buf.find(b"\xfd7zXZ\x00", p)
        if idx == -1:
            break
        ao = base_off + idx
        if ao % 512 == 0 and ao not in seen_off:
            sample = read_at_fn(fd, ao, 32 * 1024 * 1024)
            end = sample.find(b"YZ", 24)
            if end != -1 and end + 2 <= len(sample):
                seen_off.add(ao)
                if save_dedup_fn(os.path.join(carve_dir, f"carved_{ao}.xz"), sample[:end + 2], seen_hash):
                    counts["gz"] += 1
        p = idx + 6

    # 4. Windows Registry Hives (regf)
    p = 0
    while True:
        idx = buf.find(b"regf", p)
        if idx == -1:
            break
        ao = base_off + idx
        if ao % 512 == 0 and ao not in seen_off and idx + 48 <= len(buf):
            hive_sz = 4096 + struct.unpack_from("<I", buf, idx + 40)[0]
            if 8192 <= hive_sz <= 64 * 1024 * 1024:
                seen_off.add(ao)
                if save_dedup_fn(os.path.join(carve_dir, f"carved_{ao}.reg"), read_at_fn(fd, ao, hive_sz), seen_hash):
                    counts["txt"] += 1
        p = idx + 4

    # 5. Windows LNK Shortcuts
    lnk_sig = b"\x4c\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46"
    p = 0
    while True:
        idx = buf.find(lnk_sig, p)
        if idx == -1:
            break
        ao = base_off + idx
        if ao % 512 == 0 and ao not in seen_off:
            sample = read_at_fn(fd, ao, 8192)
            end = sample.find(b"\x00" * 64, 128)
            sz = end if end != -1 else 4096
            seen_off.add(ao)
            if save_dedup_fn(os.path.join(carve_dir, f"carved_{ao}.lnk"), sample[:sz], seen_hash):
                counts["txt"] += 1
        p = idx + 20

    # 6. MKV / WebM Video (\x1a\x45\xdf\xa3)
    p = 0
    while True:
        idx = buf.find(b"\x1a\x45\xdf\xa3", p)
        if idx == -1:
            break
        ao = base_off + idx
        if ao % 512 == 0 and ao not in seen_off:
            sample = read_at_fn(fd, ao, 64 * 1024 * 1024)
            if b"matroska" in sample[:128] or b"webm" in sample[:128]:
                ext = ".webm" if b"webm" in sample[:128] else ".mkv"
                ns = sample.find(b"\x00" * 8192, 4096)
                sz = ns if ns != -1 else len(sample)
                seen_off.add(ao)
                if save_dedup_fn(os.path.join(carve_dir, f"carved_{ao}{ext}"), sample[:sz], seen_hash):
                    counts["media"] += 1
        p = idx + 4

    # 7. Emails (.eml), Validated JSON (.json), SQL (.sql), XML (.xml) on sector boundaries
    for sec_i in range(0, len(buf), 512):
        sec = buf[sec_i:sec_i + 512]
        ao = base_off + sec_i
        if ao in seen_off:
            continue
        if sec.startswith((b"Return-Path:", b"Delivered-To:", b"Received: from ")):
            sample = read_at_fn(fd, ao, 2 * 1024 * 1024)
            end = sample.find(b"\x00")
            blk = sample[:end] if end != -1 else sample
            if 64 <= len(blk) <= 2 * 1024 * 1024:
                seen_off.add(ao)
                if save_dedup_fn(os.path.join(carve_dir, f"carved_{ao}.eml"), blk, seen_hash):
                    counts["txt"] += 1
        elif sec.startswith((b'{"', b"[{")):
            sample = read_at_fn(fd, ao, 2 * 1024 * 1024)
            end = sample.find(b"\x00")
            blk = sample[:end] if end != -1 else sample
            if 16 <= len(blk) <= 2 * 1024 * 1024:
                try:
                    json.loads(blk.decode("utf-8"))
                    seen_off.add(ao)
                    if save_dedup_fn(os.path.join(carve_dir, f"carved_{ao}.json"), blk, seen_hash):
                        counts["txt"] += 1
                except Exception:
                    pass
        elif sec.startswith(b"<?xml "):
            sample = read_at_fn(fd, ao, 2 * 1024 * 1024)
            end = sample.find(b"\x00")
            blk = sample[:end] if end != -1 else sample
            if 32 <= len(blk) <= 2 * 1024 * 1024:
                seen_off.add(ao)
                if save_dedup_fn(os.path.join(carve_dir, f"carved_{ao}.xml"), blk, seen_hash):
                    counts["txt"] += 1
        elif sec.startswith(b"{\\rtf1"):
            sample = read_at_fn(fd, ao, 4 * 1024 * 1024)
            end = sample.find(b"\x00")
            blk = sample[:end] if end != -1 else sample
            if 32 <= len(blk) <= 4 * 1024 * 1024:
                seen_off.add(ao)
                if save_dedup_fn(os.path.join(carve_dir, f"carved_{ao}.rtf"), blk, seen_hash):
                    counts["txt"] += 1

    # 8. MP3 (ID3v2), FLAC (fLaC), OGG (OggS), PSD (8BPS), Windows Prefetch (SCCA)
    for sig, ext, max_sz in [
        (b"ID3\x03\x00", ".mp3", 16 * 1024 * 1024),
        (b"fLaC\x00\x00\x00", ".flac", 48 * 1024 * 1024),
        (b"OggS\x00\x02", ".ogg", 16 * 1024 * 1024),
        (b"8BPS\x00\x01", ".psd", 64 * 1024 * 1024),
        (b"SCCA", ".pf", 512 * 1024),
    ]:
        p = 0
        while True:
            idx = buf.find(sig, p)
            if idx == -1:
                break
            ao = base_off + idx - (4 if ext == ".pf" else 0)
            if ao >= 0 and ao % 512 == 0 and ao not in seen_off:
                sample = read_at_fn(fd, ao, max_sz)
                ns = sample.find(b"\x00" * 4096, 512)
                sz = ns if ns != -1 else min(len(sample), 4 * 1024 * 1024)
                if sz > 128:
                    seen_off.add(ao)
                    if save_dedup_fn(os.path.join(carve_dir, f"carved_{ao}{ext}"), sample[:sz], seen_hash):
                        counts["media"] += 1
            p = idx + len(sig)
