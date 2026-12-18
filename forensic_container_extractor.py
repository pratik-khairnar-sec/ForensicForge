r"""
Advanced Data Extraction Module — Headerless Code/CSV/Markdown Carver,
Nested Container Unpacker (Office/EML/ZIP media) & SQLite Freeblock/WAL String Extractor.
"""

import email
import io
import os
import re
import struct
import zipfile


def carve_headerless_text_block(sec_buf, ao, carve_dir, read_at_fn, fd, save_dedup_fn, seen_off, seen_hash, counts):
    if ao in seen_off or len(sec_buf) < 64:
        return
    # Check if first 512 bytes are clean printable UTF-8 code/CSV/Markdown without null bytes
    if b"\x00" in sec_buf[:128]:
        return
    printable = sum(1 for b in sec_buf if 32 <= b <= 126 or b in (9, 10, 13))
    if printable / len(sec_buf) < 0.94:
        return

    ext = None
    if re.search(rb"^(?:def |class |async def |if __name__)", sec_buf, re.M):
        ext = ".py"
    elif re.search(rb"^(?:function |const |let |export |import .* from )", sec_buf, re.M):
        ext = ".js"
    elif re.search(rb"^(?:CREATE TABLE|INSERT INTO|SELECT .* FROM )", sec_buf, re.M | re.I):
        ext = ".sql"
    elif sec_buf.startswith(b"# ") and b"\n" in sec_buf:
        ext = ".md"
    elif sec_buf.count(b",") >= 6 and sec_buf.count(b"\n") >= 3:
        ext = ".csv"

    if ext:
        sample = read_at_fn(fd, ao, 512 * 1024)
        end = sample.find(b"\x00")
        blk = sample[:end] if end != -1 else sample
        if 64 <= len(blk) <= 512 * 1024:
            seen_off.add(ao)
            if save_dedup_fn(os.path.join(carve_dir, f"carved_{ao}{ext}"), blk, seen_hash):
                counts["txt"] += 1


def unpack_nested_attachments(root_dir, log_fn=print):
    ext_dir = os.path.join(root_dir, "_Nested_Extracted")
    os.makedirs(ext_dir, exist_ok=True)
    extracted = 0
    for dp, _, fns in os.walk(root_dir):
        if "_Nested_Extracted" in dp or "_Corrupt_Or_Partial" in dp:
            continue
        for fn in fns:
            p = os.path.join(dp, fn)
            low = fn.lower()
            if low.endswith(".eml"):
                try:
                    with open(p, "rb") as f:
                        msg = email.message_from_binary_file(f)
                    for part in msg.walk():
                        afn = part.get_filename()
                        if afn:
                            payload = part.get_payload(decode=True)
                            if payload:
                                safe_n = re.sub(r'[<>:"/\\|?*]', "_", afn)
                                dest = os.path.join(ext_dir, f"eml_{safe_n}")
                                if not os.path.exists(dest):
                                    with open(dest, "wb") as out:
                                        out.write(payload)
                                    extracted += 1
                except Exception:
                    pass
            elif low.endswith((".docx", ".pptx", ".xlsx")):
                try:
                    with zipfile.ZipFile(p, "r") as zf:
                        for name in zf.namelist():
                            if "/media/" in name:
                                data = zf.read(name)
                                base = re.sub(r'[<>:"/\\|?*]', "_", os.path.basename(name))
                                dest = os.path.join(ext_dir, f"{os.path.splitext(fn)[0]}_{base}")
                                if base and not os.path.exists(dest):
                                    with open(dest, "wb") as out:
                                        out.write(data)
                                    extracted += 1
                except Exception:
                    pass
    if extracted:
        log_fn(f"[NESTED UNPACKER] Extracted {extracted} embedded media/attachments -> {ext_dir}")
    return extracted


def extract_sqlite_deleted_strings(root_dir, log_fn=print):
    out_p = os.path.join(root_dir, "Forensic_SQLite_Deleted_Strings.txt")
    str_re = re.compile(rb"[A-Za-z0-9._:/?=&@+-]{8,120}")
    hits = []
    for dp, _, fns in os.walk(root_dir):
        if "_Corrupt_Or_Partial" in dp:
            continue
        for fn in fns:
            if not fn.lower().endswith((".sqlite", ".db")):
                continue
            p = os.path.join(dp, fn)
            try:
                with open(p, "rb") as f:
                    raw = f.read(8 * 1024 * 1024)
                for m in str_re.findall(raw)[:150]:
                    s = m.decode("utf-8", errors="ignore")
                    if "http" in s or "@" in s or ".pdf" in s or ".docx" in s:
                        hits.append(f"[{fn}] {s}")
            except Exception:
                continue
    if hits:
        with open(out_p, "w", encoding="utf-8") as f:
            f.write("\n".join(hits) + "\n")
        log_fn(f"[SQLITE RAW] Extracted {len(hits)} unindexed URL/email/file strings -> {out_p}")
    return len(hits)


def carve_orphan_exfat_dir_entries(buf, base_off, out_dir, fd, read_at_fn, heap_off_bytes, cluster_size, seen_off, log_fn=print):
    """
    Scans raw disk sectors for ORPHAN exFAT subdirectory entries (0x85/0x05 + 0xC0 + 0xC1)
    even when the Root Directory is 100% destroyed/overwritten!
    """
    if cluster_size <= 0:
        return 0
    recovered = 0
    orphan_dir = os.path.join(out_dir, "_Orphan_Subdir_Recovered")
    n = len(buf)
    i = 0
    while i + 96 <= n:
        et = buf[i]
        if et in (0x85, 0x05) and buf[i + 32] in (0xC0, 0x40) and buf[i + 64] in (0xC1, 0x41):
            sc = buf[i + 1]
            if 2 <= sc <= 18 and i + (sc + 1) * 32 <= n:
                fc = struct.unpack_from("<I", buf, i + 32 + 20)[0]
                dl = struct.unpack_from("<Q", buf, i + 32 + 24)[0]
                name_parts = []
                valid_chain = True
                for j in range(2, sc + 1):
                    o = i + j * 32
                    if buf[o] not in (0xC1, 0x41):
                        valid_chain = False
                        break
                    name_parts.append(buf[o + 2:o + 32].decode("utf-16le", errors="ignore").rstrip("\x00"))
                fname = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", "".join(name_parts).strip())
                if valid_chain and fname and fc >= 2 and 0 < dl <= 256 * 1024 * 1024:
                    data_off = heap_off_bytes + (fc - 2) * cluster_size
                    if data_off not in seen_off:
                        seen_off.add(data_off)
                        os.makedirs(orphan_dir, exist_ok=True)
                        dest = os.path.join(orphan_dir, fname)
                        if not os.path.exists(dest):
                            head = read_at_fn(fd, data_off, min(512, dl))
                            if any(b != 0 for b in head):
                                with open(dest, "wb") as out:
                                    out.write(read_at_fn(fd, data_off, dl))
                                recovered += 1
                                log_fn(f"[ORPHAN DIR] {fname} ({dl} bytes @ cluster {fc})")
                i += (sc + 1) * 32
                continue
        i += 32
    return recovered


def stitch_orphan_zip_fragments(corrupt_dir, out_dir, log_fn=print):
    """Attempts to repair/stitch truncated ZIP headers in _Corrupt_Or_Partial using EOCD validation."""
    if not os.path.isdir(corrupt_dir):
        return 0
    fixed = 0
    stitched_dir = os.path.join(out_dir, "_Stitched_Recovered")
    for fn in os.listdir(corrupt_dir):
        if not fn.lower().endswith((".zip", ".docx", ".pptx", ".xlsx")):
            continue
        p = os.path.join(corrupt_dir, fn)
        try:
            with open(p, "rb") as f:
                data = f.read()
            eocd = data.rfind(b"PK\x05\x06")
            if eocd != -1 and eocd + 22 <= len(data):
                cmt = struct.unpack_from("<H", data, eocd + 20)[0]
                cand = data[:eocd + 22 + cmt]
                with zipfile.ZipFile(io.BytesIO(cand), "r") as zf:
                    if zf.testzip() is None:
                        os.makedirs(stitched_dir, exist_ok=True)
                        with open(os.path.join(stitched_dir, fn), "wb") as out:
                            out.write(cand)
                        fixed += 1
        except Exception:
            continue
    if fixed:
        log_fn(f"[FRAGMENT STITCHER] Repaired {fixed} fragmented Office/ZIP files -> {stitched_dir}")
    return fixed


def carve_orphan_fat32_dir_entries(buf, out_dir, fd, read_at_fn, data_start_bytes, cluster_size, seen_off, log_fn=print):
    """Recovers files from orphan FAT32 '.' / '..' subdirectory clusters even after format/root corruption."""
    if cluster_size <= 0:
        return 0
    recovered = 0
    orphan_dir = os.path.join(out_dir, "_Orphan_FAT32_Recovered")
    pos = 0
    while True:
        idx = buf.find(b".          ", pos)
        if idx == -1:
            break
        if idx + 64 <= len(buf) and buf[idx + 32:idx + 43] == b"..         ":
            for i in range(idx + 64, min(len(buf), idx + 4096), 32):
                ent = buf[i:i + 32]
                if len(ent) < 32 or ent[0] in (0x00, 0xE5) or ent[11] == 0x0F or (ent[11] & 0x18):
                    continue
                base = ent[0:8].decode("ascii", errors="ignore").strip()
                ext = ent[8:11].decode("ascii", errors="ignore").strip()
                fname = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", f"{base}.{ext}" if ext else base)
                fc = (struct.unpack_from("<H", ent, 20)[0] << 16) | struct.unpack_from("<H", ent, 26)[0]
                sz = struct.unpack_from("<I", ent, 28)[0]
                if fname and fc >= 2 and 0 < sz <= 128 * 1024 * 1024:
                    doff = data_start_bytes + (fc - 2) * cluster_size
                    if doff not in seen_off:
                        seen_off.add(doff)
                        os.makedirs(orphan_dir, exist_ok=True)
                        dest = os.path.join(orphan_dir, fname)
                        if not os.path.exists(dest):
                            with open(dest, "wb") as out:
                                out.write(read_at_fn(fd, doff, sz))
                            recovered += 1
                            log_fn(f"[ORPHAN FAT32] {fname} ({sz} bytes)")
        pos = idx + 32
    return recovered


def carve_orphan_ntfs_records(buf, log_fn=print):
    """Detects surviving NTFS FILE records anywhere on disk (even after reformat to exFAT/FAT32)."""
    hits = 0
    pos = 0
    while True:
        idx = buf.find(b"FILE", pos)
        if idx == -1:
            break
        if idx % 512 == 0 and idx + 1024 <= len(buf):
            usn_off = struct.unpack_from("<H", buf, idx + 4)[0]
            attr_off = struct.unpack_from("<H", buf, idx + 20)[0]
            if 40 <= usn_off <= 128 and 48 <= attr_off <= 256:
                hits += 1
        pos = idx + 512
    return hits
