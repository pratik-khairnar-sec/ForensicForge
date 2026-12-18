r"""
Enterprise DFIR Bridges & Parallel Acceleration Module
Includes:
  - Multiprocessing Parallel Chunk Carver (for NVMe / SSD / Disk Images)
  - Volatility 3 RAM Analysis Bridge (.vmem / .dmp / .raw)
  - NTFS $UsnJrnl ($J) USN_RECORD_V2 Change-Journal Timeline Parser
  - EnCase .E01 Evidence Container Reader (via pyewf if installed)
  - SleuthKit (fls/icat) & PhotoRec Native C-Engine Bridge
"""

import concurrent.futures
import os
import shutil
import struct
import subprocess


def open_e01_if_available(path):
    if not path.lower().endswith(".e01"):
        return None
    try:
        import pyewf
        filenames = pyewf.glob(path)
        handle = pyewf.handle()
        handle.open(filenames)
        return handle
    except Exception:
        return None


def parse_usnjrnl_records(raw_bytes, out_txt, log_fn=print):
    # Parses NTFS USN_RECORD_V2 entries from a $UsnJrnl:$J stream or carved buffer
    reasons_map = {
        0x00000100: "FILE_CREATE",
        0x00000200: "FILE_DELETE",
        0x00001000: "RENAME_OLD",
        0x00002000: "RENAME_NEW",
        0x80000000: "CLOSE",
    }
    hits = []
    i, n = 0, len(raw_bytes)
    while i + 64 <= n:
        rec_len = struct.unpack_from("<I", raw_bytes, i)[0]
        maj_ver = struct.unpack_from("<H", raw_bytes, i + 4)[0]
        if 64 <= rec_len <= 1024 and maj_ver == 2 and i + rec_len <= n:
            reason = struct.unpack_from("<I", raw_bytes, i + 40)[0]
            fn_len = struct.unpack_from("<H", raw_bytes, i + 56)[0]
            fn_off = struct.unpack_from("<H", raw_bytes, i + 58)[0]
            if fn_off >= 60 and fn_len > 0 and i + fn_off + fn_len <= i + rec_len:
                fname = raw_bytes[i + fn_off:i + fn_off + fn_len].decode("utf-16le", errors="ignore")
                r_str = "|".join(v for k, v in reasons_map.items() if reason & k) or hex(reason)
                hits.append(f"[{r_str}] {fname}")
                i += rec_len
                continue
        i += 8
    if hits:
        with open(out_txt, "w", encoding="utf-8") as f:
            f.write("\n".join(hits[:5000]) + "\n")
        log_fn(f"[UsnJrnl] Parsed {len(hits)} USN_RECORD_V2 entries -> {out_txt}")
    return len(hits)


def run_volatility3_triage(mem_image, out_dir, log_fn=print):
    os.makedirs(out_dir, exist_ok=True)
    vol_cmd = shutil.which("vol") or shutil.which("vol3")
    if not vol_cmd:
        log_fn("[Volatility3] 'vol'/'vol3' CLI not found on PATH; skipping Vol3 plugins.")
        return False
    plugins = ["windows.pslist", "windows.netscan", "windows.cmdline", "windows.malfind"]
    for plug in plugins:
        out_p = os.path.join(out_dir, f"vol3_{plug.replace('.', '_')}.txt")
        try:
            res = subprocess.check_output([vol_cmd, "-f", mem_image, plug], text=True, stderr=subprocess.STDOUT, timeout=120)
            with open(out_p, "w", encoding="utf-8") as f:
                f.write(res)
            log_fn(f"[Volatility3] {plug} -> {out_p}")
        except Exception as e:
            log_fn(f"[Volatility3] {plug} failed: {e}")
    return True


def run_sleuthkit_or_photorec(device, out_dir, log_fn=print):
    os.makedirs(out_dir, exist_ok=True)
    fls = shutil.which("fls")
    if fls:
        fls_out = os.path.join(out_dir, "SleuthKit_Deleted_Tree.txt")
        try:
            res = subprocess.check_output([fls, "-r", "-d", device], text=True, stderr=subprocess.STDOUT, timeout=120)
            with open(fls_out, "w", encoding="utf-8") as f:
                f.write(res)
            log_fn(f"[SleuthKit] Deleted tree -> {fls_out}")
        except Exception as e:
            log_fn(f"[SleuthKit] fls error: {e}")
    else:
        log_fn("[SleuthKit] 'fls' not installed on PATH.")


def parallel_worker(args):
    from importlib import import_module
    suite = import_module("Universal Forensic Recovery Suite")
    dev, out_dir, sgb, egb, rev = args
    suite.run_carve(dev, out_dir, sgb, egb, rev, log_fn=lambda m: None, prog_fn=None)
    return (sgb, egb)


def parallel_carve_ranges(device, out_dir, start_gb, end_gb, workers=4, log_fn=print):
    span = max(1, end_gb - start_gb)
    step = max(2, span // workers)
    tasks = []
    cur = start_gb
    while cur < end_gb:
        nxt = min(end_gb, cur + step)
        tasks.append((device, out_dir, cur, nxt, False))
        cur = nxt
    log_fn(f"[PARALLEL] Launching {len(tasks)} worker processes across {start_gb}->{end_gb} GB...")
    with concurrent.futures.ProcessPoolExecutor(max_workers=workers) as ex:
        for res in ex.map(parallel_worker, tasks):
            log_fn(f"[PARALLEL] Completed range {res[0]}->{res[1]} GB")


def acquire_forensic_dd_image(device, out_dir, max_gb=0, log_fn=print, prog_fn=None, stop_ev=None):
    import hashlib
    import time
    os.makedirs(out_dir, exist_ok=True)
    tag = device.replace("\\", "").replace(".", "").replace(":", "").replace("/", "_")
    dd_path = os.path.join(out_dir, f"Forensic_Image_{tag}_{time.strftime('%Y%m%d_%H%M%S')}.dd")
    fd = os.open(device, os.O_RDONLY | getattr(os, "O_BINARY", 0))
    h_sha = hashlib.sha256()
    written, chunk = 0, 4 * 1024 * 1024
    limit = max_gb * 1024 * 1024 * 1024 if max_gb > 0 else float("inf")
    log_fn(f"[DD IMAGER] Acquiring bit-for-bit image of {device} -> {dd_path}")
    with open(dd_path, "wb") as out:
        while written < limit:
            if stop_ev and stop_ev.is_set():
                break
            try:
                blk = os.read(fd, chunk)
            except OSError as e:
                log_fn(f"[DD IMAGER] Bad sector at {written}: {e} (zero-padding 512B)")
                blk = b"\x00" * 512
                os.lseek(fd, written + 512, os.SEEK_SET)
            if not blk:
                break
            out.write(blk)
            h_sha.update(blk)
            written += len(blk)
            if prog_fn and max_gb > 0:
                prog_fn(min(100.0, (written / (max_gb * 1024**3)) * 100.0), {})
    os.close(fd)
    digest = h_sha.hexdigest()
    with open(dd_path + ".sha256", "w", encoding="utf-8") as hf:
        hf.write(f"{digest}  {os.path.basename(dd_path)}\n")
    log_fn(f"[DD IMAGER] Complete: {written / (1024**3):.2f} GB | SHA256={digest}")
    return dd_path, digest
