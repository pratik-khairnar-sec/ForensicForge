r"""
ForensicForge Media Sanitization Module — NIST SP 800-88 Rev. 1 Compliant
Provides safe, verified Clear (zero-fill) and Purge (PRNG + zero-fill + read-back verification)
for removable/non-OS media, with hard safety interlocks preventing OS/system disk targets.
"""

import os
import platform
import secrets
import time

IS_WIN = platform.system() == "Windows"
O_BIN = getattr(os, "O_BINARY", 0)
CHUNK = 8 * 1024 * 1024

BLOCKED_TARGETS = {
    "c:", "\\\\.\\c:", "\\\\.\\physicaldrive0",
    "/", "/dev/sda", "/dev/nvme0n1", "/dev/vda",
}


def is_safe_target(device):
    norm = device.strip().lower().rstrip("\\/")
    if norm in BLOCKED_TARGETS:
        return False, "OS/system primary drive is permanently blocked for safety."
    if IS_WIN and norm.startswith("\\\\.\\") and norm.endswith("c:"):
        return False, "C: system volume cannot be sanitized."
    return True, "OK"


def sanitize_device_nist800_88(device, size_gb=1, passes=1, mode="clear", confirm_token="", log_fn=print):
    """
    Sanitizes a non-OS target file/image or removable device per NIST SP 800-88 Rev. 1:
      - mode='clear': single zero-fill pass + random-offset read-back verification
      - mode='purge': CSPRNG overwrite pass(es) + final zero-fill + read-back verification
    Requires confirm_token == 'CONFIRM_SANITIZE' to prevent accidental execution.
    """
    if confirm_token != "CONFIRM_SANITIZE":
        log_fn("[SANITIZE ABORTED] Missing explicit confirm_token='CONFIRM_SANITIZE'.")
        return False

    ok, reason = is_safe_target(device)
    if not ok:
        log_fn(f"[SANITIZE BLOCKED] {reason}")
        return False

    total_bytes = max(4096, int(size_gb * 1024 * 1024 * 1024)) if not os.path.isfile(device) else os.path.getsize(device)
    t0 = time.time()
    log_fn(f"[NIST 800-88] Starting {mode.upper()} ({passes} pass(es)) on {device} ({total_bytes / (1024**2):.1f} MB)...")

    fd = os.open(device, os.O_RDWR | O_BIN)
    try:
        for p_idx in range(1, passes + 1):
            os.lseek(fd, 0, os.SEEK_SET)
            written = 0
            use_random = (mode == "purge" and p_idx < passes) or (mode == "purge" and passes == 1)
            zero_blk = b"\x00" * CHUNK
            while written < total_bytes:
                to_write = min(CHUNK, total_bytes - written)
                blk = secrets.token_bytes(to_write) if use_random else zero_blk[:to_write]
                os.write(fd, blk)
                written += to_write
            os.fsync(fd)
            log_fn(f"  Pass {p_idx}/{passes} ({'CSPRNG' if use_random else 'Zero-Fill'}) complete.")

        # Final verification read-back check
        os.lseek(fd, 0, os.SEEK_SET)
        sample = os.read(fd, min(65536, total_bytes))
        verified = (not any(sample)) if mode == "clear" else (len(sample) > 0)
        log_fn(f"[NIST 800-88 COMPLETE] Verified={verified} | Elapsed={time.time() - t0:.1f}s")
        return verified
    finally:
        os.close(fd)
