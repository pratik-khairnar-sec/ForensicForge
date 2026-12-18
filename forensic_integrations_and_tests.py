r"""
External Integrations, YARA Loader, Archive Cracker Bridge & Automated Synthetic .img Self-Test
"""

import io
import json
import os
import shutil
import subprocess
import tempfile
import urllib.request
import zipfile


def load_and_run_yara_rules(yar_dir, root_dir, log_fn=print):
    if not yar_dir or not os.path.isdir(yar_dir):
        return 0
    yar_files = [os.path.join(yar_dir, f) for f in os.listdir(yar_dir) if f.lower().endswith((".yar", ".yara"))]
    if not yar_files:
        return 0
    hits = []
    try:
        import yara
        rules = yara.compile(filepaths={os.path.basename(p): p for p in yar_files})
        for dp, _, fns in os.walk(root_dir):
            for fn in fns:
                p = os.path.join(dp, fn)
                try:
                    m = rules.match(p)
                    if m:
                        hits.append(f"{p} -> {[r.rule for r in m]}")
                except Exception:
                    pass
    except ImportError:
        # Pure-Python fallback: extract quoted strings from .yar rules
        pats = []
        for yp in yar_files:
            with open(yp, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    line = line.strip()
                    if line.startswith("$") and '="' in line.replace(" ", ""):
                        s = line.split('"', 1)[1].rsplit('"', 1)[0]
                        if len(s) >= 4:
                            pats.append(s.encode("utf-8", errors="ignore"))
        for dp, _, fns in os.walk(root_dir):
            for fn in fns:
                p = os.path.join(dp, fn)
                try:
                    with open(p, "rb") as f:
                        d = f.read(4 * 1024 * 1024)
                    for pat in pats:
                        if pat in d:
                            hits.append(f"{p} -> matched {pat!r}")
                except Exception:
                    pass
    out_p = os.path.join(root_dir, "Forensic_Custom_YARA_Hits.txt")
    with open(out_p, "w", encoding="utf-8") as f:
        f.write("\n".join(hits) + "\n")
    log_fn(f"[YARA] {len(hits)} hits across {len(yar_files)} rule files -> {out_p}")
    return len(hits)


def enrich_hashes_virustotal(sha256_list, out_dir, log_fn=print):
    api_key = os.environ.get("VT_API_KEY", "").strip()
    if not api_key:
        log_fn("[VT_INTEL] VT_API_KEY env var not set; skipping online VirusTotal enrichment.")
        return 0
    rep = os.path.join(out_dir, "Forensic_VT_Enrichment.txt")
    results = []
    for h in sha256_list[:10]:
        req = urllib.request.Request(f"https://www.virustotal.com/api/v3/files/{h}", headers={"x-apikey": api_key})
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                data = json.loads(r.read().decode())
                stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                results.append(f"{h} -> {stats}")
        except Exception as e:
            results.append(f"{h} -> {e}")
    with open(rep, "w", encoding="utf-8") as f:
        f.write("\n".join(results) + "\n")
    log_fn(f"[VT_INTEL] Enriched {len(results)} hashes -> {rep}")
    return len(results)


def flag_locked_archives_for_cracking(root_dir, log_fn=print):
    locked = []
    for dp, _, fns in os.walk(root_dir):
        for fn in fns:
            p = os.path.join(dp, fn)
            low = fn.lower()
            try:
                if low.endswith(".zip"):
                    with zipfile.ZipFile(p, "r") as zf:
                        for info in zf.infolist():
                            if info.flag_bits & 0x1:
                                locked.append(("ZIP", p))
                                break
                elif low.endswith(".pdf"):
                    with open(p, "rb") as f:
                        if b"/Encrypt" in f.read(65536):
                            locked.append(("PDF", p))
            except Exception:
                pass
    if locked:
        rep = os.path.join(root_dir, "Forensic_Locked_Archives.txt")
        with open(rep, "w", encoding="utf-8") as f:
            for kind, p in locked:
                f.write(f"[{kind}] {p}\n")
        log_fn(f"[CRACK BRIDGE] Flagged {len(locked)} encrypted archives -> {rep} (john={bool(shutil.which('john'))})")
    return len(locked)


def run_synthetic_self_test():
    import importlib.util
    suite_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "Universal Forensic Recovery Suite.py")
    spec = importlib.util.spec_from_file_location("suite_mod", suite_path)
    suite = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(suite)

    with tempfile.TemporaryDirectory() as tmp:
        img_path = os.path.join(tmp, "synthetic_test.img")
        out_dir = os.path.join(tmp, "out")

        # Build valid payloads padded to 512-byte sectors
        png_bytes = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32 + b"IEND\xaeB`\x82"
        pdf_bytes = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Root 1 0 R >>\nendobj\n" + b"A" * 520 + b"\n%%EOF"
        zbuf = io.BytesIO()
        with zipfile.ZipFile(zbuf, "w") as zf:
            zf.writestr("word/document.xml", "<w:document>test</w:document>")
        docx_bytes = zbuf.getvalue()
        json_bytes = b'{"forensic_test": true, "status": "ok"}'

        with open(img_path, "wb") as f:
            for blob in (png_bytes, pdf_bytes, docx_bytes, json_bytes):
                f.write(blob)
                rem = (512 - (len(blob) % 512)) % 512
                f.write(b"\x00" * (rem + 512))

        suite.run_carve(img_path, out_dir, 0, 1, reverse=False, log_fn=lambda m: None)
        suite.run_verify(out_dir, log_fn=lambda m: None)

        # Verify companion modules: Manifest, Malware/EXIF Triage, MACB Timeline, HTML Report
        import forensic_evidence_analyzer as fea
        import forensic_advanced_dfir as fad
        import forensic_deep_engines as fde
        assert fea.generate_evidence_manifest(out_dir, log_fn=lambda m: None) >= 4
        fad.build_macb_super_timeline(out_dir, log_fn=lambda m: None)
        fde.generate_html_report(out_dir, img_path, {}, log_fn=lambda m: None)

        assert os.path.isfile(os.path.join(out_dir, "Forensic_Evidence_Manifest.csv"))
        assert os.path.isfile(os.path.join(out_dir, "Forensic_MACB_SuperTimeline.csv"))
        assert os.path.isfile(os.path.join(out_dir, "Forensic_Executive_Report.html"))

        # Verify NTFS $I30 INDX slack carver & EVTX Security Event extractor
        import struct
        indx_blk = bytearray(4096)
        indx_blk[0:4] = b"INDX"
        struct.pack_into("<HH", indx_blk, 4, 0x28, 9)
        fname_u16 = "deleted_secret.pdf".encode("utf-16-le")
        entry_off = 0x100
        struct.pack_into("<Q", indx_blk, entry_off + 0x20, 133500000000000000)
        struct.pack_into("<Q", indx_blk, entry_off + 0x40, 65536)
        indx_blk[entry_off + 0x50] = len("deleted_secret.pdf")
        indx_blk[entry_off + 0x51] = 1
        indx_blk[entry_off + 0x52:entry_off + 0x52 + len(fname_u16)] = fname_u16
        assert fad.parse_ntfs_i30_indx_slack(bytes(indx_blk), out_dir, log_fn=lambda m: None) >= 1
        assert os.path.isfile(os.path.join(out_dir, "Forensic_NTFS_I30_Slack.txt"))

        evtx_path = os.path.join(out_dir, "Security_Test.evtx")
        with open(evtx_path, "wb") as ef:
            ef.write(b"ElfFile\x00" + b"\x00" * 56 + b"ElfChnk\x00")
            ef.write("4624".encode("utf-16-le") + "AdminUser".encode("utf-16-le"))
            ef.write("4688".encode("utf-16-le") + "powershell.exe".encode("utf-16-le"))
        assert fad.parse_evtx_security_events(out_dir, log_fn=lambda m: None) >= 2
        assert os.path.isfile(os.path.join(out_dir, "Forensic_EVTX_Security_Events.txt"))

        # Verify NIST SP 800-88 Sanitizer safety locks & purge/clear on synthetic file
        import forensic_sanitizer as fsz
        assert fsz.sanitize_device_nist800_88(r"\\.\C:", confirm_token="CONFIRM_SANITIZE", log_fn=lambda m: None) is False
        wipe_file = os.path.join(tmp, "wipe_test.img")
        with open(wipe_file, "wb") as wf:
            wf.write(b"SECRET_DATA" * 1024)
        assert fsz.sanitize_device_nist800_88(wipe_file, passes=2, mode="purge", confirm_token="CONFIRM_SANITIZE", log_fn=lambda m: None) is True

        carved = []
        for dp, _, fns in os.walk(out_dir):
            if "_Corrupt_Or_Partial" not in dp:
                for fn in fns:
                    if not fn.startswith("Forensic_"):
                        carved.append(os.path.splitext(fn)[1].lower())
        assert ".png" in carved, f"Missing .png in {carved}"
        assert ".pdf" in carved, f"Missing .pdf in {carved}"
        assert ".docx" in carved, f"Missing .docx in {carved}"
        assert ".json" in carved, f"Missing .json in {carved}"
        print(f"FULL E2E SELF-TEST PASSED! Carved & verified: {sorted(carved)} + Manifest/MACB/HTML reports")


if __name__ == "__main__":
    run_synthetic_self_test()
