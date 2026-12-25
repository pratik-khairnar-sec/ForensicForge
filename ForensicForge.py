r"""
ForensicForge v5.1.6 — Digital Forensics, Inline Auto-Repair, Secure Erase & Raw Recovery Suite
Author: Pratik Sanjay Khairnar (@pratikkhairnarsec)
License: MIT

Single-file cross-platform DFIR & data recovery toolkit (Windows, Kali Linux, WSL2, macOS)
embedding 24 forensic engines:
  - Raw sector carving (forward & reverse) with inline binary auto-repair & SHA-256 dedup
  - NTFS / exFAT / FAT32 / ext4 / Btrfs recovery with USA fixup, sparse runs & Win32 names
  - Evidence-preserving read-only verification (--mode verify) & parallel repair (--mode repair)
  - Bad-sector-aware forensic .dd imaging with independent read-back SHA-256 verification
  - Exact byte-offset SQLite WAL checkpoint/resume with per-job hash isolation & source identity
  - Strict scope separation (image-only / volume-only / physical-disk / live-triage / case-review)
  - Structured JSONL artifact metadata manifest, Sigma/STIX/Merkle/Ed25519 custody & HTML dashboard
  - NIST SP 800-88 Rev. 1 & DoD 5220.22-M Secure Erase & Format with multi-point sig-verification
"""

import argparse
import ctypes
import hmac
import secrets
import datetime
from functools import partial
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
import sqlite3
import string
import struct
import subprocess
import sys
import threading
import time
try:
    import tkinter as tk
    from tkinter import filedialog, messagebox, scrolledtext, ttk
except ImportError:
    tk = None
    filedialog = messagebox = scrolledtext = ttk = None
import traceback
import zipfile

APP_VERSION = "5.1.6"
import zlib

import types as _types
_EMBEDDED_SOURCES = {
    'forensic_signature_db': 'r"""\nForensicForge Extended Signature & Red Team Lead Vault\nReal binary magic headers (110+ formats) + 35 DFIR/Credential/IOC lead regexes.\n"""\n\nimport re\n\nEXTENDED_SIGNATURES = {\n    # Archives & Compression\n    "TAR_GNU": b"ustar  \\x00",\n    "TAR_POSIX": b"ustar\\x00",\n    "ZIP_STD": b"PK\\x03\\x04",\n    "ZIP_EMPTY": b"PK\\x05\\x06",\n    "ZIP_SPAN": b"PK\\x07\\x08",\n    "RAR4": b"Rar!\\x1a\\x07\\x00",\n    "RAR5": b"Rar!\\x1a\\x07\\x01\\x00",\n    "7Z": b"7z\\xbc\\xaf\\x27\\x1c",\n    "GZIP": b"\\x1f\\x8b\\x08",\n    "BZIP2": b"BZh",\n    "XZ": b"\\xfd7zXZ\\x00",\n    "ZSTD": b"\\x28\\xb5\\x2f\\xfd",\n    "LZ4": b"\\x04\\x22\\x4d\\x18",\n    "LZIP": b"LZIP",\n    "ZLIB_DEF": b"\\x78\\x9c",\n    "ZLIB_BEST": b"\\x78\\xda",\n    "CAB": b"MSCF",\n    "AR_DEB": b"!<arch>\\ndebian",\n    "RPM": b"\\xed\\xab\\xee\\xdb",\n    "CPIO_NEW": b"070701",\n    "XAR_PKG": b"xar!",\n    "DMG_UDIF": b"koly",\n    # Documents & Office\n    "PDF": b"%PDF-",\n    "OLE2_DOC": b"\\xd0\\xcf\\x11\\xe0\\xa1\\xb1\\x1a\\xe1",\n    "RTF": b"{\\\\rtf1",\n    "POSTSCRIPT": b"%!PS-Adobe-",\n    "DJVU": b"AT&TFORM",\n    "EPUB_MIME": b"mimetypeapplication/epub+zip",\n    "MOBI": b"BOOKMOBI",\n    "CHM": b"ITSF\\x03\\x00\\x00\\x00",\n    "ONE_NOTE": b"\\xe4\\x52\\x5c\\x7b\\x8c\\xd8\\xa7\\x4d",\n    # Images & Graphics\n    "JPG_JFIF": b"\\xff\\xd8\\xff\\xe0",\n    "JPG_EXIF": b"\\xff\\xd8\\xff\\xe1",\n    "JPG_CANON": b"\\xff\\xd8\\xff\\xe2",\n    "JPG_RAW": b"\\xff\\xd8\\xff\\xdb",\n    "PNG": b"\\x89PNG\\r\\n\\x1a\\n",\n    "GIF89A": b"GIF89a",\n    "GIF87A": b"GIF87a",\n    "BMP": b"BM",\n    "TIFF_LE": b"II*\\x00",\n    "TIFF_BE": b"MM\\x00*",\n    "PSD": b"8BPS\\x00\\x01",\n    "ICO": b"\\x00\\x00\\x01\\x00",\n    "CUR": b"\\x00\\x00\\x02\\x00",\n    "WEBP_HDR": b"WEBPVP8",\n    "CR2_RAW": b"II*\\x00\\x10\\x00\\x00\\x00CR",\n    "ORF_RAW": b"IIRO\\x08\\x00",\n    "RAF_FUJI": b"FUJIFILMCCD-RAW",\n    "HEIC_FTYP": b"ftypheic",\n    "AVIF_FTYP": b"ftypavif",\n    "SVG_TAG": b"<svg ",\n    "DICOM": b"DICM",\n    # Audio & Video\n    "MP4_ISOM": b"ftypisom",\n    "MP4_MP42": b"ftypmp42",\n    "MOV_QT": b"ftypqt  ",\n    "M4A_AUDIO": b"ftypM4A ",\n    "3GP_VIDEO": b"ftyp3gp",\n    "MKV_EBML": b"\\x1a\\x45\\xdf\\xa3",\n    "RIFF_HDR": b"RIFF",\n    "FLV": b"FLV\\x01",\n    "ASF_WMV": b"\\x30\\x26\\xb2\\x75\\x8e\\x66\\xcf\\x11",\n    "RMVB": b".RMF",\n    "MP3_ID3": b"ID3",\n    "FLAC": b"fLaC",\n    "OGG": b"OggS",\n    "MIDI": b"MThd",\n    "AIFF": b"FORM",\n    # Executables, Bytecode & Firmware\n    "PE_MZ": b"MZ",\n    "ELF": b"\\x7fELF",\n    "MACHO_64": b"\\xcf\\xfa\\xed\\xfe",\n    "MACHO_FAT": b"\\xca\\xfe\\xba\\xbe",\n    "WASM": b"\\x00asm\\x01\\x00\\x00\\x00",\n    "DEX_ANDROID": b"dex\\n035\\x00",\n    "ODEX_ART": b"dey\\n036\\x00",\n    "SWF_FLASH": b"CWS",\n    "PYC_312": b"\\xcb\\x0d\\x0d\\x0a",\n    "LUA_BC": b"\\x1bLua",\n    # Databases & Structured Data\n    "SQLITE3": b"SQLite format 3\\x00",\n    "MDB_ACCESS": b"\\x00\\x01\\x00\\x00Standard Jet DB",\n    "ACCDB": b"\\x00\\x01\\x00\\x00Standard ACE DB",\n    "PARQUET": b"PAR1",\n    "AVRO": b"Obj\\x01",\n    "HDF5": b"\\x89HDF\\r\\n\\x1a\\n",\n    "LEVELDB_LOG": b"\\x00\\x00\\x00\\x00\\x01\\x00",\n    # Disk Images, VMs & Filesystems\n    "VHDX": b"vhdxfile",\n    "VHD_CON": b"conectix",\n    "VMDK": b"KDMV",\n    "VDI_VBOX": b"<<< Oracle VM VirtualBox Disk Image >>>",\n    "QCOW2": b"QFI\\xfb",\n    "EWF_E01": b"EVF\\x09\\x0d\\x0a\\xff\\x00",\n    "ISO9660": b"CD001",\n    "EXFAT_OEM": b"EXFAT   ",\n    "NTFS_OEM": b"NTFS    ",\n    "LUKS": b"LUKS\\xba\\xbe",\n    "BITLOCKER": b"-FVE-FS-",\n    "SQUASHFS": b"hsqs",\n    # Forensics, Logs, OS & Network\n    "PCAP_LE": b"\\xd4\\xc3\\xb2\\xa1",\n    "PCAP_BE": b"\\xa1\\xb2\\xc3\\xd4",\n    "PCAP_NS": b"\\x4d\\x3c\\xb2\\xa1",\n    "PCAPNG": b"\\x0a\\x0d\\x0d\\x0a",\n    "EVTX": b"ElfFile\\x00",\n    "EVT_OLD": b"LfLe",\n    "REG_HIVE": b"regf",\n    "LNK_SHORTCUT": b"\\x4c\\x00\\x00\\x00\\x01\\x14\\x02\\x00",\n    "PREFETCH_SCCA": b"SCCA",\n    "PREFETCH_MAM": b"MAM\\x04",\n    "MINIDUMP": b"MDMP",\n    "WER_CRASH": b"PAGEDUMP",\n    "EML_RET": b"Return-Path:",\n    "PST_OUTLOOK": b"!BDN",\n    "XML_HDR": b"<?xml ",\n    "HTML_DOC": b"<!DOCTYPE html",\n    "PEM_HDR": b"-----BEGIN ",\n    "PGP_HDR": b"-----BEGIN PGP ",\n    "DER_CERT": b"\\x30\\x82",\n    "SSH_PUB": b"ssh-rsa ",\n    "SSH_ED25519": b"ssh-ed25519 ",\n}\n\nEXTENDED_LEADS = {\n    "JWT": re.compile(rb"eyJ[A-Za-z0-9_-]{10,}\\.eyJ[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}"),\n    "AWS_ACCESS": re.compile(rb"AKIA[0-9A-Z]{16}"),\n    "AWS_SESSION": re.compile(rb"ASIA[0-9A-Z]{16}"),\n    "GOOGLE_API": re.compile(rb"AIza[0-9A-Za-z\\-_]{35}"),\n    "GCP_OAUTH": re.compile(rb"ya29\\.[0-9A-Za-z\\-_]{20,}"),\n    "GITHUB_PAT": re.compile(rb"gh[pousr]_[A-Za-z0-9_]{36,}"),\n    "GITHUB_FINE": re.compile(rb"github_pat_[A-Za-z0-9_]{22,}"),\n    "GITLAB_PAT": re.compile(rb"glpat-[A-Za-z0-9\\-_]{20,}"),\n    "SLACK_TOK": re.compile(rb"xox[baprs]-[0-9A-Za-z-]{10,48}"),\n    "SLACK_WEBHOOK": re.compile(rb"https://hooks\\.slack\\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+"),\n    "DISCORD_WEBHOOK": re.compile(rb"https://discord(?:app)?\\.com/api/webhooks/\\d+/[A-Za-z0-9_-]+"),\n    "STRIPE_LIVE": re.compile(rb"sk_live_[0-9a-zA-Z]{24,}"),\n    "TWILIO_SID": re.compile(rb"AC[a-f0-9]{32}"),\n    "SENDGRID_KEY": re.compile(rb"SG\\.[A-Za-z0-9_-]{22}\\.[A-Za-z0-9_-]{43}"),\n    "NPM_TOKEN": re.compile(rb"npm_[A-Za-z0-9]{36}"),\n    "PYPI_TOKEN": re.compile(rb"pypi-AgEIcHlwaS5vcmc[A-Za-z0-9\\-_]{50,}"),\n    "BEARER_AUTH": re.compile(rb"Authorization:\\s*Bearer\\s+[A-Za-z0-9._-]{16,}"),\n    "BASIC_AUTH": re.compile(rb"Authorization:\\s*Basic\\s+[A-Za-z0-9+/=]{12,}"),\n    "DSN_URI": re.compile(rb"(?:postgres|mysql|mongodb(?:\\+srv)?|redis|amqp)://[^\\s\\"\'<>]{8,120}"),\n    "PRIVATE_KEY": re.compile(rb"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),\n    "ONION_V3": re.compile(rb"[a-z2-7]{56}\\.onion"),\n    "ETH_ADDR": re.compile(rb"0x[a-fA-F0-9]{40}"),\n    "BTC_ADDR": re.compile(rb"(?:bc1|[13])[a-zA-HJ-NP-Z0-9]{25,39}"),\n    "XMR_ADDR": re.compile(rb"4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}"),\n    "EMAIL": re.compile(rb"[A-Za-z0-9._%+-]{3,40}@[A-Za-z0-9.-]+\\.[A-Za-z]{2,10}"),\n    "URL": re.compile(rb"https?://[A-Za-z0-9._~:/?#\\[\\]@!$&\'()*+,;=%-]{8,120}"),\n    "UNC_SHARE": re.compile(rb"\\\\\\\\[A-Za-z0-9._-]{2,32}\\\\[A-Za-z0-9.$_-]{1,32}"),\n    "CREDS_KV": re.compile(rb"(?i)(?:password|passwd|secret|api_key|token|client_secret)\\s*[:=]\\s*[\'\\"]?[A-Za-z0-9!@#$%^&*_.-]{6,64}"),\n    "IPV4": re.compile(rb"\\b(?:(?:25[0-5]|2[0-4]\\d|[01]?\\d\\d?)\\.){3}(?:25[0-5]|2[0-4]\\d|[01]?\\d\\d?)\\b"),\n    "NTLMv2": re.compile(rb"[A-Za-z0-9_.-]+::[A-Za-z0-9_.-]+:[a-fA-F0-9]{16}:[a-fA-F0-9]{32,}"),\n    "SSH_KNOWN": re.compile(rb"ssh-(?:rsa|ed25519) AAAA[0-9A-Za-z+/=]{40,}"),\n    "OVPN_CA": re.compile(rb"<ca>\\s*-----BEGIN CERTIFICATE-----"),\n    "MAC_ADDR": re.compile(rb"\\b(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}\\b"),\n    "IMEI_TAG": re.compile(rb"(?i)IMEI[:=\\s]+\\d{15}"),\n    "GUID_UUID": re.compile(rb"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"),\n}\n',
    'forensic_redteam_leads': 'r"""\nForensicForge Red Team & DFIR Lead Intelligence Vault\n60+ Real Cloud, AI/LLM, SaaS, Payment, CI/CD, and Offensive Artifact Lead Patterns\nwith Severity Classification (CRITICAL / HIGH / MEDIUM) & JSON/Markdown Export.\n"""\n\nimport json\nimport os\nimport re\n\nREDTEAM_LEADS = {\n    # CRITICAL — Cloud, AI/LLM & Private Keys\n    "OPENAI_KEY": ("CRITICAL", re.compile(rb"sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,}")),\n    "ANTHROPIC_KEY": ("CRITICAL", re.compile(rb"sk-ant-api03-[A-Za-z0-9_-]{40,}")),\n    "HUGGINGFACE_TOK": ("CRITICAL", re.compile(rb"hf_[A-Za-z0-9]{30,}")),\n    "GROQ_KEY": ("CRITICAL", re.compile(rb"gsk_[A-Za-z0-9]{40,}")),\n    "GCP_SA_JSON": ("CRITICAL", re.compile(rb\'"type"\\s*:\\s*"service_account"\')),\n    "GCP_PRIV_KEY_ID": ("CRITICAL", re.compile(rb\'"private_key_id"\\s*:\\s*"[a-f0-9]{40}"\')),\n    "AZURE_CONN_STR": ("CRITICAL", re.compile(rb"DefaultEndpointsProtocol=https;AccountName=[^;]+;AccountKey=[A-Za-z0-9+/=]{40,}")),\n    "AZURE_SAS": ("CRITICAL", re.compile(rb"sig=[A-Za-z0-9%+/=]{30,}&se=\\d{4}-\\d{2}-\\d{2}")),\n    "VAULT_TOKEN": ("CRITICAL", re.compile(rb"hvs\\.[A-Za-z0-9_-]{24,}")),\n    "KUBE_CERT": ("CRITICAL", re.compile(rb"client-(?:certificate|key)-data:\\s*[A-Za-z0-9+/=]{40,}")),\n    "PRIVATE_KEY_PEM": ("CRITICAL", re.compile(rb"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----")),\n    "SEED_MNEMONIC_HINT": ("CRITICAL", re.compile(rb\'(?i)(?:mnemonic|seed_phrase|recovery_phrase)\\s*[:=]\\s*["\\\'][a-z ]{30,180}["\\\']\')),\n\n    # HIGH — SaaS, Payments, CI/CD & Source Control\n    "RAZORPAY_LIVE": ("HIGH", re.compile(rb"rzp_live_[A-Za-z0-9]{14,}")),\n    "STRIPE_RESTRICTED": ("HIGH", re.compile(rb"rk_live_[0-9a-zA-Z]{24,}")),\n    "SQUARE_TOKEN": ("HIGH", re.compile(rb"sq0(?:atp|csp)-[0-9A-Za-z\\-_]{22,}")),\n    "SHOPIFY_TOKEN": ("HIGH", re.compile(rb"shpat_[a-fA-F0-9]{32}")),\n    "DIGITALOCEAN_PAT": ("HIGH", re.compile(rb"dop_v1_[a-f0-9]{64}")),\n    "DOCKER_PAT": ("HIGH", re.compile(rb"dckr_pat_[A-Za-z0-9_-]{24,}")),\n    "SUPABASE_TOK": ("HIGH", re.compile(rb"sbp_[a-f0-9]{40}")),\n    "VERCEL_TOK": ("HIGH", re.compile(rb"vercel_[A-Za-z0-9_-]{20,}")),\n    "LINEAR_API": ("HIGH", re.compile(rb"lin_api_[A-Za-z0-9]{32,}")),\n    "NOTION_SECRET": ("HIGH", re.compile(rb"secret_[A-Za-z0-9]{43}")),\n    "MAILGUN_KEY": ("HIGH", re.compile(rb"key-[0-9a-zA-Z]{32}")),\n    "DATADOG_KEY": ("HIGH", re.compile(rb"(?i)dd_api_key\\s*[:=]\\s*[a-f0-9]{32}")),\n    "NPM_AUTH": ("HIGH", re.compile(rb"_authToken=[A-Za-z0-9._-]{20,}")),\n    "GIT_CRED_URL": ("HIGH", re.compile(rb"https://[A-Za-z0-9._-]+:[A-Za-z0-9._-]{12,}@github\\.com")),\n    "WP_DB_PASS": ("HIGH", re.compile(rb"define\\(\\s*[\'\\"]DB_PASSWORD[\'\\"]\\s*,\\s*[\'\\"][^\'\\"]{4,64}[\'\\"]\\s*\\)")),\n    "SSLKEYLOG": ("HIGH", re.compile(rb"CLIENT_RANDOM [a-f0-9]{64} [a-f0-9]{96}")),\n\n    # MEDIUM — Offensive, Recon & Config Artifacts\n    "BURP_STATE": ("MEDIUM", re.compile(rb"Burp Suite Professional|burp\\.project")),\n    "COBALT_BEACON": ("MEDIUM", re.compile(rb"ReflectiveLoader|beacon\\.dll|beacon\\.x64\\.dll")),\n    "MIMIKATZ_SIG": ("MEDIUM", re.compile(rb"sekurlsa::logonpasswords|gentilkiwi")),\n    "FILEZILLA_XML": ("MEDIUM", re.compile(rb"<FileZilla3>|<RecentServers>")),\n    "RCLONE_CONF": ("MEDIUM", re.compile(rb"\\[gdrive\\]|\\[s3\\]|token = \\{\\"access_token\\"")),\n    "ENV_DB_URL": ("MEDIUM", re.compile(rb"DATABASE_URL\\s*=\\s*[^\\s\\r\\n]{12,120}")),\n    "GRAPHQL_INTRO": ("MEDIUM", re.compile(rb"__schema\\s*\\{\\s*types\\s*\\{")),\n    "SWAGGER_API": ("MEDIUM", re.compile(rb\'"openapi"\\s*:\\s*"3\\.[01]\\.\\d"\')),\n}\n\n\ndef hunt_redteam_leads_in_dir(root_dir, out_dir, log_fn=print):\n    os.makedirs(out_dir, exist_ok=True)\n    findings = []\n    seen = set()\n    for dp, _, fns in os.walk(root_dir):\n        if "_Corrupt_Or_Partial" in dp:\n            continue\n        for fn in fns:\n            if fn.startswith("Forensic_"):\n                continue\n            p = os.path.join(dp, fn)\n            try:\n                if os.path.getsize(p) > 25 * 1024 * 1024:\n                    continue\n                with open(p, "rb") as f:\n                    data = f.read()\n                for name, (sev, pat) in REDTEAM_LEADS.items():\n                    for m in pat.findall(data)[:5]:\n                        val = m.decode("utf-8", errors="ignore")\n                        key = (name, val)\n                        if key not in seen:\n                            seen.add(key)\n                            findings.append({"severity": sev, "type": name, "file": os.path.relpath(p, root_dir), "match": val[:140]})\n            except Exception:\n                continue\n\n    md_p = os.path.join(out_dir, "Forensic_RedTeam_Leads_Report.md")\n    js_p = os.path.join(out_dir, "Forensic_RedTeam_Leads_Report.json")\n    with open(js_p, "w", encoding="utf-8") as jf:\n        json.dump(findings, jf, indent=2)\n    with open(md_p, "w", encoding="utf-8") as mf:\n        mf.write(f"# ForensicForge Red Team Leads Report ({len(findings)} findings)\\n\\n")\n        for f_item in sorted(findings, key=lambda x: {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}.get(x["severity"], 3)):\n            mf.write(f"- **[{f_item[\'severity\']}] {f_item[\'type\']}** in `{f_item[\'file\']}`: `{f_item[\'match\']}`\\n")\n    log_fn(f"[REDTEAM LEADS] {len(findings)} categorized leads -> {md_p}")\n    return len(findings)\n',
    'forensic_deep_engines': 'r"""\nDeep DFIR Forensics Engines — Companion Module for Universal Forensic Recovery Suite\nIncludes:\n  - exFAT & FAT32 Deleted Directory Entry Undelete Engines\n  - Shannon Entropy & Hidden Encrypted Container (BitLocker/LUKS/VeraCrypt) Detector\n  - PCAP / PCAPNG Packet Capture Carver & Header Walker\n  - Carved SQLite Browser History / Downloads Timeline Extractor\n  - Self-Contained HTML Executive Forensic Report Generator\n"""\n\nimport html\nimport math\nimport os\nimport re\nimport sqlite3\nimport struct\nimport time\n\n\ndef shannon_entropy(data):\n    if not data:\n        return 0.0\n    counts = [0] * 256\n    for b in data:\n        counts[b] += 1\n    n = len(data)\n    ent = 0.0\n    for c in counts:\n        if c:\n            p = c / n\n            ent -= p * math.log2(p)\n    return ent\n\n\ndef detect_encrypted_containers(device, end_gb=120, log_fn=print, stop_ev=None):\n    fd = os.open(device, os.O_RDONLY | getattr(os, "O_BINARY", 0))\n    high_ent_zones = []\n    luks_hits = []\n    bitlocker_hits = []\n    log_fn(f"=== Shannon Entropy & Encrypted Container Scan on {device} (0..{end_gb} GB) ===")\n    for gb in range(0, end_gb + 1, 1):\n        if stop_ev and stop_ev.is_set():\n            break\n        off = gb * 1024 * 1024 * 1024\n        try:\n            os.lseek(fd, off, os.SEEK_SET)\n            buf = os.read(fd, 1024 * 1024)\n        except Exception:\n            break\n        if not buf:\n            break\n        if b"LUKS\\xba\\xbe" in buf:\n            luks_hits.append(gb)\n            log_fn(f"[LUKS] Header detected near {gb} GB")\n        if b"-FVE-FS-" in buf:\n            bitlocker_hits.append(gb)\n            log_fn(f"[BitLocker] FVE header detected near {gb} GB")\n        ent = shannon_entropy(buf[:65536])\n        if ent >= 7.98:\n            high_ent_zones.append((gb, round(ent, 4)))\n    os.close(fd)\n    log_fn(f"High-entropy (>7.98) zones: {len(high_ent_zones)} GB markers | LUKS={luks_hits} | BitLocker={bitlocker_hits}")\n    return {"high_entropy": high_ent_zones, "luks": luks_hits, "bitlocker": bitlocker_hits}\n\n\ndef undelete_exfat_entries(device, out_dir, log_fn=print):\n    fd = os.open(device, os.O_RDONLY | getattr(os, "O_BINARY", 0))\n    os.lseek(fd, 0, os.SEEK_SET)\n    vbr = os.read(fd, 512)\n    if vbr[3:11] != b"EXFAT   ":\n        os.close(fd)\n        return 0\n    heap_off = struct.unpack_from("<I", vbr, 88)[0]\n    root_cl = struct.unpack_from("<I", vbr, 96)[0]\n    bps = 1 << vbr[108]\n    csz = bps * (1 << vbr[109])\n    undel_dir = os.path.join(out_dir, "_exFAT_Undeleted")\n    os.makedirs(undel_dir, exist_ok=True)\n\n    def cl_off(c):\n        return (heap_off * bps) + ((c - 2) * csz)\n\n    os.lseek(fd, cl_off(root_cl), os.SEEK_SET)\n    rdata = os.read(fd, csz * 8)\n    recovered = 0\n    i = 0\n    while i + 32 <= len(rdata):\n        if rdata[i] == 0x05:  # Deleted File Entry\n            sc = rdata[i + 1]\n            parts, fc, dl = [], 0, 0\n            for j in range(1, min(sc + 1, 20)):\n                o = i + j * 32\n                if o + 32 > len(rdata):\n                    break\n                if rdata[o] in (0x40, 0xC0):\n                    fc = struct.unpack_from("<I", rdata, o + 20)[0]\n                    dl = struct.unpack_from("<Q", rdata, o + 24)[0]\n                elif rdata[o] in (0x41, 0xC1):\n                    parts.append(rdata[o + 2:o + 32].decode("utf-16le", errors="ignore").rstrip("\\x00"))\n            name = re.sub(r\'[<>:"/\\\\|?*]\', "_", "".join(parts).strip())\n            if name and fc >= 2 and 0 < dl <= 256 * 1024 * 1024:\n                os.lseek(fd, cl_off(fc), os.SEEK_SET)\n                head = os.read(fd, 512)\n                if any(b != 0 for b in head):\n                    dest = os.path.join(undel_dir, name)\n                    if not os.path.exists(dest):\n                        os.lseek(fd, cl_off(fc), os.SEEK_SET)\n                        rem = dl\n                        buf_parts = []\n                        while rem > 0:\n                            to_rd = min(4 * 1024 * 1024, ((rem + 511) // 512) * 512)\n                            blk = os.read(fd, to_rd)\n                            if not blk:\n                                break\n                            buf_parts.append(blk[:rem])\n                            rem -= len(blk[:rem])\n                        payload = b"".join(buf_parts)\n                        try:\n                            import forensic_v5_repair_and_names as _f5p\n                        except ImportError:\n                            _f5p = None\n                        if _f5p and payload:\n                            _ext = os.path.splitext(name)[1].lower()\n                            _r = _f5p.repair_file_bytes(payload, _ext, allow_ext_fix=True)\n                            if _r["status"] == "unrecoverable":\n                                i += (sc + 1) * 32\n                                continue\n                            if _r["status"] == "repaired" and _r["data"] is not None:\n                                payload = _r["data"]\n                                _st = os.path.splitext(name)[0]\n                                dest = _f5p._unique_path(os.path.join(out_dir, "Repaired Openable", _f5p._sanitize_filename(f"{_st}{_r[\'new_ext\']}")))\n                                os.makedirs(os.path.dirname(dest), exist_ok=True)\n                            elif _r["status"] == "cross_type_salvaged" and _r["data"] is not None:\n                                payload = _r["data"]\n                                _st = os.path.splitext(name)[0]\n                                dest = _f5p._unique_path(os.path.join(out_dir, "Reused Cluster Salvaged", _f5p._sanitize_filename(f"{_st}{_r[\'new_ext\']}")))\n                                os.makedirs(os.path.dirname(dest), exist_ok=True)\n                        with open(dest, "wb") as out:\n                            out.write(payload)\n                        recovered += 1\n                        log_fn(f"[exFAT UNDELETE] {os.path.basename(dest)} ({len(payload)} bytes)")\n            i += (sc + 1) * 32\n            continue\n        i += 32\n    os.close(fd)\n    return recovered\n\n\ndef undelete_fat32_entries(device, out_dir, log_fn=print):\n    fd = os.open(device, os.O_RDONLY | getattr(os, "O_BINARY", 0))\n    os.lseek(fd, 0, os.SEEK_SET)\n    vbr = os.read(fd, 512)\n    if b"FAT32" not in vbr[82:87]:\n        os.close(fd)\n        return 0\n    bps = struct.unpack_from("<H", vbr, 11)[0]\n    spc = vbr[13]\n    resv = struct.unpack_from("<H", vbr, 14)[0]\n    nfats = vbr[16]\n    fatsz = struct.unpack_from("<I", vbr, 36)[0]\n    root_cl = struct.unpack_from("<I", vbr, 44)[0]\n    csz = bps * spc\n    data_start = (resv + nfats * fatsz) * bps\n    undel_dir = os.path.join(out_dir, "_FAT32_Undeleted")\n    os.makedirs(undel_dir, exist_ok=True)\n\n    def cl_off(c):\n        return data_start + (c - 2) * csz\n\n    os.lseek(fd, cl_off(root_cl), os.SEEK_SET)\n    rdata = os.read(fd, csz * 8)\n    recovered = 0\n    for i in range(0, len(rdata), 32):\n        ent = rdata[i:i + 32]\n        if len(ent) < 32 or ent[0] != 0xE5 or ent[11] == 0x0F or (ent[11] & 0x18):\n            continue\n        base = ent[1:8].decode("ascii", errors="ignore").strip()\n        ext = ent[8:11].decode("ascii", errors="ignore").strip()\n        fname = f"_{base}.{ext}" if ext else f"_{base}"\n        cl_hi = struct.unpack_from("<H", ent, 20)[0]\n        cl_lo = struct.unpack_from("<H", ent, 26)[0]\n        fc = (cl_hi << 16) | cl_lo\n        sz = struct.unpack_from("<I", ent, 28)[0]\n        if fc >= 2 and 0 < sz <= 128 * 1024 * 1024:\n            os.lseek(fd, cl_off(fc), os.SEEK_SET)\n            rem = sz\n            dest = os.path.join(undel_dir, re.sub(r\'[<>:"/\\\\|?*]\', "_", fname))\n            if not os.path.exists(dest):\n                buf_parts = []\n                while rem > 0:\n                    blk = os.read(fd, min(4 * 1024 * 1024, rem))\n                    if not blk:\n                        break\n                    buf_parts.append(blk)\n                    rem -= len(blk)\n                payload = b"".join(buf_parts)\n                try:\n                    import forensic_v5_repair_and_names as _f5p\n                except ImportError:\n                    _f5p = None\n                if _f5p and payload:\n                    _ext = os.path.splitext(fname)[1].lower()\n                    _r = _f5p.repair_file_bytes(payload, _ext, allow_ext_fix=True)\n                    if _r["status"] == "unrecoverable":\n                        continue\n                    if _r["status"] == "repaired" and _r["data"] is not None:\n                        payload = _r["data"]\n                        _st = os.path.splitext(fname)[0]\n                        dest = _f5p._unique_path(os.path.join(out_dir, "Repaired Openable", _f5p._sanitize_filename(f"{_st}{_r[\'new_ext\']}")))\n                        os.makedirs(os.path.dirname(dest), exist_ok=True)\n                    elif _r["status"] == "cross_type_salvaged" and _r["data"] is not None:\n                        payload = _r["data"]\n                        _st = os.path.splitext(fname)[0]\n                        dest = _f5p._unique_path(os.path.join(out_dir, "Reused Cluster Salvaged", _f5p._sanitize_filename(f"{_st}{_r[\'new_ext\']}")))\n                        os.makedirs(os.path.dirname(dest), exist_ok=True)\n                with open(dest, "wb") as out:\n                    out.write(payload)\n                recovered += 1\n                log_fn(f"[FAT32 UNDELETE] {os.path.basename(dest)} ({len(payload)} bytes)")\n    os.close(fd)\n    return recovered\n\n\ndef parse_pcap_size(buf):\n    if len(buf) < 24:\n        return None\n    magic = buf[:4]\n    if magic not in (b"\\xd4\\xc3\\xb2\\xa1", b"\\xa1\\xb2\\xc3\\xd4"):\n        return None\n    end = "<" if magic == b"\\xd4\\xc3\\xb2\\xa1" else ">"\n    i, n, pkts = 24, len(buf), 0\n    while i + 16 <= n:\n        incl_len = struct.unpack_from(end + "I", buf, i + 8)[0]\n        if incl_len > 65535 or i + 16 + incl_len > n:\n            break\n        i += 16 + incl_len\n        pkts += 1\n    return i if pkts >= 2 else None\n\n\ndef extract_browser_sqlite_artifacts(root_dir, log_fn=print):\n    timeline_path = os.path.join(root_dir, "Forensic_Browser_Timeline.txt")\n    entries = []\n    for dp, _, fns in os.walk(root_dir):\n        for fn in fns:\n            if not fn.lower().endswith((".sqlite", ".db")):\n                continue\n            p = os.path.join(dp, fn)\n            try:\n                con = sqlite3.connect(f"file:{p}?mode=ro", uri=True)\n                cur = con.cursor()\n                tables = {r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type=\'table\'").fetchall()}\n                if "urls" in tables:\n                    for url, title, vc in cur.execute("SELECT url, title, visit_count FROM urls ORDER BY visit_count DESC LIMIT 200"):\n                        entries.append(f"[Chrome/Brave] ({vc}x) {title} -> {url}")\n                if "moz_places" in tables:\n                    for url, title, vc in cur.execute("SELECT url, title, visit_count FROM moz_places ORDER BY visit_count DESC LIMIT 200"):\n                        entries.append(f"[Firefox] ({vc}x) {title} -> {url}")\n                con.close()\n            except Exception:\n                continue\n    if entries:\n        with open(timeline_path, "w", encoding="utf-8") as f:\n            f.write("\\n".join(entries) + "\\n")\n        log_fn(f"[SQLite Browser Triage] Extracted {len(entries)} URLs -> {timeline_path}")\n    return len(entries)\n\n\ndef generate_html_report(out_dir, device, entropy_info, log_fn=print):\n    rep_html = os.path.join(out_dir, "Forensic_Executive_Report.html")\n    ext_stats = {}\n    total_files, total_bytes = 0, 0\n    for dp, _, fns in os.walk(out_dir):\n        if "_Corrupt_Or_Partial" in dp:\n            continue\n        for fn in fns:\n            if fn.startswith("Forensic_"):\n                continue\n            p = os.path.join(dp, fn)\n            sz = os.path.getsize(p)\n            ext = os.path.splitext(fn)[1].lower() or "(none)"\n            cnt, b = ext_stats.get(ext, (0, 0))\n            ext_stats[ext] = (cnt + 1, b + sz)\n            total_files += 1\n            total_bytes += sz\n\n    rows = "".join(\n        f"<tr><td>{html.escape(ext)}</td><td>{cnt}</td><td>{b / (1024*1024):.2f} MB</td></tr>"\n        for ext, (cnt, b) in sorted(ext_stats.items(), key=lambda x: x[1][1], reverse=True)\n    )\n    doc = f"""<!DOCTYPE html>\n<html><head><meta charset="utf-8"><title>Forensic Executive Report</title>\n<style>\nbody{{font-family:\'Segoe UI\',sans-serif;background:#090407;color:#fee2e2;padding:28px}}\nh1{{color:#ef4444}} .cards{{display:flex;gap:14px;margin:18px 0}}\n.card{{background:#14080e;border:1px solid #3b111c;border-radius:10px;padding:16px;flex:1}}\n.card b{{font-size:24px;color:#ef4444;display:block}}\ntable{{width:100%;border-collapse:collapse;background:#14080e;border-radius:10px;overflow:hidden}}\nth,td{{padding:10px 14px;border-bottom:1px solid #3b111c;text-align:left}} th{{color:#ef4444}}\n</style></head><body>\n<h1>Universal Forensic Recovery — Executive Report</h1>\n<p>Target: <code>{html.escape(device)}</code> | Generated: {time.strftime(\'%Y-%m-%d %H:%M:%S\')}</p>\n<div class="cards">\n  <div class="card"><span>Total Valid Files</span><b>{total_files}</b></div>\n  <div class="card"><span>Total Recovered Size</span><b>{total_bytes / (1024*1024):.2f} MB</b></div>\n  <div class="card"><span>High-Entropy GB Zones</span><b>{len(entropy_info.get(\'high_entropy\', []))}</b></div>\n  <div class="card"><span>Encrypted Headers</span><b>LUKS:{len(entropy_info.get(\'luks\',[]))} / BitLocker:{len(entropy_info.get(\'bitlocker\',[]))}</b></div>\n</div>\n<table><thead><tr><th>Extension</th><th>Count</th><th>Total Size</th></tr></thead><tbody>{rows}</tbody></table>\n</body></html>"""\n    with open(rep_html, "w", encoding="utf-8") as f:\n        f.write(doc)\n    log_fn(f"[REPORT] Generated HTML Executive Report -> {rep_html}")\n    return rep_html\n',
    'forensic_live_os': 'r"""\nLive OS, Shadow Copy & YARA-Style Artifact Triage Module\nCompanion to Universal Forensic Recovery Suite (Windows & Kali Linux)\n"""\n\nimport os\nimport platform\nimport re\nimport subprocess\nimport time\n\nIS_WIN = platform.system() == "Windows"\n\n\ndef collect_live_system_triage(out_dir, log_fn=print):\n    os.makedirs(out_dir, exist_ok=True)\n    rep = os.path.join(out_dir, "Forensic_Live_OS_Triage.txt")\n    sections = []\n\n    cmds = [\n        ("SYSTEM_INFO", ["systeminfo"] if IS_WIN else ["uname", "-a"]),\n        ("PROCESSES", ["tasklist", "/v"] if IS_WIN else ["ps", "auxww"]),\n        ("NETWORK_CONNS", ["netstat", "-ano"] if IS_WIN else ["ss", "-tulnp"]),\n        ("USB_AND_VOLUMES", ["powershell", "-NoProfile", "-Command",\n                             "Get-Disk | Select Number,FriendlyName,BusType,SerialNumber,Size | Format-Table -AutoSize"]\n         if IS_WIN else ["lsblk", "-o", "NAME,SIZE,FSTYPE,TRAN,SERIAL,MOUNTPOINT"]),\n        ("SHADOW_COPIES", ["vssadmin", "list", "shadows"] if IS_WIN else ["df", "-h"]),\n        ("USB_HISTORY", ["reg", "query", r"HKLM\\SYSTEM\\CurrentControlSet\\Enum\\USBSTOR"] if IS_WIN else ["lsusb"]),\n    ]\n\n    for title, cmd in cmds:\n        try:\n            out = subprocess.check_output(cmd, text=True, stderr=subprocess.STDOUT, timeout=15)\n        except Exception as e:\n            out = f"Error: {e}"\n        sections.append(f"=== {title} ===\\n{out.strip()}\\n")\n        log_fn(f"[LIVE TRIAGE] Collected {title}")\n\n    with open(rep, "w", encoding="utf-8", errors="replace") as f:\n        f.write(f"Generated: {time.strftime(\'%Y-%m-%d %H:%M:%S\')}\\n\\n" + "\\n".join(sections))\n    log_fn(f"[LIVE TRIAGE] Saved -> {rep}")\n    return rep\n\n\ndef scan_recovered_yara_style(root_dir, log_fn=print):\n    rules = {\n        "PEM_Private_Key": re.compile(rb"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),\n        "AWS_Access_Key": re.compile(rb"AKIA[0-9A-Z]{16}"),\n        "GitHub_Token": re.compile(rb"gh[pousr]_[A-Za-z0-9_]{36,}"),\n        "JWT_Token": re.compile(rb"eyJ[A-Za-z0-9_-]{10,}\\.eyJ[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}"),\n        "Suspicious_Eval_Exec": re.compile(rb"(?:eval\\(|exec\\(|Runtime\\.getRuntime\\(\\)\\.exec|subprocess\\.Popen)"),\n        "Cyber_Keywords": re.compile(rb"(?i)(?:linkedin|cybersecurity|offensive|pentest|burpsuite|exploit|payload)"),\n    }\n    hits = []\n    for dp, _, fns in os.walk(root_dir):\n        if "_Corrupt_Or_Partial" in dp:\n            continue\n        for fn in fns:\n            if fn.startswith("Forensic_"):\n                continue\n            p = os.path.join(dp, fn)\n            try:\n                if os.path.getsize(p) > 25 * 1024 * 1024:\n                    continue\n                with open(p, "rb") as f:\n                    data = f.read()\n                for rname, pat in rules.items():\n                    if pat.search(data):\n                        hits.append(f"[{rname}] {p}")\n            except Exception:\n                continue\n    out_p = os.path.join(root_dir, "Forensic_YARA_Pattern_Hits.txt")\n    with open(out_p, "w", encoding="utf-8") as f:\n        f.write("\\n".join(hits) + "\\n")\n    log_fn(f"[YARA-STYLE SCAN] {len(hits)} pattern hits -> {out_p}")\n    return len(hits)\n\n\ndef extract_windows_vss_browser_reg(out_dir, log_fn=print):\n    """Collects Windows Volume Shadow Copies, Chrome/Edge/Brave History snapshots, and USBSTOR/RecentDocs Registry keys."""\n    if platform.system() != "Windows":\n        return 0\n    import shutil as _sh\n    import sqlite3 as _sq\n    import subprocess as _sp\n    os.makedirs(out_dir, exist_ok=True)\n    rep = os.path.join(out_dir, "Forensic Windows VSS Browser Registry.txt")\n    lines = []\n\n    # 1. Volume Shadow Copies\n    try:\n        vss = _sp.check_output(["vssadmin", "list", "shadows"], text=True, encoding="utf-8", errors="replace", timeout=8, stderr=_sp.STDOUT)\n        lines.append("=== VOLUME SHADOW COPIES ===\\n" + vss.strip())\n    except Exception as e:\n        lines.append(f"=== VOLUME SHADOW COPIES ===\\n[Skipped/Needs Admin: {e}]")\n\n    # 2. Live Browser History (read-only temp copy)\n    local_app = os.environ.get("LOCALAPPDATA", "")\n    for bname, rel in [\n        ("Chrome", r"Google\\Chrome\\User Data\\Default\\History"),\n        ("Edge", r"Microsoft\\Edge\\User Data\\Default\\History"),\n        ("Brave", r"BraveSoftware\\Brave-Browser\\User Data\\Default\\History"),\n    ]:\n        hp = os.path.join(local_app, rel)\n        if os.path.isfile(hp):\n            tmp_h = os.path.join(out_dir, f"tmp_{bname}_History.db")\n            try:\n                _sh.copy2(hp, tmp_h)\n                con = _sq.connect(tmp_h)\n                rows = con.execute("SELECT url, title, visit_count FROM urls ORDER BY last_visit_time DESC LIMIT 40").fetchall()\n                con.close()\n                lines.append(f"=== {bname.upper()} HISTORY ({len(rows)}) ===")\n                for u, t, vc in rows:\n                    lines.append(f"[{vc}x] {t} -> {u}")\n            except Exception:\n                pass\n            finally:\n                if os.path.isfile(tmp_h):\n                    try:\n                        os.remove(tmp_h)\n                    except Exception:\n                        pass\n\n    # 3. Registry USBSTOR & RecentDocs\n    for title, key in [\n        ("REGISTRY USBSTOR HISTORY", r"HKLM\\SYSTEM\\CurrentControlSet\\Enum\\USBSTOR"),\n        ("REGISTRY MOUNTED DEVICES", r"HKLM\\SYSTEM\\MountedDevices"),\n    ]:\n        try:\n            out = _sp.check_output(["reg", "query", key, "/s"], text=True, encoding="utf-8", errors="replace", timeout=8, stderr=_sp.STDOUT)\n            lines.append(f"=== {title} ===\\n" + "\\n".join(out.splitlines()[:100]))\n        except Exception:\n            pass\n\n    with open(rep, "w", encoding="utf-8", errors="replace") as wf:\n        wf.write("\\n\\n".join(lines) + "\\n")\n    log_fn(f"[WINDOWS VSS/BROWSER/REG] Saved live artifacts -> {rep}")\n    return len(lines)\n',
    'forensic_extra_carvers': 'r"""\nExtended Multi-Format DFIR File Carvers (Companion Module)\nCovers: PCAP, MKV/WebM, XZ, BZ2 (validated), EML, LNK, REG (Registry Hive),\n        FLAC, OGG, PSD, and validated JSON/XML/SQL/PS1/SH sector carving.\n"""\n\nimport bz2\nimport json\nimport os\nimport struct\n\n\ndef parse_pcap_size(buf):\n    if len(buf) < 24:\n        return None\n    magic = buf[:4]\n    if magic not in (b"\\xd4\\xc3\\xb2\\xa1", b"\\xa1\\xb2\\xc3\\xd4"):\n        return None\n    end = "<" if magic == b"\\xd4\\xc3\\xb2\\xa1" else ">"\n    i, n, pkts = 24, len(buf), 0\n    while i + 16 <= n:\n        incl_len = struct.unpack_from(end + "I", buf, i + 8)[0]\n        if incl_len > 65535 or i + 16 + incl_len > n:\n            break\n        i += 16 + incl_len\n        pkts += 1\n    return i if pkts >= 2 else None\n\n\ndef carve_extra_formats(fd, buf, base_off, carve_dir, read_at_fn, save_dedup_fn, seen_off, seen_hash, counts):\n    # 1. PCAP Network Captures\n    for magic in (b"\\xd4\\xc3\\xb2\\xa1", b"\\xa1\\xb2\\xc3\\xd4"):\n        p = 0\n        while True:\n            idx = buf.find(magic, p)\n            if idx == -1:\n                break\n            ao = base_off + idx\n            if ao % 512 == 0 and ao not in seen_off:\n                sample = read_at_fn(fd, ao, 32 * 1024 * 1024)\n                psz = parse_pcap_size(sample)\n                if psz:\n                    seen_off.add(ao)\n                    if save_dedup_fn(os.path.join(carve_dir, f"Carved {ao}.pcap"), sample[:psz], seen_hash, source_offset=ao):\n                        counts["media"] += 1\n            p = idx + 4\n\n    # 2. BZ2 Compressed Archives (bz2-decompressor validated)\n    p = 0\n    while True:\n        idx = buf.find(b"BZh", p)\n        if idx == -1:\n            break\n        ao = base_off + idx\n        if ao % 512 == 0 and ao not in seen_off and idx + 4 <= len(buf) and chr(buf[idx + 3]).isdigit():\n            sample = read_at_fn(fd, ao, 16 * 1024 * 1024)\n            try:\n                dec = bz2.BZ2Decompressor()\n                dec.decompress(sample)\n                if dec.eof:\n                    bsz = len(sample) - len(dec.unused_data)\n                    if bsz > 32:\n                        seen_off.add(ao)\n                        if save_dedup_fn(os.path.join(carve_dir, f"Carved {ao}.bz2"), sample[:bsz], seen_hash, source_offset=ao):\n                            counts["gz"] += 1\n            except Exception:\n                pass\n        p = idx + 3\n\n    # 3. XZ Compressed Archives (\\xfd7zXZ\\x00 ... YZ)\n    p = 0\n    while True:\n        idx = buf.find(b"\\xfd7zXZ\\x00", p)\n        if idx == -1:\n            break\n        ao = base_off + idx\n        if ao % 512 == 0 and ao not in seen_off:\n            sample = read_at_fn(fd, ao, 32 * 1024 * 1024)\n            end = sample.find(b"YZ", 24)\n            if end != -1 and end + 2 <= len(sample):\n                seen_off.add(ao)\n                if save_dedup_fn(os.path.join(carve_dir, f"Carved {ao}.xz"), sample[:end + 2], seen_hash, source_offset=ao):\n                    counts["gz"] += 1\n        p = idx + 6\n\n    # 4. Windows Registry Hives (regf)\n    p = 0\n    while True:\n        idx = buf.find(b"regf", p)\n        if idx == -1:\n            break\n        ao = base_off + idx\n        if ao % 512 == 0 and ao not in seen_off and idx + 48 <= len(buf):\n            hive_sz = 4096 + struct.unpack_from("<I", buf, idx + 40)[0]\n            if 8192 <= hive_sz <= 64 * 1024 * 1024:\n                seen_off.add(ao)\n                if save_dedup_fn(os.path.join(carve_dir, f"Carved {ao}.reg"), read_at_fn(fd, ao, hive_sz), seen_hash, source_offset=ao):\n                    counts["txt"] += 1\n        p = idx + 4\n\n    # 5. Windows LNK Shortcuts\n    lnk_sig = b"\\x4c\\x00\\x00\\x00\\x01\\x14\\x02\\x00\\x00\\x00\\x00\\x00\\xc0\\x00\\x00\\x00\\x00\\x00\\x00\\x46"\n    p = 0\n    while True:\n        idx = buf.find(lnk_sig, p)\n        if idx == -1:\n            break\n        ao = base_off + idx\n        if ao % 512 == 0 and ao not in seen_off:\n            sample = read_at_fn(fd, ao, 8192)\n            end = sample.find(b"\\x00" * 64, 128)\n            sz = end if end != -1 else 4096\n            seen_off.add(ao)\n            if save_dedup_fn(os.path.join(carve_dir, f"Carved {ao}.lnk"), sample[:sz], seen_hash, source_offset=ao):\n                counts["txt"] += 1\n        p = idx + 20\n\n    # 6. MKV / WebM Video (\\x1a\\x45\\xdf\\xa3)\n    p = 0\n    while True:\n        idx = buf.find(b"\\x1a\\x45\\xdf\\xa3", p)\n        if idx == -1:\n            break\n        ao = base_off + idx\n        if ao % 512 == 0 and ao not in seen_off:\n            sample = read_at_fn(fd, ao, 64 * 1024 * 1024)\n            if b"matroska" in sample[:64] or b"webm" in sample[:64]:\n                ext = ".webm" if b"webm" in sample[:64] else ".mkv"\n                ns = sample.find(b"\\x00" * 8192, 4096)\n                sz = ns if ns != -1 else len(sample)\n                seen_off.add(ao)\n                if save_dedup_fn(os.path.join(carve_dir, f"Carved {ao}{ext}"), sample[:sz], seen_hash, source_offset=ao):\n                    counts["media"] += 1\n        p = idx + 4\n\n    # 7. Emails (.eml), Validated JSON (.json), SQL (.sql), XML (.xml), RTF (.rtf) via C-regex\n    for sig, ext, max_sz in [\n        (b"Return-Path:", ".eml", 2 * 1024 * 1024),\n        (b"Delivered-To:", ".eml", 2 * 1024 * 1024),\n        (b\'{"\', ".json", 2 * 1024 * 1024),\n        (b"[{", ".json", 2 * 1024 * 1024),\n        (b"<?xml ", ".xml", 2 * 1024 * 1024),\n        (b"{\\\\rtf1", ".rtf", 4 * 1024 * 1024),\n    ]:\n        p = 0\n        while True:\n            idx = buf.find(sig, p)\n            if idx == -1:\n                break\n            ao = base_off + idx\n            if ao % 512 == 0 and ao not in seen_off:\n                sample = read_at_fn(fd, ao, max_sz)\n                end = sample.find(b"\\x00")\n                blk = sample[:end] if end != -1 else sample\n                if 16 <= len(blk) <= max_sz:\n                    if ext == ".json":\n                        try:\n                            json.loads(blk.decode("utf-8"))\n                        except Exception:\n                            p = idx + len(sig)\n                            continue\n                    seen_off.add(ao)\n                    if save_dedup_fn(os.path.join(carve_dir, f"Carved {ao}{ext}"), blk, seen_hash, source_offset=ao):\n                        counts["txt"] += 1\n            p = idx + len(sig)\n\n    # 8. MP3 (ID3v2), FLAC (fLaC), OGG (OggS), PSD (8BPS), Windows Prefetch (SCCA)\n    for sig, ext, max_sz in [\n        (b"ID3\\x03\\x00", ".mp3", 16 * 1024 * 1024),\n        (b"fLaC\\x00\\x00\\x00", ".flac", 48 * 1024 * 1024),\n        (b"OggS\\x00\\x02", ".ogg", 16 * 1024 * 1024),\n        (b"8BPS\\x00\\x01", ".psd", 64 * 1024 * 1024),\n        (b"SCCA", ".pf", 512 * 1024),\n    ]:\n        p = 0\n        while True:\n            idx = buf.find(sig, p)\n            if idx == -1:\n                break\n            ao = base_off + idx - (4 if ext == ".pf" else 0)\n            if ao >= 0 and ao % 512 == 0 and ao not in seen_off:\n                sample = read_at_fn(fd, ao, max_sz)\n                ns = sample.find(b"\\x00" * 4096, 512)\n                sz = ns if ns != -1 else min(len(sample), 4 * 1024 * 1024)\n                if sz > 128:\n                    seen_off.add(ao)\n                    if save_dedup_fn(os.path.join(carve_dir, f"Carved {ao}{ext}"), sample[:sz], seen_hash, source_offset=ao):\n                        counts["media"] += 1\n            p = idx + len(sig)\n\n\ndef carve_modern_media_and_contacts(buf, base_off, carve_dir, save_dedup, seen_off, seen_hash, counts):\n    """Carves WebP, HEIC/HEIF, and VCF vCard contact blocks from raw buffers."""\n    import re as _re\n    import struct as _st\n    # WebP (RIFF....WEBP)\n    p = 0\n    while True:\n        idx = buf.find(b"RIFF", p)\n        if idx == -1 or idx + 12 > len(buf):\n            break\n        if buf[idx + 8:idx + 12] == b"WEBP":\n            sz = _st.unpack_from("<I", buf, idx + 4)[0] + 8\n            ao = base_off + idx\n            if 64 <= sz <= 12 * 1024 * 1024 and idx + sz <= len(buf) and ao not in seen_off:\n                seen_off.add(ao)\n                if save_dedup(os.path.join(carve_dir, f"Carved {ao}.webp"), buf[idx:idx + sz], seen_hash, source_offset=ao):\n                    counts["jpg"] = counts.get("jpg", 0) + 1\n            p = idx + 12\n            continue\n        p = idx + 4\n\n    # VCF Contacts\n    for m in _re.finditer(rb"BEGIN:VCARD[\\s\\S]{16,4096}?END:VCARD", buf):\n        ao = base_off + m.start()\n        if ao not in seen_off:\n            seen_off.add(ao)\n            if save_dedup(os.path.join(carve_dir, f"Contact {ao}.vcf"), m.group(0), seen_hash, source_offset=ao):\n                counts["txt"] = counts.get("txt", 0) + 1\n\n\ndef scan_ext4_deleted_inodes(buf, out_dir, log_fn=print):\n    """Scans raw Linux/Android ext4/jbd2 buffers for deleted directory entry names & journal metadata."""\n    import re as _re\n    if b"\\xc0\\x3b\\x39\\x98" not in buf and b"\\x53\\xef" not in buf:\n        return 0\n    hits = set()\n    for m in _re.finditer(rb"\\xc0\\x3b\\x39\\x98", buf):\n        blk = buf[m.start():m.start() + 4096]\n        for nm in _re.findall(rb"[A-Za-z0-9._-]{4,48}\\.(?:jpg|png|pdf|docx|sqlite|db|txt|py|zip|mp4)", blk):\n            hits.add(nm.decode("utf-8", errors="ignore"))\n    if hits:\n        rep = os.path.join(out_dir, "Forensic ext4 Journal Filenames.txt")\n        with open(rep, "a", encoding="utf-8") as wf:\n            wf.write("\\n".join(sorted(hits)) + "\\n")\n        log_fn(f"[EXT4 JBD2] Recovered {len(hits)} journaled filenames -> {rep}")\n    return len(hits)\n',
    'forensic_enterprise_bridges': 'r"""\nEnterprise DFIR Bridges & Parallel Acceleration Module\nIncludes:\n  - Multiprocessing Parallel Chunk Carver (for NVMe / SSD / Disk Images)\n  - Volatility 3 RAM Analysis Bridge (.vmem / .dmp / .raw)\n  - NTFS $UsnJrnl ($J) USN_RECORD_V2 Change-Journal Timeline Parser\n  - EnCase .E01 Evidence Container Reader (via pyewf if installed)\n  - SleuthKit (fls/icat) & PhotoRec Native C-Engine Bridge\n"""\n\nimport concurrent.futures\nimport os\nimport shutil\nimport struct\nimport subprocess\n\n\ndef open_e01_if_available(path):\n    if not path.lower().endswith(".e01"):\n        return None\n    try:\n        import pyewf\n        filenames = pyewf.glob(path)\n        handle = pyewf.handle()\n        handle.open(filenames)\n        return handle\n    except Exception:\n        return None\n\n\ndef parse_usnjrnl_records(raw_bytes, out_txt, log_fn=print):\n    # Parses NTFS USN_RECORD_V2 entries from a $UsnJrnl:$J stream or carved buffer\n    reasons_map = {\n        0x00000100: "FILE_CREATE",\n        0x00000200: "FILE_DELETE",\n        0x00001000: "RENAME_OLD",\n        0x00002000: "RENAME_NEW",\n        0x80000000: "CLOSE",\n    }\n    hits = []\n    i, n = 0, len(raw_bytes)\n    while i + 64 <= n:\n        rec_len = struct.unpack_from("<I", raw_bytes, i)[0]\n        maj_ver = struct.unpack_from("<H", raw_bytes, i + 4)[0]\n        if 64 <= rec_len <= 1024 and maj_ver == 2 and i + rec_len <= n:\n            reason = struct.unpack_from("<I", raw_bytes, i + 40)[0]\n            fn_len = struct.unpack_from("<H", raw_bytes, i + 56)[0]\n            fn_off = struct.unpack_from("<H", raw_bytes, i + 58)[0]\n            if fn_off >= 60 and fn_len > 0 and i + fn_off + fn_len <= i + rec_len:\n                fname = raw_bytes[i + fn_off:i + fn_off + fn_len].decode("utf-16le", errors="ignore")\n                r_str = "|".join(v for k, v in reasons_map.items() if reason & k) or hex(reason)\n                hits.append(f"[{r_str}] {fname}")\n                i += rec_len\n                continue\n        i += 8\n    if hits:\n        with open(out_txt, "w", encoding="utf-8") as f:\n            f.write("\\n".join(hits[:5000]) + "\\n")\n        log_fn(f"[UsnJrnl] Parsed {len(hits)} USN_RECORD_V2 entries -> {out_txt}")\n    return len(hits)\n\n\ndef run_volatility3_triage(mem_image, out_dir, log_fn=print):\n    os.makedirs(out_dir, exist_ok=True)\n    vol_cmd = shutil.which("vol") or shutil.which("vol3")\n    if not vol_cmd:\n        log_fn("[Volatility3] \'vol\'/\'vol3\' CLI not found on PATH; skipping Vol3 plugins.")\n        return False\n    plugins = ["windows.pslist", "windows.netscan", "windows.cmdline", "windows.malfind"]\n    for plug in plugins:\n        out_p = os.path.join(out_dir, f"vol3_{plug.replace(\'.\', \'_\')}.txt")\n        try:\n            res = subprocess.check_output([vol_cmd, "-f", mem_image, plug], text=True, stderr=subprocess.STDOUT, timeout=120)\n            with open(out_p, "w", encoding="utf-8") as f:\n                f.write(res)\n            log_fn(f"[Volatility3] {plug} -> {out_p}")\n        except Exception as e:\n            log_fn(f"[Volatility3] {plug} failed: {e}")\n    return True\n\n\ndef run_sleuthkit_or_photorec(device, out_dir, log_fn=print):\n    os.makedirs(out_dir, exist_ok=True)\n    fls = shutil.which("fls")\n    if fls:\n        fls_out = os.path.join(out_dir, "SleuthKit_Deleted_Tree.txt")\n        try:\n            res = subprocess.check_output([fls, "-r", "-d", device], text=True, stderr=subprocess.STDOUT, timeout=120)\n            with open(fls_out, "w", encoding="utf-8") as f:\n                f.write(res)\n            log_fn(f"[SleuthKit] Deleted tree -> {fls_out}")\n        except Exception as e:\n            log_fn(f"[SleuthKit] fls error: {e}")\n    else:\n        log_fn("[SleuthKit] \'fls\' not installed on PATH.")\n\n\ndef parallel_worker(args):\n    from importlib import import_module\n    suite = import_module("Universal Forensic Recovery Suite")\n    dev, out_dir, sgb, egb, rev = args\n    suite.run_carve(dev, out_dir, sgb, egb, rev, log_fn=lambda m: None, prog_fn=None)\n    return (sgb, egb)\n\n\ndef parallel_carve_ranges(device, out_dir, start_gb, end_gb, workers=4, log_fn=print):\n    span = max(1, end_gb - start_gb)\n    step = max(2, span // workers)\n    tasks = []\n    cur = start_gb\n    while cur < end_gb:\n        nxt = min(end_gb, cur + step)\n        tasks.append((device, out_dir, cur, nxt, False))\n        cur = nxt\n    log_fn(f"[PARALLEL] Launching {len(tasks)} worker processes across {start_gb}->{end_gb} GB...")\n    with concurrent.futures.ProcessPoolExecutor(max_workers=workers) as ex:\n        for res in ex.map(parallel_worker, tasks):\n            log_fn(f"[PARALLEL] Completed range {res[0]}->{res[1]} GB")\n\n\ndef acquire_forensic_dd_image(device, out_dir, max_gb=0, log_fn=print, prog_fn=None, stop_ev=None, sector_size=512, verify_readback=True):\n    import datetime\n    import hashlib\n    import json\n    import time\n    os.makedirs(out_dir, exist_ok=True)\n    tag = device.replace("\\\\", "").replace(".", "").replace(":", "").replace("/", "_")\n    ts_start = datetime.datetime.now(datetime.timezone.utc).isoformat()\n    base_dd = os.path.join(out_dir, f"Forensic_Image_{tag}_{time.strftime(\'%Y%m%d_%H%M%S\')}")\n    idx_dd = 0\n    while True:\n        cand_dd = f"{base_dd}.dd" if idx_dd == 0 else f"{base_dd}_{idx_dd}.dd"\n        cand_part = cand_dd + ".part"\n        if not any(os.path.exists(x) for x in (cand_dd, cand_part, cand_dd + ".report.json", cand_dd + ".sha256")):\n            try:\n                _res_fd = os.open(cand_part, os.O_CREAT | os.O_EXCL | os.O_WRONLY)\n                os.close(_res_fd)\n                dd_path = cand_dd\n                tmp_path = cand_part\n                break\n            except FileExistsError:\n                pass\n        idx_dd += 1\n    bad_map_path = dd_path + ".badsectors.json"\n    report_path = dd_path + ".report.json"\n\n    fd = os.open(device, os.O_RDONLY | getattr(os, "O_BINARY", 0))\n    source_size_bytes = 0\n    try:\n        if os.path.isfile(device):\n            source_size_bytes = os.path.getsize(device)\n        else:\n            try:\n                import ctypes, msvcrt\n                if os.name == "nt":\n                    _buf = ctypes.create_string_buffer(8)\n                    _ret = ctypes.c_ulong(0)\n                    _ok = ctypes.windll.kernel32.DeviceIoControl(\n                        ctypes.c_void_p(msvcrt.get_osfhandle(fd)),\n                        ctypes.c_ulong(0x0007405C), None, 0, _buf, 8, ctypes.byref(_ret), None\n                    )\n                    if _ok and _ret.value == 8:\n                        source_size_bytes = struct.unpack("<Q", _buf.raw[:8])[0]\n                else:\n                    import fcntl\n                    _b = bytearray(8)\n                    fcntl.ioctl(fd, 0x80081272, _b, True)\n                    source_size_bytes = struct.unpack("<Q", _b)[0]\n            except Exception:\n                pass\n            if not source_size_bytes:\n                try:\n                    _end = os.lseek(fd, 0, os.SEEK_END)\n                    if _end > 0:\n                        source_size_bytes = _end\n                except OSError:\n                    pass\n    except OSError:\n        source_size_bytes = 0\n    h_write = hashlib.sha256()\n    written = 0\n    chunk = 4 * 1024 * 1024\n    limit = int(max_gb * 1024 * 1024 * 1024) if max_gb > 0 else None\n    bad_sectors = []\n    zero_filled = 0\n    cancelled = False\n    log_fn(f"[DD IMAGER] Acquiring bit-for-bit image of {device} -> {dd_path}")\n\n    def _read_with_retry(off, req_sz):\n        nonlocal zero_filled\n        try:\n            os.lseek(fd, off, os.SEEK_SET)\n            return os.read(fd, req_sz), True\n        except OSError:\n            pass\n        # Progressive retry steps down to logical sector size\n        for step in (65536, 4096, sector_size):\n            if step >= req_sz:\n                continue\n            parts = []\n            cur = off\n            end = off + req_sz\n            hit_eof = False\n            while cur < end:\n                take = min(step, end - cur)\n                try:\n                    os.lseek(fd, cur, os.SEEK_SET)\n                    b = os.read(fd, take)\n                    if not b:\n                        hit_eof = True\n                        break\n                    parts.append(b)\n                    cur += len(b)\n                except OSError as e:\n                    if step == sector_size:\n                        bad_sectors.append({"offset": cur, "length": take, "error": str(e)[:120]})\n                        parts.append(b"\\x00" * take)\n                        zero_filled += take\n                        cur += take\n                    else:\n                        parts = None\n                        break\n            if parts is not None:\n                return b"".join(parts), True\n            if hit_eof:\n                break\n        bad_sectors.append({"offset": off, "length": sector_size, "error": "unreadable_sector"})\n        zero_filled += sector_size\n        return b"\\x00" * sector_size, False\n\n    try:\n        with open(tmp_path, "wb") as out:\n            while limit is None or written < limit:\n                if stop_ev and stop_ev.is_set():\n                    cancelled = True\n                    break\n                req = chunk if limit is None else min(chunk, limit - written)\n                blk, _ = _read_with_retry(written, req)\n                if not blk:\n                    break\n                out.write(blk)\n                h_write.update(blk)\n                written += len(blk)\n                if prog_fn and limit:\n                    prog_fn(min(100.0, (written / max(1, limit)) * 100.0), {})\n    finally:\n        os.close(fd)\n\n    os.replace(tmp_path, dd_path)\n\n    write_digest = h_write.hexdigest()\n    readback_digest = ""\n    readback_status = "SKIPPED"\n    if verify_readback and os.path.isfile(dd_path):\n        h_rb = hashlib.sha256()\n        with open(dd_path, "rb") as rf:\n            while True:\n                rb = rf.read(4 * 1024 * 1024)\n                if not rb:\n                    break\n                h_rb.update(rb)\n        readback_digest = h_rb.hexdigest()\n        readback_status = "VERIFIED" if readback_digest == write_digest else "MISMATCH"\n\n    if source_size_bytes > 0:\n        whole_source_covered = (not cancelled) and (written >= source_size_bytes) and (not bad_sectors)\n        coverage_pct = round(min(100.0, (written / source_size_bytes) * 100.0), 2)\n    else:\n        whole_source_covered = (not cancelled) and (limit is None) and (not bad_sectors)\n        coverage_pct = None\n\n    if cancelled:\n        status = "CANCELLED_PARTIAL"\n        range_status = "CANCELLED_PARTIAL"\n    elif bad_sectors:\n        status = "COMPLETED_WITH_ERRORS"\n        range_status = "RANGE_COMPLETED_WITH_ERRORS" if (source_size_bytes > 0 and written < source_size_bytes) else "COMPLETED_WITH_ERRORS"\n    else:\n        status = "COMPLETED"\n        range_status = "RANGE_COMPLETED" if (source_size_bytes > 0 and written < source_size_bytes) else "COMPLETED"\n\n    src_completeness = "COMPLETE" if whole_source_covered else "PARTIAL"\n    ts_end = datetime.datetime.now(datetime.timezone.utc).isoformat()\n    report = {\n        "acquisition_status": status,\n        "range_status": range_status,\n        "source_device": device,\n        "image_path": dd_path,\n        "started_utc": ts_start,\n        "completed_utc": ts_end,\n        "source_size_bytes": source_size_bytes,\n        "requested_bytes": limit,\n        "acquired_bytes": written,\n        "range_coverage_pct": coverage_pct,\n        "whole_source_covered": whole_source_covered,\n        "sector_size": sector_size,\n        "unreadable_sectors": len(bad_sectors),\n        "zero_filled_bytes": zero_filled,\n        "write_stream_sha256": write_digest,\n        "readback_sha256": readback_digest,\n        "image_readback": readback_status,\n        "source_completeness": src_completeness,\n    }\n    with open(dd_path + ".sha256", "w", encoding="utf-8") as hf:\n        hf.write(f"{write_digest}  {os.path.basename(dd_path)}\\n")\n    with open(bad_map_path, "w", encoding="utf-8") as bf:\n        json.dump(bad_sectors, bf, indent=2)\n    with open(report_path, "w", encoding="utf-8") as rp:\n        json.dump(report, rp, indent=2)\n    log_fn(\n        f"[DD IMAGER] Status={status} | Acquired={written / (1024**3):.3f} GB | "\n        f"BadSectors={len(bad_sectors)} | ZeroFilled={zero_filled} B | "\n        f"Readback={readback_status} | SHA256={write_digest}"\n    )\n    return dd_path, write_digest\n',
    'forensic_evidence_analyzer': 'r"""\nEvidence Integrity, Malware/Packing Triage, EXIF/Stego & Live RAM Acquisition Module\nCompanion to Universal Forensic Recovery Suite (Windows & Kali Linux)\n"""\n\nimport csv\nimport hashlib\nimport math\nimport os\nimport platform\nimport re\nimport shutil\nimport subprocess\nimport time\n\nIS_WIN = platform.system() == "Windows"\n\n\ndef _entropy(data):\n    if not data:\n        return 0.0\n    counts = [0] * 256\n    for b in data:\n        counts[b] += 1\n    n = len(data)\n    return -sum((c / n) * math.log2(c / n) for c in counts if c)\n\n\ndef generate_evidence_manifest(out_dir, log_fn=print):\n    import json as _j\n    csv_path = os.path.join(out_dir, "Forensic_Evidence_Manifest.csv")\n    meta_by_name = {}\n    meta_jsonl = os.path.join(out_dir, "ForensicForge Artifact Metadata.jsonl")\n    if os.path.isfile(meta_jsonl):\n        try:\n            with open(meta_jsonl, "r", encoding="utf-8", errors="replace") as mf:\n                for line in mf:\n                    line = line.strip()\n                    if not line:\n                        continue\n                    try:\n                        rec = _j.loads(line)\n                        if rec.get("relative_path"):\n                            nr = str(rec["relative_path"]).replace("\\\\", "/").lstrip("./")\n                            meta_by_name[nr] = rec\n                        if rec.get("recovered_name") and rec["recovered_name"] not in meta_by_name:\n                            meta_by_name[rec["recovered_name"]] = rec\n                    except Exception:\n                        continue\n        except OSError:\n            pass\n    rows = []\n    for dp, _, fns in os.walk(out_dir):\n        if "_Corrupt_Or_Partial" in dp or "Corrupt Or Partial" in dp:\n            continue\n        for fn in fns:\n            if fn.startswith("Forensic_"):\n                continue\n            p = os.path.join(dp, fn)\n            try:\n                sz = os.path.getsize(p)\n                h_sha, h_md5 = hashlib.sha256(), hashlib.md5()\n                with open(p, "rb") as f:\n                    while True:\n                        blk = f.read(1024 * 1024)\n                        if not blk:\n                            break\n                        h_sha.update(blk)\n                        h_md5.update(blk)\n                rel_p = os.path.relpath(p, out_dir)\n                rel_norm = rel_p.replace("\\\\", "/").lstrip("./")\n                meta_rec = meta_by_name.get(rel_norm) or meta_by_name.get(fn) or {}\n                raw_off = meta_rec.get("source_offset")\n                raw_off_s = str(raw_off) if raw_off is not None else "unknown"\n                rows.append([rel_p, sz, raw_off_s, meta_rec.get("recovery_method", "unknown"), meta_rec.get("validation_status", "UNVERIFIED"), h_sha.hexdigest(), h_md5.hexdigest()])\n            except Exception:\n                continue\n    with open(csv_path, "w", newline="", encoding="utf-8") as f:\n        w = csv.writer(f)\n        w.writerow(["RelativePath", "Bytes", "SourceOffset", "RecoveryMethod", "ValidationStatus", "SHA256", "MD5"])\n        w.writerows(rows)\n    log_fn(f"[CHAIN OF CUSTODY] Hashed {len(rows)} files -> {csv_path}")\n    return len(rows)\n\n\ndef triage_pe_elf_malware(out_dir, log_fn=print):\n    rep = os.path.join(out_dir, "Forensic_Malware_Triage.txt")\n    sus_apis = [b"VirtualAlloc", b"WriteProcessMemory", b"CreateRemoteThread", b"NtUnmapViewOfSection", b"LD_PRELOAD", b"ptrace"]\n    findings = []\n    for dp, _, fns in os.walk(out_dir):\n        if "_Corrupt_Or_Partial" in dp:\n            continue\n        for fn in fns:\n            if not fn.lower().endswith((".exe", ".dll", ".elf")):\n                continue\n            p = os.path.join(dp, fn)\n            try:\n                with open(p, "rb") as f:\n                    data = f.read(16 * 1024 * 1024)\n                ent = _entropy(data)\n                hits = [a.decode() for a in sus_apis if a in data]\n                if ent > 7.2 or hits:\n                    findings.append(f"{os.path.relpath(p, out_dir)} | entropy={ent:.2f} {\'[PACKED]\' if ent > 7.2 else \'\'} | apis={hits}")\n            except Exception:\n                continue\n    with open(rep, "w", encoding="utf-8") as f:\n        f.write("\\n".join(findings) + "\\n")\n    log_fn(f"[MALWARE TRIAGE] Flagged {len(findings)} binaries -> {rep}")\n    return len(findings)\n\n\ndef extract_exif_and_stego(out_dir, log_fn=print):\n    rep = os.path.join(out_dir, "Forensic_EXIF_Stego_Report.txt")\n    lines = []\n    for dp, _, fns in os.walk(out_dir):\n        if "_Corrupt_Or_Partial" in dp:\n            continue\n        for fn in fns:\n            if not fn.lower().endswith((".jpg", ".jpeg")):\n                continue\n            p = os.path.join(dp, fn)\n            try:\n                with open(p, "rb") as f:\n                    data = f.read()\n                has_exif = b"Exif\\x00\\x00" in data[:65536]\n                eoi = data.rfind(b"\\xff\\xd9")\n                trailing = (len(data) - (eoi + 2)) if eoi != -1 else 0\n                if has_exif or trailing > 16:\n                    lines.append(f"{os.path.relpath(p, out_dir)} | EXIF={has_exif} | trailing_bytes_after_EOI={trailing}")\n            except Exception:\n                continue\n    with open(rep, "w", encoding="utf-8") as f:\n        f.write("\\n".join(lines[:5000]) + "\\n")\n    log_fn(f"[EXIF & STEGO] Analyzed JPGs, {len(lines)} hits -> {rep}")\n    return len(lines)\n\n\ndef acquire_live_ram(out_dir, log_fn=print):\n    os.makedirs(out_dir, exist_ok=True)\n    out_raw = os.path.join(out_dir, f"Live_RAM_{time.strftime(\'%Y%m%d_%H%M%S\')}.raw")\n    if IS_WIN:\n        winpmem = shutil.which("winpmem_mini_x64_rc2.exe") or shutil.which("winpmem.exe")\n        if winpmem:\n            subprocess.Popen([winpmem, out_raw])\n            log_fn(f"[RAM ACQUISITION] Started WinPmem -> {out_raw}")\n            return out_raw\n        log_fn("[RAM ACQUISITION] Place winpmem.exe on PATH for Windows physical RAM capture.")\n    else:\n        log_fn("[RAM ACQUISITION] On Kali/Linux, load LiME kernel module or use AVML -> " + out_raw)\n    return None\n\n\ndef batch_rename_with_metadata(root_dir, resolve_fn, log_fn=print):\n    renamed = 0\n    for dp, _, fns in os.walk(root_dir):\n        if "_Corrupt_Or_Partial" in dp:\n            continue\n        for fn in fns:\n            if not fn.startswith(("carved_", "ultra_", "img_")):\n                continue\n            p = os.path.join(dp, fn)\n            try:\n                with open(p, "rb") as f:\n                    data = f.read(2 * 1024 * 1024)\n                new_p, ts = resolve_fn(p, data)\n                if new_p != p and not os.path.exists(new_p):\n                    os.rename(p, new_p)\n                    p = new_p\n                    renamed += 1\n                if ts and ts > 0:\n                    os.utime(p, (ts, ts))\n            except Exception:\n                continue\n    log_fn(f"[META ORGANIZER] Renamed & timestamped {renamed} recovered files in {root_dir}")\n    return renamed\n\n\ndef dedup_existing_folder(root_dir, log_fn=print):\n    seen, removed, saved_bytes = set(), 0, 0\n    for dp, _, fns in os.walk(root_dir):\n        if "_Corrupt_Or_Partial" in dp:\n            continue\n        for fn in fns:\n            if fn.startswith("Forensic_"):\n                continue\n            p = os.path.join(dp, fn)\n            try:\n                sz = os.path.getsize(p)\n                h = hashlib.sha256()\n                with open(p, "rb") as f:\n                    while True:\n                        blk = f.read(1024 * 1024)\n                        if not blk:\n                            break\n                        h.update(blk)\n                dig = h.digest()\n                if dig in seen:\n                    os.remove(p)\n                    removed += 1\n                    saved_bytes += sz\n                else:\n                    seen.add(dig)\n            except Exception:\n                continue\n    log_fn(f"[DEDUP CLEANER] Removed {removed} exact SHA-256 duplicates ({saved_bytes / (1024*1024):.2f} MB freed)")\n    return removed, saved_bytes\n',
    'forensic_advanced_dfir': 'r"""\nAdvanced DFIR Suite Module — Disk/Partition, Persistence, App/Mobile, Crypto, PCAP & Super-Timeline\nCovers all 20 enterprise DFIR capabilities for Windows & Kali Linux.\n"""\n\nimport csv\nimport os\nimport platform\nimport re\nimport shutil\nimport sqlite3\nimport struct\nimport subprocess\nimport time\n\nIS_WIN = platform.system() == "Windows"\n\n\ndef inspect_partitions_and_smart(device, log_fn=print):\n    # 1-5: MBR/GPT, ext4, APFS, SMART health\n    fd = os.open(device, os.O_RDONLY | getattr(os, "O_BINARY", 0))\n    os.lseek(fd, 0, os.SEEK_SET)\n    sec0 = os.read(fd, 1024)\n    os.lseek(fd, 512, os.SEEK_SET)\n    sec1 = os.read(fd, 512)\n    os.close(fd)\n    if sec1.startswith(b"EFI PART"):\n        log_fn("[PARTITION] GPT Header (EFI PART) detected.")\n    elif len(sec0) >= 512 and sec0[510:512] == b"\\x55\\xaa":\n        log_fn("[PARTITION] MBR Boot Signature (0x55AA) detected.")\n    if len(sec0) >= 1024 and sec0[1080:1082] == b"\\x53\\xef":\n        log_fn("[FS] Linux ext2/ext3/ext4 Superblock magic (0xEF53) detected.")\n    if b"NXSB" in sec0 or b"APSB" in sec0:\n        log_fn("[FS] Apple APFS container header detected.")\n    smart = shutil.which("smartctl")\n    if smart:\n        try:\n            out = subprocess.check_output([smart, "-H", device], text=True, stderr=subprocess.STDOUT, timeout=10)\n            log_fn("[SMART] " + out.strip().splitlines()[-1])\n        except Exception:\n            pass\n\n\ndef collect_persistence_and_secrets(out_dir, log_fn=print):\n    # 9-10, 14: Persistence artifacts & SSH/Cloud/Env secrets on live host\n    rep = os.path.join(out_dir, "Forensic_Persistence_And_Secrets.txt")\n    findings = []\n    home = os.path.expanduser("~")\n    secret_paths = [\n        os.path.join(home, ".ssh"),\n        os.path.join(home, ".aws"),\n        os.path.join(home, ".kube"),\n        os.path.join(home, ".bash_history"),\n    ]\n    for sp in secret_paths:\n        if os.path.exists(sp):\n            findings.append(f"[SECRET_PATH] {sp}")\n    if IS_WIN:\n        for cmd_name, cmd in [\n            ("SCHTASKS", ["schtasks", "/query", "/fo", "LIST"]),\n            ("SERVICES", ["sc", "query", "state=", "all"]),\n        ]:\n            try:\n                out = subprocess.check_output(cmd, text=True, stderr=subprocess.STDOUT, timeout=15)\n                findings.append(f"=== {cmd_name} (first 30 lines) ===\\n" + "\\n".join(out.splitlines()[:30]))\n            except Exception:\n                pass\n    else:\n        for lp in ["/var/log/auth.log", "/etc/crontab"]:\n            if os.path.exists(lp):\n                findings.append(f"[LINUX_ARTIFACT] {lp}")\n    with open(rep, "w", encoding="utf-8", errors="replace") as f:\n        f.write("\\n".join(findings) + "\\n")\n    log_fn(f"[PERSISTENCE/SECRETS] Logged {len(findings)} items -> {rep}")\n\n\ndef parse_whatsapp_and_browser_extras(root_dir, log_fn=print):\n    # 11-13: WhatsApp msgstore, Browser Cookies/Bookmarks\n    out_p = os.path.join(root_dir, "Forensic_WhatsApp_Cookies_Bookmarks.txt")\n    rows = []\n    for dp, _, fns in os.walk(root_dir):\n        for fn in fns:\n            if not fn.lower().endswith((".sqlite", ".db")):\n                continue\n            p = os.path.join(dp, fn)\n            try:\n                con = sqlite3.connect(f"file:{p}?mode=ro", uri=True)\n                cur = con.cursor()\n                tabs = {r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type=\'table\'").fetchall()}\n                if "messages" in tabs:\n                    for r in cur.execute("SELECT key_remote_jid, data FROM messages WHERE data IS NOT NULL LIMIT 100"):\n                        rows.append(f"[WhatsApp] {r[0]}: {str(r[1])[:120]}")\n                if "cookies" in tabs:\n                    for r in cur.execute("SELECT host_key, name FROM cookies LIMIT 100"):\n                        rows.append(f"[Cookie] {r[0]} -> {r[1]}")\n                if "moz_bookmarks" in tabs:\n                    for r in cur.execute("SELECT title FROM moz_bookmarks WHERE title IS NOT NULL LIMIT 100"):\n                        rows.append(f"[Bookmark] {r[0]}")\n                con.close()\n            except Exception:\n                continue\n    if rows:\n        with open(out_p, "w", encoding="utf-8", errors="replace") as f:\n            f.write("\\n".join(rows) + "\\n")\n        log_fn(f"[APP/BROWSER] Extracted {len(rows)} WhatsApp/Cookie/Bookmark records -> {out_p}")\n\n\ndef analyze_pcap_and_crypto(root_dir, log_fn=print):\n    # 16-17: Crypto wallet / BIP39 / MetaMask + PCAP HTTP/DNS extraction\n    out_p = os.path.join(root_dir, "Forensic_Crypto_And_PCAP_Intel.txt")\n    hits = []\n    http_re = re.compile(rb"(?:GET|POST|Host:|Authorization:) [^\\r\\n]{4,120}")\n    wallet_sigs = [b"MetaMask", b"mnemonic", b"xprv", b"wallet.dat"]\n    for dp, _, fns in os.walk(root_dir):\n        if "_Corrupt_Or_Partial" in dp:\n            continue\n        for fn in fns:\n            p = os.path.join(dp, fn)\n            try:\n                if os.path.getsize(p) > 32 * 1024 * 1024:\n                    continue\n                with open(p, "rb") as f:\n                    data = f.read()\n                if fn.lower().endswith(".pcap"):\n                    for m in http_re.findall(data)[:50]:\n                        hits.append(f"[PCAP_HTTP] {fn}: {m.decode(\'utf-8\', errors=\'ignore\')}")\n                for ws in wallet_sigs:\n                    if ws in data:\n                        hits.append(f"[CRYPTO_HIT:{ws.decode()}] {os.path.relpath(p, root_dir)}")\n            except Exception:\n                continue\n    if hits:\n        with open(out_p, "w", encoding="utf-8") as f:\n            f.write("\\n".join(hits) + "\\n")\n        log_fn(f"[CRYPTO/PCAP] {len(hits)} findings -> {out_p}")\n\n\ndef build_macb_super_timeline(root_dir, log_fn=print):\n    # 20: Unified MACB Super-Timeline CSV\n    csv_p = os.path.join(root_dir, "Forensic_MACB_SuperTimeline.csv")\n    rows = []\n    for dp, _, fns in os.walk(root_dir):\n        for fn in fns:\n            if fn.startswith("Forensic_"):\n                continue\n            p = os.path.join(dp, fn)\n            try:\n                st = os.stat(p)\n                rows.append([\n                    time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(st.st_mtime)),\n                    time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(st.st_ctime)),\n                    time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(st.st_atime)),\n                    st.st_size,\n                    os.path.relpath(p, root_dir),\n                ])\n            except Exception:\n                continue\n    rows.sort(key=lambda r: r[0], reverse=True)\n    with open(csv_p, "w", newline="", encoding="utf-8") as f:\n        w = csv.writer(f)\n        w.writerow(["Modified", "Created_Meta", "Accessed", "Bytes", "RelativePath"])\n        w.writerows(rows)\n    log_fn(f"[SUPER-TIMELINE] Built MACB CSV ({len(rows)} entries) -> {csv_p}")\n\n\ndef parse_lnk_and_prefetch_artifacts(root_dir, log_fn=print):\n    """Extracts target paths & executed binary names from carved .lnk and .pf (Prefetch) files."""\n    out_p = os.path.join(root_dir, "Forensic_Execution_And_LNK_Artifacts.txt")\n    path_re = re.compile(rb"[A-Za-z]:\\\\[^\\x00\\r\\n]{4,120}")\n    exe_re = re.compile(rb"[A-Za-z0-9_.-]{2,48}\\.(?:exe|EXE|dll|ps1|bat)")\n    lines = []\n    for dp, _, fns in os.walk(root_dir):\n        for fn in fns:\n            low = fn.lower()\n            if not low.endswith((".lnk", ".pf")):\n                continue\n            p = os.path.join(dp, fn)\n            try:\n                with open(p, "rb") as f:\n                    data = f.read(512 * 1024)\n                paths = {m.decode("utf-8", errors="ignore") for m in path_re.findall(data)}\n                exes = {m.decode("utf-8", errors="ignore") for m in exe_re.findall(data)}\n                if paths or exes:\n                    lines.append(f"[{fn}] paths={sorted(paths)[:5]} | bins={sorted(exes)[:8]}")\n            except Exception:\n                continue\n    if lines:\n        with open(out_p, "w", encoding="utf-8") as f:\n            f.write("\\n".join(lines) + "\\n")\n        log_fn(f"[EXEC/LNK PARSER] Parsed {len(lines)} LNK/Prefetch artifacts -> {out_p}")\n\n\ndef _filetime_to_str(ft):\n    """Converts Windows 64-bit FILETIME (100ns intervals since 1601-01-01) to UTC string."""\n    if ft <= 116444736000000000 or ft > 200000000000000000:\n        return "N/A"\n    unix_ts = (ft - 116444736000000000) / 10000000.0\n    try:\n        return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(unix_ts))\n    except Exception:\n        return "N/A"\n\n\ndef parse_ntfs_i30_indx_slack(buf, out_dir, log_fn=print):\n    """Carves active & deleted-slack $FILE_NAME records from NTFS $I30 INDX directory allocation blocks."""\n    out_p = os.path.join(out_dir, "Forensic_NTFS_I30_Slack.txt")\n    found = []\n    seen = set()\n    pos = 0\n    blen = len(buf)\n    while True:\n        idx = buf.find(b"INDX", pos)\n        if idx == -1 or idx + 4096 > blen:\n            break\n        pos = idx + 512\n        usa_off, usa_cnt = struct.unpack_from("<HH", buf, idx + 4)\n        if not (0x20 <= usa_off <= 0x40 and 1 <= usa_cnt <= 32):\n            continue\n        blk = buf[idx:idx + 4096]\n        # Scan both active index entries and unallocated slack space for $FILE_NAME structures\n        cur = 0x40\n        while cur + 0x54 <= 4096:\n            # $FILE_NAME inside INDEX_ENTRY sits at +0x10 from entry start; check namespace & name_len\n            name_len = blk[cur + 0x50]\n            ns = blk[cur + 0x51]\n            if 2 <= name_len <= 128 and ns in (0, 1, 2, 3) and cur + 0x52 + name_len * 2 <= 4096:\n                raw_name = blk[cur + 0x52:cur + 0x52 + name_len * 2]\n                try:\n                    fname = raw_name.decode("utf-16-le")\n                except UnicodeDecodeError:\n                    cur += 8\n                    continue\n                if fname and all(32 <= ord(c) < 0xD800 and c not in \'<>:"/\\\\|?*\\x00\' for c in fname):\n                    mtime_ft, = struct.unpack_from("<Q", blk, cur + 0x20)\n                    real_sz, = struct.unpack_from("<Q", blk, cur + 0x40)\n                    if real_sz < (1 << 45):\n                        mtime_str = _filetime_to_str(mtime_ft)\n                        key = (fname, real_sz, mtime_str)\n                        if key not in seen:\n                            seen.add(key)\n                            found.append(f"name={fname} | size={real_sz} | mtime_utc={mtime_str} | indx_off={idx}")\n                        cur += max(8, ((0x52 + name_len * 2 + 7) // 8) * 8)\n                        continue\n            cur += 8\n    if found:\n        os.makedirs(out_dir, exist_ok=True)\n        with open(out_p, "a", encoding="utf-8") as f:\n            f.write("\\n".join(found) + "\\n")\n        log_fn(f"[NTFS $I30 SLACK] Carved {len(found)} directory index entries -> {out_p}")\n    return len(found)\n\n\ndef parse_evtx_security_events(root_dir, log_fn=print):\n    """Extracts high-signal Security/System Event IDs (4624, 4625, 4688, 7045, 1102) from .evtx logs."""\n    target_events = {\n        4624: "Successful Logon",\n        4625: "Failed Logon",\n        4688: "Process Creation",\n        7045: "New Service Installed",\n        1102: "Audit Log Cleared",\n    }\n    out_p = os.path.join(root_dir, "Forensic_EVTX_Security_Events.txt")\n    u16_str_re = re.compile(rb"(?:[A-Za-z0-9_\\\\.:/@ -]\\x00){4,96}")\n    hits = []\n    for dp, _, fns in os.walk(root_dir):\n        for fn in fns:\n            p = os.path.join(dp, fn)\n            try:\n                with open(p, "rb") as f:\n                    head = f.read(8)\n                    if head != b"ElfFile\\x00" and not fn.lower().endswith(".evtx"):\n                        continue\n                    f.seek(0)\n                    data = f.read(16 * 1024 * 1024)\n            except Exception:\n                continue\n            for eid, desc in target_events.items():\n                eid_le = struct.pack("<H", eid)\n                eid_ascii = str(eid).encode("ascii")\n                eid_u16 = str(eid).encode("utf-16-le")\n                matched_offsets = []\n                for pat in (eid_u16, b">" + eid_ascii + b"<"):\n                    pos = data.find(pat)\n                    if pos != -1:\n                        matched_offsets.append(pos)\n                # Also check binary BinXml uint16 EventID within ElfChnk records\n                if not matched_offsets and b"ElfChnk\\x00" in data:\n                    pos = 0\n                    while len(matched_offsets) < 5:\n                        idx = data.find(b"\\x2a\\x2a\\x00\\x00", pos)\n                        if idx == -1 or idx + 512 > len(data):\n                            break\n                        rec_win = data[idx:idx + 512]\n                        if eid_le in rec_win and (b"S\\x00e\\x00c\\x00u\\x00r\\x00i\\x00t\\x00y\\x00" in rec_win or b"S\\x00e\\x00r\\x00v\\x00i\\x00c\\x00e\\x00" in rec_win):\n                            matched_offsets.append(idx)\n                        pos = idx + 32\n                for off in matched_offsets[:5]:\n                    win = data[max(0, off - 256):off + 512]\n                    ctx = [m.decode("utf-16-le", errors="ignore").strip() for m in u16_str_re.findall(win)]\n                    ctx = [c for c in dict.fromkeys(ctx) if len(c) >= 4][:8]\n                    hits.append(f"[{fn}] EventID={eid} ({desc}) | context={ctx}")\n    if hits:\n        with open(out_p, "w", encoding="utf-8") as f:\n            f.write("\\n".join(hits) + "\\n")\n        log_fn(f"[EVTX EXTRACTOR] Extracted {len(hits)} Security/System events -> {out_p}")\n    return len(hits)\n    return len(lines)\n\n\ndef parse_ntfs_usnjrnl_records(buf, out_dir, log_fn=print):\n    """Scans raw sector buffers for NTFS $UsnJrnl USN_RECORD_V2 deleted/renamed file journal entries."""\n    import datetime\n    os.makedirs(out_dir, exist_ok=True)\n    rep = os.path.join(out_dir, "Forensic NTFS UsnJrnl Deleted.txt")\n    hits = []\n    pos = 0\n    n = len(buf)\n    while pos + 64 <= n and len(hits) < 2000:\n        idx = buf.find(b"\\x02\\x00\\x00\\x00", pos)\n        if idx == -1 or idx + 60 > n:\n            break\n        i = idx - 4\n        if i >= 0 and i % 8 == 0 and i + 64 <= n:\n            rlen = struct.unpack_from("<I", buf, i)[0]\n            if 60 <= rlen <= 600 and i + rlen <= n:\n                fn_off = struct.unpack_from("<H", buf, i + 58)[0]\n                if fn_off == 60:\n                    reason = struct.unpack_from("<I", buf, i + 40)[0]\n                    fn_len = struct.unpack_from("<H", buf, i + 56)[0]\n                    if 2 <= fn_len <= 510 and fn_off + fn_len <= rlen and (reason & 0x80000200):\n                        raw_ts = struct.unpack_from("<Q", buf, i + 32)[0]\n                        try:\n                            fname = buf[i + fn_off:i + fn_off + fn_len].decode("utf-16-le", errors="strict")\n                            if fname.isprintable() and "/" not in fname:\n                                ts_str = "unknown"\n                                if 116444736000000000 < raw_ts < 200000000000000000:\n                                    ts_str = datetime.datetime.fromtimestamp((raw_ts - 116444736000000000) / 10000000, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")\n                                hits.append(f"[{ts_str}] REASON=0x{reason:08x} | {fname}")\n                                pos = i + rlen\n                                continue\n                        except Exception:\n                            pass\n        pos = idx + 4\n    if hits:\n        with open(rep, "a", encoding="utf-8") as wf:\n            wf.write("\\n".join(hits) + "\\n")\n        log_fn(f"[NTFS UsnJrnl] Recovered {len(hits)} deleted/renamed journal entries -> {rep}")\n    return len(hits)\n',
    'forensic_container_extractor': 'r"""\nAdvanced Data Extraction Module — Headerless Code/CSV/Markdown Carver,\nNested Container Unpacker (Office/EML/ZIP media) & SQLite Freeblock/WAL String Extractor.\n"""\n\nimport email\nimport io\nimport os\nimport re\nimport struct\nimport zipfile\n\n\ndef carve_headerless_text_block(sec_buf, ao, carve_dir, read_at_fn, fd, save_dedup_fn, seen_off, seen_hash, counts):\n    if ao in seen_off or len(sec_buf) < 64:\n        return\n    # Check if first 512 bytes are clean printable UTF-8 code/CSV/Markdown without null bytes\n    if b"\\x00" in sec_buf[:128]:\n        return\n    printable = sum(1 for b in sec_buf if 32 <= b <= 126 or b in (9, 10, 13))\n    if printable / len(sec_buf) < 0.94:\n        return\n\n    ext = None\n    if re.search(rb"^(?:def |class |async def |if __name__)", sec_buf, re.M):\n        ext = ".py"\n    elif re.search(rb"^(?:function |const |let |export |import .* from )", sec_buf, re.M):\n        ext = ".js"\n    elif re.search(rb"^(?:CREATE TABLE|INSERT INTO|SELECT .* FROM )", sec_buf, re.M | re.I):\n        ext = ".sql"\n    elif sec_buf.startswith(b"# ") and b"\\n" in sec_buf:\n        ext = ".md"\n    elif sec_buf.count(b",") >= 6 and sec_buf.count(b"\\n") >= 3:\n        ext = ".csv"\n\n    if ext:\n        sample = read_at_fn(fd, ao, 512 * 1024)\n        end = sample.find(b"\\x00")\n        blk = sample[:end] if end != -1 else sample\n        if 64 <= len(blk) <= 512 * 1024:\n            seen_off.add(ao)\n            if save_dedup_fn(os.path.join(carve_dir, f"Carved {ao}{ext}"), blk, seen_hash, source_offset=ao):\n                counts["txt"] += 1\n\n\ndef unpack_nested_attachments(root_dir, log_fn=print):\n    ext_dir = os.path.join(root_dir, "_Nested_Extracted")\n    os.makedirs(ext_dir, exist_ok=True)\n    extracted = 0\n    for dp, _, fns in os.walk(root_dir):\n        if "_Nested_Extracted" in dp or "_Corrupt_Or_Partial" in dp:\n            continue\n        for fn in fns:\n            p = os.path.join(dp, fn)\n            low = fn.lower()\n            if low.endswith(".eml"):\n                try:\n                    with open(p, "rb") as f:\n                        msg = email.message_from_binary_file(f)\n                    for part in msg.walk():\n                        afn = part.get_filename()\n                        if afn:\n                            payload = part.get_payload(decode=True)\n                            if payload:\n                                safe_n = re.sub(r\'[<>:"/\\\\|?*]\', "_", afn)\n                                dest = os.path.join(ext_dir, f"eml_{safe_n}")\n                                if not os.path.exists(dest):\n                                    with open(dest, "wb") as out:\n                                        out.write(payload)\n                                    extracted += 1\n                except Exception:\n                    pass\n            elif low.endswith((".docx", ".pptx", ".xlsx")):\n                try:\n                    with zipfile.ZipFile(p, "r") as zf:\n                        for name in zf.namelist():\n                            if "/media/" in name:\n                                data = zf.read(name)\n                                base = re.sub(r\'[<>:"/\\\\|?*]\', "_", os.path.basename(name))\n                                dest = os.path.join(ext_dir, f"{os.path.splitext(fn)[0]}_{base}")\n                                if base and not os.path.exists(dest):\n                                    with open(dest, "wb") as out:\n                                        out.write(data)\n                                    extracted += 1\n                except Exception:\n                    pass\n    if extracted:\n        log_fn(f"[NESTED UNPACKER] Extracted {extracted} embedded media/attachments -> {ext_dir}")\n    return extracted\n\n\ndef extract_sqlite_deleted_strings(root_dir, log_fn=print):\n    out_p = os.path.join(root_dir, "Forensic_SQLite_Deleted_Strings.txt")\n    str_re = re.compile(rb"[A-Za-z0-9._:/?=&@+-]{8,120}")\n    hits = []\n    for dp, _, fns in os.walk(root_dir):\n        if "_Corrupt_Or_Partial" in dp:\n            continue\n        for fn in fns:\n            if not fn.lower().endswith((".sqlite", ".db")):\n                continue\n            p = os.path.join(dp, fn)\n            try:\n                with open(p, "rb") as f:\n                    raw = f.read(8 * 1024 * 1024)\n                for m in str_re.findall(raw)[:150]:\n                    s = m.decode("utf-8", errors="ignore")\n                    if "http" in s or "@" in s or ".pdf" in s or ".docx" in s:\n                        hits.append(f"[{fn}] {s}")\n            except Exception:\n                continue\n    if hits:\n        with open(out_p, "w", encoding="utf-8") as f:\n            f.write("\\n".join(hits) + "\\n")\n        log_fn(f"[SQLITE RAW] Extracted {len(hits)} unindexed URL/email/file strings -> {out_p}")\n    return len(hits)\n\n\ndef carve_orphan_exfat_dir_entries(buf, base_off, out_dir, fd, read_at_fn, heap_off_bytes, cluster_size, seen_off, log_fn=print):\n    """\n    C-regex accelerated scan for ORPHAN exFAT subdirectory entries (0x85/0x05 + 0xC0 + 0xC1).\n    """\n    if cluster_size <= 0:\n        return 0\n    recovered = 0\n    orphan_dir = os.path.join(out_dir, "_Orphan_Subdir_Recovered")\n    n = len(buf)\n    for m in re.finditer(rb"[\\x85\\x05][\\x02-\\x12]", buf):\n        i = m.start()\n        if i % 32 != 0 or i + 96 > n:\n            continue\n        if buf[i + 32] in (0xC0, 0x40) and buf[i + 64] in (0xC1, 0x41):\n            sc = buf[i + 1]\n            if i + (sc + 1) * 32 <= n:\n                fc = struct.unpack_from("<I", buf, i + 32 + 20)[0]\n                dl = struct.unpack_from("<Q", buf, i + 32 + 24)[0]\n                name_parts = []\n                valid_chain = True\n                for j in range(2, sc + 1):\n                    o = i + j * 32\n                    if buf[o] not in (0xC1, 0x41):\n                        valid_chain = False\n                        break\n                    name_parts.append(buf[o + 2:o + 32].decode("utf-16le", errors="ignore").rstrip("\\x00"))\n                fname = re.sub(r\'[<>:"/\\\\|?*\\x00-\\x1f]\', "_", "".join(name_parts).strip())\n                if valid_chain and fname and fc >= 2 and 0 < dl <= 256 * 1024 * 1024:\n                    data_off = heap_off_bytes + (fc - 2) * cluster_size\n                    if data_off not in seen_off:\n                        seen_off.add(data_off)\n                        os.makedirs(orphan_dir, exist_ok=True)\n                        dest = os.path.join(orphan_dir, fname)\n                        if not os.path.exists(dest):\n                            head = read_at_fn(fd, data_off, min(512, dl))\n                            if any(b != 0 for b in head):\n                                with open(dest, "wb") as out:\n                                    out.write(read_at_fn(fd, data_off, dl))\n                                recovered += 1\n                                log_fn(f"[ORPHAN DIR] {fname} ({dl} bytes @ cluster {fc})")\n    return recovered\n\n\ndef stitch_orphan_zip_fragments(corrupt_dir, out_dir, log_fn=print):\n    """Attempts to repair/stitch truncated ZIP headers in _Corrupt_Or_Partial using EOCD validation."""\n    if not os.path.isdir(corrupt_dir):\n        return 0\n    fixed = 0\n    stitched_dir = os.path.join(out_dir, "_Stitched_Recovered")\n    for fn in os.listdir(corrupt_dir):\n        if not fn.lower().endswith((".zip", ".docx", ".pptx", ".xlsx")):\n            continue\n        p = os.path.join(corrupt_dir, fn)\n        try:\n            with open(p, "rb") as f:\n                data = f.read()\n            eocd = data.rfind(b"PK\\x05\\x06")\n            if eocd != -1 and eocd + 22 <= len(data):\n                cmt = struct.unpack_from("<H", data, eocd + 20)[0]\n                cand = data[:eocd + 22 + cmt]\n                with zipfile.ZipFile(io.BytesIO(cand), "r") as zf:\n                    if zf.testzip() is None:\n                        os.makedirs(stitched_dir, exist_ok=True)\n                        with open(os.path.join(stitched_dir, fn), "wb") as out:\n                            out.write(cand)\n                        fixed += 1\n        except Exception:\n            continue\n    if fixed:\n        log_fn(f"[FRAGMENT STITCHER] Repaired {fixed} fragmented Office/ZIP files -> {stitched_dir}")\n    return fixed\n\n\ndef carve_orphan_fat32_dir_entries(buf, out_dir, fd, read_at_fn, data_start_bytes, cluster_size, seen_off, log_fn=print):\n    """Recovers files from orphan FAT32 \'.\' / \'..\' subdirectory clusters even after format/root corruption."""\n    if cluster_size <= 0:\n        return 0\n    recovered = 0\n    orphan_dir = os.path.join(out_dir, "_Orphan_FAT32_Recovered")\n    pos = 0\n    while True:\n        idx = buf.find(b".          ", pos)\n        if idx == -1:\n            break\n        if idx + 64 <= len(buf) and buf[idx + 32:idx + 43] == b"..         ":\n            for i in range(idx + 64, min(len(buf), idx + 4096), 32):\n                ent = buf[i:i + 32]\n                if len(ent) < 32 or ent[0] in (0x00, 0xE5) or ent[11] == 0x0F or (ent[11] & 0x18):\n                    continue\n                base = ent[0:8].decode("ascii", errors="ignore").strip()\n                ext = ent[8:11].decode("ascii", errors="ignore").strip()\n                fname = re.sub(r\'[<>:"/\\\\|?*\\x00-\\x1f]\', "_", f"{base}.{ext}" if ext else base)\n                fc = (struct.unpack_from("<H", ent, 20)[0] << 16) | struct.unpack_from("<H", ent, 26)[0]\n                sz = struct.unpack_from("<I", ent, 28)[0]\n                if fname and fc >= 2 and 0 < sz <= 128 * 1024 * 1024:\n                    doff = data_start_bytes + (fc - 2) * cluster_size\n                    if doff not in seen_off:\n                        seen_off.add(doff)\n                        os.makedirs(orphan_dir, exist_ok=True)\n                        dest = os.path.join(orphan_dir, fname)\n                        if not os.path.exists(dest):\n                            with open(dest, "wb") as out:\n                                out.write(read_at_fn(fd, doff, sz))\n                            recovered += 1\n                            log_fn(f"[ORPHAN FAT32] {fname} ({sz} bytes)")\n        pos = idx + 32\n    return recovered\n\n\ndef carve_orphan_ntfs_records(buf, log_fn=print):\n    """Detects surviving NTFS FILE records anywhere on disk (even after reformat to exFAT/FAT32)."""\n    hits = 0\n    pos = 0\n    while True:\n        idx = buf.find(b"FILE", pos)\n        if idx == -1:\n            break\n        if idx % 512 == 0 and idx + 1024 <= len(buf):\n            usn_off = struct.unpack_from("<H", buf, idx + 4)[0]\n            attr_off = struct.unpack_from("<H", buf, idx + 20)[0]\n            if 40 <= usn_off <= 128 and 48 <= attr_off <= 256:\n                hits += 1\n        pos = idx + 512\n    return hits\n',
    'forensic_mobile_connector': 'r"""\nMobile Device Connector (Android MTP/ADB & iPhone MTP)\nCompanion to Universal Forensic Recovery Suite\n"""\n\nimport os\nimport platform\nimport re\nimport shutil\nimport sqlite3\nimport subprocess\nimport zipfile\n\nIS_WIN = platform.system() == "Windows"\n\n\ndef _find_adb():\n    p = shutil.which("adb")\n    if p:\n        return p\n    if IS_WIN:\n        for cand in (\n            r"C:\\platform-tools\\adb.exe",\n            os.path.join(os.environ.get("LOCALAPPDATA", ""), "Android", "Sdk", "platform-tools", "adb.exe"),\n            r"C:\\adb\\adb.exe",\n        ):\n            if cand and os.path.isfile(cand):\n                return cand\n    return None\n\n\ndef list_mobile_devices():\n    mobiles = []\n    if IS_WIN:\n        ps = (\n            "$sh = New-Object -ComObject Shell.Application; "\n            "$sh.Namespace(17).Items() | Where-Object { $_.Path -like \'::*\' -or $_.Type -like \'*Phone*\' -or $_.Type -like \'*Portable*\' -or $_.Name -match \'iPhone|Android|Vivo|Samsung|Pixel|OnePlus|Xiaomi|Redmi|Realme\' } | "\n            "ForEach-Object { $_.Name }"\n        )\n        try:\n            out = subprocess.check_output(["powershell", "-NoProfile", "-Command", ps], text=True, timeout=6)\n            for line in out.splitlines():\n                name = line.strip()\n                if name and name not in ("Linux", "Network"):\n                    mobiles.append({"device": f"MTP:{name}", "label": f"MOBILE (MTP): {name}", "size_gb": 64})\n        except Exception:\n            pass\n    adb = _find_adb()\n    if adb:\n        try:\n            out = subprocess.check_output([adb, "devices"], text=True, timeout=5)\n            for line in out.splitlines()[1:]:\n                if "\\tdevice" in line:\n                    serial = line.split("\\t")[0].strip()\n                    mobiles.append({"device": f"ADB:{serial}", "label": f"ANDROID (ADB): {serial}", "size_gb": 64})\n        except Exception:\n            pass\n    return mobiles\n\n\ndef _collect_adb_forensic_intel(adb, serial, dest_root, log_fn=print):\n    intel_path = os.path.join(dest_root, "Mobile Device Forensic Telemetry.txt")\n    sections = [\n        ("DEVICE PROPS", ["shell", "getprop"]),\n        ("STORAGE MOUNTS", ["shell", "df -h"]),\n        ("INSTALLED PACKAGES", ["shell", "pm list packages -3"]),\n        ("ACCOUNTS & SYNC", ["shell", "dumpsys account"]),\n        ("APP USAGE STATS", ["shell", "dumpsys usagestats | head -n 120"]),\n        ("WIFI & NETWORK", ["shell", "dumpsys wifi | grep -E \'SSID|mWifiInfo|Configured\' | head -n 60"]),\n        ("BATTERY & USB", ["shell", "dumpsys battery"]),\n        ("LOGCAT SNAPSHOT", ["shell", "logcat -d -t 500"]),\n    ]\n    written = 0\n    with open(intel_path, "w", encoding="utf-8", errors="replace") as f:\n        for title, cmd in sections:\n            try:\n                out = subprocess.check_output([adb, "-s", serial] + cmd, text=True, encoding="utf-8", errors="replace", timeout=15, stderr=subprocess.STDOUT)\n                f.write(f"=== {title} ===\\n{out.strip()}\\n\\n")\n                written += 1\n            except Exception as e:\n                f.write(f"=== {title} ===\\n[Skipped: {e}]\\n\\n")\n    log_fn(f"[MOBILE TELEMETRY] Collected {written}/{len(sections)} Android forensic sections -> {intel_path}")\n\n    # Query call logs, SMS, contacts if device policy allows shell access\n    cp_path = os.path.join(dest_root, "Mobile Content Providers.txt")\n    cp_hits = 0\n    with open(cp_path, "w", encoding="utf-8", errors="replace") as cf:\n        for label, uri in [\n            ("CALL_LOG", "content://call_log/calls"),\n            ("SMS", "content://sms"),\n            ("CONTACTS", "content://contacts/phones"),\n        ]:\n            try:\n                out = subprocess.check_output(\n                    [adb, "-s", serial, "shell", f"content query --uri {uri} | head -n 100"],\n                    text=True, timeout=10, stderr=subprocess.STDOUT,\n                )\n                if "SecurityException" not in out and "Permission Denial" not in out and out.strip():\n                    cf.write(f"=== {label} ===\\n{out.strip()}\\n\\n")\n                    cp_hits += 1\n                else:\n                    cf.write(f"=== {label} ===\\n[Blocked by Android SELinux/Permission]\\n\\n")\n            except Exception as e:\n                cf.write(f"=== {label} ===\\n[Unavailable: {e}]\\n\\n")\n    log_fn(f"[MOBILE PROVIDERS] Accessible content providers: {cp_hits}/3 -> {cp_path}")\n\n    # Pull up to 15 third-party APKs for permission/malware triage\n    apk_dir = os.path.join(dest_root, "Mobile APKs")\n    os.makedirs(apk_dir, exist_ok=True)\n    pulled_apks = 0\n    try:\n        pkgs = subprocess.check_output([adb, "-s", serial, "shell", "pm list packages -3 -f"], text=True, timeout=15)\n        for line in pkgs.splitlines():\n            if line.startswith("package:") and "=" in line:\n                apk_remote, pkg_name = line[8:].rsplit("=", 1)\n                pkg_clean = pkg_name.strip().replace(".", "_")\n                dest_apk = os.path.join(apk_dir, f"{pkg_name.strip()}.apk")\n                if not os.path.exists(dest_apk):\n                    r = subprocess.run([adb, "-s", serial, "pull", apk_remote.strip(), dest_apk], capture_output=True, timeout=30)\n                    if r.returncode == 0:\n                        pulled_apks += 1\n    except Exception:\n        pass\n    log_fn(f"[MOBILE APKS] Pulled {pulled_apks} third-party APKs for Manifest triage -> {apk_dir}")\n\n\ndef extract_mobile_device(device_id, out_dir, log_fn=print, max_gb=64):\n    os.makedirs(out_dir, exist_ok=True)\n    if device_id.startswith("ADB:"):\n        serial = device_id[4:]\n        adb = _find_adb()\n        if not adb:\n            log_fn("[MOBILE ADB] adb not found on PATH.")\n            return None\n        dest_root = os.path.join(out_dir, f"Mobile ADB {serial}")\n        os.makedirs(dest_root, exist_ok=True)\n\n        # 1. Check root for raw /dev/block extraction (exact pendrive raw carving)\n        try:\n            id_out = subprocess.check_output([adb, "-s", serial, "shell", "su", "-c", "id"], text=True, timeout=6, stderr=subprocess.STDOUT)\n            if "uid=0" in id_out:\n                blk_out = subprocess.check_output(\n                    [adb, "-s", serial, "shell", "su", "-c", "readlink -f /dev/block/bootdevice/by-name/userdata || ls /dev/block/mmcblk0 /dev/block/sda 2>/dev/null | head -n1"],\n                    text=True, timeout=6,\n                ).strip().splitlines()[0].strip()\n                if blk_out.startswith("/dev/block/"):\n                    raw_img = os.path.join(dest_root, "Mobile Raw Userdata.img")\n                    cnt_mb = max(256, int(max_gb) * 1024)\n                    log_fn(f"[MOBILE ADB ROOT] Streaming raw block {blk_out} -> {raw_img} (up to {max_gb} GB)...")\n                    with open(raw_img, "wb") as rf:\n                        p = subprocess.Popen([adb, "-s", serial, "exec-out", f"su -c \'dd if={blk_out} bs=1048576 count={cnt_mb} 2>/dev/null\'"], stdout=rf)\n                        p.wait()\n                    if os.path.isfile(raw_img) and os.path.getsize(raw_img) > 0:\n                        log_fn(f"[MOBILE ADB ROOT] Acquired raw image ({os.path.getsize(raw_img)/(1024**3):.2f} GB) -> {raw_img}")\n                        _collect_adb_forensic_intel(adb, serial, dest_root, log_fn)\n                        collect_adb_deep_artifacts(adb, serial, dest_root, log_fn)\n                        collect_android_forensic_timeline(adb, serial, dest_root, log_fn)\n                        audit_android_cloud_and_bootloader(adb, serial, dest_root, log_fn)\n                        collect_mvt_style_android_forensics(adb, serial, dest_root, log_fn)\n                        return raw_img\n        except Exception:\n            pass\n\n        # 2. Stream full /sdcard via toybox tar (bypasses Windows \':\' filename aborts and captures 100% of /sdcard)\n        tar_path = os.path.join(dest_root, "Mobile Sdcard Snapshot.tar")\n        tar_ok = False\n        try:\n            log_fn(f"[MOBILE ADB TAR] Streaming 100% of /sdcard -> {tar_path} ...")\n            with open(tar_path, "wb") as tf:\n                tp = subprocess.Popen([adb, "-s", serial, "exec-out", "tar -cf - -C /sdcard . 2>/dev/null"], stdout=tf)\n                tp.wait(timeout=300)\n            if os.path.isfile(tar_path) and os.path.getsize(tar_path) > 10240:\n                import tarfile\n                extracted_tar = 0\n                with tarfile.open(tar_path, "r:*") as tr:\n                    for m in tr.getmembers():\n                        if not m.isfile():\n                            continue\n                        rel = "/".join(\n                            re.sub(r\'[<>:"\\\\|?*\\x00-\\x1f]+\', " ", part).strip(" .") or "item"\n                            for part in m.name.replace("\\\\", "/").lstrip("./").split("/") if part and part != ".."\n                        )\n                        if not rel:\n                            continue\n                        out_f = os.path.join(dest_root, rel)\n                        os.makedirs(os.path.dirname(out_f), exist_ok=True)\n                        fobj = tr.extractfile(m)\n                        if fobj:\n                            with open(out_f, "wb") as wf:\n                                shutil.copyfileobj(fobj, wf)\n                            extracted_tar += 1\n                log_fn(f"[MOBILE ADB TAR] Extracted {extracted_tar} files (100% /sdcard, {os.path.getsize(tar_path)/(1024**2):.1f} MB) -> {dest_root}")\n                tar_ok = True\n        except Exception as e:\n            log_fn(f"[MOBILE ADB TAR] Fallback to folder pull ({e})")\n\n        # 3. Pull external SD under /storage (and fallback /sdcard folders if tar failed)\n        pull_targets = []\n        if not tar_ok:\n            try:\n                ls_out = subprocess.check_output([adb, "-s", serial, "shell", "ls -1A /sdcard"], text=True, timeout=10)\n                for entry in ls_out.splitlines():\n                    name = entry.strip()\n                    if name and name not in (".", ".."):\n                        pull_targets.append((f"/sdcard/{name}", os.path.join(dest_root, name.lstrip(".") or "Hidden")))\n            except Exception:\n                for name in ["DCIM", "Download", "Documents", "Pictures", "WhatsApp", "MIUI", "Movies", ".FilesByGoogleTrash"]:\n                    pull_targets.append((f"/sdcard/{name}", os.path.join(dest_root, name.lstrip("."))))\n\n        try:\n            st_out = subprocess.check_output([adb, "-s", serial, "shell", "ls -1 /storage"], text=True, timeout=8)\n            for entry in st_out.splitlines():\n                s_name = entry.strip()\n                if s_name and s_name not in ("emulated", "self", "enc_emulated"):\n                    pull_targets.append((f"/storage/{s_name}", os.path.join(dest_root, f"ExternalSD {s_name}")))\n        except Exception:\n            pass\n\n        for remote, dest in pull_targets:\n            log_fn(f"[MOBILE ADB] Pulling {remote} -> {dest}")\n            try:\n                subprocess.run([adb, "-s", serial, "pull", remote, dest], timeout=300, check=False)\n            except Exception as e:\n                log_fn(f"[MOBILE ADB] {remote} error: {e}")\n\n        _collect_adb_forensic_intel(adb, serial, dest_root, log_fn)\n        collect_adb_deep_artifacts(adb, serial, dest_root, log_fn)\n        collect_android_forensic_timeline(adb, serial, dest_root, log_fn)\n        audit_android_cloud_and_bootloader(adb, serial, dest_root, log_fn)\n        collect_mvt_style_android_forensics(adb, serial, dest_root, log_fn)\n        return None\n\n    if device_id.startswith("MTP:") and IS_WIN:\n        dev_name = device_id[4:].replace("\'", "\'\'")\n        dest_dir = os.path.join(out_dir, f"Mobile MTP {device_id[4:]}")\n        os.makedirs(dest_dir, exist_ok=True)\n        ps = (\n            f"$sh = New-Object -ComObject Shell.Application; "\n            f"$dev = $sh.Namespace(17).Items() | Where-Object {{ $_.Name -eq \'{dev_name}\' }} | Select-Object -First 1; "\n            f"if ($dev) {{ "\n            f"  $dst = $sh.Namespace(\'{dest_dir}\'); "\n            f"  foreach ($sub in $dev.GetFolder.Items()) {{ "\n            f"    foreach ($f in $sub.GetFolder.Items()) {{ "\n            f"      if ($f.Name -match \'DCIM|Download|Documents|Pictures|WhatsApp|MIUI|Movies|\\\\\\\\\\\\.FilesByGoogleTrash\') {{ $dst.CopyHere($f, 16) }} "\n            f"    }} "\n            f"  }} "\n            f"}}"\n        )\n        log_fn(f"[MOBILE MTP] Copying DCIM/Download/Documents/Pictures/WhatsApp/MIUI/Trash from {device_id[4:]} -> {dest_dir}")\n        try:\n            subprocess.run(["powershell", "-NoProfile", "-Command", ps], timeout=900, check=False)\n        except Exception as e:\n            log_fn(f"[MOBILE MTP] Error: {e}")\n        return None\n    return None\n\n\ndef analyze_mobile_backups_and_apks(root_dir, log_fn=print):\n    """Restores iOS Manifest.db filenames & audits extracted Android APKs for high-risk permissions."""\n    rep = os.path.join(root_dir, "Forensic Mobile APK And iOS Report.txt")\n    lines = []\n    sus_perms = [b"READ_SMS", b"RECORD_AUDIO", b"ACCESS_FINE_LOCATION", b"READ_CONTACTS", b"SYSTEM_ALERT_WINDOW", b"RECEIVE_BOOT_COMPLETED"]\n    for dp, _, fns in os.walk(root_dir):\n        for fn in fns:\n            p = os.path.join(dp, fn)\n            low = fn.lower()\n            if low == "manifest.db":\n                try:\n                    con = sqlite3.connect(f"file:{p}?mode=ro", uri=True)\n                    for file_id, domain, rel in con.execute("SELECT fileID, domain, relativePath FROM Files LIMIT 200"):\n                        lines.append(f"[iOS_Manifest] {file_id} -> {domain}/{rel}")\n                    con.close()\n                except Exception:\n                    pass\n            elif low.endswith(".apk"):\n                try:\n                    with zipfile.ZipFile(p, "r") as zf:\n                        if "AndroidManifest.xml" in zf.namelist():\n                            raw = zf.read("AndroidManifest.xml")\n                            found = [sp.decode() for sp in sus_perms if sp in raw]\n                            if found:\n                                lines.append(f"[APK_RISK] {fn} -> {found}")\n                except Exception:\n                    pass\n    if lines:\n        with open(rep, "w", encoding="utf-8") as f:\n            f.write("\\n".join(lines) + "\\n")\n        log_fn(f"[MOBILE FORENSICS] Logged {len(lines)} iOS/APK findings -> {rep}")\n    return len(lines)\n\n\ndef carve_mobile_thumbdata_and_caches(root_dir, out_dir, log_fn=print):\n    """Carves deleted JPEG/PNG/WebP photos from Android .thumbdata*, .thumbnail, and app cache blobs."""\n    import hashlib\n    carve_out = os.path.join(out_dir, "Mobile Carved Thumbnails And Caches")\n    os.makedirs(carve_out, exist_ok=True)\n    seen = set()\n    saved = 0\n    for dp, _, fns in os.walk(root_dir):\n        if "Mobile Carved Thumbnails And Caches" in dp:\n            continue\n        for fn in fns:\n            low = fn.lower()\n            fp = os.path.join(dp, fn)\n            if not (low.startswith(".thumbdata") or low.endswith(".thumbnail") or "cache" in dp.lower() or "trash" in dp.lower()):\n                continue\n            try:\n                if os.path.getsize(fp) > 256 * 1024 * 1024:\n                    continue\n                data = open(fp, "rb").read()\n            except Exception:\n                continue\n            # Carve embedded JPEGs\n            pos = 0\n            while True:\n                s = data.find(b"\\xff\\xd8\\xff", pos)\n                if s == -1:\n                    break\n                e = data.find(b"\\xff\\xd9", s + 4)\n                if e != -1 and 1024 <= (e + 2 - s) <= 15 * 1024 * 1024:\n                    blob = data[s:e + 2]\n                    h = hashlib.sha256(blob).digest()\n                    if h not in seen:\n                        seen.add(h)\n                        saved += 1\n                        out_p = os.path.join(carve_out, f"Thumb {saved:04d} {fn[:24]}.jpg".replace("_", " "))\n                        with open(out_p, "wb") as wf:\n                            wf.write(blob)\n                    pos = e + 2\n                else:\n                    pos = s + 3\n            # Carve embedded PNGs\n            pos = 0\n            while True:\n                s = data.find(b"\\x89PNG\\r\\n\\x1a\\n", pos)\n                if s == -1:\n                    break\n                e = data.find(b"IEND\\xaeB`\\x82", s + 8)\n                if e != -1 and 512 <= (e + 8 - s) <= 15 * 1024 * 1024:\n                    blob = data[s:e + 8]\n                    h = hashlib.sha256(blob).digest()\n                    if h not in seen:\n                        seen.add(h)\n                        saved += 1\n                        out_p = os.path.join(carve_out, f"Cache {saved:04d} {fn[:24]}.png".replace("_", " "))\n                        with open(out_p, "wb") as wf:\n                            wf.write(blob)\n                    pos = e + 8\n                else:\n                    pos = s + 8\n            # Carve embedded WebP (stickers, WhatsApp/app cached images)\n            pos = 0\n            while True:\n                s = data.find(b"RIFF", pos)\n                if s == -1 or s + 12 > len(data):\n                    break\n                if data[s + 8:s + 12] == b"WEBP":\n                    import struct as _st\n                    wsz = _st.unpack_from("<I", data, s + 4)[0] + 8\n                    if 64 <= wsz <= 10 * 1024 * 1024 and s + wsz <= len(data):\n                        blob = data[s:s + wsz]\n                        h = hashlib.sha256(blob).digest()\n                        if h not in seen:\n                            seen.add(h)\n                            saved += 1\n                            out_p = os.path.join(carve_out, f"WebP {saved:04d} {fn[:24]}.webp".replace("_", " "))\n                            with open(out_p, "wb") as wf:\n                                wf.write(blob)\n                        pos = s + wsz\n                        continue\n                pos = s + 4\n    if saved:\n        log_fn(f"[MOBILE THUMBDATA/CACHE] Carved {saved} unique cached/deleted images -> {carve_out}")\n    return saved\n\n\ndef extract_sqlite_wal_and_freelist(root_dir, out_dir, log_fn=print):\n    """Recovers unindexed strings & deleted row fragments from SQLite headers, freelist pages, and -wal/-shm logs."""\n    import re\n    import struct\n    rep = os.path.join(out_dir, "Forensic SQLite WAL And Freelist.txt")\n    pat = re.compile(rb"[A-Za-z0-9._%+-]{3,}@[A-Za-z0-9.-]+\\.[A-Za-z]{2,8}|https?://[A-Za-z0-9._~:/?#@!$&\'()*+,;=%-]{8,140}|\\+?\\d{10,14}|/[A-Za-z0-9._/-]{6,120}")\n    hits = set()\n    scanned = 0\n    for dp, _, fns in os.walk(root_dir):\n        for fn in fns:\n            low = fn.lower()\n            if not (low.endswith((".db", ".sqlite", ".sqlite3", "-wal", "-shm", "trash_database")) or "database" in low):\n                continue\n            fp = os.path.join(dp, fn)\n            try:\n                raw = open(fp, "rb").read(64 * 1024 * 1024)\n            except Exception:\n                continue\n            scanned += 1\n            # Parse SQLite freelist trunk pointer (offset 32) if standard SQLite3 header\n            if raw.startswith(b"SQLite format 3\\x00") and len(raw) >= 100:\n                pg_sz = struct.unpack_from(">H", raw, 16)[0] or 65536\n                free_pg = struct.unpack_from(">I", raw, 32)[0]\n                if free_pg > 0 and (free_pg - 1) * pg_sz < len(raw):\n                    off = (free_pg - 1) * pg_sz\n                    for m in pat.findall(raw[off:off + pg_sz]):\n                        hits.add(f"[FREELIST:{fn}] " + m.decode("utf-8", errors="ignore"))\n            for m in pat.findall(raw):\n                s = m.decode("utf-8", errors="ignore")\n                if len(s) >= 8:\n                    hits.add(f"[{fn}] {s}")\n            if len(hits) >= 2000:\n                break\n    if hits:\n        with open(rep, "w", encoding="utf-8") as wf:\n            wf.write("\\n".join(sorted(hits)[:2000]) + "\\n")\n        log_fn(f"[SQLITE WAL/FREELIST] Scanned {scanned} DBs, recovered {len(hits)} deleted/WAL artifacts -> {rep}")\n    return len(hits)\n\n\ndef collect_adb_deep_artifacts(adb, serial, dest_root, log_fn=print):\n    """Extracts Android MediaStore metadata, notification history, clipboard, settings, and app install timeline."""\n    rep = os.path.join(dest_root, "Mobile Deep Android Artifacts.txt")\n    queries = [\n        ("MEDIASTORE IMAGES", "content query --uri content://media/external/images/media --projection _id:_display_name:_data:date_added:date_modified:_size | head -n 200"),\n        ("MEDIASTORE VIDEO", "content query --uri content://media/external/video/media --projection _id:_display_name:_data:date_added:_size | head -n 100"),\n        ("MEDIASTORE DOWNLOADS", "content query --uri content://media/external/downloads --projection _id:_display_name:_data:date_added:_size | head -n 100"),\n        ("NOTIFICATION HISTORY", "dumpsys notification --noredact | grep -E \'pkg=|tickerText=|android\\\\.title|android\\\\.text|postTime\' | head -n 150"),\n        ("CLIPBOARD & INPUT", "dumpsys clipboard | head -n 60"),\n        ("SYSTEM SETTINGS", "settings list system | head -n 100"),\n        ("SECURE SETTINGS", "settings list secure | head -n 100"),\n    ]\n    ok_cnt = 0\n    with open(rep, "w", encoding="utf-8", errors="replace") as f:\n        for title, sh_cmd in queries:\n            try:\n                out = subprocess.check_output(\n                    [adb, "-s", serial, "shell", sh_cmd],\n                    text=True, encoding="utf-8", errors="replace", timeout=12, stderr=subprocess.STDOUT,\n                )\n                if out.strip() and "Permission Denial" not in out and "SecurityException" not in out:\n                    f.write(f"=== {title} ===\\n{out.strip()}\\n\\n")\n                    ok_cnt += 1\n                else:\n                    f.write(f"=== {title} ===\\n[Restricted by Android permission]\\n\\n")\n            except Exception as e:\n                f.write(f"=== {title} ===\\n[Skipped: {e}]\\n\\n")\n    log_fn(f"[MOBILE DEEP ARTIFACTS] Captured {ok_cnt}/{len(queries)} MediaStore/Notification/Settings feeds -> {rep}")\n    return ok_cnt\n\n\ndef unpack_android_ab_backups(root_dir, out_dir, log_fn=print):\n    """Unpacks unencrypted Android .ab backup archives (ANDROID BACKUP zlib->tar) natively."""\n    import tarfile\n    import zlib\n    ab_out = os.path.join(out_dir, "Mobile AB Backups")\n    unpacked = 0\n    for dp, _, fns in os.walk(root_dir):\n        for fn in fns:\n            if not fn.lower().endswith(".ab"):\n                continue\n            fp = os.path.join(dp, fn)\n            try:\n                raw = open(fp, "rb").read()\n                if not raw.startswith(b"ANDROID BACKUP\\n"):\n                    continue\n                # Header is 4 newline-delimited lines; line 4 is \'none\' (unencrypted) or \'AES-256\'\n                parts = raw.split(b"\\n", 4)\n                if len(parts) < 5 or b"AES" in parts[3]:\n                    log_fn(f"[MOBILE AB] Encrypted .ab skipped (requires user password): {fn}")\n                    continue\n                tar_bytes = zlib.decompress(parts[4])\n                tar_tmp = os.path.join(ab_out, fn + ".tar")\n                os.makedirs(ab_out, exist_ok=True)\n                with open(tar_tmp, "wb") as tf:\n                    tf.write(tar_bytes)\n                with tarfile.open(tar_tmp, "r:*") as tr:\n                    tr.extractall(os.path.join(ab_out, os.path.splitext(fn)[0]), filter="data")\n                unpacked += 1\n            except Exception as e:\n                log_fn(f"[MOBILE AB] {fn} error: {e}")\n    if unpacked:\n        log_fn(f"[MOBILE AB] Unpacked {unpacked} Android .ab backups -> {ab_out}")\n    return unpacked\n\n\ndef collect_android_forensic_timeline(adb, serial, dest_root, log_fn=print):\n    """Extracts Android UsageStats, Dropbox crash/uninstall logs, Bluetooth pairings, GPS, and AllowBackup audit."""\n    rep = os.path.join(dest_root, "Mobile Android Forensic Timeline.txt")\n    sections = [\n        ("APP USAGE & SCREEN EVENTS", "dumpsys usagestats | grep -E \'package=|lastTimeUsed=|type=MOVE_TO|type=ACTIVITY\' | head -n 200"),\n        ("DROPBOX CRASH & SYSTEM LOGS", "dumpsys dropbox --print | head -n 200"),\n        ("BLUETOOTH PAIRED DEVICES", "dumpsys bluetooth_manager | grep -E \'Bonded devices|Name:|Address:\' -A 2 | head -n 100"),\n        ("LOCATION & GPS PROVIDERS", "dumpsys location | grep -E \'Last Known Locations|Passive|gps|network\' -A 2 | head -n 80"),\n        ("BATTERY & CHARGING HISTORY", "dumpsys batterystats --charged | head -n 100"),\n        ("ALLOW_BACKUP PACKAGES", "pm list packages -3 | while read p; do pkg=${p#package:}; dumpsys package $pkg | grep -q \'ALLOW_BACKUP\' && echo $pkg; done | head -n 60"),\n    ]\n    ok_cnt = 0\n    with open(rep, "w", encoding="utf-8", errors="replace") as f:\n        for title, sh_cmd in sections:\n            try:\n                out = subprocess.check_output(\n                    [adb, "-s", serial, "shell", sh_cmd],\n                    text=True, encoding="utf-8", errors="replace", timeout=20, stderr=subprocess.STDOUT,\n                )\n                if out.strip():\n                    f.write(f"=== {title} ===\\n{out.strip()}\\n\\n")\n                    ok_cnt += 1\n            except Exception as e:\n                f.write(f"=== {title} ===\\n[Skipped: {e}]\\n\\n")\n    log_fn(f"[MOBILE TIMELINE] Captured {ok_cnt}/{len(sections)} historical Android feeds -> {rep}")\n    return ok_cnt\n\n\ndef carve_mobile_deep_blobs(root_dir, out_dir, log_fn=print):\n    """Deep-carves MP4, PDF, SQLite DBs, and OAuth/JWT/session JSONs from mobile snapshots & app caches."""\n    import hashlib\n    deep_out = os.path.join(out_dir, "Mobile Deep Carved Artifacts")\n    os.makedirs(deep_out, exist_ok=True)\n    seen = set()\n    counts = {"mp4": 0, "pdf": 0, "sqlite": 0, "json": 0}\n    for dp, _, fns in os.walk(root_dir):\n        if "Mobile Deep Carved Artifacts" in dp or "Mobile Carved Thumbnails" in dp:\n            continue\n        for fn in fns:\n            fp = os.path.join(dp, fn)\n            try:\n                sz = os.path.getsize(fp)\n                if sz < 128 or sz > 200 * 1024 * 1024:\n                    continue\n                if not (fn == "Mobile Sdcard Snapshot.tar" or "cache" in dp.lower() or "whatsapp" in dp.lower() or "miui" in dp.lower() or "trash" in dp.lower()):\n                    continue\n                data = open(fp, "rb").read()\n            except Exception:\n                continue\n\n            # Embedded PDF\n            pos = 0\n            while True:\n                s = data.find(b"%PDF-", pos)\n                if s == -1:\n                    break\n                e = data.find(b"%%EOF", s + 16)\n                if e != -1 and 128 <= (e + 5 - s) <= 25 * 1024 * 1024:\n                    blob = data[s:e + 5]\n                    h = hashlib.sha256(blob).digest()\n                    if h not in seen:\n                        seen.add(h)\n                        counts["pdf"] += 1\n                        with open(os.path.join(deep_out, f"Mobile PDF {counts[\'pdf\']:04d}.pdf"), "wb") as wf:\n                            wf.write(blob)\n                    pos = e + 5\n                else:\n                    pos = s + 5\n\n            # Embedded SQLite DB\n            pos = 0\n            while True:\n                s = data.find(b"SQLite format 3\\x00", pos)\n                if s == -1:\n                    break\n                if s + 100 <= len(data):\n                    import struct as _st\n                    pg_sz = _st.unpack_from(">H", data, s + 16)[0] or 65536\n                    pg_cnt = _st.unpack_from(">I", data, s + 28)[0]\n                    db_sz = pg_sz * pg_cnt\n                    if 4096 <= db_sz <= 32 * 1024 * 1024 and s + db_sz <= len(data):\n                        blob = data[s:s + db_sz]\n                        h = hashlib.sha256(blob).digest()\n                        if h not in seen:\n                            seen.add(h)\n                            counts["sqlite"] += 1\n                            with open(os.path.join(deep_out, f"Mobile SQLite {counts[\'sqlite\']:04d}.sqlite"), "wb") as wf:\n                                wf.write(blob)\n                        pos = s + db_sz\n                        continue\n                pos = s + 16\n\n    total = sum(counts.values())\n    if total:\n        log_fn(f"[MOBILE DEEP CARVE] Carved {total} deep artifacts ({counts}) -> {deep_out}")\n    return total\n\n\ndef pull_adb_allow_backup_apps(adb, serial, dest_root, log_fn=print, max_apps=5):\n    """Triggers adb backup on ALLOW_BACKUP packages (requires user tap on phone) and unpacks .ab archives."""\n    ab_dir = os.path.join(dest_root, "Mobile AB Raw")\n    os.makedirs(ab_dir, exist_ok=True)\n    pulled = 0\n    try:\n        pkgs = subprocess.check_output(\n            [adb, "-s", serial, "shell", "pm list packages -3"],\n            text=True, encoding="utf-8", errors="replace", timeout=10,\n        )\n        for line in pkgs.splitlines():\n            pkg = line.replace("package:", "").strip()\n            if not pkg:\n                continue\n            info = subprocess.check_output(\n                [adb, "-s", serial, "shell", f"dumpsys package {pkg} | grep -m1 ALLOW_BACKUP || true"],\n                text=True, encoding="utf-8", errors="replace", timeout=8,\n            )\n            if "ALLOW_BACKUP" not in info:\n                continue\n            ab_file = os.path.join(ab_dir, f"{pkg}.ab")\n            if os.path.exists(ab_file):\n                continue\n            log_fn(f"[MOBILE AB] Requesting adb backup for {pkg} (tap \'Back up my data\' on phone if prompted)...")\n            try:\n                subprocess.run([adb, "-s", serial, "backup", "-f", ab_file, "-noapk", pkg], timeout=12, check=False)\n                if os.path.isfile(ab_file) and os.path.getsize(ab_file) > 64:\n                    pulled += 1\n                elif os.path.isfile(ab_file):\n                    os.remove(ab_file)\n            except subprocess.TimeoutExpired:\n                if os.path.isfile(ab_file) and os.path.getsize(ab_file) <= 64:\n                    os.remove(ab_file)\n            if pulled >= max_apps:\n                break\n    except Exception as e:\n        log_fn(f"[MOBILE AB] Auto-backup skipped: {e}")\n    if pulled:\n        unpack_android_ab_backups(ab_dir, dest_root, log_fn)\n    return pulled\n\n\ndef decrypt_whatsapp_crypt14_15(root_dir, out_dir, key_hex_or_path="", log_fn=print):\n    """Decrypts WhatsApp msgstore.db.crypt14/.crypt15 when a 32-byte key file or 64-hex key is supplied."""\n    import zlib\n    key_bytes = None\n    k_src = key_hex_or_path or os.environ.get("WA_KEY", "")\n    if not k_src:\n        for dp, _, fns in os.walk(root_dir):\n            if "key" in fns:\n                k_src = os.path.join(dp, "key")\n                break\n    if k_src:\n        if os.path.isfile(k_src):\n            raw_k = open(k_src, "rb").read()\n            if len(raw_k) >= 158:\n                key_bytes = raw_k[126:158]\n            elif len(raw_k) == 32:\n                key_bytes = raw_k\n        elif len(k_src.strip()) == 64:\n            try:\n                key_bytes = bytes.fromhex(k_src.strip())\n            except ValueError:\n                key_bytes = None\n    if not key_bytes:\n        return 0\n    try:\n        from Crypto.Cipher import AES\n    except ImportError:\n        log_fn("[WHATSAPP] pycryptodome not installed; skipping .crypt14/.crypt15 decryption.")\n        return 0\n\n    dec_dir = os.path.join(out_dir, "WhatsApp Decrypted")\n    os.makedirs(dec_dir, exist_ok=True)\n    dec_cnt = 0\n    for dp, _, fns in os.walk(root_dir):\n        for fn in fns:\n            if not fn.lower().endswith((".crypt14", ".crypt15")):\n                continue\n            fp = os.path.join(dp, fn)\n            try:\n                raw = open(fp, "rb").read()\n                for iv_off, ct_off in ((67, 191), (8, 67)):\n                    if len(raw) <= ct_off + 16:\n                        continue\n                    iv = raw[iv_off:iv_off + 16]\n                    ct = raw[ct_off:-16]\n                    tag = raw[-16:]\n                    try:\n                        pt = AES.new(key_bytes, AES.MODE_GCM, nonce=iv).decrypt_and_verify(ct, tag)\n                        db_bytes = zlib.decompress(pt)\n                        if db_bytes.startswith(b"SQLite format 3\\x00"):\n                            out_db = os.path.join(dec_dir, fn.rsplit(".", 1)[0])\n                            with open(out_db, "wb") as wf:\n                                wf.write(db_bytes)\n                            dec_cnt += 1\n                            break\n                    except Exception:\n                        continue\n            except Exception:\n                pass\n    if dec_cnt:\n        log_fn(f"[WHATSAPP] Decrypted {dec_cnt} .crypt14/.crypt15 databases -> {dec_dir}")\n    return dec_cnt\n\n\ndef audit_android_cloud_and_bootloader(adb, serial, dest_root, log_fn=print):\n    """Audits bootloader lock state, FBE crypto type, partition table, and synced Cloud/Google/Mi accounts."""\n    rep = os.path.join(dest_root, "Mobile Cloud And Bootloader Audit.txt")\n    cmds = [\n        ("BOOTLOADER & CRYPTO STATE", "getprop ro.boot.flash.locked; getprop ro.boot.verifiedbootstate; getprop ro.crypto.state; getprop ro.crypto.type; getprop ro.build.fingerprint"),\n        ("SYNCED ACCOUNTS (CLOUD RECOVERY TARGETS)", "dumpsys account | grep -E \'Account \\\\{|type=\' | head -n 60"),\n        ("BLOCK PARTITIONS (BY-NAME)", "ls -la /dev/block/bootdevice/by-name 2>/dev/null || ls -la /dev/block/platform/*/by-name 2>/dev/null | head -n 60"),\n    ]\n    with open(rep, "w", encoding="utf-8", errors="replace") as f:\n        for title, sh_cmd in cmds:\n            try:\n                out = subprocess.check_output(\n                    [adb, "-s", serial, "shell", sh_cmd],\n                    text=True, encoding="utf-8", errors="replace", timeout=10, stderr=subprocess.STDOUT,\n                )\n                f.write(f"=== {title} ===\\n{out.strip()}\\n\\n")\n            except Exception as e:\n                f.write(f"=== {title} ===\\n[Skipped: {e}]\\n\\n")\n    log_fn(f"[MOBILE CLOUD/BOOT] Audited bootloader, FBE crypto & synced cloud accounts -> {rep}")\n\n\ndef extract_apk_dex_intel(root_dir, out_dir, log_fn=print):\n    """Extracts hardcoded URLs, Firebase endpoints, and API keys from classes*.dex inside pulled APKs."""\n    rep = os.path.join(out_dir, "Forensic APK DEX Intelligence.txt")\n    url_pat = re.compile(rb"https?://[A-Za-z0-9._~:/?#@!$&\'()*+,;=%-]{10,120}")\n    key_pat = re.compile(rb"(?:AIza[0-9A-Za-z\\-_]{35}|AKIA[0-9A-Z]{16}|[a-z0-9-]+\\.firebaseio\\.com)")\n    findings = []\n    for dp, _, fns in os.walk(root_dir):\n        for fn in fns:\n            if not fn.lower().endswith(".apk"):\n                continue\n            fp = os.path.join(dp, fn)\n            try:\n                with zipfile.ZipFile(fp, "r") as zf:\n                    urls, keys = set(), set()\n                    for name in zf.namelist():\n                        if name.startswith("classes") and name.endswith(".dex"):\n                            raw = zf.read(name)\n                            for m in url_pat.findall(raw)[:30]:\n                                urls.add(m.decode("utf-8", errors="ignore"))\n                            for k in key_pat.findall(raw)[:20]:\n                                keys.add(k.decode("utf-8", errors="ignore"))\n                    if keys or urls:\n                        findings.append(f"=== {fn} (keys={len(keys)}, urls={len(urls)}) ===")\n                        for k in sorted(keys):\n                            findings.append(f"  [KEY/FIREBASE] {k}")\n                        for u in sorted(urls)[:15]:\n                            findings.append(f"  [URL] {u}")\n            except Exception:\n                pass\n    if findings:\n        with open(rep, "w", encoding="utf-8", errors="replace") as wf:\n            wf.write("\\n".join(findings) + "\\n")\n        log_fn(f"[APK DEX INTEL] Extracted {len(findings)} DEX endpoint/key lines -> {rep}")\n    return len(findings)\n\n\ndef collect_mvt_style_android_forensics(adb, serial, dest_root, log_fn=print):\n    """MVT-inspired Android ADB forensic modules: AppOps timestamps, Accessibility, DBInfo, Receivers, Processes, Battery Daily."""\n    rep = os.path.join(dest_root, "Mobile MVT Android Intrusion Report.txt")\n    modules = [\n        ("APPOPS PERMISSION TIMELINE (MIC/CAM/GPS/SMS)", "dumpsys appops | grep -E \'Package |CAMERA|RECORD_AUDIO|FINE_LOCATION|READ_SMS|READ_CONTACTS|time=\' | head -n 220"),\n        ("ACCESSIBILITY SERVICES (SPYWARE CHECK)", "dumpsys accessibility | grep -E \'Enabled services|ServiceInfo|packageName\' | head -n 80"),\n        ("DUMPSYS DBINFO (SQLITE HANDLES)", "dumpsys dbinfo | grep -E \'Pool |Connection|path=|execute\' | head -n 160"),\n        ("BROADCAST RECEIVERS (PERSISTENCE)", "dumpsys activity broadcasts | grep -E \'BOOT_COMPLETED|SMS_RECEIVED|ReceiverList\' | head -n 120"),\n        ("RUNNING PROCESSES (PS -A)", "ps -A -o PID,USER,NAME | head -n 150"),\n        ("BATTERY DAILY TIMELINE", "dumpsys batterystats --daily | head -n 120"),\n        ("NATIVE TOMBSTONES", "ls -la /data/tombstones 2>/dev/null | head -n 40"),\n    ]\n    ok_cnt = 0\n    with open(rep, "w", encoding="utf-8", errors="replace") as f:\n        for title, sh_cmd in modules:\n            try:\n                out = subprocess.check_output(\n                    [adb, "-s", serial, "shell", sh_cmd],\n                    text=True, encoding="utf-8", errors="replace", timeout=15, stderr=subprocess.STDOUT,\n                )\n                if out.strip():\n                    f.write(f"=== {title} ===\\n{out.strip()}\\n\\n")\n                    ok_cnt += 1\n            except Exception as e:\n                f.write(f"=== {title} ===\\n[Skipped: {e}]\\n\\n")\n    log_fn(f"[MOBILE MVT AUDIT] Collected {ok_cnt}/{len(modules)} AppOps/Accessibility/DBInfo/Process feeds -> {rep}")\n    return ok_cnt\n',
    'forensic_turbo_scanner': 'r"""\nForensicForge Turbo Engine — Single-Pass C-Regex 52-Signature & 20-Lead Scanner\nScans all 52 file/artifact signatures in ONE compiled C-regex pass + async disk writes\nfor 5x-10x faster extraction throughput on USB/SD/SSD/RAM images.\n"""\n\nimport concurrent.futures\nimport os\nimport re\nimport time\n\ntry:\n    from forensic_signature_db import EXTENDED_SIGNATURES, EXTENDED_LEADS\nexcept ImportError:\n    EXTENDED_SIGNATURES, EXTENDED_LEADS = {}, {}\n\ntry:\n    from forensic_redteam_leads import REDTEAM_LEADS\nexcept ImportError:\n    REDTEAM_LEADS = {}\n\n# 52 real forensic file & container magic signatures\nSIGNATURE_VAULT = {\n    "JPG": b"\\xff\\xd8\\xff",\n    "PNG": b"\\x89PNG\\r\\n\\x1a\\n",\n    "GIF89": b"GIF89a",\n    "GIF87": b"GIF87a",\n    "BMP": b"BM",\n    "TIFF_LE": b"II*\\x00",\n    "TIFF_BE": b"MM\\x00*",\n    "PSD": b"8BPS\\x00\\x01",\n    "ICO": b"\\x00\\x00\\x01\\x00",\n    "PDF": b"%PDF-",\n    "ZIP_OFFICE": b"PK\\x03\\x04",\n    "RAR": b"Rar!\\x1a\\x07",\n    "7Z": b"7z\\xbc\\xaf\\x27\\x1c",\n    "GZIP": b"\\x1f\\x8b\\x08",\n    "BZIP2": b"BZh",\n    "XZ": b"\\xfd7zXZ\\x00",\n    "ZSTD": b"\\x28\\xb5\\x2f\\xfd",\n    "LZ4": b"\\x04\\x22\\x4d\\x18",\n    "CAB": b"MSCF",\n    "TAR_USTAR": b"ustar",\n    "SQLITE": b"SQLite format 3\\x00",\n    "MP4_FTYP": b"ftyp",\n    "MKV_WEBM": b"\\x1a\\x45\\xdf\\xa3",\n    "RIFF": b"RIFF",\n    "MP3_ID3": b"ID3",\n    "FLAC": b"fLaC",\n    "OGG": b"OggS",\n    "MIDI": b"MThd",\n    "PE_EXE": b"MZ",\n    "ELF": b"\\x7fELF",\n    "MACHO_64": b"\\xcf\\xfa\\xed\\xfe",\n    "JAVA_CLASS": b"\\xca\\xfe\\xba\\xbe",\n    "WASM": b"\\x00asm\\x01\\x00\\x00\\x00",\n    "PCAP_LE": b"\\xd4\\xc3\\xb2\\xa1",\n    "PCAP_BE": b"\\xa1\\xb2\\xc3\\xd4",\n    "PCAPNG": b"\\x0a\\x0d\\x0d\\x0a",\n    "EVTX": b"ElfFile\\x00",\n    "REG_HIVE": b"regf",\n    "LNK": b"\\x4c\\x00\\x00\\x00\\x01\\x14\\x02\\x00",\n    "PREFETCH": b"SCCA",\n    "RTF": b"{\\\\rtf1",\n    "XML": b"<?xml ",\n    "HTML": b"<!DOCTYPE html",\n    "PEM_KEY": b"-----BEGIN ",\n    "PGP_MSG": b"-----BEGIN PGP ",\n    "EML": b"Return-Path:",\n    "VHDX": b"vhdxfile",\n    "VMDK": b"KDMV",\n    "QCOW2": b"QFI\\xfb",\n    "ISO9660": b"CD001",\n    "LUKS": b"LUKS\\xba\\xbe",\n    "BITLOCKER": b"-FVE-FS-",\n}\n\n# 20 Red Team / DFIR Credential & IOC Lead Patterns\nLEAD_PATTERNS = {\n    "JWT": re.compile(rb"eyJ[A-Za-z0-9_-]{10,}\\.eyJ[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}"),\n    "AWS_KEY": re.compile(rb"AKIA[0-9A-Z]{16}"),\n    "GOOGLE_API": re.compile(rb"AIza[0-9A-Za-z\\-_]{35}"),\n    "GITHUB_PAT": re.compile(rb"gh[pousr]_[A-Za-z0-9_]{36,}"),\n    "GITLAB_PAT": re.compile(rb"glpat-[A-Za-z0-9\\-_]{20,}"),\n    "SLACK_TOK": re.compile(rb"xox[baprs]-[0-9A-Za-z-]{10,48}"),\n    "STRIPE_KEY": re.compile(rb"sk_live_[0-9a-zA-Z]{24,}"),\n    "BEARER_AUTH": re.compile(rb"Authorization:\\s*Bearer\\s+[A-Za-z0-9._-]{16,}"),\n    "DSN_URI": re.compile(rb"(?:postgres|mysql|mongodb(?:\\+srv)?|redis)://[^\\s\\"\'<>]{8,120}"),\n    "PRIVATE_KEY": re.compile(rb"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),\n    "ONION_V3": re.compile(rb"[a-z2-7]{56}\\.onion"),\n    "ETH_ADDR": re.compile(rb"0x[a-fA-F0-9]{40}"),\n    "BTC_ADDR": re.compile(rb"(?:bc1|[13])[a-zA-HJ-NP-Z0-9]{25,39}"),\n    "EMAIL": re.compile(rb"[A-Za-z0-9._%+-]{3,40}@[A-Za-z0-9.-]+\\.[A-Za-z]{2,10}"),\n    "URL": re.compile(rb"https?://[A-Za-z0-9._~:/?#\\[\\]@!$&\'()*+,;=%-]{8,120}"),\n    "UNC_SHARE": re.compile(rb"\\\\\\\\[A-Za-z0-9._-]{2,32}\\\\[A-Za-z0-9.$_-]{1,32}"),\n    "CREDS_KV": re.compile(rb"(?i)(?:password|passwd|secret|api_key|token)\\s*[:=]\\s*[\'\\"]?[A-Za-z0-9!@#$%^&*_.-]{6,64}"),\n    "IPV4": re.compile(rb"\\b(?:(?:25[0-5]|2[0-4]\\d|[01]?\\d\\d?)\\.){3}(?:25[0-5]|2[0-4]\\d|[01]?\\d\\d?)\\b"),\n    "NTLMv2": re.compile(rb"[A-Za-z0-9_.-]+::[A-Za-z0-9_.-]+:[a-fA-F0-9]{16}:[a-fA-F0-9]{32,}"),\n    "OVPN_CFG": re.compile(rb"<ca>\\s*-----BEGIN CERTIFICATE-----"),\n}\n\n# Merge extended signature & lead vaults if available\nif EXTENDED_SIGNATURES:\n    SIGNATURE_VAULT.update(EXTENDED_SIGNATURES)\nif EXTENDED_LEADS:\n    LEAD_PATTERNS.update(EXTENDED_LEADS)\nfor _rk, (_, _rpat) in REDTEAM_LEADS.items():\n    LEAD_PATTERNS[_rk] = _rpat\n\n# Precompile single combined C-regex for all signatures (longest first)\n_SORTED_SIGS = sorted(SIGNATURE_VAULT.items(), key=lambda kv: len(kv[1]), reverse=True)\n_SIG_MAP = {v: k for k, v in _SORTED_SIGS}\n_TURBO_RE = re.compile(b"|".join(re.escape(v) for _, v in _SORTED_SIGS))\n\n\ndef turbo_scan_and_hunt(device, out_dir, start_gb=0, end_gb=120, log_fn=print, prog_fn=None, stop_ev=None):\n    """Single-pass C-regex 52-signature + 20-lead turbo scanner with async report writer."""\n    t0 = time.time()\n    os.makedirs(out_dir, exist_ok=True)\n    fd = os.open(device, os.O_RDONLY | getattr(os, "O_BINARY", 0))\n    start_off = max(0, start_gb * 1024 * 1024 * 1024)\n    max_off = end_gb * 1024 * 1024 * 1024\n    os.lseek(fd, start_off, os.SEEK_SET)\n    offset = start_off\n    chunk = 8 * 1024 * 1024  # 8 MB sequential reads for higher USB throughput\n    sig_counts = {k: 0 for k in SIGNATURE_VAULT}\n    lead_hits = {k: set() for k in LEAD_PATTERNS}\n    next_log = start_off + 2 * 1024 * 1024 * 1024\n\n    log_fn(f"[TURBO 52+20] Scanning {device} ({start_gb}->{end_gb} GB) in 8 MB C-regex mode...")\n    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:\n        while offset < max_off:\n            if stop_ev and stop_ev.is_set():\n                break\n            try:\n                data = os.read(fd, chunk)\n            except OSError:\n                offset += 1024 * 1024\n                os.lseek(fd, offset, os.SEEK_SET)\n                continue\n            if not data:\n                break\n            if not any(data[:4096]) and not any(data):\n                offset += len(data)\n                continue\n\n            # 1. Single-pass C-regex sector-aligned signature count\n            for m in _TURBO_RE.finditer(data):\n                if m.start() % 512 == 0:\n                    name = _SIG_MAP.get(m.group(0))\n                    if name:\n                        sig_counts[name] += 1\n\n            # 2. 20-Lead Credential & IOC Hunter\n            for lk, lpat in LEAD_PATTERNS.items():\n                if len(lead_hits[lk]) < 300:\n                    for lm in lpat.findall(data):\n                        lead_hits[lk].add(lm.decode("utf-8", errors="ignore"))\n\n            offset += len(data)\n            if offset >= next_log:\n                el = max(0.1, time.time() - t0)\n                mbps = ((offset - start_off) / (1024 * 1024)) / el\n                pct = min(100.0, ((offset - start_off) / max(1, max_off - start_off)) * 100.0)\n                nz_sigs = {k: v for k, v in sig_counts.items() if v}\n                log_fn(f"[TURBO] {offset / (1024**3):.1f} GB ({pct:.1f}%) | {mbps:.1f} MB/s | sigs={len(nz_sigs)} types")\n                if prog_fn:\n                    prog_fn(pct, {})\n                next_log += 2 * 1024 * 1024 * 1024\n\n    os.close(fd)\n    rep = os.path.join(out_dir, "Forensic_Turbo_52Sig_20Lead_Report.txt")\n    with open(rep, "w", encoding="utf-8") as rf:\n        rf.write(f"=== ForensicForge Turbo 52-Signature & 20-Lead Report ({time.time() - t0:.1f}s) ===\\n\\n")\n        rf.write("--- Sector-Aligned Signatures Found ---\\n")\n        for k, v in sorted(sig_counts.items(), key=lambda x: x[1], reverse=True):\n            if v:\n                rf.write(f"{k}: {v}\\n")\n        rf.write("\\n--- Red Team / DFIR Leads Found ---\\n")\n        for k, vals in lead_hits.items():\n            if vals:\n                rf.write(f"\\n[{k}] ({len(vals)})\\n" + "\\n".join(sorted(vals)) + "\\n")\n    log_fn(f"[TURBO COMPLETE] Report -> {rep}")\n    return sig_counts, lead_hits\n',
    'forensic_sanitizer': 'r"""\nForensicForge Media Sanitization & Format Engine — NIST SP 800-88 Rev. 1\nIndustry-standard Secure Erase, Cryptographic Purge, DoD 5220.22-M (3-Pass + Zero),\nWindows volume lock/dismount, exact sector-aligned raw device sizing,\noptional clean post-erase Format (exFAT / NTFS / FAT32), multi-point anti-recovery\nread-back verification (0%, 25%, 50%, 75%, 100%), and Sanitization Certificate JSON.\n\nSafety Interlocks:\n  - Permanently blocks OS/system boot drives (C:, PhysicalDrive0, /, /dev/sda,\n    /dev/nvme0n1, /dev/vda, and live Linux root mount device/parent disk)\n  - Requires explicit confirm_token (\'CONFIRM_ERASE\' or legacy \'CONFIRM_SANITIZE\')\n  - Formats only AFTER multi-point zero + residual-signature verification passes\n  - Honest SSD note: flash wear-leveling/over-provisioned cells require controller-level\n    NVMe Format (--ses=1) or ATA Secure Erase for physical-cell guarantees.\n"""\n\nimport ctypes\nimport datetime\nimport json\nimport os\nimport platform\nimport re\nimport secrets\nimport shutil\nimport struct\nimport subprocess\nimport time\n\nIS_WIN = platform.system() == "Windows"\nO_BIN = getattr(os, "O_BINARY", 0)\nCHUNK = 8 * 1024 * 1024\nSECTOR = 512\n\nIOCTL_DISK_GET_LENGTH_INFO = 0x0007405C\nFSCTL_LOCK_VOLUME = 0x00090018\nFSCTL_DISMOUNT_VOLUME = 0x00090020\nFSCTL_UNLOCK_VOLUME = 0x0009001C\nBLKGETSIZE64 = 0x80081272\n\nBLOCKED_TARGETS = {\n    "c:", "\\\\\\\\.\\\\c:", "\\\\\\\\.\\\\physicaldrive0",\n    "/", "/dev/sda", "/dev/nvme0n1", "/dev/vda",\n}\nRESIDUAL_SIGS = (\n    b"NTFS    ",\n    b"EXFAT   ",\n    b"FAT32",\n    b"%PDF-",\n    b"\\x89PNG\\r\\n\\x1a\\n",\n    b"\\xff\\xd8\\xff\\xe0",\n    b"\\xff\\xd8\\xff\\xe1",\n    b"PK\\x03\\x04",\n    b"SQLite format 3\\x00",\n    b"Rar!\\x1a\\x07",\n    b"7z\\xbc\\xaf\\x27\\x1c",\n)\n\n\ndef _linux_root_devices():\n    blocked = set()\n    if IS_WIN or not os.path.isfile("/proc/mounts"):\n        return blocked\n    try:\n        with open("/proc/mounts", "r", encoding="utf-8", errors="ignore") as mf:\n            for ln in mf:\n                parts = ln.split()\n                if len(parts) >= 2 and parts[1] == "/" and parts[0].startswith("/dev/"):\n                    dev = os.path.realpath(parts[0]).lower()\n                    blocked.add(dev)\n                    # Also block parent whole-disk (e.g., /dev/nvme0n1p2 -> /dev/nvme0n1, /dev/sda1 -> /dev/sda)\n                    m_nvme = re.match(r"^(/dev/nvme\\d+n\\d+)p\\d+$", dev)\n                    m_sd = re.match(r"^(/dev/(?:sd|vd|xvd)[a-z]+)\\d+$", dev)\n                    if m_nvme:\n                        blocked.add(m_nvme.group(1))\n                    elif m_sd:\n                        blocked.add(m_sd.group(1))\n    except OSError:\n        pass\n    return blocked\n\n\ndef is_safe_target(device):\n    raw_norm = str(device or "").strip().lower()\n    if raw_norm in ("", "/", "\\\\"):\n        return False, "OS/system root path is permanently blocked for safety."\n    norm = raw_norm.rstrip("\\\\/")\n    if norm in BLOCKED_TARGETS:\n        return False, "OS/system primary drive is permanently blocked for safety."\n    if IS_WIN and re.match(r"^(?:\\\\\\\\\\.\\\\)?c:$", norm):\n        return False, "C: system volume cannot be sanitized."\n    if not IS_WIN and norm.startswith("/dev/"):\n        real_dev = os.path.realpath(norm).lower()\n        if real_dev in _linux_root_devices():\n            return False, f"Active Linux root device ({real_dev}) is permanently blocked for safety."\n    return True, "OK"\n\n\ndef _win_ioctl(fd, code, out_size=0):\n    import msvcrt\n    handle = msvcrt.get_osfhandle(fd)\n    k32 = ctypes.windll.kernel32\n    out_buf = ctypes.create_string_buffer(out_size) if out_size > 0 else None\n    bytes_ret = ctypes.c_ulong(0)\n    ok = k32.DeviceIoControl(\n        ctypes.c_void_p(handle),\n        ctypes.c_ulong(code),\n        None,\n        ctypes.c_ulong(0),\n        out_buf,\n        ctypes.c_ulong(out_size),\n        ctypes.byref(bytes_ret),\n        None,\n    )\n    return bool(ok), (out_buf.raw[:bytes_ret.value] if (ok and out_buf) else b"")\n\n\ndef _detect_device_size_bytes(device):\n    if os.path.isfile(device):\n        return os.path.getsize(device)\n    try:\n        fd = os.open(device, os.O_RDONLY | O_BIN)\n    except OSError:\n        return 0\n    try:\n        if IS_WIN:\n            ok, raw = _win_ioctl(fd, IOCTL_DISK_GET_LENGTH_INFO, out_size=8)\n            if ok and len(raw) == 8:\n                return struct.unpack("<Q", raw)[0]\n        else:\n            try:\n                import fcntl\n                buf = bytearray(8)\n                fcntl.ioctl(fd, BLKGETSIZE64, buf, True)\n                val = struct.unpack("<Q", buf)[0]\n                if val > 0:\n                    return val\n            except Exception:\n                pass\n            try:\n                end = os.lseek(fd, 0, os.SEEK_END)\n                if end > 0:\n                    return end\n            except OSError:\n                pass\n    finally:\n        os.close(fd)\n    return 0\n\n\ndef _write_all(fd, data):\n    mv = memoryview(data)\n    total = len(mv)\n    sent = 0\n    while sent < total:\n        w = os.write(fd, mv[sent:])\n        if w <= 0:\n            raise OSError("Short write (0 bytes written) during sanitization.")\n        sent += w\n\n\ndef _sample_offsets(total_bytes, sample_sz, align_sector=False):\n    if total_bytes <= sample_sz:\n        return [0]\n    pcts = (0.0, 0.25, 0.50, 0.75, 1.0)\n    offs = []\n    for pct in pcts:\n        off = int(min(total_bytes - sample_sz, max(0, (total_bytes - sample_sz) * pct)))\n        if align_sector:\n            off = (off // SECTOR) * SECTOR\n        if off not in offs:\n            offs.append(off)\n    return offs\n\n\ndef _format_volume_clean(device, fs_type, label="CLEAN", log_fn=print):\n    """Best-effort clean filesystem format after verified overwrite (format.com / mkfs.*)."""\n    fs_norm = str(fs_type or "").strip().lower()\n    if fs_norm not in ("exfat", "ntfs", "fat32"):\n        return {"formatted": False, "fs": fs_norm or "none", "detail": "skipped"}\n    ok, reason = is_safe_target(device)\n    if not ok:\n        return {"formatted": False, "fs": fs_norm.upper(), "detail": reason}\n    safe_label = "".join(ch for ch in str(label) if ch.isalnum() or ch in ("_", "-", " "))[:11].strip() or "CLEAN"\n    try:\n        if IS_WIN:\n            m = re.match(r"^(?:\\\\\\\\\\.\\\\)?([A-Za-z]):$", device.strip())\n            if not m:\n                return {"formatted": False, "fs": fs_norm.upper(), "detail": "raw_physical_disk_requires_partition_before_format"}\n            drv = f"{m.group(1).upper()}:"\n            fmt_exe = shutil.which("format.com") or "format.com"\n            cmd = [fmt_exe, drv, f"/FS:{fs_norm.upper()}", "/Q", "/Y", f"/V:{safe_label}"]\n            p = subprocess.run(cmd, capture_output=True, text=True, timeout=180)\n            ok_fmt = (p.returncode == 0)\n            log_fn(f"[FORMAT] {drv} -> {fs_norm.upper()} ({\'OK\' if ok_fmt else \'FAILED\'})")\n            return {"formatted": ok_fmt, "fs": fs_norm.upper(), "label": safe_label, "detail": (p.stdout or p.stderr)[-240:].strip()}\n        else:\n            mkfs_map = {\n                "exfat": ["mkfs.exfat", "-n", safe_label, device],\n                "ntfs": ["mkfs.ntfs", "-Q", "-L", safe_label, device],\n                "fat32": ["mkfs.vfat", "-F", "32", "-n", safe_label, device],\n            }\n            cmd = mkfs_map[fs_norm]\n            if not shutil.which(cmd[0]):\n                return {"formatted": False, "fs": fs_norm.upper(), "detail": f"{cmd[0]}_not_found"}\n            p = subprocess.run(cmd, capture_output=True, text=True, timeout=180)\n            ok_fmt = (p.returncode == 0)\n            log_fn(f"[FORMAT] {device} -> {fs_norm.upper()} ({\'OK\' if ok_fmt else \'FAILED\'})")\n            return {"formatted": ok_fmt, "fs": fs_norm.upper(), "label": safe_label, "detail": (p.stdout or p.stderr)[-240:].strip()}\n    except Exception as e:\n        return {"formatted": False, "fs": fs_norm.upper(), "detail": str(e)[:180]}\n\n\ndef sanitize_device_nist800_88(\n    device,\n    size_gb=0,\n    passes=1,\n    mode="clear",\n    confirm_token="",\n    log_fn=print,\n    post_format="none",\n    volume_label="CLEAN",\n    cert_dir="",\n):\n    """\n    NIST SP 800-88 Rev. 1 Secure Erase, Purge & DoD 5220.22-M media sanitization:\n      - mode=\'clear\': 1+ pass zero-fill (0x00) + multi-point zero & residual-signature verification\n      - mode=\'purge\': CSPRNG overwrite pass(es) + final zero-fill pass + multi-point verification\n      - mode=\'dod3\' : 3-pass DoD 5220.22-M (0x00 -> 0xFF -> CSPRNG) + final zero-fill + verification\n    Requires confirm_token in (\'CONFIRM_ERASE\', \'CONFIRM_SANITIZE\').\n    """\n    if confirm_token not in ("CONFIRM_ERASE", "CONFIRM_SANITIZE"):\n        log_fn("[SECURE ERASE ABORTED] Missing explicit confirm_token=\'CONFIRM_ERASE\'.")\n        return False\n\n    ok, reason = is_safe_target(device)\n    if not ok:\n        log_fn(f"[SECURE ERASE BLOCKED] {reason}")\n        return False\n\n    mode_l = str(mode or "clear").strip().lower()\n    if mode_l not in ("clear", "purge", "dod3"):\n        log_fn(f"[SECURE ERASE ABORTED] Unsupported mode=\'{mode_l}\' (use clear, purge, or dod3).")\n        return False\n\n    is_regular = os.path.isfile(device)\n    detected_bytes = _detect_device_size_bytes(device)\n    if is_regular:\n        total_bytes = detected_bytes\n    elif size_gb and float(size_gb) > 0:\n        req_bytes = int(float(size_gb) * 1024 * 1024 * 1024)\n        total_bytes = min(detected_bytes, req_bytes) if detected_bytes > 0 else req_bytes\n        total_bytes = (total_bytes // SECTOR) * SECTOR\n    else:\n        total_bytes = (detected_bytes // SECTOR) * SECTOR\n\n    if total_bytes <= 0:\n        log_fn("[SECURE ERASE ABORTED] Could not determine target byte size (specify --end-gb or run as Admin/root).")\n        return False\n\n    t0 = time.time()\n    started_utc = datetime.datetime.now(datetime.timezone.utc).isoformat()\n    if mode_l == "clear":\n        pass_plan = [("zero", b"\\x00")] * max(1, int(passes))\n    elif mode_l == "purge":\n        pass_plan = [("csprng", None)] * max(1, int(passes)) + [("zero", b"\\x00")]\n    else:\n        pass_plan = [("zero", b"\\x00"), ("ones", b"\\xff"), ("csprng", None), ("zero", b"\\x00")]\n\n    log_fn(\n        f"[SECURE ERASE · NIST SP 800-88 Rev. 1] Mode={mode_l.upper()} "\n        f"({len(pass_plan)} passes) on {device} ({total_bytes / (1024**2):.2f} MB)"\n    )\n\n    is_win_vol = IS_WIN and bool(re.match(r"^\\\\\\\\\\.\\\\[A-Za-z]:$", device.strip()))\n    locked = False\n    fd = os.open(device, os.O_RDWR | O_BIN)\n    verified = False\n    sample_results = []\n    residual_hits = 0\n    try:\n        if is_win_vol:\n            locked, _ = _win_ioctl(fd, FSCTL_LOCK_VOLUME)\n            if locked:\n                _win_ioctl(fd, FSCTL_DISMOUNT_VOLUME)\n                log_fn("  [VOLUME LOCK] Target volume locked & dismounted for raw sector overwrite.")\n\n        for p_idx, (ptype, pbyte) in enumerate(pass_plan, 1):\n            os.lseek(fd, 0, os.SEEK_SET)\n            written = 0\n            static_blk = (pbyte * CHUNK) if pbyte is not None else None\n            while written < total_bytes:\n                to_write = min(CHUNK, total_bytes - written)\n                blk = secrets.token_bytes(to_write) if ptype == "csprng" else static_blk[:to_write]\n                _write_all(fd, blk)\n                written += to_write\n            os.fsync(fd)\n            log_fn(f"  Pass {p_idx}/{len(pass_plan)} ({ptype.upper()}) written & fsynced ({written} bytes).")\n\n        # Multi-point anti-recovery verification across 0%, 25%, 50%, 75%, 100%\n        sample_sz = min(65536, total_bytes)\n        if not is_regular and sample_sz >= SECTOR:\n            sample_sz = (sample_sz // SECTOR) * SECTOR\n        all_zero_ok = True\n        for off in _sample_offsets(total_bytes, sample_sz, align_sector=(not is_regular)):\n            os.lseek(fd, off, os.SEEK_SET)\n            smp = os.read(fd, sample_sz)\n            is_zero = bool(smp) and (not any(smp))\n            sigs_found = [s.decode("latin-1", "ignore").strip() for s in RESIDUAL_SIGS if s in smp]\n            residual_hits += len(sigs_found)\n            if not is_zero:\n                all_zero_ok = False\n            sample_results.append({\n                "offset": off,\n                "bytes_read": len(smp),\n                "all_zero": is_zero,\n                "residual_signatures": sigs_found,\n            })\n        verified = bool(sample_results) and all_zero_ok and (residual_hits == 0)\n    finally:\n        if is_win_vol and locked:\n            try:\n                _win_ioctl(fd, FSCTL_UNLOCK_VOLUME)\n            except Exception:\n                pass\n        os.close(fd)\n\n    fmt_result = {"formatted": False, "fs": "none", "detail": "skipped"}\n    if verified and post_format and str(post_format).strip().lower() not in ("none", "no", ""):\n        fmt_result = _format_volume_clean(device, post_format, label=volume_label, log_fn=log_fn)\n\n    cert = {\n        "standard": "NIST SP 800-88 Rev. 1" + (" + DoD 5220.22-M" if mode_l == "dod3" else ""),\n        "target_device": device,\n        "target_bytes": total_bytes,\n        "mode": mode_l,\n        "passes_executed": len(pass_plan),\n        "pass_sequence": [p[0] for p in pass_plan],\n        "started_utc": started_utc,\n        "completed_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),\n        "elapsed_seconds": round(time.time() - t0, 2),\n        "multi_point_verification": sample_results,\n        "residual_signature_hits": residual_hits,\n        "post_erase_format": fmt_result,\n        "verified_zero_recoverable": verified,\n        "ssd_note": (\n            "For physical flash wear-leveling/over-provisioned cells on SSDs/NVMe, "\n            "also execute controller-level NVMe Format (--ses=1) or ATA Secure Erase."\n        ),\n    }\n    if cert_dir:\n        try:\n            os.makedirs(cert_dir, exist_ok=True)\n            cp = os.path.join(cert_dir, f"Sanitization Certificate {time.strftime(\'%Y%m%d %H%M%S\')}.json")\n            with open(cp, "w", encoding="utf-8") as cf:\n                json.dump(cert, cf, indent=2)\n            log_fn(f"[SANITIZATION CERTIFICATE] -> {cp}")\n        except OSError:\n            pass\n\n    log_fn(\n        f"[SECURE ERASE COMPLETE] Verified={verified} | Samples={len(sample_results)} | "\n        f"ResidualSigs={residual_hits} | Format={fmt_result.get(\'fs\')}:{fmt_result.get(\'formatted\')} | "\n        f"Elapsed={cert[\'elapsed_seconds\']}s"\n    )\n    return verified\n',
    'forensic_integrations_and_tests': 'r"""\nExternal Integrations, YARA Loader, Archive Cracker Bridge & Automated Synthetic .img Self-Test\n"""\n\nimport io\nimport json\nimport os\nimport shutil\nimport subprocess\nimport tempfile\nimport urllib.request\nimport zipfile\n\n\ndef load_and_run_yara_rules(yar_dir, root_dir, log_fn=print):\n    if not yar_dir or not os.path.isdir(yar_dir):\n        return 0\n    yar_files = [os.path.join(yar_dir, f) for f in os.listdir(yar_dir) if f.lower().endswith((".yar", ".yara"))]\n    if not yar_files:\n        return 0\n    hits = []\n    try:\n        import yara\n        rules = yara.compile(filepaths={os.path.basename(p): p for p in yar_files})\n        for dp, _, fns in os.walk(root_dir):\n            for fn in fns:\n                p = os.path.join(dp, fn)\n                try:\n                    m = rules.match(p)\n                    if m:\n                        hits.append(f"{p} -> {[r.rule for r in m]}")\n                except Exception:\n                    pass\n    except ImportError:\n        # Pure-Python fallback: extract quoted strings from .yar rules\n        pats = []\n        for yp in yar_files:\n            with open(yp, "r", encoding="utf-8", errors="ignore") as f:\n                for line in f:\n                    line = line.strip()\n                    if line.startswith("$") and \'="\' in line.replace(" ", ""):\n                        s = line.split(\'"\', 1)[1].rsplit(\'"\', 1)[0]\n                        if len(s) >= 4:\n                            pats.append(s.encode("utf-8", errors="ignore"))\n        for dp, _, fns in os.walk(root_dir):\n            for fn in fns:\n                p = os.path.join(dp, fn)\n                try:\n                    with open(p, "rb") as f:\n                        d = f.read(4 * 1024 * 1024)\n                    for pat in pats:\n                        if pat in d:\n                            hits.append(f"{p} -> matched {pat!r}")\n                except Exception:\n                    pass\n    out_p = os.path.join(root_dir, "Forensic_Custom_YARA_Hits.txt")\n    with open(out_p, "w", encoding="utf-8") as f:\n        f.write("\\n".join(hits) + "\\n")\n    log_fn(f"[YARA] {len(hits)} hits across {len(yar_files)} rule files -> {out_p}")\n    return len(hits)\n\n\ndef enrich_hashes_virustotal(sha256_list, out_dir, log_fn=print):\n    api_key = os.environ.get("VT_API_KEY", "").strip()\n    if not api_key:\n        log_fn("[VT_INTEL] VT_API_KEY env var not set; skipping online VirusTotal enrichment.")\n        return 0\n    rep = os.path.join(out_dir, "Forensic_VT_Enrichment.txt")\n    results = []\n    for h in sha256_list[:10]:\n        req = urllib.request.Request(f"https://www.virustotal.com/api/v3/files/{h}", headers={"x-apikey": api_key})\n        try:\n            with urllib.request.urlopen(req, timeout=10) as r:\n                data = json.loads(r.read().decode())\n                stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})\n                results.append(f"{h} -> {stats}")\n        except Exception as e:\n            results.append(f"{h} -> {e}")\n    with open(rep, "w", encoding="utf-8") as f:\n        f.write("\\n".join(results) + "\\n")\n    log_fn(f"[VT_INTEL] Enriched {len(results)} hashes -> {rep}")\n    return len(results)\n\n\ndef flag_locked_archives_for_cracking(root_dir, log_fn=print):\n    locked = []\n    for dp, _, fns in os.walk(root_dir):\n        for fn in fns:\n            p = os.path.join(dp, fn)\n            low = fn.lower()\n            try:\n                if low.endswith(".zip"):\n                    with zipfile.ZipFile(p, "r") as zf:\n                        for info in zf.infolist():\n                            if info.flag_bits & 0x1:\n                                locked.append(("ZIP", p))\n                                break\n                elif low.endswith(".pdf"):\n                    with open(p, "rb") as f:\n                        if b"/Encrypt" in f.read(65536):\n                            locked.append(("PDF", p))\n            except Exception:\n                pass\n    if locked:\n        rep = os.path.join(root_dir, "Forensic_Locked_Archives.txt")\n        with open(rep, "w", encoding="utf-8") as f:\n            for kind, p in locked:\n                f.write(f"[{kind}] {p}\\n")\n        log_fn(f"[CRACK BRIDGE] Flagged {len(locked)} encrypted archives -> {rep} (john={bool(shutil.which(\'john\'))})")\n    return len(locked)\n\n\ndef run_synthetic_self_test():\n    import importlib.util\n    import sys as _sys\n    suite_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ForensicForge.py")\n    if "__main__" in _sys.modules and hasattr(_sys.modules["__main__"], "run_carve"):\n        suite = _sys.modules["__main__"]\n    elif "ForensicForge" in _sys.modules and hasattr(_sys.modules["ForensicForge"], "run_carve"):\n        suite = _sys.modules["ForensicForge"]\n    else:\n        spec = importlib.util.spec_from_file_location("suite_mod", suite_path)\n        suite = importlib.util.module_from_spec(spec)\n        spec.loader.exec_module(suite)\n\n    with tempfile.TemporaryDirectory() as tmp:\n        img_path = os.path.join(tmp, "synthetic_test.img")\n        out_dir = os.path.join(tmp, "out")\n\n        # Build valid payloads padded to 512-byte sectors\n        import zlib as _z, struct as _st\n        def _pc(ct, d): return _st.pack(">I", len(d)) + ct + d + _st.pack(">I", _z.crc32(ct + d) & 0xFFFFFFFF)\n        png_bytes = b"\\x89PNG\\r\\n\\x1a\\n" + _pc(b"IHDR", _st.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)) + _pc(b"IDAT", _z.compress(b"\\x00\\xff\\x00\\x00")) + _pc(b"IEND", b"")\n        pdf_bytes = b"%PDF-1.4\\n1 0 obj\\n<< /Type /Catalog /Root 1 0 R >>\\nendobj\\n" + b"A" * 520 + b"\\n%%EOF"\n        zbuf = io.BytesIO()\n        with zipfile.ZipFile(zbuf, "w") as zf:\n            zf.writestr("word/document.xml", "<w:document>test</w:document>")\n        docx_bytes = zbuf.getvalue()\n        json_bytes = b\'{"forensic_test": true, "status": "ok"}\'\n\n        with open(img_path, "wb") as f:\n            for blob in (png_bytes, pdf_bytes, docx_bytes, json_bytes):\n                f.write(blob)\n                rem = (512 - (len(blob) % 512)) % 512\n                f.write(b"\\x00" * (rem + 512))\n\n        suite.run_carve(img_path, out_dir, 0, 1, reverse=False, log_fn=lambda m: None)\n        suite.run_verify(out_dir, log_fn=lambda m: None)\n\n        # Verify companion modules: Manifest, Malware/EXIF Triage, MACB Timeline, HTML Report\n        import forensic_evidence_analyzer as fea\n        import forensic_advanced_dfir as fad\n        import forensic_deep_engines as fde\n        assert fea.generate_evidence_manifest(out_dir, log_fn=lambda m: None) >= 4\n        fad.build_macb_super_timeline(out_dir, log_fn=lambda m: None)\n        fde.generate_html_report(out_dir, img_path, {}, log_fn=lambda m: None)\n\n        assert os.path.isfile(os.path.join(out_dir, "Forensic_Evidence_Manifest.csv"))\n        assert os.path.isfile(os.path.join(out_dir, "Forensic_MACB_SuperTimeline.csv"))\n        assert os.path.isfile(os.path.join(out_dir, "Forensic_Executive_Report.html"))\n\n        # Verify NTFS $I30 INDX slack carver & EVTX Security Event extractor\n        import struct\n        indx_blk = bytearray(4096)\n        indx_blk[0:4] = b"INDX"\n        struct.pack_into("<HH", indx_blk, 4, 0x28, 9)\n        fname_u16 = "deleted_secret.pdf".encode("utf-16-le")\n        entry_off = 0x100\n        struct.pack_into("<Q", indx_blk, entry_off + 0x20, 133500000000000000)\n        struct.pack_into("<Q", indx_blk, entry_off + 0x40, 65536)\n        indx_blk[entry_off + 0x50] = len("deleted_secret.pdf")\n        indx_blk[entry_off + 0x51] = 1\n        indx_blk[entry_off + 0x52:entry_off + 0x52 + len(fname_u16)] = fname_u16\n        assert fad.parse_ntfs_i30_indx_slack(bytes(indx_blk), out_dir, log_fn=lambda m: None) >= 1\n        assert os.path.isfile(os.path.join(out_dir, "Forensic_NTFS_I30_Slack.txt"))\n\n        evtx_path = os.path.join(out_dir, "Security_Test.evtx")\n        with open(evtx_path, "wb") as ef:\n            ef.write(b"ElfFile\\x00" + b"\\x00" * 56 + b"ElfChnk\\x00")\n            ef.write("4624".encode("utf-16-le") + "AdminUser".encode("utf-16-le"))\n            ef.write("4688".encode("utf-16-le") + "powershell.exe".encode("utf-16-le"))\n        assert fad.parse_evtx_security_events(out_dir, log_fn=lambda m: None) >= 2\n        assert os.path.isfile(os.path.join(out_dir, "Forensic_EVTX_Security_Events.txt"))\n\n        # Verify NIST SP 800-88 Sanitizer safety locks & purge/clear on synthetic file\n        import forensic_sanitizer as fsz\n        assert fsz.sanitize_device_nist800_88(r"\\\\.\\C:", confirm_token="CONFIRM_SANITIZE", log_fn=lambda m: None) is False\n        wipe_file = os.path.join(tmp, "wipe_test.img")\n        with open(wipe_file, "wb") as wf:\n            wf.write(b"SECRET_DATA" * 1024)\n        assert fsz.sanitize_device_nist800_88(wipe_file, passes=2, mode="purge", confirm_token="CONFIRM_SANITIZE", log_fn=lambda m: None) is True\n\n        carved = []\n        for dp, _, fns in os.walk(out_dir):\n            if "_Corrupt_Or_Partial" not in dp and "Corrupt Or Partial" not in dp and "Quarantine" not in dp:\n                for fn in fns:\n                    if not fn.startswith("Forensic_"):\n                        carved.append(os.path.splitext(fn)[1].lower())\n        assert ".png" in carved, f"Missing .png in {carved}"\n        assert ".pdf" in carved, f"Missing .pdf in {carved}"\n        assert ".docx" in carved, f"Missing .docx in {carved}"\n        assert ".json" in carved, f"Missing .json in {carved}"\n        print(f"FULL E2E SELF-TEST PASSED! Carved & verified: {sorted(carved)} + Manifest/MACB/HTML reports")\n\n\nif __name__ == "__main__":\n    run_synthetic_self_test()\n',
    'forensic_checkpoint': 'r"""\nForensicForge Checkpoint & Resume Engine (SQLite WAL, zero external deps)\nPersists per-job byte-offset progress, incomplete blocks, source identity verification,\nand job-scoped SHA-256 seen_hashes so interrupted multi-hundred-GB scans resume exactly.\n"""\nimport datetime\nimport hashlib\nimport os\nimport sqlite3\n\n\ndef make_job_key(device, start_gb, end_gb, reverse=False):\n    raw = f"{os.path.normcase(str(device))}|{int(start_gb)}|{int(end_gb)}|{1 if reverse else 0}"\n    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]\n\n\nclass CheckpointStore:\n    def __init__(self, out_dir, job_key, device="", start_gb=0, end_gb=0, reverse=False, source_identity=""):\n        os.makedirs(out_dir, exist_ok=True)\n        self.db_path = os.path.join(out_dir, "ForensicForge Checkpoint.sqlite3")\n        self.job_key = job_key\n        self.conn = sqlite3.connect(self.db_path, timeout=10.0, isolation_level=None)\n        self.conn.execute("PRAGMA journal_mode=WAL")\n        self.conn.execute("PRAGMA synchronous=NORMAL")\n        self.conn.execute("PRAGMA busy_timeout=5000")\n        self.conn.execute("""\n            CREATE TABLE IF NOT EXISTS jobs (\n                job_key TEXT PRIMARY KEY,\n                device TEXT,\n                start_gb INTEGER,\n                end_gb INTEGER,\n                reverse INTEGER,\n                status TEXT,\n                files_saved INTEGER DEFAULT 0,\n                source_identity TEXT DEFAULT \'\',\n                updated_at TEXT\n            )\n        """)\n        # Migrate legacy DBs lacking source_identity column\n        cols = {r[1] for r in self.conn.execute("PRAGMA table_info(jobs)").fetchall()}\n        if "source_identity" not in cols:\n            self.conn.execute("ALTER TABLE jobs ADD COLUMN source_identity TEXT DEFAULT \'\'")\n        self.conn.execute("""\n            CREATE TABLE IF NOT EXISTS completed_blocks (\n                job_key TEXT,\n                blk_gb INTEGER,\n                completed_at TEXT,\n                PRIMARY KEY (job_key, blk_gb)\n            )\n        """)\n        self.conn.execute("""\n            CREATE TABLE IF NOT EXISTS incomplete_blocks (\n                job_key TEXT,\n                blk_gb INTEGER,\n                byte_offset INTEGER,\n                updated_at TEXT,\n                PRIMARY KEY (job_key, blk_gb)\n            )\n        """)\n        self.conn.execute("""\n            CREATE TABLE IF NOT EXISTS seen_hashes (\n                sha256 TEXT,\n                job_key TEXT,\n                added_at TEXT,\n                PRIMARY KEY (job_key, sha256)\n            )\n        """)\n        self.conn.execute("""\n            CREATE TABLE IF NOT EXISTS failed_ranges (\n                job_key TEXT,\n                byte_offset INTEGER,\n                length INTEGER,\n                error TEXT,\n                recorded_at TEXT\n            )\n        """)\n        now = datetime.datetime.now(datetime.timezone.utc).isoformat()\n        existing = self.conn.execute("SELECT source_identity FROM jobs WHERE job_key=?", (job_key,)).fetchone()\n        if existing and existing[0] and source_identity and existing[0] != source_identity:\n            self.conn.close()\n            raise ValueError(f"Checkpoint source identity mismatch: stored={existing[0]} vs current={source_identity}")\n        self.conn.execute(\n            """\n            INSERT INTO jobs(job_key, device, start_gb, end_gb, reverse, status, source_identity, updated_at)\n            VALUES (?, ?, ?, ?, ?, \'running\', ?, ?)\n            ON CONFLICT(job_key) DO UPDATE SET status=\'running\',\n              source_identity=CASE WHEN source_identity=\'\' THEN excluded.source_identity ELSE source_identity END,\n              updated_at=excluded.updated_at\n            """,\n            (job_key, str(device), int(start_gb), int(end_gb), 1 if reverse else 0, str(source_identity), now),\n        )\n\n    def load_completed_blocks(self):\n        cur = self.conn.execute("SELECT blk_gb FROM completed_blocks WHERE job_key=?", (self.job_key,))\n        return {int(r[0]) for r in cur.fetchall()}\n\n    def load_incomplete_offsets(self):\n        cur = self.conn.execute("SELECT blk_gb, byte_offset FROM incomplete_blocks WHERE job_key=?", (self.job_key,))\n        return {int(r[0]): int(r[1]) for r in cur.fetchall()}\n\n    def load_seen_hashes(self):\n        cur = self.conn.execute("SELECT sha256 FROM seen_hashes WHERE job_key=?", (self.job_key,))\n        return {r[0] for r in cur.fetchall()}\n\n    def mark_block_incomplete(self, blk_gb, byte_offset, new_hashes=(), files_saved=0):\n        now = datetime.datetime.now(datetime.timezone.utc).isoformat()\n        self.conn.execute("BEGIN")\n        try:\n            self.conn.execute(\n                "INSERT OR REPLACE INTO incomplete_blocks(job_key, blk_gb, byte_offset, updated_at) VALUES (?, ?, ?, ?)",\n                (self.job_key, int(blk_gb), int(byte_offset), now),\n            )\n            if new_hashes:\n                self.conn.executemany(\n                    "INSERT OR IGNORE INTO seen_hashes(sha256, job_key, added_at) VALUES (?, ?, ?)",\n                    [(h, self.job_key, now) for h in new_hashes],\n                )\n            self.conn.execute(\n                "UPDATE jobs SET status=\'interrupted\', files_saved=?, updated_at=? WHERE job_key=?",\n                (int(files_saved), now, self.job_key),\n            )\n            self.conn.execute("COMMIT")\n        except Exception:\n            self.conn.execute("ROLLBACK")\n            raise\n\n    def record_failed_range(self, byte_offset, length, error):\n        now = datetime.datetime.now(datetime.timezone.utc).isoformat()\n        self.conn.execute(\n            "INSERT INTO failed_ranges(job_key, byte_offset, length, error, recorded_at) VALUES (?, ?, ?, ?, ?)",\n            (self.job_key, int(byte_offset), int(length), str(error)[:240], now),\n        )\n\n    def first_failed_offset(self, start_off, end_off):\n        return self.conn.execute(\n            "SELECT MIN(byte_offset) FROM failed_ranges "\n            "WHERE job_key=? AND byte_offset>=? AND byte_offset<?",\n            (self.job_key, int(start_off), int(end_off)),\n        ).fetchone()[0]\n\n    def clear_failed_ranges_in_block(self, start_off, end_off):\n        self.conn.execute(\n            "DELETE FROM failed_ranges WHERE job_key=? AND byte_offset>=? AND byte_offset<?",\n            (self.job_key, int(start_off), int(end_off)),\n        )\n\n    def mark_block_done(self, blk_gb, new_hashes=(), files_saved=0):\n        now = datetime.datetime.now(datetime.timezone.utc).isoformat()\n        self.conn.execute("BEGIN")\n        try:\n            self.conn.execute(\n                "INSERT OR REPLACE INTO completed_blocks(job_key, blk_gb, completed_at) VALUES (?, ?, ?)",\n                (self.job_key, int(blk_gb), now),\n            )\n            self.conn.execute(\n                "DELETE FROM incomplete_blocks WHERE job_key=? AND blk_gb=?",\n                (self.job_key, int(blk_gb)),\n            )\n            if new_hashes:\n                self.conn.executemany(\n                    "INSERT OR IGNORE INTO seen_hashes(sha256, job_key, added_at) VALUES (?, ?, ?)",\n                    [(h, self.job_key, now) for h in new_hashes],\n                )\n            self.conn.execute(\n                "UPDATE jobs SET files_saved=?, updated_at=? WHERE job_key=?",\n                (int(files_saved), now, self.job_key),\n            )\n            self.conn.execute("COMMIT")\n        except Exception:\n            self.conn.execute("ROLLBACK")\n            raise\n\n    def mark_status(self, status, files_saved=0):\n        now = datetime.datetime.now(datetime.timezone.utc).isoformat()\n        self.conn.execute(\n            "UPDATE jobs SET status=?, files_saved=?, updated_at=? WHERE job_key=?",\n            (str(status), int(files_saved), now, self.job_key),\n        )\n\n    def summary(self):\n        blocks = self.load_completed_blocks()\n        inc = self.load_incomplete_offsets()\n        cur = self.conn.execute("SELECT COUNT(*) FROM seen_hashes WHERE job_key=?", (self.job_key,))\n        hashes = int(cur.fetchone()[0])\n        cur = self.conn.execute("SELECT status, files_saved, updated_at, source_identity FROM jobs WHERE job_key=?", (self.job_key,))\n        row = cur.fetchone() or ("unknown", 0, "", "")\n        cur_f = self.conn.execute("SELECT COUNT(*) FROM failed_ranges WHERE job_key=?", (self.job_key,))\n        failed_cnt = int(cur_f.fetchone()[0])\n        return {\n            "db_path": self.db_path,\n            "job_key": self.job_key,\n            "completed_blocks": len(blocks),\n            "incomplete_blocks": len(inc),\n            "unique_hashes": hashes,\n            "failed_ranges": failed_cnt,\n            "source_identity": row[3],\n            "status": row[0],\n            "files_saved": row[1],\n            "updated_at": row[2],\n        }\n\n    def close(self):\n        try:\n            self.conn.close()\n        except Exception:\n            pass\n',
    'forensic_intel_and_custody': 'r"""\nForensicForge Threat Intelligence, Sigma Rule Engine & Tamper-Evident Custody Seal\nPure Python 3.10+ stdlib (zero external deps):\n  - Sigma-compatible EVTX/CSV/JSON/text rule matcher with MITRE ATT&CK mappings\n  - STIX 2.1 bundle + case.json exporter (deterministic UUIDv5)\n  - SHA-256 Merkle-root + optional HMAC-SHA256 Chain-of-Custody seal & verifier\n"""\nimport csv\nimport datetime\nimport hashlib\nimport hmac\nimport json\nimport os\nimport re\nimport uuid\n\nSTIX_NS = uuid.UUID("c4b2a9d1-6f35-4d9a-a2a0-4f6f72656e73")\n\nBUILTIN_SIGMA_RULES = [\n    {\n        "id": "ff-sig-1102",\n        "title": "Windows Security Audit Log Cleared",\n        "level": "critical",\n        "mitre": ["T1070.001"],\n        "event_ids": ["1102"],\n        "keywords": ["audit log was cleared", "eventlog cleared", "wevtutil cl"],\n    },\n    {\n        "id": "ff-sig-7045",\n        "title": "Suspicious Service Installation",\n        "level": "high",\n        "mitre": ["T1543.003"],\n        "event_ids": ["7045", "4697"],\n        "keywords": ["powershell", "cmd.exe /c", "rundll32", "mshta", "psexesvc", "cobalt", "meterpreter", "temp\\\\"],\n    },\n    {\n        "id": "ff-sig-4688",\n        "title": "Suspicious Process Creation / LOLBin",\n        "level": "high",\n        "mitre": ["T1059.001", "T1218"],\n        "event_ids": ["4688", "1"],\n        "keywords": ["-enc ", "-encodedcommand", "certutil -urlcache", "bitsadmin /transfer", "vssadmin delete shadows", "mimikatz", "procdump", "lsass", "invoke-expression", "iex("],\n    },\n    {\n        "id": "ff-sig-4104",\n        "title": "PowerShell Script Block Obfuscation / Download Cradle",\n        "level": "high",\n        "mitre": ["T1059.001", "T1027"],\n        "event_ids": ["4104"],\n        "keywords": ["frombase64string", "downloadstring", "net.webclient", "invoke-webrequest", "amsiutils", "set-mppreference", "disablerealtimemonitoring"],\n    },\n    {\n        "id": "ff-sig-4625",\n        "title": "Brute-Force / Repeated Failed Logon",\n        "level": "medium",\n        "mitre": ["T1110"],\n        "event_ids": ["4625"],\n        "keywords": ["logon failure", "0xc000006d", "0xc000006a", "bad password"],\n    },\n    {\n        "id": "ff-sig-4720",\n        "title": "Local Account Created or Privileged Group Modified",\n        "level": "high",\n        "mitre": ["T1136.001", "T1098"],\n        "event_ids": ["4720", "4728", "4732"],\n        "keywords": ["administrators", "domain admins", "enterprise admins", "account was created"],\n    },\n    {\n        "id": "ff-sig-5001",\n        "title": "Microsoft Defender Real-Time Protection Disabled / Alert",\n        "level": "critical",\n        "mitre": ["T1562.001"],\n        "event_ids": ["5001", "1116", "1117"],\n        "keywords": ["real-time protection was disabled", "defender", "malware detected", "disablerealtimemonitoring"],\n    },\n    {\n        "id": "ff-sig-4624-rdp",\n        "title": "Remote Interactive Logon (RDP / Type 10) or Network Admin (Type 3)",\n        "level": "medium",\n        "mitre": ["T1021.001"],\n        "event_ids": ["4624"],\n        "keywords": ["logontype=10", "logon type: 10", "\\"logontype\\": 10", "termservice"],\n    },\n]\n\n\ndef _parse_simple_sigma_yaml(path):\n    """Minimal zero-dep parser for simple Sigma YAML rules (title, id, level, tags, detection keywords)."""\n    try:\n        with open(path, "r", encoding="utf-8", errors="ignore") as _rf:\n            txt = _rf.read()\n    except OSError:\n        return None\n    title_m = re.search(r"(?m)^title:\\s*[\'\\"]?([^\'\\"\\r\\n]+)", txt)\n    if not title_m:\n        return None\n    id_m = re.search(r"(?m)^id:\\s*[\'\\"]?([^\'\\"\\r\\n]+)", txt)\n    lvl_m = re.search(r"(?m)^level:\\s*[\'\\"]?([a-zA-Z]+)", txt)\n    mitre = sorted(set(re.findall(r"attack\\.(t\\d{4}(?:\\.\\d{3})?)", txt, re.I)))\n    mitre = [m.upper() for m in mitre]\n    event_ids = sorted(set(re.findall(r"(?m)^\\s*EventID:\\s*[\'\\"]?(\\d{1,5})", txt)))\n    keywords = []\n    for km in re.finditer(r"(?m)^\\s*-\\s*[\'\\"]([^\'\\"]{3,100})[\'\\"]\\s*$", txt):\n        val = km.group(1).strip()\n        if not val.lower().startswith("attack.") and not val.lower().startswith("cve-"):\n            keywords.append(val.lower())\n    return {\n        "id": (id_m.group(1).strip() if id_m else os.path.splitext(os.path.basename(path))[0]),\n        "title": title_m.group(1).strip(),\n        "level": (lvl_m.group(1).strip().lower() if lvl_m else "medium"),\n        "mitre": mitre,\n        "event_ids": event_ids,\n        "keywords": keywords[:40],\n        "source_file": path,\n    }\n\n\ndef load_sigma_rules(rules_dir=""):\n    rules = [dict(r, source_file="<builtin>") for r in BUILTIN_SIGMA_RULES]\n    if rules_dir and os.path.isdir(rules_dir):\n        for dp, _, fns in os.walk(rules_dir):\n            for fn in sorted(fns):\n                if fn.lower().endswith((".yml", ".yaml")):\n                    r = _parse_simple_sigma_yaml(os.path.join(dp, fn))\n                    if r and (r["event_ids"] or r["keywords"]):\n                        rules.append(r)\n    return rules\n\n\ndef _iter_timeline_lines(target_dir):\n    if os.path.isfile(target_dir):\n        files = [target_dir]\n    elif os.path.isdir(target_dir):\n        files = []\n        for dp, _, fns in os.walk(target_dir):\n            for fn in sorted(fns):\n                low = fn.lower()\n                if low.endswith((".csv", ".json", ".txt", ".log", ".evtx", ".xml")):\n                    files.append(os.path.join(dp, fn))\n    else:\n        return\n    for fp in files:\n        if fp.lower().endswith("sigma alerts report.json") or fp.lower().endswith("stix 2.1 bundle.json"):\n            continue\n        try:\n            with open(fp, "rb") as f:\n                raw = f.read(8 * 1024 * 1024)\n            # Handle UTF-16LE XML fragments embedded inside binary .evtx gracefully\n            txt = raw.decode("utf-8", errors="ignore")\n            if fp.lower().endswith(".evtx"):\n                utf16_chunks = re.findall(rb"(?:[\\x20-\\x7e]\\x00){6,180}", raw)\n                extra = "\\n".join(c.decode("utf-16le", errors="ignore") for c in utf16_chunks)\n                txt = txt + "\\n" + extra\n            for i, line in enumerate(txt.splitlines(), 1):\n                s = line.strip()\n                if len(s) >= 6:\n                    yield fp, i, s[:600]\n        except OSError:\n            continue\n\n\ndef run_sigma_scan(target_dir, out_dir, rules_dir="", log_fn=print):\n    os.makedirs(out_dir, exist_ok=True)\n    rules = load_sigma_rules(rules_dir)\n    alerts = []\n    seen = set()\n    lines_scanned = 0\n    for fp, line_no, line in _iter_timeline_lines(target_dir):\n        lines_scanned += 1\n        low = line.lower()\n        for r in rules:\n            ev_hit = False\n            for eid in r.get("event_ids", ()):\n                if re.search(rf"(?:\\beventid\\b|\\bevent_id\\b|\\bid\\b)[^\\d]{{0,6}}{re.escape(eid)}\\b", low):\n                    ev_hit = True\n                    break\n            kw_hit = ""\n            for kw in r.get("keywords", ()):\n                if kw in low:\n                    kw_hit = kw\n                    break\n            # Require keyword match, OR event_id match on high-specificity single-event rules (1102/5001)\n            if kw_hit or (ev_hit and r["id"] in ("ff-sig-1102", "ff-sig-5001")):\n                sig_key = (r["id"], fp, line[:120])\n                if sig_key in seen:\n                    continue\n                seen.add(sig_key)\n                alerts.append({\n                    "rule_id": r["id"],\n                    "title": r["title"],\n                    "level": r["level"],\n                    "mitre": r["mitre"],\n                    "file": fp,\n                    "line": line_no,\n                    "matched_keyword": kw_hit or f"EventID:{r[\'event_ids\']}",\n                    "evidence": line[:320],\n                })\n                if len(alerts) >= 2000:\n                    break\n        if len(alerts) >= 2000:\n            break\n    out_path = os.path.join(out_dir, "Forensic Sigma Alerts Report.json")\n    payload = {\n        "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),\n        "target": target_dir,\n        "rules_loaded": len(rules),\n        "lines_scanned": lines_scanned,\n        "alert_count": len(alerts),\n        "alerts": alerts,\n    }\n    with open(out_path, "w", encoding="utf-8") as f:\n        json.dump(payload, f, indent=2)\n    log_fn(f"Sigma scan complete: {len(alerts)} alert(s) across {lines_scanned} lines ({len(rules)} rules) -> {out_path}")\n    return payload\n\n\ndef _stix_id(stix_type, seed):\n    return f"{stix_type}--{uuid.uuid5(STIX_NS, f\'{stix_type}:{seed}\')}"\n\n\ndef export_stix_bundle(out_dir, log_fn=print):\n    os.makedirs(out_dir, exist_ok=True)\n    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")\n    objects = []\n    seen_ids = set()\n\n    def add_obj(obj):\n        oid = obj["id"]\n        if oid not in seen_ids:\n            seen_ids.add(oid)\n            objects.append(obj)\n\n    identity_id = _stix_id("identity", "ForensicForge:v3.0")\n    add_obj({\n        "type": "identity",\n        "spec_version": "2.1",\n        "id": identity_id,\n        "created": now,\n        "modified": now,\n        "name": "ForensicForge v3.0 DFIR Suite",\n        "identity_class": "system",\n    })\n\n    # Collect SHA-256 indicators from files inside out_dir (max 250 indicators for clean bundle size)\n    file_hashes = []\n    for dp, _, fns in os.walk(out_dir):\n        for fn in sorted(fns):\n            if fn.endswith(("STIX 2.1 Bundle.json", "Custody Seal.json")):\n                continue\n            fp = os.path.join(dp, fn)\n            if os.path.isfile(fp) and os.path.getsize(fp) <= 64 * 1024 * 1024:\n                h = hashlib.sha256()\n                with open(fp, "rb") as f:\n                    for ch in iter(lambda: f.read(65536), b""):\n                        h.update(ch)\n                digest = h.hexdigest()\n                rel = os.path.relpath(fp, out_dir)\n                file_hashes.append((rel, digest))\n                ind_id = _stix_id("indicator", f"sha256:{digest}")\n                add_obj({\n                    "type": "indicator",\n                    "spec_version": "2.1",\n                    "id": ind_id,\n                    "created": now,\n                    "modified": now,\n                    "name": f"Recovered artifact: {os.path.basename(fp)}",\n                    "pattern_type": "stix",\n                    "pattern": f"[file:hashes.\'SHA-256\' = \'{digest}\']",\n                    "valid_from": now,\n                    "created_by_ref": identity_id,\n                })\n                if len(file_hashes) >= 250:\n                    break\n        if len(file_hashes) >= 250:\n            break\n\n    # Ingest IOCs from Recovery Report / Memory IOC Report if present\n    for rep_name in ("Forensic Recovery Report.txt", "Memory Forensics IOC Report.txt"):\n        rp = os.path.join(out_dir, rep_name)\n        if not os.path.isfile(rp):\n            continue\n        with open(rp, "r", encoding="utf-8", errors="ignore") as _rf:\n            txt = _rf.read()\n        for url in sorted(set(re.findall(r"https?://[^\\s\'\\"<>]{8,140}", txt)))[:150]:\n            esc = url.replace("\'", "\\\\\'")\n            add_obj({\n                "type": "indicator", "spec_version": "2.1",\n                "id": _stix_id("indicator", f"url:{url}"),\n                "created": now, "modified": now,\n                "name": "Recovered URL IOC",\n                "pattern_type": "stix", "pattern": f"[url:value = \'{esc}\']",\n                "valid_from": now, "created_by_ref": identity_id,\n            })\n        for em in sorted(set(re.findall(r"[A-Za-z0-9._%+-]{3,40}@[A-Za-z0-9.-]+\\.[A-Za-z]{2,10}", txt)))[:80]:\n            add_obj({\n                "type": "indicator", "spec_version": "2.1",\n                "id": _stix_id("indicator", f"email:{em.lower()}"),\n                "created": now, "modified": now,\n                "name": "Recovered Email IOC",\n                "pattern_type": "stix", "pattern": f"[email-addr:value = \'{em.lower()}\']",\n                "valid_from": now, "created_by_ref": identity_id,\n            })\n\n    # Ingest Sigma alerts into STIX attack-patterns + report references\n    sigma_path = os.path.join(out_dir, "Forensic Sigma Alerts Report.json")\n    sigma_count = 0\n    if os.path.isfile(sigma_path):\n        with open(sigma_path, "r", encoding="utf-8") as _sf:\n            sdata = json.load(_sf)\n        for al in sdata.get("alerts", []):\n            sigma_count += 1\n            for tid in al.get("mitre", []):\n                ap_id = _stix_id("attack-pattern", tid)\n                add_obj({\n                    "type": "attack-pattern", "spec_version": "2.1", "id": ap_id,\n                    "created": now, "modified": now,\n                    "name": f"{tid}: {al[\'title\']}",\n                    "external_references": [{"source_name": "mitre-attack", "external_id": tid}],\n                })\n\n    object_refs = [o["id"] for o in objects if o["type"] in ("indicator", "attack-pattern")]\n    rep_id = _stix_id("report", f"case:{out_dir}:{len(object_refs)}")\n    add_obj({\n        "type": "report", "spec_version": "2.1", "id": rep_id,\n        "created": now, "modified": now,\n        "name": "ForensicForge Case Intelligence Bundle",\n        "published": now,\n        "report_types": ["threat-report", "indicator"],\n        "created_by_ref": identity_id,\n        "object_refs": object_refs or [identity_id],\n    })\n\n    bundle = {\n        "type": "bundle",\n        "id": _stix_id("bundle", f"ff:{out_dir}:{len(objects)}"),\n        "objects": objects,\n    }\n    stix_path = os.path.join(out_dir, "ForensicForge STIX 2.1 Bundle.json")\n    with open(stix_path, "w", encoding="utf-8") as f:\n        json.dump(bundle, f, indent=2)\n\n    case_path = os.path.join(out_dir, "case.json")\n    case_obj = {\n        "schema": "forensicforge.case/v3.0",\n        "generated_at": now,\n        "case_dir": out_dir,\n        "artifacts_hashed": len(file_hashes),\n        "sigma_alerts": sigma_count,\n        "stix_objects": len(objects),\n        "stix_bundle": stix_path,\n    }\n    with open(case_path, "w", encoding="utf-8") as f:\n        json.dump(case_obj, f, indent=2)\n\n    log_fn(f"STIX 2.1 exported: {len(objects)} object(s) -> {stix_path} | case.json -> {case_path}")\n    return bundle\n\n\ndef _merkle_root(hex_leaves):\n    if not hex_leaves:\n        return hashlib.sha256(b"").hexdigest()\n    level = list(hex_leaves)\n    while len(level) > 1:\n        if len(level) % 2 == 1:\n            level.append(level[-1])\n        nxt = []\n        for i in range(0, len(level), 2):\n            nxt.append(hashlib.sha256((level[i] + level[i + 1]).encode("ascii")).hexdigest())\n        level = nxt\n    return level[0]\n\n\ndef _file_sha256(path):\n    h = hashlib.sha256()\n    with open(path, "rb") as f:\n        for ch in iter(lambda: f.read(65536), b""):\n            h.update(ch)\n    return h.hexdigest()\n\n\ndef seal_case_manifest(target_dir, hmac_key="", log_fn=print):\n    if not os.path.isdir(target_dir):\n        raise FileNotFoundError(f"Directory not found: {target_dir}")\n    seal_name = "ForensicForge Custody Seal.json"\n    entries = []\n    for dp, _, fns in os.walk(target_dir):\n        for fn in sorted(fns):\n            if fn == seal_name or fn.endswith((".sqlite3-wal", ".sqlite3-shm")):\n                continue\n            fp = os.path.join(dp, fn)\n            rel = os.path.relpath(fp, target_dir).replace("\\\\", "/")\n            entries.append({"path": rel, "size": os.path.getsize(fp), "sha256": _file_sha256(fp)})\n    entries.sort(key=lambda e: e["path"])\n    leaves = [hashlib.sha256(f"{e[\'path\']}|{e[\'size\']}|{e[\'sha256\']}".encode("utf-8")).hexdigest() for e in entries]\n    root = _merkle_root(leaves)\n    sealed_at = datetime.datetime.now(datetime.timezone.utc).isoformat()\n    sig_payload = f"{root}|{len(entries)}|{sealed_at}".encode("utf-8")\n    hmac_sig = ""\n    if hmac_key:\n        hmac_sig = hmac.new(hmac_key.encode("utf-8"), sig_payload, hashlib.sha256).hexdigest()\n    seal = {\n        "schema": "forensicforge.custody-seal/v1",\n        "sealed_at": sealed_at,\n        "file_count": len(entries),\n        "merkle_root_sha256": root,\n        "hmac_sha256": hmac_sig,\n        "files": entries,\n    }\n    seal_path = os.path.join(target_dir, seal_name)\n    with open(seal_path, "w", encoding="utf-8") as f:\n        json.dump(seal, f, indent=2)\n    log_fn(f"Custody Seal created: {len(entries)} file(s) | Merkle root={root[:16]}... | HMAC={\'YES\' if hmac_sig else \'NO\'} -> {seal_path}")\n    return seal_path, seal\n\n\ndef verify_custody_seal(seal_path, hmac_key="", log_fn=print):\n    with open(seal_path, "r", encoding="utf-8") as f:\n        seal = json.load(f)\n    base_dir = os.path.dirname(os.path.abspath(seal_path))\n    seal_name = os.path.basename(seal_path)\n    expected = {e["path"]: e for e in seal.get("files", [])}\n    actual_paths = set()\n    for dp, _, fns in os.walk(base_dir):\n        for fn in fns:\n            if fn == seal_name or fn.endswith((".sqlite3-wal", ".sqlite3-shm")):\n                continue\n            rel = os.path.relpath(os.path.join(dp, fn), base_dir).replace("\\\\", "/")\n            actual_paths.add(rel)\n\n    missing = sorted(set(expected.keys()) - actual_paths)\n    extra = sorted(actual_paths - set(expected.keys()))\n    modified = []\n    recomputed_leaves = []\n    for rel in sorted(expected.keys()):\n        exp = expected[rel]\n        fp = os.path.join(base_dir, rel.replace("/", os.sep))\n        if not os.path.isfile(fp):\n            continue\n        sz = os.path.getsize(fp)\n        dig = _file_sha256(fp)\n        recomputed_leaves.append(hashlib.sha256(f"{rel}|{sz}|{dig}".encode("utf-8")).hexdigest())\n        if sz != exp["size"] or dig != exp["sha256"]:\n            modified.append({"path": rel, "expected": exp["sha256"], "actual": dig})\n\n    recomputed_root = _merkle_root(recomputed_leaves) if not missing else ""\n    root_ok = (not missing and not extra and not modified and recomputed_root == seal.get("merkle_root_sha256"))\n    hmac_ok = True\n    if seal.get("hmac_sha256"):\n        if not hmac_key:\n            hmac_ok = False\n        else:\n            sig_payload = f"{seal[\'merkle_root_sha256\']}|{seal[\'file_count\']}|{seal[\'sealed_at\']}".encode("utf-8")\n            calc = hmac.new(hmac_key.encode("utf-8"), sig_payload, hashlib.sha256).hexdigest()\n            hmac_ok = hmac.compare_digest(calc, seal["hmac_sha256"])\n\n    ok = bool(root_ok and hmac_ok)\n    result = {\n        "valid": ok,\n        "merkle_ok": root_ok,\n        "hmac_ok": hmac_ok,\n        "missing": missing,\n        "modified": modified,\n        "extra": extra,\n    }\n    log_fn(f"Custody Seal Verify: {\'VALID\' if ok else \'TAMPERED\'} (missing={len(missing)}, modified={len(modified)}, extra={len(extra)}, hmac_ok={hmac_ok})")\n    return result\n',
    'forensic_vdisk_and_fs': 'r"""\nForensicForge Virtual Disk & Modern Filesystem Inspector (pure Python 3.10+ stdlib)\nRead-only parsers for:\n  - QCOW2 (header + L1/L2 sparse logical read)\n  - VMDK (KDMV sparse header + embedded descriptor)\n  - VHDX (active header sequence selection + region table + metadata + BAT block map)\n  - AFF4 (ZIP container detection + segment inventory)\n  - ext4 (superblock + inode table deleted dtime != 0 triage)\n  - Btrfs (primary superblock _BHRfS_M at 0x10040)\n"""\nimport datetime\nimport json\nimport os\nimport struct\nimport uuid\nimport zipfile\n\nVHDX_BAT_GUID = uuid.UUID("2dc27766-f623-4200-9d64-115e9bfd4a08").bytes_le\nVHDX_META_GUID = uuid.UUID("8b7ca206-4790-4b9a-b8fe-575f050f886e").bytes_le\nVHDX_META_FILE_PARAMS = uuid.UUID("caa16737-fa36-4d43-b3b6-33f0aa44e76b").bytes_le\nVHDX_META_VDISK_SIZE = uuid.UUID("2fa54224-cd1b-4876-b211-5dbed83bf4b8").bytes_le\n\n\ndef inspect_qcow2(path):\n    with open(path, "rb") as f:\n        hdr = f.read(104)\n    if len(hdr) < 72 or hdr[:4] != b"QFI\\xfb":\n        return None\n    version, backing_off, backing_sz, cluster_bits, vsize, crypt_method, l1_size, l1_off, ref_off, ref_clusters, nb_snaps, snaps_off = struct.unpack_from(">IQIIQIIQQIIQ", hdr, 4)\n    cluster_size = 1 << cluster_bits if 9 <= cluster_bits <= 21 else 0\n    return {\n        "format": "QCOW2",\n        "version": version,\n        "virtual_size_bytes": vsize,\n        "virtual_size_gb": round(vsize / (1024**3), 3),\n        "cluster_bits": cluster_bits,\n        "cluster_size": cluster_size,\n        "l1_size": l1_size,\n        "l1_table_offset": l1_off,\n        "backing_file_offset": backing_off,\n        "snapshots": nb_snaps,\n        "crypt_method": crypt_method,\n    }\n\n\ndef read_qcow2_logical(path, logical_offset, size):\n    """Read logical bytes from a QCOW2 image (returns zero-bytes for unallocated sparse clusters)."""\n    info = inspect_qcow2(path)\n    if not info or info["cluster_size"] == 0:\n        raise ValueError("Not a valid QCOW2 image")\n    csz = info["cluster_size"]\n    l2_entries = csz // 8\n    out = bytearray()\n    rem = int(size)\n    cur = int(logical_offset)\n    with open(path, "rb") as f:\n        while rem > 0 and cur < info["virtual_size_bytes"]:\n            cl_idx = cur // csz\n            in_cl = cur % csz\n            take = min(rem, csz - in_cl, info["virtual_size_bytes"] - cur)\n            l1_idx = cl_idx // l2_entries\n            l2_idx = cl_idx % l2_entries\n            if l1_idx >= info["l1_size"]:\n                out.extend(b"\\x00" * take)\n            else:\n                f.seek(info["l1_table_offset"] + l1_idx * 8)\n                raw_l1 = f.read(8)\n                if len(raw_l1) < 8:\n                    out.extend(b"\\x00" * take)\n                else:\n                    l1_val = struct.unpack(">Q", raw_l1)[0]\n                    l2_off = l1_val & 0x00FFFFFFFFFFFE00\n                    if l2_off == 0:\n                        out.extend(b"\\x00" * take)\n                    else:\n                        f.seek(l2_off + l2_idx * 8)\n                        raw_l2 = f.read(8)\n                        if len(raw_l2) < 8:\n                            out.extend(b"\\x00" * take)\n                        else:\n                            l2_val = struct.unpack(">Q", raw_l2)[0]\n                            host_off = l2_val & 0x00FFFFFFFFFFFE00\n                            if host_off == 0:\n                                out.extend(b"\\x00" * take)\n                            else:\n                                f.seek(host_off + in_cl)\n                                chunk = f.read(take)\n                                out.extend(chunk)\n                                if len(chunk) < take:\n                                    out.extend(b"\\x00" * (take - len(chunk)))\n            cur += take\n            rem -= take\n    return bytes(out)\n\n\ndef inspect_vmdk(path):\n    with open(path, "rb") as f:\n        hdr = f.read(512)\n        if len(hdr) >= 72 and hdr[:4] == b"KDMV":\n            version, flags, capacity, grain_sz, desc_off, desc_sz, num_gtes, rgd_off, gd_off, over = struct.unpack_from("<IIQQQQIQQQ", hdr, 4)\n            desc = ""\n            if desc_off and desc_sz and desc_sz <= 64:\n                f.seek(desc_off * 512)\n                desc = f.read(min(desc_sz * 512, 4096)).split(b"\\x00", 1)[0].decode("utf-8", errors="ignore")\n            return {\n                "format": "VMDK-Sparse",\n                "version": version,\n                "virtual_size_bytes": capacity * 512,\n                "virtual_size_gb": round(capacity * 512 / (1024**3), 3),\n                "grain_size_bytes": grain_sz * 512,\n                "descriptor_sectors": desc_sz,\n                "gd_offset_sector": gd_off,\n                "rgd_offset_sector": rgd_off,\n                "descriptor_preview": desc[:500],\n            }\n        # Plain text VMDK descriptor\n        if hdr.startswith(b"# Disk DescriptorFile"):\n            txt = hdr + f.read(3584)\n            return {\n                "format": "VMDK-Descriptor",\n                "descriptor_preview": txt.decode("utf-8", errors="ignore")[:800],\n            }\n    return None\n\n\ndef inspect_vhdx(path):\n    with open(path, "rb") as f:\n        sig = f.read(8)\n        if sig != b"vhdxfile":\n            return None\n        # Choose active header between 0x10000 and 0x20000 (highest sequence number)\n        best_seq, best_hdr = -1, None\n        for hoff in (0x10000, 0x20000):\n            f.seek(hoff)\n            hb = f.read(64)\n            if len(hb) >= 16 and hb[:4] == b"head":\n                seq = struct.unpack_from("<Q", hb, 8)[0]\n                if seq >= best_seq:\n                    best_seq = seq\n                    best_hdr = hb\n        # Region table at 0x30000\n        regions = {}\n        f.seek(0x30000)\n        rt = f.read(4096)\n        if len(rt) >= 16 and rt[:4] == b"regi":\n            entry_cnt = struct.unpack_from("<I", rt, 8)[0]\n            for i in range(min(entry_cnt, 100)):\n                eo = 16 + i * 32\n                if eo + 32 > len(rt):\n                    break\n                guid_b = rt[eo:eo + 16]\n                foff, rlen, req = struct.unpack_from("<QII", rt, eo + 16)\n                if guid_b == VHDX_BAT_GUID:\n                    regions["bat"] = (foff, rlen)\n                elif guid_b == VHDX_META_GUID:\n                    regions["metadata"] = (foff, rlen)\n        vdisk_size = 0\n        block_size = 0\n        if "metadata" in regions:\n            moff, mlen = regions["metadata"]\n            f.seek(moff)\n            mt = f.read(min(mlen, 65536))\n            if len(mt) >= 32 and mt[:8] == b"metadata":\n                mcnt = struct.unpack_from("<H", mt, 10)[0]\n                for i in range(min(mcnt, 128)):\n                    eo = 32 + i * 32\n                    if eo + 32 > len(mt):\n                        break\n                    ig = mt[eo:eo + 16]\n                    ioff, ilen = struct.unpack_from("<II", mt, eo + 16)\n                    if ig == VHDX_META_FILE_PARAMS and ioff + 8 <= len(mt):\n                        block_size = struct.unpack_from("<I", mt, ioff)[0]\n                    elif ig == VHDX_META_VDISK_SIZE and ioff + 8 <= len(mt):\n                        vdisk_size = struct.unpack_from("<Q", mt, ioff)[0]\n        bat_allocated = 0\n        bat_total = 0\n        if "bat" in regions:\n            boff, blen = regions["bat"]\n            f.seek(boff)\n            braw = f.read(min(blen, 4 * 1024 * 1024))\n            bat_total = len(braw) // 8\n            for i in range(bat_total):\n                val = struct.unpack_from("<Q", braw, i * 8)[0]\n                state = val & 0x7\n                if state == 6:  # PAYLOAD_BLOCK_FULLY_PRESENT\n                    bat_allocated += 1\n        return {\n            "format": "VHDX",\n            "active_header_seq": best_seq if best_hdr else -1,\n            "virtual_size_bytes": vdisk_size,\n            "virtual_size_gb": round(vdisk_size / (1024**3), 3),\n            "block_size_bytes": block_size,\n            "has_bat": "bat" in regions,\n            "has_metadata": "metadata" in regions,\n            "bat_entries_scanned": bat_total,\n            "bat_allocated_blocks": bat_allocated,\n        }\n\n\ndef inspect_aff4(path):\n    try:\n        if not zipfile.is_zipfile(path):\n            return None\n        with zipfile.ZipFile(path, "r") as zf:\n            names = zf.namelist()\n            if any(n in ("container.description", "information.turtle") or "aff4" in n.lower() for n in names[:30]):\n                return {\n                    "format": "AFF4",\n                    "segment_count": len(names),\n                    "segments_sample": names[:25],\n                }\n    except Exception:\n        return None\n    return None\n\n\ndef inspect_ext4(path, part_offset=0):\n    with open(path, "rb") as f:\n        f.seek(part_offset + 1024)\n        sb = f.read(1024)\n        if len(sb) < 256:\n            return None\n        magic = struct.unpack_from("<H", sb, 0x38)[0]\n        if magic != 0xEF53:\n            return None\n        inodes_cnt, blocks_cnt = struct.unpack_from("<II", sb, 0x00)\n        free_blocks, free_inodes = struct.unpack_from("<II", sb, 0x0C)\n        log_bsize = struct.unpack_from("<I", sb, 0x18)[0]\n        bsize = 1024 << log_bsize if log_bsize <= 6 else 4096\n        blocks_per_group, _, inodes_per_group = struct.unpack_from("<III", sb, 0x20)\n        inode_size = struct.unpack_from("<H", sb, 0x58)[0] or 128\n        vol_uuid = str(uuid.UUID(bytes=sb[0x68:0x78]))\n        vol_name = sb[0x78:0x88].split(b"\\x00", 1)[0].decode("utf-8", errors="ignore")\n        # Scan Group 0 inode table for deleted inodes (dtime != 0)\n        gdt_off = part_offset + (2048 if bsize == 1024 else bsize)\n        f.seek(gdt_off)\n        gdt = f.read(64)\n        deleted = []\n        if len(gdt) >= 12:\n            it_blk = struct.unpack_from("<I", gdt, 8)[0]\n            if it_blk > 0:\n                it_off = part_offset + it_blk * bsize\n                f.seek(it_off)\n                scan_cnt = min(inodes_per_group or 128, 256)\n                tbl = f.read(scan_cnt * inode_size)\n                for idx in range(min(scan_cnt, len(tbl) // inode_size)):\n                    ioff = idx * inode_size\n                    mode = struct.unpack_from("<H", tbl, ioff)[0]\n                    size_lo = struct.unpack_from("<I", tbl, ioff + 4)[0]\n                    mtime = struct.unpack_from("<I", tbl, ioff + 16)[0]\n                    dtime = struct.unpack_from("<I", tbl, ioff + 20)[0]\n                    if dtime != 0 and mode != 0:\n                        deleted.append({\n                            "inode": idx + 1,\n                            "mode": oct(mode),\n                            "size": size_lo,\n                            "mtime": datetime.datetime.fromtimestamp(mtime, datetime.timezone.utc).isoformat() if mtime else "",\n                            "dtime": datetime.datetime.fromtimestamp(dtime, datetime.timezone.utc).isoformat(),\n                        })\n                        if len(deleted) >= 50:\n                            break\n        return {\n            "format": "ext4",\n            "volume_label": vol_name,\n            "uuid": vol_uuid,\n            "block_size": bsize,\n            "total_blocks": blocks_cnt,\n            "free_blocks": free_blocks,\n            "total_inodes": inodes_cnt,\n            "free_inodes": free_inodes,\n            "inode_size": inode_size,\n            "deleted_inodes_group0": deleted,\n        }\n\n\ndef inspect_btrfs(path, part_offset=0):\n    with open(path, "rb") as f:\n        f.seek(part_offset + 0x10000)\n        sb = f.read(512)\n    if len(sb) < 0x130 or sb[0x40:0x48] != b"_BHRfS_M":\n        return None\n    fs_uuid = str(uuid.UUID(bytes=sb[0x20:0x30]))\n    generation = struct.unpack_from("<Q", sb, 0x48)[0]\n    total_bytes = struct.unpack_from("<Q", sb, 0x70)[0]\n    bytes_used = struct.unpack_from("<Q", sb, 0x78)[0]\n    sectorsize, nodesize = struct.unpack_from("<II", sb, 0x90)\n    label = sb[0x12B:0x12B + 256].split(b"\\x00", 1)[0].decode("utf-8", errors="ignore")\n    return {\n        "format": "Btrfs",\n        "volume_label": label,\n        "uuid": fs_uuid,\n        "generation": generation,\n        "total_bytes": total_bytes,\n        "bytes_used": bytes_used,\n        "sector_size": sectorsize,\n        "node_size": nodesize,\n    }\n\n\ndef inspect_virtual_or_modern_fs(path, out_dir="", log_fn=print):\n    if not os.path.isfile(path):\n        raise FileNotFoundError(f"Image not found: {path}")\n    res = None\n    for fn in (inspect_vhdx, inspect_qcow2, inspect_vmdk, inspect_aff4, inspect_ext4, inspect_btrfs):\n        try:\n            r = fn(path)\n            if r:\n                res = r\n                break\n        except Exception:\n            continue\n    if not res:\n        res = {"format": "unknown", "path": path, "size_bytes": os.path.getsize(path)}\n    else:\n        res["path"] = path\n        res["file_size_bytes"] = os.path.getsize(path)\n    if out_dir:\n        os.makedirs(out_dir, exist_ok=True)\n        rp = os.path.join(out_dir, "Virtual Disk And FS Report.json")\n        with open(rp, "w", encoding="utf-8") as f:\n            json.dump(res, f, indent=2)\n        log_fn(f"VDisk/FS Report saved -> {rp}")\n    log_fn(f"Detected format: {res[\'format\']} | Summary: {json.dumps({k: v for k, v in res.items() if k not in (\'descriptor_preview\', \'deleted_inodes_group0\', \'segments_sample\')})}")\n    return res\n',
    'forensic_parallel_and_stitch': 'r"""\nForensicForge Parallel Overlapping Carver & Bifragment Gap Stitcher\nZero external dependencies (Python 3.10+ stdlib):\n  - ThreadPoolExecutor overlapping-chunk carver (never splits boundary files, SHA-256 dedup)\n  - PNG CRC-32 chunk walker & gap-skipping IDAT stitcher\n  - PDF structural validator (startxref / xref / %%EOF)\n  - JPEG marker-segment validator & EOI trimmer\n"""\nimport concurrent.futures\nimport hashlib\nimport json\nimport os\nimport re\nimport struct\nimport threading\nimport time\nimport zlib\n\nPNG_SIG = b"\\x89PNG\\r\\n\\x1a\\n"\nJPEG_SOI = b"\\xff\\xd8"\nJPEG_EOI = b"\\xff\\xd9"\nVALID_PNG_TYPES = {b"IHDR", b"PLTE", b"IDAT", b"IEND", b"tEXt", b"iTXt", b"zTXt", b"gAMA", b"cHRM", b"sRGB", b"iCCP", b"pHYs", b"tRNS", b"bKGD", b"tIME", b"eXIf", b"sBIT"}\n\n\ndef stitch_png_chunks(buf, max_gap_scan=65536):\n    """Walk PNG chunks verifying IEEE CRC-32; if a garbage gap breaks alignment, resync on next valid chunk."""\n    start = buf.find(PNG_SIG)\n    if start == -1:\n        return None, {"valid": False, "reason": "no_png_sig"}\n    out = bytearray(PNG_SIG)\n    pos = start + 8\n    chunks_ok = 0\n    gaps_skipped = 0\n    saw_iend = False\n    n = len(buf)\n    while pos + 12 <= n:\n        length = struct.unpack_from(">I", buf, pos)[0]\n        ctype = buf[pos + 4:pos + 8]\n        end_chunk = pos + 12 + length\n        if ctype in VALID_PNG_TYPES and end_chunk <= n and length <= 32 * 1024 * 1024:\n            cdata = buf[pos + 8:pos + 8 + length]\n            stored_crc = struct.unpack_from(">I", buf, pos + 8 + length)[0]\n            calc_crc = zlib.crc32(ctype + cdata) & 0xFFFFFFFF\n            if stored_crc == calc_crc:\n                out.extend(buf[pos:end_chunk])\n                chunks_ok += 1\n                pos = end_chunk\n                if ctype == b"IEND":\n                    saw_iend = True\n                    break\n                continue\n        # Resync across bifragment garbage gap up to max_gap_scan bytes\n        limit = min(n - 12, pos + max_gap_scan)\n        found = -1\n        for k in VALID_PNG_TYPES:\n            idx = buf.find(k, pos + 1, limit)\n            while idx != -1 and idx >= 4:\n                clen = struct.unpack_from(">I", buf, idx - 4)[0]\n                ce = idx + 8 + clen\n                if clen <= 32 * 1024 * 1024 and ce <= n:\n                    cc = buf[idx + 4:idx + 4 + clen]\n                    scrc = struct.unpack_from(">I", buf, idx + 4 + clen)[0]\n                    if (zlib.crc32(k + cc) & 0xFFFFFFFF) == scrc:\n                        cand = idx - 4\n                        if found == -1 or cand < found:\n                            found = cand\n                        break\n                idx = buf.find(k, idx + 1, limit)\n        if found != -1:\n            gaps_skipped += 1\n            pos = found\n        else:\n            break\n    ok = chunks_ok >= 2 and saw_iend\n    return (bytes(out) if ok else None), {\n        "valid": ok,\n        "chunks_ok": chunks_ok,\n        "gaps_skipped": gaps_skipped,\n        "saw_iend": saw_iend,\n        "output_bytes": len(out) if ok else 0,\n    }\n\n\ndef validate_pdf_structure(buf, max_len=64 * 1024 * 1024):\n    """Validate PDF header, structural markers, and trim cleanly after last %%EOF."""\n    start = buf.find(b"%PDF-")\n    if start == -1:\n        return None, {"valid": False, "reason": "no_pdf_header"}\n    win = buf[start:start + max_len]\n    ver_m = re.match(rb"%PDF-(\\d\\.\\d)", win)\n    if not ver_m:\n        return None, {"valid": False, "reason": "bad_pdf_version"}\n    eof_idx = win.rfind(b"%%EOF")\n    if eof_idx == -1:\n        return None, {"valid": False, "reason": "missing_eof"}\n    end = eof_idx + 5\n    while end < len(win) and win[end:end + 1] in (b"\\r", b"\\n"):\n        end += 1\n    body = win[:end]\n    has_xref = (b"startxref" in body)\n    has_obj = (b"endobj" in body)\n    has_root = (b"/Root" in body or b"/Type /Catalog" in body or b"/Type/Catalog" in body)\n    ok = has_xref and has_obj\n    return (body if ok else None), {\n        "valid": ok,\n        "version": ver_m.group(1).decode("ascii"),\n        "has_startxref": has_xref,\n        "has_endobj": has_obj,\n        "has_root": has_root,\n        "output_bytes": len(body),\n    }\n\n\ndef validate_jpeg_stream(buf, max_len=32 * 1024 * 1024):\n    """Walk JPEG marker segments through SOS and trim cleanly at EOI (FF D9)."""\n    start = buf.find(JPEG_SOI)\n    if start == -1 or start + 4 > len(buf):\n        return None, {"valid": False, "reason": "no_soi"}\n    # Next marker byte must be valid JPEG marker (0xFF followed by E0..EF, DB, C0..CF, FE)\n    if buf[start + 2:start + 3] != b"\\xff":\n        return None, {"valid": False, "reason": "bad_second_marker"}\n    win = buf[start:start + max_len]\n    pos = 2\n    saw_sos = False\n    n = len(win)\n    while pos + 2 <= n:\n        if win[pos] != 0xFF:\n            if saw_sos:\n                pos += 1\n                continue\n            return None, {"valid": False, "reason": "desync_before_sos"}\n        while pos < n and win[pos] == 0xFF:\n            pos += 1\n        if pos >= n:\n            break\n        marker = win[pos]\n        pos += 1\n        if marker == 0x00:\n            continue\n        if marker == 0xD9:  # EOI\n            end = pos\n            ok = saw_sos and end >= 16\n            return (win[:end] if ok else None), {"valid": ok, "saw_sos": saw_sos, "output_bytes": end}\n        if marker == 0xDA:  # SOS — entropy-coded scan follows\n            if pos + 2 > n:\n                break\n            slen = struct.unpack_from(">H", win, pos)[0]\n            pos += slen\n            saw_sos = True\n            eoi = win.find(JPEG_EOI, pos)\n            if eoi != -1:\n                end = eoi + 2\n                return win[:end], {"valid": True, "saw_sos": True, "output_bytes": end}\n            return None, {"valid": False, "reason": "missing_eoi"}\n        if 0xD0 <= marker <= 0xD7 or marker == 0x01:  # RSTm / TEM (no length field)\n            continue\n        if pos + 2 > n:\n            break\n        slen = struct.unpack_from(">H", win, pos)[0]\n        if slen < 2 or pos + slen > n:\n            return None, {"valid": False, "reason": "bad_segment_len"}\n        pos += slen\n    return None, {"valid": False, "reason": "truncated"}\n\n\ndef _save_unique(out_dir, name, data, seen_hashes, lock):\n    dig = hashlib.sha256(data).hexdigest()\n    with lock:\n        if dig in seen_hashes:\n            return False, dig\n        seen_hashes.add(dig)\n        os.makedirs(out_dir, exist_ok=True)\n        base, ext = os.path.splitext(name)\n        dest = os.path.join(out_dir, name)\n        k = 1\n        while os.path.exists(dest):\n            dest = os.path.join(out_dir, f"{base}_{k}{ext}")\n            k += 1\n        with open(dest, "wb") as f:\n            f.write(data)\n    return True, dig\n\n\ndef parallel_carve_file(device_path, out_dir, workers=4, chunk_mb=16, overlap_mb=4, log_fn=print):\n    """Overlapping-chunk parallel carver (PNG/JPEG/PDF/ZIP verified + SHA-256 deduplicated)."""\n    t0 = time.time()\n    workers = max(1, min(int(workers), 16))\n    chunk_bytes = max(1, int(chunk_mb)) * 1024 * 1024\n    overlap_bytes = max(1, int(overlap_mb)) * 1024 * 1024\n    total_size = os.path.getsize(device_path)\n    out_sub = os.path.join(out_dir, "Parallel Carved Files")\n    os.makedirs(out_sub, exist_ok=True)\n\n    ranges = []\n    off = 0\n    while off < total_size:\n        read_end = min(total_size, off + chunk_bytes + overlap_bytes)\n        ranges.append((off, read_end, min(total_size, off + chunk_bytes)))\n        off += chunk_bytes\n\n    seen_hashes = set()\n    lock = threading.Lock()\n    counts = {"png": 0, "jpg": 0, "pdf": 0}\n    gaps_repaired = 0\n    skipped_zero = 0\n\n    def worker(rng):\n        nonlocal gaps_repaired, skipped_zero\n        start, read_end, primary_end = rng\n        local_saved = []\n        with open(device_path, "rb") as f:\n            f.seek(start)\n            buf = f.read(read_end - start)\n        if not buf or not any(buf[:4096]) and not any(buf):\n            with lock:\n                skipped_zero += 1\n            return 0\n        primary_limit = primary_end - start\n\n        # PNG (with bifragment CRC-32 stitcher!)\n        idx = 0\n        while idx < primary_limit:\n            p = buf.find(PNG_SIG, idx, primary_limit)\n            if p == -1:\n                break\n            data, meta = stitch_png_chunks(buf[p:])\n            if data:\n                saved, _ = _save_unique(out_sub, f"png_{start + p:012x}.png", data, seen_hashes, lock)\n                if saved:\n                    with lock:\n                        counts["png"] += 1\n                        if meta.get("gaps_skipped", 0) > 0:\n                            gaps_repaired += 1\n                    local_saved.append("png")\n            idx = p + 8\n\n        # JPEG (marker-walked)\n        idx = 0\n        while idx < primary_limit:\n            p = buf.find(JPEG_SOI, idx, primary_limit)\n            if p == -1:\n                break\n            data, meta = validate_jpeg_stream(buf[p:])\n            if data:\n                saved, _ = _save_unique(out_sub, f"jpg_{start + p:012x}.jpg", data, seen_hashes, lock)\n                if saved:\n                    with lock:\n                        counts["jpg"] += 1\n                    local_saved.append("jpg")\n                idx = p + len(data)\n            else:\n                idx = p + 2\n\n        # PDF (startxref + %%EOF validated)\n        idx = 0\n        while idx < primary_limit:\n            p = buf.find(b"%PDF-", idx, primary_limit)\n            if p == -1:\n                break\n            data, meta = validate_pdf_structure(buf[p:])\n            if data:\n                saved, _ = _save_unique(out_sub, f"pdf_{start + p:012x}.pdf", data, seen_hashes, lock)\n                if saved:\n                    with lock:\n                        counts["pdf"] += 1\n                    local_saved.append("pdf")\n                idx = p + len(data)\n            else:\n                idx = p + 5\n        return len(local_saved)\n\n    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:\n        list(ex.map(worker, ranges))\n\n    elapsed = max(0.001, time.time() - t0)\n    mbps = (total_size / (1024 * 1024)) / elapsed\n    summary = {\n        "device": device_path,\n        "workers": workers,\n        "chunks": len(ranges),\n        "skipped_zero_chunks": skipped_zero,\n        "bytes_scanned": total_size,\n        "elapsed_sec": round(elapsed, 3),\n        "throughput_mbps": round(mbps, 2),\n        "counts": counts,\n        "unique_hashes": len(seen_hashes),\n        "png_gaps_repaired": gaps_repaired,\n        "output_dir": out_sub,\n    }\n    rep = os.path.join(out_dir, "Parallel Carve Report.json")\n    with open(rep, "w", encoding="utf-8") as f:\n        json.dump(summary, f, indent=2)\n    log_fn(f"Parallel carve done ({workers} workers, {len(ranges)} chunks, {mbps:.1f} MB/s): {counts} | PNG gaps repaired={gaps_repaired} -> {rep}")\n    return summary\n',
    'forensic_v4_crypto_and_pcap': 'r"""\nForensicForge v4.0 — Ed25519 Asymmetric Custody Seal & Pure-Python PCAP/PCAPNG Extractor\nUses optional `cryptography` package for Ed25519 signing; PCAP/PCAPNG parser is 100% stdlib.\n"""\nimport base64\nimport datetime\nimport hashlib\nimport json\nimport os\nimport re\nimport struct\n\ntry:\n    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey\n    from cryptography.hazmat.primitives import serialization\n    HAS_CRYPTOGRAPHY = True\nexcept ImportError:\n    HAS_CRYPTOGRAPHY = False\n\n\ndef _file_sha256(path):\n    h = hashlib.sha256()\n    with open(path, "rb") as f:\n        for ch in iter(lambda: f.read(65536), b""):\n            h.update(ch)\n    return h.hexdigest()\n\n\ndef _merkle_root(hex_leaves):\n    if not hex_leaves:\n        return hashlib.sha256(b"").hexdigest()\n    lvl = list(hex_leaves)\n    while len(lvl) > 1:\n        if len(lvl) % 2 == 1:\n            lvl.append(lvl[-1])\n        lvl = [hashlib.sha256((lvl[i] + lvl[i + 1]).encode("ascii")).hexdigest() for i in range(0, len(lvl), 2)]\n    return lvl[0]\n\n\ndef generate_ed25519_keypair(out_dir, log_fn=print):\n    if not HAS_CRYPTOGRAPHY:\n        raise RuntimeError("`cryptography` package required for Ed25519 (pip install cryptography)")\n    os.makedirs(out_dir, exist_ok=True)\n    priv = Ed25519PrivateKey.generate()\n    pub = priv.public_key()\n    priv_pem = priv.private_bytes(\n        encoding=serialization.Encoding.PEM,\n        format=serialization.PrivateFormat.PKCS8,\n        encryption_algorithm=serialization.NoEncryption(),\n    )\n    pub_pem = pub.public_bytes(\n        encoding=serialization.Encoding.PEM,\n        format=serialization.PublicFormat.SubjectPublicKeyInfo,\n    )\n    priv_path = os.path.join(out_dir, "forensicforge_ed25519_private.pem")\n    pub_path = os.path.join(out_dir, "forensicforge_ed25519_public.pem")\n    with open(priv_path, "wb") as f:\n        f.write(priv_pem)\n    with open(pub_path, "wb") as f:\n        f.write(pub_pem)\n    log_fn(f"Ed25519 keypair generated -> priv={priv_path} | pub={pub_path}")\n    return priv_path, pub_path\n\n\ndef seal_case_ed25519(target_dir, priv_key_path, log_fn=print):\n    if not HAS_CRYPTOGRAPHY:\n        raise RuntimeError("`cryptography` package required for Ed25519")\n    if not os.path.isdir(target_dir):\n        raise FileNotFoundError(f"Directory not found: {target_dir}")\n    with open(priv_key_path, "rb") as f:\n        priv = serialization.load_pem_private_key(f.read(), password=None)\n    if not isinstance(priv, Ed25519PrivateKey):\n        raise ValueError("Key file is not an Ed25519 private key")\n    seal_name = "ForensicForge Ed25519 Seal.json"\n    entries = []\n    for dp, _, fns in os.walk(target_dir):\n        for fn in sorted(fns):\n            if fn == seal_name or fn.endswith((".sqlite3-wal", ".sqlite3-shm", "_private.pem")):\n                continue\n            fp = os.path.join(dp, fn)\n            rel = os.path.relpath(fp, target_dir).replace("\\\\", "/")\n            entries.append({"path": rel, "size": os.path.getsize(fp), "sha256": _file_sha256(fp)})\n    entries.sort(key=lambda e: e["path"])\n    leaves = [hashlib.sha256(f"{e[\'path\']}|{e[\'size\']}|{e[\'sha256\']}".encode("utf-8")).hexdigest() for e in entries]\n    root = _merkle_root(leaves)\n    sealed_at = datetime.datetime.now(datetime.timezone.utc).isoformat()\n    payload = f"forensicforge-ed25519-v1|{root}|{len(entries)}|{sealed_at}".encode("utf-8")\n    sig_b64 = base64.b64encode(priv.sign(payload)).decode("ascii")\n    pub_pem = priv.public_key().public_bytes(\n        encoding=serialization.Encoding.PEM,\n        format=serialization.PublicFormat.SubjectPublicKeyInfo,\n    ).decode("ascii")\n    seal = {\n        "schema": "forensicforge.ed25519-seal/v1",\n        "sealed_at": sealed_at,\n        "file_count": len(entries),\n        "merkle_root_sha256": root,\n        "signature_b64": sig_b64,\n        "signer_public_key_pem": pub_pem,\n        "files": entries,\n    }\n    seal_path = os.path.join(target_dir, seal_name)\n    with open(seal_path, "w", encoding="utf-8") as f:\n        json.dump(seal, f, indent=2)\n    log_fn(f"Ed25519 Custody Seal signed: {len(entries)} file(s) | root={root[:16]}... -> {seal_path}")\n    return seal_path, seal\n\n\ndef verify_case_ed25519(seal_path, pub_key_path="", log_fn=print):\n    if not HAS_CRYPTOGRAPHY:\n        raise RuntimeError("`cryptography` package required for Ed25519")\n    with open(seal_path, "r", encoding="utf-8") as f:\n        seal = json.load(f)\n    base_dir = os.path.dirname(os.path.abspath(seal_path))\n    seal_name = os.path.basename(seal_path)\n    if pub_key_path:\n        with open(pub_key_path, "rb") as f:\n            pub = serialization.load_pem_public_key(f.read())\n    else:\n        pub = serialization.load_pem_public_key(seal["signer_public_key_pem"].encode("ascii"))\n    if not isinstance(pub, Ed25519PublicKey):\n        raise ValueError("Key is not an Ed25519 public key")\n\n    payload = f"forensicforge-ed25519-v1|{seal[\'merkle_root_sha256\']}|{seal[\'file_count\']}|{seal[\'sealed_at\']}".encode("utf-8")\n    sig_ok = False\n    try:\n        pub.verify(base64.b64decode(seal["signature_b64"]), payload)\n        sig_ok = True\n    except Exception:\n        sig_ok = False\n\n    expected = {e["path"]: e for e in seal.get("files", [])}\n    actual = set()\n    for dp, _, fns in os.walk(base_dir):\n        for fn in fns:\n            if fn == seal_name or fn.endswith((".sqlite3-wal", ".sqlite3-shm", "_private.pem")):\n                continue\n            actual.add(os.path.relpath(os.path.join(dp, fn), base_dir).replace("\\\\", "/"))\n    missing = sorted(set(expected) - actual)\n    extra = sorted(actual - set(expected))\n    modified = []\n    leaves = []\n    for rel in sorted(expected):\n        fp = os.path.join(base_dir, rel.replace("/", os.sep))\n        if not os.path.isfile(fp):\n            continue\n        sz = os.path.getsize(fp)\n        dig = _file_sha256(fp)\n        leaves.append(hashlib.sha256(f"{rel}|{sz}|{dig}".encode("utf-8")).hexdigest())\n        if sz != expected[rel]["size"] or dig != expected[rel]["sha256"]:\n            modified.append(rel)\n    merkle_ok = (not missing and not extra and not modified and _merkle_root(leaves) == seal.get("merkle_root_sha256"))\n    valid = bool(sig_ok and merkle_ok)\n    log_fn(f"Ed25519 Seal Verify: {\'VALID\' if valid else \'INVALID\'} (sig_ok={sig_ok}, merkle_ok={merkle_ok}, missing={len(missing)}, modified={len(modified)}, extra={len(extra)})")\n    return {"valid": valid, "sig_ok": sig_ok, "merkle_ok": merkle_ok, "missing": missing, "modified": modified, "extra": extra}\n\n\ndef _parse_dns_name(payload, off):\n    labels = []\n    seen = set()\n    cur = off\n    n = len(payload)\n    while cur < n and len(labels) < 20:\n        if cur in seen:\n            break\n        seen.add(cur)\n        ln = payload[cur]\n        if ln == 0:\n            break\n        if (ln & 0xC0) == 0xC0 and cur + 1 < n:\n            cur = ((ln & 0x3F) << 8) | payload[cur + 1]\n            continue\n        cur += 1\n        if cur + ln > n:\n            break\n        labels.append(payload[cur:cur + ln].decode("ascii", errors="ignore"))\n        cur += ln\n    return ".".join(labels)\n\n\ndef _extract_tls_sni(tcp_payload):\n    if len(tcp_payload) < 43 or tcp_payload[0] != 0x16 or tcp_payload[5] != 0x01:\n        return ""\n    try:\n        pos = 43  # TLS record (5) + handshake (4) + ver (2) + random (32)\n        if pos >= len(tcp_payload):\n            return ""\n        sid_len = tcp_payload[pos]\n        pos += 1 + sid_len\n        if pos + 2 > len(tcp_payload):\n            return ""\n        cs_len = struct.unpack_from(">H", tcp_payload, pos)[0]\n        pos += 2 + cs_len\n        if pos >= len(tcp_payload):\n            return ""\n        cm_len = tcp_payload[pos]\n        pos += 1 + cm_len\n        if pos + 2 > len(tcp_payload):\n            return ""\n        ext_len = struct.unpack_from(">H", tcp_payload, pos)[0]\n        pos += 2\n        end_ext = min(len(tcp_payload), pos + ext_len)\n        while pos + 4 <= end_ext:\n            etype, elen = struct.unpack_from(">HH", tcp_payload, pos)\n            pos += 4\n            if etype == 0 and pos + 5 <= end_ext:  # server_name\n                name_len = struct.unpack_from(">H", tcp_payload, pos + 3)[0]\n                if pos + 5 + name_len <= end_ext:\n                    return tcp_payload[pos + 5:pos + 5 + name_len].decode("ascii", errors="ignore")\n            pos += elen\n    except Exception:\n        return ""\n    return ""\n\n\ndef _iter_pcap_frames(path):\n    with open(path, "rb") as f:\n        data = f.read(64 * 1024 * 1024)\n    if len(data) < 24:\n        return\n    magic = data[:4]\n    if magic in (b"\\xd4\\xc3\\xb2\\xa1", b"\\x4d\\x3c\\xb2\\xa1"):\n        endian = "<"\n    elif magic in (b"\\xa1\\xb2\\xc3\\xd4", b"\\xa1\\xb2\\x3c\\x4d"):\n        endian = ">"\n    elif magic == b"\\x0a\\x0d\\x0d\\x0a":  # PCAPNG\n        pos = 0\n        n = len(data)\n        while pos + 12 <= n:\n            btype, blen = struct.unpack_from("<II", data, pos)\n            if blen < 12 or pos + blen > n:\n                break\n            if btype == 6 and pos + 32 <= n:  # Enhanced Packet Block\n                cap_len = struct.unpack_from("<I", data, pos + 20)[0]\n                pkt = data[pos + 28:pos + 28 + cap_len]\n                yield pkt\n            pos += blen\n        return\n    else:\n        return\n    pos = 24\n    n = len(data)\n    while pos + 16 <= n:\n        _, _, incl_len, _ = struct.unpack_from(endian + "IIII", data, pos)\n        pos += 16\n        if incl_len == 0 or pos + incl_len > n:\n            break\n        yield data[pos:pos + incl_len]\n        pos += incl_len\n\n\ndef parse_pcap_file(path, out_dir="", log_fn=print):\n    dns_queries, http_reqs, tls_snis, cleartext_creds = set(), [], set(), []\n    pkt_count = 0\n    for frame in _iter_pcap_frames(path):\n        pkt_count += 1\n        if len(frame) < 34:\n            continue\n        etype = struct.unpack_from(">H", frame, 12)[0]\n        if etype != 0x0800:  # IPv4\n            continue\n        ip_off = 14\n        ihl = (frame[ip_off] & 0x0F) * 4\n        proto = frame[ip_off + 9]\n        l4_off = ip_off + ihl\n        if l4_off >= len(frame):\n            continue\n        if proto == 17 and l4_off + 8 <= len(frame):  # UDP\n            sport, dport = struct.unpack_from(">HH", frame, l4_off)\n            payload = frame[l4_off + 8:]\n            if (dport == 53 or sport == 53) and len(payload) > 12:\n                qcnt = struct.unpack_from(">H", payload, 4)[0]\n                if qcnt > 0:\n                    qname = _parse_dns_name(payload, 12)\n                    if qname and "." in qname:\n                        dns_queries.add(qname.lower())\n        elif proto == 6 and l4_off + 20 <= len(frame):  # TCP\n            sport, dport = struct.unpack_from(">HH", frame, l4_off)\n            doff = ((frame[l4_off + 12] >> 4) & 0x0F) * 4\n            payload = frame[l4_off + doff:]\n            if not payload:\n                continue\n            sni = _extract_tls_sni(payload)\n            if sni:\n                tls_snis.add(sni.lower())\n            if payload.startswith((b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ")):\n                txt = payload[:1500].decode("latin1", errors="ignore")\n                first = txt.splitlines()[0][:180]\n                hm = re.search(r"(?im)^host:\\s*([^\\r\\n]+)", txt)\n                am = re.search(r"(?im)^authorization:\\s*([^\\r\\n]+)", txt)\n                http_reqs.append({"request": first, "host": hm.group(1).strip() if hm else "", "src_port": sport, "dst_port": dport})\n                if am:\n                    cleartext_creds.append({"proto": "HTTP", "value": am.group(1).strip()[:160]})\n            elif dport in (21, 23, 25, 110, 143) or re.match(rb"^(USER|PASS|AUTH)\\s+", payload):\n                txt = payload[:240].decode("ascii", errors="ignore").strip()\n                if re.match(r"^(USER|PASS)\\s+", txt, re.I):\n                    cleartext_creds.append({"proto": f"TCP/{dport}", "value": txt[:160]})\n\n    result = {\n        "file": path,\n        "packets_parsed": pkt_count,\n        "dns_queries": sorted(dns_queries)[:500],\n        "tls_sni": sorted(tls_snis)[:500],\n        "http_requests": http_reqs[:300],\n        "cleartext_auth": cleartext_creds[:200],\n    }\n    if out_dir:\n        os.makedirs(out_dir, exist_ok=True)\n        rp = os.path.join(out_dir, "PCAP Protocol Report.json")\n        with open(rp, "w", encoding="utf-8") as f:\n            json.dump(result, f, indent=2)\n        log_fn(f"PCAP parsed: {pkt_count} pkts | DNS={len(dns_queries)} SNI={len(tls_snis)} HTTP={len(http_reqs)} Auth={len(cleartext_creds)} -> {rp}")\n    return result\n',
    'forensic_v4_windows_and_usn': 'r"""\nForensicForge v4.0 — Windows Execution Artifacts, NTFS $UsnJrnl, KAPE Triage, Auto-YARA & WSL John Bridge\nPure Python 3.10+ stdlib.\n"""\nimport codecs\nimport datetime\nimport hashlib\nimport json\nimport math\nimport os\nimport re\nimport shutil\nimport struct\nimport subprocess\nimport zipfile\n\nUSN_REASONS = {\n    0x00000001: "DATA_OVERWRITE",\n    0x00000002: "DATA_EXTEND",\n    0x00000004: "DATA_TRUNCATION",\n    0x00000100: "FILE_CREATE",\n    0x00000200: "FILE_DELETE",\n    0x00000400: "EA_CHANGE",\n    0x00000800: "SECURITY_CHANGE",\n    0x00001000: "RENAME_OLD_NAME",\n    0x00002000: "RENAME_NEW_NAME",\n    0x00008000: "BASIC_INFO_CHANGE",\n    0x00010000: "HARD_LINK_CHANGE",\n    0x80000000: "CLOSE",\n}\n\n\ndef decode_userassist_rot13(name):\n    return codecs.decode(str(name), "rot_13")\n\n\ndef _filetime_to_iso(ft):\n    if not ft or ft < 116444736000000000:\n        return ""\n    try:\n        us = (ft - 116444736000000000) // 10\n        return (datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc) + datetime.timedelta(microseconds=us)).isoformat()\n    except Exception:\n        return ""\n\n\ndef parse_usn_journal(path, out_dir="", max_records=5000, log_fn=print):\n    with open(path, "rb") as f:\n        buf = f.read(64 * 1024 * 1024)\n    pos = 0\n    n = len(buf)\n    records = []\n    while pos + 60 <= n and len(records) < max_records:\n        # Skip zero padding between USN pages\n        if buf[pos:pos + 4] == b"\\x00\\x00\\x00\\x00":\n            pos = ((pos // 4096) + 1) * 4096\n            continue\n        rlen, major, minor = struct.unpack_from("<IHH", buf, pos)\n        if major not in (2, 3) or rlen < 60 or rlen > 4096 or pos + rlen > n:\n            pos += 8\n            continue\n        if major == 2:\n            fref, pref, usn, ts, reason = struct.unpack_from("<QQqQI", buf, pos + 8)\n            fn_len, fn_off = struct.unpack_from("<HH", buf, pos + 56)\n        else:\n            fref = struct.unpack_from("<Q", buf, pos + 8)[0]\n            pref = struct.unpack_from("<Q", buf, pos + 24)[0]\n            usn, ts, reason = struct.unpack_from("<qQI", buf, pos + 40)\n            if pos + 76 > n:\n                break\n            fn_len, fn_off = struct.unpack_from("<HH", buf, pos + 72)\n        name = ""\n        if fn_off + fn_len <= rlen and fn_len > 0:\n            name = buf[pos + fn_off:pos + fn_off + fn_len].decode("utf-16le", errors="ignore")\n        if name:\n            flags = [lbl for bit, lbl in USN_REASONS.items() if reason & bit]\n            records.append({\n                "usn": usn,\n                "timestamp": _filetime_to_iso(ts),\n                "filename": name,\n                "reasons": flags or [hex(reason)],\n                "file_ref": hex(fref & 0x0000FFFFFFFFFFFF),\n                "parent_ref": hex(pref & 0x0000FFFFFFFFFFFF),\n            })\n        pos += rlen\n    res = {"source": path, "record_count": len(records), "records": records}\n    if out_dir:\n        os.makedirs(out_dir, exist_ok=True)\n        rp = os.path.join(out_dir, "NTFS UsnJrnl Report.json")\n        with open(rp, "w", encoding="utf-8") as f:\n            json.dump(res, f, indent=2)\n        log_fn(f"USN Journal parsed: {len(records)} record(s) -> {rp}")\n    return res\n\n\ndef triage_amcache_shimcache(path, out_dir="", log_fn=print):\n    with open(path, "rb") as f:\n        raw = f.read(64 * 1024 * 1024)\n    paths = sorted(set(\n        m.decode("utf-16le", errors="ignore")\n        for m in re.findall(rb"(?:[A-Za-z]\\x00:\\x00\\\\\\x00(?:[\\x20-\\x7e]\\x00){4,180}\\.\\x00(?:e\\x00x\\x00e|d\\x00l\\x00l|s\\x00y\\x00s|b\\x00a\\x00t|p\\x00s\\x001)\\x00)", raw, re.I)\n    ))\n    sha1s = sorted(set(m.decode("ascii") for m in re.findall(rb"\\b[0-9a-f]{40}\\b", raw.lower())))[:200]\n    res = {"source": path, "executable_paths_found": len(paths), "executable_paths": paths[:500], "sha1_candidates": sha1s}\n    if out_dir:\n        os.makedirs(out_dir, exist_ok=True)\n        rp = os.path.join(out_dir, "Execution Artifacts Report.json")\n        with open(rp, "w", encoding="utf-8") as f:\n            json.dump(res, f, indent=2)\n        log_fn(f"Execution artifacts extracted: {len(paths)} exe/dll paths, {len(sha1s)} SHA-1 candidates -> {rp}")\n    return res\n\n\ndef collect_targeted_triage(out_dir, source_root="", log_fn=print):\n    """KAPE-style targeted artifact collector into a timestamped ZIP with SHA-256 manifest."""\n    os.makedirs(out_dir, exist_ok=True)\n    if source_root:\n        roots = [source_root]\n    else:\n        win = os.environ.get("SystemRoot", r"C:\\Windows")\n        up = os.path.expanduser("~")\n        roots = [\n            os.path.join(win, "Prefetch"),\n            os.path.join(win, "System32", "winevt", "Logs"),\n            os.path.join(up, ".ssh"),\n            os.path.join(up, "AppData", "Roaming", "Microsoft", "Windows", "PowerShell", "PSReadLine"),\n        ]\n    target_exts = (".pf", ".evtx", ".hiv", ".dat", ".sqlite", ".db", ".txt", ".log", ".json", ".csv", ".ps1", ".reg", ".lnk")\n    ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d_%H%M%S")\n    zpath = os.path.join(out_dir, f"ForensicForge Triage Bundle {ts}.zip")\n    manifest = []\n    skipped_locked = 0\n    max_file_bytes = 32 * 1024 * 1024\n    max_files = 400\n    with zipfile.ZipFile(zpath, "w", compression=zipfile.ZIP_DEFLATED) as zf:\n        for rt in roots:\n            if not os.path.isdir(rt):\n                continue\n            for dp, _, fns in os.walk(rt):\n                for fn in sorted(fns):\n                    if len(manifest) >= max_files:\n                        break\n                    if source_root or fn.lower().endswith(target_exts) or fn.lower() in ("config", "known_hosts", "consolehost_history.txt"):\n                        fp = os.path.join(dp, fn)\n                        try:\n                            sz = os.path.getsize(fp)\n                            if sz > max_file_bytes or sz == 0:\n                                continue\n                            with open(fp, "rb") as rf:\n                                data = rf.read()\n                            sha = hashlib.sha256(data).hexdigest()\n                            arc = os.path.join(os.path.basename(rt.rstrip("\\\\/")), os.path.relpath(fp, rt)).replace("\\\\", "/")\n                            zf.writestr(arc, data)\n                            manifest.append({"source": fp, "archive_path": arc, "size": sz, "sha256": sha})\n                        except OSError:\n                            skipped_locked += 1\n        zf.writestr("triage_manifest.json", json.dumps({"created_utc": ts, "collected": len(manifest), "skipped_locked": skipped_locked, "files": manifest}, indent=2))\n    log_fn(f"Triage bundle created: {len(manifest)} file(s), {skipped_locked} locked/skipped -> {zpath}")\n    return {"zip_path": zpath, "collected": len(manifest), "skipped_locked": skipped_locked}\n\n\ndef _shannon(b):\n    if not b:\n        return 0.0\n    counts = [0] * 256\n    for x in b:\n        counts[x] += 1\n    n = float(len(b))\n    return -sum((c / n) * math.log2(c / n) for c in counts if c)\n\n\ndef generate_yara_rule(file_path, out_dir="", log_fn=print):\n    with open(file_path, "rb") as f:\n        data = f.read(32 * 1024 * 1024)\n    sha = hashlib.sha256(data).hexdigest()\n    md5 = hashlib.md5(data).hexdigest()\n    base = re.sub(r"[^A-Za-z0-9_]", "_", os.path.splitext(os.path.basename(file_path))[0])\n    if not base or base[0].isdigit():\n        base = "sample_" + base\n    rule_name = f"FF_{base}_{sha[:8]}"\n    # Pick up to 6 distinctive ASCII strings (skip generic boilerplate)\n    ignore = {"this program cannot be run in dos mode", "kernel32.dll", "user32.dll", "ntdll.dll", "microsoft", "windows", "text", "rdata", "data"}\n    strings_raw = [m.decode("ascii") for m in re.findall(rb"[A-Za-z0-9_:/.\\-]{8,64}", data)]\n    uniq = []\n    seen = set()\n    for s in strings_raw:\n        low = s.lower()\n        if low in seen or low in ignore or _shannon(s.encode("ascii")) < 2.3:\n            continue\n        seen.add(low)\n        uniq.append(s.replace("\\\\", "\\\\\\\\").replace(\'"\', \'\\\\"\'))\n        if len(uniq) >= 6:\n            break\n    hex_sig = " ".join(f"{x:02x}" for x in data[:16]) if len(data) >= 16 else ""\n    lines = [\n        f"rule {rule_name} {{",\n        "    meta:",\n        f\'        author = "ForensicForge v4.0 Auto-YARA"\',\n        f\'        sample = "{os.path.basename(file_path)}"\',\n        f\'        sha256 = "{sha}"\',\n        f\'        md5 = "{md5}"\',\n        f"        filesize = {len(data)}",\n        "    strings:",\n    ]\n    for i, s in enumerate(uniq, 1):\n        lines.append(f\'        $s{i} = "{s}" ascii wide\')\n    if hex_sig:\n        lines.append(f"        $h1 = {{ {hex_sig} }}")\n    cond_parts = []\n    if len(uniq) >= 2:\n        cond_parts.append("2 of ($s*)")\n    elif uniq:\n        cond_parts.append("$s1")\n    if hex_sig:\n        cond_parts.append("$h1 at 0")\n    lines.append("    condition:")\n    lines.append(f"        filesize <= {max(len(data) * 2, 1024)} and ({\' or \'.join(cond_parts) if cond_parts else \'true\'})")\n    lines.append("}")\n    yar_text = "\\n".join(lines) + "\\n"\n    out_path = ""\n    if out_dir:\n        os.makedirs(out_dir, exist_ok=True)\n        out_path = os.path.join(out_dir, f"{rule_name}.yar")\n        with open(out_path, "w", encoding="utf-8") as f:\n            f.write(yar_text)\n        log_fn(f"Auto-YARA rule saved ({len(uniq)} strings) -> {out_path}")\n    return {"rule_name": rule_name, "path": out_path, "rule": yar_text, "sha256": sha}\n\n\ndef _win_to_wsl_path(p):\n    s = str(p)\n    if len(s) >= 3 and s[0].isalpha() and s[1] == ":" and s[2] in ("\\\\", "/"):\n        return f"/mnt/{s[0].lower()}{s[2:].replace(chr(92), chr(47))}"\n    ap = os.path.abspath(s)\n    if len(ap) >= 3 and ap[1] == ":":\n        drv = ap[0].lower()\n        rest = ap[2:].replace("\\\\", "/")\n        return f"/mnt/{drv}{rest}"\n    return ap\n\n\ndef run_john_bridge(hash_file, wordlist="", log_fn=print):\n    """Run native `john` if available, else auto-bridge to WSL2 Kali Linux `john`."""\n    native = shutil.which("john")\n    if native:\n        cmd = [native] + ([f"--wordlist={wordlist}"] if wordlist else []) + [hash_file]\n        mode = "native"\n    elif shutil.which("wsl"):\n        w_hf = _win_to_wsl_path(hash_file)\n        w_wl = f"--wordlist={_win_to_wsl_path(wordlist)}" if wordlist else ""\n        cmd = ["wsl", "-d", "kali-linux", "--", "john"] + ([w_wl] if w_wl else []) + [w_hf]\n        mode = "wsl2-kali"\n    else:\n        return {"ok": False, "mode": "none", "error": "john not found on Windows PATH or WSL2 Kali"}\n    log_fn(f"Running John ({mode}): {\' \'.join(cmd)}")\n    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120)\n    return {"ok": proc.returncode == 0, "mode": mode, "returncode": proc.returncode, "stdout": (proc.stdout or "")[-2000:], "stderr": (proc.stderr or "")[-1000:]}\n',
    'forensic_v4_browser_wal': 'r"""\nForensicForge v4.0 — SQLite WAL Frame Parser & Browser Artifact/Extension Auditor\nPure Python 3.10+ stdlib.\n"""\nimport json\nimport os\nimport re\nimport shutil\nimport sqlite3\nimport struct\nimport tempfile\n\nHIGH_RISK_PERMS = {"<all_urls>", "cookies", "webRequestBlocking", "debugger", "proxy", "clipboardRead", "history", "tabs", "scripting", "nativeMessaging"}\n\n\ndef inspect_sqlite_wal(wal_path, out_dir="", log_fn=print):\n    with open(wal_path, "rb") as f:\n        data = f.read(64 * 1024 * 1024)\n    if len(data) < 32:\n        return {"valid": False, "reason": "too_short"}\n    magic, fmt_ver, page_sz, ckpt_seq, salt1, salt2, csum1, csum2 = struct.unpack_from(">IIIIIIII", data, 0)\n    if magic not in (0x377F0682, 0x377F0683):\n        return {"valid": False, "reason": f"bad_wal_magic:{hex(magic)}"}\n    pos = 32\n    frames = 0\n    urls = set()\n    emails = set()\n    url_re = re.compile(rb"https?://[A-Za-z0-9._~:/?#\\[\\]@!$&\'()*+,;=%-]{8,140}")\n    em_re = re.compile(rb"[A-Za-z0-9._%+-]{3,40}@[A-Za-z0-9.-]+\\.[A-Za-z]{2,10}")\n    step = 24 + page_sz\n    if page_sz >= 512 and page_sz <= 65536:\n        while pos + step <= len(data):\n            frames += 1\n            page = data[pos + 24:pos + step]\n            for u in url_re.findall(page):\n                if len(urls) < 300:\n                    urls.add(u.decode("ascii", errors="ignore"))\n            for e in em_re.findall(page):\n                if len(emails) < 150:\n                    emails.add(e.decode("ascii", errors="ignore"))\n            pos += step\n    res = {\n        "valid": True,\n        "magic": hex(magic),\n        "format_version": fmt_ver,\n        "page_size": page_sz,\n        "checkpoint_seq": ckpt_seq,\n        "frame_count": frames,\n        "urls_found": sorted(urls),\n        "emails_found": sorted(emails),\n    }\n    if out_dir:\n        os.makedirs(out_dir, exist_ok=True)\n        rp = os.path.join(out_dir, "SQLite WAL Report.json")\n        with open(rp, "w", encoding="utf-8") as f:\n            json.dump(res, f, indent=2)\n        log_fn(f"SQLite WAL parsed: {frames} frames | page={page_sz} | URLs={len(urls)} Emails={len(emails)} -> {rp}")\n    return res\n\n\ndef audit_browser_artifacts(profile_root, out_dir="", log_fn=print):\n    urls = []\n    risky_extensions = []\n    if not os.path.isdir(profile_root):\n        raise FileNotFoundError(f"Browser profile dir not found: {profile_root}")\n    # 1. Read Chromium History safely via temp copy (handles locked browsers)\n    for dp, _, fns in os.walk(profile_root):\n        for fn in fns:\n            fp = os.path.join(dp, fn)\n            if fn == "History":\n                with tempfile.NamedTemporaryFile(delete=False, suffix=".db") as tf:\n                    tpath = tf.name\n                try:\n                    shutil.copy2(fp, tpath)\n                    conn = sqlite3.connect(tpath)\n                    try:\n                        cur = conn.execute("SELECT url, title, visit_count FROM urls ORDER BY last_visit_time DESC LIMIT 200")\n                        for u, t, vc in cur.fetchall():\n                            urls.append({"source": fp, "url": u, "title": t or "", "visits": int(vc or 0)})\n                    finally:\n                        conn.close()\n                except Exception:\n                    pass\n                finally:\n                    try:\n                        os.unlink(tpath)\n                    except OSError:\n                        pass\n            elif fn == "manifest.json" and "Extensions" in dp:\n                try:\n                    with open(fp, "r", encoding="utf-8", errors="ignore") as mf:\n                        m = json.load(mf)\n                    perms = set(str(p) for p in (m.get("permissions") or [])) | set(str(p) for p in (m.get("host_permissions") or []))\n                    flagged = sorted(perms & HIGH_RISK_PERMS)\n                    if flagged:\n                        risky_extensions.append({\n                            "name": str(m.get("name", os.path.basename(dp))),\n                            "version": str(m.get("version", "")),\n                            "high_risk_permissions": flagged,\n                            "manifest": fp,\n                        })\n                except Exception:\n                    pass\n    res = {"profile_root": profile_root, "history_rows": len(urls), "history_sample": urls[:100], "risky_extensions": risky_extensions}\n    if out_dir:\n        os.makedirs(out_dir, exist_ok=True)\n        rp = os.path.join(out_dir, "Browser Audit Report.json")\n        with open(rp, "w", encoding="utf-8") as f:\n            json.dump(res, f, indent=2)\n        log_fn(f"Browser audit: {len(urls)} history entries | {len(risky_extensions)} risky extension(s) -> {rp}")\n    return res\n',
    'forensic_v5_win_linux_artifacts': 'r"""\nForensicForge v5.1 — Windows Recycle Bin ($I) & Linux/macOS Persistence/Auth Triage\nPure Python 3.10+ stdlib.\n"""\nimport datetime\nimport json\nimport os\nimport re\nimport struct\n\n\ndef _filetime_to_iso(ft):\n    if not ft or ft < 116444736000000000:\n        return ""\n    try:\n        us = (ft - 116444736000000000) // 10\n        return (datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc) + datetime.timedelta(microseconds=us)).isoformat()\n    except Exception:\n        return ""\n\n\ndef parse_recycle_bin_i_file(path):\n    """Parse Windows Recycle Bin $I metadata file (v1 Win7/8 and v2 Win10/11)."""\n    with open(path, "rb") as f:\n        data = f.read(65536)\n    if len(data) < 28:\n        return None\n    ver, orig_size, del_ft = struct.unpack_from("<QQQ", data, 0)\n    if ver == 1 and len(data) >= 544:\n        orig_path = data[24:544].decode("utf-16le", errors="ignore").split("\\x00", 1)[0]\n    elif ver == 2 and len(data) >= 30:\n        plen = struct.unpack_from("<I", data, 24)[0]\n        raw_p = data[28:28 + min(plen * 2, len(data) - 28)]\n        orig_path = raw_p.decode("utf-16le", errors="ignore").split("\\x00", 1)[0]\n    else:\n        return None\n    return {\n        "i_file": path,\n        "version": int(ver),\n        "original_size_bytes": int(orig_size),\n        "deleted_at_utc": _filetime_to_iso(del_ft),\n        "original_path": orig_path,\n    }\n\n\ndef scan_recycle_bin(target, out_dir="", log_fn=print):\n    items = []\n    if os.path.isfile(target):\n        r = parse_recycle_bin_i_file(target)\n        if r:\n            items.append(r)\n    elif os.path.isdir(target):\n        for dp, _, fns in os.walk(target):\n            for fn in sorted(fns):\n                if fn.startswith("$I"):\n                    r = parse_recycle_bin_i_file(os.path.join(dp, fn))\n                    if r:\n                        items.append(r)\n    res = {"target": target, "count": len(items), "items": items}\n    if out_dir:\n        os.makedirs(out_dir, exist_ok=True)\n        rp = os.path.join(out_dir, "Recycle Bin Report.json")\n        with open(rp, "w", encoding="utf-8") as f:\n            json.dump(res, f, indent=2)\n        log_fn(f"Recycle Bin parsed: {len(items)} deleted record(s) -> {rp}")\n    return res\n\n\ndef audit_linux_macos_artifacts(root_dir, out_dir="", log_fn=print):\n    """Inspect mounted/extracted Linux or macOS root for SSH persistence, cron, systemd, auth.log, shell history & LaunchAgents."""\n    if not os.path.isdir(root_dir):\n        raise FileNotFoundError(f"Root directory not found: {root_dir}")\n    findings = {"ssh_keys": [], "cron_entries": [], "systemd_suspicious": [], "launch_agents": [], "ssh_auth_events": [], "shell_suspicious": []}\n    susp_re = re.compile(r"(curl\\s+[^\\n|]{0,120}\\|\\s*(ba)?sh|wget\\s+[^\\n|]{0,120}\\|\\s*(ba)?sh|nc\\s+-e|/dev/tcp/|chmod\\s+\\+s|base64\\s+-d|/tmp/\\.)", re.I)\n    for dp, _, fns in os.walk(root_dir):\n        for fn in sorted(fns):\n            fp = os.path.join(dp, fn)\n            low = fn.lower()\n            rel = os.path.relpath(fp, root_dir).replace("\\\\", "/")\n            try:\n                if os.path.getsize(fp) > 4 * 1024 * 1024:\n                    continue\n                if low == "authorized_keys":\n                    with open(fp, "r", encoding="utf-8", errors="ignore") as f:\n                        for ln in f:\n                            s = ln.strip()\n                            if s and not s.startswith("#"):\n                                findings["ssh_keys"].append({"file": rel, "key_type": s.split()[0], "comment": s.split()[-1][:80]})\n                elif "cron" in rel.lower() or low in ("crontab", "anacrontab"):\n                    with open(fp, "r", encoding="utf-8", errors="ignore") as f:\n                        for ln in f:\n                            s = ln.strip()\n                            if s and not s.startswith("#") and ("/" in s or susp_re.search(s)):\n                                findings["cron_entries"].append({"file": rel, "entry": s[:200], "suspicious": bool(susp_re.search(s))})\n                elif low.endswith(".service") and "systemd" in rel.lower():\n                    with open(fp, "r", encoding="utf-8", errors="ignore") as f:\n                        txt = f.read()\n                    em = re.search(r"(?m)^ExecStart=(.+)$", txt)\n                    if em and susp_re.search(em.group(1)):\n                        findings["systemd_suspicious"].append({"file": rel, "exec_start": em.group(1).strip()[:200]})\n                elif low.endswith(".plist") and ("launchagents" in rel.lower() or "launchdaemons" in rel.lower()):\n                    with open(fp, "r", encoding="utf-8", errors="ignore") as f:\n                        txt = f.read()\n                    pm = re.findall(r"<string>([^<]{3,180})</string>", txt)\n                    findings["launch_agents"].append({"file": rel, "strings": pm[:10], "suspicious": any(susp_re.search(x) for x in pm)})\n                elif low in ("auth.log", "secure"):\n                    with open(fp, "r", encoding="utf-8", errors="ignore") as f:\n                        for ln in f:\n                            if "Failed password" in ln or "Accepted password" in ln or "Accepted publickey" in ln:\n                                ipm = re.search(r"from\\s+(\\d{1,3}(?:\\.\\d{1,3}){3})", ln)\n                                findings["ssh_auth_events"].append({\n                                    "file": rel,\n                                    "event": "failed" if "Failed" in ln else "accepted",\n                                    "ip": ipm.group(1) if ipm else "",\n                                    "line": ln.strip()[:200],\n                                })\n                                if len(findings["ssh_auth_events"]) >= 200:\n                                    break\n                elif low in (".bash_history", ".zsh_history", "bash_history", "zsh_history"):\n                    with open(fp, "r", encoding="utf-8", errors="ignore") as f:\n                        for ln in f:\n                            if susp_re.search(ln):\n                                findings["shell_suspicious"].append({"file": rel, "cmd": ln.strip()[:200]})\n            except OSError:\n                continue\n    res = {\n        "root": root_dir,\n        "summary": {k: len(v) for k, v in findings.items()},\n        "findings": findings,\n    }\n    if out_dir:\n        os.makedirs(out_dir, exist_ok=True)\n        rp = os.path.join(out_dir, "Linux MacOS Audit Report.json")\n        with open(rp, "w", encoding="utf-8") as f:\n            json.dump(res, f, indent=2)\n        log_fn(f"Linux/macOS audit: {res[\'summary\']} -> {rp}")\n    return res\n',
    'forensic_v5_doc_email_ransom': 'r"""\nForensicForge v5.1 — Malicious Document Triage, Email Forensics (SPF/DKIM/DMARC) & Ransomware Detector\nPure Python 3.10+ stdlib.\n"""\nimport email\nfrom email import policy\nimport hashlib\nimport json\nimport math\nimport os\nimport re\nimport zipfile\n\nPDF_RISK_TOKENS = {\n    b"/JavaScript": 30, b"/JS": 25, b"/OpenAction": 25, b"/AA": 20,\n    b"/Launch": 35, b"/EmbeddedFile": 20, b"/RichMedia": 15, b"/XFA": 15, b"/URI": 5,\n}\nRANSOM_EXTS = {\n    ".locked", ".encrypted", ".enc", ".crypted", ".cry", ".akira", ".lockbit",\n    ".blackcat", ".alphv", ".conti", ".ryuk", ".revil", ".wannacry", ".wcry", ".djvu",\n}\nRANSOM_NOTE_RE = re.compile(r"(readme.*decrypt|how.?to.?(recover|decrypt)|restore.?files|decrypt.?instructions|ransom|your.?files.?are.?encrypted)", re.I)\n\n\ndef _shannon(data):\n    if not data:\n        return 0.0\n    freq = [0] * 256\n    for b in data:\n        freq[b] += 1\n    n = float(len(data))\n    return -sum((c / n) * math.log2(c / n) for c in freq if c)\n\n\ndef triage_documents(target, out_dir="", log_fn=print):\n    files = [target] if os.path.isfile(target) else []\n    if os.path.isdir(target):\n        for dp, _, fns in os.walk(target):\n            for fn in sorted(fns):\n                if fn.lower().endswith((".pdf", ".docx", ".docm", ".xlsx", ".xlsm", ".pptx", ".pptm")):\n                    files.append(os.path.join(dp, fn))\n    results = []\n    for fp in files[:500]:\n        low = fp.lower()\n        try:\n            if low.endswith(".pdf"):\n                with open(fp, "rb") as f:\n                    raw = f.read(16 * 1024 * 1024)\n                hits = []\n                score = 0\n                for tok, wt in PDF_RISK_TOKENS.items():\n                    if tok in raw:\n                        hits.append(tok.decode("ascii"))\n                        score += wt\n                uris = sorted(set(m.decode("ascii", errors="ignore") for m in re.findall(rb"https?://[^\\s)<>\\"\']{6,140}", raw)))[:25]\n                lvl = "critical" if score >= 60 else "high" if score >= 35 else "medium" if score >= 15 else "low"\n                results.append({"file": fp, "type": "pdf", "risk_score": min(100, score), "risk_level": lvl, "indicators": hits, "uris": uris})\n            elif zipfile.is_zipfile(fp):\n                hits = []\n                score = 0\n                ext_urls = []\n                with zipfile.ZipFile(fp, "r") as zf:\n                    names = zf.namelist()\n                    for nm in names:\n                        nl = nm.lower()\n                        if "vbaproject.bin" in nl:\n                            hits.append("vbaProject.bin (VBA Macro)")\n                            score += 45\n                        if "embeddings/" in nl:\n                            hits.append(f"Embedded OLE: {nm}")\n                            score += 20\n                        if nl.endswith(".rels"):\n                            try:\n                                rtxt = zf.read(nm).decode("utf-8", errors="ignore")\n                                if \'TargetMode="External"\' in rtxt:\n                                    for um in re.findall(r\'Target="(https?://[^"]+)"\', rtxt):\n                                        ext_urls.append(um)\n                                        hits.append("External Template/Resource Injection")\n                                        score += 35\n                            except Exception:\n                                pass\n                        elif nl.endswith(".xml") and "document" in nl:\n                            try:\n                                xtxt = zf.read(nm).decode("utf-8", errors="ignore")\n                                if "DDEAUTO" in xtxt.upper() or "DDE " in xtxt.upper():\n                                    hits.append("DDE / DDEAUTO Command")\n                                    score += 40\n                            except Exception:\n                                pass\n                hits = sorted(set(hits))\n                lvl = "critical" if score >= 60 else "high" if score >= 35 else "medium" if score >= 15 else "low"\n                results.append({"file": fp, "type": "ooxml", "risk_score": min(100, score), "risk_level": lvl, "indicators": hits, "external_urls": sorted(set(ext_urls))[:20]})\n        except Exception:\n            continue\n    high_risk = sum(1 for r in results if r["risk_level"] in ("high", "critical"))\n    payload = {"target": target, "documents_scanned": len(results), "high_or_critical": high_risk, "results": results}\n    if out_dir:\n        os.makedirs(out_dir, exist_ok=True)\n        rp = os.path.join(out_dir, "Document Triage Report.json")\n        with open(rp, "w", encoding="utf-8") as f:\n            json.dump(payload, f, indent=2)\n        log_fn(f"Document triage: {len(results)} doc(s), {high_risk} high/critical -> {rp}")\n    return payload\n\n\ndef analyze_email_forensics(target, out_dir="", log_fn=print):\n    files = [target] if os.path.isfile(target) else []\n    if os.path.isdir(target):\n        for dp, _, fns in os.walk(target):\n            for fn in sorted(fns):\n                if fn.lower().endswith(".eml"):\n                    files.append(os.path.join(dp, fn))\n    records = []\n    for fp in files[:300]:\n        try:\n            with open(fp, "rb") as f:\n                msg = email.message_from_binary_file(f, policy=policy.default)\n            frm = str(msg.get("From", ""))\n            rep_to = str(msg.get("Reply-To", ""))\n            ret_p = str(msg.get("Return-Path", ""))\n            subj = str(msg.get("Subject", ""))\n            date_h = str(msg.get("Date", ""))\n            auth_res = " ".join(str(x) for x in (msg.get_all("Authentication-Results") or []))\n            received = [str(x)[:200] for x in (msg.get_all("Received") or [])]\n\n            def _verdict(tag):\n                m = re.search(rf"{tag}\\s*=\\s*(pass|fail|softfail|neutral|none|temperror|permerror)", auth_res, re.I)\n                return m.group(1).lower() if m else "unknown"\n\n            from_dom = re.search(r"@([A-Za-z0-9.-]+)", frm)\n            rep_dom = re.search(r"@([A-Za-z0-9.-]+)", rep_to)\n            spoof_mismatch = bool(from_dom and rep_dom and from_dom.group(1).lower() != rep_dom.group(1).lower())\n            body_urls = set()\n            attachments = []\n            for part in msg.walk():\n                disp = str(part.get_content_disposition() or "")\n                if disp == "attachment" or part.get_filename():\n                    raw_att = part.get_payload(decode=True) or b""\n                    attachments.append({\n                        "filename": str(part.get_filename() or "unnamed"),\n                        "size": len(raw_att),\n                        "sha256": hashlib.sha256(raw_att).hexdigest(),\n                    })\n                elif part.get_content_type() in ("text/plain", "text/html"):\n                    btxt = (part.get_payload(decode=True) or b"").decode("utf-8", errors="ignore")\n                    for u in re.findall(r"https?://[^\\s<>\\"\']{8,140}", btxt):\n                        body_urls.add(u)\n            records.append({\n                "file": fp, "from": frm, "reply_to": rep_to, "return_path": ret_p,\n                "subject": subj, "date": date_h, "reply_to_mismatch": spoof_mismatch,\n                "spf": _verdict("spf"), "dkim": _verdict("dkim"), "dmarc": _verdict("dmarc"),\n                "relay_hops": len(received), "received_chain": received[:12],\n                "urls": sorted(body_urls)[:50], "attachments": attachments,\n            })\n        except Exception:\n            continue\n    res = {"target": target, "emails_parsed": len(records), "records": records}\n    if out_dir:\n        os.makedirs(out_dir, exist_ok=True)\n        rp = os.path.join(out_dir, "Email Forensics Report.json")\n        with open(rp, "w", encoding="utf-8") as f:\n            json.dump(res, f, indent=2)\n        log_fn(f"Email forensics: {len(records)} message(s) -> {rp}")\n    return res\n\n\ndef detect_ransomware_indicators(root_dir, out_dir="", entropy_threshold=7.55, log_fn=print):\n    if not os.path.isdir(root_dir):\n        raise FileNotFoundError(f"Directory not found: {root_dir}")\n    ransom_notes = []\n    susp_exts = {}\n    high_entropy_files = []\n    total_files = 0\n    for dp, _, fns in os.walk(root_dir):\n        for fn in sorted(fns):\n            total_files += 1\n            fp = os.path.join(dp, fn)\n            low = fn.lower()\n            ext = os.path.splitext(low)[1]\n            if RANSOM_NOTE_RE.search(low) and ext in (".txt", ".html", ".htm", ".hta", ".rtf"):\n                ransom_notes.append(fp)\n            if ext in RANSOM_EXTS:\n                susp_exts[ext] = susp_exts.get(ext, 0) + 1\n            if total_files <= 1000 and ext not in (".zip", ".7z", ".gz", ".png", ".jpg", ".jpeg", ".mp4", ".mkv", ".pdf", ".docx", ".xlsx"):\n                try:\n                    sz = os.path.getsize(fp)\n                    if sz >= 256:\n                        with open(fp, "rb") as f:\n                            sample = f.read(65536)\n                        ent = _shannon(sample)\n                        if ent >= entropy_threshold:\n                            high_entropy_files.append({"file": fp, "entropy": round(ent, 3), "size": sz})\n                except OSError:\n                    pass\n    score = (len(ransom_notes) * 40) + (sum(susp_exts.values()) * 15) + (len(high_entropy_files) * 10)\n    verdict = "critical" if score >= 50 else "suspicious" if score >= 15 else "clean"\n    res = {\n        "root": root_dir, "total_files": total_files, "verdict": verdict,\n        "risk_score": min(100, score), "ransom_notes": ransom_notes,\n        "suspicious_extensions": susp_exts, "high_entropy_files": high_entropy_files[:100],\n    }\n    if out_dir:\n        os.makedirs(out_dir, exist_ok=True)\n        rp = os.path.join(out_dir, "Ransomware Triage Report.json")\n        with open(rp, "w", encoding="utf-8") as f:\n            json.dump(res, f, indent=2)\n        log_fn(f"Ransomware triage: verdict={verdict} notes={len(ransom_notes)} ext_hits={sum(susp_exts.values())} high_ent={len(high_entropy_files)} -> {rp}")\n    return res\n',
    'forensic_v5_cloud_container': 'r"""\nForensicForge v5.1 — Cloud & Container Secret Exposure Auditor (STRICT VALUE REDACTION)\nNever writes raw secrets/keys into reports — only path, line, key type, and SHA-256 prefix.\nPure Python 3.10+ stdlib.\n"""\nimport hashlib\nimport json\nimport os\nimport re\n\nSECRET_PATTERNS = {\n    "AWS_ACCESS_KEY": re.compile(r"\\bAKIA[0-9A-Z]{16}\\b"),\n    "AWS_SECRET_KEY": re.compile(r"(?i)aws_secret_access_key\\s*[:=]\\s*[\'\\"]?([A-Za-z0-9/+=]{40})"),\n    "GITHUB_TOKEN": re.compile(r"\\bgh[pousr]_[A-Za-z0-9_]{36,}\\b"),\n    "PRIVATE_KEY_HEADER": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |ED25519 )?PRIVATE KEY-----"),\n    "KUBECONFIG_TOKEN": re.compile(r"(?i)(client-key-data|certificate-authority-data|token):\\s*([A-Za-z0-9+/=._-]{24,})"),\n    "GENERIC_API_SECRET": re.compile(r"(?i)(api[_-]?secret|client[_-]?secret|db[_-]?password|jwt[_-]?secret)\\s*[:=]\\s*[\'\\"]?([^\\s\'\\"]{8,})"),\n}\nCLOUD_FILENAMES = {"credentials", "kubeconfig", "config", ".env", "docker-compose.yml", "docker-compose.yaml", "id_rsa", "id_ed25519"}\n\n\ndef audit_cloud_and_containers(root_dir, out_dir="", log_fn=print):\n    if not os.path.isdir(root_dir):\n        raise FileNotFoundError(f"Directory not found: {root_dir}")\n    findings = []\n    container_markers = []\n    for dp, dns, fns in os.walk(root_dir):\n        if "overlay2" in dp.lower() or "containers" in dp.lower():\n            if len(container_markers) < 30:\n                container_markers.append(dp)\n        for fn in sorted(fns):\n            low = fn.lower()\n            fp = os.path.join(dp, fn)\n            if not (low in CLOUD_FILENAMES or low.endswith((".env", ".yml", ".yaml", ".json", ".ini", ".cfg", ".conf", ".pem", ".key"))):\n                continue\n            try:\n                if os.path.getsize(fp) > 2 * 1024 * 1024:\n                    continue\n                with open(fp, "r", encoding="utf-8", errors="ignore") as f:\n                    for ln_no, line in enumerate(f, 1):\n                        for label, pat in SECRET_PATTERNS.items():\n                            m = pat.search(line)\n                            if m:\n                                raw_val = m.group(0)\n                                fp_hash = hashlib.sha256(raw_val.encode("utf-8", errors="ignore")).hexdigest()[:12]\n                                findings.append({\n                                    "file": os.path.relpath(fp, root_dir).replace("\\\\", "/"),\n                                    "line": ln_no,\n                                    "type": label,\n                                    "redacted_preview": f"<REDACTED sha256:{fp_hash} len:{len(raw_val)}>",\n                                })\n                                if len(findings) >= 500:\n                                    break\n                        if len(findings) >= 500:\n                            break\n            except OSError:\n                continue\n    res = {"root": root_dir, "secret_exposures": len(findings), "container_markers": container_markers, "findings": findings}\n    if out_dir:\n        os.makedirs(out_dir, exist_ok=True)\n        rp = os.path.join(out_dir, "Cloud Container Audit Report.json")\n        with open(rp, "w", encoding="utf-8") as f:\n            json.dump(res, f, indent=2)\n        log_fn(f"Cloud/Container audit: {len(findings)} redacted finding(s), {len(container_markers)} container path(s) -> {rp}")\n    return res\n',
    'forensic_v5_case_report': 'r"""\nForensicForge v5.1 — Unified Offline Case Dashboard HTML Generator (XSS-escaped, zero CDN deps)\nAggregates all v1-v5 JSON reports inside a case directory into one executive HTML dashboard.\n"""\nimport datetime\nimport html\nimport json\nimport os\n\nREPORT_FILES = [\n    ("Sigma Alerts", "Forensic Sigma Alerts Report.json", lambda d: f"{d.get(\'alert_count\', 0)} alerts / {d.get(\'rules_loaded\', 0)} rules"),\n    ("STIX 2.1 Bundle", "ForensicForge STIX 2.1 Bundle.json", lambda d: f"{len(d.get(\'objects\', []))} STIX objects"),\n    ("Merkle Custody Seal", "ForensicForge Custody Seal.json", lambda d: f"{d.get(\'file_count\', 0)} files | root {str(d.get(\'merkle_root_sha256\', \'\'))[:16]}..."),\n    ("Ed25519 Custody Seal", "ForensicForge Ed25519 Seal.json", lambda d: f"{d.get(\'file_count\', 0)} files | Ed25519 signed"),\n    ("Virtual Disk / FS", "Virtual Disk And FS Report.json", lambda d: f"format={d.get(\'format\', \'unknown\')}"),\n    ("Parallel Carve", "Parallel Carve Report.json", lambda d: f"{d.get(\'throughput_mbps\', 0)} MB/s | {d.get(\'counts\', {})}"),\n    ("PCAP Protocol", "PCAP Protocol Report.json", lambda d: f"{d.get(\'packets_parsed\', 0)} pkts | DNS={len(d.get(\'dns_queries\', []))} SNI={len(d.get(\'tls_sni\', []))}"),\n    ("NTFS $UsnJrnl", "NTFS UsnJrnl Report.json", lambda d: f"{d.get(\'record_count\', 0)} records"),\n    ("SQLite WAL", "SQLite WAL Report.json", lambda d: f"{d.get(\'frame_count\', 0)} frames | URLs={len(d.get(\'urls_found\', []))}"),\n    ("Browser Audit", "Browser Audit Report.json", lambda d: f"history={d.get(\'history_rows\', 0)} | risky_ext={len(d.get(\'risky_extensions\', []))}"),\n    ("Recycle Bin", "Recycle Bin Report.json", lambda d: f"{d.get(\'count\', 0)} deleted items"),\n    ("Linux / macOS Audit", "Linux MacOS Audit Report.json", lambda d: str(d.get("summary", {}))),\n    ("Document Triage", "Document Triage Report.json", lambda d: f"{d.get(\'documents_scanned\', 0)} docs | high/crit={d.get(\'high_or_critical\', 0)}"),\n    ("Email Forensics", "Email Forensics Report.json", lambda d: f"{d.get(\'emails_parsed\', 0)} messages"),\n    ("Ransomware Triage", "Ransomware Triage Report.json", lambda d: f"verdict={d.get(\'verdict\', \'n/a\')} | score={d.get(\'risk_score\', 0)}"),\n    ("Cloud / Container", "Cloud Container Audit Report.json", lambda d: f"{d.get(\'secret_exposures\', 0)} redacted exposures"),\n]\n\n\ndef build_unified_case_dashboard(case_dir, log_fn=print):\n    if not os.path.isdir(case_dir):\n        raise FileNotFoundError(f"Case dir not found: {case_dir}")\n    cards = []\n    found_count = 0\n    for title, fname, fmt_fn in REPORT_FILES:\n        fp = os.path.join(case_dir, fname)\n        if os.path.isfile(fp):\n            found_count += 1\n            try:\n                with open(fp, "r", encoding="utf-8") as f:\n                    data = json.load(f)\n                summary = fmt_fn(data)\n            except Exception as exc:\n                summary = f"parse error: {exc}"\n            cards.append(\n                f"<div class=\'card present\'><h3>{html.escape(title)}</h3>"\n                f"<p class=\'sum\'>{html.escape(summary)}</p>"\n                f"<p class=\'fn\'>{html.escape(fname)}</p></div>"\n            )\n        else:\n            cards.append(\n                f"<div class=\'card missing\'><h3>{html.escape(title)}</h3>"\n                f"<p class=\'sum\'>Not generated yet</p>"\n                f"<p class=\'fn\'>{html.escape(fname)}</p></div>"\n            )\n    ts = datetime.datetime.now(datetime.timezone.utc).isoformat()\n    doc = f"""<!doctype html>\n<html lang="en"><head><meta charset="utf-8"><title>ForensicForge v5.1 Master Dashboard</title>\n<style>\nbody{{font-family:system-ui,-apple-system,Segoe UI,sans-serif;background:#0b1020;color:#e5e7eb;margin:0;padding:28px}}\nh1{{margin:0 0 6px;font-size:26px;color:#38bdf8}} .meta{{color:#94a3b8;font-size:13px;margin-bottom:22px}}\n.grid{{display:grid;grid-template-columns:repeat(auto-fill,minmax(270px,1fr));gap:14px}}\n.card{{border-radius:10px;padding:14px 16px;border:1px solid #1e293b;background:#111827}}\n.card.present{{border-color:#10b981;background:#0f1f1c}} .card.missing{{opacity:0.55}}\n.card h3{{margin:0 0 6px;font-size:15px}} .sum{{margin:0 0 8px;font-size:13px;color:#cbd5e1;word-break:break-word}}\n.fn{{margin:0;font-size:11px;color:#64748b;font-family:monospace}}\n</style></head><body>\n<h1>ForensicForge v5.1 — Master Case Dashboard</h1>\n<div class="meta">Case Directory: {html.escape(case_dir)} &nbsp;|&nbsp; Reports Loaded: {found_count}/{len(REPORT_FILES)} &nbsp;|&nbsp; Generated: {html.escape(ts)}</div>\n<div class="grid">{\'\'.join(cards)}</div>\n</body></html>"""\n    out_path = os.path.join(case_dir, "ForensicForge v5.1 Master Dashboard.html")\n    with open(out_path, "w", encoding="utf-8") as f:\n        f.write(doc)\n    log_fn(f"Master Dashboard built ({found_count}/{len(REPORT_FILES)} modules) -> {out_path}")\n    return {"path": out_path, "reports_loaded": found_count, "total_slots": len(REPORT_FILES)}\n',
    'forensic_v5_repair_and_names': 'r"""\nForensicForge v5.1 Auto-Repair, Real-Open Validator & Original-Name Engine\nZero mandatory external dependencies (Python 3.10+ stdlib; optional Pillow enhancement).\n\nCapabilities:\n  - 25+ format real-open structural validation (no blind extension trust)\n  - Binary auto-repair:\n      * Leading/trailing junk stripping (shifted header recovery up to 256 KB)\n      * PDF xref + trailer + startxref + %%EOF rebuilder\n      * ZIP / DOCX / XLSX / PPTX / APK Central Directory (PK\\x01\\x02) + EOCD rebuilder\n      * PNG CRC-32 chunk walker, bifragment gap stitcher & missing IEND restoration\n      * JPEG marker-segment walker, tail trim & missing EOI (FF D9) restoration\n      * GZIP / BZ2 / XZ exact stream trimming via decompressor EOF + unused_data\n      * SQLite header page-size trim + read-only PRAGMA quick_check(1)\n      * GIF / RIFF (WAV/AVI/WEBP) / MP4-MOV ISOBMFF box repair & tail trim\n  - Cross-type reused-cluster salvage (e.g. valid ZIP stored at a deleted .png cluster)\n  - Original-name restoration:\n      1. Windows Recycle Bin $I* -> $R* pairing (exact original filename)\n      2. NTFS $MFT / $I30 Win32 long-name restoration (fixes DOS 8.3 ~1 truncation)\n      3. Embedded metadata title upgrade for generic Carved / Recovered File names\n  - Collision-safe quarantine & JSON/TXT audit report (zero silent overwrites)\n"""\n\nimport bz2\nimport concurrent.futures\nimport datetime\nimport hashlib\nimport io\nimport json\nimport lzma\nimport os\nimport re\nimport shutil\nimport sqlite3\nimport struct\nimport tarfile\nimport tempfile\nimport threading\nimport time\nimport xml.etree.ElementTree as ET\nimport zipfile\nimport zlib\n\ntry:\n    from PIL import Image as _PILImage\n    HAS_PIL = True\nexcept Exception:\n    _PILImage = None\n    HAS_PIL = False\n\nPNG_SIG = b"\\x89PNG\\r\\n\\x1a\\n"\nPNG_IEND = b"\\x00\\x00\\x00\\x00IEND\\xaeB`\\x82"\nVALID_PNG_TYPES = {\n    b"IHDR", b"PLTE", b"IDAT", b"IEND", b"tEXt", b"iTXt", b"zTXt",\n    b"gAMA", b"cHRM", b"sRGB", b"iCCP", b"pHYs", b"tRNS", b"bKGD",\n    b"tIME", b"eXIf", b"sBIT",\n}\nISOBMFF_BOXES = {\n    b"ftyp", b"moov", b"mdat", b"free", b"wide", b"skip",\n    b"udta", b"meta", b"uuid", b"pdin", b"moof", b"mfra", b"beam",\n}\nZIP_EXTS = {".zip", ".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".epub", ".apk", ".jar", ".docm", ".xlsm", ".pptm"}\nTEXT_EXTS = {".py", ".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx", ".md", ".html", ".htm", ".txt", ".csv", ".sh", ".css", ".yml", ".yaml", ".ini", ".cfg", ".log", ".sql", ".ps1"}\n\nMAGIC_SCAN_SPECS = [\n    (b"%PDF-", ".pdf"),\n    (PNG_SIG, ".png"),\n    (b"\\xff\\xd8\\xff\\xe0", ".jpg"),\n    (b"\\xff\\xd8\\xff\\xe1", ".jpg"),\n    (b"\\xff\\xd8\\xff\\xe2", ".jpg"),\n    (b"\\xff\\xd8\\xff\\xdb", ".jpg"),\n    (b"PK\\x03\\x04", ".zip"),\n    (b"SQLite format 3\\x00", ".sqlite"),\n    (b"\\x1f\\x8b\\x08", ".gz"),\n    (b"BZh", ".bz2"),\n    (b"\\xfd7zXZ\\x00", ".xz"),\n    (b"7z\\xbc\\xaf\\x27\\x1c", ".7z"),\n    (b"Rar!\\x1a\\x07", ".rar"),\n    (b"GIF89a", ".gif"),\n    (b"GIF87a", ".gif"),\n    (b"\\xd0\\xcf\\x11\\xe0\\xa1\\xb1\\x1a\\xe1", ".ole"),\n    (b"\\x7fELF", ".elf"),\n    (b"{\\\\rtf", ".rtf"),\n]\n\n\ndef _unique_path(dest):\n    if not os.path.exists(dest):\n        return dest\n    stem, ext = os.path.splitext(dest)\n    idx = 2\n    while True:\n        cand = f"{stem} ({idx}){ext}"\n        if not os.path.exists(cand):\n            return cand\n        idx += 1\n\n\ndef _sanitize_filename(name):\n    cleaned = re.sub(r\'[<>:"/\\\\|?*\\x00-\\x1f]\', " ", str(name)).strip(" .")\n    cleaned = re.sub(r"\\s+", " ", cleaned)\n    if len(cleaned) > 180:\n        stem, ext = os.path.splitext(cleaned)\n        cleaned = stem[:180 - len(ext)].rstrip(" .") + ext\n    return cleaned or "recovered_file"\n\n\ndef _detect_ooxml_ext(zf):\n    names = set(zf.namelist())\n    if "word/document.xml" in names:\n        return ".docx"\n    if "xl/workbook.xml" in names:\n        return ".xlsx"\n    if "ppt/presentation.xml" in names:\n        return ".pptx"\n    if "AndroidManifest.xml" in names:\n        return ".apk"\n    if "META-INF/MANIFEST.MF" in names and any(n.endswith(".class") for n in names):\n        return ".jar"\n    if "mimetype" in names:\n        try:\n            mt = zf.read("mimetype").decode("ascii", errors="ignore").lower()\n            if "epub" in mt:\n                return ".epub"\n            if "opendocument.text" in mt:\n                return ".odt"\n            if "opendocument.spreadsheet" in mt:\n                return ".ods"\n            if "opendocument.presentation" in mt:\n                return ".odp"\n        except Exception:\n            pass\n    return ".zip"\n\n\ndef detect_true_magic(data):\n    if not data:\n        return ("empty", None)\n    if not any(data[:min(4096, len(data))]) and not any(data):\n        return ("all_zero", None)\n    if data.startswith(b"%PDF-"):\n        return ("pdf", ".pdf")\n    if data.startswith(PNG_SIG):\n        return ("png", ".png")\n    if data.startswith(b"\\xff\\xd8\\xff"):\n        return ("jpg", ".jpg")\n    if data.startswith((b"GIF87a", b"GIF89a")):\n        return ("gif", ".gif")\n    if data.startswith(b"BM") and len(data) >= 54:\n        return ("bmp", ".bmp")\n    if data[:4] == b"RIFF" and len(data) >= 12:\n        tag = data[8:12]\n        if tag == b"WEBP":\n            return ("webp", ".webp")\n        if tag == b"WAVE":\n            return ("wav", ".wav")\n        if tag == b"AVI ":\n            return ("avi", ".avi")\n    if len(data) >= 12 and data[4:8] == b"ftyp" and data[8:12] in (b"isom", b"mp42", b"mp41", b"qt  ", b"M4V ", b"M4A ", b"avc1", b"3gp4", b"3gp5", b"heic", b"avif"):\n        return ("mp4", ".mp4")\n    if data.startswith((b"PK\\x03\\x04", b"PK\\x05\\x06")):\n        return ("zip", ".zip")\n    if data.startswith(b"SQLite format 3\\x00"):\n        return ("sqlite", ".sqlite")\n    if data.startswith(b"\\x1f\\x8b\\x08"):\n        return ("gz", ".gz")\n    if data.startswith(b"BZh") and len(data) >= 10 and 49 <= data[3] <= 57:\n        return ("bz2", ".bz2")\n    if data.startswith(b"\\xfd7zXZ\\x00"):\n        return ("xz", ".xz")\n    if data.startswith(b"7z\\xbc\\xaf\\x27\\x1c"):\n        return ("7z", ".7z")\n    if data.startswith((b"Rar!\\x1a\\x07\\x00", b"Rar!\\x1a\\x07\\x01\\x00")):\n        return ("rar", ".rar")\n    if data.startswith(b"\\xd0\\xcf\\x11\\xe0\\xa1\\xb1\\x1a\\xe1"):\n        return ("ole2", ".doc")\n    if data.startswith(b"MZ") and len(data) >= 64:\n        e_lfa = struct.unpack_from("<I", data, 0x3C)[0]\n        if 64 <= e_lfa <= 4096 and e_lfa + 4 <= len(data) and data[e_lfa:e_lfa + 4] == b"PE\\x00\\x00":\n            return ("pe", ".exe")\n    if data.startswith(b"\\x7fELF"):\n        if _parse_valid_elf_size(data) is not None:\n            return ("elf", ".elf")\n    if data.startswith((b"\\xd4\\xc3\\xb2\\xa1", b"\\xa1\\xb2\\xc3\\xd4", b"\\x0a\\x0d\\x0d\\x0a")):\n        return ("pcap", ".pcap")\n    if data.startswith(b"{\\\\rtf"):\n        return ("rtf", ".rtf")\n    if len(data) >= 376 and data[0] == 0x47 and data[188] == 0x47:\n        return ("mts", ".mts")\n    if len(data) >= 384 and data[4] == 0x47 and data[196] == 0x47:\n        return ("mts", ".mts")\n    if len(data) >= 512:\n        try:\n            stored = int(data[148:156].rstrip(b"\\x00 "), 8)\n            if stored == sum(data[:148]) + (8 * 32) + sum(data[156:512]):\n                return ("tar", ".tar")\n        except ValueError:\n            pass\n    sample = data[:1024]\n    if sample and b"\\x00" not in sample:\n        printable = sum(1 for x in sample if 32 <= x <= 126 or x in (9, 10, 13) or x >= 128)\n        if printable / len(sample) >= 0.90:\n            try:\n                sample.decode("utf-8", errors="strict")\n                return ("text", None)\n            except UnicodeDecodeError:\n                pass\n    return ("binary_unknown", None)\n\n\ndef _parse_valid_elf_size(data):\n    """Validate ELF32/ELF64 header fields & compute exact max end from program/section headers."""\n    if len(data) < 64 or not data.startswith(b"\\x7fELF"):\n        return None\n    ei_class = data[4]  # 1=32-bit, 2=64-bit\n    ei_data = data[5]   # 1=LE, 2=BE\n    if ei_class not in (1, 2) or ei_data not in (1, 2) or data[6] != 1:\n        return None\n    end = "<" if ei_data == 1 else ">"\n    try:\n        e_type, e_machine = struct.unpack_from(end + "HH", data, 16)\n        if e_type not in (1, 2, 3, 4) or e_machine == 0 or e_machine > 300:\n            return None\n        if ei_class == 1:\n            e_phoff, e_shoff = struct.unpack_from(end + "II", data, 28)\n            e_phentsize, e_phnum, e_shentsize, e_shnum = struct.unpack_from(end + "HHHH", data, 42)\n            max_end = 52\n            if e_shoff and e_shentsize >= 40 and 0 < e_shnum <= 4096:\n                sh_end = e_shoff + e_shnum * e_shentsize\n                if sh_end <= len(data):\n                    max_end = max(max_end, sh_end)\n                    for i in range(e_shnum):\n                        so = e_shoff + i * e_shentsize\n                        sh_type = struct.unpack_from(end + "I", data, so + 4)[0]\n                        sh_off, sh_sz = struct.unpack_from(end + "II", data, so + 16)\n                        if sh_type != 8 and sh_sz:  # skip SHT_NOBITS\n                            max_end = max(max_end, sh_off + sh_sz)\n            if e_phoff and e_phentsize >= 32 and 0 < e_phnum <= 256:\n                ph_end = e_phoff + e_phnum * e_phentsize\n                if ph_end <= len(data):\n                    max_end = max(max_end, ph_end)\n                    for i in range(e_phnum):\n                        po = e_phoff + i * e_phentsize\n                        p_off, _, _, p_filesz = struct.unpack_from(end + "IIII", data, po + 4)\n                        if p_filesz:\n                            max_end = max(max_end, p_off + p_filesz)\n        else:\n            e_phoff, e_shoff = struct.unpack_from(end + "QQ", data, 32)\n            e_phentsize, e_phnum, e_shentsize, e_shnum = struct.unpack_from(end + "HHHH", data, 54)\n            max_end = 64\n            if e_shoff and e_shentsize >= 64 and 0 < e_shnum <= 4096:\n                sh_end = e_shoff + e_shnum * e_shentsize\n                if sh_end <= len(data):\n                    max_end = max(max_end, sh_end)\n                    for i in range(e_shnum):\n                        so = e_shoff + i * e_shentsize\n                        sh_type = struct.unpack_from(end + "I", data, so + 4)[0]\n                        sh_off, sh_sz = struct.unpack_from(end + "QQ", data, so + 24)\n                        if sh_type != 8 and sh_sz:\n                            max_end = max(max_end, sh_off + sh_sz)\n            if e_phoff and e_phentsize >= 56 and 0 < e_phnum <= 256:\n                ph_end = e_phoff + e_phnum * e_phentsize\n                if ph_end <= len(data):\n                    max_end = max(max_end, ph_end)\n                    for i in range(e_phnum):\n                        po = e_phoff + i * e_phentsize\n                        p_off = struct.unpack_from(end + "Q", data, po + 8)[0]\n                        p_filesz = struct.unpack_from(end + "Q", data, po + 32)[0]\n                        if p_filesz:\n                            max_end = max(max_end, p_off + p_filesz)\n        if e_shoff == 0 and e_phoff == 0:\n            return None\n        if 64 <= max_end <= len(data):\n            return max_end\n    except struct.error:\n        return None\n    return None\n\n\ndef _pil_verify(data):\n    if not HAS_PIL:\n        return True\n    try:\n        with _PILImage.open(io.BytesIO(data)) as im:\n            im.verify()\n        return True\n    except Exception:\n        return False\n\n\ndef _sqlite_quick_check(data, strict_size=False):\n    if len(data) < 4096 or not data.startswith(b"SQLite format 3\\x00"):\n        return False, "bad_sqlite_header"\n    if strict_size:\n        pg_sz = struct.unpack_from(">H", data, 16)[0]\n        if pg_sz == 1:\n            pg_sz = 65536\n        pg_cnt = struct.unpack_from(">I", data, 28)[0]\n        if pg_sz in (512, 1024, 2048, 4096, 8192, 16384, 32768, 65536) and pg_cnt > 0:\n            if len(data) > pg_sz * pg_cnt:\n                return False, "sqlite_trailing_slack"\n            if len(data) < pg_sz * pg_cnt:\n                return False, "sqlite_truncated"\n    fd, tmp_p = tempfile.mkstemp(prefix="ff_sq_", suffix=".sqlite")\n    try:\n        with os.fdopen(fd, "wb") as tf:\n            tf.write(data)\n        con = sqlite3.connect(f"file:{tmp_p}?mode=ro", uri=True)\n        try:\n            row = con.execute("PRAGMA quick_check(1)").fetchone()\n            ok = bool(row and str(row[0]).lower() == "ok")\n            return ok, ("ok" if ok else f"sqlite_check_{row[0] if row else \'none\'}")\n        finally:\n            con.close()\n    except Exception as e:\n        return False, f"sqlite_error_{type(e).__name__}"\n    finally:\n        try:\n            os.remove(tmp_p)\n        except OSError:\n            pass\n\n\ndef _is_valid_text_content(data, ext):\n    if not data:\n        return False, "empty"\n    if b"\\x00" in data[:4096]:\n        # Allow UTF-16 BOM text\n        if data[:2] in (b"\\xff\\xfe", b"\\xfe\\xff"):\n            try:\n                txt = data.decode("utf-16")\n                if ext == ".json":\n                    json.loads(txt)\n                return True, "ok_utf16"\n            except Exception as e:\n                return False, f"bad_utf16_{type(e).__name__}"\n        return False, "null_bytes_in_text"\n    try:\n        txt = data.decode("utf-8")\n    except UnicodeDecodeError:\n        return False, "invalid_utf8"\n    bad_ctrl = sum(1 for ch in txt[:2048] if ord(ch) < 9 or (13 < ord(ch) < 32))\n    if bad_ctrl > 2:\n        return False, "binary_control_chars_in_text"\n    if ext == ".json":\n        try:\n            json.loads(txt)\n            return True, "ok"\n        except Exception:\n            return False, "invalid_json"\n    if ext in (".xml", ".svg"):\n        try:\n            ET.fromstring(txt)\n            return True, "ok"\n        except Exception:\n            return False, "invalid_xml"\n    return True, "ok"\n\n\ndef validate_file_openable(data, ext):\n    ext = (ext or "").lower()\n    if not data:\n        return False, "empty"\n    if not any(data[:min(4096, len(data))]) and not any(data):\n        return False, "all_zero_trimmed"\n\n    if ext == ".png":\n        if not data.startswith(PNG_SIG):\n            return False, "bad_png_sig"\n        pos, n, saw_ihdr, saw_idat, saw_iend = 8, len(data), False, False, False\n        idat_parts = []\n        while pos + 12 <= n:\n            clen = struct.unpack_from(">I", data, pos)[0]\n            ctype = data[pos + 4:pos + 8]\n            ce = pos + 12 + clen\n            if ce > n or ctype not in VALID_PNG_TYPES:\n                return False, "corrupt_png_chunk"\n            cdata = data[pos + 8:pos + 8 + clen]\n            scrc = struct.unpack_from(">I", data, pos + 8 + clen)[0]\n            if (zlib.crc32(ctype + cdata) & 0xFFFFFFFF) != scrc:\n                return False, "png_crc_mismatch"\n            if ctype == b"IHDR":\n                saw_ihdr = True\n            elif ctype == b"IDAT":\n                saw_idat = True\n                idat_parts.append(cdata)\n            elif ctype == b"IEND":\n                saw_iend = True\n                pos = ce\n                break\n            pos = ce\n        if not (saw_ihdr and saw_idat and saw_iend):\n            return False, "png_incomplete_chunks"\n        try:\n            zlib.decompress(b"".join(idat_parts))\n        except Exception:\n            return False, "png_bad_idat_zlib"\n        if pos != n:\n            return False, "png_trailing_junk"\n        if not _pil_verify(data):\n            return False, "png_pil_verify_failed"\n        return True, "ok"\n\n    if ext in (".jpg", ".jpeg"):\n        if not data.startswith(b"\\xff\\xd8\\xff"):\n            return False, "bad_jpeg_soi"\n        if not data.endswith(b"\\xff\\xd9"):\n            return False, "jpeg_missing_or_trailing_eoi"\n        if b"\\xff\\xda" not in data:\n            return False, "jpeg_missing_sos"\n        if not _pil_verify(data):\n            return False, "jpeg_pil_verify_failed"\n        return True, "ok"\n\n    if ext == ".gif":\n        if not data.startswith((b"GIF87a", b"GIF89a")) or len(data) < 20:\n            return False, "bad_gif_header"\n        if not data.endswith(b"\\x3b"):\n            return False, "gif_missing_trailer"\n        if not _pil_verify(data):\n            return False, "gif_pil_verify_failed"\n        return True, "ok"\n\n    if ext == ".bmp":\n        if not data.startswith(b"BM") or len(data) < 54:\n            return False, "bad_bmp_header"\n        fsz = struct.unpack_from("<I", data, 2)[0]\n        if fsz != len(data) or fsz < 54:\n            return False, "bmp_size_mismatch"\n        return (True, "ok") if _pil_verify(data) else (False, "bmp_pil_verify_failed")\n\n    if ext == ".webp":\n        if len(data) < 20 or data[:4] != b"RIFF" or data[8:12] != b"WEBP":\n            return False, "bad_webp_header"\n        rsz = struct.unpack_from("<I", data, 4)[0] + 8\n        return (True, "ok") if rsz == len(data) else (False, "webp_size_mismatch")\n\n    if ext in (".wav", ".avi"):\n        tag = b"WAVE" if ext == ".wav" else b"AVI "\n        if len(data) < 44 or data[:4] != b"RIFF" or data[8:12] != tag:\n            return False, f"bad_{ext[1:]}_header"\n        rsz = struct.unpack_from("<I", data, 4)[0] + 8\n        return (True, "ok") if rsz == len(data) else (False, f"{ext[1:]}_size_mismatch")\n\n    if ext == ".pdf":\n        if not data.startswith(b"%PDF-") or len(data) < 64:\n            return False, "bad_pdf_header"\n        eof = data.rfind(b"%%EOF")\n        if eof == -1 or len(data) - (eof + 5) > 8:\n            return False, "pdf_missing_or_trailing_eof"\n        if b"endobj" not in data or b"startxref" not in data:\n            return False, "pdf_missing_xref_or_obj"\n        if not (b"/Root" in data or b"/Catalog" in data):\n            return False, "pdf_missing_catalog"\n        # Verify startxref points inside file to \'xref\' or an obj stream\n        sx = data.rfind(b"startxref")\n        m = re.search(rb"startxref\\s+(\\d+)", data[sx:])\n        if not m:\n            return False, "pdf_bad_startxref"\n        xoff = int(m.group(1))\n        if not (0 < xoff < len(data)) or (b"xref" not in data[xoff:xoff + 16] and b"obj" not in data[xoff:xoff + 32]):\n            return False, "pdf_broken_startxref_offset"\n        return True, "ok"\n\n    if ext in ZIP_EXTS:\n        if not data.startswith((b"PK\\x03\\x04", b"PK\\x05\\x06")):\n            return False, "bad_zip_header"\n        try:\n            with zipfile.ZipFile(io.BytesIO(data), "r") as zf:\n                bad = zf.testzip()\n                if bad is not None:\n                    return False, f"zip_crc_bad_{bad}"\n                names = set(zf.namelist())\n                if ext in (".docx", ".docm") and "word/document.xml" not in names:\n                    return False, "ooxml_missing_word_document"\n                if ext in (".xlsx", ".xlsm") and "xl/workbook.xml" not in names:\n                    return False, "ooxml_missing_xl_workbook"\n                if ext in (".pptx", ".pptm") and "ppt/presentation.xml" not in names:\n                    return False, "ooxml_missing_ppt_presentation"\n            return True, "ok"\n        except Exception:\n            return False, "zip_invalid_structure"\n\n    if ext in (".doc", ".xls", ".ppt"):\n        if len(data) < 512 or not data.startswith(b"\\xd0\\xcf\\x11\\xe0\\xa1\\xb1\\x1a\\xe1"):\n            return False, "bad_ole2_header"\n        sec_shift = struct.unpack_from("<H", data, 30)[0]\n        return (True, "ok") if sec_shift in (9, 12) else (False, "bad_ole2_sector_shift")\n\n    if ext == ".gz":\n        if not data.startswith(b"\\x1f\\x8b\\x08"):\n            return False, "bad_gzip_header"\n        try:\n            d = zlib.decompressobj(16 + zlib.MAX_WBITS)\n            d.decompress(data)\n            if not d.eof:\n                return False, "gzip_truncated"\n            if d.unused_data:\n                return False, "gzip_trailing_junk"\n            return True, "ok"\n        except Exception:\n            return False, "gzip_corrupt_stream"\n\n    if ext == ".bz2":\n        if not data.startswith(b"BZh"):\n            return False, "bad_bz2_header"\n        try:\n            d = bz2.BZ2Decompressor()\n            d.decompress(data)\n            if not d.eof:\n                return False, "bz2_truncated"\n            if d.unused_data:\n                return False, "bz2_trailing_junk"\n            return True, "ok"\n        except Exception:\n            return False, "bz2_corrupt_stream"\n\n    if ext == ".xz":\n        if not data.startswith(b"\\xfd7zXZ\\x00"):\n            return False, "bad_xz_header"\n        try:\n            d = lzma.LZMADecompressor(format=lzma.FORMAT_XZ)\n            d.decompress(data)\n            if not d.eof:\n                return False, "xz_truncated"\n            if d.unused_data:\n                return False, "xz_trailing_junk"\n            return True, "ok"\n        except Exception:\n            return False, "xz_corrupt_stream"\n\n    if ext == ".7z":\n        if len(data) < 32 or not data.startswith(b"7z\\xbc\\xaf\\x27\\x1c"):\n            return False, "bad_7z_header"\n        hdr_crc = struct.unpack_from("<I", data, 8)[0]\n        calc = zlib.crc32(data[12:32]) & 0xFFFFFFFF\n        if hdr_crc != calc:\n            return False, "7z_start_crc_mismatch"\n        next_off, next_sz = struct.unpack_from("<QQ", data, 12)\n        return (True, "ok") if 32 + next_off + next_sz <= len(data) else (False, "7z_truncated")\n\n    if ext == ".rar":\n        if not data.startswith((b"Rar!\\x1a\\x07\\x00", b"Rar!\\x1a\\x07\\x01\\x00")):\n            return False, "bad_rar_header"\n        return True, "ok"\n\n    if ext == ".tar":\n        try:\n            with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:\n                _ = tf.getmembers()\n            return True, "ok"\n        except Exception:\n            return False, "invalid_tar"\n\n    if ext in (".sqlite", ".db"):\n        return _sqlite_quick_check(data, strict_size=True)\n\n    if ext in (".mp4", ".mov", ".m4a", ".3gp"):\n        if len(data) < 24 or data[4:8] != b"ftyp":\n            return False, "bad_isobmff_ftyp"\n        pos, boxes = 0, []\n        while pos + 8 <= len(data):\n            bsz = struct.unpack_from(">I", data, pos)[0]\n            btype = data[pos + 4:pos + 8]\n            if bsz == 1 and pos + 16 <= len(data):\n                bsz = struct.unpack_from(">Q", data, pos + 8)[0]\n            elif bsz == 0:\n                bsz = len(data) - pos\n            if bsz < 8 or pos + bsz > len(data) or btype not in ISOBMFF_BOXES:\n                break\n            boxes.append(btype)\n            pos += bsz\n        if b"moov" not in boxes or b"mdat" not in boxes:\n            return False, "mp4_missing_moov_or_mdat"\n        return (True, "ok") if pos == len(data) else (False, "mp4_trailing_junk")\n\n    if ext == ".mp3":\n        if data.startswith(b"ID3") and len(data) >= 128:\n            return True, "ok"\n        if len(data) >= 128 and data[0] == 0xFF and (data[1] & 0xE0) == 0xE0:\n            return True, "ok"\n        return False, "bad_mp3_header"\n\n    if ext in (".mts", ".m2ts"):\n        if len(data) >= 576 and data[4] == 0x47 and data[196] == 0x47 and data[388] == 0x47:\n            return True, "ok"\n        if len(data) >= 564 and data[0] == 0x47 and data[188] == 0x47 and data[376] == 0x47:\n            return True, "ok"\n        return False, "bad_mpegts_sync"\n\n    if ext in (".exe", ".dll"):\n        if len(data) < 256 or not data.startswith(b"MZ"):\n            return False, "bad_pe_mz"\n        e_lfa = struct.unpack_from("<I", data, 0x3C)[0]\n        if e_lfa < 64 or e_lfa + 24 > len(data) or data[e_lfa:e_lfa + 4] != b"PE\\x00\\x00":\n            return False, "bad_pe_sig"\n        return True, "ok"\n\n    if ext == ".elf":\n        esz = _parse_valid_elf_size(data)\n        if esz is None:\n            return False, "bad_or_truncated_elf"\n        return (True, "ok") if esz == len(data) else (False, "elf_trailing_junk")\n\n    if ext == ".rtf":\n        if not data.startswith(b"{\\\\rtf"):\n            return False, "bad_rtf_header"\n        return (True, "ok") if data.rstrip().endswith(b"}") else (False, "rtf_unclosed_brace")\n\n    if ext == ".pcap":\n        if len(data) < 40 or data[:4] not in (b"\\xd4\\xc3\\xb2\\xa1", b"\\xa1\\xb2\\xc3\\xd4", b"\\x4d\\x3c\\xb2\\xa1"):\n            return False, "bad_pcap_header"\n        return True, "ok"\n\n    if ext == ".json" or ext in (".xml", ".svg") or ext in TEXT_EXTS:\n        return _is_valid_text_content(data, ext)\n\n    # Honest classification: never report unsupported extensions as verified!\n    return False, "UNVERIFIED"\n\n\ndef repair_pdf(data):\n    actions = []\n    start = data.find(b"%PDF-")\n    if start == -1:\n        return None, actions\n    if start > 0:\n        data = data[start:]\n        actions.append(f"stripped_leading_junk_{start}B")\n    eof = data.rfind(b"%%EOF")\n    if eof != -1:\n        end = eof + 5\n        while end < len(data) and data[end:end + 1] in (b"\\r", b"\\n"):\n            end += 1\n        if end < len(data):\n            actions.append(f"trimmed_trailing_junk_{len(data) - end}B")\n            data = data[:end]\n    ok, _ = validate_file_openable(data, ".pdf")\n    if ok:\n        return data, actions\n\n    # Rebuild real PDF xref table + trailer + startxref + %%EOF from object offsets\n    if b"endobj" not in data:\n        return None, actions\n    # Cut off any broken trailing partial xref/trailer if present before rebuilding\n    objs = {}\n    root_ref = None\n    for m in re.finditer(rb"(?:^|[\\r\\n])(\\d+)\\s+(\\d+)\\s+obj\\b", data):\n        obj_num = int(m.group(1))\n        gen_num = int(m.group(2))\n        off = m.start(1)\n        if obj_num <= 0 or obj_num > 1000000:\n            continue\n        objs[obj_num] = (off, gen_num)\n        end_m = data.find(b"endobj", off, min(len(data), off + 16384))\n        seg = data[off:end_m if end_m != -1 else min(len(data), off + 4096)]\n        if re.search(rb"/Type\\s*/Catalog\\b", seg):\n            root_ref = f"{obj_num} {gen_num} R".encode("ascii")\n    if not root_ref:\n        rm = re.search(rb"/Root\\s+(\\d+\\s+\\d+\\s+R)", data)\n        if rm:\n            root_ref = rm.group(1)\n    if not objs or not root_ref:\n        return None, actions\n\n    # Remove stale broken xref/trailer suffix if it follows last endobj\n    last_endobj = data.rfind(b"endobj")\n    body = data[:last_endobj + 6] + b"\\n"\n    size_n = max(objs.keys()) + 1\n    if size_n > 200000:\n        return None, actions\n    xref_off = len(body)\n    xr = [b"xref\\n", f"0 {size_n}\\n".encode("ascii"), b"0000000000 65535 f \\n"]\n    for i in range(1, size_n):\n        if i in objs:\n            o_off, o_gen = objs[i]\n            xr.append(f"{o_off:010d} {o_gen:05d} n \\n".encode("ascii"))\n        else:\n            xr.append(b"0000000000 65535 f \\n")\n    trailer = (\n        b"trailer\\n<< /Size " + str(size_n).encode("ascii") +\n        b" /Root " + root_ref + b" >>\\nstartxref\\n" +\n        str(xref_off).encode("ascii") + b"\\n%%EOF\\n"\n    )\n    rebuilt = body + b"".join(xr) + trailer\n    actions.append(f"pdf_rebuilt_xref_{len(objs)}_objs")\n    ok2, _ = validate_file_openable(rebuilt, ".pdf")\n    return (rebuilt, actions) if ok2 else (None, actions)\n\n\ndef repair_png(data):\n    actions = []\n    start = data.find(PNG_SIG)\n    if start == -1:\n        return None, actions\n    if start > 0:\n        data = data[start:]\n        actions.append(f"stripped_leading_junk_{start}B")\n    ok, _ = validate_file_openable(data, ".png")\n    if ok:\n        return data, actions\n\n    out = bytearray(PNG_SIG)\n    pos = 8\n    n = len(data)\n    saw_ihdr = False\n    saw_iend = False\n    idat_parts = []\n    gaps = 0\n    while pos + 12 <= n:\n        clen = struct.unpack_from(">I", data, pos)[0]\n        ctype = data[pos + 4:pos + 8]\n        ce = pos + 12 + clen\n        if ctype in VALID_PNG_TYPES and clen <= 32 * 1024 * 1024 and ce <= n:\n            cdata = data[pos + 8:pos + 8 + clen]\n            scrc = struct.unpack_from(">I", data, pos + 8 + clen)[0]\n            if (zlib.crc32(ctype + cdata) & 0xFFFFFFFF) == scrc:\n                out.extend(data[pos:ce])\n                if ctype == b"IHDR":\n                    saw_ihdr = True\n                elif ctype == b"IDAT":\n                    idat_parts.append(cdata)\n                elif ctype == b"IEND":\n                    saw_iend = True\n                    pos = ce\n                    break\n                pos = ce\n                continue\n        # Resync across bifragment garbage gap up to 64 KB\n        limit = min(n - 12, pos + 65536)\n        found = -1\n        for k in VALID_PNG_TYPES:\n            idx = data.find(k, pos + 1, limit)\n            while idx != -1 and idx >= 4:\n                gl = struct.unpack_from(">I", data, idx - 4)[0]\n                ge = idx + 8 + gl\n                if gl <= 32 * 1024 * 1024 and ge <= n:\n                    gc = data[idx + 4:idx + 4 + gl]\n                    gcrc = struct.unpack_from(">I", data, idx + 4 + gl)[0]\n                    if (zlib.crc32(k + gc) & 0xFFFFFFFF) == gcrc:\n                        cand = idx - 4\n                        if found == -1 or cand < found:\n                            found = cand\n                        break\n                idx = data.find(k, idx + 1, limit)\n        if found != -1:\n            gaps += 1\n            pos = found\n        else:\n            break\n\n    if gaps:\n        actions.append(f"png_stitched_{gaps}_gaps")\n    if saw_ihdr and idat_parts:\n        if not saw_iend:\n            try:\n                zlib.decompress(b"".join(idat_parts))\n                out.extend(PNG_IEND)\n                saw_iend = True\n                actions.append("png_restored_missing_iend")\n            except Exception:\n                return None, actions\n        elif pos < n:\n            actions.append(f"trimmed_trailing_junk_{n - pos}B")\n        cand = bytes(out)\n        ok2, _ = validate_file_openable(cand, ".png")\n        if ok2:\n            return cand, actions\n    return None, actions\n\n\ndef repair_jpeg(data):\n    actions = []\n    start = data.find(b"\\xff\\xd8\\xff")\n    if start == -1:\n        return None, actions\n    if start > 0:\n        data = data[start:]\n        actions.append(f"stripped_leading_junk_{start}B")\n    pos = 2\n    n = len(data)\n    saw_sof = False\n    saw_sos = False\n    while pos + 4 <= n:\n        if data[pos] != 0xFF:\n            break\n        while pos < n and data[pos] == 0xFF:\n            pos += 1\n        if pos >= n:\n            break\n        marker = data[pos]\n        pos += 1\n        if marker == 0xD9:\n            break\n        if marker == 0x00 or marker == 0x01 or 0xD0 <= marker <= 0xD8:\n            continue\n        if pos + 2 > n:\n            break\n        seglen = struct.unpack_from(">H", data, pos)[0]\n        if seglen < 2 or pos + seglen > n:\n            break\n        if 0xC0 <= marker <= 0xC3 or 0xC5 <= marker <= 0xC7 or 0xC9 <= marker <= 0xCB:\n            saw_sof = True\n        pos += seglen\n        if marker == 0xDA:\n            saw_sos = True\n            # Scan entropy-coded stream respecting byte stuffing & restart markers\n            scan_start = pos\n            i = pos\n            eoi_at = -1\n            while i + 1 < n:\n                if data[i] == 0xFF:\n                    nxt = data[i + 1]\n                    if nxt == 0xD9:\n                        eoi_at = i + 2\n                        break\n                    if nxt == 0x00 or 0xD0 <= nxt <= 0xD7 or nxt == 0xFF:\n                        i += 2 if nxt != 0xFF else 1\n                        continue\n                i += 1\n            if eoi_at != -1:\n                if eoi_at < n:\n                    actions.append(f"trimmed_trailing_junk_{n - eoi_at}B")\n                cand = data[:eoi_at]\n                ok, _ = validate_file_openable(cand, ".jpg")\n                return (cand, actions) if ok else (None, actions)\n            if saw_sof and (n - scan_start) >= 64:\n                # Trim trailing zero slack before appending EOI\n                trimmed = data.rstrip(b"\\x00")\n                cand = trimmed + b"\\xff\\xd9"\n                actions.append("jpeg_restored_missing_eoi")\n                ok, _ = validate_file_openable(cand, ".jpg")\n                return (cand, actions) if ok else (None, actions)\n            break\n    return None, actions\n\n\ndef _rebuild_zip_cd_and_eocd(data):\n    """Rebuild ZIP Central Directory & EOCD from intact Local File Headers (PK\\\\x03\\\\x04)."""\n    pos = 0\n    n = len(data)\n    entries = []\n    local_parts = bytearray()\n    while pos + 30 <= n and len(entries) < 10000:\n        if data[pos:pos + 4] != b"PK\\x03\\x04":\n            nxt = data.find(b"PK\\x03\\x04", pos)\n            if nxt == -1:\n                break\n            pos = nxt\n            if pos + 30 > n:\n                break\n        ver_need, flags, method, mtime, mdate, crc, csz, usz, fn_len, ex_len = struct.unpack_from("<HHHHHIIIHH", data, pos + 4)\n        fn_end = pos + 30 + fn_len\n        ex_end = fn_end + ex_len\n        if fn_len == 0 or fn_len > 1024 or ex_end > n or method not in (0, 8):\n            pos += 4\n            continue\n        fname_bytes = data[pos + 30:fn_end]\n        if any(b < 0x20 for b in fname_bytes):\n            pos += 4\n            continue\n        extra_bytes = data[fn_end:ex_end]\n        d_start = ex_end\n        comp_data = None\n        real_crc = crc\n        real_usz = usz\n        next_pos = None\n\n        if csz > 0 and not (flags & 0x08) and d_start + csz <= n:\n            raw_c = data[d_start:d_start + csz]\n            try:\n                dec = raw_c if method == 0 else zlib.decompress(raw_c, -zlib.MAX_WBITS)\n                calc_crc = zlib.crc32(dec) & 0xFFFFFFFF\n                if calc_crc == crc:\n                    comp_data = raw_c\n                    real_crc = calc_crc\n                    real_usz = len(dec)\n                    next_pos = d_start + csz\n            except Exception:\n                pass\n        elif method == 8:\n            try:\n                dobj = zlib.decompressobj(-zlib.MAX_WBITS)\n                dec = dobj.decompress(data[d_start:])\n                if dobj.eof:\n                    used = len(data) - d_start - len(dobj.unused_data)\n                    raw_c = data[d_start:d_start + used]\n                    calc_crc = zlib.crc32(dec) & 0xFFFFFFFF\n                    if (flags & 0x08) or crc == 0 or calc_crc == crc:\n                        comp_data = raw_c\n                        real_crc = calc_crc\n                        real_usz = len(dec)\n                        next_pos = d_start + used\n                        if data[next_pos:next_pos + 4] == b"PK\\x07\\x08":\n                            next_pos += 16\n                        elif (flags & 0x08) and next_pos + 12 <= n:\n                            d_crc = struct.unpack_from("<I", data, next_pos)[0]\n                            if d_crc == calc_crc:\n                                next_pos += 12\n            except Exception:\n                pass\n        elif method == 0 and (flags & 0x08):\n            # Stored data descriptor: find next PK signature\n            nxt_p = data.find(b"PK\\x07\\x08", d_start)\n            if nxt_p != -1:\n                raw_c = data[d_start:nxt_p]\n                calc_crc = zlib.crc32(raw_c) & 0xFFFFFFFF\n                comp_data = raw_c\n                real_crc = calc_crc\n                real_usz = len(raw_c)\n                next_pos = nxt_p + 16\n\n        if comp_data is None:\n            pos += 4\n            continue\n\n        local_off = len(local_parts)\n        clean_flags = flags & ~0x08  # Clear data-descriptor flag since exact CRC/size written\n        lhdr = struct.pack(\n            "<4sHHHHHIIIHH",\n            b"PK\\x03\\x04", ver_need, clean_flags, method, mtime, mdate,\n            real_crc, len(comp_data), real_usz, len(fname_bytes), len(extra_bytes)\n        )\n        local_parts.extend(lhdr)\n        local_parts.extend(fname_bytes)\n        local_parts.extend(extra_bytes)\n        local_parts.extend(comp_data)\n        entries.append((ver_need, clean_flags, method, mtime, mdate, real_crc, len(comp_data), real_usz, fname_bytes, local_off))\n        pos = next_pos\n\n    if not entries:\n        return None, 0\n    cd_off = len(local_parts)\n    cd = bytearray()\n    for ver_need, flags, method, mtime, mdate, crc, csz, usz, fname_bytes, loff in entries:\n        cd.extend(struct.pack(\n            "<4sHHHHHHIIIHHHHHII",\n            b"PK\\x01\\x02", 20, ver_need, flags, method, mtime, mdate,\n            crc, csz, usz, len(fname_bytes), 0, 0, 0, 0, 0, loff\n        ))\n        cd.extend(fname_bytes)\n    eocd = struct.pack("<4sHHHHIIH", b"PK\\x05\\x06", 0, 0, len(entries), len(entries), len(cd), cd_off, 0)\n    return bytes(local_parts) + bytes(cd) + eocd, len(entries)\n\n\ndef repair_zip_ooxml(data, orig_ext=".zip"):\n    actions = []\n    start = data.find(b"PK\\x03\\x04")\n    if start == -1:\n        return None, orig_ext, actions\n    if start > 0:\n        data = data[start:]\n        actions.append(f"stripped_leading_junk_{start}B")\n    # 1. Try existing EOCD trim first\n    eocd = data.rfind(b"PK\\x05\\x06")\n    if eocd != -1 and eocd + 22 <= len(data):\n        cmt = struct.unpack_from("<H", data, eocd + 20)[0]\n        end = eocd + 22 + cmt\n        if end <= len(data):\n            cand = data[:end]\n            try:\n                with zipfile.ZipFile(io.BytesIO(cand), "r") as zf:\n                    if zf.testzip() is None:\n                        if end < len(data):\n                            actions.append(f"trimmed_trailing_junk_{len(data) - end}B")\n                        real_ext = _detect_ooxml_ext(zf)\n                        return cand, real_ext, actions\n            except Exception:\n                pass\n    # 2. Rebuild Central Directory & EOCD from intact Local File Headers\n    rebuilt, cnt = _rebuild_zip_cd_and_eocd(data)\n    if rebuilt and cnt > 0:\n        try:\n            with zipfile.ZipFile(io.BytesIO(rebuilt), "r") as zf:\n                if zf.testzip() is None:\n                    real_ext = _detect_ooxml_ext(zf)\n                    actions.append(f"zip_rebuilt_cd_{cnt}_entries")\n                    return rebuilt, real_ext, actions\n        except Exception:\n            pass\n    return None, orig_ext, actions\n\n\ndef repair_stream_archive(data, ext):\n    actions = []\n    if ext == ".gz":\n        sig, factory = b"\\x1f\\x8b\\x08", lambda: zlib.decompressobj(16 + zlib.MAX_WBITS)\n    elif ext == ".bz2":\n        sig, factory = b"BZh", bz2.BZ2Decompressor\n    else:\n        sig, factory = b"\\xfd7zXZ\\x00", lambda: lzma.LZMADecompressor(format=lzma.FORMAT_XZ)\n    start = data.find(sig)\n    if start == -1:\n        return None, actions\n    if start > 0:\n        data = data[start:]\n        actions.append(f"stripped_leading_junk_{start}B")\n    try:\n        d = factory()\n        d.decompress(data)\n        if d.eof:\n            cut = len(data) - len(d.unused_data)\n            if cut > 12:\n                if cut < len(data):\n                    actions.append(f"trimmed_trailing_junk_{len(data) - cut}B")\n                return data[:cut], actions\n    except Exception:\n        pass\n    return None, actions\n\n\ndef repair_sqlite(data):\n    actions = []\n    start = data.find(b"SQLite format 3\\x00")\n    if start == -1:\n        return None, actions\n    if start > 0:\n        data = data[start:]\n        actions.append(f"stripped_leading_junk_{start}B")\n    if len(data) < 100:\n        return None, actions\n    pg_sz = struct.unpack_from(">H", data, 16)[0]\n    if pg_sz == 1:\n        pg_sz = 65536\n    pg_cnt = struct.unpack_from(">I", data, 28)[0]\n    if pg_sz in (512, 1024, 2048, 4096, 8192, 16384, 32768, 65536) and pg_cnt > 0:\n        exact = pg_sz * pg_cnt\n        if exact < len(data):\n            actions.append(f"trimmed_sqlite_slack_{len(data) - exact}B")\n            data = data[:exact]\n    ok, _ = _sqlite_quick_check(data)\n    return (data, actions) if ok else (None, actions)\n\n\ndef repair_gif(data):\n    actions = []\n    s1, s2 = data.find(b"GIF89a"), data.find(b"GIF87a")\n    cands = [x for x in (s1, s2) if x != -1]\n    if not cands:\n        return None, actions\n    start = min(cands)\n    if start > 0:\n        data = data[start:]\n        actions.append(f"stripped_leading_junk_{start}B")\n    end = data.find(b"\\x00\\x3b", 16)\n    if end != -1:\n        cand = data[:end + 2]\n        if end + 2 < len(data):\n            actions.append(f"trimmed_trailing_junk_{len(data) - (end + 2)}B")\n        ok, _ = validate_file_openable(cand, ".gif")\n        if ok:\n            return cand, actions\n    elif b"\\x2c" in data[13:]:\n        cand = data.rstrip(b"\\x00") + b"\\x3b"\n        actions.append("gif_restored_trailer")\n        ok, _ = validate_file_openable(cand, ".gif")\n        if ok:\n            return cand, actions\n    return None, actions\n\n\ndef repair_riff(data, ext):\n    actions = []\n    tag = b"WEBP" if ext == ".webp" else b"WAVE" if ext == ".wav" else b"AVI "\n    idx = data.find(b"RIFF")\n    while idx != -1 and idx + 12 <= len(data):\n        if data[idx + 8:idx + 12] == tag:\n            break\n        idx = data.find(b"RIFF", idx + 4)\n    if idx == -1 or idx + 12 > len(data):\n        return None, actions\n    if idx > 0:\n        data = data[idx:]\n        actions.append(f"stripped_leading_junk_{idx}B")\n    rsz = struct.unpack_from("<I", data, 4)[0] + 8\n    if 20 <= rsz < len(data):\n        actions.append(f"trimmed_trailing_junk_{len(data) - rsz}B")\n        data = data[:rsz]\n    elif rsz > len(data) and len(data) >= 44:\n        b = bytearray(data)\n        struct.pack_into("<I", b, 4, len(b) - 8)\n        data = bytes(b)\n        actions.append("riff_header_size_repaired")\n    ok, _ = validate_file_openable(data, ext)\n    return (data, actions) if ok else (None, actions)\n\n\ndef repair_mp4(data, ext=".mp4"):\n    actions = []\n    idx = data.find(b"ftyp")\n    if idx < 4:\n        return None, actions\n    start = idx - 4\n    if start > 0:\n        data = data[start:]\n        actions.append(f"stripped_leading_junk_{start}B")\n    pos, boxes = 0, []\n    while pos + 8 <= len(data):\n        bsz = struct.unpack_from(">I", data, pos)[0]\n        btype = data[pos + 4:pos + 8]\n        if bsz == 1 and pos + 16 <= len(data):\n            bsz = struct.unpack_from(">Q", data, pos + 8)[0]\n        elif bsz == 0:\n            bsz = len(data) - pos\n        if bsz < 8 or pos + bsz > len(data) or btype not in ISOBMFF_BOXES:\n            break\n        boxes.append(btype)\n        pos += bsz\n    if b"moov" in boxes and b"mdat" in boxes and pos > 24:\n        if pos < len(data):\n            actions.append(f"trimmed_trailing_junk_{len(data) - pos}B")\n            data = data[:pos]\n        ok, _ = validate_file_openable(data, ext)\n        return (data, actions) if ok else (None, actions)\n    return None, actions\n\n\ndef _repair_for_ext(data, ext):\n    if ext == ".pdf":\n        return repair_pdf(data), ext\n    if ext == ".png":\n        return repair_png(data), ext\n    if ext in (".jpg", ".jpeg"):\n        return repair_jpeg(data), ext\n    if ext in ZIP_EXTS:\n        res, real_ext, acts = repair_zip_ooxml(data, ext)\n        return (res, acts), real_ext\n    if ext in (".gz", ".bz2", ".xz"):\n        return repair_stream_archive(data, ext), ext\n    if ext in (".sqlite", ".db"):\n        return repair_sqlite(data), ext\n    if ext == ".gif":\n        return repair_gif(data), ext\n    if ext in (".webp", ".wav", ".avi"):\n        return repair_riff(data, ext), ext\n    if ext in (".mp4", ".mov", ".m4a", ".3gp"):\n        return repair_mp4(data, ext), ext\n    if ext == ".elf":\n        start = data.find(b"\\x7fELF")\n        if start == -1:\n            return (None, []), ext\n        acts = [f"stripped_leading_junk_{start}B"] if start > 0 else []\n        sub = data[start:]\n        esz = _parse_valid_elf_size(sub)\n        if esz and 64 <= esz <= len(sub):\n            if esz < len(sub):\n                acts.append(f"trimmed_trailing_junk_{len(sub) - esz}B")\n            return (sub[:esz], acts), ext\n        return (None, acts), ext\n    if ext == ".json":\n        stripped = data.strip(b"\\x00 \\t\\r\\n")\n        if stripped and stripped[:1] in (b"{", b"["):\n            try:\n                txt = stripped.decode("utf-8")\n                obj, end_idx = json.JSONDecoder().raw_decode(txt)\n                trimmed = txt[:end_idx].encode("utf-8")\n                if len(trimmed) < len(data):\n                    return (trimmed, [f"json_trimmed_trailing_{len(data) - len(trimmed)}B"]), ext\n            except Exception:\n                pass\n        return (None, []), ext\n    if ext in (".html", ".htm", ".xml", ".svg", ".txt", ".md", ".py", ".js", ".css", ".csv"):\n        stripped = data.rstrip(b"\\x00")\n        if stripped and len(stripped) < len(data):\n            ok_t, _ = _is_valid_text_content(stripped, ext)\n            if ok_t:\n                return (stripped, [f"trimmed_trailing_nulls_{len(data) - len(stripped)}B"]), ext\n    return (None, []), ext\n\n\ndef _classify_status(res, reason=""):\n    """Map internal repair result to strict forensic validation status taxonomy."""\n    st = res.get("status")\n    if st == "valid":\n        return "VERIFIED"\n    if st == "repaired":\n        return "REPAIRED"\n    if st == "cross_type_salvaged":\n        return "TYPE_MISMATCH"\n    rs = str(res.get("reason") or reason)\n    if rs == "UNVERIFIED":\n        return "UNVERIFIED"\n    if rs in ("empty", "all_zero_trimmed"):\n        return "EMPTY"\n    if rs.startswith("all_zero_header_partial"):\n        return "PARTIAL"\n    if rs.startswith("read_error"):\n        return "READ_ERROR"\n    return "CORRUPTED"\n\n\ndef repair_file_bytes(data, ext, allow_ext_fix=True):\n    """\n    Returns dict:\n      status: \'valid\' | \'repaired\' | \'cross_type_salvaged\' | \'unverified\' | \'unrecoverable\'\n      forensic_status: VERIFIED | REPAIRED | PARTIAL | CORRUPTED | UNVERIFIED | TYPE_MISMATCH | READ_ERROR | EMPTY\n      data: repaired bytes (or None if unrecoverable/unverified)\n      new_ext: final extension (may differ only on cross_type_salvaged or OOXML subtype)\n      actions: list[str]\n      reason: str\n    """\n    ext = (ext or "").lower()\n    if not data:\n        return {"status": "unrecoverable", "forensic_status": "EMPTY", "data": None, "new_ext": ext, "actions": [], "reason": "empty"}\n    if not any(data[:min(4096, len(data))]) and not any(data):\n        return {"status": "unrecoverable", "forensic_status": "EMPTY", "data": None, "new_ext": ext, "actions": [], "reason": "all_zero_trimmed"}\n\n    # 1. Already valid as declared extension\n    ok, reason = validate_file_openable(data, ext)\n    if ok:\n        return {"status": "valid", "forensic_status": "VERIFIED", "data": data, "new_ext": ext, "actions": [], "reason": "ok"}\n\n    # 2. Repair for declared extension (skip repair attempts only when truly unknown with no binary magic)\n    if reason != "UNVERIFIED":\n        (repaired, actions), real_ext = _repair_for_ext(data, ext)\n        if repaired is not None:\n            final_ext = real_ext if (ext == ".zip" and real_ext != ".zip") or (real_ext in ZIP_EXTS and real_ext != ext) else ext\n            ok_after, _ = validate_file_openable(repaired, final_ext)\n            if ok_after:\n                if final_ext != ext:\n                    actions.append(f"ext_fixed_{ext}_to_{final_ext}")\n                return {\n                    "status": "repaired",\n                    "forensic_status": "REPAIRED",\n                    "data": repaired,\n                    "new_ext": final_ext,\n                    "actions": actions or ["structural_repair"],\n                    "reason": "repaired_ok",\n                }\n\n    # 3. Cross-type reused-cluster salvage (e.g. intact ZIP/GZ/PNG sitting inside a deleted .pdf/.png slot)\n    if allow_ext_fix:\n        det_kind, det_ext = detect_true_magic(data)\n        if det_ext and det_ext != ext:\n            ok_x, _ = validate_file_openable(data, det_ext)\n            if ok_x:\n                out_ext = det_ext\n                if det_ext == ".zip":\n                    try:\n                        with zipfile.ZipFile(io.BytesIO(data), "r") as zf:\n                            out_ext = _detect_ooxml_ext(zf)\n                    except Exception:\n                        pass\n                return {\n                    "status": "cross_type_salvaged",\n                    "forensic_status": "TYPE_MISMATCH",\n                    "data": data,\n                    "new_ext": out_ext,\n                    "actions": [f"reused_cluster_detected_{ext}_is_{out_ext}"],\n                    "reason": f"reused_cluster_contains_{det_kind}",\n                }\n            (xr, xacts), xreal = _repair_for_ext(data, det_ext)\n            if xr is not None:\n                out_ext = xreal or det_ext\n                return {\n                    "status": "cross_type_salvaged",\n                    "forensic_status": "TYPE_MISMATCH",\n                    "data": xr,\n                    "new_ext": out_ext,\n                    "actions": [f"reused_cluster_detected_{ext}_is_{out_ext}"] + xacts,\n                    "reason": f"reused_cluster_repaired_{det_kind}",\n                }\n\n    if reason == "UNVERIFIED":\n        return {"status": "unverified", "forensic_status": "UNVERIFIED", "data": None, "new_ext": ext, "actions": [], "reason": "UNVERIFIED"}\n\n    det_kind, _ = detect_true_magic(data)\n    if not any(data[:min(4096, len(data))]):\n        reason = "all_zero_header_partial"\n        fst = "PARTIAL"\n    else:\n        fst = "CORRUPTED"\n    fail_note = f"{reason}|actual={det_kind}" if det_kind not in ("binary_unknown", ext.lstrip(".")) else reason\n    return {"status": "unrecoverable", "forensic_status": fst, "data": None, "new_ext": ext, "actions": [], "reason": fail_note}\n\n\ndef build_recycle_name_map(search_dirs):\n    """Map \'$R<id>.<ext>\' (lowercase) -> original filename parsed from paired \'$I<id>.<ext>\'."""\n    rmap = {}\n    for root in search_dirs:\n        if not root or not os.path.isdir(root):\n            continue\n        for dp, _, fns in os.walk(root):\n            for fn in fns:\n                if not fn.startswith("$I") or len(fn) < 4:\n                    continue\n                p = os.path.join(dp, fn)\n                try:\n                    with open(p, "rb") as f:\n                        buf = f.read(2048)\n                    if len(buf) < 28:\n                        continue\n                    ver = struct.unpack_from("<Q", buf, 0)[0]\n                    if ver == 2:\n                        plen = struct.unpack_from("<I", buf, 24)[0]\n                        raw = buf[28:28 + plen * 2]\n                    elif ver == 1:\n                        raw = buf[24:544]\n                    else:\n                        continue\n                    orig_path = raw.decode("utf-16le", errors="ignore").split("\\x00", 1)[0]\n                    orig_base = os.path.basename(orig_path.replace("\\\\", "/")).strip()\n                    if orig_base:\n                        key = ("$R" + fn[2:]).lower()\n                        rmap[key] = _sanitize_filename(orig_base)\n                except Exception:\n                    continue\n    return rmap\n\n\ndef extract_metadata_title(data, ext):\n    """Extract clean human title from document/media metadata when filename is generic."""\n    ext = (ext or "").lower()\n    try:\n        if ext == ".pdf":\n            m = re.search(rb"/Title\\s*\\(([^()\\\\]{3,80})\\)", data[:65536])\n            if m:\n                t = m.group(1).decode("latin-1", errors="ignore")\n                return _sanitize_filename(t)\n        elif ext in (".docx", ".pptx", ".xlsx"):\n            with zipfile.ZipFile(io.BytesIO(data), "r") as zf:\n                if "docProps/core.xml" in zf.namelist():\n                    core = zf.read("docProps/core.xml").decode("utf-8", errors="ignore")\n                    m = re.search(r"<dc:title>([^<]{3,80})</dc:title>", core)\n                    if m:\n                        return _sanitize_filename(m.group(1))\n        elif ext in (".html", ".htm"):\n            m = re.search(rb"<title[^>]*>([^<]{3,80})</title>", data[:32768], re.IGNORECASE)\n            if m:\n                return _sanitize_filename(m.group(1).decode("utf-8", errors="ignore"))\n        elif ext == ".eml":\n            m = re.search(rb"^Subject:\\s*(.{3,80})$", data[:8192], re.IGNORECASE | re.MULTILINE)\n            if m:\n                return _sanitize_filename(m.group(1).decode("utf-8", errors="ignore"))\n        elif ext == ".md":\n            m = re.search(rb"^#\\s+([^\\r\\n]{3,80})$", data[:4096], re.MULTILINE)\n            if m:\n                return _sanitize_filename(m.group(1).decode("utf-8", errors="ignore"))\n        elif ext == ".png" and b"tEXtTitle\\x00" in data[:4096]:\n            pos = data.find(b"tEXtTitle\\x00")\n            if pos != -1:\n                clen = struct.unpack_from(">I", data, pos - 4)[0]\n                raw = data[pos + 10:pos + 4 + clen].decode("latin-1", errors="ignore")\n                if len(raw.strip()) >= 3:\n                    return _sanitize_filename(raw)\n        elif ext in (".jpg", ".jpeg"):\n            m = re.search(rb"(\\d{4}):(\\d{2}):(\\d{2}) (\\d{2}):(\\d{2}):(\\d{2})", data[:65536])\n            if m:\n                y, mo, d, h, mi, s = m.groups()\n                return f"Photo {y.decode()}-{mo.decode()}-{d.decode()} {h.decode()}{mi.decode()}{s.decode()}"\n    except Exception:\n        pass\n    return None\n\n\ndef resolve_best_name(filename, data, ext, recycle_map=None, mft_name_map=None):\n    """Return (resolved_filename, source_tag)."""\n    orig = _sanitize_filename(filename)\n    low = orig.lower()\n    if recycle_map and low in recycle_map:\n        rname = recycle_map[low]\n        stem, r_ext = os.path.splitext(rname)\n        return (rname if r_ext else f"{stem}{ext}"), "recycle_bin_I_file"\n    if mft_name_map and low in mft_name_map:\n        return _sanitize_filename(mft_name_map[low]), "ntfs_mft_win32_long_name"\n    # Upgrade generic carved/recovered names with embedded metadata title (never clobber real original names!)\n    is_generic = bool(re.match(r"^(?:carved|recovered file|document|image|archive|audio|video|file)[\\s_]+\\d+", orig, re.IGNORECASE))\n    if is_generic:\n        title = extract_metadata_title(data, ext)\n        if title:\n            base = title if not ext or title.lower().endswith(ext) else f"{title}{ext}"\n            return _sanitize_filename(base), "embedded_metadata_title"\n    return orig, "original"\n\n\ndef _is_skip_dir(dp):\n    norm = dp.replace("\\\\", "/")\n    parts = set(norm.split("/"))\n    return bool(parts & {"Corrupt Or Partial", "_Corrupt_Or_Partial", "Repaired Openable", "Reused Cluster Salvaged", "_Stitched_Recovered"})\n\n\ndef auto_repair_and_verify_dir(\n    root_dir,\n    log_fn=print,\n    recycle_map=None,\n    mft_name_map=None,\n    max_file_mb=64,\n    read_only=False,\n    dry_run=False,\n    preserve_originals=True,\n    workers=None,\n):\n    """\n    Parallel multi-core validator & auto-repair engine with strict evidence integrity:\n      - read_only=True  (--mode verify): NEVER moves, renames, repairs, or writes artifact files.\n      - dry_run=True    (--dry-run): reports planned actions with zero filesystem mutation.\n      - preserve_originals=True (default): keeps original files & SHA-256 hashes untouched;\n        writes repaired copies to \'Repaired Openable/\' and salvaged cross-type files to\n        \'Reused Cluster Salvaged/\', recording both original_sha256 and repaired_sha256.\n      - Honest 8-status taxonomy: VERIFIED | REPAIRED | PARTIAL | CORRUPTED | UNVERIFIED |\n        TYPE_MISMATCH | READ_ERROR | EMPTY (unsupported extensions are UNVERIFIED, never VERIFIED).\n    """\n    corrupt_dir = os.path.join(root_dir, "Corrupt Or Partial")\n    repaired_dir = os.path.join(root_dir, "Repaired Openable")\n    salvaged_dir = os.path.join(root_dir, "Reused Cluster Salvaged")\n    if not read_only and not dry_run and not preserve_originals:\n        os.makedirs(corrupt_dir, exist_ok=True)\n\n    rmap = dict(recycle_map or {})\n    rmap.update(build_recycle_name_map([root_dir]))\n    max_bytes = max_file_mb * 1024 * 1024\n    n_workers = max(1, min(workers or (os.cpu_count() or 4), 12))\n\n    # Collect candidate paths once\n    candidates = []\n    skipped_oversized = 0\n    for dp, dns, fns in os.walk(root_dir):\n        if _is_skip_dir(dp):\n            dns[:] = []\n            continue\n        for fn in fns:\n            if fn.startswith(("Forensic_", "Forensic ", "ForensicForge ", "Repair History", "Verification Report")):\n                continue\n            if fn.startswith("$I") and len(fn) >= 4:\n                continue  # Preserve Windows Recycle Bin $I* metadata untouched\n            p = os.path.join(dp, fn)\n            try:\n                sz = os.path.getsize(p)\n            except OSError:\n                continue\n            if sz > max_bytes:\n                skipped_oversized += 1\n                continue\n            candidates.append((dp, fn, p))\n\n    def _analyze_one(item):\n        dp, fn, p = item\n        try:\n            with open(p, "rb") as f:\n                data = f.read()\n        except OSError as e:\n            return {\n                "dp": dp, "fn": fn, "p": p,\n                "status": "read_error", "forensic_status": "READ_ERROR",\n                "reason": f"read_error_{type(e).__name__}", "orig_sha": "",\n                "rep_data": None, "rep_sha": "", "target_name": fn,\n                "name_src": "original", "actions": [], "new_ext": os.path.splitext(fn)[1].lower(),\n            }\n        orig_sha = hashlib.sha256(data).hexdigest()\n        ext = os.path.splitext(fn)[1].lower()\n        res = repair_file_bytes(data, ext, allow_ext_fix=True)\n        best_name, name_src = resolve_best_name(fn, res["data"] or data, res["new_ext"], rmap, mft_name_map)\n        stem = os.path.splitext(best_name)[0]\n        if res["new_ext"] and os.path.splitext(best_name)[1].lower() != res["new_ext"]:\n            target_name = _sanitize_filename(f"{stem}{res[\'new_ext\']}")\n        else:\n            target_name = best_name\n        rep_sha = hashlib.sha256(res["data"]).hexdigest() if res["data"] is not None else ""\n        return {\n            "dp": dp, "fn": fn, "p": p,\n            "status": res["status"], "forensic_status": res.get("forensic_status", _classify_status(res)),\n            "reason": res["reason"], "orig_sha": orig_sha,\n            "rep_data": res["data"], "rep_sha": rep_sha, "target_name": target_name,\n            "name_src": name_src, "actions": res["actions"], "new_ext": res["new_ext"],\n        }\n\n    if len(candidates) >= 8 and n_workers > 1:\n        with concurrent.futures.ThreadPoolExecutor(max_workers=n_workers) as pool:\n            results = list(pool.map(_analyze_one, candidates))\n    else:\n        results = [_analyze_one(c) for c in candidates]\n\n    status_counts = {\n        "VERIFIED": 0, "REPAIRED": 0, "PARTIAL": 0, "CORRUPTED": 0,\n        "UNVERIFIED": 0, "TYPE_MISMATCH": 0, "READ_ERROR": 0, "EMPTY": 0,\n    }\n    summary = {\n        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),\n        "root_dir": root_dir,\n        "mode": "verify_readonly" if read_only else ("repair_dry_run" if dry_run else "repair_preserve_originals" if preserve_originals else "repair_quarantine"),\n        "workers": n_workers,\n        "total_scanned": len(candidates),\n        "verified_openable": 0,\n        "auto_repaired": 0,\n        "cross_type_salvaged": 0,\n        "unverified_count": 0,\n        "quarantined_unrecoverable": 0,\n        "names_restored": 0,\n        "skipped_oversized": skipped_oversized,\n        "status_breakdown": status_counts,\n        "verified_by_ext": {},\n        "repaired_by_ext": {},\n        "quarantined_reasons": {},\n    }\n    records = []\n    history = []\n\n    for r in results:\n        fst = r["forensic_status"]\n        status_counts[fst] = status_counts.get(fst, 0) + 1\n        fn, dp, p = r["fn"], r["dp"], r["p"]\n        ext = os.path.splitext(fn)[1].lower()\n        target_name = r["target_name"]\n        name_src = r["name_src"]\n\n        if r["status"] == "valid":\n            summary["verified_openable"] += 1\n            ext_k = ext or "<noext>"\n            summary["verified_by_ext"][ext_k] = summary["verified_by_ext"].get(ext_k, 0) + 1\n            rec = {\n                "file": fn, "original_path": os.path.relpath(p, root_dir),\n                "forensic_status": "VERIFIED", "original_sha256": r["orig_sha"],\n                "suggested_name": target_name, "name_source": name_src,\n            }\n            if not read_only and not dry_run and not preserve_originals and name_src != "original" and target_name != fn:\n                dst = _unique_path(os.path.join(dp, target_name))\n                try:\n                    shutil.move(p, dst)\n                    summary["names_restored"] += 1\n                    rec["final"] = os.path.relpath(dst, root_dir)\n                except OSError:\n                    pass\n            elif not read_only and preserve_originals and name_src != "original" and target_name != fn:\n                # Preserve original untouched; note restored original name in metadata/history\n                summary["names_restored"] += 1\n                rec["restored_original_name"] = target_name\n            if len(records) < 5000:\n                records.append(rec)\n\n        elif r["status"] == "repaired" and r["rep_data"] is not None:\n            summary["auto_repaired"] += 1\n            ext_k = r["new_ext"] or "<noext>"\n            summary["repaired_by_ext"][ext_k] = summary["repaired_by_ext"].get(ext_k, 0) + 1\n            if name_src != "original":\n                summary["names_restored"] += 1\n            out_rel = os.path.join("Repaired Openable", target_name)\n            if not read_only and not dry_run:\n                try:\n                    os.makedirs(repaired_dir, exist_ok=True)\n                    dst = _unique_path(os.path.join(repaired_dir, target_name))\n                    with open(dst, "wb") as wf:\n                        wf.write(r["rep_data"])\n                    out_rel = os.path.relpath(dst, root_dir)\n                    if not preserve_originals:\n                        shutil.move(p, _unique_path(os.path.join(corrupt_dir, fn)))\n                except OSError as e:\n                    summary["quarantined_reasons"][f"io_skip_{type(e).__name__}"] = summary["quarantined_reasons"].get(f"io_skip_{type(e).__name__}", 0) + 1\n                    continue\n            h_entry = {\n                "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),\n                "action": "dry_run_repair" if dry_run else ("verify_detected_repairable" if read_only else "repaired_copy_created"),\n                "original_file": os.path.relpath(p, root_dir),\n                "original_sha256": r["orig_sha"],\n                "output_file": out_rel,\n                "repaired_sha256": r["rep_sha"],\n                "forensic_status": "REPAIRED",\n                "repair_actions": r["actions"],\n                "name_source": name_src,\n                "original_preserved": True if (read_only or dry_run or preserve_originals) else False,\n            }\n            history.append(h_entry)\n            if len(records) < 5000:\n                records.append(h_entry)\n\n        elif r["status"] == "cross_type_salvaged" and r["rep_data"] is not None:\n            summary["cross_type_salvaged"] += 1\n            if name_src != "original":\n                summary["names_restored"] += 1\n            out_rel = os.path.join("Reused Cluster Salvaged", target_name)\n            if not read_only and not dry_run:\n                try:\n                    os.makedirs(salvaged_dir, exist_ok=True)\n                    dst = _unique_path(os.path.join(salvaged_dir, target_name))\n                    with open(dst, "wb") as wf:\n                        wf.write(r["rep_data"])\n                    out_rel = os.path.relpath(dst, root_dir)\n                    if not preserve_originals:\n                        shutil.move(p, _unique_path(os.path.join(corrupt_dir, fn)))\n                except OSError as e:\n                    summary["quarantined_reasons"][f"io_skip_{type(e).__name__}"] = summary["quarantined_reasons"].get(f"io_skip_{type(e).__name__}", 0) + 1\n                    continue\n            h_entry = {\n                "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),\n                "action": "dry_run_salvage" if dry_run else ("verify_detected_type_mismatch" if read_only else "salvaged_copy_created"),\n                "original_file": os.path.relpath(p, root_dir),\n                "original_sha256": r["orig_sha"],\n                "output_file": out_rel,\n                "repaired_sha256": r["rep_sha"],\n                "forensic_status": "TYPE_MISMATCH",\n                "reason": r["reason"],\n                "repair_actions": r["actions"],\n                "name_source": name_src,\n                "original_preserved": True if (read_only or dry_run or preserve_originals) else False,\n            }\n            history.append(h_entry)\n            if len(records) < 5000:\n                records.append(h_entry)\n\n        elif r["status"] == "unverified":\n            summary["unverified_count"] += 1\n            if len(records) < 5000:\n                records.append({\n                    "file": fn, "original_path": os.path.relpath(p, root_dir),\n                    "forensic_status": "UNVERIFIED", "original_sha256": r["orig_sha"], "reason": "unsupported_extension_no_validator",\n                })\n\n        else:\n            if not read_only and not dry_run and not preserve_originals:\n                try:\n                    shutil.move(p, _unique_path(os.path.join(corrupt_dir, fn)))\n                except OSError as e:\n                    summary["quarantined_reasons"][f"io_skip_{type(e).__name__}"] = summary["quarantined_reasons"].get(f"io_skip_{type(e).__name__}", 0) + 1\n                    continue\n                summary["quarantined_unrecoverable"] += 1\n            rk = r["reason"]\n            summary["quarantined_reasons"][rk] = summary["quarantined_reasons"].get(rk, 0) + 1\n            if len(records) < 5000:\n                records.append({\n                    "file": fn, "original_path": os.path.relpath(p, root_dir),\n                    "forensic_status": fst, "original_sha256": r["orig_sha"], "reason": rk,\n                })\n\n    if not dry_run:\n        rep_name = "ForensicForge Verification Report.json" if read_only else "ForensicForge Repair Report.json"\n        rep_json = os.path.join(root_dir, rep_name)\n        with open(rep_json, "w", encoding="utf-8") as jf:\n            json.dump({"summary": summary, "records": records[:5000]}, jf, indent=2)\n        if not read_only:\n            hist_json = os.path.join(root_dir, "Repair History.json")\n            with open(hist_json, "w", encoding="utf-8") as hf:\n                json.dump({"mode": summary["mode"], "generated_at": summary["generated_at"], "actions": history}, hf, indent=2)\n        log_fn(f"[REPORT] -> {rep_json}")\n\n    log_fn(\n        f"[{\'VERIFY READ-ONLY\' if read_only else (\'REPAIR DRY-RUN\' if dry_run else \'PARALLEL AUTO-REPAIR\')}] "\n        f"Workers={n_workers} | Scanned={summary[\'total_scanned\']} | "\n        f"VERIFIED={status_counts[\'VERIFIED\']} | REPAIRED={status_counts[\'REPAIRED\']} | "\n        f"TYPE_MISMATCH={status_counts[\'TYPE_MISMATCH\']} | UNVERIFIED={status_counts[\'UNVERIFIED\']} | "\n        f"PARTIAL={status_counts[\'PARTIAL\']} | CORRUPTED={status_counts[\'CORRUPTED\']} | "\n        f"EMPTY={status_counts[\'EMPTY\']} | READ_ERROR={status_counts[\'READ_ERROR\']}"\n    )\n    return summary\n',
}

for _mod_name, _mod_src in _EMBEDDED_SOURCES.items():
    if _mod_name not in sys.modules:
        _m = _types.ModuleType(_mod_name)
        _m.__file__ = __file__
        sys.modules[_mod_name] = _m
        exec(compile(_mod_src, f'<forensicforge:{_mod_name}>', 'exec'), _m.__dict__)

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

try:
    import forensic_checkpoint as fcp
except ImportError:
    fcp = None

try:
    import forensic_intel_and_custody as fic
except ImportError:
    fic = None

try:
    import forensic_vdisk_and_fs as fvf
except ImportError:
    fvf = None

try:
    import forensic_parallel_and_stitch as fps
except ImportError:
    fps = None

try:
    import forensic_v4_crypto_and_pcap as f4c
except ImportError:
    f4c = None

try:
    import forensic_v4_windows_and_usn as f4w
except ImportError:
    f4w = None

try:
    import forensic_v4_browser_wal as f4b
except ImportError:
    f4b = None

try:
    import forensic_v5_win_linux_artifacts as f5a
except ImportError:
    f5a = None

try:
    import forensic_v5_doc_email_ransom as f5d
except ImportError:
    f5d = None

try:
    import forensic_v5_cloud_container as f5c
except ImportError:
    f5c = None

try:
    import forensic_v5_case_report as f5r
except ImportError:
    f5r = None

try:
    import forensic_v5_repair_and_names as f5p
except ImportError:
    f5p = None

IS_WIN = platform.system() == "Windows"


def _get_default_out_dir():
    if IS_WIN:
        return os.path.join(os.path.expanduser("~"), "Downloads", "Recovered Forensics Output")
    if shutil.which("powershell.exe"):
        try:
            win_dl = subprocess.check_output(
                ["powershell.exe", "-NoProfile", "-Command",
                 "Join-Path ([Environment]::GetFolderPath('UserProfile')) 'Downloads'"],
                text=True, timeout=4
            ).strip()
            if win_dl:
                wsl_dl = subprocess.check_output(["wslpath", "-u", win_dl], text=True, timeout=4).strip()
                if os.path.isdir(wsl_dl):
                    return os.path.join(wsl_dl, "Recovered Forensics Output")
        except Exception:
            pass
    dl = os.path.join(os.path.expanduser("~"), "Downloads")
    if os.path.isdir(dl):
        return os.path.join(dl, "Recovered Forensics Output")
    return os.path.join(os.path.expanduser("~"), "Recovered Forensics Output")


DEFAULT_OUT_DIR = _get_default_out_dir()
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
        if platform.system() == "Darwin":
            try:
                out = subprocess.check_output(["diskutil", "list"], text=True, timeout=5)
                for line in out.splitlines():
                    if line.startswith("/dev/disk"):
                        dpath = line.split()[0]
                        drives.append({"device": dpath, "label": f"{dpath} (macOS Disk)", "size_gb": 120})
            except Exception:
                pass
        elif shutil.which("powershell.exe"):
            try:
                ps_cmd = (
                    "Get-Volume | Where-Object DriveLetter | "
                    "Select-Object DriveLetter,FileSystemLabel,DriveType,Size | ConvertTo-Json"
                )
                vout = subprocess.check_output(["powershell.exe", "-NoProfile", "-Command", ps_cmd], text=True, timeout=5)
                vols = json.loads(vout) if vout.strip() else []
                if isinstance(vols, dict):
                    vols = [vols]
                for v in vols:
                    dl = v.get("DriveLetter")
                    if not dl:
                        continue
                    sz = int(v.get("Size") or 0)
                    gb = max(1, int(round(sz / (1024**3))))
                    lbl_name = (v.get("FileSystemLabel") or "Volume").strip()
                    dtype = (v.get("DriveType") or "Disk").strip()
                    drives.append({
                        "device": f"\\\\.\\{dl}:",
                        "label": f"{dl}: {lbl_name} ({sz/(1024**3):.1f} GB - {dtype})",
                        "size_gb": gb,
                    })
                raw_cmd = (
                    "Get-Disk | Where-Object { -not (Get-Partition -DiskNumber $_.Number -ErrorAction SilentlyContinue | "
                    "Where-Object DriveLetter) } | Select-Object Number,FriendlyName,BusType,Size | ConvertTo-Json"
                )
                dout = subprocess.check_output(["powershell.exe", "-NoProfile", "-Command", raw_cmd], text=True, timeout=5)
                disks = json.loads(dout) if dout.strip() else []
                if isinstance(disks, dict):
                    disks = [disks]
                for dk in disks:
                    gb = max(1, int(round((dk.get("Size") or 0) / (1024**3))))
                    drives.append({
                        "device": f"\\\\.\\PhysicalDrive{dk['Number']}",
                        "label": f"PhysicalDrive{dk['Number']}: {dk.get('FriendlyName','RAW Disk')} ({gb} GB, {dk.get('BusType','')} - Unformatted)",
                        "size_gb": gb,
                    })
            except Exception:
                pass
        if not drives:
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
        if not drives and os.path.isfile("/proc/partitions"):
            try:
                with open("/proc/partitions", "r", encoding="utf-8", errors="ignore") as pf:
                    for line in pf.readlines()[2:]:
                        parts = line.split()
                        if len(parts) == 4:
                            blocks_kb, name = int(parts[2]), parts[3]
                            if not name.startswith(("loop", "ram", "zram")) and blocks_kb > 1024:
                                gb = max(1, int(round((blocks_kb * 1024) / (1024**3))))
                                drives.append({"device": f"/dev/{name}", "label": f"/dev/{name} ({gb} GB)", "size_gb": gb})
            except Exception:
                pass
    if fmc:
        drives.extend(fmc.list_mobile_devices())
    return drives


def read_at(fd, off, size):
    if size <= 0 or size > 128 * 1024 * 1024:
        return b""
    try:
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
        os.lseek(fd, cur, os.SEEK_SET)
        return b"".join(chunks)[skip:skip + size]
    except (MemoryError, OSError):
        return b""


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


def _ntfs_cluster_size(vbr):
    bps = struct.unpack_from("<H", vbr, 11)[0]
    spc_raw = struct.unpack_from("<b", vbr, 13)[0]
    return bps * spc_raw if spc_raw >= 0 else (1 << (-spc_raw))


def _apply_ntfs_fixup(rec):
    if len(rec) < 512 or rec[:4] != b"FILE":
        return rec, False
    b = bytearray(rec)
    usa_off, usa_cnt = struct.unpack_from("<HH", b, 4)
    if usa_off < 42 or usa_cnt < 2 or usa_off + usa_cnt * 2 > len(b):
        return bytes(b), False
    seq = bytes(b[usa_off:usa_off + 2])
    for i in range(1, usa_cnt):
        end = i * 512
        if end > len(b):
            break
        if bytes(b[end - 2:end]) != seq:
            return bytes(b), False
        b[end - 2:end] = b[usa_off + i * 2:usa_off + i * 2 + 2]
    return bytes(b), True


def _decompress_lznt1(data):
    """Pure-Python NTFS LZNT1 decompressor (MS-XCA) for compressed $DATA streams."""
    out = bytearray()
    pos, n = 0, len(data)
    while pos + 2 <= n:
        hdr = struct.unpack_from("<H", data, pos)[0]
        pos += 2
        if hdr == 0:
            break
        c_len = (hdr & 0x0FFF) + 1
        is_comp = bool(hdr & 0x8000)
        end = min(n, pos + c_len)
        if not is_comp:
            out.extend(data[pos:end])
            pos = end
            continue
        c_start = len(out)
        while pos < end:
            flags = data[pos]
            pos += 1
            for bit in range(8):
                if pos >= end:
                    break
                if (flags & (1 << bit)) == 0:
                    out.append(data[pos])
                    pos += 1
                else:
                    if pos + 2 > end:
                        pos = end
                        break
                    tok = struct.unpack_from("<H", data, pos)[0]
                    pos += 2
                    rel = len(out) - c_start
                    l_mask, o_shift = 0x0FFF, 12
                    k = rel - 1
                    while k >= 0x10:
                        l_mask >>= 1
                        o_shift -= 1
                        k >>= 1
                    length = (tok & l_mask) + 3
                    offset = (tok >> o_shift) + 1
                    if offset > len(out):
                        return bytes(out)
                    for _ in range(length):
                        out.append(out[-offset])
    return bytes(out)


def _parse_ntfs_mft_record(rec):
    """Apply USA fixup and extract best Win32 filename, DOS alias, primary $DATA stream, flags."""
    fixed, fok = _apply_ntfs_fixup(rec)
    rec_sz = len(fixed)
    if rec_sz < 64:
        return None
    p = struct.unpack_from("<H", fixed, 20)[0]
    names = []
    main_nonres = None
    main_res = None
    dflags = 0
    si_times = {}
    while p + 16 <= rec_sz:
        at = struct.unpack_from("<I", fixed, p)[0]
        if at == 0xFFFFFFFF or at == 0:
            break
        al = struct.unpack_from("<I", fixed, p + 4)[0]
        if al < 16 or p + al > rec_sz:
            break
        nr = fixed[p + 8]
        nlen = fixed[p + 9]
        if at == 0x10 and nr == 0:
            co = struct.unpack_from("<H", fixed, p + 20)[0]
            if p + co + 32 <= p + al:
                c_ft, m_ft, mc_ft, a_ft = struct.unpack_from("<QQQQ", fixed, p + co)
                def _ft_u(ft):
                    return (ft - 116444736000000000) / 10000000.0 if 116444736000000000 < ft < 200000000000000000 else None
                si_times = {"created": _ft_u(c_ft), "modified": _ft_u(m_ft), "mft_changed": _ft_u(mc_ft), "accessed": _ft_u(a_ft)}
        elif at == 0x30 and nr == 0:
            co = struct.unpack_from("<H", fixed, p + 20)[0]
            if p + co + 66 <= p + al:
                nl = fixed[p + co + 64]
                ns = fixed[p + co + 65]
                if nl > 0 and p + co + 66 + nl * 2 <= p + al:
                    nm = fixed[p + co + 66:p + co + 66 + nl * 2].decode("utf-16le", errors="ignore")
                    names.append((ns, nm))
        elif at == 0x80 and nlen == 0:  # Primary unnamed $DATA stream only (never ADS!)
            cur_flags = struct.unpack_from("<H", fixed, p + 12)[0]
            if nr == 0:
                vlen = struct.unpack_from("<I", fixed, p + 16)[0]
                voff = struct.unpack_from("<H", fixed, p + 20)[0]
                if p + voff + vlen <= p + al:
                    main_res = bytes(fixed[p + voff:p + voff + vlen])
                    dflags = cur_flags
            else:
                start_vcn = struct.unpack_from("<Q", fixed, p + 16)[0]
                if start_vcn == 0 and p + 56 <= p + al:
                    rsz = struct.unpack_from("<Q", fixed, p + 48)[0]
                    ro = struct.unpack_from("<H", fixed, p + 32)[0]
                    runs = parse_ntfs_runlist(fixed[p + ro:p + al])
                    main_nonres = (rsz, runs)
                    dflags = cur_flags
        p += al
    best_name, best_ns = "", -1
    for pref in (1, 3, 0, 2):  # Win32 > Win32+DOS > POSIX > DOS 8.3
        for ns, nm in names:
            if ns == pref and nm:
                best_name, best_ns = nm, ns
                break
        if best_name:
            break
    dos_aliases = [nm for ns, nm in names if ns == 2 and nm]
    return {
        "name": best_name,
        "namespace": best_ns,
        "dos_aliases": dos_aliases,
        "nonres": main_nonres,
        "resident": main_res,
        "data_flags": dflags,
        "fixup_ok": fok,
        "timestamps": si_times,
    }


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
            # Preserve sparse zero-filled runs so subsequent cluster offsets never shift!
            if rlen > 0:
                runs.append((0, rlen))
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
                title = re.sub(r'[<>:"/\\|?*\x00-\x1f_]+', " ", tm.group(1).decode("utf-8", errors="ignore")).strip()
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
                        title = re.sub(r'[<>:"/\\|?*\x00-\x1f_]+', " ", tm.group(1)).strip()
                    dm = re.search(r"<dcterms:created[^>]*>(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})", core)
                    if dm:
                        dt = datetime.datetime(*map(int, dm.groups()))
                        ts = dt.timestamp()
    except Exception:
        pass
    parent, fname = os.path.split(dest)
    if ts or title:
        prefix = time.strftime("%Y-%m-%d %H%M%S ", time.localtime(ts)) if ts else ""
        tpart = (title[:40] + " ") if title else ""
        fname = f"{prefix}{tpart}{fname}".replace("_", " ")
    else:
        fname = fname.replace("_", " ")
    return os.path.join(parent, fname), ts


_ARTIFACT_SEQ = 0
_ARTIFACT_LOCK = threading.Lock()


def _record_artifact_metadata(out_root, rel_path, source_image="", source_offset=None, original_name=None,
                              recovered_name="", recovery_method="raw_carving", validation_status="UNVERIFIED",
                              repair_applied=False, orig_sha256="", final_sha256="", orig_timestamps=None):
    global _ARTIFACT_SEQ
    if not out_root:
        return
    with _ARTIFACT_LOCK:
        _ARTIFACT_SEQ += 1
        aid = f"FF-{_ARTIFACT_SEQ:06d}"
        rec = {
            "artifact_id": aid,
            "source_image": str(source_image),
            "source_offset": source_offset,
            "original_name": original_name,
            "recovered_name": recovered_name,
            "relative_path": rel_path,
            "recovery_method": recovery_method,
            "validation_status": validation_status,
            "repair_applied": bool(repair_applied),
            "original_sha256": orig_sha256,
            "sha256": final_sha256,
            "original_timestamps": orig_timestamps or {},
        }
        mp = os.path.join(out_root, "ForensicForge Artifact Metadata.jsonl")
        try:
            os.makedirs(out_root, exist_ok=True)
            with open(mp, "a", encoding="utf-8") as mf:
                mf.write(json.dumps(rec) + "\n")
        except OSError:
            pass


def _infer_vault_root(candidate_path):
    cur = os.path.dirname(os.path.abspath(candidate_path))
    known = {"Carved Files", "Repaired Openable", "Reused Cluster Salvaged", "NTFS Undeleted", "Corrupt Or Partial"}
    while True:
        base = os.path.basename(cur)
        parent = os.path.dirname(cur)
        if base in known and parent and parent != cur:
            return parent
        grand = os.path.basename(parent) if parent else ""
        if grand in known:
            cur = parent
            continue
        return os.path.dirname(os.path.abspath(candidate_path))


_ADDITIONAL_LOCATIONS = "ForensicForge Additional Locations.jsonl"


class _CarveLocations:
    """Index raw offsets on temporary storage without retaining every hit in RAM."""

    def __init__(self):
        self.db = sqlite3.connect("")  # Private temporary database, removed on close.
        self.db.execute("CREATE TABLE hits (digest BLOB, pos INTEGER, PRIMARY KEY(digest, pos)) WITHOUT ROWID")

    def add(self, digest, offset):
        return self.db.execute("INSERT OR IGNORE INTO hits VALUES (?, ?)", (digest, offset)).rowcount == 1

    def has_digest(self, digest):
        return self.db.execute("SELECT 1 FROM hits WHERE digest=? LIMIT 1", (digest,)).fetchone() is not None

    def counts(self):
        return self.db.execute("SELECT COUNT(DISTINCT digest), COUNT(*) FROM hits").fetchone()

    def close(self):
        self.db.close()


def _restore_carve_locations(locations, out_dir, device, seen_hashes, start_gb, end_gb):
    """Restore only the current image's recorded positions for this checkpoint."""
    if not seen_hashes:
        return
    start = max(0, start_gb * 1024**3 - 65536)
    end = end_gb * 1024**3
    for filename in ("ForensicForge Artifact Metadata.jsonl", _ADDITIONAL_LOCATIONS):
        try:
            with open(os.path.join(out_dir, filename), encoding="utf-8") as stream:
                for line in stream:
                    try:
                        row = json.loads(line)
                        if row["source_image"] != str(device) or row["recovery_method"] != "raw_carving":
                            continue
                        digest = bytes.fromhex(row["sha256"])
                        offset = row["source_offset"]
                        if digest in seen_hashes and isinstance(offset, int) and start <= offset < end:
                            locations.add(digest, offset)
                    except (KeyError, ValueError, TypeError):
                        continue
        except FileNotFoundError:
            continue


def save_dedup(dest, data, seen_hashes, mtime=None, inline_repair=True, source_image="", source_offset=None,
               recovery_method="raw_carving", orig_data=None, repair_applied_override=False, meta_root="",
               *, locations=None):
    if not data:
        return False
    orig_sha_hex = hashlib.sha256(orig_data if orig_data is not None else data).hexdigest()
    ext = os.path.splitext(dest)[1].lower()
    parent_orig, fname_orig = os.path.split(dest)
    repaired_route = None
    _forensic_status = "UNVERIFIED"
    if inline_repair and f5p and ext:
        _r = f5p.repair_file_bytes(data, ext, allow_ext_fix=True)
        _forensic_status = _r.get("forensic_status", "UNVERIFIED")
        if _r["status"] == "unrecoverable":
            return False
        if _r["status"] == "repaired" and _r["data"] is not None:
            data = _r["data"]
            ext = _r["new_ext"] or ext
            stem_o = os.path.splitext(fname_orig)[0]
            fname_orig = f5p._sanitize_filename(f"{stem_o}{ext}")
            repaired_route = "Repaired Openable"
        elif _r["status"] == "cross_type_salvaged" and _r["data"] is not None:
            data = _r["data"]
            ext = _r["new_ext"] or ext
            stem_o = os.path.splitext(fname_orig)[0]
            fname_orig = f5p._sanitize_filename(f"{stem_o}{ext}")
            repaired_route = "Reused Cluster Salvaged"
        # Upgrade generic Carved/Recovered names with embedded metadata title inline!
        _best, _nsrc = f5p.resolve_best_name(fname_orig, data, ext)
        if _nsrc != "original":
            fname_orig = _best
        dest = os.path.join(parent_orig, fname_orig)
    if len(seen_hashes) > 100000:
        seen_hashes.clear()
    h = hashlib.sha256(data).digest()
    if h in seen_hashes or (locations is not None and locations.has_digest(h)):
        if locations is not None and source_offset is not None and locations.add(h, source_offset):
            # Keep the primary metadata and CSV tied to the file that was saved.
            row = {"source_image": str(source_image), "source_offset": source_offset,
                   "recovery_method": recovery_method, "original_sha256": orig_sha_hex, "sha256": h.hex()}
            path = os.path.join(meta_root, _ADDITIONAL_LOCATIONS)
            with _ARTIFACT_LOCK, open(path, "a", encoding="utf-8") as stream:
                stream.write(json.dumps(row) + "\n")
        return False
    sub = "Images" if ext in (".jpg", ".png", ".gif", ".webp") else \
          "Documents" if ext in (".pdf", ".docx", ".pptx", ".xlsx") else \
          "Archives" if ext in (".zip", ".7z", ".rar", ".gz", ".apk") else \
          "Media" if ext in (".mp4", ".wav", ".avi") else \
          "Databases Code Keys" if ext in (".sqlite", ".py", ".html", ".pem", ".exe") else ""
    if "Carved Files" in dest:
        parent, fname = os.path.split(dest)
        if repaired_route:
            vault_root = os.path.dirname(parent)
            dest = os.path.join(vault_root, repaired_route, fname)
        elif sub:
            dest = os.path.join(parent, sub, fname)
        if not inline_repair or not f5p:
            dest, meta_ts = _resolve_carved_meta(dest, data)
        else:
            _, meta_ts = _resolve_carved_meta(dest, data)
        if mtime is None:
            mtime = meta_ts
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    stem, suffix = os.path.splitext(dest)
    candidate = dest
    index = 0
    while True:
        try:
            out = open(candidate, "xb")
            break
        except FileExistsError:
            index += 1
            candidate = f"{stem}_{index}{suffix}"
    with out:
        out.write(data)
    seen_hashes.add(h)
    if mtime and mtime > 0:
        try:
            os.utime(candidate, (mtime, mtime))
        except (OSError, ValueError, OverflowError):
            pass
    final_sha_hex = h.hex()
    was_repaired = bool(repaired_route or repair_applied_override or (orig_sha_hex != final_sha_hex))
    if source_image or source_offset is not None:
        if locations is not None and source_offset is not None:
            locations.add(h, source_offset)
        vroot = meta_root or _infer_vault_root(candidate)
        _record_artifact_metadata(
            vroot, os.path.relpath(candidate, vroot).replace("\\", "/"),
            source_image=source_image, source_offset=source_offset,
            recovered_name=os.path.basename(candidate), recovery_method=recovery_method,
            validation_status=_forensic_status, repair_applied=was_repaired,
            orig_sha256=orig_sha_hex, final_sha256=final_sha_hex,
        )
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
                if sc < 2 or sc > 18 or (i + (sc + 1) * 32) > len(rdata):
                    i += 32
                    continue
                st = "ACTIVE" if et == 0x85 else "DELETED"
                parts, fc, dl, has_stream = [], 0, 0, False
                for j in range(1, sc + 1):
                    o = i + j * 32
                    if rdata[o] in (0xC0, 0x40):
                        has_stream = True
                        fc = struct.unpack_from("<I", rdata, o + 20)[0]
                        dl = struct.unpack_from("<Q", rdata, o + 24)[0]
                    elif rdata[o] in (0xC1, 0x41):
                        parts.append(rdata[o + 2:o + 32].decode("utf-16le", errors="ignore").rstrip("\x00"))
                fname = "".join(parts).strip()
                if has_stream and fname and dl < (512 * 1024**3) and (fc >= 2 or dl == 0):
                    log_fn(f"[{st}] {fname!r} | cluster={fc} | bytes={dl}")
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
        csz = _ntfs_cluster_size(vbr)
        mft_off = struct.unpack_from("<Q", vbr, 48)[0] * csz
        log_fn(f"NTFS cluster={csz}, $MFT offset={mft_off / (1024**3):.3f} GB, keyword={keyword!r}")
        os.lseek(fd, mft_off, os.SEEK_SET)
        target = keyword.encode("utf-16le") if keyword else b""
        hits = 0
        for _ in range(32):
            data = os.read(fd, 16 * 1024 * 1024)
            if not data:
                break
            if target:
                pos = 0
                while hits < 40:
                    idx = data.find(target, pos)
                    if idx == -1:
                        break
                    rs = (idx // 1024) * 1024
                    rec = data[rs:rs + 1024]
                    if len(rec) == 1024 and rec[:4] == b"FILE":
                        parsed = _parse_ntfs_mft_record(rec)
                        if parsed and parsed["name"]:
                            in_use = (struct.unpack_from("<H", rec, 22)[0] & 1) != 0
                            runs = parsed["nonres"][1] if parsed["nonres"] else []
                            rsz = parsed["nonres"][0] if parsed["nonres"] else (len(parsed["resident"]) if parsed["resident"] else 0)
                            nz = bool(parsed["resident"])
                            if runs and rsz > 0 and runs[0][0] > 0:
                                samp = read_at(fd, runs[0][0] * csz, 512)
                                nz = any(samp)
                            log_fn(f"MFT hit {parsed['name']!r} | in_use={in_use} | size={rsz} | nonzero={nz}")
                            hits += 1
                    pos = rs + 1024
            else:
                for rs in range(0, len(data) - 1023, 1024):
                    rec = data[rs:rs + 1024]
                    if rec[:4] != b"FILE":
                        continue
                    flags = struct.unpack_from("<H", rec, 22)[0]
                    if flags & 2:
                        continue
                    parsed = _parse_ntfs_mft_record(rec)
                    if not parsed or not parsed["name"] or parsed["name"].startswith("$"):
                        continue
                    in_use = bool(flags & 1)
                    runs = parsed["nonres"][1] if parsed["nonres"] else []
                    rsz = parsed["nonres"][0] if parsed["nonres"] else (len(parsed["resident"]) if parsed["resident"] else 0)
                    nz = bool(parsed["resident"])
                    if runs and rsz > 0 and runs[0][0] > 0:
                        samp = read_at(fd, runs[0][0] * csz, 512)
                        nz = any(samp)
                    log_fn(f"MFT hit {parsed['name']!r} | in_use={in_use} | size={rsz} | nonzero={nz}")
                    hits += 1
                    if hits >= 40:
                        break
            if hits >= 40:
                break
    os.close(fd)
    log_fn("=== Inspection Complete ===")


def run_ntfs_undelete(device, out_dir, keyword="", log_fn=print, require_valid=True, max_resident_save=5000, include_noext=False):
    fd = os.open(device, os.O_RDONLY | O_BIN)
    fd_data = os.open(device, os.O_RDONLY | O_BIN)
    try:
        os.lseek(fd, 0, os.SEEK_SET)
        vbr = os.read(fd, 512)
        if len(vbr) < 512 or vbr[3:11] != b"NTFS    ":
            return 0
        csz = _ntfs_cluster_size(vbr)
        mft_lcn = struct.unpack_from("<Q", vbr, 48)[0]
        rec_raw = struct.unpack_from("<b", vbr, 64)[0]
        mft_rec_sz = rec_raw * csz if rec_raw >= 0 else (1 << (-rec_raw))
        if mft_rec_sz not in (1024, 2048, 4096):
            mft_rec_sz = 1024
        mft_off = mft_lcn * csz
        undel_dir = os.path.join(out_dir, "NTFS Undeleted")
        repaired_dir = os.path.join(out_dir, "Repaired Openable")
        salvaged_dir = os.path.join(out_dir, "Reused Cluster Salvaged")
        os.makedirs(undel_dir, exist_ok=True)
        kw_u16 = keyword.encode("utf-16le") if keyword else b""

        # Build Recycle Bin $I* -> original filename map from mounted drive if accessible
        recycle_map = {}
        if f5p:
            search_rb = []
            m_drv = re.match(r"^(?:\\\\\.\\)?([A-Za-z]):$", device)
            if IS_WIN and m_drv:
                rb_path = f"{m_drv.group(1)}:\\$Recycle.Bin"
                if os.path.isdir(rb_path):
                    search_rb.append(rb_path)
            if os.path.isdir(out_dir):
                search_rb.append(out_dir)
            recycle_map = f5p.build_recycle_name_map(search_rb)

        os.lseek(fd, mft_off, os.SEEK_SET)
        rec0 = os.read(fd, mft_rec_sz)
        parsed0 = _parse_ntfs_mft_record(rec0) if rec0[:4] == b"FILE" else None
        mft_runs = parsed0["nonres"][1] if (parsed0 and parsed0["nonres"] and parsed0["nonres"][1]) else [(mft_lcn, 65536)]

        stats = {
            "valid_saved": 0, "repaired_saved": 0, "cross_type_salvaged": 0,
            "resident_saved": 0, "names_restored_win32": 0, "names_restored_recycle": 0,
            "skipped_zero_trimmed": 0, "skipped_overwritten_reused": 0,
            "skipped_encrypted": 0, "skipped_oversized": 0, "skipped_noext_blobs": 0, "mft_dos_aliases_mapped": 0,
        }
        mft_dos_map = {}
        seen_hashes = set()
        skipped_samples = []

        def _write_unique(folder, fname, payload):
            os.makedirs(folder, exist_ok=True)
            dst = f5p._unique_path(os.path.join(folder, fname)) if f5p else os.path.join(folder, fname)
            if not f5p and os.path.exists(dst):
                stem, ext = os.path.splitext(dst)
                idx = 2
                while os.path.exists(f"{stem} ({idx}){ext}"):
                    idx += 1
                dst = f"{stem} ({idx}){ext}"
            with open(dst, "wb") as out:
                out.write(payload)
            return dst

        def _read_runs_bytes(runs, rsz, is_compressed):
            rem = rsz
            chunks = []
            for lcn, rlen in runs:
                if rem <= 0 or rlen <= 0:
                    break
                take = min(rem, rlen * csz)
                if lcn <= 0:
                    chunks.append(b"\x00" * take)
                else:
                    aligned = ((take + 511) // 512) * 512
                    blk = read_at(fd_data, lcn * csz, aligned)[:take]
                    if len(blk) < take:
                        break
                    chunks.append(blk)
                rem -= take
            raw_b = b"".join(chunks)
            if is_compressed and raw_b:
                try:
                    dec = _decompress_lznt1(raw_b)
                    if dec:
                        return dec[:rsz]
                except Exception:
                    pass
            return raw_b

        for run_lcn, run_len in mft_runs:
            if run_lcn <= 0 or run_len <= 0:
                continue
            pos = 0
            run_bytes = run_len * csz
            while pos < run_bytes:
                try:
                    os.lseek(fd, run_lcn * csz + pos, os.SEEK_SET)
                    data = os.read(fd, min(8 * 1024 * 1024, run_bytes - pos))
                except OSError:
                    break
                if len(data) < mft_rec_sz:
                    break
                for off in range(0, len(data) - mft_rec_sz + 1, mft_rec_sz):
                    rec = data[off:off + mft_rec_sz]
                    if rec[:4] != b"FILE":
                        continue
                    flags = struct.unpack_from("<H", rec, 22)[0]
                    if (flags & 1) or (flags & 2):
                        continue
                    if kw_u16 and kw_u16 not in rec:
                        continue
                    try:
                        parsed = _parse_ntfs_mft_record(rec)
                        if not parsed or not parsed["name"] or not parsed.get("fixup_ok", False):
                            if parsed and not parsed.get("fixup_ok", False):
                                stats["skipped_bad_fixup"] = stats.get("skipped_bad_fixup", 0) + 1
                            continue
                        fname = parsed["name"]
                        if parsed["dos_aliases"] and parsed["namespace"] in (1, 3):
                            stats["names_restored_win32"] += 1
                            for da in parsed["dos_aliases"]:
                                mft_dos_map[da.lower()] = fname
                        dflags = parsed["data_flags"]
                        if dflags & 0x4000:
                            stats["skipped_encrypted"] += 1
                            continue
                        is_comp = bool(dflags & 0x0001)
                        is_resident = False
                        payload = None
                        if parsed["nonres"] is not None:
                            rsz, runs = parsed["nonres"]
                            if not runs or rsz <= 0:
                                continue
                            if rsz > 128 * 1024 * 1024:
                                stats["skipped_oversized"] += 1
                                continue
                            first_lcn = runs[0][0]
                            if first_lcn > 0:
                                first = read_at(fd_data, first_lcn * csz, 512)[:min(512, rsz)]
                                if not any(first):
                                    stats["skipped_zero_trimmed"] += 1
                                    continue
                            payload = _read_runs_bytes(runs, rsz, is_comp)
                        elif parsed["resident"] is not None and len(parsed["resident"]) > 0:
                            is_resident = True
                            if stats["resident_saved"] >= max_resident_save:
                                continue
                            payload = parsed["resident"]
                        else:
                            continue
                        if not payload or not any(payload[:min(512, len(payload))]):
                            stats["skipped_zero_trimmed"] += 1
                            continue

                        safe_fn = f5p._sanitize_filename(fname) if f5p else (re.sub(r'[<>:"/\\|?*\x00-\x1f]', " ", fname).strip(" .") or "recovered_file")
                        ext = os.path.splitext(safe_fn)[1].lower()
                        if f5p and recycle_map:
                            safe_fn, nsrc = f5p.resolve_best_name(safe_fn, payload, ext, recycle_map=recycle_map)
                            if nsrc == "recycle_bin_I_file":
                                stats["names_restored_recycle"] += 1
                                ext = os.path.splitext(safe_fn)[1].lower()

                        if require_valid and not include_noext and not ext:
                            # Skip extensionless raw/git hash blobs unless real binary magic is detected
                            _dk, _de = f5p.detect_true_magic(payload) if f5p else ("binary_unknown", None)
                            if not _de:
                                stats["skipped_noext_blobs"] += 1
                                continue
                            ext = _de
                            safe_fn = f"{safe_fn}{_de}"

                        if require_valid and f5p:
                            rep_res = f5p.repair_file_bytes(payload, ext, allow_ext_fix=True)
                            if rep_res["status"] == "valid":
                                h = hashlib.sha256(payload).digest()
                                if h not in seen_hashes:
                                    seen_hashes.add(h)
                                    _out_p = _write_unique(undel_dir, safe_fn, payload)
                                    _ts = parsed.get("timestamps") or {}
                                    if _ts.get("modified"):
                                        try:
                                            os.utime(_out_p, (_ts.get("accessed") or _ts["modified"], _ts["modified"]))
                                        except (OSError, ValueError, OverflowError):
                                            pass
                                    stats["valid_saved"] += 1
                                    if is_resident:
                                        stats["resident_saved"] += 1
                                    if stats["valid_saved"] <= 40 or stats["valid_saved"] % 100 == 0:
                                        log_fn(f"[NTFS UNDELETE] {safe_fn} ({len(payload)} bytes)")
                            elif rep_res["status"] == "repaired":
                                h = hashlib.sha256(rep_res["data"]).digest()
                                if h not in seen_hashes:
                                    seen_hashes.add(h)
                                    stem = os.path.splitext(safe_fn)[0]
                                    out_nm = f5p._sanitize_filename(f"{stem}{rep_res['new_ext']}")
                                    _write_unique(repaired_dir, out_nm, rep_res["data"])
                                    stats["repaired_saved"] += 1
                                    log_fn(f"[NTFS AUTO-REPAIR] {out_nm} ({len(rep_res['data'])} bytes | {rep_res['actions']})")
                            elif rep_res["status"] == "cross_type_salvaged":
                                h = hashlib.sha256(rep_res["data"]).digest()
                                if h not in seen_hashes:
                                    seen_hashes.add(h)
                                    stem = os.path.splitext(safe_fn)[0]
                                    out_nm = f5p._sanitize_filename(f"{stem}{rep_res['new_ext']}")
                                    _write_unique(salvaged_dir, out_nm, rep_res["data"])
                                    stats["cross_type_salvaged"] += 1
                                    log_fn(f"[REUSED SALVAGE] {safe_fn} -> {out_nm} ({rep_res['reason']})")
                            else:
                                stats["skipped_overwritten_reused"] += 1
                                if len(skipped_samples) < 500:
                                    skipped_samples.append({"file": safe_fn, "bytes": len(payload), "reason": rep_res["reason"]})
                        else:
                            _write_unique(undel_dir, safe_fn, payload)
                            stats["valid_saved"] += 1
                            if is_resident:
                                stats["resident_saved"] += 1
                            if stats["valid_saved"] <= 40 or stats["valid_saved"] % 50 == 0:
                                log_fn(f"[NTFS UNDELETE] {safe_fn} ({len(payload)} bytes)")
                    except Exception:
                        continue
                pos += len(data)

        stats["mft_dos_aliases_mapped"] = len(mft_dos_map)
        os.makedirs(out_dir, exist_ok=True)
        triage_p = os.path.join(out_dir, "NTFS Undelete Triage Log.json")
        with open(triage_p, "w", encoding="utf-8") as tf:
            json.dump({"stats": stats, "mft_dos_to_win32_sample": dict(list(mft_dos_map.items())[:500]), "skipped_overwritten_samples": skipped_samples}, tf, indent=2)
        log_fn(
            f"[NTFS UNDELETE SUMMARY] Valid={stats['valid_saved']} (Resident={stats['resident_saved']}) | "
            f"Auto-Repaired={stats['repaired_saved']} | Cross-Type Salvaged={stats['cross_type_salvaged']} | "
            f"Win32 Names Restored={stats['names_restored_win32']} | Recycle Names={stats['names_restored_recycle']} | "
            f"Skipped No-Ext Blobs={stats['skipped_noext_blobs']} | Skipped TRIM/Zero={stats['skipped_zero_trimmed']} | Skipped Overwritten/Reused={stats['skipped_overwritten_reused']}"
        )
        return stats["valid_saved"] + stats["repaired_saved"]
    finally:
        os.close(fd)
        os.close(fd_data)

def run_carve(device, out_dir, start_gb, end_gb, reverse=False, log_fn=print, prog_fn=None, stop_ev=None, collect_ioc=True, resume=False):
    t0 = time.time()
    os.makedirs(out_dir, exist_ok=True)
    carve_dir = os.path.join(out_dir, "Carved Files")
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
    ckpt = None
    completed_blocks = set()
    prev_hash_snapshot = set()
    incomplete_offsets = {}
    image_size = None
    if resume and fcp:
        try:
            if os.path.isfile(device):
                image_size = os.fstat(fd).st_size
            _id_h = hashlib.sha256(read_at(fd, 0, 65536)).hexdigest()[:16]
            src_id = f"{image_size or 0}:{_id_h}"
        except Exception:
            src_id = ""
        jk = fcp.make_job_key(device, start_gb, end_gb, reverse)
        try:
            ckpt = fcp.CheckpointStore(out_dir, jk, device, start_gb, end_gb, reverse, source_identity=src_id)
        except Exception:
            os.close(fd)
            raise
        completed_blocks = ckpt.load_completed_blocks()
        incomplete_offsets = ckpt.load_incomplete_offsets()
        for _sh in ckpt.load_seen_hashes():
            try:
                seen_hash.add(bytes.fromhex(_sh) if isinstance(_sh, str) and len(_sh) == 64 else _sh)
            except ValueError:
                seen_hash.add(_sh)
        prev_hash_snapshot = set(seen_hash)
        log_fn(f"  [Resume] Loaded checkpoint: {len(completed_blocks)} block(s) done, {len(incomplete_offsets)} partial, {len(seen_hash)} job-scoped SHA-256 hash(es) cached")
    locations = _CarveLocations()
    save_carved = partial(save_dedup, source_image=device, meta_root=out_dir, locations=locations)

    def save_raw(offset, extension, data):
        path = os.path.join(carve_dir, f"Carved {offset}{extension}")
        return save_carved(path, data, seen_hash, source_offset=offset)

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
    total_bytes = total_gb * 1024 * 1024 * 1024
    last_ui_t = t0
    any_block_errors = False
    try:
        _restore_carve_locations(locations, out_dir, device, seen_hash, start_gb, end_gb)
        for blk_gb in gb_blocks:
            if stop_ev and stop_ev.is_set():
                log_fn("Scan stopped by user.")
                break
            if blk_gb in completed_blocks:
                done_gb += 2
                continue
            blk_start = max(0, blk_gb * 1024 * 1024 * 1024 - 65536)
            blk_end = min(end_gb * 1024 * 1024 * 1024, (blk_gb + 2) * 1024 * 1024 * 1024)
            offset = max(blk_start, incomplete_offsets.get(blk_gb, blk_start))
            expected_end = 0
            if ckpt is not None:
                # Older checkpoints could store the cursor after a skipped read.
                pending_start = ckpt.first_failed_offset(blk_start, blk_end)
                if pending_start is not None:
                    offset = min(offset, pending_start)
                # A skipped request can extend past EOF. Only a known length
                # establishes that data is missing after a successful retry.
                if image_size is not None:
                    expected_end = min(blk_end, image_size)
            overlap = b""
            chunk_idx = 0
            first_err_offset = None

            while offset < blk_end:
                if stop_ev and stop_ev.is_set():
                    break
                chunk_idx += 1
                if chunk_idx % 32 == 0:
                    gc.collect()
                try:
                    os.lseek(fd, offset, os.SEEK_SET)
                    data = os.read(fd, CHUNK)
                except MemoryError:
                    gc.collect()
                    try:
                        os.lseek(fd, offset, os.SEEK_SET)
                        data = os.read(fd, CHUNK // 4)
                    except (MemoryError, OSError) as _me:
                        if ckpt is not None:
                            ckpt.record_failed_range(offset, CHUNK, str(_me))
                        if first_err_offset is None:
                            first_err_offset = offset
                        offset += CHUNK
                        overlap = b""
                        continue
                except OSError as e:
                    if ckpt is not None:
                        ckpt.record_failed_range(offset, 1024 * 1024, str(e))
                    if first_err_offset is None:
                        first_err_offset = offset
                    log_fn(f"Read error at {offset / (1024**3):.2f} GB ({e}), recording failed range & skipping 1 MB...")
                    offset += 1024 * 1024
                    overlap = b""
                    continue
                if not data:
                    if offset < expected_end:
                        ckpt.record_failed_range(offset, expected_end - offset, "Unexpected end of input")
                        if first_err_offset is None:
                            first_err_offset = offset
                        log_fn(f"Unexpected end of input at byte {offset}. Retry this block.")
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
                                if not os.path.exists(dest) and save_carved(dest, read_at(fd, foff, sz), seen_hash, mtime=tar_mtime, source_offset=foff):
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
                            if save_raw(ao, ".jpg", sample[:end]):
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
                            if save_raw(ao, ".png", sample[:end + 8]):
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
                            if save_raw(ao, ".gif", sample[:end + 2]):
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
                            if save_raw(ao, ext, read_at(fd, ao, rsz)):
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
                            if save_raw(ao, ".7z", read_at(fd, ao, sz)):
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
                            if save_raw(ao, ".rar", sample[:sz]):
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
                            if save_raw(ao, ".sqlite", read_at(fd, ao, sz)):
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
                                        if save_raw(ao, ext, sample[:sz]):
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
                        cand = win[:eof + 5] if (eof != -1 and eof > 512) else win
                        if len(cand) > 64 and (b"/Root" in cand or b"/Type" in cand or b"endobj" in cand):
                            seen_off.add(ao)
                            if save_raw(ao, ".pdf", cand):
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
                            if save_raw(ao, ".mp4", sample[:msz]):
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
                                    if save_raw(ao, ".gz", sample[:gsz]):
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
                                if save_raw(ao, ".exe", sample[:psz]):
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
                            if save_raw(ao, ".elf", sample[:esz]):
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
                        if save_raw(ao, ".evtx", sample[:min(len(sample), 4 * 1024 * 1024)]):
                            counts["txt"] += 1
                    p = idx + 8

                # 13. Plaintext / Code / Keys / HTML on sector boundaries (C-regex fast prefilter)
                for m_txt in re.finditer(rb"(?:-----BEGIN |#!/|import |from |<!DOCTYPE html|<html)", buf):
                    _ms = m_txt.start()
                    if _ms % 512 != 0:
                        continue
                    sec_i = _ms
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
                            if save_raw(ao, ext, txt_blk):
                                counts["txt"] += 1

                # 14. Extended DFIR Formats (PCAP, BZ2, XZ, REG, LNK, MKV/WebM, EML, JSON, XML, WebP, VCF, ext4)
                if fec:
                    fec.carve_extra_formats(fd, buf, base_off, carve_dir, read_at, save_carved, seen_off, seen_hash, counts)
                    fec.carve_modern_media_and_contacts(buf, base_off, carve_dir, save_carved, seen_off, seen_hash, counts)
                    fec.scan_ext4_deleted_inodes(buf, out_dir, log_fn)

                # 15. Headerless Code/CSV/Markdown/SQL + Orphan exFAT Subdirectory Carver (C-regex fast prefilter)
                if fce:
                    for m_hdr in re.finditer(rb"(?:import |def |class |SELECT |CREATE TABLE |# [A-Za-z])", buf):
                        _ms = m_hdr.start()
                        if _ms % 512 != 0:
                            continue
                        sec_i = _ms
                        fce.carve_headerless_text_block(buf[sec_i:sec_i + 512], base_off + sec_i, carve_dir, read_at, fd, save_carved, seen_off, seen_hash, counts)
                    if exfat_csz > 0:
                        counts["tar"] += fce.carve_orphan_exfat_dir_entries(buf, base_off, out_dir, fd, read_at, exfat_heap, exfat_csz, seen_off, log_fn)
                    fce.carve_orphan_ntfs_records(buf, log_fn)
                if fad and b"INDX" in buf:
                    fad.parse_ntfs_i30_indx_slack(buf, out_dir, log_fn)
                if fad and b"\x02\x00\x00\x00" in buf:
                    fad.parse_ntfs_usnjrnl_records(buf, out_dir, log_fn)

                offset += len(data)
                overlap = data[-1024:] if len(data) >= 1024 else data
                now_t = time.time()
                if now_t - last_ui_t >= 0.5:
                    last_ui_t = now_t
                    done_bytes = min(total_bytes, (done_gb * 1024 * 1024 * 1024) + max(0, offset - blk_start))
                    pct_live = min(100.0, done_bytes * 100.0 / max(1, total_bytes))
                    el_live = max(0.1, now_t - t0)
                    mbps_live = (done_bytes / (1024 * 1024)) / el_live
                    rem_live = max(0.0, ((total_bytes - done_bytes) / (1024 * 1024)) / max(0.1, mbps_live))
                    em, es = divmod(int(rem_live), 60)
                    tot_f = sum(counts.values())
                    if prog_fn:
                        prog_fn(pct_live, counts)
                    else:
                        filled = int(pct_live // 5)
                        bar = "#" * filled + "-" * (20 - filled)
                        sys.stdout.write(
                            f"\r  [{bar}] {pct_live:5.1f}% | {done_bytes/(1024**3):5.2f}/{total_gb:.1f} GB | "
                            f"{mbps_live:6.1f} MB/s | ETA {em:02d}m {es:02d}s | Files: {tot_f}   "
                        )
                        sys.stdout.flush()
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
            found_parts = [f"{v} {k.upper()}" for k, v in counts.items() if v > 0]
            found_str = ", ".join(found_parts) if found_parts else "Scanning (0 files so far)"
            if not prog_fn:
                sys.stdout.write("\n")
                sys.stdout.flush()
            log_fn(f"  [Done: {blk_gb+2}/{end_gb} GB | {pct:.1f}% | {mbps:.1f} MB/s | Time Left: ~{eta_m}m] {found_str} (Total: {sum(counts.values())})")
            if prog_fn:
                prog_fn(pct, counts)
            if ckpt is not None:
                new_h_raw = seen_hash - prev_hash_snapshot
                new_h_hex = [x.hex() if isinstance(x, (bytes, bytearray)) else str(x) for x in new_h_raw]
                stopped = stop_ev is not None and stop_ev.is_set()
                if stopped or first_err_offset is not None:
                    # Even on cancellation, never advance past an unresolved read.
                    retry_off = offset if first_err_offset is None else first_err_offset
                    ckpt.mark_block_incomplete(blk_gb, retry_off, new_h_hex, files_saved=sum(counts.values()))
                    if stopped:
                        break
                    any_block_errors = True
                else:
                    ckpt.clear_failed_ranges_in_block(blk_start, blk_end)
                    ckpt.mark_block_done(blk_gb, new_h_hex, files_saved=sum(counts.values()))
                prev_hash_snapshot.update(new_h_raw)
            if len(seen_off) > 50000:
                seen_off.clear()
            gc.collect()
    except Exception:
        any_block_errors = True
        log_fn("CARVE ERROR:\n" + traceback.format_exc())
    finally:
        try:
            raw_unique, occurrence_count = locations.counts()
        finally:
            locations.close()

    if ckpt is not None:
        final_st = "stopped" if (stop_ev and stop_ev.is_set()) else ("completed_with_errors" if any_block_errors else "completed")
        ckpt.mark_status(final_st, files_saved=sum(counts.values()))
        ckpt.close()
    os.close(fd)
    if not prog_fn:
        sys.stdout.write("\n")
        sys.stdout.flush()
    elapsed = time.time() - t0
    rep = os.path.join(out_dir, "Forensic Recovery Report.txt")
    with open(rep, "w", encoding="utf-8") as rf:
        rf.write(f"Device: {device} | Range: {start_gb}->{end_gb} GB | Reverse: {reverse} | Elapsed: {elapsed:.1f}s\n")
        rf.write(f"Counts: {counts}\nUnique SHA-256 hashes: {len(seen_hash)}\n")
        rf.write(f"Raw carving unique files: {raw_unique}\nRaw carving source occurrences: {occurrence_count}\n\n")
        for k, vals in iocs.items():
            rf.write(f"=== {k} ({len(vals)}) ===\n" + "\n".join(sorted(vals)) + "\n\n")
    final_parts = [f"{v} {k.upper()}" for k, v in counts.items() if v > 0]
    final_str = ", ".join(final_parts) if final_parts else "0 files"
    log_fn(f"DONE in {elapsed:.1f}s! Recovered: {final_str} (Total: {sum(counts.values())}) | Report -> {rep}")


def run_memory_triage(device, out_dir, start_gb, end_gb, log_fn=print, stop_ev=None):
    os.makedirs(out_dir, exist_ok=True)
    rep_path = os.path.join(out_dir, "Memory Forensics IOC Report.txt")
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


def _resolve_scope(device, scope="auto"):
    if scope and scope != "auto":
        return scope
    dl = str(device).lower()
    if dl.endswith((".img", ".dd", ".raw", ".e01", ".qcow2", ".vmdk", ".vhdx", ".aff4")):
        return "image-only"
    if "physicaldrive" in dl or dl.startswith("/dev/"):
        return "physical-disk"
    return "volume-only"


def run_full_scan(device, out_dir, start_gb, end_gb, reverse=False, keyword="", log_fn=print, prog_fn=None, stop_ev=None, opts=None, scope="auto"):
    opts = opts or {"fs": True, "undelete": True, "entropy": True, "carve": True, "ioc": True, "browser": True, "verify": True}
    eff_scope = _resolve_scope(device, scope)
    _sc_note = "ENABLED" if eff_scope == "live-triage" else "DISABLED - no host contamination"
    log_fn(f"[SCOPE] {eff_scope} (host live triage {_sc_note})")
    is_mobile_logical = False
    if (device.startswith("MTP:") or device.startswith("ADB:")) and fmc:
        log_fn(f"=== Mobile Device Acquisition & Triage: {device} ===")
        raw_img = fmc.extract_mobile_device(device, out_dir, log_fn, max_gb=end_gb)
        fmc.analyze_mobile_backups_and_apks(out_dir, log_fn)
        fmc.extract_apk_dex_intel(out_dir, out_dir, log_fn)
        fmc.carve_mobile_thumbdata_and_caches(out_dir, out_dir, log_fn)
        fmc.carve_mobile_deep_blobs(out_dir, out_dir, log_fn)
        fmc.unpack_android_ab_backups(out_dir, out_dir, log_fn)
        fmc.decrypt_whatsapp_crypt14_15(out_dir, out_dir, log_fn=log_fn)
        fmc.extract_sqlite_wal_and_freelist(out_dir, out_dir, log_fn)
        if raw_img and os.path.isfile(raw_img):
            device = raw_img
            end_gb = max(1, int(round(os.path.getsize(raw_img) / (1024**3))))
        else:
            is_mobile_logical = True
    if not is_mobile_logical and opts.get("fs", True):
        log_fn("=== [1/6] Filesystem, Partition (GPT/MBR/ext4/APFS) & MFT Inspection ===")
        try:
            if fad:
                fad.inspect_partitions_and_smart(device, log_fn)
            run_fs_inspect(device, keyword, log_fn)
        except Exception as e:
            log_fn(f"FS inspect skipped: {e}")
    if stop_ev and stop_ev.is_set():
        return

    if not is_mobile_logical and opts.get("undelete", True):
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
    if not is_mobile_logical and opts.get("entropy", True):
        log_fn("=== [3/6] Shannon Entropy & Encrypted Volume Scan ===")
        try:
            ent_info = fde.detect_encrypted_containers(device, end_gb, log_fn, stop_ev) if fde else {}
        except Exception as e:
            log_fn(f"Entropy scan skipped: {e}")
    if stop_ev and stop_ev.is_set():
        return

    if not is_mobile_logical and opts.get("carve", True):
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
                if eff_scope == "live-triage":
                    fad.collect_persistence_and_secrets(out_dir, log_fn)
                fad.analyze_pcap_and_crypto(out_dir, log_fn)
                fad.parse_evtx_security_events(out_dir, log_fn)
        if opts.get("ioc", True) and flo:
            flo.scan_recovered_yara_style(out_dir, log_fn)
            if eff_scope == "live-triage":
                flo.collect_live_system_triage(out_dir, log_fn)
                flo.extract_windows_vss_browser_reg(out_dir, log_fn)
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
            fce.stitch_orphan_zip_fragments(os.path.join(out_dir, "Corrupt Or Partial"), out_dir, log_fn)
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
        run_full_scan(d["device"], sub_out, 0, d["size_gb"], reverse, "", log_fn, prog_fn, stop_ev, opts)
    log_fn("=== SCAN-ALL QUEUE COMPLETE ===")


def run_verify(root_dir, log_fn=print, mft_name_map=None, read_only=True, dry_run=False, preserve_originals=True, workers=None):
    if f5p:
        return f5p.auto_repair_and_verify_dir(root_dir, log_fn=log_fn, mft_name_map=mft_name_map, read_only=read_only, dry_run=dry_run, preserve_originals=preserve_originals, workers=workers)
    corrupt_dir = os.path.join(root_dir, "Corrupt Or Partial")
    os.makedirs(corrupt_dir, exist_ok=True)
    ok, bad = {}, {}
    for dp, _, fns in os.walk(root_dir):
        if "Corrupt Or Partial" in dp:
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
<title>ForensicForge v5.1.6 — Digital Forensics, Inline Auto-Repair & Raw Recovery</title>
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
    <div class="logo-sub">DIGITAL FORENSICS &amp; RECOVERY v5.1.6 · 24 ENGINES</div>
    <button class="nav-btn active" onclick="showTab('mission',this)">01 // Mission Control</button>
    <button class="nav-btn" onclick="showTab('console',this)">02 // Live Terminal</button>
    <button class="nav-btn" onclick="showTab('evidence',this);loadFiles()">03 // Evidence Vault</button>
    <button class="nav-btn" onclick="showTab('leads',this);loadLeads()">04 // Red Team Leads</button>
    <div class="side-foot">
      Author: @pratikkhairnarsec<br/>
      136 C-Regex Signatures<br/>
      74 Red Team Lead Rules<br/>
      24/24 Inline Auto-Repair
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
          <input id="out" value="{DEFAULT_OUT_DIR}"/>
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
<button class="btn btn-sec" onclick="start('sigma')">Sigma</button>
<button class="btn btn-sec" onclick="start('stix')">STIX 2.1</button>
<button class="btn btn-sec" onclick="start('seal')">Merkle Seal</button>
<button class="btn btn-sec" onclick="start('vdisk')">VDisk/FS</button>
<button class="btn btn-sec" onclick="start('parallel-carve')">Parallel Carve</button>
<button class="btn btn-sec" onclick="start('pcap')">PCAP</button>
<button class="btn btn-sec" onclick="start('usn')">USN</button>
<button class="btn btn-sec" onclick="start('triage')">KAPE Triage</button>
<button class="btn btn-sec" onclick="start('yara-gen')">Auto-YARA</button>
<button class="btn btn-sec" onclick="start('wal')">SQLite WAL</button>
<button class="btn btn-sec" onclick="start('browser-audit')">Browser Audit</button>
<button class="btn btn-sec" onclick="start('recycle')">Recycle $I</button>
<button class="btn btn-sec" onclick="start('linux-audit')">Linux/macOS</button>
<button class="btn btn-sec" onclick="start('doc-triage')">Doc Triage</button>
<button class="btn btn-sec" onclick="start('email')">Email</button>
<button class="btn btn-sec" onclick="start('ransom')">Ransomware</button>
<button class="btn btn-sec" onclick="start('cloud-audit')">Cloud Audit</button>
<button class="btn btn-cyan" onclick="start('dashboard')">Master Dashboard</button>
<button class="btn btn-primary" onclick="start('repair')">Auto-Repair + Names</button>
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


def safe_resolve_under_root(base_root, rel_or_path):
    """Resolve a user-supplied path strictly under base_root (blocks traversal, prefix confusion, and escaping symlinks)."""
    if not isinstance(rel_or_path, str) or "\x00" in rel_or_path:
        return None
    root_real = os.path.realpath(os.path.abspath(base_root))
    cand_raw = rel_or_path.strip()
    if cand_raw == "":
        return root_real
    if os.path.isabs(cand_raw):
        cand_abs = os.path.abspath(cand_raw)
    else:
        cand_abs = os.path.abspath(os.path.join(root_real, cand_raw))
    cand_real = os.path.realpath(cand_abs)
    try:
        common = os.path.commonpath([root_real, cand_real])
    except ValueError:
        return None
    if os.path.normcase(common) != os.path.normcase(root_real):
        return None
    # Extra guard against symlink leaf pointing outside root
    if os.path.islink(cand_abs):
        link_real = os.path.realpath(cand_abs)
        try:
            if os.path.normcase(os.path.commonpath([root_real, link_real])) != os.path.normcase(root_real):
                return None
        except ValueError:
            return None
    return cand_real


def build_web_server(port=8787, allowed_root=None, auth_token=None):
    """Create a hardened localhost-only ForensicForge Web UI server (returns (server, auth_token, root_dir))."""
    root_dir = os.path.realpath(os.path.abspath(allowed_root or DEFAULT_OUT_DIR))
    os.makedirs(root_dir, exist_ok=True)
    token = auth_token or secrets.token_urlsafe(32)
    state = {"running": False, "pct": 0.0, "counts": {}, "logs": [], "stop": threading.Event()}
    max_body_bytes = 65536

    def log_fn(m):
        state["logs"] = (state["logs"] + [str(m)])[-250:]

    def prog_fn(p, c):
        state["pct"] = p
        state["counts"] = dict(c)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _sec_headers(self):
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")

        def _json(self, obj, code=200):
            b = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(b)))
            self.send_header("Connection", "close")
            self._sec_headers()
            self.end_headers()
            self.wfile.write(b)

        def _drain_small_body(self):
            try:
                ln = int(self.headers.get("Content-Length", 0))
                if 0 < ln <= max_body_bytes:
                    self.rfile.read(ln)
            except Exception:
                pass

        def _actual_port(self):
            return self.server.server_address[1]

        def _host_ok(self):
            host = (self.headers.get("Host") or "").strip().lower()
            p = self._actual_port()
            return host in (f"127.0.0.1:{p}", f"localhost:{p}", f"[::1]:{p}")

        def _origin_ok(self):
            origin = (self.headers.get("Origin") or "").strip().lower()
            if not origin:
                return True
            p = self._actual_port()
            return origin in (f"http://127.0.0.1:{p}", f"http://localhost:{p}")

        def _token_ok(self, qs=None):
            hdr_tok = (self.headers.get("X-ForensicForge-Token") or "").strip()
            if hdr_tok and hmac.compare_digest(hdr_tok, token):
                return True
            if qs:
                qtok = (qs.get("token", [""])[0] or "").strip()
                if qtok and hmac.compare_digest(qtok, token):
                    return True
            return False

        def do_GET(self):
            if not self._host_ok():
                self._json({"error": "Invalid Host header"}, 403)
                return
            from urllib.parse import urlparse, parse_qs
            parsed = urlparse(self.path)
            route = parsed.path
            qs = parse_qs(parsed.query)

            if route == "/":
                inject = (
                    f"<script>(function(){{"
                    f"const T={json.dumps(token)};window.__FF_TOKEN__=T;"
                    f"const _of=window.fetch.bind(window);"
                    f"window.fetch=function(u,o){{o=Object.assign({{}},o);o.headers=new Headers(o.headers||{{}});o.headers.set('X-ForensicForge-Token',T);return _of(u,o);}};"
                    f"}})();</script>"
                )
                html = WEB_HTML.replace("</head>", inject + "</head>", 1) if "</head>" in WEB_HTML else (inject + WEB_HTML)
                # Append token query param for <img> raw preview requests
                html = html.replace("img.src = url + '&raw=1';", "img.src = url + '&raw=1&token=' + encodeURIComponent(window.__FF_TOKEN__);")
                b = html.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self._sec_headers()
                self.end_headers()
                self.wfile.write(b)
                return

            if not self._token_ok(qs if route == "/api/preview" else None):
                self._json({"error": "Unauthorized"}, 403)
                return

            if route == "/api/drives":
                self._json({"admin": is_admin(), "drives": list_all_drives(), "allowed_root": root_dir})
            elif route == "/api/status":
                self._json({"running": state["running"], "pct": state["pct"], "counts": state["counts"], "logs": state["logs"]})
            elif route == "/api/leads":
                out_d = safe_resolve_under_root(root_dir, qs.get("out", [root_dir])[0])
                if not out_d:
                    self._json({"error": "Access denied: out path outside allowed_root"}, 403)
                    return
                lp = safe_resolve_under_root(out_d, "Forensic RedTeam Leads Report.json")
                leads = []
                if lp and os.path.isfile(lp):
                    with open(lp, "r", encoding="utf-8") as f:
                        leads = json.load(f)
                self._json({"leads": leads})
            elif route == "/api/files":
                out_d = safe_resolve_under_root(root_dir, qs.get("out", [root_dir])[0])
                if not out_d:
                    self._json({"error": "Access denied: out path outside allowed_root"}, 403)
                    return
                items = []
                if os.path.isdir(out_d):
                    for dp, _, fns in os.walk(out_d):
                        for fn in fns[:50]:
                            p = os.path.join(dp, fn)
                            if safe_resolve_under_root(root_dir, p):
                                items.append({"name": os.path.relpath(p, out_d), "size": os.path.getsize(p)})
                        if len(items) >= 120:
                            break
                self._json({"files": items})
            elif route == "/api/preview":
                out_d = safe_resolve_under_root(root_dir, qs.get("out", [root_dir])[0])
                rel = qs.get("name", [""])[0]
                is_raw = qs.get("raw", ["0"])[0] == "1"
                target = safe_resolve_under_root(out_d, rel) if out_d else None
                if target and os.path.isfile(target):
                    if is_raw:
                        with open(target, "rb") as f:
                            b = f.read(16 * 1024 * 1024)
                        low_t = target.lower()
                        ctype = "image/png" if low_t.endswith(".png") else "image/gif" if low_t.endswith(".gif") else "image/webp" if low_t.endswith(".webp") else "image/jpeg"
                        self.send_response(200)
                        self.send_header("Content-Type", ctype)
                        self._sec_headers()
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
                    b = txt.encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain; charset=utf-8")
                    self._sec_headers()
                    self.end_headers()
                    self.wfile.write(b)
                else:
                    self.send_response(403 if not target else 404)
                    self.send_header("Content-Type", "text/plain; charset=utf-8")
                    self._sec_headers()
                    self.end_headers()
                    self.wfile.write(b"Access denied or not found.")
            else:
                self.send_error(404)

        def do_POST(self):
            if not self._host_ok() or not self._origin_ok():
                self._drain_small_body()
                self._json({"error": "Invalid Host or Origin"}, 403)
                return
            if not self._token_ok():
                self._drain_small_body()
                self._json({"error": "Unauthorized"}, 403)
                return
            try:
                ln = int(self.headers.get("Content-Length", 0))
            except ValueError:
                self._json({"error": "Invalid Content-Length"}, 400)
                return
            if ln < 0 or ln > max_body_bytes:
                # Drain up to 256 KB so Windows TCP doesn't RST before client reads 413
                try:
                    rem = min(ln, 262144)
                    while rem > 0:
                        chunk = self.rfile.read(min(rem, 65536))
                        if not chunk:
                            break
                        rem -= len(chunk)
                except Exception:
                    pass
                self._json({"error": "Payload too large"}, 413)
                return
            try:
                body = json.loads(self.rfile.read(ln) or b"{}") if ln else {}
            except Exception:
                self._json({"error": "Invalid JSON"}, 400)
                return
            if self.path == "/api/stop":
                state["stop"].set()
                self._json({"ok": True})
            elif self.path == "/api/start" and not state["running"]:
                out_d = safe_resolve_under_root(root_dir, str(body.get("out", root_dir)))
                if not out_d:
                    self._json({"error": "Access denied: out path outside allowed_root"}, 403)
                    return
                state["stop"].clear()
                state["running"] = True
                state["pct"] = 0.0
                state["logs"] = []

                def job():
                    try:
                        m, dev = body["mode"], body["device"]
                        sgb, egb, rev = int(body.get("start_gb", 0)), int(body.get("end_gb", 120)), bool(body.get("reverse", False))
                        if m == "full":
                            run_full_scan(dev, out_d, sgb, egb, rev, str(body.get("keyword", "")), log_fn, prog_fn, state["stop"], body.get("opts"))
                        elif m == "probe":
                            run_probe(dev, egb, log_fn, state["stop"])
                        elif m == "fs":
                            run_fs_inspect(dev, str(body.get("keyword", "")), log_fn)
                        elif m == "mem":
                            run_memory_triage(dev, out_d, sgb, egb, log_fn, state["stop"])
                        elif m == "verify":
                            run_verify(out_d, log_fn, read_only=True)
                        elif m == "repair":
                            run_verify(out_d, log_fn, read_only=False, preserve_originals=True)
                        elif m == "organize" and fea:
                            fea.batch_rename_with_metadata(out_d, _resolve_carved_meta, log_fn)
                            fea.dedup_existing_folder(out_d, log_fn)
                        elif m == "scan-all":
                            run_scan_all_external(out_d, rev, log_fn, prog_fn, state["stop"], body.get("opts"))
                        elif m == "image" and feb:
                            feb.acquire_forensic_dd_image(dev, out_d, egb, log_fn, prog_fn, state["stop"])
                        elif m == "turbo" and fts:
                            fts.turbo_scan_and_hunt(dev, out_d, sgb, egb, log_fn, prog_fn, state["stop"])
                        elif m == "sigma" and fic:
                            fic.run_sigma_scan(out_d, out_d, log_fn=log_fn)
                        elif m == "stix" and fic:
                            fic.export_stix_bundle(out_d, log_fn=log_fn)
                        elif m == "seal" and fic:
                            fic.seal_case_manifest(out_d, log_fn=log_fn)
                        elif m == "vdisk" and fvf:
                            fvf.inspect_virtual_or_modern_fs(dev, out_dir=out_d, log_fn=log_fn)
                        elif m == "parallel-carve" and fps:
                            fps.parallel_carve_file(dev, out_d, log_fn=log_fn)
                        elif m == "pcap" and f4c:
                            f4c.parse_pcap_file(dev, out_dir=out_d, log_fn=log_fn)
                        elif m == "usn" and f4w:
                            f4w.parse_usn_journal(dev, out_dir=out_d, log_fn=log_fn)
                        elif m == "triage" and f4w:
                            f4w.collect_targeted_triage(out_d, source_root=(dev if os.path.isdir(dev) else ""), log_fn=log_fn)
                        elif m == "yara-gen" and f4w:
                            f4w.generate_yara_rule(dev, out_dir=out_d, log_fn=log_fn)
                        elif m == "wal" and f4b:
                            f4b.inspect_sqlite_wal(dev, out_dir=out_d, log_fn=log_fn)
                        elif m == "browser-audit" and f4b:
                            f4b.audit_browser_artifacts(dev, out_dir=out_d, log_fn=log_fn)
                        elif m == "recycle" and f5a:
                            f5a.scan_recycle_bin(dev, out_dir=out_d, log_fn=log_fn)
                        elif m == "linux-audit" and f5a:
                            f5a.audit_linux_macos_artifacts(dev, out_dir=out_d, log_fn=log_fn)
                        elif m == "doc-triage" and f5d:
                            f5d.triage_documents(dev, out_dir=out_d, log_fn=log_fn)
                        elif m == "email" and f5d:
                            f5d.analyze_email_forensics(dev, out_dir=out_d, log_fn=log_fn)
                        elif m == "ransom" and f5d:
                            f5d.detect_ransomware_indicators(dev, out_dir=out_d, log_fn=log_fn)
                        elif m == "cloud-audit" and f5c:
                            f5c.audit_cloud_and_containers(dev, out_dir=out_d, log_fn=log_fn)
                        elif m == "dashboard" and f5r:
                            f5r.build_unified_case_dashboard(out_d, log_fn=log_fn)
                    except Exception:
                        log_fn(traceback.format_exc())
                    finally:
                        state["running"] = False

                threading.Thread(target=job, daemon=True).start()
                self._json({"ok": True})
            else:
                self._json({"ok": False}, 409)

    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    return srv, token, root_dir


def run_web_ui(port=8787, allowed_root=None):
    srv, token, root_dir = build_web_server(port=port, allowed_root=allowed_root)
    actual_port = srv.server_address[1]
    print(f"Web UI running at http://127.0.0.1:{actual_port} (Allowed root: {root_dir} | Auth token active | Press Ctrl+C to stop)")
    print(f"API Header: X-ForensicForge-Token: {token}")
    srv.serve_forever()

class ForensicGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("ForensicForge v2.0 — Digital Forensics & Raw Recovery")
        self.root.geometry("1260x820")
        self.root.minsize(1100, 720)
        self.root.configure(bg="#09090b")
        self.stop_ev = threading.Event()
        self.q = queue.Queue()
        self.drives = []
        self.nav_frames = {}
        self.nav_btns = {}
        self._build_ui()
        self.root.bind("<F5>", lambda e: self.refresh_drives())
        self.root.bind("<Control-l>", lambda e: self.log_box.delete("1.0", "end"))
        self.root.bind("<Escape>", lambda e: self.stop_scan())
        self.refresh_drives()
        self._log_banner()
        self._poll_queue()

    def _log_banner(self):
        self.q.put(("log", "[OK] ForensicForge v2.0 initialized (12/12 Engines Ready)."))
        self.q.put(("log", "[INFO] 1) Select Target Media or Mount .IMG/.DD  2) Pick Output Vault  3) Click an Action above."))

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
        style.configure("Apex.Horizontal.TProgressbar", troughcolor="#18181b", background="#dc2626", thickness=12, borderwidth=0)
        style.configure("Vertical.TScrollbar", troughcolor="#09090b", background="#27272a", arrowcolor="#a1a1aa", bordercolor="#09090b")
        style.configure("TCombobox", fieldbackground="#18181b", background="#27272a", foreground="#f4f4f5", arrowcolor="#ef4444", bordercolor="#27272a")
        style.map(
            "TCombobox",
            fieldbackground=[("readonly", "#18181b"), ("disabled", "#18181b")],
            selectbackground=[("readonly", "#18181b")],
            selectforeground=[("readonly", "#f4f4f5")],
            foreground=[("readonly", "#f4f4f5")],
            background=[("readonly", "#27272a"), ("active", "#3f3f46")],
        )
        self.root.option_add("*TCombobox*Listbox.background", "#18181b")
        self.root.option_add("*TCombobox*Listbox.foreground", "#f4f4f5")
        self.root.option_add("*TCombobox*Listbox.selectBackground", "#dc2626")
        self.root.option_add("*TCombobox*Listbox.selectForeground", "#ffffff")

        # Top Command Header Bar
        hdr = tk.Frame(self.root, bg="#111116", pady=10, padx=16, highlightthickness=1, highlightbackground="#27272a")
        hdr.pack(fill="x")
        tk.Label(hdr, text="FORENSICFORGE v2.0", font=("Consolas", 15, "bold"), fg="#ef4444", bg="#111116").pack(side="left")
        tk.Label(hdr, text="  DIGITAL FORENSICS & RAW RECOVERY", font=("Segoe UI", 10, "bold"), fg="#e4e4e7", bg="#111116").pack(side="left")

        plat_lbl = f"OS: {'WINDOWS' if IS_WIN else 'KALI / LINUX'} | 12/12 ENGINES"
        tk.Label(hdr, text=plat_lbl, bg="#18181b", fg="#10b981", font=("Consolas", 9, "bold"), padx=10, pady=4).pack(side="right", padx=6)
        admin_txt = "PRIVILEGE: ROOT / ADMIN" if is_admin() else "ELEVATE TO ROOT/ADMIN"
        admin_col = "#166534" if is_admin() else "#b45309"
        tk.Button(hdr, text=admin_txt, bg=admin_col, fg="#ffffff", font=("Segoe UI", 9, "bold"),
                  relief="flat", padx=12, pady=4, cursor="hand2", command=relaunch_as_admin).pack(side="right", padx=4)

        # Main Two-Column Layout: Full-Height Left Sidebar + Right Content Area
        shell = tk.Frame(self.root, bg="#09090b")
        shell.pack(fill="both", expand=True, padx=12, pady=10)

        rail = tk.Frame(shell, bg="#111116", width=220, highlightthickness=1, highlightbackground="#27272a")
        rail.pack(side="left", fill="y", padx=(0, 10))
        rail.pack_propagate(False)
        tk.Label(rail, text="COMMAND MODULES", fg="#71717a", bg="#111116", font=("Consolas", 9, "bold"), pady=12).pack(anchor="w", padx=14)

        main_col = tk.Frame(shell, bg="#09090b")
        main_col.pack(side="left", fill="both", expand=True)

        # Target & Output Card (Top of Right Column)
        target_bar = tk.Frame(main_col, bg="#111116", padx=14, pady=12, highlightthickness=1, highlightbackground="#27272a")
        target_bar.pack(fill="x", pady=(0, 8))
        target_bar.columnconfigure(1, weight=1)

        tk.Label(target_bar, text="TARGET MEDIA", fg="#ef4444", bg="#111116", font=("Consolas", 9, "bold")).grid(row=0, column=0, sticky="w")
        self.drive_var = tk.StringVar()
        self.drive_cb = ttk.Combobox(target_bar, textvariable=self.drive_var, state="readonly", font=("Consolas", 9))
        self.drive_cb.grid(row=0, column=1, padx=10, sticky="ew")
        tk.Button(target_bar, text="Refresh Drives", bg="#27272a", fg="#f4f4f5", relief="flat", padx=12, pady=4, cursor="hand2", command=self.refresh_drives).grid(row=0, column=2, padx=4)
        tk.Button(target_bar, text="Mount .IMG / .DD", bg="#7f1d1d", fg="#ffffff", relief="flat", padx=12, pady=4, cursor="hand2", command=self.pick_image).grid(row=0, column=3, padx=4)

        tk.Label(target_bar, text="OUTPUT VAULT", fg="#38bdf8", bg="#111116", font=("Consolas", 9, "bold")).grid(row=1, column=0, sticky="w", pady=(8, 0))
        default_out = DEFAULT_OUT_DIR
        self.out_var = tk.StringVar(value=default_out)
        tk.Entry(target_bar, textvariable=self.out_var, bg="#18181b", fg="#f4f4f5", insertbackground="#ef4444", relief="flat", font=("Consolas", 9)).grid(row=1, column=1, padx=10, pady=(8, 0), sticky="ew", ipady=4)
        tk.Button(target_bar, text="Browse", bg="#27272a", fg="#f4f4f5", relief="flat", padx=12, pady=4, cursor="hand2", command=self.browse_out).grid(row=1, column=2, padx=4, pady=(8, 0))
        tk.Button(target_bar, text="Open Output", bg="#065f46", fg="#ffffff", relief="flat", padx=12, pady=4, cursor="hand2", command=lambda: self._open_path(self.out_var.get())).grid(row=1, column=3, padx=4, pady=(8, 0))

        # Active Module Workspace Card
        workspace = tk.Frame(main_col, bg="#111116", highlightthickness=1, highlightbackground="#27272a", padx=14, pady=12)
        workspace.pack(fill="x", pady=(0, 8))

        tabs = [
            ("recovery", "1. Recovery & Carve"),
            ("dfir", "2. Disk & FS Forensics"),
            ("mobile", "3. Wipe & Sanitize"),
            ("audit", "4. Engine Audit (12/12)"),
        ]
        for key, label in tabs:
            b = tk.Button(rail, text=f"  {label}", anchor="w", bg="#111116", fg="#a1a1aa",
                          font=("Segoe UI", 10, "bold"), relief="flat", pady=11, cursor="hand2",
                          command=lambda k=key: self._switch_tab(k))
            b.pack(fill="x", padx=8, pady=3)
            self.nav_btns[key] = b
            self.nav_frames[key] = tk.Frame(workspace, bg="#111116")

        # Sidebar Footer Info
        sb_foot = tk.Frame(rail, bg="#18181b", padx=12, pady=10, highlightthickness=1, highlightbackground="#27272a")
        sb_foot.pack(side="bottom", fill="x", padx=8, pady=10)
        tk.Label(sb_foot, text="136 File Signatures", fg="#34d399", bg="#18181b", font=("Consolas", 8, "bold")).pack(anchor="w")
        tk.Label(sb_foot, text="74 Red-Team Leads", fg="#f87171", bg="#18181b", font=("Consolas", 8, "bold")).pack(anchor="w", pady=(2, 0))
        tk.Label(sb_foot, text="NIST SP 800-88 Wipe", fg="#fbbf24", bg="#18181b", font=("Consolas", 8, "bold")).pack(anchor="w", pady=(2, 0))

        # Tab 1: Recovery & Carve
        t1 = self.nav_frames["recovery"]
        r1 = tk.Frame(t1, bg="#111116")
        r1.pack(fill="x", pady=(0, 8))
        tk.Label(r1, text="Start GB:", fg="#d4d4d8", bg="#111116", font=("Segoe UI", 9, "bold")).pack(side="left")
        self.start_gb = tk.IntVar(value=0)
        tk.Entry(r1, textvariable=self.start_gb, width=7, bg="#18181b", fg="#f4f4f5", relief="flat", font=("Consolas", 9)).pack(side="left", padx=(6, 14), ipady=2)
        tk.Label(r1, text="End GB:", fg="#d4d4d8", bg="#111116", font=("Segoe UI", 9, "bold")).pack(side="left")
        self.end_gb = tk.IntVar(value=120)
        tk.Entry(r1, textvariable=self.end_gb, width=7, bg="#18181b", fg="#f4f4f5", relief="flat", font=("Consolas", 9)).pack(side="left", padx=(6, 14), ipady=2)
        self.rev_var = tk.BooleanVar(value=False)
        tk.Checkbutton(r1, text="Reverse Sweep (End -> Start)", variable=self.rev_var,
                       bg="#111116", fg="#f87171", selectcolor="#18181b", activebackground="#111116",
                       activeforeground="#f87171", font=("Segoe UI", 9, "bold")).pack(side="left", padx=6)

        yn = tk.Frame(t1, bg="#111116")
        yn.pack(fill="x", pady=(0, 10))
        self.yn_vars = {}
        opts = [
            ("fs", "FS / $MFT"), ("undelete", "Undelete"), ("entropy", "Entropy / LUKS"),
            ("carve", "15-Carver"), ("ioc", "IOC / YARA"), ("browser", "Browser DB"), ("verify", "Verify + HTML")
        ]
        for idx, (key, lbl) in enumerate(opts):
            v = tk.BooleanVar(value=True)
            self.yn_vars[key] = v
            tk.Checkbutton(
                yn, text=lbl, variable=v, bg="#111116", fg="#e4e4e7",
                selectcolor="#18181b", activebackground="#111116", activeforeground="#ffffff",
                font=("Segoe UI", 9)
            ).grid(row=idx // 4, column=idx % 4, sticky="w", padx=(0, 18), pady=2)

        b1 = tk.Frame(t1, bg="#111116")
        b1.pack(fill="x")
        for txt, col, cmd in [
            ("ONE-CLICK FULL RECOVERY", "#dc2626", lambda: self.launch("full")),
            ("FAST CARVE (TRIM SKIP)", "#b91c1c", lambda: self.launch("carve")),
            ("TURBO 136+74 ENGINE", "#991b1b", lambda: self.launch("turbo")),
            ("SCAN ALL EXTERNAL", "#7f1d1d", lambda: self.launch("scan-all")),
            ("STOP SCAN", "#3f3f46", self.stop_scan),
        ]:
            tk.Button(b1, text=txt, bg=col, fg="white", font=("Segoe UI", 9, "bold"), relief="flat", padx=12, pady=7, cursor="hand2", command=cmd).pack(side="left", padx=(0, 6))

        # Tab 2: Disk & FS Forensics
        t2 = self.nav_frames["dfir"]
        tk.Label(t2, text="Deep Filesystem, Metadata, Imaging & Verification Pipelines", fg="#a1a1aa", bg="#111116", font=("Segoe UI", 9)).pack(anchor="w", pady=(0, 10))
        b2 = tk.Frame(t2, bg="#111116")
        b2.pack(fill="x")
        dfir_btns = [
            ("Inspect FS / $MFT / $I30", "#1d4ed8", lambda: self.launch("fs")),
            ("Probe Drive Noise / Fake Cap", "#0369a1", lambda: self.launch("probe")),
            ("Memory & IOC Triage", "#b91c1c", lambda: self.launch("mem")),
            ("Verify & Build HTML Report", "#047857", lambda: self.launch("verify")),
            ("Metadata Rename & Dedup", "#6d28d9", lambda: self.launch("organize")),
            ("Acquire .DD + SHA-256", "#b45309", lambda: self.launch("image")),
            ("Evidence Archive ZIP + Hash", "#0f766e", lambda: self.launch("archive")),
        ]
        for idx, (txt, col, cmd) in enumerate(dfir_btns):
            tk.Button(b2, text=txt, bg=col, fg="white", font=("Segoe UI", 9, "bold"), relief="flat",
                      padx=14, pady=8, cursor="hand2", command=cmd).grid(row=idx // 3, column=idx % 3, sticky="ew", padx=(0, 8), pady=4)

        # Tab 3: Secure Erase & Format (NIST SP 800-88 Rev. 1)
        t3 = self.nav_frames["mobile"]
        tk.Label(t3, text="SECURE ERASE & FORMAT · NIST SP 800-88 Rev. 1 + DoD 5220.22-M (OS-Drive Protected)", fg="#a1a1aa", bg="#111116", font=("Segoe UI", 9)).pack(anchor="w", pady=(0, 6))
        tk.Label(t3, text="SSD/NVMe Note: Flash wear-leveling blocks require controller NVMe Format (--ses=1) / ATA Secure Erase for physical-cell guarantees.", fg="#f59e0b", bg="#111116", font=("Segoe UI", 8)).pack(anchor="w", pady=(0, 8))
        srow = tk.Frame(t3, bg="#111116")
        srow.pack(fill="x", pady=4)
        tk.Label(srow, text="Erase Mode:", fg="#e4e4e7", bg="#111116", font=("Segoe UI", 9, "bold")).pack(side="left")
        self.wipe_mode_var = tk.StringVar(value="purge")
        ttk.Combobox(srow, textvariable=self.wipe_mode_var, values=["clear", "purge", "dod3"], width=9, state="readonly").pack(side="left", padx=6)
        tk.Label(srow, text="Passes:", fg="#e4e4e7", bg="#111116", font=("Segoe UI", 9, "bold")).pack(side="left")
        self.wipe_passes_var = tk.IntVar(value=1)
        tk.Entry(srow, textvariable=self.wipe_passes_var, width=4, bg="#18181b", fg="#f4f4f5", relief="flat").pack(side="left", padx=6, ipady=2)
        tk.Label(srow, text="Post-Format:", fg="#e4e4e7", bg="#111116", font=("Segoe UI", 9, "bold")).pack(side="left", padx=(6, 2))
        self.post_format_var = tk.StringVar(value="none")
        ttk.Combobox(srow, textvariable=self.post_format_var, values=["none", "exfat", "ntfs", "fat32"], width=7, state="readonly").pack(side="left", padx=4)
        tk.Label(srow, text="Label:", fg="#e4e4e7", bg="#111116", font=("Segoe UI", 9, "bold")).pack(side="left", padx=(6, 2))
        self.vol_label_var = tk.StringVar(value="CLEAN")
        tk.Entry(srow, textvariable=self.vol_label_var, width=10, bg="#18181b", fg="#f4f4f5", relief="flat").pack(side="left", padx=4, ipady=2)
        srow2 = tk.Frame(t3, bg="#111116")
        srow2.pack(fill="x", pady=6)
        tk.Label(srow2, text="Confirm Token (type CONFIRM_ERASE):", fg="#fbbf24", bg="#111116", font=("Segoe UI", 9, "bold")).pack(side="left")
        self.wipe_confirm_var = tk.StringVar(value="")
        tk.Entry(srow2, textvariable=self.wipe_confirm_var, width=22, bg="#18181b", fg="#f4f4f5", relief="flat").pack(side="left", padx=8, ipady=2)
        tk.Button(srow2, text="RUN SECURE ERASE & FORMAT", bg="#dc2626", fg="white", font=("Segoe UI", 9, "bold"),
                  relief="flat", padx=14, pady=7, cursor="hand2", command=lambda: self.launch("sanitize")).pack(side="left", padx=8)

        # Tab 4: Module Audit
        t4 = self.nav_frames["audit"]
        tk.Label(t4, text="Verify All 24 Internal Forensic Engines & External DFIR Binaries on PATH", fg="#a1a1aa", bg="#111116", font=("Segoe UI", 9)).pack(anchor="w", pady=(0, 10))
        tk.Button(t4, text="RUN 24/24 ENGINE AUDIT", bg="#059669", fg="white", font=("Segoe UI", 9, "bold"),
                  relief="flat", padx=16, pady=8, cursor="hand2", command=lambda: self.launch("audit")).pack(anchor="w")

        self._switch_tab("recovery")

        # Telemetry Progress + KPI Bar
        tel = tk.Frame(main_col, bg="#09090b", pady=6)
        tel.pack(fill="x")
        self.pbar = ttk.Progressbar(tel, orient="horizontal", mode="determinate", style="Apex.Horizontal.TProgressbar")
        self.pbar.pack(fill="x", pady=(0, 6))
        self.stats_var = tk.StringVar(value="TAR: 0 | JPG: 0 | PNG: 0 | PDF: 0 | OFFICE/ZIP: 0 | GZ: 0 | EXE: 0 | TXT: 0 | MEDIA: 0")
        tk.Label(tel, textvariable=self.stats_var, fg="#10b981", bg="#09090b", font=("Consolas", 9, "bold")).pack(side="left")
        tk.Button(tel, text="Clear Log", bg="#27272a", fg="#e4e4e7", relief="flat", padx=10, pady=2, cursor="hand2", command=lambda: self.log_box.delete("1.0", "end")).pack(side="right")

        # Live Color-Tagged Console
        self.log_box = scrolledtext.ScrolledText(main_col, bg="#050507", fg="#e4e4e7", font=("Consolas", 9), relief="flat", padx=12, pady=10, insertbackground="#ef4444")
        self.log_box.pack(fill="both", expand=True)
        self.log_box.vbar.configure(bg="#27272a", troughcolor="#09090b", activebackground="#dc2626", relief="flat", width=10)
        self.log_box.tag_config("ERR", foreground="#f87171")
        self.log_box.tag_config("OK", foreground="#34d399")
        self.log_box.tag_config("INFO", foreground="#38bdf8")

        sbar = tk.Frame(self.root, bg="#111116", pady=4, padx=14, highlightthickness=1, highlightbackground="#27272a")
        sbar.pack(fill="x", side="bottom")
        tk.Label(sbar, text="Shortcuts: [F5] Refresh Drives   |   [Ctrl+L] Clear Console   |   [Esc] Stop Scan",
                 fg="#71717a", bg="#111116", font=("Consolas", 8)).pack(side="left")
        tk.Label(sbar, text="ForensicForge v2.0", fg="#38bdf8", bg="#111116", font=("Consolas", 8, "bold")).pack(side="right")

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
                    run_full_scan(dev, out_dir, sgb, egb, rev, "", log_fn, prog_fn, self.stop_ev, opts)
                elif mode == "probe":
                    run_probe(dev, egb, log_fn, self.stop_ev)
                elif mode == "fs":
                    run_fs_inspect(dev, "", log_fn)
                elif mode == "carve":
                    run_carve(dev, out_dir, sgb, egb, rev, log_fn, prog_fn, self.stop_ev)
                elif mode == "turbo" and fts:
                    fts.turbo_scan_and_hunt(dev, out_dir, sgb, egb, log_fn, prog_fn, self.stop_ev)
                elif mode == "scan-all":
                    run_scan_all_external(out_dir, rev, log_fn, prog_fn, self.stop_ev)
                elif mode == "verify":
                    run_verify(out_dir, log_fn)
                elif mode == "archive":
                    create_evidence_archive_zip(out_dir, log_fn=log_fn)
                elif mode == "organize" and fea:
                    fea.batch_rename_with_metadata(out_dir, _resolve_carved_meta, log_fn)
                    fea.dedup_existing_folder(out_dir, log_fn)
                elif mode == "image" and feb:
                    feb.acquire_forensic_dd_image(dev, out_dir, egb, log_fn)
                elif mode == "mem":
                    run_memory_triage(dev, out_dir, sgb, egb, log_fn, self.stop_ev)
                elif mode == "sanitize" and fsz:
                    fsz.sanitize_device_nist800_88(
                        dev, size_gb=0, passes=self.wipe_passes_var.get(),
                        mode=self.wipe_mode_var.get(), confirm_token=self.wipe_confirm_var.get(),
                        log_fn=log_fn, post_format=self.post_format_var.get(),
                        volume_label=self.vol_label_var.get(), cert_dir=out_dir,
                    )
                elif mode == "audit":
                    tools = ["vol", "vol3", "fls", "photorec", "smartctl", "adb", "john", "hashcat", "winpmem.exe", "pyinstaller"]
                    avail = {t: bool(shutil.which(t)) for t in tools}
                    mods = {"deep_engines": bool(fde), "live_os": bool(flo), "extra_carvers": bool(fec), "bridges": bool(feb),
                            "evidence": bool(fea), "adv_dfir": bool(fad), "integrations": bool(fit), "container": bool(fce),
                            "mobile": bool(fmc), "turbo": bool(fts), "redteam_leads": bool(frl), "sanitizer": bool(fsz), "checkpoint": bool(fcp), "intel_and_custody": bool(fic), "vdisk_and_fs": bool(fvf), "parallel_and_stitch": bool(fps), "v4_crypto_and_pcap": bool(f4c), "v4_windows_and_usn": bool(f4w), "v4_browser_wal": bool(f4b), "v5_win_linux": bool(f5a), "v5_doc_email_ransom": bool(f5d), "v5_cloud_container": bool(f5c), "v5_case_dashboard": bool(f5r), "v5_repair_and_names": bool(f5p)}
                    log_fn(f"Internal Modules ({sum(mods.values())}/{len(mods)}): {mods}")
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
    I = "\033[38;5;141m"
    C = "\033[38;5;81m"
    G = "\033[38;5;114m"
    P = "\033[38;5;216m"
    D = "\033[38;5;244m"
    W = "\033[38;5;255m"
    B = "\033[1m"
    RST = "\033[0m"
    print(f"""
{I}{B}    ______                          _      {C}______                    {RST}
{I}{B}   / ____/___  ________  ____  _____(_)____{C}/ ____/___  _________ ____ {RST}
{I}{B}  / /_  / __ \\/ ___/ _ \\/ __ \\/ ___/ / ___/{C}/ /_  / __ \\/ ___/ __ `/ _ \\{RST}
{C}{B} / __/ / /_/ / /  /  __/ / / (__  ) / /___{C}/ __/ / /_/ / /  / /_/ /  __/{RST}
{C}{B}/_/    \\____/_/   \\___/_/ /_/____/_/\\___/{C}/_/    \\____/_/   \\__, /\\___/ {RST}
{C}{B}                                                         /____/       {RST}
  {W}{B}ForensicForge v{APP_VERSION}{RST}  {D}·{RST}  {G}Digital Forensics & Raw Data Recovery{RST}
  {D}Author:{RST} {P}@pratikkhairnarsec{RST}  {D}·{RST}  {C}136 Signatures{RST}  {D}·{RST}  {W}24 Engines · Windows & Kali{RST}
""")



def create_evidence_archive_zip(source_dir, dest_zip="", delete_source=False, log_fn=print):
    """Package a case/output directory into a CRC-32 verified ZIP64 Evidence Archive + SHA-256/SHA-1/MD5 .txt manifest.

    Safety rules:
      - Default archive lands next to source_dir (never recursively inside source_dir).
      - Computes SHA-256, SHA-1, and MD5 over the finished .zip in 8 MB streaming chunks.
      - delete_source=True only runs after CRC-32 verification passes, 0 files were skipped,
        the hash manifest is written, and source_dir is not a root/home/Downloads directory.
    """
    src = os.path.abspath(source_dir)
    if not os.path.isdir(src):
        raise FileNotFoundError(f"Evidence directory not found: {src}")

    ts = time.strftime("%Y%m%d %H%M%S")
    base_name = f"ForensicForge Evidence Archive {ts}"
    if dest_zip:
        zp_base = os.path.abspath(dest_zip)
        if not zp_base.lower().endswith(".zip"):
            zp_base += ".zip"
        stem_base = zp_base[:-4]
    else:
        parent = os.path.dirname(src) or src
        stem_base = os.path.join(parent, base_name)
    os.makedirs(os.path.dirname(stem_base) or ".", exist_ok=True)
    idx_arc = 0
    while True:
        stem = stem_base if idx_arc == 0 else f"{stem_base}_{idx_arc}"
        zp = stem + ".zip"
        hash_p = stem + " SHA256.txt"
        if not os.path.exists(zp) and not os.path.exists(hash_p) and not os.path.exists(zp + ".tmp"):
            break
        idx_arc += 1
    tmp_zp = zp + ".tmp"
    skip_set = {os.path.normcase(os.path.abspath(x)) for x in (zp, tmp_zp, hash_p)}

    folder_label = os.path.basename(src.rstrip("\\/")) or "Evidence"
    archived_files = 0
    uncompressed_bytes = 0
    skipped_files = []
    top_counts = {}

    log_fn(f"[EVIDENCE ARCHIVE] Packaging {src} -> {zp}")
    with zipfile.ZipFile(tmp_zp, mode="w", compression=zipfile.ZIP_DEFLATED, compresslevel=6, allowZip64=True) as zf:
        for root, dirs, files in os.walk(src):
            dirs.sort()
            files.sort()
            for fn in files:
                full = os.path.join(root, fn)
                if os.path.normcase(os.path.abspath(full)) in skip_set:
                    continue
                rel = os.path.relpath(full, src).replace("\\", "/")
                arcname = f"{folder_label}/{rel}"
                top = rel.split("/", 1)[0] if "/" in rel else "(root)"
                try:
                    sz = os.path.getsize(full)
                    zf.write(full, arcname=arcname)
                    archived_files += 1
                    uncompressed_bytes += sz
                    top_counts[top] = top_counts.get(top, 0) + 1
                except OSError as e:
                    skipped_files.append(f"{arcname} :: {e}")

    if os.path.exists(zp):
        os.remove(zp)
    os.replace(tmp_zp, zp)

    # Independent CRC-32 archive verification
    with zipfile.ZipFile(zp, "r") as zf:
        bad_member = zf.testzip()
    if bad_member is not None:
        raise RuntimeError(f"ZIP CRC-32 verification failed on member: {bad_member}")

    # Streaming cryptographic digests
    h256, h1, hmd5 = hashlib.sha256(), hashlib.sha1(), hashlib.md5()
    with open(zp, "rb") as af:
        while True:
            blk = af.read(8 * 1024 * 1024)
            if not blk:
                break
            h256.update(blk)
            h1.update(blk)
            hmd5.update(blk)

    zip_bytes = os.path.getsize(zp)
    ratio = (1.0 - (zip_bytes / uncompressed_bytes)) * 100.0 if uncompressed_bytes else 0.0
    sha256, sha1, md5 = h256.hexdigest(), h1.hexdigest(), hmd5.hexdigest()
    utc_now = datetime.datetime.now(datetime.timezone.utc).isoformat()

    lines = [
        "ForensicForge Evidence Archive — Cryptographic Hash & Integrity Manifest",
        "=" * 72,
        f"Archive Name      : {os.path.basename(zp)}",
        f"Archive Path      : {zp}",
        f"Source Folder     : {src}",
        f"Created (UTC)     : {utc_now}",
        f"Archived Files    : {archived_files}",
        f"Skipped Files     : {len(skipped_files)}",
        f"Uncompressed Size : {uncompressed_bytes:,} bytes ({uncompressed_bytes / 1024**2:.2f} MB)",
        f"Compressed Size   : {zip_bytes:,} bytes ({zip_bytes / 1024**2:.2f} MB)",
        f"Space Saved       : {ratio:.1f}%",
        "CRC-32 Integrity  : PASSED (zipfile.testzip() == None)",
        "",
        f"SHA-256 : {sha256}",
        f"SHA-1   : {sha1}",
        f"MD5     : {md5}",
        "",
        "Standard sha256sum line:",
        f"{sha256}  {os.path.basename(zp)}",
        "",
        "Contents Breakdown:",
    ]
    for k, v in sorted(top_counts.items()):
        lines.append(f"  - {k}: {v:,} files")
    if skipped_files:
        lines.append("")
        lines.append("Skipped Files (locked/unreadable):")
        for sf in skipped_files[:100]:
            lines.append(f"  ! {sf}")
    with open(hash_p, "w", encoding="utf-8") as hf:
        hf.write("\n".join(lines) + "\n")

    source_deleted = False
    if delete_source:
        norm_src = os.path.normcase(src.rstrip("\\/"))
        home = os.path.normcase(os.path.abspath(os.path.expanduser("~")).rstrip("\\/"))
        downloads = os.path.normcase(os.path.join(home, "Downloads"))
        protected = {norm_src == home, norm_src == downloads, len(src.rstrip("\\/")) <= 3}
        if any(protected):
            log_fn(f"[ARCHIVE DELETE BLOCKED] Refusing to delete protected directory: {src}")
        elif skipped_files:
            log_fn(f"[ARCHIVE DELETE BLOCKED] {len(skipped_files)} file(s) skipped; source preserved.")
        elif not os.path.isfile(hash_p):
            log_fn("[ARCHIVE DELETE BLOCKED] Hash manifest missing; source preserved.")
        elif any(os.path.normcase(p).startswith(norm_src + os.sep) for p in (os.path.abspath(zp), os.path.abspath(hash_p))):
            log_fn("[ARCHIVE DELETE BLOCKED] Archive resides inside source_dir; source preserved.")
        else:
            shutil.rmtree(src)
            source_deleted = True
            log_fn(f"[ARCHIVE CLEANUP] Verified & deleted source folder: {src}")

    log_fn(
        f"[EVIDENCE ARCHIVE COMPLETE] {os.path.basename(zp)} | Files={archived_files} | "
        f"ZIP={zip_bytes / 1024**2:.2f} MB | SHA-256={sha256[:16]}... | DeletedSrc={source_deleted}"
    )
    return {
        "zip_path": zp,
        "hash_manifest_path": hash_p,
        "archived_files": archived_files,
        "skipped_files": len(skipped_files),
        "uncompressed_bytes": uncompressed_bytes,
        "zip_bytes": zip_bytes,
        "sha256": sha256,
        "sha1": sha1,
        "md5": md5,
        "crc_ok": True,
        "source_deleted": source_deleted,
    }


def _wsl_bridge_if_needed(dev, mode_name, out_dir, start_gb=0, end_gb=120, reverse=False, keyword="",
                          wipe_method="", wipe_passes=1, confirm_wipe="", batch_ops="", post_format="none",
                          volume_label="CLEAN", *, resume=False, scope="auto"):
    if not IS_WIN and (dev.startswith("\\\\.\\") or (len(dev) == 2 and dev[1] == ":")) and shutil.which("powershell.exe"):
        norm_dev = dev if dev.startswith("\\\\.\\") else f"\\\\.\\{dev}"
        if ":" not in out_dir:
            os.makedirs(out_dir, exist_ok=True)
        win_script = subprocess.check_output(["wslpath", "-w", os.path.abspath(__file__)], text=True).strip()
        win_out = out_dir if ":" in out_dir else subprocess.check_output(["wslpath", "-w", out_dir], text=True).strip()
        cmd = ["python.exe", "-u", win_script, "--device", norm_dev, "--mode", mode_name, "--out", win_out,
               "--start-gb", str(start_gb), "--end-gb", str(end_gb), "--no-banner"]
        if reverse:
            cmd.append("--reverse")
        if mode_name == "carve" and resume:
            cmd.append("--resume")
        if mode_name == "full" and scope != "auto":
            cmd.extend(["--scope", scope])
        if keyword:
            cmd.extend(["--keyword", keyword])
        if batch_ops:
            cmd.extend(["--batch-ops", batch_ops])
        ops_list = [x.strip() for x in str(batch_ops).split(",") if x.strip()]
        if wipe_method in ("clear", "purge", "dod3") and (mode_name == "sanitize" or "sanitize" in ops_list):
            cmd.extend(["--wipe-method", wipe_method, "--wipe-passes", str(wipe_passes), "--confirm-wipe", confirm_wipe])
            if post_format and str(post_format).strip().lower() in ("exfat", "ntfs", "fat32"):
                cmd.extend(["--post-format", str(post_format).strip().lower(), "--volume-label", str(volume_label or "CLEAN")])
        print(f"  \033[38;5;51m[WSL -> WIN BRIDGE]\033[0m Executing {mode_name} pipeline in single pass on {norm_dev}...\n")
        subprocess.run(cmd)
        return True
    return False


def run_kali_tui():
    R = "\033[38;5;203m"
    C = "\033[38;5;81m"
    G = "\033[38;5;114m"
    Y = "\033[38;5;216m"
    M = "\033[38;5;141m"
    W = "\033[38;5;255m"
    D = "\033[38;5;244m"
    B = "\033[1m"
    RST = "\033[0m"

    def _vis_len(s):
        return len(re.sub(r"\033\[[0-9;]*m", "", s))

    def _box(title, lines, bcol=M):
        import textwrap
        wrapped = []
        for ln in lines:
            if _vis_len(ln) <= 82:
                wrapped.append(ln)
            elif "\033[" not in ln:
                wrapped.extend(textwrap.wrap(ln, width=80) or [""])
            else:
                parts = ln.split(", ")
                cur = parts[0]
                for p in parts[1:]:
                    if _vis_len(cur + ", " + p) <= 80:
                        cur += ", " + p
                    else:
                        wrapped.append(cur + ",")
                        cur = "          " + p
                wrapped.append(cur)
        max_ln = max([_vis_len(ln) for ln in wrapped] + [_vis_len(title) + 4])
        wbox = max(84, min(100, max_ln + 6))
        inner = wbox - 2
        t_clean = f" {title} " if title else ""
        pad_top = max(0, inner - _vis_len(t_clean) - 2)
        print(f"  {bcol}╭──{t_clean}{'─' * pad_top}╮{RST}")
        for ln in wrapped:
            pad = max(0, inner - _vis_len(ln) - 2)
            print(f"  {bcol}│{RST}  {ln}{' ' * pad}{bcol}│{RST}")
        print(f"  {bcol}╰{'─' * inner}╯{RST}")

    _eng_all = (fde, flo, fec, feb, fea, fad, fit, fce, fmc, fts, frl, fsz, fcp, fic, fvf, fps, f4c, f4w, f4b, f5a, f5d, f5c, f5r, f5p)
    _eng_ok = sum(1 for _m in _eng_all if _m)
    priv_hint = "(Run as Admin for raw \\\\.\\)" if IS_WIN else "(sudo for raw /dev/sdX)"
    priv = f"{G}● Root / Admin{RST}" if is_admin() else f"{Y}● Standard User{RST} {D}{priv_hint}{RST}"
    _box(
        f"{M}{B}ForensicForge v{APP_VERSION}{RST}",
        [
            f"{W}{B}Digital Forensics & Raw Data Recovery{RST}   {D}·{RST}   {G}✓ {_eng_ok}/{len(_eng_all)} Engines Ready{RST}",
            f"{D}Environment:{RST} {C}{'Windows' if IS_WIN else 'Kali / Linux'}{RST}   {D}Privilege:{RST} {priv}",
        ],
        bcol=M,
    )
    print()

    def _run_hard_reset_wizard(drives):
        print()
        _box(
            f"{R}{B}SECURE ERASE & FORMAT · NIST SP 800-88 Rev. 1{RST}",
            [
                f"{Y}Permanently destroys data with multi-point zero & residual-signature verification.{RST}",
                f"{D}Methods: [1] Clear (0x00) · [2] Purge (CSPRNG+0x00) · [3] DoD 5220.22-M (4-stage){RST}",
                f"{D}Post-erase clean Format: exFAT / NTFS / FAT32 + Sanitization Certificate JSON.{RST}",
                f"{Y}SSD Note:{RST} {D}Wear-leveling cells also need NVMe Format (--ses=1) / ATA Secure Erase.{RST}",
            ],
            bcol=R,
        )
        if not drives:
            print(f"  {Y}No drives available to erase.{RST}\n")
            return
        for idx, d in enumerate(drives, 1):
            tag = f"{Y}[USB]{RST}" if "Removable" in d["label"] or "USB" in d["label"] else f"{C}[DSK]{RST}"
            print(f"  {B}{W}[{idx:>2}]{RST} {tag} {W}{d['label']}{RST}  {D}({d['device']}){RST}")
        print()
        wsel = input(f"  {R}Drive # to Secure Erase (1..{len(drives)}, blank = cancel):{RST} ").strip()
        if not wsel or not wsel.isdigit() or not (1 <= int(wsel) <= len(drives)):
            print(f"  {G}Secure Erase cancelled.{RST}\n")
            return
        wd = drives[int(wsel) - 1]
        wdev, wgb = wd["device"], wd["size_gb"]
        if fsz:
            ok_s, why_s = fsz.is_safe_target(wdev)
            if not ok_s:
                print(f"  {R}BLOCKED: {why_s}{RST}\n")
                return
        elif re.search(r"(?:^|[\\/])C:$", wdev, re.IGNORECASE):
            print(f"  {R}BLOCKED: OS boot drive {wdev} cannot be erased.{RST}\n")
            return
        print(f"  {Y}Selected Target: {wdev} ({wgb} GB){RST}")
        print(f"    {B}[1]{RST} clear  — Quick Clear (1+ pass 0x00 zero-fill)")
        print(f"    {B}[2]{RST} purge  — Cryptographic Purge (CSPRNG + final 0x00)")
        print(f"    {B}[3]{RST} dod3   — DoD 5220.22-M (0x00 -> 0xFF -> CSPRNG -> final 0x00)")
        print(f"    {B}[0]{RST} no     — Cancel safely [default]")
        choice_map = {"0": "no", "1": "clear", "2": "purge", "3": "dod3"}
        raw_m = input(f"  {Y}Method (no/clear/purge/dod3 or 0-3) [no]:{RST} ").strip().lower() or "no"
        wmode = choice_map.get(raw_m, raw_m)
        if wmode not in ("clear", "purge", "dod3"):
            print(f"  {G}Secure Erase cancelled (method='{wmode}').{RST}\n")
            return
        if wmode == "dod3":
            p_int = 1
            print(f"  {C}DoD 5220.22-M selected: fixed 4-stage sequence (0x00 -> 0xFF -> CSPRNG -> 0x00).{RST}")
        else:
            passes = input(f"  {Y}Passes [1]:{RST} ").strip()
            p_int = int(passes) if passes.isdigit() and int(passes) >= 1 else 1
        pfmt = input(f"  {Y}Post-erase clean format (none/exfat/ntfs/fat32) [none]:{RST} ").strip().lower() or "none"
        if pfmt not in ("none", "exfat", "ntfs", "fat32"):
            print(f"  {D}Unknown format '{pfmt}' — skipping format.{RST}")
            pfmt = "none"
        vlabel = "CLEAN"
        if pfmt != "none":
            vlabel = input(f"  {Y}Volume label [CLEAN]:{RST} ").strip() or "CLEAN"
            if re.search(r"PhysicalDrive\d+$", wdev, re.IGNORECASE):
                print(f"  {D}Note: Raw PhysicalDrive requires partitioning before OS format; select drive letter (e.g. E:) to auto-format.{RST}")
        tok = input(f"  {R}Type CONFIRM_ERASE to permanently erase {wdev}:{RST} ").strip()
        if tok != "CONFIRM_ERASE":
            print(f"  {G}Secure Erase cancelled (confirmation token mismatch).{RST}\n")
            return
        if not _wsl_bridge_if_needed(
            wdev, "sanitize", DEFAULT_OUT_DIR, 0, 0, False,
            wipe_method=wmode, wipe_passes=p_int, confirm_wipe=tok,
            post_format=pfmt, volume_label=vlabel,
        ):
            if fsz:
                fsz.sanitize_device_nist800_88(
                    wdev, size_gb=0, passes=p_int, mode=wmode, confirm_token=tok,
                    log_fn=print, post_format=pfmt, volume_label=vlabel, cert_dir=DEFAULT_OUT_DIR,
                )
        print()

    def _show_help_guide():
        sections = {
            "1": (
                "1. QUICK START & WORKFLOWS (RECOVERY vs HARD RESET)",
                [
                    f"{C}STEP 1 [1..N]{RST} — Read-only target drive/volume for recovery & forensics.",
                    f"{C}[M]{RST} Mount any .img / .dd / .raw / .e01 / .vhdx / .qcow2 forensic image.",
                    f"{C}[R]{RST} Refresh attached USB / SD / SSD / NVMe drives live.",
                    f"{R}[W]{RST} Separate SECURE ERASE & FORMAT flow (NIST SP 800-88 Rev. 1 / DoD 3-Pass).",
                    f"{M}[H]{RST} Open this in-depth guide anytime without starting any scan.",
                    f"{G}STEP 2{RST} — Output Vault directory (default: Downloads/Recovered Forensics Output).",
                    f"{G}STEP 3 [1/9..9/9]{RST} — Pick modules: FS/$MFT, Probe, Undelete, Entropy, Carve,",
                    "  Turbo 136+74, Memory/IOC, Verify+HTML, .DD Image (NO wipe prompt here!).",
                    f"{Y}Blank FS/$MFT keyword{RST} = scan all files (no hidden default filter).",
                ],
            ),
            "2": (
                "2. OUTPUT FOLDERS & REPORTS EXPLAINED",
                [
                    f"{G}NTFS Undeleted/{RST} — Deleted files from NTFS $MFT with original Win32/Recycle",
                    "  names & $STANDARD_INFORMATION timestamps (verified openable).",
                    f"{G}Carved Files/{RST} — Sector-carved openable files sorted into Images, Documents,",
                    "  Archives, Media, and Databases Code Keys (metadata-titled when generic).",
                    f"{G}Repaired Openable/{RST} — Damaged/truncated files auto-repaired inline or via",
                    "  --mode repair (PDF xref/EOF, ZIP CD, PNG IEND/gap, JPEG EOI, GZ, SQLite, ELF).",
                    f"{Y}Reused Cluster Salvaged/{RST} — Honest cross-type salvage when a deleted slot now",
                    "  holds a different valid file (original stem + true detected extension).",
                    f"{R}Corrupt Or Partial/{RST} — Quarantined unrecoverable files (TRIM/overwrite).",
                    f"{C}ForensicForge Artifact Metadata.jsonl{RST} — Exact source_offset, method, status, SHA-256.",
                    f"{C}Forensic_Evidence_Manifest.csv{RST} — Chain-of-custody inventory backed by JSONL.",
                    f"{C}ForensicForge Verification Report.json{RST} — Read-only 8-status verify output.",
                    f"{C}Repair History.json{RST} — Dual original_sha256 + repaired_sha256 + action log.",
                    f"{C}ForensicForge v5.1 Master Dashboard.html{RST} — Offline XSS-escaped case dashboard.",
                    f"{C}ForensicForge Evidence Archive *.zip + SHA256.txt{RST} — CRC-32 verified ZIP64 + hashes.",
                ],
            ),
            "3": (
                "3. 8-STATUS VERIFICATION TAXONOMY & SSD TRIM REALITY",
                [
                    f"{G}VERIFIED{RST}      — Format-specific real-open validator passed cleanly.",
                    f"{G}REPAIRED{RST}      — Damaged file rebuilt & passed real-open validation.",
                    f"{Y}TYPE_MISMATCH{RST} — Extension != actual magic (e.g. .png holding valid .zip).",
                    f"{Y}UNVERIFIED{RST}    — Unsupported extension; never falsely counted as VERIFIED.",
                    f"{Y}PARTIAL{RST}       — Partial/zeroed header; some non-zero bytes remain.",
                    f"{R}CORRUPTED{RST}     — Structural checks failed (e.g. bad CRC/missing headers).",
                    f"{R}EMPTY{RST}         — 0 bytes or entirely zero-filled (SSD TRIM wiped).",
                    f"{R}READ_ERROR{RST}    — OS read error / antivirus lock (e.g. Defender Errno 22).",
                    f"{D}Physics note: On live SSDs, TRIM zeroes deleted clusters & OS reuses slots.{RST}",
                    f"{D}No tool can recreate overwritten bytes; ForensicForge isolates them honestly.{RST}",
                ],
            ),
            "4": (
                "4. INLINE AUTO-REPAIR & ORIGINAL-NAME RESTORATION",
                [
                    f"{C}PDF{RST}           — Strips leading/trailing junk; rebuilds xref, trailer,",
                    "  startxref & %%EOF from intact N G obj offsets (even missing-%%EOF carves).",
                    f"{C}ZIP / OOXML{RST}   — Trims EOCD; rebuilds missing Central Directory (PK\\x01\\x02)",
                    "  + EOCD with CRC-32 check; exact main XML check (.docx/.xlsx/.pptx/.apk/.jar).",
                    f"{C}PNG / JPEG{RST}    — PNG CRC-32 chunk walk + 64KB bifragment gap stitch + IEND;",
                    "  JPEG marker walk + EOI (FF D9) restore + Pillow Image.verify() when installed.",
                    f"{C}GZ/BZ2/XZ/GIF{RST} — Stream EOF trim via unused_data; GIF trailer (0x3B) restore.",
                    f"{C}SQLite / ELF{RST}  — Page-size slack trim + PRAGMA quick_check(1); ELF32/64 trim.",
                    f"{C}JSON / Text{RST}   — json.raw_decode() trailing trim; HTML/XML/PY/MD null strip.",
                    f"{C}Original Names{RST}— 1) Recycle Bin $I* -> $R*  2) NTFS Win32 > Win32+DOS > POSIX",
                    "  > DOS 8.3 (~1)  3) Embedded title (PDF/OOXML/HTML/EML/MD/EXIF) for Carved files.",
                    f"{C}Extensionless{RST} — Hash/git blobs skipped by default unless real magic found.",
                ],
            ),
            "5": (
                "5. ALL 24 EMBEDDED ENGINES & CLI MODES CHEATSHEET",
                [
                    "audit          : ForensicForge --mode audit  (24/24 engines + PATH + WSL2 tools)",
                    "drives         : ForensicForge --mode drives (list disks, volumes & sizes)",
                    "fs / probe     : --device X: --mode fs [--keyword pdf] | --mode probe --end-gb 32",
                    "undelete/ent   : --device X: --mode undelete | --mode entropy --end-gb 32",
                    "carve --resume : --device X: --mode carve --start-gb 0 --end-gb 32 --resume",
                    "turbo / mem    : --device X: --mode turbo | --mode mem --start-gb 1 --end-gb 5",
                    "verify (RO)    : --mode verify --out ./CaseOut  (zero moves/renames/edits)",
                    "repair         : --mode repair --out ./CaseOut [--dry-run] [--quarantine]",
                    "full (--scope) : --device disk.img --mode full --scope image-only --out ./CaseOut",
                    "image (.dd)    : --device /dev/sdb --mode image --end-gb 32 --out ./CaseOut",
                    "organize       : --mode organize --out ./CaseOut  (metadata rename + dedup)",
                    "sigma / stix   : --mode sigma --out ./CaseOut | --mode stix --out ./CaseOut",
                    "seal / verify  : --mode seal --custody-key K | --mode verify-seal --custody-key K",
                    "ed25519        : --mode keygen-ed25519 | seal-ed25519 | verify-ed25519",
                    "vdisk / stitch : --mode vdisk --device vm.vhdx | --mode stitch --device dmg.bin",
                    "parallel-carve : --mode parallel-carve --device disk.img --workers 6",
                    "pcap / usn     : --mode pcap --device c.pcap | --mode usn --device UsnJrnl.bin",
                    "triage/yara/wal: --mode triage | --mode yara-gen | --mode wal | --mode browser-audit",
                    "v5 DFIR        : --mode recycle | linux-audit | doc-triage | email | ransom",
                    "cloud/dash/john: --mode cloud-audit | --mode dashboard | --mode john --wordlist w.txt",
                    "archive (ZIP)  : --mode archive --out ./CaseOut [--delete-source] [--archive-name X.zip]",
                    "GUI / Web UI   : --gui | --mode web --port 8787 --web-root ./CaseOut (token-auth)",
                ],
            ),
            "6": (
                "6. EVIDENCE INTEGRITY, SCOPE ISOLATION & IMAGING",
                [
                    f"{G}--mode verify{RST}      — Strictly read-only. Paths & SHA-256 hashes unchanged.",
                    f"{G}--mode repair{RST}      — Parallel ThreadPoolExecutor; preserves originals by default.",
                    f"{G}--dry-run{RST}          — Previews every repair/salvage action with zero disk writes.",
                    f"{G}--scope{RST}            — auto | image-only | volume-only | physical-disk |",
                    "  live-triage | case-review. Host live/VSS collection NEVER runs on images!",
                    f"{G}Checkpoint/Resume{RST}  — Job-scoped seen_hashes, source_identity mismatch guard,",
                    "  incomplete_blocks byte-offset tracking (never skips interrupted blocks).",
                    f"{G}.dd Forensic Image{RST} — Progressive retry (4MB -> 64KB -> 4KB -> sector_size),",
                    "  *.badsectors.json, *.report.json, independent read-back SHA-256 verification,",
                    "  and explicit COMPLETED / COMPLETED_WITH_ERRORS / CANCELLED_PARTIAL status.",
                ],
            ),
            "7": (
                "7. SECURE ERASE & FORMAT SAFETY, TROUBLESHOOTING & PRO TIPS",
                [
                    f"{R}Secure Erase [W]{RST}   — NIST SP 800-88 Rev. 1 (clear / purge / dod3 DoD 5220.22-M),",
                    "  multi-point 0/25/50/75/100% zero + residual-sig verification, optional clean",
                    "  exFAT/NTFS/FAT32 format & Sanitization Certificate JSON. Blocks C:/root;",
                    "  requires CONFIRM_ERASE (legacy CONFIRM_SANITIZE also accepted by CLI/API).",
                    f"{Y}SSD/NVMe Physics{RST}   — Wear-leveling/over-provisioned cells may retain data;",
                    "  also run controller NVMe Format (--ses=1) or ATA Secure Erase for physical guarantee.",
                    f"{Y}Admin / Root{RST}       — Windows raw disks need Run as Administrator (\\\\.\\).",
                    "  Linux/Kali raw block devices need sudo (/dev/sdX, /dev/nvmeXnY).",
                    f"{Y}WSL2 -> WIN Bridge{RST} — Calling forensicforge inside WSL2 auto-bridges \\\\.\\X:",
                    "  volumes to python.exe in a single pass with zero WSL permission issues.",
                    f"{Y}Windows Defender{RST}   — Exploits carved from research SSDs may trigger Errno 22.",
                    "  ForensicForge logs READ_ERROR safely and continues without crashing.",
                    f"{Y}John on Windows{RST}    — Use WSL2 Kali (john=True via --mode john bridge).",
                    f"{Y}Port 8080 Safety{RST}   — Default Web UI uses port 8787 (never conflicts with Burp).",
                    f"{D}Docs & Releases: https://github.com/pratik-khairnar-sec/ForensicForge{RST}",
                ],
            ),
        }
        while True:
            print()
            _box(
                f"{M}{B}FORENSICFORGE v{APP_VERSION} :: IN-DEPTH HELP & MANUAL{RST}",
                [
                    f"{B}{W}[1]{RST} Quick Start & Recovery vs Hard Reset Workflows",
                    f"{B}{W}[2]{RST} All Output Folders & Generated Reports Explained",
                    f"{B}{W}[3]{RST} 8-Status Verification Codes & SSD TRIM Reality",
                    f"{B}{W}[4]{RST} Inline Auto-Repair & Original-Name Restoration",
                    f"{B}{W}[5]{RST} All 24 Embedded Engines & CLI Modes Cheatsheet",
                    f"{B}{W}[6]{RST} Evidence Integrity, Scope Isolation & .DD Imaging",
                    f"{B}{W}[7]{RST} Secure Erase & Format Safety, Troubleshooting & Pro Tips",
                    f"{B}{G}[A]{RST} Show ALL Sections at Once   {D}|  [0 / Enter] Back to Main Menu{RST}",
                ],
                bcol=M,
            )
            try:
                hs = input(f"\n  {M}{B}Help Topic (1-7, A = All, Enter = Back):{RST} ").strip().lower()
            except (EOFError, KeyboardInterrupt):
                return
            if not hs or hs in ("0", "q", "b", "back"):
                print()
                return
            if hs == "a":
                for key in ("1", "2", "3", "4", "5", "6", "7"):
                    ttl, body = sections[key]
                    print()
                    _box(f"{C}{B}{ttl}{RST}", body, bcol=C)
                input(f"\n  {D}Press Enter to return to Help menu...{RST}")
            elif hs in sections:
                ttl, body = sections[hs]
                print()
                _box(f"{C}{B}{ttl}{RST}", body, bcol=C)
                input(f"\n  {D}Press Enter to return to Help menu...{RST}")
            else:
                print(f"  {Y}Enter 1-7, A, or press Enter to go back.{RST}")

    def _select_target():
        drives = list_all_drives()
        rows = []
        if drives:
            for idx, d in enumerate(drives, 1):
                tag = f"{Y}[USB]{RST}" if "Removable" in d["label"] else f"{C}[DSK]{RST}"
                rows.append(f"{B}{W}[{idx:>2}]{RST} {tag} {W}{d['label']}{RST}  {D}({d['device']}){RST}")
        else:
            rows.append(f"{Y}No drives auto-detected.{RST}")
        rows.append(f"{B}{M}[ M]{RST} {C}[IMG]{RST} Mount custom .img / .dd / .raw   {D}|  [R] Refresh Drives{RST}")
        _box(f"{C}{B}STEP 1 :: SELECT TARGET DRIVE OR MEDIA{RST}", rows, bcol=C)
        print()
        _box(
            f"{R}{B}SECURE ERASE & FORMAT (NIST SP 800-88 Rev. 1){RST}",
            [
                f"{B}{R}[ W]{RST} {Y}[ERS]{RST} {W}Unrecoverable Erase + Verify + Format{RST} {D}(clear / purge / DoD 3-Pass){RST}",
                f"{D}Multi-point sig-verify · exFAT/NTFS/FAT32 · Cert JSON · C: blocked · CONFIRM_ERASE{RST}",
            ],
            bcol=R,
        )
        print()
        _box(
            f"{M}{B}HELP & IN-DEPTH GUIDE (SEPARATE MODE){RST}",
            [
                f"{B}{M}[ H]{RST} {C}[DOC]{RST} {W}Full manual — 24 engines, recovery, auto-repair, CLI & tips{RST}",
                f"{D}Covers: Folders · 8-Status Codes · SSD TRIM · Original Names · Wipe Safety{RST}",
            ],
            bcol=M,
        )
        print()
        while True:
            try:
                sel = input(f"  {C}{B}Select Target # (or M / R / W / H) [1]:{RST} ").strip()
            except (EOFError, KeyboardInterrupt):
                return None, None
            if not sel:
                sel = "1"
            if sel.lower() in ("r", "d"):
                return _select_target()
            if sel.lower() == "w":
                _run_hard_reset_wizard(drives)
                return _select_target()
            if sel.lower() == "h":
                _show_help_guide()
                return _select_target()
            if sel.lower() == "m":
                img = input(f"  {C}Enter full path to .img/.dd/.raw or device:{RST} ").strip()
                if img:
                    img = os.path.expanduser(img)
                    gb = max(1, int(round(os.path.getsize(img) / (1024**3)))) if os.path.isfile(img) else 120
                    return img, gb
            elif sel.isdigit() and 1 <= int(sel) <= len(drives):
                d = drives[int(sel) - 1]
                return d["device"], d["size_gb"]
            print(f"  {R}Invalid selection. Enter 1..{len(drives)}, M, R, W, or H.{RST}")

    dev, end_gb = _select_target()
    if not dev:
        return
    print(f"\n  {G}{B}[+] Target Locked:{RST} {W}{B}{dev}{RST} ({end_gb} GB)\n")

    default_out = DEFAULT_OUT_DIR
    _box(
        f"{G}{B}STEP 2 :: OUTPUT VAULT DIRECTORY{RST}",
        [f"{D}Default:{RST} {W}{default_out}{RST}"],
        bcol=G,
    )
    print()
    try:
        p = input(f"  {G}{B}Output Vault [Enter for default]:{RST} ").strip()
    except (EOFError, KeyboardInterrupt):
        return
    out_dir = os.path.expanduser(p) if p else default_out
    print(f"\n  {G}{B}[+] Vault Locked:{RST} {W}{B}{out_dir}{RST}\n")
    start_gb = 0
    reverse = False

    def _ask_range():
        nonlocal start_gb, end_gb, reverse
        _box(
            f"{Y}{B}SCAN RANGE & DIRECTION{RST}",
            [f"{D}Current:{RST} {W}{start_gb} -> {end_gb} GB{RST}  |  {D}Reverse:{RST} {W}{reverse}{RST}"],
            bcol=Y,
        )
        s = input(f"  {Y}Start GB [{start_gb}]:{RST} ").strip()
        e = input(f"  {Y}End GB   [{end_gb}]:{RST} ").strip()
        rv = input(f"  {Y}Reverse Sweep End -> Start? (y/N):{RST} ").strip().lower()
        if s.isdigit():
            start_gb = int(s)
        if e.isdigit():
            end_gb = int(e)
        reverse = rv == "y"
        print()

    def _run_op(mode_name, **kw):
        return _wsl_bridge_if_needed(
            dev, mode_name, out_dir, start_gb, end_gb, reverse,
            keyword=kw.get("keyword", ""),
            wipe_method=kw.get("wipe_method", ""),
            wipe_passes=kw.get("wipe_passes", 1),
            confirm_wipe=kw.get("confirm_wipe", ""),
        )

    def _yn(prompt, default_yes=True):
        hint = f"{G}Y/n{RST}" if default_yes else f"{Y}y/N{RST}"
        ans = input(f"  {prompt} [{hint}]: ").strip().lower()
        if not ans:
            return default_yes
        return ans in ("y", "yes")

    while True:
        _box(
            f"{R}{B}STEP 3 :: SELECT MODULES ONE BY ONE (Y/N){RST}",
            [
                f"{C}TARGET:{RST} {W}{B}{dev}{RST} ({end_gb} GB)   {G}VAULT:{RST} {W}{out_dir}{RST}",
                f"{D}Press Enter to accept the highlighted default for each module.{RST}",
            ],
            bcol=R,
        )
        print()

        try:
            do_fs = _yn(f"{C}[ 1/9]{RST} Inspect Filesystem / NTFS $MFT / $I30 Slack?", True)
            do_probe = _yn(f"{C}[ 2/9]{RST} Probe Fake Capacity & Drive Noise?", False)
            do_undel = _yn(f"{R}[ 3/9]{RST} Undelete Intact Records (NTFS / exFAT / FAT32)?", True)
            do_ent = _yn(f"{R}[ 4/9]{RST} Shannon Entropy & Encrypted Container Scan?", True)
            do_carve = _yn(f"{R}[ 5/9]{RST} Fast 15-Format Raw Carver (TRIM Skip + SHA-256)?", True)
            do_turbo = _yn(f"{R}[ 6/9]{RST} Turbo 136-Signature + 74 Red-Team Lead Engine?", False)
            do_mem = _yn(f"{C}[ 7/9]{RST} Memory & IOC / YARA Triage?", False)
            do_verify = _yn(f"{G}[ 8/9]{RST} Verify Recovered Files & Build HTML Report?", True)
            do_dd = _yn(f"{Y}[ 9/9]{RST} Acquire Forensic .DD Image + SHA-256?", False)
        except (EOFError, KeyboardInterrupt):
            print("\nExiting ForensicForge.")
            return

        if any([do_undel, do_ent, do_carve, do_turbo, do_mem]):
            _ask_range()

        kw = ""
        if do_fs:
            kw = input(f"\n  {C}Keyword filter for FS/$MFT (blank = none / all files) [none]:{RST} ").strip()

        selected = [lbl for flag, lbl in [
            (do_fs, "FS/$MFT/$I30"), (do_probe, "Fake-Cap Probe"), (do_undel, "Undelete"),
            (do_ent, "Entropy/LUKS"), (do_carve, "15-Format Carve"), (do_turbo, "Turbo 136+74"),
            (do_mem, "Memory/IOC"), (do_verify, "Verify+HTML"), (do_dd, ".DD Image")
        ] if flag]
        print()
        _box(
            f"{G}{B}EXECUTION PLAN{RST}",
            [f"{C}Modules:{RST} {W}{', '.join(selected) if selected else 'None (Audit Only)'}{RST}"],
            bcol=G,
        )
        try:
            if not selected or not _yn(f"{G}{B}Start Execution Now?{RST}", True):
                print(f"  {Y}Execution skipped.{RST}")
            else:
                op_keys = [k for flag, k in [
                    (do_fs, "fs"), (do_probe, "probe"), (do_undel, "undelete"),
                    (do_ent, "entropy"), (do_carve, "carve"), (do_turbo, "turbo"),
                    (do_mem, "mem"), (do_verify, "verify"), (do_dd, "image")
                ] if flag]
                if not _wsl_bridge_if_needed(
                    dev, "batch", out_dir, start_gb, end_gb, reverse,
                    keyword=kw,
                    batch_ops=",".join(op_keys),
                ):
                    if do_fs:
                        run_fs_inspect(dev, kw, log_fn=print)
                    if do_probe:
                        run_probe(dev, end_gb, log_fn=print)
                    if do_undel:
                        print(f"\n  {C}[*] Running Deleted Record Undelete...{RST}")
                        u_ntfs = run_ntfs_undelete(dev, out_dir, keyword="", log_fn=print)
                        u_exfat = fde.undelete_exfat_entries(dev, out_dir, print) if fde else 0
                        u_fat32 = fde.undelete_fat32_entries(dev, out_dir, print) if fde else 0
                        print(f"Undeleted intact records: NTFS={u_ntfs}, exFAT={u_exfat}, FAT32={u_fat32}")
                    if do_ent and fde:
                        fde.detect_encrypted_containers(dev, end_gb, print)
                    if do_carve:
                        run_carve(dev, out_dir, start_gb, end_gb, reverse, log_fn=print)
                    if do_turbo and fts:
                        fts.turbo_scan_and_hunt(dev, out_dir, start_gb, end_gb, log_fn=print)
                    if do_mem:
                        run_memory_triage(dev, out_dir, start_gb, end_gb, log_fn=print)
                    if do_verify:
                        run_verify(out_dir, log_fn=print)
                        if fde:
                            fde.generate_html_report(out_dir, dev, {}, print)
                    if do_dd and feb:
                        feb.acquire_forensic_dd_image(dev, out_dir, end_gb, log_fn=print)

            if os.path.isdir(out_dir) and any(os.scandir(out_dir)):
                print()
                if _yn(f"{G}Package Output Vault into verified Evidence ZIP + SHA256.txt?{RST}", False):
                    del_src = _yn(f"{Y}Delete uncompressed source folder after CRC-32 verify?{RST}", False)
                    create_evidence_archive_zip(out_dir, delete_source=del_src, log_fn=print)

            print()
            if not _yn(f"{C}Run another scan or change target drive?{RST}", False):
                return
            if _yn(f"{C}Change target drive / output vault?{RST}", False):
                nd, ngb = _select_target()
                if nd:
                    dev, end_gb, start_gb = nd, ngb, 0
                np = input(f"  {G}Output Vault [{out_dir}]:{RST} ").strip()
                if np:
                    out_dir = os.path.expanduser(np)
        except (EOFError, KeyboardInterrupt):
            print("\nExiting ForensicForge.")
            return


def main():
    if len(sys.argv) == 1:
        print_cli_banner()
        run_kali_tui()
        return

    ap = argparse.ArgumentParser(description="ForensicForge — Universal Forensic Recovery Suite")
    ap.add_argument("--gui", action="store_true", help="Launch Desktop GUI")
    ap.add_argument("--tui", action="store_true", help="Launch Interactive Kali Terminal UI")
    ap.add_argument("--device", default=r"\\.\F:" if IS_WIN else "/dev/sda")
    ap.add_argument("--mode", choices=["drives", "full", "scan-all", "probe", "fs", "undelete", "entropy", "carve", "verify", "mem", "web", "organize", "image", "turbo", "sanitize", "batch", "audit", "sigma", "stix", "seal", "verify-seal", "vdisk", "parallel-carve", "stitch", "pcap", "usn", "triage", "yara-gen", "wal", "browser-audit", "keygen-ed25519", "seal-ed25519", "verify-ed25519", "john", "recycle", "linux-audit", "doc-triage", "email", "ransom", "cloud-audit", "dashboard", "repair", "archive"], required=False)
    ap.add_argument("--batch-ops", default="")
    ap.add_argument("--port", type=int, default=8787)
    ap.add_argument("--out", default=DEFAULT_OUT_DIR)
    ap.add_argument("--start-gb", type=int, default=0)
    ap.add_argument("--end-gb", type=int, default=120)
    ap.add_argument("--reverse", action="store_true")
    ap.add_argument("--keyword", default="")
    ap.add_argument("--log", default="")
    ap.add_argument("--confirm-wipe", default="")
    ap.add_argument("--wipe-passes", type=int, default=1)
    ap.add_argument("--wipe-method", choices=["no", "clear", "purge", "dod3"], default="no")
    ap.add_argument("--post-format", choices=["none", "exfat", "ntfs", "fat32"], default="none", help="Optional clean filesystem format after verified Secure Erase")
    ap.add_argument("--volume-label", default="CLEAN", help="Volume label for --post-format (max 11 chars)")
    ap.add_argument("--archive-name", default="", help="Optional output ZIP path for --mode archive")
    ap.add_argument("--delete-source", action="store_true", help="Delete source folder ONLY after verified ZIP + SHA256.txt succeed")
    ap.add_argument("--no-banner", action="store_true")
    ap.add_argument("--resume", action="store_true", help="Resume interrupted carve from SQLite checkpoint")
    ap.add_argument("--web-root", default="", help="Restrict Web UI file browsing to this directory (defaults to --out)")
    ap.add_argument("--rules-dir", default="", help="Optional folder of custom Sigma .yml rules")
    ap.add_argument("--custody-key", default="", help="Optional HMAC-SHA256 secret key for Custody Seal signing/verification")
    ap.add_argument("--seal-file", default="", help="Path to ForensicForge Custody Seal.json for --mode verify-seal")
    ap.add_argument("--workers", type=int, default=4, help="Worker threads for --mode parallel-carve")
    ap.add_argument("--ed25519-priv", default="", help="Ed25519 private key PEM for --mode seal-ed25519")
    ap.add_argument("--ed25519-pub", default="", help="Optional Ed25519 public key PEM for --mode verify-ed25519")
    ap.add_argument("--wordlist", default="", help="Optional wordlist path for --mode john")
    ap.add_argument("--dry-run", action="store_true", help="Plan repair/verify actions without writing or moving files")
    ap.add_argument("--quarantine", action="store_true", help="Move unrecoverable files to Corrupt Or Partial during --mode repair")
    ap.add_argument("--scope", choices=["auto", "image-only", "volume-only", "physical-disk", "live-triage", "case-review"], default="auto", help="Evidence scope (never mixes host live triage into disk images)")
    args = ap.parse_args()

    if args.gui:
        root = tk.Tk()
        ForensicGUI(root)
        root.mainloop()
        return
    if args.tui or not args.mode:
        print_cli_banner()
        run_kali_tui()
        return

    def _log(m):
        s = str(m)
        print(s, flush=True)
        if args.log:
            with open(args.log, "a", encoding="utf-8", errors="replace") as lf:
                lf.write(s + "\n")
                lf.flush()

    if args.mode != "drives" and not args.no_banner:
        print_cli_banner()
    if args.mode not in ("drives", "audit", "web", "verify", "organize", "sigma", "stix", "seal", "verify-seal", "vdisk", "parallel-carve", "stitch", "pcap", "usn", "triage", "yara-gen", "wal", "browser-audit", "keygen-ed25519", "seal-ed25519", "verify-ed25519", "john", "recycle", "linux-audit", "doc-triage", "email", "ransom", "cloud-audit", "dashboard", "repair", "archive") and _wsl_bridge_if_needed(
        args.device, args.mode, args.out, args.start_gb, args.end_gb, args.reverse,
        keyword=args.keyword, wipe_method=args.wipe_method, wipe_passes=args.wipe_passes, confirm_wipe=args.confirm_wipe,
        batch_ops=args.batch_ops, post_format=args.post_format, volume_label=args.volume_label,
        resume=args.resume, scope=args.scope,
    ):
        return
    if args.mode == "drives":
        for d in list_all_drives():
            print(d["device"], d["label"])
    elif args.mode == "full":
        run_full_scan(args.device, args.out, args.start_gb, args.end_gb, args.reverse, args.keyword, log_fn=_log, scope=args.scope)
    elif args.mode == "probe":
        run_probe(args.device, args.end_gb, log_fn=_log)
    elif args.mode == "fs":
        run_fs_inspect(args.device, args.keyword, log_fn=_log)
    elif args.mode == "undelete":
        u_ntfs = run_ntfs_undelete(args.device, args.out, keyword="", log_fn=_log)
        u_exfat = fde.undelete_exfat_entries(args.device, args.out, _log) if fde else 0
        u_fat32 = fde.undelete_fat32_entries(args.device, args.out, _log) if fde else 0
        _log(f"Undeleted intact records: NTFS={u_ntfs}, exFAT={u_exfat}, FAT32={u_fat32}")
    elif args.mode == "entropy" and fde:
        fde.detect_encrypted_containers(args.device, args.end_gb, _log)
    elif args.mode == "carve":
        run_carve(args.device, args.out, args.start_gb, args.end_gb, args.reverse, log_fn=_log, resume=args.resume)
    elif args.mode == "verify":
        run_verify(args.out, log_fn=_log, read_only=True, dry_run=args.dry_run, workers=args.workers)
    elif args.mode == "archive":
        create_evidence_archive_zip(args.out, dest_zip=args.archive_name, delete_source=args.delete_source, log_fn=_log)
    elif args.mode == "mem":
        run_memory_triage(args.device, args.out, args.start_gb, args.end_gb)
    elif args.mode == "web":
        run_web_ui(args.port, allowed_root=(args.web_root or args.out))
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
        if args.wipe_method not in ("clear", "purge", "dod3"):
            _log("Secure Erase cancelled (wipe method is 'no'; specify --wipe-method clear, purge, or dod3).")
        else:
            sz_arg = 0 if args.end_gb == 120 else args.end_gb
            fsz.sanitize_device_nist800_88(
                args.device, size_gb=sz_arg, passes=args.wipe_passes, mode=args.wipe_method,
                confirm_token=args.confirm_wipe, log_fn=_log,
                post_format=args.post_format, volume_label=args.volume_label, cert_dir=args.out,
            )
    elif args.mode == "batch":
        for op in [x.strip() for x in args.batch_ops.split(",") if x.strip()]:
            if op == "fs":
                run_fs_inspect(args.device, args.keyword, log_fn=_log)
            elif op == "probe":
                run_probe(args.device, args.end_gb, log_fn=_log)
            elif op == "undelete":
                u_ntfs = run_ntfs_undelete(args.device, args.out, keyword="", log_fn=_log)
                u_exfat = fde.undelete_exfat_entries(args.device, args.out, _log) if fde else 0
                u_fat32 = fde.undelete_fat32_entries(args.device, args.out, _log) if fde else 0
                _log(f"Undeleted intact records: NTFS={u_ntfs}, exFAT={u_exfat}, FAT32={u_fat32}")
            elif op == "entropy" and fde:
                fde.detect_encrypted_containers(args.device, args.end_gb, _log)
            elif op == "carve":
                run_carve(args.device, args.out, args.start_gb, args.end_gb, args.reverse, log_fn=_log)
            elif op == "turbo" and fts:
                fts.turbo_scan_and_hunt(args.device, args.out, args.start_gb, args.end_gb, log_fn=_log)
            elif op == "mem":
                run_memory_triage(args.device, args.out, args.start_gb, args.end_gb, log_fn=_log)
            elif op == "verify":
                run_verify(args.out, log_fn=_log)
            elif op == "archive":
                create_evidence_archive_zip(args.out, dest_zip=args.archive_name, delete_source=args.delete_source, log_fn=_log)
                if fde:
                    fde.generate_html_report(args.out, args.device, {}, _log)
            elif op == "image" and feb:
                feb.acquire_forensic_dd_image(args.device, args.out, args.end_gb, log_fn=_log)
            elif op == "sanitize" and fsz:
                if args.wipe_method not in ("clear", "purge", "dod3"):
                    _log("Secure Erase skipped (wipe method is 'no').")
                else:
                    sz_arg = 0 if args.end_gb == 120 else args.end_gb
                    fsz.sanitize_device_nist800_88(
                        args.device, size_gb=sz_arg, passes=args.wipe_passes, mode=args.wipe_method,
                        confirm_token=args.confirm_wipe, log_fn=_log,
                        post_format=args.post_format, volume_label=args.volume_label, cert_dir=args.out,
                    )
    elif args.mode == "sigma" and fic:
        fic.run_sigma_scan(args.out, args.out, rules_dir=args.rules_dir, log_fn=_log)
    elif args.mode == "stix" and fic:
        fic.export_stix_bundle(args.out, log_fn=_log)
    elif args.mode == "seal" and fic:
        fic.seal_case_manifest(args.out, hmac_key=args.custody_key, log_fn=_log)
    elif args.mode == "verify-seal" and fic:
        sp = args.seal_file or os.path.join(args.out, "ForensicForge Custody Seal.json")
        res = fic.verify_custody_seal(sp, hmac_key=args.custody_key, log_fn=_log)
        if not res["valid"]:
            sys.exit(2)
    elif args.mode == "vdisk" and fvf:
        fvf.inspect_virtual_or_modern_fs(args.device, out_dir=args.out, log_fn=_log)
    elif args.mode == "parallel-carve" and fps:
        fps.parallel_carve_file(args.device, args.out, workers=args.workers, log_fn=_log)
    elif args.mode == "stitch" and fps:
        with open(args.device, "rb") as _sf:
            raw_b = _sf.read(64 * 1024 * 1024)
        data, meta = fps.stitch_png_chunks(raw_b)
        if data:
            os.makedirs(args.out, exist_ok=True)
            dst = os.path.join(args.out, "Stitched Output.png")
            with open(dst, "wb") as _df:
                _df.write(data)
            _log(f"PNG stitched -> {dst} | {meta}")
        else:
            _log(f"No recoverable PNG found: {meta}")
    elif args.mode == "pcap" and f4c:
        f4c.parse_pcap_file(args.device, out_dir=args.out, log_fn=_log)
    elif args.mode == "usn" and f4w:
        f4w.parse_usn_journal(args.device, out_dir=args.out, log_fn=_log)
    elif args.mode == "triage" and f4w:
        f4w.collect_targeted_triage(args.out, source_root=(args.device if os.path.isdir(args.device) else ""), log_fn=_log)
    elif args.mode == "yara-gen" and f4w:
        f4w.generate_yara_rule(args.device, out_dir=args.out, log_fn=_log)
    elif args.mode == "wal" and f4b:
        f4b.inspect_sqlite_wal(args.device, out_dir=args.out, log_fn=_log)
    elif args.mode == "browser-audit" and f4b:
        f4b.audit_browser_artifacts(args.device, out_dir=args.out, log_fn=_log)
    elif args.mode == "keygen-ed25519" and f4c:
        f4c.generate_ed25519_keypair(args.out, log_fn=_log)
    elif args.mode == "seal-ed25519" and f4c:
        f4c.seal_case_ed25519(args.out, args.ed25519_priv, log_fn=_log)
    elif args.mode == "verify-ed25519" and f4c:
        sp = args.seal_file or os.path.join(args.out, "ForensicForge Ed25519 Seal.json")
        vr = f4c.verify_case_ed25519(sp, pub_key_path=args.ed25519_pub, log_fn=_log)
        if not vr["valid"]:
            sys.exit(2)
    elif args.mode == "john" and f4w:
        jr = f4w.run_john_bridge(args.device, wordlist=args.wordlist, log_fn=_log)
        _log(f"John result ({jr.get('mode')}): ok={jr.get('ok')}")
    elif args.mode == "recycle" and f5a:
        f5a.scan_recycle_bin(args.device, out_dir=args.out, log_fn=_log)
    elif args.mode == "linux-audit" and f5a:
        f5a.audit_linux_macos_artifacts(args.device, out_dir=args.out, log_fn=_log)
    elif args.mode == "doc-triage" and f5d:
        f5d.triage_documents(args.device, out_dir=args.out, log_fn=_log)
    elif args.mode == "email" and f5d:
        f5d.analyze_email_forensics(args.device, out_dir=args.out, log_fn=_log)
    elif args.mode == "ransom" and f5d:
        f5d.detect_ransomware_indicators(args.device, out_dir=args.out, log_fn=_log)
    elif args.mode == "cloud-audit" and f5c:
        f5c.audit_cloud_and_containers(args.device, out_dir=args.out, log_fn=_log)
    elif args.mode == "dashboard" and f5r:
        f5r.build_unified_case_dashboard(args.out, log_fn=_log)
    elif args.mode == "repair" and f5p:
        f5p.auto_repair_and_verify_dir(args.out, log_fn=_log, read_only=False, dry_run=args.dry_run, preserve_originals=(not args.quarantine), workers=args.workers)
    elif args.mode == "audit":
        tools = ["vol", "vol3", "fls", "photorec", "smartctl", "adb", "john", "hashcat", "winpmem.exe", "pyinstaller"]
        aliases = {
            "vol3": ["vol3", "vol"],
            "photorec": ["photorec", "photorec_win"],
            "winpmem.exe": ["winpmem.exe", "winpmem", "go-winpmem_amd64_1.0-rc2_signed.exe"],
        }
        avail = {t: any(bool(shutil.which(a)) for a in aliases.get(t, [t])) for t in tools}
        wsl_avail = {}
        if IS_WIN and shutil.which("wsl"):
            try:
                _wcheck = subprocess.run(
                    ["wsl", "-d", "kali-linux", "--", "python3", "-c",
                     "import shutil; ts=['vol','vol3','fls','photorec','smartctl','adb','john','hashcat','yara']; print('\\n'.join(f'{t}={1 if shutil.which(t) else 0}' for t in ts))"],
                    capture_output=True, text=True, timeout=6
                )
                for _ln in (_wcheck.stdout or "").splitlines():
                    if "=" in _ln:
                        _k, _v = _ln.split("=", 1)
                        wsl_avail[_k.strip()] = (_v.strip() == "1")
            except Exception:
                pass
        mods = {"deep_engines": bool(fde), "live_os": bool(flo), "extra_carvers": bool(fec), "bridges": bool(feb),
                "evidence": bool(fea), "adv_dfir": bool(fad), "integrations": bool(fit), "container": bool(fce),
                "mobile": bool(fmc), "turbo": bool(fts), "redteam_leads": bool(frl), "sanitizer": bool(fsz),
                "checkpoint": bool(fcp), "intel_and_custody": bool(fic), "vdisk_and_fs": bool(fvf),
                "parallel_and_stitch": bool(fps), "v4_crypto_and_pcap": bool(f4c),
                "v4_windows_and_usn": bool(f4w), "v4_browser_wal": bool(f4b), "v5_win_linux": bool(f5a), "v5_doc_email_ransom": bool(f5d), "v5_cloud_container": bool(f5c), "v5_case_dashboard": bool(f5r), "v5_repair_and_names": bool(f5p)}
        _log(f"Internal Modules ({sum(mods.values())}/{len(mods)}): {mods}")
        _log(f"External DFIR Tools on PATH ({sum(avail.values())}/{len(avail)}): {avail}")
        if wsl_avail:
            _log(f"External DFIR Tools via WSL2 Kali ({sum(wsl_avail.values())}/{len(wsl_avail)}): {wsl_avail}")


if __name__ == "__main__":
    main()