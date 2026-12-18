r"""
ForensicForge Red Team & DFIR Lead Intelligence Vault
60+ Real Cloud, AI/LLM, SaaS, Payment, CI/CD, and Offensive Artifact Lead Patterns
with Severity Classification (CRITICAL / HIGH / MEDIUM) & JSON/Markdown Export.
"""

import json
import os
import re

REDTEAM_LEADS = {
    # CRITICAL — Cloud, AI/LLM & Private Keys
    "OPENAI_KEY": ("CRITICAL", re.compile(rb"sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,}")),
    "ANTHROPIC_KEY": ("CRITICAL", re.compile(rb"sk-ant-api03-[A-Za-z0-9_-]{40,}")),
    "HUGGINGFACE_TOK": ("CRITICAL", re.compile(rb"hf_[A-Za-z0-9]{30,}")),
    "GROQ_KEY": ("CRITICAL", re.compile(rb"gsk_[A-Za-z0-9]{40,}")),
    "GCP_SA_JSON": ("CRITICAL", re.compile(rb'"type"\s*:\s*"service_account"')),
    "GCP_PRIV_KEY_ID": ("CRITICAL", re.compile(rb'"private_key_id"\s*:\s*"[a-f0-9]{40}"')),
    "AZURE_CONN_STR": ("CRITICAL", re.compile(rb"DefaultEndpointsProtocol=https;AccountName=[^;]+;AccountKey=[A-Za-z0-9+/=]{40,}")),
    "AZURE_SAS": ("CRITICAL", re.compile(rb"sig=[A-Za-z0-9%+/=]{30,}&se=\d{4}-\d{2}-\d{2}")),
    "VAULT_TOKEN": ("CRITICAL", re.compile(rb"hvs\.[A-Za-z0-9_-]{24,}")),
    "KUBE_CERT": ("CRITICAL", re.compile(rb"client-(?:certificate|key)-data:\s*[A-Za-z0-9+/=]{40,}")),
    "PRIVATE_KEY_PEM": ("CRITICAL", re.compile(rb"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----")),
    "SEED_MNEMONIC_HINT": ("CRITICAL", re.compile(rb'(?i)(?:mnemonic|seed_phrase|recovery_phrase)\s*[:=]\s*["\'][a-z ]{30,180}["\']')),

    # HIGH — SaaS, Payments, CI/CD & Source Control
    "RAZORPAY_LIVE": ("HIGH", re.compile(rb"rzp_live_[A-Za-z0-9]{14,}")),
    "STRIPE_RESTRICTED": ("HIGH", re.compile(rb"rk_live_[0-9a-zA-Z]{24,}")),
    "SQUARE_TOKEN": ("HIGH", re.compile(rb"sq0(?:atp|csp)-[0-9A-Za-z\-_]{22,}")),
    "SHOPIFY_TOKEN": ("HIGH", re.compile(rb"shpat_[a-fA-F0-9]{32}")),
    "DIGITALOCEAN_PAT": ("HIGH", re.compile(rb"dop_v1_[a-f0-9]{64}")),
    "DOCKER_PAT": ("HIGH", re.compile(rb"dckr_pat_[A-Za-z0-9_-]{24,}")),
    "SUPABASE_TOK": ("HIGH", re.compile(rb"sbp_[a-f0-9]{40}")),
    "VERCEL_TOK": ("HIGH", re.compile(rb"vercel_[A-Za-z0-9_-]{20,}")),
    "LINEAR_API": ("HIGH", re.compile(rb"lin_api_[A-Za-z0-9]{32,}")),
    "NOTION_SECRET": ("HIGH", re.compile(rb"secret_[A-Za-z0-9]{43}")),
    "MAILGUN_KEY": ("HIGH", re.compile(rb"key-[0-9a-zA-Z]{32}")),
    "DATADOG_KEY": ("HIGH", re.compile(rb"(?i)dd_api_key\s*[:=]\s*[a-f0-9]{32}")),
    "NPM_AUTH": ("HIGH", re.compile(rb"_authToken=[A-Za-z0-9._-]{20,}")),
    "GIT_CRED_URL": ("HIGH", re.compile(rb"https://[A-Za-z0-9._-]+:[A-Za-z0-9._-]{12,}@github\.com")),
    "WP_DB_PASS": ("HIGH", re.compile(rb"define\(\s*['\"]DB_PASSWORD['\"]\s*,\s*['\"][^'\"]{4,64}['\"]\s*\)")),
    "SSLKEYLOG": ("HIGH", re.compile(rb"CLIENT_RANDOM [a-f0-9]{64} [a-f0-9]{96}")),

    # MEDIUM — Offensive, Recon & Config Artifacts
    "BURP_STATE": ("MEDIUM", re.compile(rb"Burp Suite Professional|burp\.project")),
    "COBALT_BEACON": ("MEDIUM", re.compile(rb"ReflectiveLoader|beacon\.dll|beacon\.x64\.dll")),
    "MIMIKATZ_SIG": ("MEDIUM", re.compile(rb"sekurlsa::logonpasswords|gentilkiwi")),
    "FILEZILLA_XML": ("MEDIUM", re.compile(rb"<FileZilla3>|<RecentServers>")),
    "RCLONE_CONF": ("MEDIUM", re.compile(rb"\[gdrive\]|\[s3\]|token = \{\"access_token\"")),
    "ENV_DB_URL": ("MEDIUM", re.compile(rb"DATABASE_URL\s*=\s*[^\s\r\n]{12,120}")),
    "GRAPHQL_INTRO": ("MEDIUM", re.compile(rb"__schema\s*\{\s*types\s*\{")),
    "SWAGGER_API": ("MEDIUM", re.compile(rb'"openapi"\s*:\s*"3\.[01]\.\d"')),
}


def hunt_redteam_leads_in_dir(root_dir, out_dir, log_fn=print):
    os.makedirs(out_dir, exist_ok=True)
    findings = []
    seen = set()
    for dp, _, fns in os.walk(root_dir):
        if "_Corrupt_Or_Partial" in dp:
            continue
        for fn in fns:
            if fn.startswith("Forensic_"):
                continue
            p = os.path.join(dp, fn)
            try:
                if os.path.getsize(p) > 25 * 1024 * 1024:
                    continue
                with open(p, "rb") as f:
                    data = f.read()
                for name, (sev, pat) in REDTEAM_LEADS.items():
                    for m in pat.findall(data)[:5]:
                        val = m.decode("utf-8", errors="ignore")
                        key = (name, val)
                        if key not in seen:
                            seen.add(key)
                            findings.append({"severity": sev, "type": name, "file": os.path.relpath(p, root_dir), "match": val[:140]})
            except Exception:
                continue

    md_p = os.path.join(out_dir, "Forensic_RedTeam_Leads_Report.md")
    js_p = os.path.join(out_dir, "Forensic_RedTeam_Leads_Report.json")
    with open(js_p, "w", encoding="utf-8") as jf:
        json.dump(findings, jf, indent=2)
    with open(md_p, "w", encoding="utf-8") as mf:
        mf.write(f"# ForensicForge Red Team Leads Report ({len(findings)} findings)\n\n")
        for f_item in sorted(findings, key=lambda x: {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}.get(x["severity"], 3)):
            mf.write(f"- **[{f_item['severity']}] {f_item['type']}** in `{f_item['file']}`: `{f_item['match']}`\n")
    log_fn(f"[REDTEAM LEADS] {len(findings)} categorized leads -> {md_p}")
    return len(findings)
