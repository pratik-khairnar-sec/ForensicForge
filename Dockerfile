FROM python:3.12-slim

LABEL org.opencontainers.image.source="https://github.com/pratik-khairnar-sec/ForensicForge"
LABEL org.opencontainers.image.version="5.1.5"
LABEL org.opencontainers.image.description="Single-File Digital Forensics, Inline Auto-Repair, NIST SP 800-88 Rev. 1 Secure Erase & Raw Data Recovery Suite (24 Engines | 136 Signatures)"
LABEL org.opencontainers.image.licenses="MIT"

RUN apt-get update && apt-get install -y --no-install-recommends \
    sleuthkit smartmontools testdisk util-linux dosfstools exfatprogs ntfs-3g \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/forensicforge
COPY ForensicForge.py /opt/forensicforge/ForensicForge.py

ENTRYPOINT ["python3", "/opt/forensicforge/ForensicForge.py"]
CMD ["--mode", "audit"]
