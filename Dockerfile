FROM python:3.12-slim

LABEL org.opencontainers.image.source="https://github.com/pratik-khairnar-sec/ForensicForge"
LABEL org.opencontainers.image.description="Single-File Digital Forensics, Memory Triage & Raw Data Recovery Suite (136 Signatures | 12 Engines)"
LABEL org.opencontainers.image.licenses="MIT"

RUN apt-get update && apt-get install -y --no-install-recommends \
    sleuthkit smartmontools testdisk util-linux \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/forensicforge
COPY ForensicForge.py /opt/forensicforge/ForensicForge.py

ENTRYPOINT ["python3", "/opt/forensicforge/ForensicForge.py"]
CMD ["--mode", "audit"]
