---
name: Bug report
about: Report a reproducible bug, parser issue, or crash in ForensicForge
title: "[BUG] "
labels: bug
---

Use a disposable example. Keep evidence, serial numbers, usernames, case paths, tokens and private logs out of this issue. For confidential reports, see the [security policy](https://github.com/pratik-khairnar-sec/ForensicForge/security/policy).

## What happened

Describe what you expected and the result you observed. For missing files, give the expected and observed counts.

## Environment

- Release or commit, OS and Python version
- Interface and mode
- Optional packages involved

## Smallest example

1. Describe how to create a synthetic input, including size and any known file offsets.
2. List the operations in order. Mention cancellations, read errors and restarts.
3. Give the result from a fresh output folder and compare it with the affected run.

## Evidence checks

Include only the relevant items from the synthetic example.

- Imaging — requested bytes, acquired bytes, source coverage and read-back status
- Recovery — offset, file type, input and output hashes
- Resume — job status and failed range count before and after the retry
- Export — number of archived and skipped files and whether the manifest matches
