# Security policy

## Supported versions

| Release line | Support |
| --- | --- |
| 5.1.x | Active |
| 5.0.x and earlier | End of life. See the [latest release](https://github.com/pratik-khairnar-sec/ForensicForge/releases/latest). |

## Report a security concern privately

Use **Security → Report a vulnerability** on the [repository security page](https://github.com/pratik-khairnar-sec/ForensicForge/security) when available. Otherwise contact the maintainer, [Pratik Sanjay Khairnar](https://github.com/pratik-khairnar-sec), through a private channel.

Include the version or commit, interface, operating system, expected result and observed impact. Use a minimal synthetic example. Keep sensitive details out of public issues, commit messages and screenshots. Never send original evidence, private keys, authentication material or unredacted case reports.

For ordinary recovery and documentation bugs, follow the [contribution guide](CONTRIBUTING.md).

## Handling evidence

- **Separate the source and the case.** Examine a verified copy and use fresh output storage for each acquisition. Record the source size, digest, run settings and any errors.
- **Choose the scope deliberately.** For disk images, use [image-only scope](docs/RECOVERY.md#choose-the-input) on the direct `full` command. In v5.1.6, the three tested host collectors require `live-triage`. Keep host collection in a separate case.
- **Preserve original bytes.** Directory verification writes a report by default. Directory repair normally keeps the files it examines. Inline recovery may transform candidates before saving. Keep the source image and [check the recorded offsets and hashes](docs/RECOVERY.md#trace-a-file-to-its-source).
- **Preserve interrupted runs.** If a read fault precedes cancellation, retain the checkpoint and compare a fresh scan with the resumed results. See the [recovery checks for older checkpoints](docs/VALIDATION.md#read-error-followed-by-cancellation).
- **Review actions that change files.** Quarantine can move originals. Organizing a case can rename files and remove duplicates. Archive cleanup can delete a source directory. Leave cleanup disabled and verify exported contents independently.
- **Treat output as sensitive.** Paths, timestamps, identifiers and recovered contents can identify people or systems. Redaction in one report does not extend to the whole case. Use synthetic data when sharing examples.
- **Keep the local interface private.** The web interface binds to `127.0.0.1` on port 8787 by default and uses a per-launch token. Choose a dedicated working directory with `--web-root`. Keep the URL, token and local session private.

## Media sanitization is destructive

Never use **Secure Erase & Format** on evidence or on storage containing your only copy. The application offers separate confirmation and system-drive checks. Verify the intended target independently.

The v5.1.6 interface references NIST SP 800-88 Rev. 1. [NIST SP 800-88 Rev. 2](https://csrc.nist.gov/pubs/sp/800/88/r2/final) superseded that publication in September 2025. Treat the application's method names as software labels. Its JSON certificate records a run and sampled read-back results. Sampling alone cannot establish the state of every physical cell or certify compliance with an organization's sanitization policy.
