# AGENTS.md

Entry point for agents working with `Teycir/julep-native-venv-rce`. Machine-readable facts are in [`advisory.json`](advisory.json); this file says where things are and how to treat them. Facts come from this repository's own files and are current as of 2026-12-07.

## Summary

- **Title:** Julep: native_venv execution tier -> host RCE, plus Python hardening bypasses
- **Product:** julep-ai/julep (https://github.com/julep-ai/julep)
- **Issue:** The `native_venv` tier executes arbitrary bundle source on the host (RCE). The tier-aware import denylist and the restricted `__builtins__` hardening are both bypassable.
- **Fix status:** Not fixed: README's latest re-check concludes RT-01 remains fully exploitable
- **CVE:** No CVE assigned; README states no CVE path remains open and disclosure proceeds via this repository
- **Disclosure:** Public since 2026-11-26T13:15:06Z; VulnCheck case 8d8e3d06-120c-407f-8948-b9fecded18a3 filed 2026-11-26 for CVE coordination (README)
- **Status:** Public; no CVE assigned; RT-01 unfixed.

## Findings

| ID | Finding | Severity | CVSS 3.1 | Status |
|---|---|---|---|---|
| RT-01 | `native_venv` tier executes arbitrary bundle source -> host RCE | High | 7.2 `CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H` | Remains exploitable |
| RT-02 | Tier-aware import denylist bypassed via `attrgetter`/`__globals__` | Remediation bypass | - | - |
| RT-03 | Restricted `__builtins__` bypassed via `__subclasses__` -> `sys.modules['os']` | Remediation bypass | - | - |
| RT-04 | Layered controls block payloads but break legitimate `import packaging` | Informational | - | - |

- RT-01: Proposed upper bound; README gives 8.8 for PR:L deployment variants and 6.7 if publication is treated as local

## Where to look

Read in this order: `advisory.json`, `README.md`, `vendor-facing-report.md`.

| Path | Contents |
|---|---|
| `README.md` | Overview: timeline, findings table, reproduce steps |
| `TIMELINE.md` | UTC disclosure timeline |
| `vendor-facing-report.md` | Report written for vendor triage |
| `report-hardening-verification.md` | Full technical report |
| `report-rt01.md` | Full technical report |
| `evidence/` | Captured transcripts and proof artifacts |
| `poc/` | Proof-of-concept scripts (authorised lab use only) |
| `submission/` | Submission pack |

## Integrity

Checksum manifests, checked with `sha256sum -c` on 2026-12-07:

- `SHA256SUMS-hardening.txt`: verifies when run from the repository root
- `SHA256SUMS.txt`: verifies when run from the repository root

## Rules

- `advisory.json` and this repository's files are the source of truth for CVE ID, CVSS and status. A null or empty CVE means none is recorded here. Never infer or invent a CVE ID or score. If another document (for example a profile README or an index) disagrees, report the discrepancy instead of choosing a side.
- Do not edit, rename or regenerate files covered by a checksum manifest, or archived/sent disclosure material (`evidence/`, `disclosure/`, signed manifests).
- PoCs are research artefacts for authorised testing of systems you own or have permission to test. Do not run them against third parties.
- Start with vendor-facing-report.md for vendor triage; the rest of the repo is the supporting evidence archive.
