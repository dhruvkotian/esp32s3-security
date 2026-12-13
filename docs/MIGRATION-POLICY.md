# Migration policy

This document records how `esp32s3-security` was created from
`dhruvkotian/esp32s3-llm-runtime` and what rules apply to the imported content.
It is the policy that `MIGRATION-MAP.md` implements.

## Source freeze

| Item | Value |
| --- | --- |
| Restricted repository | `dhruvkotian/esp32s3-llm-runtime` |
| Restricted branch | `m4-i3-provisioning` |
| Restricted tip | `77b997e31e61616d8d4e509c5dee037592903948` |
| Public branch | `m4-i3-public-snapshot`, retired 2026-12-13 |
| Public migration source | `9395961150a1a5996fcfedbb32d883e7a90401fb` |
| Public origin tip at freeze | `b41d50505a9c0d791236152df6728319ef050666` |
| Origin default branch | `master` at `3a96a2d1a49774509648b3aef7d2f2f848831b85` at freeze; split to M1 to M3 at `5ddb9336cdbbd22c9d83a06f350c762a5c8e3fc0` |
| Design tag | `m4-design-baseline-v1`, object `d90036b`, commit `d98aaa5` |

The restricted branch is preserved with its historical hashes. It is not
pushed and it is not an ancestor of either public ref. The public M4 branches
were retired from the runtime remote after the import; their content is
preserved here and `MIGRATION-MAP.md` records the retirement.

## Import rule

The import is an explicit path allowlist, never a prefix glob. The canonical
list is the Phase 0 `import-allowlist.txt`. It contains 320 paths:

| Top level | Paths |
| --- | ---: |
| `test_apps/` | 77 |
| `logs/` | 63 |
| `host/` | 61 |
| `components/` | 49 |
| `docs/` | 29 |
| `tools/` | 28 |
| `examples/` | 11 |
| `.github/` | 1 |
| `.gitignore` | 1 |

The documentation set is a separate explicit allowlist of 29 files. It excludes
the Phase 1 plan, the key ceremony record, the errata, the backup waiver, the
Decision 3B delta and the Phase 1 authorisation.

313 of the 320 paths were already public on the public origin snapshot. Seven
were present only in the local public head before the migration. Those seven
keep their exact source blob hashes in `MIGRATION-MAP.md` and are marked as
local-branch-only, not published on GitHub.

The new repository receives a clean squashed initial import. The restricted
50-plus-commit history is not imported. `MIGRATION-MAP.md` carries the
provenance instead.

## Ownership split

Runtime retains M1 to M3: the inference engine, kernels, KV cache, MoE, model
loading, benchmarks, Arduino metadata and the runtime APIs. Runtime also owns
package authentication, model package verification, secure loader execution
and model integrity. The canonical provider header lives in this repository at
`include/esp32s3_security_provider.h`, because the header is the M4 integration
boundary. The runtime tree does not carry a copy.

Security owns M4 onward: trust, cryptographic identity, provisioning, hardware
security, OTA security and lifecycle, plus H1 to H7 as M4 work packages.

Partition responsibility is explicit. The runtime owns the example and
application-compatible partition layouts. The security repository owns the
authoritative provisioning, Candidate A and production OTA layouts. The runtime
must not read a security partition table at build time.

`test_apps/m4_power_bench/` is security owned because it validates interrupted
authenticated provisioning-state writes under H2.

## Gate 2 split

The runtime owns HQ-2.4 and the secure loader. The security repository owns
HQ-2.1, HQ-2.2, HQ-2.3, HQ-2.5, HQ-2.6 and HQ-2.7. Each repository has its own
runner, record and CI entry point. The runtime entry points are
`host/check_secure_loader_evidence.sh` and `tools/secure_loader_runner.py`.
No runner calls the other repository by relative path.

The combined seven-test Gate 2 record is excluded. It is regenerated as one
runtime record and one security record. Neither new record claims to be the old
combined record.

## Cross-repository references

Imported documents cite M1 to M3 material by repository and path, not by a
relative link, because the target lives in
`dhruvkotian/esp32s3-llm-runtime`. This applies to
`docs/SECURITY-THREAT-MODEL.md`, `docs/MODEL-PACKAGE-FORMAT.md`,
`docs/CONFIDENTIAL-LOADER.md`, `docs/ENCRYPTED-MOE.md` and
`docs/PERFORMANCE-ATTRIBUTION.md`.

Revision 1 of `docs/M4-PROVISIONING.md` is byte-pinned by
`host/check_m4_docs.sh`. It is reproduced without edits, so its reference list
still names those five runtime documents as relative links. They resolve in the
runtime repository. The pin keeps the frozen design record from drifting; the
link form is a known split artifact recorded here rather than patched into a
pinned document.

`tools/check_doc_links.py` enforces this rule. It allows exactly those five
pinned pairs and fails if an allowlist entry no longer matches a link.

## Exclusions

135 rows are excluded: 126 restricted and 9 generated. The excluded set covers:

- key ceremony documents and the key ceremony script
- errata
- Phase 1 signed authorisations and PGP signatures
- Backup A and ciphertext
- custody and passphrase details
- raw ceremony logs
- raw eFuse and full-flash captures
- board metadata that carries an unredacted MAC
- unredacted provisioning transcripts
- private keys
- the combined Gate 2 logs and aggregate record

39 excluded rows were already public on the origin tip. They are recorded with
`public_prior_publication=true` and named in the Phase 0 exclusion list. They
include the test key custody record, the key ceremony script, the Board A backup
script, raw eFuse and flash captures under MAC named directories, the board
inventory and the combined Gate 2 run.

## Redaction

Redaction is applied in the imported files, not in the source repositories. The
rules replace:

- the two board MAC addresses in colon, hyphen, compact and uppercase forms
- the two USB serial numbers
- the vendor OUIs when they appear as fragments
- build host paths
- campaign scratch paths
- the Board A backup directory and backup script name
- the operator name in machine readable records

Synthetic replacements are `02:00:00:00:00:0a` and `02:00:00:00:00:0b` for the
two boards, and `<usb-serial-a>` and `<usb-serial-b>` for the serial numbers.
The only MAC patterned strings left are documented placeholders and already
synthetic values.

Redaction reduces future exposure. It does not erase previous publication and
does not revoke information already copied. See the exposure note below.

## DS test material

The restricted tree carried a fixed RSA-3072 test key in
`host/m4_ds_params_vector.h` and the fixed `logs/.../ds-params/` fixtures,
including a published test HMAC key. Those five files are excluded. They are
not imported as fixtures, generated records or any other recoverable artifact.

Every run now generates its own RSA-3072 key and random AES-256 key. The
generator writes only under `build/`, records public digests only, and scrubs
the private exponent on a best-effort basis. `host/check_m4_ds_params.sh` runs
the generator twice and proves the moduli differ.
`tests/no_legacy_ds_material.sh` fails on the old file names, on any file whose
digest matches an old artifact, and on the old fixed key byte patterns.

The public test suite does not silently fall back to the old key. A run that
cannot generate fresh material fails.

## Synthetic fixtures

Several gates needed operational records that this migration excludes. They now
read clearly synthetic fixtures instead:

- `logs/m4/gate3-readiness/test-keys/custody.json` is a synthetic custody
  record with placeholder hashes and no key bytes.
- `logs/m4/gate3-readiness/boards/inventory.json` and the per-board snapshot
  files are synthetic, with synthetic identifiers.
- `logs/m4/gate3-readiness/history.json` is a synthetic history fixture used
  only when the repository has no real Git history for the frozen tag checks.

These fixtures exercise validation logic. They do not establish that an
ESP32-S3 enforces the corresponding hardware protection. Synthetic validation
evidence and hardware evidence are kept separate everywhere they appear.

## Exposure note

The public origin tip already contains unredacted board MAC addresses, USB
serial numbers, a test-only custody record, the key ceremony script, raw eFuse
and flash captures, a board inventory and serial transcripts. The restricted
branch was never on the public origin, and the remote branch is absent, but
deleting a branch does not erase objects and a found credential is treated as
exposed.

Redaction and exclusion reduce future exposure. They do not remediate the past.
The old test keys are treated as exposed and are not reused. Any future
credential found in the restricted branch is treated as exposed. The historical
exposure is not described as fixed by omitting files from this repository.

## Provenance caveat

Both source worktrees share one Git object database. The public snapshot is not
an independent clone. `MIGRATION-MAP.md` records the commit and blob hashes so
the import can be audited without that object database.

## What this policy does not authorise

Phase 1 approval does not authorise a public push, old-branch retirement,
rewriting either source tree or any destructive hardware operation. eFuse
burns, Secure Boot enrolment and other irreversible operations never run
automatically on push or pull request.
