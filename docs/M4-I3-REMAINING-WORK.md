# M4-I3 remaining-work compaction

Status: **CONSOLIDATED PLAN. GATE 3 BLOCKED. AUTHORISES NO BURN, FLASH OR OTA.**

This note compacts the completed M4-I3 work and the remaining H3-A, H4, H5, H6
and H7 work into one place. It answers one open question first: the next phase
needs different hardware. Board A is frozen and cannot carry it.

For the Board A postmortem, the recovery assessment and a one-page status
summary, see [`M4-I3-STATUS-COMPACTION.md`](M4-I3-STATUS-COMPACTION.md).

## 1. Board decision

**Switch boards. Do not reuse Board A.**

Board A is a closed archive target after H3-B:

| Limit | Consequence |
|---|---|
| Secure Boot v2 enabled with the test digest enrolled | Only images signed by the destroyed key A boot |
| Test signing key A destroyed | No new bootloader or application can be produced for Board A |
| Secure Download Mode enabled | `espefuse.py summary`, `read_flash`, `read_mac` and the flasher stub are blocked |
| JTAG permanently disabled | No debug recovery |
| Flash encryption disabled | No confidentiality result and no encrypted-path coverage |
| `KEY2` holds the public KAT root | Not the production `D_ROOT`; H4.8 cannot use it |
| `KEY3` blank | H5 and H6 were never exercised |

Every remaining phase needs new firmware on the target. Board A cannot accept
new firmware, so it cannot run H4, H5, H6 or H7. It is kept as evidence, not as
a development board. See
`logs/m4/h3/2026-12-12-board-a/DISPOSITION.md`.

### Recommended target set

Use two new boards:

| Target | Role | Irreversible exposure |
|---|---|---|
| Board B | Reflashable qualification and development target | Burn a qualification `KEY2` root; no Secure Boot, no flash encryption, no `KEY3` |
| Board C | Destructive identity and protection target | `KEY3`, Secure Boot, flash encryption, terminal decommission |

Why two and not one:

1. The qualification matrix itself needs a second device. HQ-4.12 (wrong
   device or wrong key) and the H7 cross-device checks require a package or
   state copied from another board.
2. H4 development needs repeated reflashes. A board that has completed H5, H6
   and H7 is terminal and cannot be reflashed or debugged.
3. Board B keeps one target available for reproducing a failure while Board C
   is consumed by the destructive block.

If only one new board can be acquired, use Board B's role first and accept that
the board becomes terminal at H5. Sequence: H3-A repeat, H4 hardware, H5, H6,
H7. Do not start H5 before H4 has produced its evidence, because H5 consumes
the target that H4 still needs.

Either way, Board A is not a candidate.

### What Board A can still do

Board A is still useful, but only in read-only and host-side roles:

| Allowed | Why |
|---|---|
| Read-only `get_security_info` | It is the only remaining security read under Secure Download Mode |
| Repeated cold boots of the signed control | Safe resets; confirms the frozen image still boots |
| Serve as a negative fixture | Its real eFuse state is the regression input for the H6 protection validator, which must reject an incomplete protection state |
| Serve as a real baseline example | The committed frozen-state baseline is assembled from saved captures, not from a new flash |
| All host-side Class A work | H4/H5 software, H6 state models, H7 lifecycle models and gates need no board |

Not allowed or not useful:

- No new firmware, bootloader or OTA image: the signing key is destroyed.
- No H4, H5, H6 or H7 hardware result: the control app has no `D_UNWRAP`,
  `D_SIGN`, provisioning or model-loading code.
- No eFuse readback matrix or burn: Secure Download Mode blocks `espefuse` and
  the remaining protection state cannot be changed.
- No H3-A pre-boot repeat: `read_flash` is blocked, and post-boot observation
  alone is not the pre-boot evidence the case needs.
- No data-only otadata experiments on the last bootable image. They are
  technically possible because flash writes still work, but the pre-boot bytes
  cannot be read back and a mistake would cost the only signed image. The six
  cases already ran before the burn.

The committed Board A baseline is at
`logs/m4/target-baseline/2026-12-12-board-a/`. It records
`ROOT_KAT_PUBLIC`, consistent, and `completeness.complete: true`. That means the
capture is complete, not that the board is qualified for H4, H5, H6 or H7.

## 2. Completed work

| Area | State | Evidence |
|---|---|---|
| H1 entropy and HMAC | Host KAT and Board A silicon run | H1 probe gate, `logs/m4/` H1 record |
| H2 NVS persistence | Closed with limitation `H2_HARDWARE_PASS_WITH_POWER_CUT_ATTRIBUTION_LIMITATION` | Frozen `m4_state_port`, H2 qualification record |
| H3-A pre-boot OTA metadata | Six cases executed on Board A, data complete, unwitnessed | `logs/m4/h3/2026-12-12-board-a/h3a/` |
| H3-B Secure Boot v2 | Four-variant matrix, signature enforcement `PASS`, unwitnessed | `logs/m4/h3/2026-12-12-board-a/h3b/` |
| H4.1 to H4.7 | Host Class A complete | `host/check_m4_unwrap.sh`, 94 checks |
| H4 root profiles | Host enforcement complete; H4.8 remains Class B | `host/check_m4_target_baseline.sh` |
| H5.1 to H5.7 | Host Class A complete | `host/check_m4_ds_params.sh`, `host/check_m4_dsign.sh` |
| H5 end-to-end | Host Class A complete, 42 checks | `host/check_m4_ds_e2e.sh` |
| H6 | Design and structural checking only | `M4-SECURE-BOOT-FE-PLAN.md`, secure structural gate |
| H7 | Lifecycle host validation, 111 checks | `host/check_m4_h7_lifecycle.sh` |
| First-boot eFuse gate | Host comparison gate for four configurations | `host/check_m4_efuse_first_boot.sh` |
| Target baseline | Host tool and gate | `tools/m4_target_baseline.py`, `m4-target-security-baseline/v1` |

See [`M4-I3-HOST-GATES.md`](M4-I3-HOST-GATES.md) for the H4 acceptance rules,
the H5 end-to-end matrix, the H7 lifecycle invariant and the first-boot eFuse
checker.

H2 stays closed and frozen. It is not repeated without a specific new failure.

H3-A is not "unstarted". All six cases ran. The residual is an independent
repeat and witness on an OTA-capable target, because the Board A run is a
single-operator record. Treat it as a witness and reproducibility item, not a
new experiment.

H3-B is not H6. Board A exercised Secure Boot v2 signature enforcement with an
ephemeral key. It did not exercise flash encryption, the `KEY3` protection
state, the full eFuse readback matrix, or a production digest. H6 remains open.

## 3. Root profiles

H4 needs explicit root profiles so "production root" is never implied by a test
burn. Three profiles are allowed:

| Profile | Use | Rules |
|---|---|---|
| `ROOT_KAT_PUBLIC` | Host known-answer tests only | Public vector, never burned on a production path, never renamed to `d_root.bin` |
| `ROOT_QUAL_EPHEMERAL` | Board B and any qualification target | Generated for the campaign, burned once, public digest recorded, private material destroyed after the campaign |
| `ROOT_PROD` | Final production ceremony only | Approved ceremony, dual control, production HSM, never on a development board |

A Class A result against `ROOT_KAT_PUBLIC` never promotes a Class B claim.
H4.8 is only evaluable against `ROOT_PROD`. No production ceremony is in scope
for this plan.

The baseline assembler enforces the profiles mechanically. The hard acceptance
condition is that `ROOT_PROD` with the public KAT root identifier is always
rejected. A root identifier without a declared profile is rejected, a test
build cannot select `ROOT_PROD`, and `ROOT_PROD` requires a provisioning
observation that shows `production_active` with the same root block and digest.
The selected root is also bound to the observed HMAC block purpose. The
assembler asserts `K_state` and `K_wrap` are independently domain-separated and
the gate checks both C ports use the same domains and `D_ROOT` block.

## 4. H4 D_UNWRAP

Goal: close the device-root and model-key chain on silicon, then demonstrate
the production root's functional behaviour under a separate Class B campaign.

### Remaining work

| Item | Class | Work | Entry condition |
|---|---|---|---|
| H4.8a Root profile selection | A/B | Record which profile the target carries; refuse to run if the burned root and the declared profile disagree | Baseline capture; host enforcement complete |
| H4.8b Device integration | B | Run `m4_unwrap` on the target with the burned `KEY2` root, not the host mirror | Board B with `ROOT_QUAL_EPHEMERAL` |
| H4.8c `K_wrap` end-to-end | B | Derive `K_wrap` through the HMAC peripheral and compare with the pinned KAT and with `K_state` | H4.8b and HQ-3.9 |
| H4.8d AES-GCM record handling | B | Seal and open a record with the device-derived key; prove tag, padding and truncation rejection on target | H4.8c |
| H4.8e Package loading | B | Load an authenticated encrypted model package through `D_UNWRAP` into the runtime; no plaintext on SD | H4.8d and HQ-4.10 to HQ-4.13 |
| H4.8f Recovery | B | Reject missing, corrupted and unauthenticated records without releasing plaintext and without bricking the next boot | H4.8e |
| H4.8g Production root | B | Repeat the functional set against `ROOT_PROD` under the approved ceremony | Separate production authorisation |

Acceptance: HQ-3.6 and HQ-4.10 to HQ-4.13 pass on the declared root; every
failure path zeroises and releases no plaintext; the root profile is named in
the evidence.

## 5. H5 D_SIGN

Goal: complete the software sequence, then prove `esp_ds_sign()` uses the
provisioned hardware identity and produces the expected 384-byte signature.

### Software sequence

| Step | State | Next action |
|---|---|---|
| RSA-3072 parameter conversion | `PASS` | Keep the vector |
| Montgomery parameter KAT | `PASS` | Keep the vector |
| DS HMAC key and IV handling | `PASS` at storage level | Keep the layout asserts |
| Encrypted DS parameter record creation | `PASS` | Full 1604-byte record built from fresh key material on every run; no fixture or key is committed |
| `esp_ds_encrypt_params()` integration | `PASS` in the host harness | The pinned function with real AES reproduces the fresh record; the device adapter call remains HQ-3.10 |
| End-to-end temporary identity | `PASS` | 42 checks: IV uniqueness, repeated records, conversion refusals, invalid lengths, wrong key, modified records, zeroisation and signature consistency in `host/check_m4_ds_e2e.sh` |
| `esp_ds_sign()` integration | Not on hardware | Blocked on `KEY3`; keep the host stub and the structural ban |
| Independent OpenSSL verification | `PASS` for the host record | Re-run against the device-produced signature |
| Failure-path zeroisation | `PASS` | Keep the canaries |
| No software private-key fallback | `PASS` | Keep the structural ban |

### Hardware work

| Item | Class | Work | Entry condition |
|---|---|---|---|
| H5.8a `KEY3` provisioning order | B | Burn purpose 7, encrypt parameters, write `m4ds`, verify, then `dsign_pending` | Board C, verified provisioning firmware |
| H5.8b Read and write protection | B | `RD_DIS.BLOCK_KEY3 = 1`, `WR_DIS.BLOCK_KEY3 = 1`, `WR_DIS.KEY_PURPOSE_3 = 1` | H5.8a |
| H5.8c Hardware signature | B | `esp_ds_sign()` produces a 384-byte signature that OpenSSL verifies against the expected public key | H5.8b |
| H5.8d Power loss and partial burn | B | Run the 13.6 matrix; a partial `KEY3` is never shipped; resume or quarantine | H5.8c and the cut fixture |

Acceptance: HQ-3.10 and HQ-3.11 pass; no plaintext private key leaves the
device; the durable order is never reversed; `keys_ready` is written only
after every check.

## 6. H6 security protection closure

Goal: close the final eFuse protection state after identity provisioning and
prove the encrypted boot path.

H6 runs after H5 on Board C. It is the destructive Gate 3 block.

| # | Test | Expected |
|---|---|---|
| H6.1 | Correct read/write protection combinations | Every required field is protected; no over-burn |
| H6.2 | Incorrect `KEY3` protection | Provisioning refuses to continue and quarantines |
| H6.3 | Premature `WR_DIS.RD_DIS` | Rejected; the read-disable map is not frozen early |
| H6.4 | Unexpected eFuse state | Target is refused before any further burn |
| H6.5 | Repeated provisioning | A committed identity is never regenerated |
| H6.6 | Protection closure after identity creation | `RD_DIS` and `WR_DIS` match the HQ-3.8 matrix |
| H6.7 | Secure Boot digests and enable | Test active and standby digests burn, are write protected, `SECURE_BOOT_EN` sets |
| H6.8 | Flash and partition encryption | Encryption enables; `m4keys` and `m4ds` use the encrypted path; readback decrypts |
| H6.9 | Encrypted boot path | The signed and encrypted image boots; an unsigned or unencrypted image does not |

Acceptance: HQ-3.3, HQ-3.5 and HQ-3.8 pass; the full eFuse readback matrix
matches, including `KEY3` purpose 7 and all `KEY3` protection bits. Gate 3
cannot exit until HQ-3.1 to HQ-3.11 all pass.

The Class A preflight is `tools/m4_h6_protection.py`, gated by
`host/check_m4_h6_protection.sh` and documented in
[`M4-I3-H6-PROTECTION-MODEL.md`](M4-I3-H6-PROTECTION-MODEL.md). It validates a
sanitised eFuse observation against the pilot matrix and uses the frozen Board A
capture as the negative fixture. It is not an H6 result and does not change the
gate status.

### 6.1 First-boot eFuse gate

The first-boot side-effect manifest is now executable. `tools/m4_efuse_first_boot.py`
declares the exact delta for `first-secure-boot`, `station-key-provisioning`,
`key3-ds-provisioning` and `decommission`, and compares two sanitised
`espefuse.py summary --format json`
captures against it. A missing, null, unexpected or over-burned field is a hard
failure. The pilot first boot may change only `SPI_BOOT_CRYPT_CNT` 0 to 1 and the
two download-cache disables; every key block, purpose, digest, revoke bit,
`WR_DIS` bit, Secure Download Mode field and `SECURE_VERSION` must be unchanged.
See [`M4-I3-HOST-GATES.md`](M4-I3-HOST-GATES.md) section 4.

## 7. H7 lifecycle and decommissioning

Goal: prove rollback refusal, persistent lifecycle state and terminal
decommissioning. Develop the models in parallel with H4 and H5; run the
irreversible experiments after H6.

| # | Test | Expected | Earliest target |
|---|---|---|---|
| H7.1 | Firmware downgrade | Lower `secure_version` is refused; the bootloader logs it | Board B or C |
| H7.2 | Model downgrade | A model below `C(G)` is refused | Board B or C |
| H7.3 | Interrupted OTA | A cut before, during and after each write recovers; no identity regeneration | Board C after H6 |
| H7.4 | Generation advance | `G` advances 0 to 1 to 2 with `C(G)`, the model interval and the release key in step | Board C |
| H7.5 | Provisioning retirement | At `G >= 1` the SV0 image cannot unwrap, sign or provision | Board C |
| H7.6 | Exact-generation replica | The inactive exact-generation image boots and refuses protected operations; no SV rise | Board C |
| H7.7 | Corrupted or missing lifecycle state | The device uses `C`, refuses a low model and does not re-enable provisioning | Board B or C |
| H7.8 | Factory retirement | The production self-test passes and `production_active` is durable | Board C |
| H7.9 | `KEY5` decommission | Marker writes, `WR_DIS.BLOCK_KEY5` freezes, terminal advance reaches `G = 16`, secrets erase in order | Board C, final experiment |
| H7.10 | Decommission persistence and terminal enforcement | The terminal state survives reset and power cut; no key or model operation is possible | Board C |
| H7.11 | Lock constraints | `WR_DIS` bit 18 stays 0, bit 28 is 1 only after decommission, `RD_DIS` bit 37 stays 0, `BLK10` is zero | Board C |

H7.9 is the final hardware experiment. Do not run it early and do not use the
only reflashable board for it.

The host suite `host/check_m4_h7_lifecycle.sh` drives factory, qualification
isolation, production pending, production active, firmware rollback, model
rollback, OTA interruption, state corruption, factory retirement, decommission
and post-decommission through the real pure modules. It asserts that no power
loss, failed write, missing identity or corrupted record can present itself as
`production_active`. It remains Class A evidence for H7.1 to H7.11, not a board
result.

## 8. H3-A residual

All six cases ran on Board A. The remaining work is a repeat on an OTA-capable
target with an independent witness, so the pack can move from `INCOMPLETE` to a
witnessed result.

| Item | Work |
|---|---|
| H3-A repeat | Stage the six cases on Board B, capture pre-boot bytes and the post-boot observer, compare with the host model |
| H3-A witness | Record an independent witness, the operator, the board tag and the restore hash |
| H3-A pack | Validate with `tools/m4_h3_evidence_check.py`; expect zero failures and no incomplete witness item |

H3-A does not need Secure Boot and must run before any burn that makes Board B
terminal.

## 9. Sequence and target allocation

| Order | Work | Target | Irreversible |
|---|---|---|---|
| 1 | Capture baseline, verify starting state | Board B | No |
| 2 | H3-A repeat and witness | Board B | No |
| 3 | H4 software and device integration with `ROOT_QUAL_EPHEMERAL` | Board B | `KEY2` burn |
| 4 | H4 cross-device rejection (needs a second device) | Board B and C | No |
| 5 | H5 software completion and host verification | None | No |
| 6 | Baseline capture and starting-state check | Board C | No |
| 7 | H5 `KEY3` provisioning and hardware signature | Board C | `KEY3` burn and protection |
| 8 | H6 protection closure and encrypted boot | Board C | Secure Boot and flash encryption |
| 9 | H7 lifecycle and terminal decommission | Board C | Terminal |
| 10 | H4.8g production-root campaign | Separate production target | Production ceremony |

H7.1, H7.2 and H7.7 can start on Board B in parallel with H4. H7.9 and H7.10
wait for H6 and for Board C.

## 10. Entry criteria for any target

Do not flash, burn or provision a candidate until:

1. A complete `m4-target-security-baseline/v1` exists with
   `completeness.complete` true.
2. The declared root profile matches the burned state.
3. A verified full-flash backup exists and its read-back hash matches.
4. The authorisation names the exact irreversible steps, not a class of steps.
5. An independent witness is present for every irreversible step.
6. The board tag, operator, command and artifact hashes are recorded before
   the step runs.

## 11. What this plan does not authorise

- No production key ceremony.
- No `ROOT_PROD` burn.
- No `KEY3`, `KEY5`, Secure Boot or flash-encryption burn on any board.
- No OTA transition on a production target.
- No Decision 3B, no Decision 3C or 3D.
- No Gate 3 exit and no M4 completion tag.

Gate 3 remains `BLOCKED`. Gate 4 remains `BLOCKED`.
