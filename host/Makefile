# Host gates for the security repository.
#
#   make check-m4-provisioning   one gate
#   make clean                   remove host build output
#
# There is no runtime host probe here. The M1 to M3 engine, kernels and model
# loading live in `dhruvkotian/esp32s3-llm-runtime`. This Makefile only drives
# the security-owned host gates, each of which is a plain shell script.
#
# Every gate is host-only. None opens a serial device, writes flash or burns an
# eFuse. Hardware qualification is maintainer-controlled.

CC ?= cc
BUILD := build

.PHONY: all clean \
        check-m4-preflight check-m4-generation check-m4-manifest \
        check-m4-factory check-m4-provisioning check-m4-unwrap \
        check-m4-unwrap-port check-m4-state-port check-m4-state-behaviour \
        check-m4-state-port-qual build-m4-state-port-qual \
        check-m4-dsign check-m4-dsign-device build-m4-dsign-device \
        check-m4-ds-params check-m4-ds-params-reference check-m4-ds-record \
        check-m4-ds-e2e check-m4-decommission check-m4-identity \
        check-m4-record check-m4-release-auth check-m4-ota check-m4-ota-port \
        check-m4-ota-behaviour check-m4-ota-port-qual build-m4-ota-port-qual \
        check-m4-docs check-m4-h1-probes check-m4-otadata-capture \
        check-m4-h3b-matrix check-m4-h3-evidence check-m4-target-baseline \
        check-m4-h6-protection check-m4-h7-lifecycle \
        check-m4-efuse-first-boot check-m4-structural-secure \
        check-m4-gate2 check-m4-gate3-readiness check-m4-gate3-fixtures \
        check-m4-gate3-matrix check-m4-gate3-testkeys \
        check-provider-abi check-provider-exclusion \
        check-provider-model-key check-sha256-vendor check-legacy-ds \
        check-migration-map check-doc-links

all:
	@printf 'No default target. Run a named gate, for example:\n'
	@printf '  make check-m4-provisioning\n'
	@printf '  make check-provider-abi\n'
	@printf 'See docs/M4-I3-HOST-GATES.md.\n'

check-provider-abi:
	./check_provider_abi.sh

# Mutual-exclusion proof: build-option check plus the negative link test that
# deliberately links both providers and must fail on duplicate symbols.
check-provider-exclusion:
	./check_provider_abi.sh exclusion

# model_key lifetime proof: maximum length, caller ownership, one-tile use,
# immediate caller-side zeroisation, no cache and no retained pointer.
check-provider-model-key:
	./check_provider_abi.sh model-key

check-sha256-vendor:
	./check_sha256_vendor.sh

check-legacy-ds:
	../tests/no_legacy_ds_material.sh

check-migration-map:
	python3 ../tools/verify_migration_map.py

# Relative Markdown links. The five revision-1 references in the pinned design
# record are allowlisted explicitly; the check fails if an entry goes stale.
check-doc-links:
	python3 ../tools/check_doc_links.py

clean:
	rm -rf $(BUILD) build/security_gate2 build/m4_gate2 build/fresh

# M4-I1 read-only eFuse preflight. The same evaluator runs on the host fixture
# matrix and on the ESP32-S3. The gate also scans for eFuse write APIs and
# checks that the shipped factory manifest matches the schema defaults.
check-m4-preflight:
	./check_m4_preflight.sh

# M4-I2 security-generation state machine. Runs the policy and power-loss
# fixtures and proves the adapter is read-only with advancement disabled.
check-m4-generation:
	./check_m4_generation.sh

# M4-I3 provisioning manifest and key-generation tooling.
check-m4-manifest:
	./check_m4_manifest.sh

# M4-I3 signed factory manifest, m4-factory-manifest/v1 under P_MFG.
check-m4-factory:
	./check_m4_factory.sh

# M4-I3 provisioning state record and power-loss fixtures.
check-m4-provisioning:
	./check_m4_provisioning.sh

# M4-I3 D_UNWRAP storage record and AES-256-GCM known-answer check.
check-m4-unwrap:
	./check_m4_unwrap.sh

# M4-I3 D_UNWRAP device port. Compile-only mapping onto mbedTLS AES-256-GCM,
# the hardware TRNG and the HMAC peripheral. No board and no burn.
check-m4-unwrap-port:
	./check_m4_unwrap_port.sh

# M4-I3 provisioning-state NVS port. Compile-only mapping onto NVS, the HMAC
# peripheral and mbedTLS SHA-256. Identity and power-loss hooks stay with the
# caller. No board and no burn.
check-m4-state-port:
	./check_m4_state_port.sh

# M4-I3 behavioural probe for the state port. Compiles the real port against
# fake NVS, HMAC and mbedTLS headers and exercises failure and power-loss paths.
check-m4-state-behaviour:
	./test_m4_state_port_behaviour.sh

# M4-I3 H2 real-NVS qualification application. Host-only structural gate plus
# the committed compile record. A pass is compile evidence, not an H2 board
# result; hardware execution needs a sacrificial board and authorisation.
check-m4-state-port-qual:
	./check_m4_state_port_qual.sh

# Rebuild the H2 application and refresh its compile record. Needs IDF_PATH to
# name an ESP-IDF 5.4.4 checkout.
build-m4-state-port-qual:
	python3 ../tools/m4_state_port_qual_build.py --write

# M4-I3 qualification-only D_SIGN sequence. Pure core plus a host matrix for
# the durable order, the section 13.6 rows and the precondition refusals. Host
# only; no board and no burn. HQ-3.9 and HQ-3.10 remain the hardware gate.
check-m4-dsign:
	./check_m4_dsign.sh

# M4-I3 qualification-only D_SIGN device adapter. Checks the ESP-IDF mapping,
# the interlock, the resume table and the committed ESP-IDF 5.4.4 compile
# record. Host only; no board, no eFuse and no DS operation.
check-m4-dsign-device:
	./check_m4_dsign_device.sh

# Rebuild the device adapter test application and refresh the compile record.
# Needs IDF_PATH to name an ESP-IDF 5.4.4 checkout. The record is consistency
# evidence, not board validation.
build-m4-dsign-device:
	python3 ../tools/m4_dsign_device_build.py --write

# M4-I3 DS parameter conversion. Pure core compared byte-for-byte against the
# pinned Espressif reference, including a 4096-bit width boundary and every
# malformed-input refusal. Host only; the real DS peripheral is HQ-3.10.
check-m4-ds-params:
	./check_m4_ds_params.sh

# Optional reference re-run. Fetches the exact pinned Espressif function and
# compares it to material generated on the same run. Needs network; not part of
# the offline gate.
check-m4-ds-params-reference:
	python3 ../tools/m4_ds_params_reference_run.py

# Full encrypted esp_ds_data_t record. Builds each 1604-byte record with
# OpenSSL, decrypts it, verifies the embedded digest and Rb, and proves that a
# flipped ciphertext byte is rejected. Host only; the real DS peripheral is
# HQ-3.10.
check-m4-ds-record:
	./check_m4_ds_record.sh

# M4-I3 H5 end-to-end DS identity. Temporary RSA-3072 identity, IV uniqueness,
# repeated records, conversion refusals, invalid lengths, wrong key, modified
# records, zeroisation and independent signature consistency. Host only.
check-m4-ds-e2e:
	./check_m4_ds_e2e.sh

# M4-I3 KEY5 decommission planner, retry and quarantine fixtures.
check-m4-decommission:
	./check_m4_decommission.sh

# M4-I3 identity export and publisher authorisation fixtures.
check-m4-identity:
	./check_m4_identity.sh

# M4-I3 provisioning-record detached signature sidecar and verifier.
check-m4-record:
	./check_m4_record.sh

# M4-I3 M4RC chain, release record and generation acceptance fixtures.
check-m4-release-auth:
	./check_m4_release_auth.sh

# M4-I3 OTA selection and Option A transition fixtures.
check-m4-ota:
	./check_m4_ota.sh

# M4-I3 read-only OTA observation port. Compile-only mapping of the live
# partition table, otadata and app descriptors onto the pure model. No board,
# no flash write and no boot selection.
check-m4-ota-port:
	./check_m4_ota_port.sh

# M4-I3 behavioural probe for the read-only OTA port. Compiles the real port
# against a fake partition table, otadata and image verifier.
check-m4-ota-behaviour:
	./test_m4_ota_port_behaviour.sh

# M4-I3 H3 OTA observation qualification application. Host-only structural
# gate, crafted case matrix lifted through the real port and the pure model,
# and the committed compile record. A pass is compile and host evidence, not an
# H3 board result; signature enforcement needs a Secure Boot-capable board.
check-m4-ota-port-qual:
	./check_m4_ota_port_qual.sh

# Rebuild the H3 application and refresh its compile record. Needs IDF_PATH to
# name an ESP-IDF 5.4.4 checkout. --secure-write additionally builds the Secure
# Boot v2 profile with an ephemeral key outside the repository.
build-m4-ota-port-qual:
	python3 ../tools/m4_ota_port_qual_build.py --write
	python3 ../tools/m4_ota_port_qual_build.py --secure-write

# M4-I3 device-package, qualification and replica notes.
check-m4-docs:
	./check_m4_docs.sh

# M4-I3 H1 entropy and HMAC probe consistency. Keeps the corrected runs
# statistic, the HMAC path and the committed H1 record aligned. Host only; the
# board result is logs/m4/h1/, not this gate.
check-m4-h1-probes:
	./check_m4_h1_probes.sh

# M4-I3 H3-A pre-boot otadata capture. Host only; the tool is read-only and
# staging a case image remains a separate authorised operation.
check-m4-otadata-capture:
	./check_m4_otadata_capture.sh

# M4-I3 H3-B Secure Boot v2 matrix preparation. Host only; no key generation,
# enrolment, burn or flash write, and no signature-enforcement claim.
check-m4-h3b-matrix:
	./check_m4_h3b_matrix.sh

# M4-I3 H3 evidence-pack validation. Host only; validates the schema, claim
# guards and sanitisation of a completed H3 pack and never touches a board.
check-m4-h3-evidence:
	./check_m4_h3_evidence.sh

# M4-I3 next-target security baseline assembly. Host only; reads saved capture
# files and has no board, flash or eFuse write path.
check-m4-target-baseline:
	./check_m4_target_baseline.sh

# M4-I3 H6 protection-closure model. Validates a sanitised eFuse observation
# against the pilot matrix. Host only; no burn, readback or encrypted boot.
check-m4-h6-protection:
	./check_m4_h6_protection.sh

# M4-I3 H7 lifecycle host validation. Drives factory, qualification,
# production, rollback, OTA interruption, corruption, retirement and
# decommission through the real pure modules. H7.9 stays terminal on Board C.
check-m4-h7-lifecycle:
	./check_m4_h7_lifecycle.sh

# M4-I3 first-boot eFuse side-effect gate. Compares a sanitised before/after
# summary with the declared delta for the first secure boot, station burn and
# decommission. A missing, null or unexpected field change is a hard failure.
check-m4-efuse-first-boot:
	./check_m4_efuse_first_boot.sh

# M4-I3 secure-profile structural checker regression. Needs ESP-IDF for
# gen_esp32part.py; without IDF_PATH the script reports SKIP and exits 0.
check-m4-structural-secure:
	../test_apps/m4_dsign_qualification/scripts/test_structural_check_secure.sh

# M4-I3 Gate 2 evidence runner and record self-check, security half. Host-only
# software qualification for HQ-2.1, HQ-2.2, HQ-2.3, HQ-2.5, HQ-2.6 and
# HQ-2.7. HQ-2.4 and the secure loader are validated in the runtime repository.
# No board and no eFuse.
check-m4-gate2:
	./check_m4_gate2.sh

# M4-I3 Gate 3 readiness review. Checks the review is recorded and still
# NOT READY. Does not authorise or perform any burn.
check-m4-gate3-readiness:
	./check_m4_gate3_readiness.sh

# M4-I3 Gate 3 readiness fixture selftest. The real readiness gate needs the
# authoritative local milestone commits and the live board inventory. This
# target runs the same checker against sanitised fixtures so public CI proves
# the parsing, state validation, eFuse transitions and failure handling.
check-m4-gate3-fixtures:
	./test_m4_gate3_readiness_fixtures.sh

# M4-I3 Gate 3 eFuse change matrix and interruption policy. Validated against
# the ESP-IDF eFuse table and the frozen section 13.6 matrix. Host only.
check-m4-gate3-matrix:
	python3 ../tools/m4_gate3_matrix.py
	python3 ../tools/m4_gate3_matrix.py --selftest

# M4-I3 Gate 3 test-only key custody record. Checks the committed record
# without the offline key directory, then proves the checker rejects
# tampered records. Host only; no key material is read from the repository.
check-m4-gate3-testkeys:
	python3 ../tools/m4_gate3_testkeys.py verify --record-only
	python3 ../tools/m4_gate3_testkeys.py selftest
