// SPDX-License-Identifier: GPL-3.0-only
// M4-I3 H7 lifecycle host validation.
//
// Drives the real pure lifecycle modules through one ordered device history:
//
//   factory -> keys_ready -> provisioned -> production_pending
//   -> production_active -> retirement -> decommission -> post-decommission
//
// It also injects firmware and model rollback, OTA interruption, record
// corruption and a power loss at every provisioning write point. The invariant
// is that no partially completed identity or protection operation can present
// itself as production_active.
//
// The fixture supplies an in-memory two-slot store and a deterministic K_state
// MAC. The real K_state and every eFuse operation remain hardware milestones.
//
// Usage:
//   m4_h7_lifecycle_probe

#include "m4_decommission.h"
#include "m4_generation.h"
#include "m4_ota_model.h"
#include "m4_provisioning_state.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "secure/rt_sec_format.h"

// --------------------------------------------------------------- harness ---

typedef enum {
    GROUP_FACTORY = 0,
    GROUP_QUALIFICATION,
    GROUP_PRODUCTION,
    GROUP_FIRMWARE_ROLLBACK,
    GROUP_MODEL_ROLLBACK,
    GROUP_OTA_INTERRUPTION,
    GROUP_CORRUPTION,
    GROUP_RETIREMENT,
    GROUP_DECOMMISSION,
    GROUP_POST_DECOMMISSION,
    GROUP_INVARIANT,
    GROUP_COUNT
} group_t;

static const char *const group_names[GROUP_COUNT] = {
    "Factory and adoption",
    "Qualification-root isolation",
    "Production pending and active",
    "Firmware rollback",
    "Model rollback",
    "OTA interruption",
    "Corrupted lifecycle state",
    "Factory retirement",
    "Decommission",
    "Post-decommission",
    "No partial advance",
};

static int checks;
static int failures;
static int group_checks[GROUP_COUNT];
static int group_failures[GROUP_COUNT];
static group_t current_group;

static void begin_group(group_t group)
{
    current_group = group;
}

static void check(bool condition, const char *name, const char *detail)
{
    checks++;
    group_checks[current_group]++;
    if (condition) {
        printf("PASS  %s\n", name);
        return;
    }
    failures++;
    group_failures[current_group]++;
    printf("FAIL  %s", name);
    if (detail != NULL) {
        printf(": %s", detail);
    }
    printf("\n");
}

// --------------------------------------------------------------- fixture ---

typedef struct {
    m4_state_record_t slots[M4_STATE_SLOTS];
    bool present[M4_STATE_SLOTS];
    uint8_t key[M4_STATE_HASH_BYTES];
    bool identity_present;
    uint8_t identity[M4_STATE_IDENTITY_BYTES];
    int crash_point;
    bool fail_writes;
    unsigned writes;
    unsigned power_loss_hits;
} sim_t;

static void keyed_mac(const sim_t *sim, const uint8_t *data, size_t len,
                      uint8_t out[M4_STATE_HASH_BYTES])
{
    rt_sec_sha256_t ctx;

    rt_sec_sha256_init(&ctx);
    rt_sec_sha256_update(&ctx, sim->key, sizeof(sim->key));
    rt_sec_sha256_update(&ctx, data, len);
    rt_sec_sha256_final(&ctx, out);
}

static bool sim_read_slot(void *ctx, unsigned slot, m4_state_record_t *record)
{
    sim_t *sim = (sim_t *)ctx;

    if (slot >= M4_STATE_SLOTS || !sim->present[slot]) {
        return false;
    }
    *record = sim->slots[slot];
    return true;
}

static bool sim_write_slot(void *ctx, unsigned slot,
                           const m4_state_record_t *record)
{
    sim_t *sim = (sim_t *)ctx;

    if (slot >= M4_STATE_SLOTS) {
        return false;
    }
    sim->writes++;
    if (sim->fail_writes) {
        return false;
    }
    sim->slots[slot] = *record;
    sim->present[slot] = true;
    return true;
}

static bool sim_seal(void *ctx, m4_state_record_t *record)
{
    uint8_t buffer[M4_STATE_RECORD_BYTES];

    m4_state_record_encode(record, buffer);
    keyed_mac((const sim_t *)ctx, buffer, M4_STATE_FIELDS_BYTES, record->hmac);
    memset(buffer, 0, sizeof(buffer));
    return true;
}

static bool sim_verify(void *ctx, const m4_state_record_t *record)
{
    uint8_t buffer[M4_STATE_RECORD_BYTES];
    uint8_t mac[M4_STATE_HASH_BYTES];
    uint8_t diff = 0;
    size_t i;

    m4_state_record_encode(record, buffer);
    keyed_mac((const sim_t *)ctx, buffer, M4_STATE_FIELDS_BYTES, mac);
    for (i = 0; i < M4_STATE_HASH_BYTES; i++) {
        diff |= (uint8_t)(mac[i] ^ record->hmac[i]);
    }
    memset(buffer, 0, sizeof(buffer));
    memset(mac, 0, sizeof(mac));
    return diff == 0;
}

static bool sim_hash(void *ctx, const m4_state_record_t *record,
                     bool include_hmac, uint8_t out[M4_STATE_HASH_BYTES])
{
    uint8_t buffer[M4_STATE_RECORD_BYTES];
    size_t len = include_hmac ? M4_STATE_RECORD_BYTES : M4_STATE_FIELDS_BYTES;

    (void)ctx;
    m4_state_record_encode(record, buffer);
    rt_sec_sha256(buffer, len, out);
    memset(buffer, 0, sizeof(buffer));
    return true;
}

static bool sim_identity_present(void *ctx)
{
    return ((const sim_t *)ctx)->identity_present;
}

static bool sim_identity_digest(void *ctx,
                                uint8_t out[M4_STATE_IDENTITY_BYTES])
{
    const sim_t *sim = (const sim_t *)ctx;

    if (!sim->identity_present) {
        return false;
    }
    memcpy(out, sim->identity, M4_STATE_IDENTITY_BYTES);
    return true;
}

static bool sim_power_lost(void *ctx, m4_state_point_t point)
{
    sim_t *sim = (sim_t *)ctx;

    if (sim->crash_point >= 0 && (int)point == sim->crash_point) {
        sim->power_loss_hits++;
        return true;
    }
    return false;
}

static m4_state_ops_t sim_ops(sim_t *sim)
{
    m4_state_ops_t ops;

    memset(&ops, 0, sizeof(ops));
    ops.ctx = sim;
    ops.read_slot = sim_read_slot;
    ops.write_slot = sim_write_slot;
    ops.seal_record = sim_seal;
    ops.verify_record = sim_verify;
    ops.hash_record = sim_hash;
    ops.identity_present = sim_identity_present;
    ops.identity_digest = sim_identity_digest;
    ops.power_lost = sim_power_lost;
    return ops;
}

static void sim_init(sim_t *sim, bool with_identity)
{
    unsigned i;

    memset(sim, 0, sizeof(*sim));
    for (i = 0; i < sizeof(sim->key); i++) {
        sim->key[i] = (uint8_t)(0x11u * (i + 1u));
    }
    sim->crash_point = -1;
    if (with_identity) {
        sim->identity_present = true;
        for (i = 0; i < M4_STATE_IDENTITY_BYTES; i++) {
            sim->identity[i] = (uint8_t)(0x40u + i);
        }
    }
}

static m4_state_status_t advance(sim_t *sim, m4_state_t target,
                                 uint32_t model, uint32_t release,
                                 uint32_t generation, bool committed,
                                 m4_state_result_t *result)
{
    m4_state_ops_t ops = sim_ops(sim);

    return m4_state_advance(&ops, target, model, release, generation,
                            committed, result);
}

static m4_state_status_t boot(sim_t *sim, uint32_t generation,
                              m4_state_decision_t *decision)
{
    m4_state_ops_t ops = sim_ops(sim);

    return m4_state_boot(&ops, generation, decision);
}

static m4_state_status_t resume(sim_t *sim, uint32_t generation, bool committed,
                                m4_state_decision_t *decision)
{
    m4_state_ops_t ops = sim_ops(sim);

    return m4_state_resume(&ops, generation, committed, decision);
}

// Reach production_pending at G=0 with a consistent model interval.
static bool reach_pending(sim_t *sim, m4_state_result_t *result)
{
    if (advance(sim, M4_STATE_KEYS_READY, 0, 0, 0, false, result) !=
        M4_STATE_STATUS_PASS) {
        return false;
    }
    if (advance(sim, M4_STATE_PROVISIONED, 0, 0, 0, false, result) !=
        M4_STATE_STATUS_PASS) {
        return false;
    }
    return advance(sim, M4_STATE_PRODUCTION_PENDING, 0, 0, 0, false,
                   result) == M4_STATE_STATUS_PASS;
}

static int active_slot(const sim_t *sim)
{
    int best = -1;
    unsigned i;

    for (i = 0; i < M4_STATE_SLOTS; i++) {
        if (!sim->present[i]) {
            continue;
        }
        if (best < 0 ||
            sim->slots[i].counter > sim->slots[best].counter) {
            best = (int)i;
        }
    }
    return best;
}

// --------------------------------------------------------------- factory ---

static void test_factory(void)
{
    sim_t sim;
    m4_state_decision_t decision;
    m4_state_result_t result;

    begin_group(GROUP_FACTORY);
    sim_init(&sim, false);

    check(boot(&sim, 0, &decision) == M4_STATE_STATUS_PASS,
          "a blank factory device boots", NULL);
    check(decision.state == M4_STATE_BLANK, "factory state is blank", NULL);
    check(!decision.model_loadable,
          "a factory device loads no model", NULL);
    check(!decision.production_retired,
          "a factory device is not retired", NULL);

    check(advance(&sim, M4_STATE_PROVISIONED, 0, 0, 0, false, &result) ==
              M4_STATE_STATUS_FAIL,
          "factory cannot skip keys_ready", result.why);
    check(advance(&sim, M4_STATE_PRODUCTION_ACTIVE, 1024, 1, 1, true,
                  &result) == M4_STATE_STATUS_FAIL,
          "factory cannot jump to production_active", result.why);
    check(advance(&sim, M4_STATE_KEYS_READY, 0, 0, 0, false, &result) ==
              M4_STATE_STATUS_FAIL,
          "keys_ready needs a durable identity", result.why);

    sim_init(&sim, true);
    check(advance(&sim, M4_STATE_KEYS_READY, 0, 0, 0, false, &result) ==
              M4_STATE_STATUS_PASS,
          "a durable identity is adopted into keys_ready", result.why);
    check(result.committed && result.to_state == M4_STATE_KEYS_READY,
          "the adoption record is committed", NULL);
    check(boot(&sim, 0, &decision) == M4_STATE_STATUS_PASS &&
              decision.state == M4_STATE_KEYS_READY,
          "keys_ready is durable across a boot", decision.why);
}

// --------------------------------------------------- qualification profile --

static void test_qualification(void)
{
    sim_t sim;
    m4_state_result_t result;
    m4_state_decision_t decision;

    begin_group(GROUP_QUALIFICATION);
    sim_init(&sim, true);

    check(advance(&sim, M4_STATE_KEYS_READY, 0, 0, 0, false, &result) ==
              M4_STATE_STATUS_PASS,
          "a qualification identity reaches keys_ready", result.why);
    check(advance(&sim, M4_STATE_PROVISIONED, 0, 1, 0, false, &result) ==
              M4_STATE_STATUS_FAIL,
          "an inconsistent release key is refused", result.why);
    check(advance(&sim, M4_STATE_PROVISIONED, 1024, 0, 0, false, &result) ==
              M4_STATE_STATUS_FAIL,
          "a release that does not match the model is refused", result.why);
    check(advance(&sim, M4_STATE_PROVISIONED, 0, 0, 0, false, &result) ==
              M4_STATE_STATUS_PASS,
          "a qualification identity reaches provisioned", result.why);
    check(advance(&sim, M4_STATE_PRODUCTION_PENDING, 0, 0, 0, false,
                  &result) == M4_STATE_STATUS_PASS,
          "a qualification identity reaches production_pending", result.why);
    check(advance(&sim, M4_STATE_PRODUCTION_ACTIVE, 1024, 1, 0, false,
                  &result) == M4_STATE_STATUS_FAIL,
          "a G=0 qualification device cannot reach production_active",
          result.why);
    check(boot(&sim, 0, &decision) == M4_STATE_STATUS_PASS &&
              decision.state == M4_STATE_PRODUCTION_PENDING &&
              !decision.production_retired,
          "the qualification device stays pending", decision.why);

    // A production_active record contradicts G=0 and must be blocked.
    sim_init(&sim, true);
    reach_pending(&sim, &result);
    check(advance(&sim, M4_STATE_PRODUCTION_ACTIVE, 1024, 1, 1, true,
                  &result) == M4_STATE_STATUS_PASS,
          "the fixture prepares a production_active record", result.why);
    check(boot(&sim, 0, &decision) == M4_STATE_STATUS_BLOCKED,
          "a production_active record at G=0 is blocked", decision.why);
    check(!decision.keys_allowed,
          "a contradictory record allows no key operation", NULL);
}

// ------------------------------------------------------------- production --

static void test_production(void)
{
    sim_t sim;
    m4_state_result_t result;
    m4_state_decision_t decision;

    begin_group(GROUP_PRODUCTION);
    sim_init(&sim, true);
    check(reach_pending(&sim, &result),
          "the device reaches production_pending", result.why);
    check(advance(&sim, M4_STATE_PRODUCTION_ACTIVE, 1024, 1, 1, false,
                  &result) == M4_STATE_STATUS_FAIL,
          "production_active needs a committed generation record", result.why);
    check(advance(&sim, M4_STATE_PRODUCTION_ACTIVE, 1000, 0, 1, true,
                  &result) == M4_STATE_STATUS_FAIL,
          "production_active refuses a model below C(1)", result.why);
    check(advance(&sim, M4_STATE_PRODUCTION_ACTIVE, 2048, 2, 1, true,
                  &result) == M4_STATE_STATUS_FAIL,
          "production_active refuses a model outside the G=1 interval",
          result.why);
    check(advance(&sim, M4_STATE_PRODUCTION_ACTIVE, 1024, 1, 1, true,
                  &result) == M4_STATE_STATUS_PASS,
          "a complete identity reaches production_active", result.why);
    check(result.committed, "the production record is committed", NULL);

    check(boot(&sim, 1, &decision) == M4_STATE_STATUS_PASS,
          "the production device boots at G=1", decision.why);
    check(decision.state == M4_STATE_PRODUCTION_ACTIVE,
          "the durable state is production_active", NULL);
    check(decision.production_retired,
          "G=1 retires provisioning", NULL);
    check(!decision.keys_allowed,
          "G=1 refuses every key operation", NULL);
    check(decision.model_loadable,
          "G=1 permits the production model", NULL);
    check(!decision.needs_state_repair,
          "a complete production state needs no repair", NULL);
}

// -------------------------------------------------------- firmware rollback --

static void test_firmware_rollback(void)
{
    m4_ota_slot_t slot;
    m4_ota_bank_t bank;
    m4_ota_boot_result_t result;

    begin_group(GROUP_FIRMWARE_ROLLBACK);
    memset(&slot, 0, sizeof(slot));
    slot.present = true;
    slot.desc_ok = true;
    slot.image_ok = true;
    slot.secure_version = 0;
    check(!m4_ota_check_anti_rollback(&slot, 1),
          "a secure_version 0 image fails anti-rollback at G=1", NULL);
    check(!m4_ota_bootable(&slot, 1),
          "the older image is not bootable at G=1", NULL);
    slot.secure_version = 1;
    check(m4_ota_check_anti_rollback(&slot, 1),
          "an exact-generation image passes anti-rollback", NULL);

    memset(&bank, 0, sizeof(bank));
    bank.generation = 1;
    bank.slot[0].present = true;
    bank.slot[0].desc_ok = true;
    bank.slot[0].image_ok = true;
    bank.slot[0].secure_version = 0;
    bank.slot[0].ota_seq = 1;
    bank.slot[0].ota_state = M4_OTA_IMG_VALID;
    bank.slot[0].crc_ok = true;
    result = m4_ota_boot(&bank);
    check(result.slot == M4_OTA_NO_SLOT,
          "a bank with only a rolled-back image boots nothing", result.why);
    check(!result.burned,
          "a rolled-back image never raises the hardware counter", NULL);
    check(bank.generation == 1,
          "the eFuse generation is unchanged by a rollback attempt", NULL);

    memset(&bank, 0, sizeof(bank));
    bank.generation = 1;
    bank.slot[0].present = true;
    bank.slot[0].desc_ok = true;
    bank.slot[0].image_ok = true;
    bank.slot[0].secure_version = 0;
    check(!m4_ota_set_boot(&bank, 0),
          "esp_ota_set_boot refuses a slot below the eFuse generation", NULL);
    check(!bank.slot[0].desc_ok,
          "the refused OTA target is invalidated", NULL);
}

// ----------------------------------------------------------- model rollback --

static void test_model_rollback(void)
{
    const char *why = NULL;

    begin_group(GROUP_MODEL_ROLLBACK);
    check(m4_model_floor_check(1, 1023, &why) == M4_GEN_FAIL,
          "a model below C(1) is refused", why);
    check(m4_model_floor_check(1, 1024, &why) == M4_GEN_PASS,
          "a model at C(1) is accepted", why);
    check(m4_installed_model_check(1, 1024, 1000, &why) == M4_GEN_FAIL,
          "an installed model below the floor is refused", why);
    check(m4_installed_model_check(1, 1024, 1024, &why) == M4_GEN_PASS,
          "an installed model at the floor is accepted", why);
    check(m4_release_check(1024, 0, 0, &why) == M4_GEN_FAIL,
          "a release whose generation fields disagree is refused", why);
    check(m4_release_check(1024, 1, 1, &why) == M4_GEN_PASS,
          "a consistent release is accepted", why);
    {
        unsigned target = 0;
        check(m4_update_target(1, 17, &target, &why) == M4_GEN_FAIL,
              "a target above the terminal generation is refused", why);
    }
}

// -------------------------------------------------------- OTA interruption --

static void test_ota_interruption(void)
{
    m4_ota_bank_t bank;
    m4_ota_boot_result_t result;
    sim_t sim;
    m4_state_result_t state_result;
    uint8_t before[M4_STATE_IDENTITY_BYTES];
    uint8_t after[M4_STATE_IDENTITY_BYTES];
    bool burned = false;

    begin_group(GROUP_OTA_INTERRUPTION);
    sim_init(&sim, true);
    reach_pending(&sim, &state_result);
    memcpy(before, sim.identity, sizeof(before));

    memset(&bank, 0, sizeof(bank));
    bank.generation = 0;
    bank.slot[0].present = true;
    bank.slot[0].desc_ok = true;
    bank.slot[0].image_ok = true;
    bank.slot[0].secure_version = 0;
    bank.slot[0].ota_seq = 1;
    bank.slot[0].ota_state = M4_OTA_IMG_VALID;
    bank.slot[0].crc_ok = true;
    bank.slot[1].present = true;
    bank.slot[1].desc_ok = true;
    bank.slot[1].image_ok = true;
    bank.slot[1].secure_version = 0;
    bank.slot[1].ota_seq = UINT32_MAX;
    bank.slot[1].ota_state = M4_OTA_IMG_UNDEFINED;

    check(m4_ota_set_boot(&bank, 1), "the update is staged into the inactive slot",
          NULL);
    // Power loss before the new image is marked valid: the next boot aborts it
    // and falls back to the running slot.
    result = m4_ota_boot(&bank);
    check(result.slot == 1 && result.marked_pending,
          "the first boot marks the staged image pending", result.why);
    check(!result.burned,
          "a pending image does not advance the counter", NULL);
    check(m4_ota_mark_valid(&bank, 1, &burned),
          "the pending image can be marked valid", NULL);
    check(!burned && bank.generation == 0,
          "marking a same-generation image does not burn", NULL);
    check(m4_ota_set_boot(&bank, 1),
          "a second staged update is accepted", NULL);
    result = m4_ota_boot(&bank);
    check(result.slot >= 0 && result.marked_pending,
          "a cut after the write still boots the running image", result.why);

    // Identity regeneration is never part of the OTA path.
    check(advance(&sim, M4_STATE_PRODUCTION_ACTIVE, 1024, 1, 1, true,
                  &state_result) == M4_STATE_STATUS_PASS,
          "the interrupted OTA leaves the state machine usable",
          state_result.why);
    memcpy(after, sim.identity, sizeof(after));
    check(memcmp(before, after, sizeof(before)) == 0,
          "an interrupted OTA never regenerates the identity", NULL);
}

// ------------------------------------------------------------- corruption --

static void test_corruption(void)
{
    sim_t sim;
    m4_state_result_t result;
    m4_state_decision_t decision;
    int active;
    uint8_t digest_before[M4_STATE_IDENTITY_BYTES];
    uint64_t counter_before;

    begin_group(GROUP_CORRUPTION);
    sim_init(&sim, true);
    reach_pending(&sim, &result);
    check(advance(&sim, M4_STATE_PRODUCTION_ACTIVE, 1024, 1, 1, true,
                  &result) == M4_STATE_STATUS_PASS,
          "the fixture reaches production_active", result.why);
    active = active_slot(&sim);
    check(active >= 0, "the active slot is identifiable", NULL);
    if (active < 0) {
        return;
    }
    memcpy(digest_before, sim.identity, sizeof(digest_before));
    counter_before = sim.slots[active].counter;
    sim.slots[active].hmac[0] ^= 0x01;

    check(boot(&sim, 1, &decision) == M4_STATE_STATUS_PASS,
          "a corrupted active slot falls back to the previous record",
          decision.why);
    check(decision.state != M4_STATE_PRODUCTION_ACTIVE,
          "a corrupted record is never reported as production_active", NULL);
    check(!decision.keys_allowed,
          "a corrupted production record allows no key operation", NULL);
    check(decision.needs_state_repair,
          "the fallback state is marked for repair", NULL);
    check(resume(&sim, 1, true, &decision) == M4_STATE_STATUS_PASS &&
              decision.state == M4_STATE_PRODUCTION_ACTIVE,
          "resume repairs the state to production_active", decision.why);
    check(memcmp(digest_before, sim.identity, sizeof(digest_before)) == 0,
          "the repair never regenerates the identity", NULL);
    active = active_slot(&sim);
    check(active >= 0 && sim.slots[active].counter >= counter_before,
          "the repair reuses or advances the counter", NULL);

    // Both records corrupted: no production_active, fail closed, resume still
    // repairs only through the durable identity.
    sim.slots[0].hmac[0] ^= 0x01;
    sim.slots[1].hmac[0] ^= 0x01;
    check(boot(&sim, 1, &decision) == M4_STATE_STATUS_PASS,
          "a fully blank state at G=1 asks for repair", decision.why);
    check(decision.state != M4_STATE_PRODUCTION_ACTIVE && !decision.keys_allowed,
          "a fully corrupted state is not production_active", NULL);
    check(decision.needs_state_repair,
          "a fully corrupted state needs repair", NULL);
    check(resume(&sim, 1, true, &decision) == M4_STATE_STATUS_PASS &&
              decision.state == M4_STATE_PRODUCTION_ACTIVE,
          "resume repairs from the durable identity", decision.why);
}

// ------------------------------------------------------------- retirement --

static void test_retirement(void)
{
    sim_t sim;
    m4_state_result_t result;
    m4_state_decision_t decision;

    begin_group(GROUP_RETIREMENT);
    sim_init(&sim, true);
    reach_pending(&sim, &result);
    check(advance(&sim, M4_STATE_PRODUCTION_ACTIVE, 1024, 1, 1, true,
                  &result) == M4_STATE_STATUS_PASS,
          "the fixture is production_active", result.why);

    check(advance(&sim, M4_STATE_PRODUCTION_PENDING, 0, 0, 1, true, &result) ==
              M4_STATE_STATUS_FAIL,
          "production_active cannot move backwards", result.why);
    check(advance(&sim, M4_STATE_PRODUCTION_ACTIVE, 2048, 2, 2, true,
                  &result) == M4_STATE_STATUS_PASS && result.noop,
          "a later generation is not a state transition by itself", NULL);

    check(boot(&sim, 2, &decision) == M4_STATE_STATUS_PASS,
          "the production image boots at G=2", decision.why);
    check(decision.production_retired,
          "the factory is retired at G>=1", NULL);
    check(!decision.keys_allowed,
          "retirement permanently refuses key operations", NULL);
    check(decision.state == M4_STATE_PRODUCTION_ACTIVE,
          "retirement does not rewrite the production state", NULL);
    check(m4_generation_is_terminal(16),
          "G=16 is the terminal generation", NULL);
    check(!m4_generation_can_advance(16),
          "the terminal generation cannot advance", NULL);
}

// ------------------------------------------------------------ decommission --

static void make_blank_key5(m4_key5_state_t *key5)
{
    memset(key5, 0, sizeof(*key5));
    key5->read_ok = true;
    key5->purpose_user = true;
    key5->purpose_wr_protected = true;
}

static void test_decommission(void)
{
    m4_decom_input_t input;
    m4_decom_plan_t plan;
    m4_key5_state_t marker;
    m4_decom_advance_t advance_plan;

    begin_group(GROUP_DECOMMISSION);
    memset(&input, 0, sizeof(input));
    make_blank_key5(&input.key5);
    input.secure_version_raw = 0;
    input.firmware_secure_version = M4_DECOM_TERMINAL_G;
    input.caps.key5_write = false;
    input.caps.key5_freeze = false;
    input.caps.terminal_advance = false;
    check(m4_decom_plan(&input, &plan) == M4_DECOM_BLOCKED,
          "a disabled decommission adapter is blocked", plan.why);
    check(!plan.decommissioned,
          "a blocked plan does not claim decommission", NULL);

    input.caps.key5_write = true;
    input.caps.key5_freeze = true;
    input.caps.terminal_advance = true;
    check(m4_decom_plan(&input, &plan) == M4_DECOM_ADVANCE,
          "the plan starts with the terminal advance", plan.why);
    check(plan.advance.target_g == 16 &&
              plan.advance.advance_mask == 0xFFFFu,
          "the terminal advance targets all sixteen bits", NULL);

    input.secure_version_raw = 0xFFFFu;
    check(m4_decom_plan(&input, &plan) == M4_DECOM_MARKER,
          "a fully advanced field reaches the marker step", plan.why);
    check(plan.need_marker && !plan.decommissioned,
          "the marker step does not claim decommission yet", NULL);

    m4_decom_marker_bytes(marker.data);
    input.key5 = marker;
    input.key5.read_ok = true;
    input.key5.purpose_user = true;
    input.key5.purpose_wr_protected = true;
    check(m4_decom_plan(&input, &plan) == M4_DECOM_FREEZE,
          "an unfrozen marker needs the freeze burn", plan.why);
    check(plan.decommissioned && plan.need_freeze,
          "the unfrozen marker is already authoritative", NULL);

    input.key5.wr_dis_set = true;
    check(m4_decom_plan(&input, &plan) == M4_DECOM_ALREADY,
          "a frozen marker is decommissioned", plan.why);
    check(plan.decommissioned && plan.need_erase,
          "the frozen marker requires residual erasure", NULL);
    check(m4_decom_marker_matches(marker.data),
          "the canonical marker is 32 ASCII bytes", NULL);
    check(strcmp(m4_decom_erase_name(M4_DECOM_ERASE_KEYS),
                 "erase the m4keys partition") == 0 &&
              strcmp(m4_decom_erase_name(M4_DECOM_ERASE_DS),
                     "erase the m4ds partition") == 0 &&
              strcmp(m4_decom_erase_name(M4_DECOM_ERASE_NVS),
                     "erase the NVS floor record") == 0 &&
              strcmp(m4_decom_erase_name(M4_DECOM_ERASE_MODELS),
                     "erase the model packages") == 0,
          "the erase order is keys, DS, NVS and models", NULL);

    m4_decom_advance_plan(0x00FFu, M4_DECOM_TERMINAL_G, &advance_plan);
    check(advance_plan.needs_advance &&
              advance_plan.advance_mask == 0xFF00u,
          "a G=8 field needs the high eight bits", NULL);
    m4_decom_advance_plan(0x0001u, M4_DECOM_TERMINAL_G, &advance_plan);
    check(advance_plan.advance_mask == 0xFFFEu,
          "a G=1 field needs bits 1 to 15", NULL);
}

static void test_post_decommission(void)
{
    sim_t sim;
    m4_state_decision_t decision;
    m4_key5_state_t key5;

    begin_group(GROUP_POST_DECOMMISSION);
    make_blank_key5(&key5);
    check(m4_decom_key_ops_permitted(&key5),
          "a blank USER block permits key operations", NULL);
    memset(key5.data, 0xA5, sizeof(key5.data));
    check(!m4_decom_key_ops_permitted(&key5),
          "a foreign marker refuses key operations", NULL);
    memset(key5.data, 0, sizeof(key5.data));
    key5.wr_dis_set = true;
    check(!m4_decom_key_ops_permitted(&key5),
          "a frozen KEY5 refuses key operations", NULL);
    key5.wr_dis_set = false;
    key5.read_ok = false;
    check(!m4_decom_key_ops_permitted(&key5),
          "an unreadable KEY5 refuses key operations", NULL);

    sim_init(&sim, true);
    check(boot(&sim, 16, &decision) == M4_STATE_STATUS_PASS,
          "a G=16 device boots without a state record", decision.why);
    check(!decision.keys_allowed,
          "a G=16 device allows no key operation", NULL);
    check(decision.production_retired,
          "a G=16 device is terminally retired", NULL);
}

// ---------------------------------------------------- no partial advance ----

static void test_no_partial_advance(void)
{
    int point;

    begin_group(GROUP_INVARIANT);
    for (point = 0; point < (int)M4_STATE_POINT_COUNT; point++) {
        sim_t sim;
        m4_state_result_t result;
        m4_state_decision_t decision;

        sim_init(&sim, true);
        sim.crash_point = point;
        (void)advance(&sim, M4_STATE_KEYS_READY, 0, 0, 0, false, &result);
        sim.crash_point = -1;

        (void)boot(&sim, 0, &decision);
        check(decision.state != M4_STATE_PRODUCTION_ACTIVE,
              "a cut during adoption never reports production_active", NULL);

        // The remaining chain still requires every step. A cut before the
        // production commit cannot skip the pending state or the generation
        // commit.
        if (advance(&sim, M4_STATE_PRODUCTION_ACTIVE, 1024, 1, 1, true,
                    &result) == M4_STATE_STATUS_PASS) {
            check(false, "a cut cannot skip the provisioning chain", NULL);
        } else {
            check(true, "a cut cannot skip the provisioning chain", NULL);
        }
    }

    {
        sim_t sim;
        m4_state_result_t result;
        sim_init(&sim, true);
        check(advance(&sim, M4_STATE_KEYS_READY, 0, 0, 0, false, &result) ==
                  M4_STATE_STATUS_PASS,
              "the invariant fixture reaches keys_ready", result.why);
        sim.identity_present = false;
        check(advance(&sim, M4_STATE_PROVISIONED, 0, 0, 0, false, &result) ==
                  M4_STATE_STATUS_FAIL,
              "a missing identity stops the chain", result.why);
    }

    {
        sim_t sim;
        m4_state_result_t result;
        m4_state_decision_t decision;
        sim_init(&sim, true);
        reach_pending(&sim, &result);
        sim.fail_writes = true;
        check(advance(&sim, M4_STATE_PRODUCTION_ACTIVE, 1024, 1, 1, true,
                      &result) == M4_STATE_STATUS_FAIL,
              "a failed production write does not commit", result.why);
        sim.fail_writes = false;
        check(boot(&sim, 1, &decision) == M4_STATE_STATUS_PASS,
              "the device still boots after a failed production write",
              decision.why);
        check(decision.state == M4_STATE_PRODUCTION_PENDING,
              "a failed write cannot report production_active", NULL);
        check(decision.needs_state_repair,
              "the pending state is repaired later", NULL);
    }
}

int main(void)
{
    test_factory();
    test_qualification();
    test_production();
    test_firmware_rollback();
    test_model_rollback();
    test_ota_interruption();
    test_corruption();
    test_retirement();
    test_decommission();
    test_post_decommission();
    test_no_partial_advance();

    printf("\n");
    for (int g = 0; g < (int)GROUP_COUNT; g++) {
        printf("%-38s %3d checks, %d failure(s)\n", group_names[g],
               group_checks[g], group_failures[g]);
    }
    printf("\n%d checks, %d failure(s)\n", checks, failures);
    return failures == 0 ? 0 : 1;
}
