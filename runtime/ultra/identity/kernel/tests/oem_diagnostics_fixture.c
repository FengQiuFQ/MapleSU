// SPDX-License-Identifier: GPL-3.0-only
#include <assert.h>
#include <errno.h>
#include <inttypes.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "request_protocol.h"

#undef EOPNOTSUPP
#define EOPNOTSUPP 95
#undef ESTALE
#define ESTALE 116
#undef ESHUTDOWN
#define ESHUTDOWN 108
#undef EINPROGRESS
#define EINPROGRESS 115
#undef EOVERFLOW
#define EOVERFLOW 75
#undef EALREADY
#define EALREADY 114
typedef uint8_t u8;
typedef uint32_t u32;
typedef int32_t s32;
typedef uint64_t u64;
typedef int64_t s64;
typedef uint32_t msu_loader_u32;
typedef uint16_t msu_loader_u16;
typedef uint8_t msu_loader_u8;
#define ARRAY_SIZE(values) (sizeof(values) / sizeof((values)[0]))
#define DEFINE_MUTEX(name) int name
static void mutex_lock(int *lock) { (void)lock; }
static void mutex_unlock(int *lock) { (void)lock; }
struct pt_regs { u64 regs[31]; };
#include "types.inc"
#include "gate.inc"

enum failure {
    NONE, READ_ENTRY, READ_PREFIX, REJECT_INSN, REJECT_AFTER_PAC,
    LOOKUP, READ_STATE, WRITE_STATE, VERIFY_STATE, REGISTER, ALLOC_GATE,
    ALLOC_PAYLOAD, PREPARE, READ_CONTROL, BUILD_GATE, BUILD_PAYLOAD,
    WRITE_PAYLOAD, WRITE_GATE, PUBLISH, SECOND_PUBLISH, CLOSED,
    ABSENT, BAD_OPERATION, BAD_MODE, BAD_EXPLOIT, NULL_RESULT,
    UNINITIALIZED, ACTIVE, INFLIGHT, QUARANTINED, LOOKUP_STATE, NULL_CONTROL,
    RESTORE_READ, RESTORE_MISMATCH, RESTORE_WRITE,
    STATE_ONLY, PUBLISH_REVOKE_FAIL, STATE_ORANGE, STATE_YELLOW, STATE_RED,
    STATE_NEW_ALIAS, STATE_SECURITY_ALIAS, BIND_ARGUMENT, BIND_DUPLICATE, BIND_ANCHOR,
    BIND_CFI, BIND_CFI_EMPTY, INIT_ARGUMENT, INIT_DUPLICATE, PROVIDER_REGISTER,
    REVOKE_ARGUMENT, REVOKE_CONTEXT, REVOKE_BINDING, REVOKE_PENDING,
    CLOSE_ARGUMENT, CLOSE_PENDING, REVOKE_OK, CLOSE_OK,
};
struct test_case {
    const char *name, *stage;
    enum failure failure;
    int error, code, entry, cleanup;
    u32 prefix, instruction;
};
static const struct test_case cases[] = {
    {"success", NULL, NONE, 0, 0, -1, 0, 0, 0xd503201f},
    {"pac-success", NULL, NONE, 0, 0, -1, 0, 0xd503233f, 0xd503201f},
    {"read-entry", "read-entry", READ_ENTRY, -EFAULT, -19987, 0, 0, 0, 0},
    {"read-prefix", "read-prefix", READ_PREFIX, -EFAULT, -19987, 0, 0, 0xd503233f, 0},
    {"rejected-insn", "instruction", REJECT_INSN, -EOPNOTSUPP, -19971, 0, 0, 0, 0xd2800000},
    {"pac-then-bti", "instruction", REJECT_AFTER_PAC, -EOPNOTSUPP, -19971, 0, 0, 0xd503233f, 0xd503245f},
    {"lookup", "lookup", LOOKUP, -EFAULT, -19987, 0, 0, 0, 0},
    {"read-state", "read-state", READ_STATE, -EFAULT, -19987, 0, 0, 0, 0},
    {"write-state", "write-state", WRITE_STATE, -EFAULT, -19987, 0, 0, 0, 0},
    {"verify-state", "verify-state", VERIFY_STATE, -EIO, -19987, 0, 0, 0, 0},
    {"register", "register", REGISTER, -EOPNOTSUPP, -19971, -1, 0, 0, 0},
    {"alloc-gate", "alloc-gate", ALLOC_GATE, -EOPNOTSUPP, -19971, 0, 0, 0, 0xd503201f},
    {"alloc-payload", "alloc-payload", ALLOC_PAYLOAD, -ENOMEM, -19987, 0, 0, 0, 0xd503201f},
    {"prepare", "prepare", PREPARE, -EOPNOTSUPP, -19971, 0, 0, 0, 0xd503201f},
    {"read-control", "read-control", READ_CONTROL, -EFAULT, -19987, 0, 0, 0, 0xd503201f},
    {"build-gate", "build-gate", BUILD_GATE, -EOPNOTSUPP, -19971, 0, 0, 0, 0xd503201f},
    {"build-payload", "build-payload", BUILD_PAYLOAD, -EINVAL, -19987, 0, 0, 0, 0xd503201f},
    {"write-payload", "write-payload", WRITE_PAYLOAD, -EIO, -19987, 0, 0, 0, 0xd503201f},
    {"write-gate", "write-gate", WRITE_GATE, -EIO, -19987, 0, 0, 0, 0xd503201f},
    {"publish", "publish", PUBLISH, -EOPNOTSUPP, -19971, 0, 0, 0, 0xd503201f},
    {"second-publish", "publish", SECOND_PUBLISH, -EOPNOTSUPP, -19971, 1, 0, 0, 0xd503201f},
    {"cleanup-pending", "alloc-gate", ALLOC_GATE, -EOPNOTSUPP, -19971, 0, -EINPROGRESS, 0, 0xd503201f},
    {"cleanup-quarantine", "alloc-gate", ALLOC_GATE, -EOPNOTSUPP, -19971, 0, -EIO, 0, 0xd503201f},
    {"closed-admission", "admission", CLOSED, -ESHUTDOWN, -19987, -1, 0, 0, 0},
    {"no-guard", NULL, ABSENT, 0, 0, -1, 0, 0, 0},
    {"bti-pac-success", NULL, NONE, 0, 0, -1, 0, 0xd503245f, 0xd503233f},
    {"pacibsp-success", NULL, NONE, 0, 0, -1, 0, 0xd503237f, 0xd503201f},
    {"paciaz-success", NULL, NONE, 0, 0, -1, 0, 0xd503231f, 0xd503201f},
    {"pacibz-success", NULL, NONE, 0, 0, -1, 0, 0xd503235f, 0xd503201f},
    {"bad-operation", "operation", BAD_OPERATION, -EINVAL, -19987, -1, 0, 0, 0},
    {"bad-mode", "parameters", BAD_MODE, -EINVAL, -19987, -1, 0, 0, 0},
    {"bad-exploit", "parameters", BAD_EXPLOIT, -EINVAL, -19987, -1, 0, 0, 0},
    {"null-result", "result-null", NULL_RESULT, -EINVAL, 0, -1, 0, 0, 0},
    {"uninitialized", "admission", UNINITIALIZED, -ESHUTDOWN, -19987, -1, 0, 0, 0},
    {"active-admission", "admission", ACTIVE, -EBUSY, -19987, -1, 0, 0, 0},
    {"inflight-admission", "admission", INFLIGHT, -EBUSY, -19987, -1, 0, 0, 0},
    {"quarantined-admission", "admission", QUARANTINED, -ESHUTDOWN, -19987, -1, 0, 0, 0},
    {"lookup-state", "lookup-state", LOOKUP_STATE, -EFAULT, -19987, 0, 0, 0, 0},
    {"null-control", "read-control", NULL_CONTROL, -EFAULT, -19987, 0, 0, 0, 0xd503201f},
    {"restore-read", "publish", RESTORE_READ, -EOPNOTSUPP, -19971, 0, -EFAULT, 0, 0xd503201f},
    {"restore-mismatch", "publish", RESTORE_MISMATCH, -EOPNOTSUPP, -19971, 0, -ESTALE, 0, 0xd503201f},
    {"restore-write", "publish", RESTORE_WRITE, -EOPNOTSUPP, -19971, 0, -EIO, 0, 0xd503201f},
    {"state-only", NULL, STATE_ONLY, 0, 0, -1, 0, 0, 0},
    {"cleanup-revoke", "publish", PUBLISH_REVOKE_FAIL, -EOPNOTSUPP, -19971, 0, -EIO, 0, 0xd503201f},
    {"state-already-orange", NULL, STATE_ORANGE, 0, 0, -1, 0, 0, 0},
    {"state-yellow", NULL, STATE_YELLOW, 0, 0, -1, 0, 0, 0},
    {"state-red", NULL, STATE_RED, 0, 0, -1, 0, 0, 0},
    {"state-new-alias", NULL, STATE_NEW_ALIAS, 0, 0, -1, 0, 0, 0},
    {"state-security-alias", NULL, STATE_SECURITY_ALIAS, 0, 0, -1, 0, 0, 0},
    {"bind-argument", "bind", BIND_ARGUMENT, -EINVAL, 0, -1, 0, 0, 0},
    {"bind-duplicate", "bind", BIND_DUPLICATE, -EALREADY, 0, -1, 0, 0, 0},
    {"bind-anchor", "bind-anchor", BIND_ANCHOR, -ENOENT, 0, -1, 0, 0, 0},
    {"bind-cfi", "bind-cfi", BIND_CFI, -ENOENT, 0, -1, 0, 0, 0},
    {"bind-cfi-empty", "bind-cfi", BIND_CFI_EMPTY, -ENOENT, 0, -1, 0, 0, 0},
    {"init-argument", "init", INIT_ARGUMENT, -EINVAL, 0, -1, 0, 0, 0},
    {"init-duplicate", "init", INIT_DUPLICATE, -EALREADY, 0, -1, 0, 0, 0},
    {"provider-register", "provider-register", PROVIDER_REGISTER, -EOPNOTSUPP, 0, -1, 0, 0, 0},
    {"revoke-argument", "revoke-effects", REVOKE_ARGUMENT, -EINVAL, 0, -1, 0, 0, 0},
    {"revoke-context", "revoke-context", REVOKE_CONTEXT, -ESTALE, 0, -1, 0, 0, 0},
    {"revoke-binding", "revoke-binding", REVOKE_BINDING, -ESTALE, 0, -1, 0, 0, 0},
    {"revoke-pending", "revoke-pending", REVOKE_PENDING, -EINPROGRESS, 0, -1, 0, 0, 0},
    {"close-argument", "close-effects", CLOSE_ARGUMENT, -EINVAL, 0, -1, 0, 0, 0},
    {"close-pending", "close-pending", CLOSE_PENDING, -EINPROGRESS, 0, -1, 0, 0, 0},
    {"revoke-ok", NULL, REVOKE_OK, 0, 0, -1, 0, 0, 0},
    {"close-ok", NULL, CLOSE_OK, 0, 0, -1, 0, 0, 0},
};
static const struct test_case *test;
static char diagnostic[8192];
static u32 targets[2][4], boot_state;
static maplesu_publication_control_v3 controls[2];
static unsigned allocated, prepared, written, published, aborted, revoked, state_reads, state_writes, assertions, failures;
static int target_count;

static bool restore_failure(void)
{ return test->failure >= RESTORE_READ && test->failure <= RESTORE_WRITE; }

void fixture_log(const char *format, ...)
{
    va_list args;
    size_t used = strlen(diagnostic);
    va_start(args, format);
    vsnprintf(diagnostic + used, sizeof(diagnostic) - used, format, args);
    va_end(args);
}
#define pr_warn(...) fixture_log(__VA_ARGS__)
static void *memchr_inv(const void *memory, int value, size_t count)
{
    const unsigned char *bytes = memory;
    for (size_t i = 0; i < count; ++i) if (bytes[i] != (unsigned char)value) return (void *)(bytes + i);
    return NULL;
}
static int copy_from_kernel_nofault(void *destination, const void *source, size_t bytes)
{
    if ((test->failure == READ_ENTRY && source == targets[0]) ||
        (test->failure == READ_PREFIX && source == targets[0] + 1) ||
        (test->failure == READ_CONTROL && source == controls)) return -EFAULT;
    if (source == &boot_state) {
        ++state_reads;
        if (test->failure == READ_STATE && state_reads == 1) return -EFAULT;
        if (test->failure == RESTORE_READ && state_reads == 3) return -EFAULT;
        if (test->failure == RESTORE_MISMATCH && state_reads == 3) {
            *(u8 *)destination = 2;
            return 0;
        }
        if (test->failure == VERIFY_STATE && state_reads == 2) {
            *(u8 *)destination = 0;
            return 0;
        }
    }
    memcpy(destination, source, bytes);
    return 0;
}
static int copy_to_kernel_nofault(void *destination, const void *source, size_t bytes)
{
    if (destination == &boot_state) ++state_writes;
    if (test->failure == WRITE_STATE && destination == &boot_state) return -EFAULT;
    if (test->failure == RESTORE_WRITE && destination == &boot_state && state_writes == 2) return -EFAULT;
    memcpy(destination, source, bytes);
    return 0;
}
static uintptr_t fixture_lookup(const char *name)
{
    if (test->failure == BIND_ANCHOR) return 0;
    if (!strcmp(name, "schedule_work")) return 0x1000;
    if (target_count && !strcmp(name, "oplus_exe_block_ret_handler"))
        return test->failure == LOOKUP ? 1 : (uintptr_t)targets[0];
    if (!strcmp(name, "oplus_harden_pre_handler") && target_count == 2) return (uintptr_t)targets[1];
    const char *state_symbol = test->failure == STATE_NEW_ALIAS ? "oplus_secure_guard_new:g_boot_state" :
        test->failure == STATE_SECURITY_ALIAS ? "oplus_security_guard:g_boot_state" : "oplus_secure_guard:g_boot_state";
    if ((target_count || test->failure == STATE_ONLY) && !strcmp(name, state_symbol))
        return test->failure == LOOKUP_STATE ? 1 : (uintptr_t)&boot_state;
    return 0;
}
static int fixture_resolve(const char *name, const void *reference, uintptr_t *address)
{ (void)name; (void)reference; *address = test->failure == BIND_CFI_EMPTY ? 0 : 0x2000; return test->failure == BIND_CFI ? -EOPNOTSUPP : 0; }
int msu_early_fixed_provider_register(u32 first, u32 last, struct msu_early_fixed_provider *provider)
{ (void)first; (void)last; (void)provider; return test->failure == PROVIDER_REGISTER ? -EOPNOTSUPP : 0; }
static int msu_runtime_service_register(const struct msu_runtime_service_descriptor *descriptor, u64 *service)
{ (void)descriptor; *service = test->failure == REGISTER ? 0 : 41; return test->failure == REGISTER ? test->error : 0; }
static int msu_runtime_service_alloc(const maplesu_host_instance *host, u64 service, const void *owner,
    u32 bytes, bool code, u64 entry, maplesu_response_owner_v3 *response)
{
    (void)host; (void)service; (void)owner; (void)bytes; (void)code; (void)entry;
    memset(response, 0, sizeof(*response));
    ++allocated;
    if ((test->failure == ALLOC_GATE && allocated == 1) ||
        (test->failure == ALLOC_PAYLOAD && allocated == 2)) return response->status = test->error;
    response->result = (u64)(uintptr_t)targets[(allocated - 1) / 2] + (allocated % 2 ? 0x1000 : 0x2000);
    response->metadata_address = allocated;
    response->metadata_length = MAPLESU_EFFECT_ALLOCATED;
    return 0;
}
static int msu_runtime_service_prepare(const maplesu_host_instance *host, u64 service, const void *owner,
    const maplesu_publication_prepare_v3 *prepare, const maplesu_publication_member_v3 *members,
    maplesu_response_owner_v3 *response)
{
    (void)host; (void)service; (void)owner; (void)members;
    memset(response, 0, sizeof(*response));
    unsigned index = prepared++;
    if (test->failure == PREPARE) return response->status = test->error;
    controls[index] = (maplesu_publication_control_v3){
        .publication_id = 73 + index, .enter_function = 0x110000, .leave_function = 0x111000,
        .payload_entry = prepare->payload_entry, .entry_address = prepare->entry_address,
        .resume_address = prepare->entry_address + 4, .schema = 1, .length = sizeof(controls[index]),
    };
    response->result = 73 + index;
    response->metadata_address = test->failure == NULL_CONTROL ? 0 : (u64)(uintptr_t)&controls[index];
    return 0;
}
static int fixture_gate_build(u32 *output, u32 capacity, u64 base,
    const maplesu_publication_control_v3 *control, u32 instruction, u32 prefix, u32 *length)
{
    if (test->failure == BUILD_GATE) { *length = 0; return test->error; }
    return msu_su_gate_build(output, capacity, base, control, instruction, prefix, length);
}
static int fixture_payload_build(u32 *output, u32 capacity, u64 callback, u64 context)
{
    if (test->failure == BUILD_PAYLOAD) return test->error;
    return msu_su_payload_build(output, capacity, callback, context);
}
static int msu_runtime_service_write(const maplesu_host_instance *host, u64 service, const void *owner,
    u64 handle, u32 offset, const void *bytes, u32 length, maplesu_response_owner_v3 *response)
{
    (void)host; (void)service; (void)owner; (void)handle; (void)offset; (void)bytes; (void)length;
    memset(response, 0, sizeof(*response));
    ++written;
    if ((test->failure == WRITE_PAYLOAD && written == 1) ||
        (test->failure == WRITE_GATE && written == 2)) return response->status = test->error;
    response->metadata_length = MAPLESU_EFFECT_WRITTEN;
    return 0;
}
static int msu_runtime_service_publish(const maplesu_host_instance *host, u64 service, const void *owner,
    u64 publication, maplesu_response_owner_v3 *response)
{
    (void)host; (void)service; (void)owner; (void)publication;
    memset(response, 0, sizeof(*response));
    ++published;
    if (test->failure == PUBLISH || test->failure == PUBLISH_REVOKE_FAIL || restore_failure() || (test->failure == SECOND_PUBLISH && published == 2))
        return response->status = test->error;
    response->metadata_length = MAPLESU_EFFECT_WRITTEN | MAPLESU_EFFECT_PUBLICATION_PUBLISHED;
    return 0;
}
static int msu_runtime_service_abort_unexposed(const maplesu_host_instance *host, u64 service,
    const void *owner, u32 *effects)
{
    (void)host; (void)service; (void)owner; ++aborted;
    *effects = test->cleanup == -EINPROGRESS ? MAPLESU_EFFECT_PENDING : 0;
    return test->cleanup;
}
static int msu_runtime_service_revoke(const maplesu_host_instance *host, u64 service, u32 *effects)
{ (void)host; (void)service; ++revoked; *effects = 0; return restore_failure() ? 0 : test->cleanup; }
#define msu_su_gate_build fixture_gate_build
#define msu_su_payload_build fixture_payload_build
#include "oem.inc"
#undef msu_su_gate_build
#undef msu_su_payload_build

#define CHECK(condition) do { ++assertions; if (!(condition)) { ++failures; \
    fprintf(stderr, "line=%d failed: %s\n", __LINE__, #condition); } } while (0)

static const char *failure_class(const char *stage)
{
    if (!strncmp(stage, "read-", 5)) return "read";
    if (!strncmp(stage, "lookup", 6)) return "symbol";
    if (!strcmp(stage, "instruction")) return "instruction";
    if (!strcmp(stage, "write-state")) return "write";
    if (!strcmp(stage, "verify-state")) return "verify";
    if (!strncmp(stage, "build-", 6)) return "emitter";
    if (!strcmp(stage, "admission")) return "admission";
    if (!strcmp(stage, "operation") || !strcmp(stage, "parameters") || !strcmp(stage, "result-null"))
        return "argument";
    return "runtime";
}

static int lifecycle_case(void)
{
    const maplesu_host_instance host = {1, 2}, wrong_host = {3, 4};
    const unsigned char generation[16] = {1};
    struct msu_deployment_namespace_record deployment = {
        .magic = MSU_DEPLOYMENT_NAMESPACE_MAGIC, .schema = MSU_DEPLOYMENT_NAMESPACE_SCHEMA,
        .bytes = sizeof(deployment),
    };
    memcpy(deployment.name, "Abcd0123456789ef", sizeof(deployment.name));
    u32 effects = 0;
    int error;
    const char *stage;
    if (test->failure <= BIND_CFI_EMPTY) {
        stage = "bind";
        if (test->failure == BIND_DUPLICATE) {
            CHECK(msu_early_oem_target_bind(fixture_lookup, fixture_resolve) == 0);
            diagnostic[0] = 0;
        }
        error = msu_early_oem_target_bind(test->failure == BIND_ARGUMENT ? NULL : fixture_lookup, fixture_resolve);
    } else {
        CHECK(msu_early_oem_target_bind(fixture_lookup, fixture_resolve) == 0);
        diagnostic[0] = 0;
        error = msu_early_oem_init(test->failure == INIT_ARGUMENT ? NULL : &host, &deployment, generation);
        stage = "init";
        if (test->failure != INIT_ARGUMENT && test->failure != PROVIDER_REGISTER) {
            CHECK(error == 0);
            diagnostic[0] = 0;
            if (test->failure == INIT_DUPLICATE)
                error = msu_early_oem_init(&host, &deployment, generation);
            else {
                if (test->failure == REVOKE_PENDING || test->failure == CLOSE_PENDING)
                    oem.operations[1].inflight = 1;
                if (test->failure == CLOSE_ARGUMENT || test->failure == CLOSE_PENDING || test->failure == CLOSE_OK) {
                    stage = "close";
                    error = msu_early_oem_close(test->failure == CLOSE_ARGUMENT ? NULL : &effects);
                } else {
                    stage = "revoke";
                    error = msu_early_oem_revoke(test->failure == REVOKE_CONTEXT ? (void *)1 : NULL,
                        test->failure == REVOKE_BINDING ? &wrong_host : &host,
                        generation, test->failure == REVOKE_ARGUMENT ? NULL : &effects);
                }
            }
        }
    }
    CHECK(error == test->error);
    u32 expected_effects = test->failure == REVOKE_PENDING || test->failure == CLOSE_PENDING ? MAPLESU_EFFECT_PENDING :
        test->failure == REVOKE_OK || test->failure == CLOSE_OK ? MAPLESU_EFFECT_RELEASED : 0;
    CHECK(effects == expected_effects);
    unsigned long long attempt = 0;
    char expected[256];
    const char *record = strstr(diagnostic, "MapleSU OEM lifecycle:");
    CHECK(record && sscanf(record, "MapleSU OEM lifecycle: attempt=%llu", &attempt) == 1 && attempt);
    snprintf(expected, sizeof(expected), "MapleSU OEM lifecycle: attempt=%llu stage=%s error=%d effects=%08x\n",
        attempt, stage, error, effects);
    CHECK(strstr(diagnostic, expected) != NULL);
    if (test->stage) {
        snprintf(expected, sizeof(expected), "stage=%s entry=-1 symbol=-1 errno=%d", test->stage,
            test->failure == BIND_CFI ? -EOPNOTSUPP : test->error);
        CHECK(strstr(diagnostic, expected) != NULL);
        snprintf(expected, sizeof(expected), "MapleSU OEM failure: attempt=%llu operation=0 ", attempt);
        CHECK(strstr(diagnostic, expected) != NULL);
    } else CHECK(strstr(diagnostic, "MapleSU OEM failure:") == NULL);
    CHECK(strstr(diagnostic, "address=") == NULL && strstr(diagnostic, "0x") == NULL &&
        strstr(diagnostic, "host=") == NULL && strstr(diagnostic, "handle=") == NULL && strstr(diagnostic, "generation=") == NULL);
    fputs(diagnostic, stdout);
    printf("RECEIPT {\"return\":%d,\"effects\":%u,\"bound\":%d,\"initialized\":%d,\"closed\":%d}\n",
        error, effects, oem.bound, oem.initialized, oem.closed);
    printf("case=%s assertions=%u failures=%u\n", test->name, assertions, failures);
    return failures ? 1 : 0;
}

int main(int argc, char **argv)
{
    if (argc != 2) return 2;
    if (!strcmp(argv[1], "--list")) {
        for (size_t i = 0; i < ARRAY_SIZE(cases); ++i) puts(cases[i].name);
        return 0;
    }
    for (size_t i = 0; i < ARRAY_SIZE(cases); ++i)
        if (!strcmp(argv[1], cases[i].name)) test = &cases[i];
    if (!test) return 2;
    if (test->failure >= BIND_ARGUMENT) return lifecycle_case();
    target_count = test->failure == ABSENT || test->failure == STATE_ONLY ? 0 : (test->failure == SECOND_PUBLISH ? 2 : 1);
    for (int i = 0; i < target_count; ++i) {
        targets[i][0] = test->prefix ? test->prefix : 0xd503201f;
        targets[i][1] = test->prefix && test->instruction ? test->instruction : 0xd503201f;
    }
    if (test->failure == REJECT_INSN) targets[0][0] = test->instruction;
    if (test->failure == REJECT_AFTER_PAC) targets[0][1] = test->instruction;
    const u32 original_state = test->failure == STATE_ORANGE ? 1 : test->failure == STATE_YELLOW ? 2 :
        test->failure == STATE_RED ? 3 : 0;
    boot_state = original_state;
    const maplesu_host_instance host = {1, 2};
    const unsigned char generation[16] = {1};
    struct msu_deployment_namespace_record deployment = {
        .magic = MSU_DEPLOYMENT_NAMESPACE_MAGIC, .schema = MSU_DEPLOYMENT_NAMESPACE_SCHEMA,
        .bytes = sizeof(deployment),
    };
    memcpy(deployment.name, "Abcd0123456789ef", sizeof(deployment.name));
    CHECK(msu_early_oem_target_bind(fixture_lookup, fixture_resolve) == 0);
    CHECK(msu_early_oem_init(&host, &deployment, generation) == 0);
    if (test->failure == CLOSED) oem.closed = true;
    if (test->failure == UNINITIALIZED) oem.initialized = false;
    if (test->failure == ACTIVE) oem.operations[1].active = true;
    if (test->failure == INFLIGHT) oem.operations[1].inflight = true;
    if (test->failure == QUARANTINED) oem.operations[1].quarantined = true;
    const u32 operation = test->failure == BAD_OPERATION ? 99 : MSU_EARLY_FIXED_OEM_OPLUS_GUARD;
    struct msu_early_fixed_result result = {0};
    int error = msu_early_oem_operation(operation,
        test->failure == BAD_MODE ? MAPLESU_EARLY_FIXED_MODE_MAX + 1 : 0,
        test->failure == BAD_EXPLOIT ? MAPLESU_EARLY_FIXED_EXPLOIT_MAX + 1 : 0,
        0, test->failure == NULL_RESULT ? NULL : &result);
    CHECK(error == test->error);
    CHECK(result.code == test->code);
    CHECK(result.native_errno == (test->failure == NULL_RESULT ? 0 : -test->error));
    CHECK(result.values[0] == (test->error ? 0U : (u64)target_count));
    CHECK(result.values[1] == 0 && result.values[2] == 0);
    CHECK(test->failure == NULL_RESULT || (result.effects & MSU_EARLY_FIXED_EFFECT_ATTEMPTED));
    CHECK(!!oem.operations[1].inflight == (test->failure == INFLIGHT));
    CHECK(oem.closed == (test->cleanup != 0 || test->failure == CLOSED));
    CHECK(oem.operations[1].quarantined == (test->failure == QUARANTINED ||
        (test->cleanup != 0 && test->cleanup != -EINPROGRESS)));
    CHECK(boot_state == (restore_failure() ? 1U : (test->error || test->failure == ABSENT ? original_state : 1U)));
    if (test->failure == STATE_ORANGE) CHECK(state_writes == 0);
    if (test->failure == ABSENT) CHECK(allocated == 0 && prepared == 0 && written == 0 && published == 0 &&
        state_reads == 0 && state_writes == 0 && oem.operations[1].service == 0);
    if (test->cleanup) CHECK(result.effects & MSU_EARLY_FIXED_EFFECT_PENDING);
    if (test->cleanup == -EIO) CHECK(result.effects & MSU_EARLY_FIXED_EFFECT_QUARANTINED);
    if (test->failure == SECOND_PUBLISH) CHECK(result.effects & MSU_EARLY_FIXED_EFFECT_APPLIED);
    if (test->failure == PUBLISH || test->failure == PUBLISH_REVOKE_FAIL || test->failure == SECOND_PUBLISH || restore_failure()) CHECK(revoked == 1 && aborted == 0);
    if (test->error && allocated && !published) CHECK(aborted == 1 && revoked == 0);
    const char *begin = strstr(diagnostic, "MapleSU OEM begin:");
    unsigned long long attempt = 0;
    unsigned logged_operation = 0;
    CHECK(begin && sscanf(begin, "MapleSU OEM begin: attempt=%llu operation=%u", &attempt, &logged_operation) == 2);
    CHECK(attempt && logged_operation == operation);
    char outcome[256];
    snprintf(outcome, sizeof(outcome),
        "MapleSU OEM result: attempt=%llu operation=%u return=%d code=%" PRId64 " native_errno=%d effects=%08x",
        attempt, operation, error, result.code, result.native_errno, result.effects);
    CHECK(strstr(diagnostic, outcome) != NULL);
    if (state_reads && test->failure != READ_STATE) {
        snprintf(outcome, sizeof(outcome), "MapleSU OEM state: attempt=%llu operation=%u stage=collected index=%u original=%u replacement=1\n", attempt, operation,
            test->failure == STATE_NEW_ALIAS ? 1U : test->failure == STATE_SECURITY_ALIAS ? 2U : 0U, original_state);
        CHECK(strstr(diagnostic, outcome) != NULL);
    }
    if (test->stage) {
        char expected[512];
        unsigned prefix_kind = !test->prefix ? 0 : (test->prefix & 0xffffff3fU) == 0xd503241fU ? 2 : 1;
        snprintf(expected, sizeof(expected),
            "MapleSU OEM failure: attempt=%llu operation=%u class=%s stage=%s entry=%d symbol=%d errno=%d prefix=%08x insn=%08x prefix_kind=%u\n",
            attempt, operation, failure_class(test->stage), test->stage, test->entry,
            test->entry, test->error, test->prefix, test->instruction, prefix_kind);
        CHECK(strstr(diagnostic, expected) != NULL);
        if (state_reads) {
            snprintf(expected, sizeof(expected),
                "MapleSU OEM cleanup: attempt=%llu operation=%u error=%d cleanup_error=%d effects=%08x\n",
                attempt, operation, test->error, test->cleanup, result.effects);
            CHECK(strstr(diagnostic, expected) != NULL);
        }
        if (restore_failure()) {
            const char *stage = test->failure == RESTORE_READ ? "restore-read" :
                test->failure == RESTORE_MISMATCH ? "restore-mismatch" : "restore-write";
            snprintf(expected, sizeof(expected), "class=cleanup stage=%s entry=0 symbol=0 errno=%d", stage, test->cleanup);
            CHECK(strstr(diagnostic, expected) != NULL);
        }
        if (test->cleanup && !restore_failure())
            CHECK(strstr(diagnostic, test->failure == PUBLISH_REVOKE_FAIL ?
                "class=cleanup stage=service-revoke" : "class=cleanup stage=service-abort") != NULL);
    } else CHECK(strstr(diagnostic, "MapleSU OEM failure:") == NULL);
    CHECK(strstr(diagnostic, "address=") == NULL && strstr(diagnostic, "0x") == NULL &&
        strstr(diagnostic, "host=") == NULL && strstr(diagnostic, "handle=") == NULL && strstr(diagnostic, "generation=") == NULL);
    fputs(diagnostic, stdout);
    printf("RECEIPT {\"return\":%d,\"code\":%" PRId64 ",\"native_errno\":%d,\"effects\":%u,"
           "\"values\":[%" PRIu64 ",%" PRIu64 ",%" PRIu64 "],"
           "\"state_byte\":%u,\"active\":%d,\"closed\":%d,\"quarantined\":%d,"
           "\"service_retained\":%d,\"abort_calls\":%u,\"revoke_calls\":%u}\n",
        error, result.code, result.native_errno, result.effects,
        result.values[0], result.values[1], result.values[2], boot_state,
        oem.operations[1].active, oem.closed, oem.operations[1].quarantined,
        oem.operations[1].service != 0, aborted, revoked);
    if (test->failure == ABSENT || test->failure == NONE || test->failure == REJECT_INSN) {
        struct msu_early_fixed_result next;
        size_t used = strlen(diagnostic);
        int next_error = msu_early_oem_operation(MSU_EARLY_FIXED_OEM_OPLUS_INTE, 0, 0, 0, &next);
        unsigned long long next_attempt = 0;
        const char *next_begin = strstr(diagnostic + used, "MapleSU OEM begin:");
        CHECK(next_error == 0 && next.code == 0 && next.values[0] == 0 && !oem.closed);
        CHECK(next_begin && sscanf(next_begin, "MapleSU OEM begin: attempt=%llu", &next_attempt) == 1 && next_attempt > attempt);
        fputs(diagnostic + used, stdout);
    }
    printf("case=%s assertions=%u failures=%u\n", test->name, assertions, failures);
    return failures ? 1 : 0;
}
