// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "cJSON.h"
#include "../../../sdk/sdk/src/module/su_redirect_tu/su_auth_result_private.h"
#include "../../../sdk/sdk/src/module/su_redirect_tu/su_uid_write_result_private.h"
#include <cerrno>
#include <new>
#include <string>

namespace maplesu::ultra {

inline cJSON* write_authorization_result(cJSON* root, const su_auth::ResultV1& result) {
    if (!root) return nullptr;
    cJSON* data = cJSON_GetObjectItemCaseSensitive(root, "data");
    if (!data) {
        data = cJSON_CreateObject();
        if (!data) return nullptr;
        if (!cJSON_AddItemToObject(root, "data", data)) { cJSON_Delete(data); return nullptr; }
    }
    cJSON_DeleteItemFromObjectCaseSensitive(data, "authorizationResult");
    cJSON* detail = cJSON_AddObjectToObject(data, "authorizationResult");
    if (!detail) return nullptr;
    const bool available = (result.flags & su_auth::kResultAvailable) != 0;
    // Publish commit facts before optional diagnostics; a later allocation failure
    // leaves partial facts attached, but never reports a complete/successful receipt.
    if (!cJSON_AddNumberToObject(detail, "schemaVersion", 1) ||
        !cJSON_AddBoolToObject(detail, "operationResultAvailable", available) ||
        !cJSON_AddNumberToObject(detail, "operation", result.operation) ||
        !cJSON_AddStringToObject(detail, "resultCode", std::to_string(result.resultCode).c_str()) ||
        !cJSON_AddNumberToObject(detail, "commitState", result.commitState) ||
        !cJSON_AddNumberToObject(detail, "restoreState", result.restoreState) ||
        !cJSON_AddNumberToObject(detail, "deliveryState", result.deliveryState)) return nullptr;
    if (available) {
        if (!cJSON_AddStringToObject(detail, "primaryErrorCode", std::to_string(result.primaryErrorCode).c_str()) ||
            !cJSON_AddNumberToObject(detail, "primaryPhase", result.primaryPhase) ||
            !cJSON_AddNumberToObject(detail, "recoveryCount", result.recoveryCount) ||
            !cJSON_AddNumberToObject(detail, "recoveryTotal", result.recoveryTotal)) return nullptr;
        cJSON* recovery = cJSON_AddArrayToObject(detail, "recovery");
        if (!recovery) return nullptr;
        for (size_t index = 0; index < result.recoveryCount && index < result.recovery.size(); ++index) {
            cJSON* record = cJSON_CreateObject();
            if (!record) return nullptr;
            if (!cJSON_AddItemToArray(recovery, record)) { cJSON_Delete(record); return nullptr; }
            if (!cJSON_AddNumberToObject(record, "phase", result.recovery[index].phase) ||
                !cJSON_AddStringToObject(record, "errorCode", std::to_string(result.recovery[index].errorCode).c_str())) return nullptr;
        }
    }
    cJSON* transport = cJSON_AddObjectToObject(detail, "transport");
    if (!transport || !cJSON_AddNumberToObject(transport, "status", result.transportStatus) ||
        !cJSON_AddNumberToObject(transport, "errno", result.transportErrno) ||
        !cJSON_AddNumberToObject(transport, "childWaitStatus", result.childWaitStatus) ||
        !cJSON_AddBoolToObject(transport, "valid", result.childWaitStatusValid != 0) ||
        !cJSON_AddBoolToObject(detail, "diagnosticsComplete", available && !(result.flags & su_auth::kRecoveryOverflow))) return nullptr;
    // Optional child evidence is independent of the public result/commit ABI.
    // Omit it on JSON allocation failure without changing the business receipt.
    const int diagnostic_errno = errno;
    const auto native = su_auth::current_uid_write_diagnostic();
    cJSON* diagnostic = cJSON_CreateObject();
    if (diagnostic) {
        try {
        bool complete = cJSON_AddNumberToObject(diagnostic, "schemaVersion", 1) &&
            cJSON_AddBoolToObject(diagnostic, "available", native.available != 0);
        if (complete && native.available) {
            complete = cJSON_AddNumberToObject(diagnostic, "actionStage", native.actionStage) &&
                cJSON_AddStringToObject(diagnostic, "actionCode", std::to_string(native.actionCode).c_str()) &&
                cJSON_AddNumberToObject(diagnostic, "actionErrno", native.actionErrno) &&
                cJSON_AddNumberToObject(diagnostic, "authMode", native.authMode) &&
                cJSON_AddNumberToObject(diagnostic, "syncAttemptCount", native.syncAttemptCount) &&
                cJSON_AddStringToObject(diagnostic, "syncCode", std::to_string(native.syncCode).c_str()) &&
                cJSON_AddNumberToObject(diagnostic, "syncErrno", native.syncErrno) &&
                cJSON_AddNumberToObject(diagnostic, "managementStatus", native.managementStatus) &&
                cJSON_AddNumberToObject(diagnostic, "managementEffects", native.managementEffects) &&
                cJSON_AddStringToObject(diagnostic, "managementResult", std::to_string(native.managementResult).c_str()) &&
                cJSON_AddNumberToObject(diagnostic, "managementCommand", native.managementCommand) &&
                cJSON_AddBoolToObject(diagnostic, "managementCompleted", native.managementCompleted != 0) &&
                cJSON_AddBoolToObject(diagnostic, "managementHasHandle", native.managementHasHandle != 0) &&
                cJSON_AddStringToObject(diagnostic, "closeCode", std::to_string(native.closeCode).c_str()) &&
                cJSON_AddNumberToObject(diagnostic, "closeErrno", native.closeErrno) &&
                cJSON_AddBoolToObject(diagnostic, "closeCompleted", native.closeCompleted != 0);
        }
        if (!complete || !cJSON_AddItemToObject(detail, "nativeDiagnostic", diagnostic))
            cJSON_Delete(diagnostic);
        } catch (const std::bad_alloc&) {
            cJSON_Delete(diagnostic);
        }
    }
    errno = diagnostic_errno;
    return data;
}

// Other operation data is invalid after the outer process guard fails. The
// explicit result still records what that same operation reported before it failed.
inline void retain_authorization_result_on_process_failure(cJSON* root) {
    cJSON* data = cJSON_GetObjectItemCaseSensitive(root, "data");
    cJSON* detail = cJSON_GetObjectItemCaseSensitive(data, "authorizationResult");
    if (!cJSON_IsObject(detail)) {
        cJSON_DeleteItemFromObjectCaseSensitive(root, "data");
        return;
    }
    for (cJSON* item = data->child; item;) {
        cJSON* next = item->next;
        if (item != detail) cJSON_Delete(cJSON_DetachItemViaPointer(data, item));
        item = next;
    }
}

} // namespace maplesu::ultra
