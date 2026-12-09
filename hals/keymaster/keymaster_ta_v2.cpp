/*
 * Qualcomm QTI Keymaster TA v2 (>= 2.15) wire protocol implementation.
 *
 * Corresponds to:
 *   _INIT_1      @ 0x10163c -> s_new_ec_ops map (BSS 0x10e120..0x10e137)
 *   FUN_00107ed4 -> serialize_param()
 *   FUN_00108088 -> km_generate_key_new()
 *   FUN_0010835c -> parse_kmkd_characteristics()
 *   FUN_00108838 -> km_get_key_characteristics_new()
 *   FUN_00108ae0 -> km_import_key_new()
 *   FUN_00108fa8 -> km_export_key_new()
 *   FUN_00109354 -> km_begin_new()
 *   FUN_001097c0 -> km_abort_new()
 *   FUN_001099d8 -> km_update_new()
 *   FUN_00109d50 -> km_finish_new()
 *   FUN_0010a498 -> km_delete_key_new()
 *   FUN_0010a644 -> km_delete_all_keys_new()
 */

#include "keymaster_qti.h"

#include <map>
#include <mutex>
#include <stdlib.h>
#include <string.h>

#include <android/log.h>

#define KM_LOGE(...) __android_log_print(ANDROID_LOG_ERROR, QTI_KM_LOG_TAG, __VA_ARGS__)

namespace {

std::mutex s_new_ec_ops_mutex;
std::map<keymaster_operation_handle_t, keymaster_purpose_t> s_new_ec_ops;

void ec_op_insert(keymaster_operation_handle_t op, keymaster_purpose_t purpose) {
    std::lock_guard<std::mutex> lock(s_new_ec_ops_mutex);
    s_new_ec_ops.insert({op, purpose});
}

void ec_op_erase(keymaster_operation_handle_t op) {
    std::lock_guard<std::mutex> lock(s_new_ec_ops_mutex);
    s_new_ec_ops.erase(op);
}

bool ec_op_take_if_purpose(keymaster_operation_handle_t op, keymaster_purpose_t expected) {
    std::lock_guard<std::mutex> lock(s_new_ec_ops_mutex);
    auto it = s_new_ec_ops.find(op);
    if (it != s_new_ec_ops.end() && it->second == expected) {
        s_new_ec_ops.erase(it);
        return true;
    }
    return false;
}

uint8_t* acquire_zeroed_sbuffer(km_handle_t* handle) {
    if (handle->qseecom == nullptr) {
        KM_LOGE("Qseecom handle NULL");
        KM_LOGE("req handle NULL");
        return nullptr;
    }
    if (handle->qseecom->ion_sbuffer == nullptr) {
        KM_LOGE("req handle NULL");
        return nullptr;
    }
    memset(handle->qseecom->ion_sbuffer, 0, QSEECOM_BUFFER_SIZE);
    return handle->qseecom->ion_sbuffer;
}

int send_ta_cmd(km_handle_t* handle,
                void* req,
                uint32_t req_len,
                void* resp,
                uint32_t resp_len) {
    if (handle->qseecom == nullptr) {
        KM_LOGE("Qseecom handle NULL");
        return KM_ERROR_UNKNOWN_ERROR;
    }
    return handle->send_cmd(handle->qseecom, req, req_len, resp, resp_len);
}

/* FUN_00107ed4: Serializes keymaster_key_param_t[] into packed 12-byte wire entries. */
keymaster_error_t serialize_param(const keymaster_key_param_t* params,
                                  uint8_t* out_buf,
                                  uint32_t count,
                                  uint32_t* in_out_bytes) {
    const uint64_t array_bytes = static_cast<uint64_t>(count) * sizeof(qti_km_key_param_t);
    uint32_t remaining = *in_out_bytes;
#ifndef QTI_PRESERVE_ORIG_BUGS
    if (array_bytes > remaining) {
        return KM_ERROR_INVALID_INPUT_LENGTH;
    }
    remaining -= static_cast<uint32_t>(array_bytes);
#endif

    uint32_t indirect_used = 0;
    uint8_t* indirect_base = out_buf + array_bytes;

    for (uint32_t i = 0; i < count; ++i) {
        const keymaster_key_param_t& src = params[i];
        qti_km_key_param_t dst;
        memset(&dst, 0, sizeof(dst));

        keymaster_tag_type_t tag_type = keymaster_tag_get_type(src.tag);
        switch (tag_type) {
            case KM_INVALID:
                return KM_ERROR_INVALID_TAG;
            case KM_ENUM:
            case KM_ENUM_REP:
            case KM_UINT:
            case KM_UINT_REP:
                dst.tag = src.tag;
                dst.enumerated = src.enumerated;
                break;
            case KM_ULONG:
            case KM_DATE:
            case KM_ULONG_REP:
                dst.tag = src.tag;
                dst.long_integer = src.long_integer;
                break;
            case KM_BOOL:
                dst.tag = src.tag;
                dst.boolean = src.boolean ? 1 : 0;
                break;
            case KM_BIGNUM:
            case KM_BYTES: {
                if (src.blob.data_length > remaining) {
                    return KM_ERROR_INVALID_INPUT_LENGTH;
                }
                if (src.blob.data_length > 0 && src.blob.data == nullptr) {
                    return KM_ERROR_UNEXPECTED_NULL_POINTER;
                }
                uint32_t blob_len = static_cast<uint32_t>(src.blob.data_length);
                remaining -= blob_len;
                dst.tag = src.tag;
                dst.blob.data_length = blob_len;
                if (blob_len > 0) {
                    memcpy(indirect_base + indirect_used, src.blob.data, blob_len);
                }
                dst.blob.offset = static_cast<uint32_t>(array_bytes) + indirect_used;
                indirect_used += blob_len;
                break;
            }
            default:
                continue;
        }

        memcpy(out_buf + static_cast<size_t>(i) * sizeof(qti_km_key_param_t),
               &dst, sizeof(dst));
    }

    *in_out_bytes = indirect_used;
    return KM_ERROR_OK;
}

/* FUN_0010835c: Unpacks KMKD binary blob header into keymaster_key_characteristics_t. */
keymaster_error_t parse_kmkd_characteristics(const uint8_t* blob_bytes,
                                             keymaster_key_characteristics_t* out) {
    if (out == nullptr) {
        return KM_ERROR_OK;
    }

    qti_km_kmkd_blob_t hdr;
    memcpy(&hdr, blob_bytes, sizeof(hdr));

    uint32_t hw_cap = hdr.hw_param_count;
    uint32_t sw_cap = hdr.sw_param_count;

    keymaster_key_param_t* hw = static_cast<keymaster_key_param_t*>(
        calloc(hw_cap > 0 ? hw_cap : 1, sizeof(keymaster_key_param_t)));
    if (hw == nullptr) {
        KM_LOGE("hw_enforced allocation failed: %u", hw_cap);
        return KM_ERROR_MEMORY_ALLOCATION_FAILED;
    }

    keymaster_key_param_t* sw = static_cast<keymaster_key_param_t*>(
        calloc(sw_cap > 0 ? sw_cap : 1, sizeof(keymaster_key_param_t)));
    if (sw == nullptr) {
        KM_LOGE("hw_enforced allocation failed: %u", sw_cap);
        free(hw);
        return KM_ERROR_MEMORY_ALLOCATION_FAILED;
    }

    uint32_t hi = 0;
    auto push_hw_enum = [&](keymaster_tag_t tag, uint32_t val) {
        if (hi < hw_cap) {
            hw[hi].tag = tag;
            hw[hi].enumerated = val;
            ++hi;
        }
    };
    auto push_hw_uint = [&](keymaster_tag_t tag, uint32_t val) {
        if (hi < hw_cap) {
            hw[hi].tag = tag;
            hw[hi].integer = val;
            ++hi;
        }
    };
    auto push_hw_ulong = [&](keymaster_tag_t tag, uint64_t val) {
        if (hi < hw_cap) {
            hw[hi].tag = tag;
            hw[hi].long_integer = val;
            ++hi;
        }
    };
    auto push_hw_bool = [&](keymaster_tag_t tag, uint8_t val) {
        if (hi < hw_cap) {
            hw[hi].tag = tag;
            hw[hi].boolean = (val != 0);
            ++hi;
        }
    };

    uint32_t n_purpose = hdr.purpose_count <= 5 ? hdr.purpose_count : 5;
    for (uint32_t i = 0; i < n_purpose; ++i) {
        push_hw_enum(KM_TAG_PURPOSE, hdr.purpose[i]);
    }
    uint32_t n_mode = hdr.block_mode_count <= 5 ? hdr.block_mode_count : 5;
    for (uint32_t i = 0; i < n_mode; ++i) {
        push_hw_enum(KM_TAG_BLOCK_MODE, hdr.block_mode[i]);
    }
    uint32_t n_digest = hdr.digest_count <= 8 ? hdr.digest_count : 8;
    for (uint32_t i = 0; i < n_digest; ++i) {
        push_hw_enum(KM_TAG_DIGEST, hdr.digest[i]);
    }
    uint32_t n_pad = hdr.padding_count <= 8 ? hdr.padding_count : 8;
    for (uint32_t i = 0; i < n_pad; ++i) {
        push_hw_enum(KM_TAG_PADDING, hdr.padding[i]);
    }
    uint32_t n_sid = hdr.user_secure_id_count <= 5 ? hdr.user_secure_id_count : 5;
    for (uint32_t i = 0; i < n_sid; ++i) {
        push_hw_ulong(KM_TAG_USER_SECURE_ID, hdr.user_secure_id[i]);
    }

    if (hdr.has_algorithm != 0) {
        push_hw_enum(KM_TAG_ALGORITHM, hdr.algorithm);
    }
    if (hdr.has_key_size != 0) {
        push_hw_uint(KM_TAG_KEY_SIZE, hdr.key_size);
    }
    if (hdr.caller_nonce != 0) {
        push_hw_bool(KM_TAG_CALLER_NONCE, hdr.caller_nonce);
    }
    if (hdr.has_min_mac_length != 0) {
        push_hw_uint(KM_TAG_MIN_MAC_LENGTH, hdr.min_mac_length);
    }
    if (hdr.has_ec_curve != 0) {
        push_hw_enum(KM_TAG_EC_CURVE, hdr.ec_curve);
    }
    if (hdr.has_rsa_public_exponent != 0) {
        push_hw_ulong(KM_TAG_RSA_PUBLIC_EXPONENT, hdr.rsa_public_exponent);
    }
    if (hdr.include_unique_id != 0) {
        push_hw_bool(KM_TAG_INCLUDE_UNIQUE_ID, hdr.include_unique_id);
    }
    if (hdr.has_blob_usage_requirements != 0) {
        push_hw_enum(KM_TAG_BLOB_USAGE_REQUIREMENTS, hdr.blob_usage_requirements);
    }
    if (hdr.has_min_seconds_between_ops != 0) {
        push_hw_uint(KM_TAG_MIN_SECONDS_BETWEEN_OPS, hdr.min_seconds_between_ops);
    }
    if (hdr.has_max_uses_per_boot != 0) {
        push_hw_uint(KM_TAG_MAX_USES_PER_BOOT, hdr.max_uses_per_boot);
    }
    if (hdr.all_users != 0) {
        push_hw_bool(KM_TAG_ALL_USERS, hdr.all_users);
    }
    if (hdr.no_auth_required != 0) {
        push_hw_bool(KM_TAG_NO_AUTH_REQUIRED, hdr.no_auth_required);
    }
    if (hdr.has_user_auth_type != 0) {
        push_hw_enum(KM_TAG_USER_AUTH_TYPE, hdr.user_auth_type);
    }
    if (hdr.has_auth_timeout != 0) {
        push_hw_uint(KM_TAG_AUTH_TIMEOUT, hdr.auth_timeout);
    }
    if (hdr.all_applications != 0) {
        push_hw_bool(KM_TAG_ALL_APPLICATIONS, hdr.all_applications);
    }
    if (hdr.exportable != 0) {
        push_hw_bool(KM_TAG_EXPORTABLE, hdr.exportable);
    }
    if (hdr.has_origin != 0) {
        push_hw_enum(KM_TAG_ORIGIN, hdr.origin);
    }
    if (hdr.rollback_resistant != 0) {
        push_hw_bool(KM_TAG_ROLLBACK_RESISTANT, hdr.rollback_resistant);
    }
    if (hdr.has_os_version != 0) {
        push_hw_uint(KM_TAG_OS_VERSION, hdr.os_version);
    }
    if (hdr.has_os_patchlevel != 0) {
        push_hw_uint(KM_TAG_OS_PATCHLEVEL, hdr.os_patchlevel);
    }

    uint32_t si = 0;
    auto push_sw_date = [&](keymaster_tag_t tag, uint64_t val) {
        if (si < sw_cap) {
            sw[si].tag = tag;
            sw[si].date_time = val;
            ++si;
        }
    };
    auto push_sw_uint = [&](keymaster_tag_t tag, uint32_t val) {
        if (si < sw_cap) {
            sw[si].tag = tag;
            sw[si].integer = val;
            ++si;
        }
    };
    auto push_sw_bool = [&](keymaster_tag_t tag, uint8_t val) {
        if (si < sw_cap) {
            sw[si].tag = tag;
            sw[si].boolean = (val != 0);
            ++si;
        }
    };

    if (hdr.has_active_datetime != 0) {
        push_sw_date(KM_TAG_ACTIVE_DATETIME, hdr.active_datetime);
    }
    if (hdr.has_origination_expire_datetime != 0) {
        push_sw_date(KM_TAG_ORIGINATION_EXPIRE_DATETIME, hdr.origination_expire_datetime);
    }
    if (hdr.has_usage_expire_datetime != 0) {
        push_sw_date(KM_TAG_USAGE_EXPIRE_DATETIME, hdr.usage_expire_datetime);
    }
    if (hdr.has_user_id != 0) {
        push_sw_uint(KM_TAG_USER_ID, hdr.user_id);
    }
    if (hdr.allow_while_on_body != 0) {
        push_sw_bool(KM_TAG_ALLOW_WHILE_ON_BODY, hdr.allow_while_on_body);
    }
    if (hdr.has_creation_datetime != 0) {
        push_sw_date(KM_TAG_CREATION_DATETIME, hdr.creation_datetime);
    }

    out->hw_enforced.params = hw;
    out->hw_enforced.length = hw_cap;
    out->sw_enforced.params = sw;
    out->sw_enforced.length = sw_cap;
    return KM_ERROR_OK;
}

uint64_t read_u64_unaligned(const uint8_t* ptr) {
    uint64_t v = 0;
    memcpy(&v, ptr, sizeof(v));
    return v;
}

}  // namespace

/* FUN_00108088 */
keymaster_error_t km_generate_key_new(km_handle_t* handle,
                                      const keymaster_key_param_set_t* params,
                                      keymaster_key_blob_t* key_blob,
                                      keymaster_key_characteristics_t* characteristics) {
    if (handle == nullptr || params == nullptr ||
        params->params == nullptr || params->length == 0) {
        return KM_ERROR_UNEXPECTED_NULL_POINTER;
    }
    if (key_blob == nullptr) {
        return KM_ERROR_OUTPUT_PARAMETER_NULL;
    }

    uint8_t* sbuf = acquire_zeroed_sbuffer(handle);
    if (sbuf == nullptr) {
        return KM_ERROR_INVALID_ARGUMENT;
    }

    auto* req = reinterpret_cast<qti_km_gen_key_req_t*>(sbuf);
    req->cmd_id = KEYMASTER_GENERATE_KEY;
    req->params_offset = sizeof(qti_km_gen_key_req_t);
    req->params_count = static_cast<uint32_t>(params->length);

    uint32_t avail = QSEECOM_BUFFER_SIZE - sizeof(qti_km_gen_key_req_t);
    keymaster_error_t err = KM_ERROR_INVALID_INPUT_LENGTH;
    if (params->length < (avail / sizeof(qti_km_key_param_t))) {
        err = serialize_param(params->params,
                              sbuf + sizeof(qti_km_gen_key_req_t),
                              static_cast<uint32_t>(params->length),
                              &avail);
    }
    if (err != KM_ERROR_OK) {
        KM_LOGE("serialize_param failed");
        KM_LOGE("ret: %d", err);
        return err;
    }

    size_t req_len = sizeof(qti_km_gen_key_req_t) +
                     params->length * sizeof(qti_km_key_param_t) + avail;
    if (req_len >= QSEECOM_BUFFER_SIZE) {
        return KM_ERROR_INVALID_INPUT_LENGTH;
    }

    auto* resp = reinterpret_cast<qti_km_gen_key_resp_new_t*>(sbuf + req_len);
    uint32_t resp_cap = QSEECOM_BUFFER_SIZE - static_cast<uint32_t>(req_len);
    int ret = send_ta_cmd(handle, req, static_cast<uint32_t>(req_len), resp, resp_cap);
    if (ret != 0 || resp->status != 0) {
        KM_LOGE("Generate key send cmd failed");
        KM_LOGE("ret: %d", ret);
        KM_LOGE("resp->status: %d", resp->status);
        return static_cast<keymaster_error_t>(ret != 0 ? ret : resp->status);
    }

    uint32_t blob_len = resp->key_blob_len;
    if (blob_len > resp_cap || resp->key_blob_offset > resp_cap - blob_len) {
        return KM_ERROR_INVALID_KEY_BLOB;
    }

    uint8_t* material = static_cast<uint8_t*>(malloc(blob_len));
    if (material == nullptr) {
        return KM_ERROR_MEMORY_ALLOCATION_FAILED;
    }
    memcpy(material, reinterpret_cast<const uint8_t*>(resp) + resp->key_blob_offset, blob_len);

    if (blob_len < KM_KMKD_MIN_SIZE) {
        free(material);
        key_blob->key_material = nullptr;
        key_blob->key_material_size = 0;
        return KM_ERROR_INVALID_KEY_BLOB;
    }

    err = parse_kmkd_characteristics(material, characteristics);
    if (err != KM_ERROR_OK) {
        free(material);
        key_blob->key_material = nullptr;
        key_blob->key_material_size = 0;
        return err;
    }

    key_blob->key_material = material;
    key_blob->key_material_size = blob_len;
    return KM_ERROR_OK;
}

/* FUN_00108838 */
keymaster_error_t km_get_key_characteristics_new(km_handle_t* handle,
                                                 const keymaster_key_blob_t* key_blob,
                                                 const keymaster_blob_t* client_id,
                                                 const keymaster_blob_t* app_data,
                                                 keymaster_key_characteristics_t* characteristics) {
    if (handle == nullptr || key_blob == nullptr ||
        key_blob->key_material == nullptr || key_blob->key_material_size == 0) {
        return KM_ERROR_UNEXPECTED_NULL_POINTER;
    }
    if (characteristics == nullptr) {
        return KM_ERROR_OUTPUT_PARAMETER_NULL;
    }

    uint8_t* sbuf = acquire_zeroed_sbuffer(handle);
    if (sbuf == nullptr) {
        return KM_ERROR_INVALID_ARGUMENT;
    }

    auto* req = reinterpret_cast<qti_km_get_key_char_req_t*>(sbuf);
    req->cmd_id = KEYMASTER_GET_KEY_CHARACTERISTICS;
    size_t offset = sizeof(qti_km_get_key_char_req_t);

    if (key_blob->key_material_size > QSEECOM_BUFFER_SIZE - offset) {
        return KM_ERROR_INVALID_INPUT_LENGTH;
    }
    req->key_blob_offset = static_cast<uint32_t>(offset);
    req->key_blob_len = static_cast<uint32_t>(key_blob->key_material_size);
    memcpy(sbuf + offset, key_blob->key_material, key_blob->key_material_size);
    offset += key_blob->key_material_size;

    if (client_id != nullptr && client_id->data != nullptr && client_id->data_length != 0) {
        if (client_id->data_length > QSEECOM_BUFFER_SIZE - offset) {
            return KM_ERROR_INVALID_INPUT_LENGTH;
        }
        req->client_id_offset = static_cast<uint32_t>(offset);
        req->client_id_len = static_cast<uint32_t>(client_id->data_length);
        memcpy(sbuf + offset, client_id->data, client_id->data_length);
        offset += client_id->data_length;
    } else {
        req->client_id_offset = 0;
        req->client_id_len = 0;
    }

    if (app_data != nullptr && app_data->data != nullptr && app_data->data_length != 0) {
        if (app_data->data_length > QSEECOM_BUFFER_SIZE - offset) {
            return KM_ERROR_INVALID_INPUT_LENGTH;
        }
        req->app_data_offset = static_cast<uint32_t>(offset);
        req->app_data_len = static_cast<uint32_t>(app_data->data_length);
        memcpy(sbuf + offset, app_data->data, app_data->data_length);
        offset += app_data->data_length;
    } else {
        req->app_data_offset = 0;
        req->app_data_len = 0;
    }

    if (offset >= QSEECOM_BUFFER_SIZE) {
        return KM_ERROR_INVALID_INPUT_LENGTH;
    }

    auto* resp = reinterpret_cast<qti_km_get_key_char_resp_new_t*>(sbuf + offset);
    uint32_t resp_cap = QSEECOM_BUFFER_SIZE - static_cast<uint32_t>(offset);
    int ret = send_ta_cmd(handle, req, static_cast<uint32_t>(offset), resp, resp_cap);
    if (ret != 0 || resp->status != 0) {
        KM_LOGE("Get key charac send cmd failed");
        KM_LOGE("ret: %d", ret);
        KM_LOGE("resp->status: %d", resp->status);
        return static_cast<keymaster_error_t>(ret != 0 ? ret : resp->status);
    }

    if (key_blob->key_material_size >= sizeof(uint64_t) &&
        read_u64_unaligned(key_blob->key_material) == KM_KMKD_MAGIC) {
        if (key_blob->key_material_size >= KM_KMKD_MIN_SIZE) {
            return parse_kmkd_characteristics(key_blob->key_material, characteristics);
        }
        return KM_ERROR_INVALID_KEY_BLOB;
    }

    if (resp->key_blob_len >= KM_KMKD_MIN_SIZE &&
        resp->key_blob_len <= resp_cap &&
        resp->key_blob_offset <= resp_cap - resp->key_blob_len) {
        const uint8_t* resp_blob = reinterpret_cast<const uint8_t*>(resp) + resp->key_blob_offset;
        if (read_u64_unaligned(resp_blob) == KM_KMKD_MAGIC) {
            return parse_kmkd_characteristics(resp_blob, characteristics);
        }
    }

    return KM_ERROR_INVALID_KEY_BLOB;
}

/* FUN_00108ae0 */
keymaster_error_t km_import_key_new(km_handle_t* handle,
                                    const keymaster_key_param_set_t* params,
                                    keymaster_key_format_t key_format,
                                    const keymaster_blob_t* key_data,
                                    keymaster_key_blob_t* key_blob,
                                    keymaster_key_characteristics_t* characteristics) {
    if (handle == nullptr || params == nullptr || key_data == nullptr ||
        key_data->data == nullptr || key_data->data_length == 0) {
        return KM_ERROR_UNEXPECTED_NULL_POINTER;
    }
    if (key_blob == nullptr) {
        return KM_ERROR_OUTPUT_PARAMETER_NULL;
    }

    uint8_t* sbuf = acquire_zeroed_sbuffer(handle);
    if (sbuf == nullptr) {
        return KM_ERROR_INVALID_ARGUMENT;
    }

    auto* req = reinterpret_cast<qti_km_import_key_req_t*>(sbuf);
    req->cmd_id = KEYMASTER_IMPORT_KEY;
    req->key_format = key_format;
    req->params_offset = sizeof(qti_km_import_key_req_t);
    req->params_count = static_cast<uint32_t>(params->length);

    uint32_t avail = QSEECOM_BUFFER_SIZE - sizeof(qti_km_import_key_req_t);
    keymaster_error_t err = KM_ERROR_INVALID_INPUT_LENGTH;
    if (params->length < (avail / sizeof(qti_km_key_param_t))) {
        err = serialize_param(params->params,
                              sbuf + sizeof(qti_km_import_key_req_t),
                              static_cast<uint32_t>(params->length),
                              &avail);
    }
    if (err != KM_ERROR_OK) {
        KM_LOGE("serialize_param failed");
        KM_LOGE("ret: %d", err);
        return err;
    }

    size_t offset = sizeof(qti_km_import_key_req_t) +
                    params->length * sizeof(qti_km_key_param_t) + avail;

    for (size_t i = 0; i < params->length; ++i) {
        if (params->params[i].tag != KM_TAG_ALGORITHM) {
            continue;
        }

        if (params->params[i].enumerated == KM_ALGORITHM_EC) {
            km_internal_ec_priv_t ec = {};
            err = pkcs8_to_internal(KM_ALGORITHM_EC, key_data, &ec);
            if (err != KM_ERROR_OK || ec.priv_key == nullptr ||
                ec.pub_x == nullptr || ec.pub_y == nullptr) {
                free(ec.priv_key);
                free(ec.pub_x);
                free(ec.pub_y);
                KM_LOGE("(keymaster_error_t)pkcs8_to_internal failed");
                KM_LOGE("ret: %d", err);
                return err;
            }

            if (offset + sizeof(qti_km_ec_key_t) > QSEECOM_BUFFER_SIZE ||
                ec.priv_key_len > QSEECOM_BUFFER_SIZE - (offset + sizeof(qti_km_ec_key_t)) ||
                ec.pub_x_len > QSEECOM_BUFFER_SIZE - (offset + sizeof(qti_km_ec_key_t) + ec.priv_key_len) ||
                ec.pub_y_len > QSEECOM_BUFFER_SIZE - (offset + sizeof(qti_km_ec_key_t) + ec.priv_key_len + ec.pub_x_len)) {
                free(ec.priv_key);
                free(ec.pub_x);
                free(ec.pub_y);
                return KM_ERROR_INVALID_INPUT_LENGTH;
            }

            auto* ec_wire = reinterpret_cast<qti_km_ec_key_t*>(sbuf + offset);
            uint8_t* ec_base = sbuf + offset;
            req->key_data_offset = static_cast<uint32_t>(offset);
            ec_wire->key_size_bits = ec.key_size_bits;
            ec_wire->priv_offset = sizeof(qti_km_ec_key_t);
            ec_wire->priv_len = static_cast<uint32_t>(ec.priv_key_len);
            memcpy(ec_base + ec_wire->priv_offset, ec.priv_key, ec.priv_key_len);

            ec_wire->pub_x_offset = ec_wire->priv_offset + ec_wire->priv_len;
            ec_wire->pub_x_len = static_cast<uint32_t>(ec.pub_x_len);
            memcpy(ec_base + ec_wire->pub_x_offset, ec.pub_x, ec.pub_x_len);

            ec_wire->pub_y_offset = ec_wire->pub_x_offset + ec_wire->pub_x_len;
            ec_wire->pub_y_len = static_cast<uint32_t>(ec.pub_y_len);
            memcpy(ec_base + ec_wire->pub_y_offset, ec.pub_y, ec.pub_y_len);

            size_t total_ec = sizeof(qti_km_ec_key_t) +
                              ec.priv_key_len + ec.pub_x_len + ec.pub_y_len;
            req->key_data_len = static_cast<uint32_t>(total_ec);
            offset += total_ec;

            free(ec.priv_key);
            free(ec.pub_x);
            free(ec.pub_y);
        } else {
            if (offset > QSEECOM_BUFFER_SIZE ||
                key_data->data_length > QSEECOM_BUFFER_SIZE - offset) {
                return KM_ERROR_INVALID_INPUT_LENGTH;
            }
            req->key_data_offset = static_cast<uint32_t>(offset);
            req->key_data_len = static_cast<uint32_t>(key_data->data_length);
            memcpy(sbuf + offset, key_data->data, key_data->data_length);
            offset += key_data->data_length;
        }

        if (offset >= QSEECOM_BUFFER_SIZE) {
            return KM_ERROR_INVALID_INPUT_LENGTH;
        }

        auto* resp = reinterpret_cast<qti_km_gen_key_resp_new_t*>(sbuf + offset);
        uint32_t resp_cap = QSEECOM_BUFFER_SIZE - static_cast<uint32_t>(offset);
        int ret = send_ta_cmd(handle, req, static_cast<uint32_t>(offset), resp, resp_cap);
        if (ret != 0 || resp->status != 0) {
            KM_LOGE("Import key send cmd failed");
            KM_LOGE("ret: %d", ret);
            KM_LOGE("resp->status: %d", resp->status);
            return static_cast<keymaster_error_t>(ret != 0 ? ret : resp->status);
        }

        uint32_t blob_len = resp->key_blob_len;
        if (blob_len > resp_cap || resp->key_blob_offset > resp_cap - blob_len) {
            return KM_ERROR_INVALID_KEY_BLOB;
        }
        if (characteristics != nullptr && blob_len < KM_KMKD_MIN_SIZE) {
            return KM_ERROR_INVALID_KEY_BLOB;
        }

        uint8_t* material = static_cast<uint8_t*>(malloc(blob_len));
        if (material == nullptr) {
            return KM_ERROR_MEMORY_ALLOCATION_FAILED;
        }
        memcpy(material, reinterpret_cast<const uint8_t*>(resp) + resp->key_blob_offset, blob_len);

        err = parse_kmkd_characteristics(material, characteristics);
        if (err != KM_ERROR_OK) {
            free(material);
            return err;
        }

        key_blob->key_material = material;
        key_blob->key_material_size = blob_len;
        return KM_ERROR_OK;
    }

    return KM_ERROR_INVALID_KEY_BLOB;
}

/* FUN_00108fa8 */
keymaster_error_t km_export_key_new(km_handle_t* handle,
                                    keymaster_key_format_t export_format,
                                    const keymaster_key_blob_t* key_to_export,
                                    const keymaster_blob_t* client_id,
                                    const keymaster_blob_t* app_data,
                                    keymaster_blob_t* export_data) {
    if (handle == nullptr || key_to_export == nullptr ||
        key_to_export->key_material == nullptr || key_to_export->key_material_size == 0) {
        return KM_ERROR_UNEXPECTED_NULL_POINTER;
    }
    if (export_data == nullptr) {
        return KM_ERROR_OUTPUT_PARAMETER_NULL;
    }

    uint8_t* sbuf = acquire_zeroed_sbuffer(handle);
    if (sbuf == nullptr) {
        return KM_ERROR_INVALID_ARGUMENT;
    }

    auto* req = reinterpret_cast<qti_km_export_key_req_t*>(sbuf);
    req->cmd_id = KEYMASTER_EXPORT_KEY;
    req->export_format = export_format;
    size_t offset = sizeof(qti_km_export_key_req_t);

    if (key_to_export->key_material_size > QSEECOM_BUFFER_SIZE - offset) {
        return KM_ERROR_INVALID_INPUT_LENGTH;
    }
    req->key_blob_offset = static_cast<uint32_t>(offset);
    req->key_blob_len = static_cast<uint32_t>(key_to_export->key_material_size);
    memcpy(sbuf + offset, key_to_export->key_material, key_to_export->key_material_size);
    offset += key_to_export->key_material_size;

    if (client_id != nullptr && client_id->data != nullptr && client_id->data_length != 0) {
        if (client_id->data_length > QSEECOM_BUFFER_SIZE - offset) {
            return KM_ERROR_INVALID_INPUT_LENGTH;
        }
        req->client_id_offset = static_cast<uint32_t>(offset);
        req->client_id_len = static_cast<uint32_t>(client_id->data_length);
        memcpy(sbuf + offset, client_id->data, client_id->data_length);
        offset += client_id->data_length;
    } else {
        req->client_id_offset = 0;
        req->client_id_len = 0;
    }

    if (app_data != nullptr && app_data->data != nullptr && app_data->data_length != 0) {
        if (app_data->data_length > QSEECOM_BUFFER_SIZE - offset) {
            return KM_ERROR_INVALID_INPUT_LENGTH;
        }
        req->app_data_offset = static_cast<uint32_t>(offset);
        req->app_data_len = static_cast<uint32_t>(app_data->data_length);
        memcpy(sbuf + offset, app_data->data, app_data->data_length);
        offset += app_data->data_length;
    } else {
        req->app_data_offset = 0;
        req->app_data_len = 0;
    }

    static constexpr uint32_t kRespHdrSize = 0x14;
    if (offset + kRespHdrSize > QSEECOM_BUFFER_SIZE) {
        return KM_ERROR_INVALID_INPUT_LENGTH;
    }

    auto* resp = reinterpret_cast<qti_km_export_key_resp_t*>(sbuf + offset);
    uint32_t resp_cap = QSEECOM_BUFFER_SIZE - static_cast<uint32_t>(offset);
    resp->key_data_offset = kRespHdrSize;
    resp->key_data_len = resp_cap - kRespHdrSize;

    int ret = send_ta_cmd(handle, req, static_cast<uint32_t>(offset), resp, resp_cap);
    if (ret != 0 || resp->status != 0) {
        KM_LOGE("Export cmd failed");
        KM_LOGE("ret: %d", ret);
        KM_LOGE("resp->status: %d", resp->status);
        return static_cast<keymaster_error_t>(ret != 0 ? ret : resp->status);
    }

    if (resp->key_data_offset > resp_cap) {
        return KM_ERROR_UNKNOWN_ERROR;
    }
    const uint8_t* key_ptr = reinterpret_cast<const uint8_t*>(resp) + resp->key_data_offset;
    uint32_t key_avail = resp_cap - resp->key_data_offset;

    km_internal_pub_key_t pub = {};
    pub.algorithm = resp->algorithm;

    if (pub.algorithm == KM_ALGORITHM_EC) {
        if (key_avail < sizeof(qti_km_ec_key_t)) {
            return KM_ERROR_UNKNOWN_ERROR;
        }
        qti_km_ec_key_t ec_hdr;
        memcpy(&ec_hdr, key_ptr, sizeof(ec_hdr));
        if (ec_hdr.pub_x_len > key_avail || ec_hdr.pub_x_offset > key_avail - ec_hdr.pub_x_len ||
            ec_hdr.pub_y_len > key_avail || ec_hdr.pub_y_offset > key_avail - ec_hdr.pub_y_len) {
            return KM_ERROR_UNKNOWN_ERROR;
        }
        pub.ec_pub_x = key_ptr + ec_hdr.pub_x_offset;
        pub.ec_pub_x_len = ec_hdr.pub_x_len;
        pub.ec_pub_y = key_ptr + ec_hdr.pub_y_offset;
        pub.ec_pub_y_len = ec_hdr.pub_y_len;
    } else if (pub.algorithm == KM_ALGORITHM_RSA) {
        if (key_avail < 4 * sizeof(uint32_t)) {
            return KM_ERROR_UNKNOWN_ERROR;
        }
        uint32_t mod_off = 0, mod_len = 0, exp_off = 0, exp_len = 0;
        memcpy(&mod_off, key_ptr + 0, 4);
        memcpy(&mod_len, key_ptr + 4, 4);
        memcpy(&exp_off, key_ptr + 8, 4);
        memcpy(&exp_len, key_ptr + 12, 4);
        if (mod_len > key_avail || mod_off > key_avail - mod_len ||
            exp_len > key_avail || exp_off > key_avail - exp_len) {
            return KM_ERROR_UNKNOWN_ERROR;
        }
        pub.rsa_modulus = key_ptr + mod_off;
        pub.rsa_modulus_len = mod_len;
        pub.rsa_exponent = key_ptr + exp_off;
        pub.rsa_exponent_len = exp_len;
    } else {
        KM_LOGE("Unsupported alg: %u", pub.algorithm);
        return KM_ERROR_UNSUPPORTED_ALGORITHM;
    }

    return internal_to_x509(&pub, export_data);
}

/* FUN_00109354 */
keymaster_error_t km_begin_new(km_handle_t* handle,
                               keymaster_purpose_t purpose,
                               const keymaster_key_blob_t* key,
                               const keymaster_key_param_set_t* in_params,
                               keymaster_key_param_set_t* out_params,
                               keymaster_operation_handle_t* operation_handle) {
    if (handle == nullptr || key == nullptr || key->key_material == nullptr) {
        return KM_ERROR_UNEXPECTED_NULL_POINTER;
    }
    if (operation_handle == nullptr) {
        return KM_ERROR_OUTPUT_PARAMETER_NULL;
    }

    uint8_t* sbuf = acquire_zeroed_sbuffer(handle);
    if (sbuf == nullptr) {
        return KM_ERROR_INVALID_ARGUMENT;
    }

    auto* req = reinterpret_cast<qti_km_begin_req_t*>(sbuf);
    req->cmd_id = KEYMASTER_BEGIN;
    req->purpose = purpose;
    size_t offset = sizeof(qti_km_begin_req_t);

    if (key->key_material_size > QSEECOM_BUFFER_SIZE - offset) {
        return KM_ERROR_INVALID_INPUT_LENGTH;
    }
    req->key_blob_offset = static_cast<uint32_t>(offset);
    req->key_blob_len = static_cast<uint32_t>(key->key_material_size);
    memcpy(sbuf + offset, key->key_material, key->key_material_size);
    offset += key->key_material_size;

    if (in_params != nullptr && in_params->length != 0 && in_params->params != nullptr) {
        req->params_offset = static_cast<uint32_t>(offset);
        req->params_count = static_cast<uint32_t>(in_params->length);
        uint32_t avail = QSEECOM_BUFFER_SIZE - static_cast<uint32_t>(offset);
        keymaster_error_t err = KM_ERROR_INVALID_INPUT_LENGTH;
        if (in_params->length <= (avail / sizeof(qti_km_key_param_t))) {
            err = serialize_param(in_params->params,
                                  sbuf + offset,
                                  static_cast<uint32_t>(in_params->length),
                                  &avail);
        }
        if (err != KM_ERROR_OK) {
            KM_LOGE("serialize_param failed");
            KM_LOGE("ret: %d", err);
            return err;
        }
        offset += in_params->length * sizeof(qti_km_key_param_t) + avail;
    } else {
        req->params_offset = 0;
        req->params_count = 0;
    }

    if (offset + sizeof(qti_km_begin_resp_new_t) > QSEECOM_BUFFER_SIZE) {
        return KM_ERROR_INVALID_INPUT_LENGTH;
    }

    auto* resp = reinterpret_cast<qti_km_begin_resp_new_t*>(sbuf + offset);
    uint32_t resp_cap = QSEECOM_BUFFER_SIZE - static_cast<uint32_t>(offset);
    int ret = send_ta_cmd(handle, req, static_cast<uint32_t>(offset), resp, resp_cap);
    if (ret != 0 || resp->status != 0) {
        KM_LOGE("Begin send cmd failed");
        KM_LOGE("ret: %d", ret);
        KM_LOGE("resp->status: %d", resp->status);
        if (out_params != nullptr) {
            out_params->params = nullptr;
            out_params->length = 0;
        }
        *operation_handle = 0;
        return static_cast<keymaster_error_t>(ret != 0 ? ret : resp->status);
    }

    uint64_t op_handle = resp->op_handle;
    uint32_t algorithm = resp->algorithm;
    uint32_t nonce_len = resp->nonce_len;

    if (nonce_len == 0) {
        if (out_params != nullptr) {
            out_params->params = nullptr;
            out_params->length = 0;
        }
    } else {
        if (out_params == nullptr) {
            km_abort_new(handle, op_handle);
            return KM_ERROR_OUTPUT_PARAMETER_NULL;
        }
        if (nonce_len > sizeof(resp->nonce)) {
            km_abort_new(handle, op_handle);
            return KM_ERROR_INVALID_NONCE;
        }
        auto* p = static_cast<keymaster_key_param_t*>(
            calloc(1, sizeof(keymaster_key_param_t)));
        if (p == nullptr) {
            km_abort_new(handle, op_handle);
            return KM_ERROR_MEMORY_ALLOCATION_FAILED;
        }
        uint8_t* nonce_buf = static_cast<uint8_t*>(malloc(nonce_len));
        if (nonce_buf == nullptr) {
            free(p);
            km_abort_new(handle, op_handle);
            return KM_ERROR_MEMORY_ALLOCATION_FAILED;
        }
        memcpy(nonce_buf, resp->nonce, nonce_len);
        p->tag = KM_TAG_NONCE;
        p->blob.data = nonce_buf;
        p->blob.data_length = nonce_len;
        out_params->params = p;
        out_params->length = 1;
    }

    *operation_handle = op_handle;
    if (algorithm == KM_ALGORITHM_EC) {
        ec_op_insert(op_handle, purpose);
    }
    return KM_ERROR_OK;
}

/* FUN_001097c0 */
keymaster_error_t km_abort_new(km_handle_t* handle,
                               keymaster_operation_handle_t operation_handle) {
    ec_op_erase(operation_handle);

    if (handle == nullptr) {
        return KM_ERROR_UNEXPECTED_NULL_POINTER;
    }

    uint8_t* sbuf = acquire_zeroed_sbuffer(handle);
    if (sbuf == nullptr) {
        return KM_ERROR_INVALID_ARGUMENT;
    }

    auto* req = reinterpret_cast<qti_km_abort_req_t*>(sbuf);
    req->cmd_id = KEYMASTER_ABORT;
    req->op_handle = operation_handle;

    auto* resp = reinterpret_cast<qti_km_status_resp_t*>(sbuf + sizeof(qti_km_abort_req_t));
    uint32_t resp_cap = QSEECOM_BUFFER_SIZE - sizeof(qti_km_abort_req_t);
    int ret = send_ta_cmd(handle, req, sizeof(qti_km_abort_req_t), resp, resp_cap);
    if (ret != 0 || resp->status != 0) {
        KM_LOGE("Abort send cmd failed");
        KM_LOGE("ret: %d", ret);
        KM_LOGE("resp->status: %d", resp->status);
        return static_cast<keymaster_error_t>(ret != 0 ? ret : resp->status);
    }
    return KM_ERROR_OK;
}

/* FUN_001099d8 */
keymaster_error_t km_update_new(km_handle_t* handle,
                                keymaster_operation_handle_t operation_handle,
                                const keymaster_key_param_set_t* in_params,
                                const keymaster_blob_t* input,
                                size_t* input_consumed,
                                keymaster_key_param_set_t* out_params,
                                keymaster_blob_t* output) {
    if (handle == nullptr) {
        return KM_ERROR_UNEXPECTED_NULL_POINTER;
    }
    if (input_consumed == nullptr) {
        return KM_ERROR_OUTPUT_PARAMETER_NULL;
    }

    uint8_t* sbuf = acquire_zeroed_sbuffer(handle);
    if (sbuf == nullptr) {
        return KM_ERROR_INVALID_ARGUMENT;
    }

    auto* req = reinterpret_cast<qti_km_update_req_t*>(sbuf);
    req->cmd_id = KEYMASTER_UPDATE;
    req->op_handle = operation_handle;
    size_t offset = sizeof(qti_km_update_req_t);

    if (in_params != nullptr && in_params->length != 0 && in_params->params != nullptr) {
        req->params_offset = static_cast<uint32_t>(offset);
        req->params_count = static_cast<uint32_t>(in_params->length);
        uint32_t avail = QSEECOM_BUFFER_SIZE - static_cast<uint32_t>(offset);
        keymaster_error_t err = KM_ERROR_INVALID_INPUT_LENGTH;
        if (in_params->length < (avail / sizeof(qti_km_key_param_t))) {
            err = serialize_param(in_params->params,
                                  sbuf + offset,
                                  static_cast<uint32_t>(in_params->length),
                                  &avail);
        }
        if (err != KM_ERROR_OK) {
            KM_LOGE("serialize_param failed");
            KM_LOGE("ret: %d", err);
            return err;
        }
        offset += in_params->length * sizeof(qti_km_key_param_t) + avail;
    } else {
        req->params_offset = 0;
        req->params_count = 0;
    }

    if (input != nullptr && input->data != nullptr && input->data_length != 0) {
        req->input_offset = static_cast<uint32_t>(offset);
        if (offset > QSEECOM_BUFFER_SIZE - MAX_DATA_CHUNK_SIZE) {
            return KM_ERROR_INVALID_INPUT_LENGTH;
        }
        size_t chunk = (input->data_length > MAX_DATA_CHUNK_SIZE)
                           ? MAX_DATA_CHUNK_SIZE
                           : input->data_length;
        req->input_len = static_cast<uint32_t>(chunk);
        memcpy(sbuf + offset, input->data, chunk);
        offset += chunk;
    } else {
        req->input_offset = 0;
        req->input_len = 0;
    }

    if (offset + sizeof(qti_km_update_resp_t) > QSEECOM_BUFFER_SIZE) {
        return KM_ERROR_INVALID_INPUT_LENGTH;
    }

    auto* resp = reinterpret_cast<qti_km_update_resp_t*>(sbuf + offset);
    uint32_t resp_cap = QSEECOM_BUFFER_SIZE - static_cast<uint32_t>(offset);
    resp->output_offset = sizeof(qti_km_update_resp_t);
    resp->output_len = resp_cap - sizeof(qti_km_update_resp_t);

    int ret = send_ta_cmd(handle, req, static_cast<uint32_t>(offset), resp, resp_cap);
    if (ret != 0 || resp->status != 0) {
        KM_LOGE("Update send cmd failed");
        KM_LOGE("ret: %d", ret);
        KM_LOGE("resp->status: %d", resp->status);
        if (output != nullptr) {
            output->data = nullptr;
            output->data_length = 0;
        }
        if (out_params != nullptr) {
            out_params->params = nullptr;
            out_params->length = 0;
        }
        *input_consumed = resp->input_consumed;
        return static_cast<keymaster_error_t>(ret != 0 ? ret : resp->status);
    }

    *input_consumed = resp->input_consumed;
    uint32_t out_len = resp->output_len;
    if (out_len == 0 || resp->output_offset == 0) {
        if (output != nullptr) {
            output->data = nullptr;
            output->data_length = 0;
        }
    } else {
        if (output == nullptr) {
            return KM_ERROR_OUTPUT_PARAMETER_NULL;
        }
        if (out_len > resp_cap || resp->output_offset > resp_cap - out_len) {
            return KM_ERROR_UNKNOWN_ERROR;
        }
        uint8_t* out_buf = static_cast<uint8_t*>(malloc(out_len));
        output->data = out_buf;
        output->data_length = out_len;
        if (out_buf == nullptr) {
            output->data_length = 0;
            return KM_ERROR_MEMORY_ALLOCATION_FAILED;
        }
        memcpy(out_buf, reinterpret_cast<const uint8_t*>(resp) + resp->output_offset, out_len);
    }

    if (out_params != nullptr) {
        out_params->params = nullptr;
        out_params->length = 0;
    }
    return KM_ERROR_OK;
}

/* FUN_00109d50 */
keymaster_error_t km_finish_new(km_handle_t* handle,
                                keymaster_operation_handle_t operation_handle,
                                const keymaster_key_param_set_t* in_params,
                                const keymaster_blob_t* input,
                                const keymaster_blob_t* signature,
                                keymaster_key_param_set_t* out_params,
                                keymaster_blob_t* output) {
    if (handle == nullptr) {
        return KM_ERROR_UNEXPECTED_NULL_POINTER;
    }

    uint8_t* sbuf = acquire_zeroed_sbuffer(handle);
    if (sbuf == nullptr) {
        return KM_ERROR_INVALID_ARGUMENT;
    }

    auto* req = reinterpret_cast<qti_km_finish_req_new_t*>(sbuf);
    req->cmd_id = KEYMASTER_FINISH;
    req->op_handle = operation_handle;
    size_t offset = sizeof(qti_km_finish_req_new_t);

    if (in_params != nullptr && in_params->length != 0 && in_params->params != nullptr) {
        req->params_offset = static_cast<uint32_t>(offset);
        req->params_count = static_cast<uint32_t>(in_params->length);
        uint32_t avail = QSEECOM_BUFFER_SIZE - static_cast<uint32_t>(offset);
        keymaster_error_t err = KM_ERROR_INVALID_INPUT_LENGTH;
        if (in_params->length < (avail / sizeof(qti_km_key_param_t))) {
            err = serialize_param(in_params->params,
                                  sbuf + offset,
                                  static_cast<uint32_t>(in_params->length),
                                  &avail);
        }
        if (err != KM_ERROR_OK) {
            KM_LOGE("serialize_param failed");
            KM_LOGE("ret: %d", err);
            return err;
        }
        offset += in_params->length * sizeof(qti_km_key_param_t) + avail;
    } else {
        req->params_offset = 0;
        req->params_count = 0;
    }

    if (input != nullptr && input->data != nullptr && input->data_length != 0) {
        req->input_offset = static_cast<uint32_t>(offset);
        if (offset > QSEECOM_BUFFER_SIZE - MAX_DATA_CHUNK_SIZE) {
            return KM_ERROR_INVALID_INPUT_LENGTH;
        }
        size_t chunk = (input->data_length > MAX_DATA_CHUNK_SIZE)
                           ? MAX_DATA_CHUNK_SIZE
                           : input->data_length;
        req->input_len = static_cast<uint32_t>(chunk);
        memcpy(sbuf + offset, input->data, chunk);
        offset += chunk;
    } else {
        req->input_offset = 0;
        req->input_len = 0;
    }

    if (signature != nullptr && signature->data_length != 0 && signature->data != nullptr) {
        req->signature_offset = static_cast<uint32_t>(offset);
        if (ec_op_take_if_purpose(operation_handle, KM_PURPOSE_VERIFY)) {
            km_internal_ec_sig_t ec_sig = {};
            keymaster_error_t err = ecsig_to_internal(signature, &ec_sig);
            if (err != KM_ERROR_OK) {
                KM_LOGE("ecsig_to_internal error");
                return err;
            }
            if (offset + sizeof(qti_km_ec_sig_t) > QSEECOM_BUFFER_SIZE ||
                ec_sig.r_len > QSEECOM_BUFFER_SIZE - (offset + sizeof(qti_km_ec_sig_t)) ||
                ec_sig.s_len > QSEECOM_BUFFER_SIZE - (offset + sizeof(qti_km_ec_sig_t) + ec_sig.r_len)) {
                free(ec_sig.r);
                free(ec_sig.s);
                return KM_ERROR_INVALID_INPUT_LENGTH;
            }
            auto* sig_wire = reinterpret_cast<qti_km_ec_sig_t*>(sbuf + offset);
            uint8_t* sig_base = sbuf + offset;
            sig_wire->r_offset = sizeof(qti_km_ec_sig_t);
            sig_wire->r_len = static_cast<uint32_t>(ec_sig.r_len);
            memcpy(sig_base + sig_wire->r_offset, ec_sig.r, ec_sig.r_len);
            sig_wire->s_offset = sig_wire->r_offset + sig_wire->r_len;
            sig_wire->s_len = static_cast<uint32_t>(ec_sig.s_len);
            memcpy(sig_base + sig_wire->s_offset, ec_sig.s, ec_sig.s_len);
            uint32_t total_sig = sig_wire->s_offset + sig_wire->s_len;
            free(ec_sig.r);
            free(ec_sig.s);
            req->signature_len = total_sig;
            offset += total_sig;
        } else {
            if (signature->data_length > QSEECOM_BUFFER_SIZE - offset) {
                return KM_ERROR_INVALID_INPUT_LENGTH;
            }
            req->signature_len = static_cast<uint32_t>(signature->data_length);
            memcpy(sbuf + offset, signature->data, signature->data_length);
            offset += signature->data_length;
        }
    } else {
        req->signature_offset = 0;
        req->signature_len = 0;
    }

    if (offset + sizeof(qti_km_finish_resp_t) > QSEECOM_BUFFER_SIZE) {
        return KM_ERROR_INVALID_INPUT_LENGTH;
    }

    auto* resp = reinterpret_cast<qti_km_finish_resp_t*>(sbuf + offset);
    uint32_t resp_cap = QSEECOM_BUFFER_SIZE - static_cast<uint32_t>(offset);
    resp->output_offset = sizeof(qti_km_finish_resp_t);
    resp->output_len = resp_cap - sizeof(qti_km_finish_resp_t);

    int ret = send_ta_cmd(handle, req, static_cast<uint32_t>(offset), resp, resp_cap);
    if (ret != 0 || resp->status != 0) {
        KM_LOGE("Finish send cmd failed");
        KM_LOGE("ret: %d", ret);
        KM_LOGE("resp->status: %d", resp->status);
        if (output != nullptr) {
            output->data = nullptr;
            output->data_length = 0;
        }
        if (out_params != nullptr) {
            out_params->params = nullptr;
            out_params->length = 0;
        }
        ec_op_erase(operation_handle);
        return static_cast<keymaster_error_t>(ret != 0 ? ret : resp->status);
    }

    uint32_t out_len = resp->output_len;
    if (out_len == 0 || resp->output_offset == 0) {
        ec_op_erase(operation_handle);
        if (output != nullptr) {
            output->data = nullptr;
            output->data_length = 0;
        }
    } else {
        if (output == nullptr) {
            ec_op_erase(operation_handle);
            return KM_ERROR_OUTPUT_PARAMETER_NULL;
        }
        if (out_len > resp_cap || resp->output_offset > resp_cap - out_len) {
            ec_op_erase(operation_handle);
            return KM_ERROR_UNKNOWN_ERROR;
        }
        uint8_t* raw_out = reinterpret_cast<uint8_t*>(resp) + resp->output_offset;
        if (ec_op_take_if_purpose(operation_handle, KM_PURPOSE_SIGN)) {
            size_t half = out_len >> 1;
            km_internal_ec_sig_t raw_sig = {
                .r = raw_out,
                .r_len = half,
                .s = raw_out + half,
                .s_len = half,
            };
            keymaster_error_t err = internal_to_ecsig(&raw_sig, output);
            if (err != KM_ERROR_OK) {
                KM_LOGE("ecsig_to_internal error");
                return err;
            }
        } else {
            uint8_t* out_buf = static_cast<uint8_t*>(malloc(out_len));
            output->data = out_buf;
            output->data_length = out_len;
            if (out_buf == nullptr) {
                output->data_length = 0;
                return KM_ERROR_MEMORY_ALLOCATION_FAILED;
            }
            memcpy(out_buf, raw_out, out_len);
        }
    }

    if (out_params != nullptr) {
        out_params->params = nullptr;
        out_params->length = 0;
    }
    return KM_ERROR_OK;
}

/* FUN_0010a498 */
keymaster_error_t km_delete_key_new(km_handle_t* handle,
                                    const keymaster_key_blob_t* key) {
    if (handle == nullptr || key == nullptr || key->key_material == nullptr) {
        return KM_ERROR_UNEXPECTED_NULL_POINTER;
    }

    uint8_t* sbuf = acquire_zeroed_sbuffer(handle);
    if (sbuf == nullptr) {
        return KM_ERROR_INVALID_ARGUMENT;
    }

    auto* req = reinterpret_cast<qti_km_delete_key_req_t*>(sbuf);
    req->cmd_id = KEYMASTER_DELETE_KEY;
    req->key_blob_offset = sizeof(qti_km_delete_key_req_t);
    req->key_blob_len = static_cast<uint32_t>(key->key_material_size);

    size_t max_blob = QSEECOM_BUFFER_SIZE - sizeof(qti_km_delete_key_req_t);
    if (key->key_material_size >= max_blob) {
        return KM_ERROR_INVALID_INPUT_LENGTH;
    }
    memcpy(sbuf + sizeof(qti_km_delete_key_req_t), key->key_material, key->key_material_size);

    size_t req_len = sizeof(qti_km_delete_key_req_t) + key->key_material_size;
    auto* resp = reinterpret_cast<qti_km_status_resp_t*>(sbuf + req_len);
    uint32_t resp_cap = QSEECOM_BUFFER_SIZE - static_cast<uint32_t>(req_len);
    int ret = send_ta_cmd(handle, req, static_cast<uint32_t>(req_len), resp, resp_cap);
    if (ret != 0 || resp->status != 0) {
        KM_LOGE("Delete send cmd failed");
        KM_LOGE("ret: %d", ret);
        KM_LOGE("resp->status: %d", resp->status);
        return static_cast<keymaster_error_t>(ret != 0 ? ret : resp->status);
    }
    return KM_ERROR_OK;
}

/* FUN_0010a644 */
keymaster_error_t km_delete_all_keys_new(km_handle_t* handle) {
    if (handle == nullptr) {
        return KM_ERROR_UNEXPECTED_NULL_POINTER;
    }

    uint8_t* sbuf = acquire_zeroed_sbuffer(handle);
    if (sbuf == nullptr) {
        return KM_ERROR_INVALID_ARGUMENT;
    }

    auto* req = reinterpret_cast<qti_km_delete_all_req_t*>(sbuf);
    req->cmd_id = KEYMASTER_DELETE_ALL_KEYS;

    auto* resp = reinterpret_cast<qti_km_status_resp_t*>(sbuf + sizeof(qti_km_delete_all_req_t));
    uint32_t resp_cap = QSEECOM_BUFFER_SIZE - sizeof(qti_km_delete_all_req_t);
    int ret = send_ta_cmd(handle, req, sizeof(qti_km_delete_all_req_t), resp, resp_cap);
    if (ret != 0) {
        KM_LOGE("Delete All send cmd failed");
        KM_LOGE("ret: %d", ret);
        KM_LOGE("resp->status: %d", resp->status);
        return static_cast<keymaster_error_t>(ret);
    }
    if (resp->status != 0) {
        KM_LOGE("Delete All send cmd failed");
        KM_LOGE("ret: %d", 0);
        KM_LOGE("resp->status: %d", resp->status);
    }
    /* Original returns KM_ERROR_OK even when resp->status != 0. */
    return KM_ERROR_OK;
}
