/*
 * Qualcomm QTI Keymaster 1.0 HAL module entrypoints, legacy TA (< 2.15) path,
 * TA >= 2.15 fallback dispatch wrappers, and QTI SOTER/ATTK extensions.
 *
 * Function mapping to original keystore.msm8952.so:
 *   _INIT_0      @ 0x101610 -> s_old_ec_ops map (BSS 0x10e108..0x10e11f)
 *   FUN_00101720 -> generate_key_old()
 *   FUN_00101b2c -> KmSerialize_old()
 *   FUN_00101cb8 -> KmDeserialize_old()
 *   FUN_00101e2c -> get_key_characteristics_old()
 *   FUN_00102250 -> import_key_old()
 *   FUN_00102848 -> export_key_old()
 *   FUN_00102cfc -> export_soter()
 *   FUN_00102f98 -> begin_old()
 *   FUN_001034b4 -> KmAbort_old()
 *   FUN_00103788 -> update_old()
 *   FUN_00103b24 -> finish_old()
 *   FUN_001041dc -> get_supported_algorithms()
 *   FUN_001043e8 -> get_supported_block_modes()
 *   FUN_00104600 -> get_supported_padding_modes()
 *   FUN_00104818 -> get_supported_digests()
 *   FUN_00104a30 -> get_supported_import_formats()
 *   FUN_00104cb0 -> get_supported_export_formats()
 *   FUN_00104f30 -> generate_key()
 *   FUN_00104fec -> get_key_characteristics()
 *   FUN_001050bc -> import_key()
 *   FUN_00105198 -> export_key()
 *   FUN_00105234 -> begin()
 *   FUN_001052d0 -> update()
 *   FUN_00105384 -> finish()
 *   FUN_00105424 -> KmAbort()
 *   FUN_00105478 -> generate_attk_key_pair()
 *   FUN_0010562c -> verify_attk_key_pair()
 *   FUN_001057dc -> export_attk_public_key()
 *   FUN_00105b6c -> get_device_id()
 *   FUN_00105d64 -> HwKmOpen()
 *   FUN_0010649c -> HwKmClose()
 *   FUN_00106520 -> add_rng_entropy_old()
 *   FUN_00106538 -> delete_key_old()
 *   FUN_00106778 -> delete_all_keys_old()
 *   FUN_00106978 -> add_rng_entropy()
 *   FUN_00106990 -> delete_key()
 *   FUN_001069a4 -> delete_all_keys()
 *   HMI          @ 0x10e010 -> HAL_MODULE_INFO_SYM
 */

#include "keymaster_qti.h"

#include <errno.h>
#include <map>
#include <mutex>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <android/log.h>
#include <cutils/properties.h>
#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>

#define KM_LOGE(...) __android_log_print(ANDROID_LOG_ERROR, QTI_KM_LOG_TAG, __VA_ARGS__)

namespace {

std::mutex s_old_ec_ops_mutex;
std::map<keymaster_operation_handle_t, keymaster_purpose_t> s_old_ec_ops;

void old_ec_op_insert(keymaster_operation_handle_t op, keymaster_purpose_t purpose) {
    std::lock_guard<std::mutex> lock(s_old_ec_ops_mutex);
    s_old_ec_ops.insert({op, purpose});
}

void old_ec_op_erase(keymaster_operation_handle_t op) {
    std::lock_guard<std::mutex> lock(s_old_ec_ops_mutex);
    s_old_ec_ops.erase(op);
}

bool old_ec_op_take_if_purpose(keymaster_operation_handle_t op, keymaster_purpose_t expected) {
    std::lock_guard<std::mutex> lock(s_old_ec_ops_mutex);
    auto it = s_old_ec_ops.find(op);
    if (it != s_old_ec_ops.end() && it->second == expected) {
        s_old_ec_ops.erase(it);
        return true;
    }
    return false;
}

bool validate_device_context(const keymaster1_device_t* dev,
                             km_handle_t** out_km,
                             struct QSEECom_handle** out_qsee,
                             uint8_t** out_sbuf) {
    auto* km = static_cast<km_handle_t*>(dev->context);
    if (km == nullptr) {
        KM_LOGE("km_handle NULL");
        return false;
    }
    struct QSEECom_handle* qsee = km->qseecom;
    if (qsee == nullptr) {
        KM_LOGE("Qseecom handle NULL");
        return false;
    }
    uint8_t* sbuf = qsee->ion_sbuffer;
    if (sbuf == nullptr) {
        KM_LOGE("handle->ion_sbuffer handle NULL");
        return false;
    }
    *out_km = km;
    *out_qsee = qsee;
    *out_sbuf = sbuf;
    return true;
}

int send_cmd_with_clks(km_handle_t* km,
                       struct QSEECom_handle* qsee,
                       void* req,
                       uint32_t req_len,
                       void* resp,
                       uint32_t resp_len,
                       const char* pretty_fn,
                       bool* out_clk_failed) {
    *out_clk_failed = false;
    int clk_ret = km->scale_bus_bandwidth(qsee, QSEECOM_BANDWIDTH_HIGH);
    if (clk_ret < 0) {
        KM_LOGE("%s() failed to enable clks, ret = %d", pretty_fn, clk_ret);
        *out_clk_failed = true;
        return clk_ret;
    }
    int ret = km->send_cmd(qsee, req, req_len, resp, resp_len);
    if (km->scale_bus_bandwidth(qsee, QSEECOM_BANDWIDTH_LOW) != 0) {
        KM_LOGE("%s() failed to disable clks", pretty_fn);
    }
    return ret;
}

void free_param_blobs(keymaster_key_param_t* params, size_t count) {
    if (params == nullptr) {
        return;
    }
    for (size_t i = 0; i < count; ++i) {
        keymaster_tag_type_t type = keymaster_tag_get_type(params[i].tag);
        if (type == KM_BIGNUM || type == KM_BYTES) {
            free(const_cast<uint8_t*>(params[i].blob.data));
            params[i].blob.data = nullptr;
        }
    }
}

/* FUN_00101b2c */
int KmSerialize_old(const keymaster_key_param_t* params,
                    uint8_t* out_buf,
                    size_t out_capacity,
                    uint32_t count,
                    uint32_t* out_indirect_len) {
    uint64_t array_bytes = static_cast<uint64_t>(count) * sizeof(qti_km_key_param_t);
    if (array_bytes > out_capacity) {
        return KM_ERROR_INVALID_INPUT_LENGTH;
    }

    uint32_t indirect_used = 0;
    for (uint32_t i = 0; i < count; ++i) {
        const keymaster_key_param_t& src = params[i];
        qti_km_key_param_t dst;
        memset(&dst, 0, sizeof(dst));

        keymaster_tag_type_t tag_type = keymaster_tag_get_type(src.tag);
        switch (tag_type) {
            case KM_INVALID:
                return -1;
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
                if (src.blob.data_length > out_capacity - (array_bytes + indirect_used)) {
                    return KM_ERROR_INVALID_INPUT_LENGTH;
                }
                if (src.blob.data_length > 0 && src.blob.data == nullptr) {
                    return KM_ERROR_UNEXPECTED_NULL_POINTER;
                }
                uint32_t len = static_cast<uint32_t>(src.blob.data_length);
                dst.tag = src.tag;
                dst.blob.data_length = len;
                qti_memscpy(out_buf + array_bytes + indirect_used,
                            len, src.blob.data, src.blob.data_length);
                dst.blob.offset = static_cast<uint32_t>(array_bytes) + indirect_used;
                indirect_used += len;
                break;
            }
            default:
                continue;
        }
        memcpy(out_buf + static_cast<size_t>(i) * sizeof(qti_km_key_param_t),
               &dst, sizeof(dst));
    }

    *out_indirect_len = indirect_used;
    return 0;
}

/* FUN_00101cb8 */
int KmDeserialize_old(const uint8_t* in_buf,
                      size_t in_capacity,
                      keymaster_key_param_t* out_params,
                      uint32_t count) {
    if (static_cast<uint64_t>(count) * sizeof(qti_km_key_param_t) > in_capacity) {
        return KM_ERROR_INVALID_KEY_BLOB;
    }

    for (uint32_t i = 0; i < count; ++i) {
        qti_km_key_param_t src;
        memcpy(&src,
               in_buf + static_cast<size_t>(i) * sizeof(qti_km_key_param_t),
               sizeof(src));
        keymaster_key_param_t& dst = out_params[i];
        memset(&dst, 0, sizeof(dst));

        keymaster_tag_type_t tag_type = keymaster_tag_get_type(static_cast<keymaster_tag_t>(src.tag));
        switch (tag_type) {
            case KM_INVALID:
                return -1;
            case KM_ENUM:
            case KM_ENUM_REP:
            case KM_UINT:
            case KM_UINT_REP:
                dst.tag = static_cast<keymaster_tag_t>(src.tag);
                dst.enumerated = src.enumerated;
                break;
            case KM_ULONG:
            case KM_DATE:
            case KM_ULONG_REP:
                dst.tag = static_cast<keymaster_tag_t>(src.tag);
                dst.long_integer = src.long_integer;
                break;
            case KM_BOOL:
                dst.tag = static_cast<keymaster_tag_t>(src.tag);
                dst.boolean = (src.boolean != 0);
                break;
            case KM_BIGNUM:
            case KM_BYTES: {
                uint32_t len = src.blob.data_length;
                if (len > in_capacity || src.blob.offset > in_capacity - len) {
                    return KM_ERROR_INVALID_KEY_BLOB;
                }
                dst.tag = static_cast<keymaster_tag_t>(src.tag);
                dst.blob.data_length = len;
                uint8_t* buf = static_cast<uint8_t*>(malloc(len));
                dst.blob.data = buf;
                if (buf == nullptr) {
                    return KM_ERROR_MEMORY_ALLOCATION_FAILED;
                }
                qti_memscpy(buf, len, in_buf + src.blob.offset, len);
                break;
            }
            default:
                break;
        }
    }
    return 0;
}

keymaster_error_t deserialize_characteristics_old(const uint8_t* resp_base,
                                                  uint32_t resp_cap,
                                                  uint32_t hw_off,
                                                  uint32_t hw_bytes,
                                                  uint32_t sw_off,
                                                  uint32_t sw_bytes,
                                                  keymaster_key_characteristics_t** out) {
    if (hw_off > resp_cap || sw_off > resp_cap ||
        hw_bytes > resp_cap - hw_off || sw_bytes > resp_cap - sw_off) {
        return KM_ERROR_INVALID_KEY_BLOB;
    }

    auto* ch = static_cast<keymaster_key_characteristics_t*>(
        calloc(1, sizeof(keymaster_key_characteristics_t)));
    *out = ch;
    if (ch == nullptr) {
        return KM_ERROR_MEMORY_ALLOCATION_FAILED;
    }

    size_t hw_count = hw_bytes / sizeof(qti_km_key_param_t);
    size_t sw_count = sw_bytes / sizeof(qti_km_key_param_t);

    ch->hw_enforced.length = hw_count;
    ch->hw_enforced.params = static_cast<keymaster_key_param_t*>(
        calloc(hw_count > 0 ? hw_count : 1, sizeof(keymaster_key_param_t)));
    if (ch->hw_enforced.params == nullptr) {
        free(ch);
        *out = nullptr;
        return KM_ERROR_MEMORY_ALLOCATION_FAILED;
    }

    ch->sw_enforced.length = sw_count;
    ch->sw_enforced.params = static_cast<keymaster_key_param_t*>(
        calloc(sw_count > 0 ? sw_count : 1, sizeof(keymaster_key_param_t)));
    if (ch->sw_enforced.params == nullptr) {
        free(ch->hw_enforced.params);
        free(ch);
        *out = nullptr;
        return KM_ERROR_MEMORY_ALLOCATION_FAILED;
    }

    int err = KmDeserialize_old(resp_base + hw_off, resp_cap - hw_off,
                                ch->hw_enforced.params, static_cast<uint32_t>(hw_count));
    if (err == 0) {
        err = KmDeserialize_old(resp_base + sw_off, resp_cap - sw_off,
                                ch->sw_enforced.params, static_cast<uint32_t>(sw_count));
    }
    if (err != 0) {
        free_param_blobs(ch->hw_enforced.params, hw_count);
        free_param_blobs(ch->sw_enforced.params, sw_count);
        free(ch->hw_enforced.params);
        free(ch->sw_enforced.params);
        free(ch);
        *out = nullptr;
        KM_LOGE("(keymaster_error_t)KmDeserialize_old failed");
        KM_LOGE("ret: %d", err);
        return static_cast<keymaster_error_t>(err);
    }

    return KM_ERROR_OK;
}

/* FUN_00102cfc */
keymaster_error_t export_soter(const keymaster1_device_t* dev,
                               const keymaster_key_blob_t* key_blob,
                               const uint8_t* pub_key_der,
                               size_t pub_key_der_len,
                               keymaster_blob_t* export_data) {
    if (dev == nullptr || key_blob == nullptr || key_blob->key_material == nullptr ||
        export_data == nullptr || pub_key_der == nullptr || key_blob->key_material_size == 0) {
        KM_LOGE("pointer NULL");
        return KM_ERROR_UNEXPECTED_NULL_POINTER;
    }
    if (pub_key_der_len == 0) {
        return KM_ERROR_INVALID_ARGUMENT;
    }

    km_handle_t* km = nullptr;
    struct QSEECom_handle* qsee = nullptr;
    uint8_t* sbuf = nullptr;
    if (!validate_device_context(dev, &km, &qsee, &sbuf)) {
        return KM_ERROR_INVALID_ARGUMENT;
    }

    memset(sbuf, 0, QSEECOM_BUFFER_SIZE);
    auto* req = reinterpret_cast<qti_km_export_soter_req_t*>(sbuf);
    req->cmd_id = KEYMASTER_EXPORT_SOTER_KEY;

    size_t offset = sizeof(qti_km_export_soter_req_t);
    if (key_blob->key_material_size > QSEECOM_BUFFER_SIZE - offset) {
        return KM_ERROR_INVALID_INPUT_LENGTH;
    }
    req->key_blob_offset = static_cast<uint32_t>(offset);
    req->key_blob_len = static_cast<uint32_t>(key_blob->key_material_size);
    qti_memscpy(sbuf + offset, key_blob->key_material_size,
                key_blob->key_material, key_blob->key_material_size);
    offset += req->key_blob_len;

    if (pub_key_der_len > QSEECOM_BUFFER_SIZE - offset) {
        return KM_ERROR_INVALID_INPUT_LENGTH;
    }
    req->pub_key_offset = static_cast<uint32_t>(offset);
    req->pub_key_len = static_cast<uint32_t>(pub_key_der_len);
    qti_memscpy(sbuf + offset, pub_key_der_len, pub_key_der, pub_key_der_len);
    offset += req->pub_key_len;

    if (offset + sizeof(qti_km_attk_resp_t) > QSEECOM_BUFFER_SIZE) {
        return KM_ERROR_INVALID_INPUT_LENGTH;
    }

    auto* resp = reinterpret_cast<qti_km_attk_resp_t*>(sbuf + offset);
    uint32_t resp_cap = QSEECOM_BUFFER_SIZE - static_cast<uint32_t>(offset);
    resp->data_offset = sizeof(qti_km_attk_resp_t);
    resp->data_len = resp_cap - sizeof(qti_km_attk_resp_t);

    int ret = km->send_cmd(qsee, req, static_cast<uint32_t>(offset), resp, resp_cap);
    if (ret != 0 || resp->status != 0) {
        KM_LOGE("Export soter failed");
        KM_LOGE("ret: %d", ret);
        KM_LOGE("resp->status: %d", resp->status);
        return static_cast<keymaster_error_t>(ret != 0 ? ret : resp->status);
    }

    if (resp->data_len > resp_cap || resp->data_offset > resp_cap - resp->data_len) {
        return KM_ERROR_UNKNOWN_ERROR;
    }

    uint8_t* out_buf = static_cast<uint8_t*>(malloc(resp->data_len));
    if (out_buf == nullptr) {
        KM_LOGE("Could not allocate memory for public key data");
        return KM_ERROR_KEY_EXPORT_OPTIONS_INVALID;
    }
    qti_memscpy(out_buf, resp->data_len,
                reinterpret_cast<const uint8_t*>(resp) + resp->data_offset,
                resp->data_len);
    export_data->data = out_buf;
    export_data->data_length = resp->data_len;
    return KM_ERROR_OK;
}

/* --------------------------------------------------------------------------
 * Legacy KM1 TA (< 2.15) functions (*_old)
 * -------------------------------------------------------------------------- */

/* FUN_001034b4 */
keymaster_error_t KmAbort_old(const keymaster1_device_t* dev,
                              keymaster_operation_handle_t operation_handle) {
    old_ec_op_erase(operation_handle);

    if (dev == nullptr) {
        return KM_ERROR_UNEXPECTED_NULL_POINTER;
    }

    km_handle_t* km = nullptr;
    struct QSEECom_handle* qsee = nullptr;
    uint8_t* sbuf = nullptr;
    if (!validate_device_context(dev, &km, &qsee, &sbuf)) {
        return KM_ERROR_INVALID_ARGUMENT;
    }

    memset(sbuf, 0, QSEECOM_BUFFER_SIZE);
    auto* req = reinterpret_cast<qti_km_abort_req_t*>(sbuf);
    req->cmd_id = KEYMASTER_ABORT;
    req->op_handle = operation_handle;

    auto* resp = reinterpret_cast<qti_km_status_resp_t*>(sbuf + sizeof(qti_km_abort_req_t));
    bool clk_failed = false;
    int ret = send_cmd_with_clks(
        km, qsee, req, sizeof(qti_km_abort_req_t),
        resp, QSEECOM_BUFFER_SIZE - sizeof(qti_km_abort_req_t),
        __PRETTY_FUNCTION__, &clk_failed);
    if (clk_failed) {
        return static_cast<keymaster_error_t>(ret);
    }
    if (ret != 0 || resp->status != 0) {
        KM_LOGE("Abort send cmd failed");
        KM_LOGE("ret: %d", ret);
        KM_LOGE("resp->status: %d", resp->status);
        return static_cast<keymaster_error_t>(ret != 0 ? ret : resp->status);
    }
    return KM_ERROR_OK;
}

/* FUN_00101720 */
keymaster_error_t generate_key_old(const keymaster1_device_t* dev,
                                   const keymaster_key_param_set_t* params,
                                   keymaster_key_blob_t* key_blob,
                                   keymaster_key_characteristics_t** characteristics) {
    if (dev == nullptr || params == nullptr) {
        return KM_ERROR_UNEXPECTED_NULL_POINTER;
    }
    if (key_blob == nullptr) {
        return KM_ERROR_OUTPUT_PARAMETER_NULL;
    }

    km_handle_t* km = nullptr;
    struct QSEECom_handle* qsee = nullptr;
    uint8_t* sbuf = nullptr;
    if (!validate_device_context(dev, &km, &qsee, &sbuf)) {
        return KM_ERROR_INVALID_ARGUMENT;
    }

    memset(sbuf, 0, QSEECOM_BUFFER_SIZE);
    auto* req = reinterpret_cast<qti_km_gen_key_req_t*>(sbuf);
    req->cmd_id = KEYMASTER_GENERATE_KEY;
    req->params_offset = sizeof(qti_km_gen_key_req_t);
    uint32_t count = static_cast<uint32_t>(params->length);
    req->params_count = count;

    uint32_t indirect_len = 0;
    int ser_ret = KmSerialize_old(params->params,
                                  sbuf + sizeof(qti_km_gen_key_req_t),
                                  QSEECOM_BUFFER_SIZE - sizeof(qti_km_gen_key_req_t),
                                  count, &indirect_len);
    if (ser_ret != 0) {
        KM_LOGE("(keymaster_error_t)KmSerialize_old failed");
        KM_LOGE("ret: %d", ser_ret);
        return static_cast<keymaster_error_t>(ser_ret);
    }

    uint32_t req_len = sizeof(qti_km_gen_key_req_t) +
                       count * static_cast<uint32_t>(sizeof(qti_km_key_param_t)) +
                       indirect_len;
    if (req_len + sizeof(qti_km_gen_key_resp_old_t) > QSEECOM_BUFFER_SIZE) {
        return KM_ERROR_INVALID_INPUT_LENGTH;
    }

    auto* resp = reinterpret_cast<qti_km_gen_key_resp_old_t*>(sbuf + req_len);
    uint32_t resp_cap = QSEECOM_BUFFER_SIZE - req_len;
    bool clk_failed = false;
    int ret = send_cmd_with_clks(km, qsee, req, req_len, resp, resp_cap,
                                 __PRETTY_FUNCTION__, &clk_failed);
    if (clk_failed) {
        return static_cast<keymaster_error_t>(ret);
    }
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
    qti_memscpy(material, blob_len,
                reinterpret_cast<const uint8_t*>(resp) + resp->key_blob_offset,
                blob_len);
    key_blob->key_material = material;
    key_blob->key_material_size = blob_len;

    if (characteristics == nullptr) {
        return KM_ERROR_OK;
    }

    return deserialize_characteristics_old(
        reinterpret_cast<const uint8_t*>(resp), resp_cap,
        resp->hw_enforced_offset, resp->hw_enforced_len,
        resp->sw_enforced_offset, resp->sw_enforced_len,
        characteristics);
}

/* FUN_00101e2c */
keymaster_error_t get_key_characteristics_old(const keymaster1_device_t* dev,
                                              const keymaster_key_blob_t* key_blob,
                                              const keymaster_blob_t* client_id,
                                              const keymaster_blob_t* app_data,
                                              keymaster_key_characteristics_t** characteristics) {
    if (dev == nullptr || key_blob == nullptr || key_blob->key_material == nullptr) {
        return KM_ERROR_UNEXPECTED_NULL_POINTER;
    }
    if (characteristics == nullptr) {
        return KM_ERROR_OUTPUT_PARAMETER_NULL;
    }

    km_handle_t* km = nullptr;
    struct QSEECom_handle* qsee = nullptr;
    uint8_t* sbuf = nullptr;
    if (!validate_device_context(dev, &km, &qsee, &sbuf)) {
        return KM_ERROR_INVALID_ARGUMENT;
    }

    memset(sbuf, 0, QSEECOM_BUFFER_SIZE);
    auto* req = reinterpret_cast<qti_km_get_key_char_req_t*>(sbuf);
    req->cmd_id = KEYMASTER_GET_KEY_CHARACTERISTICS;
    size_t offset = sizeof(qti_km_get_key_char_req_t);

    if (key_blob->key_material_size > QSEECOM_BUFFER_SIZE - offset) {
        return KM_ERROR_INVALID_INPUT_LENGTH;
    }
    req->key_blob_offset = static_cast<uint32_t>(offset);
    req->key_blob_len = static_cast<uint32_t>(key_blob->key_material_size);
    qti_memscpy(sbuf + offset, key_blob->key_material_size,
                key_blob->key_material, key_blob->key_material_size);
    offset += req->key_blob_len;

    if (client_id != nullptr && client_id->data != nullptr && client_id->data_length != 0) {
        if (client_id->data_length > QSEECOM_BUFFER_SIZE - offset) {
            return KM_ERROR_INVALID_INPUT_LENGTH;
        }
        req->client_id_offset = static_cast<uint32_t>(offset);
        req->client_id_len = static_cast<uint32_t>(client_id->data_length);
        qti_memscpy(sbuf + offset, client_id->data_length,
                    client_id->data, client_id->data_length);
        offset += req->client_id_len;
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
        qti_memscpy(sbuf + offset, app_data->data_length,
                    app_data->data, app_data->data_length);
        offset += req->app_data_len;
    } else {
        req->app_data_offset = 0;
        req->app_data_len = 0;
    }

    if (offset + sizeof(qti_km_get_key_char_resp_old_t) > QSEECOM_BUFFER_SIZE) {
        return KM_ERROR_INVALID_INPUT_LENGTH;
    }

    auto* resp = reinterpret_cast<qti_km_get_key_char_resp_old_t*>(sbuf + offset);
    uint32_t resp_cap = QSEECOM_BUFFER_SIZE - static_cast<uint32_t>(offset);
    bool clk_failed = false;
    int ret = send_cmd_with_clks(km, qsee, req, static_cast<uint32_t>(offset),
                                 resp, resp_cap, __PRETTY_FUNCTION__, &clk_failed);
    if (clk_failed) {
        return static_cast<keymaster_error_t>(ret);
    }
    if (ret != 0 || resp->status != 0) {
        KM_LOGE("Get key charac send cmd failed");
        KM_LOGE("ret: %d", ret);
        KM_LOGE("resp->status: %d", resp->status);
        return static_cast<keymaster_error_t>(ret != 0 ? ret : resp->status);
    }

    return deserialize_characteristics_old(
        reinterpret_cast<const uint8_t*>(resp), resp_cap,
        resp->hw_enforced_offset, resp->hw_enforced_len,
        resp->sw_enforced_offset, resp->sw_enforced_len,
        characteristics);
}

/* FUN_00102250 */
keymaster_error_t import_key_old(const struct keymaster1_device* dev,
                                 const keymaster_key_param_set_t* params,
                                 keymaster_key_format_t key_format,
                                 const keymaster_blob_t* key_data,
                                 keymaster_key_blob_t* key_blob,
                                 keymaster_key_characteristics_t** characteristics) {
    if (dev == nullptr || params == nullptr || key_data == nullptr ||
        key_data->data == nullptr || key_data->data_length == 0) {
        return KM_ERROR_UNEXPECTED_NULL_POINTER;
    }
    if (key_blob == nullptr) {
        return KM_ERROR_OUTPUT_PARAMETER_NULL;
    }

    km_handle_t* km = nullptr;
    struct QSEECom_handle* qsee = nullptr;
    uint8_t* sbuf = nullptr;
    if (!validate_device_context(dev, &km, &qsee, &sbuf)) {
        return KM_ERROR_INVALID_ARGUMENT;
    }

    memset(sbuf, 0, QSEECOM_BUFFER_SIZE);
    auto* req = reinterpret_cast<qti_km_import_key_req_t*>(sbuf);
    uint32_t count = static_cast<uint32_t>(params->length);
    req->cmd_id = KEYMASTER_IMPORT_KEY;
    req->key_format = key_format;
    req->params_offset = sizeof(qti_km_import_key_req_t);
    req->params_count = count;

    uint32_t indirect_len = 0;
    int ser_ret = KmSerialize_old(params->params,
                                  sbuf + sizeof(qti_km_import_key_req_t),
                                  QSEECOM_BUFFER_SIZE - sizeof(qti_km_import_key_req_t),
                                  count, &indirect_len);
    if (ser_ret != 0) {
        KM_LOGE("(keymaster_error_t)KmSerialize_old failed");
        KM_LOGE("ret: %d", ser_ret);
        return static_cast<keymaster_error_t>(ser_ret);
    }

    size_t offset = sizeof(qti_km_import_key_req_t) +
                    static_cast<size_t>(count) * sizeof(qti_km_key_param_t) +
                    indirect_len;

    for (uint32_t i = 0; i < count; ++i) {
        if (params->params[i].tag != KM_TAG_ALGORITHM) {
            continue;
        }

        if (params->params[i].enumerated == KM_ALGORITHM_EC) {
            if (km->ta_major_version < KM_TA_EC_IMPORT_MIN_MAJOR ||
                km->ta_minor_version < KM_TA_EC_IMPORT_MIN_MINOR) {
                return KM_ERROR_UNSUPPORTED_ALGORITHM;
            }
            km_internal_ec_priv_t ec = {};
            keymaster_error_t err = pkcs8_to_internal(KM_ALGORITHM_EC, key_data, &ec);
            if (err != KM_ERROR_OK || ec.priv_key == nullptr ||
                ec.pub_x == nullptr || ec.pub_y == nullptr) {
                free(ec.priv_key);
                free(ec.pub_x);
                free(ec.pub_y);
                KM_LOGE("(keymaster_error_t)pkcs8_to_internal failed");
                KM_LOGE("ret: %d", err);
                return err;
            }

            size_t total_ec = sizeof(qti_km_ec_key_t) +
                              ec.priv_key_len + ec.pub_x_len + ec.pub_y_len;
            if (offset > QSEECOM_BUFFER_SIZE || total_ec > QSEECOM_BUFFER_SIZE - offset) {
                free(ec.priv_key);
                free(ec.pub_x);
                free(ec.pub_y);
                return KM_ERROR_INVALID_INPUT_LENGTH;
            }

            auto* ec_wire = reinterpret_cast<qti_km_ec_key_t*>(sbuf + offset);
            uint8_t* ec_base = sbuf + offset;
            req->key_data_offset = static_cast<uint32_t>(offset);
            req->key_data_len = static_cast<uint32_t>(total_ec);

            ec_wire->key_size_bits = ec.key_size_bits;
            ec_wire->priv_offset = sizeof(qti_km_ec_key_t);
            ec_wire->priv_len = static_cast<uint32_t>(ec.priv_key_len);
            qti_memscpy(ec_base + ec_wire->priv_offset, ec.priv_key_len,
                        ec.priv_key, ec.priv_key_len);

            ec_wire->pub_x_offset = ec_wire->priv_offset + ec_wire->priv_len;
            ec_wire->pub_x_len = static_cast<uint32_t>(ec.pub_x_len);
            qti_memscpy(ec_base + ec_wire->pub_x_offset, ec.pub_x_len,
                        ec.pub_x, ec.pub_x_len);

            ec_wire->pub_y_offset = ec_wire->pub_x_offset + ec_wire->pub_x_len;
            ec_wire->pub_y_len = static_cast<uint32_t>(ec.pub_y_len);
            qti_memscpy(ec_base + ec_wire->pub_y_offset, ec.pub_y_len,
                        ec.pub_y, ec.pub_y_len);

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
            qti_memscpy(sbuf + offset, key_data->data_length,
                        key_data->data, key_data->data_length);
            offset += key_data->data_length;
        }

        if (offset + sizeof(qti_km_gen_key_resp_old_t) > QSEECOM_BUFFER_SIZE) {
            return KM_ERROR_INVALID_INPUT_LENGTH;
        }

        auto* resp = reinterpret_cast<qti_km_gen_key_resp_old_t*>(sbuf + offset);
        uint32_t resp_cap = QSEECOM_BUFFER_SIZE - static_cast<uint32_t>(offset);
        bool clk_failed = false;
        int ret = send_cmd_with_clks(km, qsee, req, static_cast<uint32_t>(offset),
                                     resp, resp_cap, __PRETTY_FUNCTION__, &clk_failed);
        if (clk_failed) {
            return static_cast<keymaster_error_t>(ret);
        }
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
        uint8_t* material = static_cast<uint8_t*>(malloc(blob_len));
        if (material == nullptr) {
            return KM_ERROR_MEMORY_ALLOCATION_FAILED;
        }
        qti_memscpy(material, blob_len,
                    reinterpret_cast<const uint8_t*>(resp) + resp->key_blob_offset,
                    blob_len);
        key_blob->key_material = material;
        key_blob->key_material_size = blob_len;

        if (characteristics == nullptr) {
            return KM_ERROR_OK;
        }

        return deserialize_characteristics_old(
            reinterpret_cast<const uint8_t*>(resp), resp_cap,
            resp->hw_enforced_offset, resp->hw_enforced_len,
            resp->sw_enforced_offset, resp->sw_enforced_len,
            characteristics);
    }

    return KM_ERROR_INVALID_KEY_BLOB;
}

/* FUN_00102848 */
keymaster_error_t export_key_old(const struct keymaster1_device* dev,
                                 keymaster_key_format_t export_format,
                                 const keymaster_key_blob_t* key_to_export,
                                 const keymaster_blob_t* client_id,
                                 const keymaster_blob_t* app_data,
                                 keymaster_blob_t* export_data) {
    if (dev == nullptr || key_to_export == nullptr ||
        key_to_export->key_material == nullptr || key_to_export->key_material_size == 0) {
        return KM_ERROR_UNEXPECTED_NULL_POINTER;
    }
    if (export_data == nullptr) {
        return KM_ERROR_OUTPUT_PARAMETER_NULL;
    }

    km_handle_t* km = nullptr;
    struct QSEECom_handle* qsee = nullptr;
    uint8_t* sbuf = nullptr;
    if (!validate_device_context(dev, &km, &qsee, &sbuf)) {
        return KM_ERROR_INVALID_ARGUMENT;
    }

    memset(sbuf, 0, QSEECOM_BUFFER_SIZE);
    auto* req = reinterpret_cast<qti_km_export_key_req_t*>(sbuf);
    req->cmd_id = KEYMASTER_EXPORT_KEY;
    req->export_format = export_format;
    size_t offset = sizeof(qti_km_export_key_req_t);

    if (key_to_export->key_material_size > QSEECOM_BUFFER_SIZE - offset) {
        return KM_ERROR_INVALID_INPUT_LENGTH;
    }
    req->key_blob_offset = static_cast<uint32_t>(offset);
    req->key_blob_len = static_cast<uint32_t>(key_to_export->key_material_size);
    qti_memscpy(sbuf + offset, key_to_export->key_material_size,
                key_to_export->key_material, key_to_export->key_material_size);
    offset += req->key_blob_len;

    if (client_id != nullptr && client_id->data != nullptr && client_id->data_length != 0) {
        if (client_id->data_length > QSEECOM_BUFFER_SIZE - offset) {
            return KM_ERROR_INVALID_INPUT_LENGTH;
        }
        req->client_id_offset = static_cast<uint32_t>(offset);
        req->client_id_len = static_cast<uint32_t>(client_id->data_length);
        qti_memscpy(sbuf + offset, client_id->data_length,
                    client_id->data, client_id->data_length);
        offset += req->client_id_len;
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
        qti_memscpy(sbuf + offset, app_data->data_length,
                    app_data->data, app_data->data_length);
        offset += req->app_data_len;
    } else {
        req->app_data_offset = 0;
        req->app_data_len = 0;
    }

    bool has_soter_field = (km->ta_major_version >= KM_TA_SOTER_EXPORT_MIN_MAJOR &&
                            km->ta_minor_version >= KM_TA_SOTER_EXPORT_MIN_MINOR);
    uint32_t resp_hdr_size = has_soter_field ? 0x18U : 0x14U;
    if (offset + resp_hdr_size > QSEECOM_BUFFER_SIZE) {
        return KM_ERROR_INVALID_INPUT_LENGTH;
    }

    auto* resp = reinterpret_cast<qti_km_export_key_resp_t*>(sbuf + offset);
    uint32_t resp_cap = QSEECOM_BUFFER_SIZE - static_cast<uint32_t>(offset);
    resp->key_data_offset = resp_hdr_size;
    resp->key_data_len = resp_cap - resp_hdr_size;

    bool clk_failed = false;
    int ret = send_cmd_with_clks(km, qsee, req, static_cast<uint32_t>(offset),
                                 resp, resp_cap, __PRETTY_FUNCTION__, &clk_failed);
    if (clk_failed) {
        return static_cast<keymaster_error_t>(ret);
    }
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
        if (resp->key_data_len < sizeof(qti_km_ec_key_t) || key_avail < sizeof(qti_km_ec_key_t)) {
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
        if (resp->key_data_len < sizeof(qti_km_rsa_pub_key_t) ||
            key_avail < sizeof(qti_km_rsa_pub_key_t)) {
            return KM_ERROR_UNKNOWN_ERROR;
        }
        qti_km_rsa_pub_key_t rsa_hdr;
        memcpy(&rsa_hdr, key_ptr, sizeof(rsa_hdr));
        if (rsa_hdr.mod_len > key_avail || rsa_hdr.mod_offset > key_avail - rsa_hdr.mod_len ||
            rsa_hdr.exp_len > key_avail || rsa_hdr.exp_offset > key_avail - rsa_hdr.exp_len) {
            return KM_ERROR_UNKNOWN_ERROR;
        }
        pub.rsa_modulus = key_ptr + rsa_hdr.mod_offset;
        pub.rsa_modulus_len = rsa_hdr.mod_len;
        pub.rsa_exponent = key_ptr + rsa_hdr.exp_offset;
        pub.rsa_exponent_len = rsa_hdr.exp_len;
    } else {
        KM_LOGE("Unsupported alg: %u", pub.algorithm);
        return KM_ERROR_UNSUPPORTED_ALGORITHM;
    }

    keymaster_blob_t der_key = {};
    keymaster_error_t err = internal_to_x509(&pub, &der_key);
    if (err != KM_ERROR_OK) {
        return err;
    }

    uint32_t is_soter = 0;
#ifdef QTI_PRESERVE_ORIG_BUGS
    is_soter = resp->is_soter;
#else
    if (has_soter_field) {
        is_soter = resp->is_soter;
    }
#endif
    if (is_soter == 0) {
        *export_data = der_key;
        return KM_ERROR_OK;
    }

    err = export_soter(dev, key_to_export, der_key.data, der_key.data_length, export_data);
    free(const_cast<uint8_t*>(der_key.data));
    if (err != KM_ERROR_OK) {
        KM_LOGE("export_soter failed with ret: %d", err);
    }
    return err;
}

/* FUN_00102f98 */
keymaster_error_t begin_old(const struct keymaster1_device* dev,
                            keymaster_purpose_t purpose,
                            const keymaster_key_blob_t* key,
                            const keymaster_key_param_set_t* in_params,
                            keymaster_key_param_set_t* out_params,
                            keymaster_operation_handle_t* operation_handle) {
    if (dev == nullptr || key == nullptr || key->key_material == nullptr) {
        return KM_ERROR_UNEXPECTED_NULL_POINTER;
    }
    if (operation_handle == nullptr) {
        return KM_ERROR_OUTPUT_PARAMETER_NULL;
    }

    km_handle_t* km = nullptr;
    struct QSEECom_handle* qsee = nullptr;
    uint8_t* sbuf = nullptr;
    if (!validate_device_context(dev, &km, &qsee, &sbuf)) {
        return KM_ERROR_INVALID_ARGUMENT;
    }

    memset(sbuf, 0, QSEECOM_BUFFER_SIZE);
    auto* req = reinterpret_cast<qti_km_begin_req_t*>(sbuf);
    req->cmd_id = KEYMASTER_BEGIN;
    req->purpose = purpose;
    size_t offset = sizeof(qti_km_begin_req_t);

    if (key->key_material_size > QSEECOM_BUFFER_SIZE - offset) {
        return KM_ERROR_INVALID_INPUT_LENGTH;
    }
    req->key_blob_offset = static_cast<uint32_t>(offset);
    req->key_blob_len = static_cast<uint32_t>(key->key_material_size);
    qti_memscpy(sbuf + offset, key->key_material_size,
                key->key_material, key->key_material_size);
    offset += req->key_blob_len;

    if (in_params != nullptr && in_params->length != 0 && in_params->params != nullptr) {
        uint32_t count = static_cast<uint32_t>(in_params->length);
        req->params_offset = static_cast<uint32_t>(offset);
        req->params_count = count;
        uint32_t indirect_len = 0;
        int ser_ret = KmSerialize_old(in_params->params,
                                      sbuf + offset,
                                      QSEECOM_BUFFER_SIZE - offset,
                                      count, &indirect_len);
        if (ser_ret != 0) {
            KM_LOGE("(keymaster_error_t)KmSerialize_old failed");
            KM_LOGE("ret: %d", ser_ret);
            return static_cast<keymaster_error_t>(ser_ret);
        }
        offset += static_cast<size_t>(count) * sizeof(qti_km_key_param_t) + indirect_len;
    } else {
        req->params_offset = 0;
        req->params_count = 0;
    }

    if (offset + sizeof(qti_km_begin_resp_old_t) > QSEECOM_BUFFER_SIZE) {
        return KM_ERROR_INVALID_INPUT_LENGTH;
    }

    auto* resp = reinterpret_cast<qti_km_begin_resp_old_t*>(sbuf + offset);
    uint32_t resp_cap = QSEECOM_BUFFER_SIZE - static_cast<uint32_t>(offset);
    bool clk_failed = false;
    int ret = send_cmd_with_clks(km, qsee, req, static_cast<uint32_t>(offset),
                                 resp, resp_cap, __PRETTY_FUNCTION__, &clk_failed);
    if (clk_failed) {
        return static_cast<keymaster_error_t>(ret);
    }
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
    uint32_t out_count = resp->out_params_count;

    if (out_count == 0) {
        if (out_params != nullptr) {
            out_params->params = nullptr;
            out_params->length = 0;
        }
    } else {
        if (out_params == nullptr) {
            KmAbort_old(dev, op_handle);
            return KM_ERROR_OUTPUT_PARAMETER_NULL;
        }
        if (resp->out_params_offset > resp_cap) {
            KmAbort_old(dev, op_handle);
            *operation_handle = 0;
            return KM_ERROR_UNKNOWN_ERROR;
        }
        auto* params_buf = static_cast<keymaster_key_param_t*>(
            calloc(out_count, sizeof(keymaster_key_param_t)));
        out_params->params = params_buf;
        if (params_buf == nullptr) {
            out_params->length = 0;
            KmAbort_old(dev, op_handle);
            return KM_ERROR_MEMORY_ALLOCATION_FAILED;
        }
        int deser_ret = KmDeserialize_old(
            reinterpret_cast<const uint8_t*>(resp) + resp->out_params_offset,
            resp_cap - resp->out_params_offset,
            params_buf, out_count);
        if (deser_ret != 0) {
            free_param_blobs(params_buf, out_count);
            free(params_buf);
            out_params->params = nullptr;
            out_params->length = 0;
            KmAbort_old(dev, op_handle);
            *operation_handle = 0;
            KM_LOGE("(keymaster_error_t)KmDeserialize_old failed");
            KM_LOGE("ret: %d", deser_ret);
            return static_cast<keymaster_error_t>(deser_ret);
        }
        out_params->length = out_count;
    }

    *operation_handle = op_handle;
    if (algorithm == KM_ALGORITHM_EC) {
        old_ec_op_insert(op_handle, purpose);
    }
    return KM_ERROR_OK;
}

/* FUN_00103788 */
keymaster_error_t update_old(const struct keymaster1_device* dev,
                             keymaster_operation_handle_t operation_handle,
                             const keymaster_key_param_set_t* in_params,
                             const keymaster_blob_t* input,
                             size_t* input_consumed,
                             keymaster_key_param_set_t* out_params,
                             keymaster_blob_t* output) {
    if (dev == nullptr) {
        return KM_ERROR_UNEXPECTED_NULL_POINTER;
    }
    if (input_consumed == nullptr) {
        return KM_ERROR_OUTPUT_PARAMETER_NULL;
    }

    km_handle_t* km = nullptr;
    struct QSEECom_handle* qsee = nullptr;
    uint8_t* sbuf = nullptr;
    if (!validate_device_context(dev, &km, &qsee, &sbuf)) {
        return KM_ERROR_INVALID_ARGUMENT;
    }

    memset(sbuf, 0, QSEECOM_BUFFER_SIZE);
    auto* req = reinterpret_cast<qti_km_update_req_t*>(sbuf);
    req->cmd_id = KEYMASTER_UPDATE;
    req->op_handle = operation_handle;
    size_t offset = sizeof(qti_km_update_req_t);

    if (in_params != nullptr && in_params->length != 0 && in_params->params != nullptr) {
        uint32_t count = static_cast<uint32_t>(in_params->length);
        req->params_offset = static_cast<uint32_t>(offset);
        req->params_count = count;
        uint32_t indirect_len = 0;
        int ser_ret = KmSerialize_old(in_params->params,
                                      sbuf + offset,
                                      QSEECOM_BUFFER_SIZE - offset,
                                      count, &indirect_len);
        if (ser_ret != 0) {
            KM_LOGE("(keymaster_error_t)KmSerialize_old failed");
            KM_LOGE("ret: %d", ser_ret);
            return static_cast<keymaster_error_t>(ser_ret);
        }
        offset += static_cast<size_t>(count) * sizeof(qti_km_key_param_t) + indirect_len;
    } else {
        req->params_offset = 0;
        req->params_count = 0;
    }

    if (input != nullptr && input->data != nullptr && input->data_length != 0) {
        size_t chunk = (input->data_length > MAX_DATA_CHUNK_SIZE)
                           ? MAX_DATA_CHUNK_SIZE
                           : input->data_length;
        if (chunk > QSEECOM_BUFFER_SIZE - offset) {
            return KM_ERROR_INVALID_INPUT_LENGTH;
        }
        req->input_offset = static_cast<uint32_t>(offset);
        req->input_len = static_cast<uint32_t>(chunk);
        qti_memscpy(sbuf + offset, MAX_DATA_CHUNK_SIZE, input->data, chunk);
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

    bool clk_failed = false;
    int ret = send_cmd_with_clks(km, qsee, req, static_cast<uint32_t>(offset),
                                 resp, resp_cap, __PRETTY_FUNCTION__, &clk_failed);
    if (clk_failed) {
        return static_cast<keymaster_error_t>(ret);
    }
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
        qti_memscpy(out_buf, out_len,
                    reinterpret_cast<const uint8_t*>(resp) + resp->output_offset,
                    out_len);
    }

    if (out_params != nullptr) {
        out_params->params = nullptr;
        out_params->length = 0;
    }
    return KM_ERROR_OK;
}

/* FUN_00103b24 */
keymaster_error_t finish_old(const struct keymaster1_device* dev,
                             keymaster_operation_handle_t operation_handle,
                             const keymaster_key_param_set_t* in_params,
                             const keymaster_blob_t* signature,
                             keymaster_key_param_set_t* out_params,
                             keymaster_blob_t* output) {
    if (dev == nullptr) {
        return KM_ERROR_UNEXPECTED_NULL_POINTER;
    }

    km_handle_t* km = nullptr;
    struct QSEECom_handle* qsee = nullptr;
    uint8_t* sbuf = nullptr;
    if (!validate_device_context(dev, &km, &qsee, &sbuf)) {
        return KM_ERROR_INVALID_ARGUMENT;
    }

    memset(sbuf, 0, QSEECOM_BUFFER_SIZE);
    auto* req = reinterpret_cast<qti_km_finish_req_old_t*>(sbuf);
    req->cmd_id = KEYMASTER_FINISH;
    req->op_handle = operation_handle;
    size_t offset = sizeof(qti_km_finish_req_old_t);

    if (in_params != nullptr && in_params->length != 0 && in_params->params != nullptr) {
        uint32_t count = static_cast<uint32_t>(in_params->length);
        req->params_offset = static_cast<uint32_t>(offset);
        req->params_count = count;
        uint32_t indirect_len = 0;
#ifdef QTI_PRESERVE_ORIG_BUGS
        /*
         * Original 0x103bc4 wrote serialized params at sbuf + 0x150
         * (0x1c * sizeof(qti_km_key_param_t) pointer-arithmetic bug) while
         * recording req->params_offset = 0x1c.
         */
        size_t ser_off = offset * sizeof(qti_km_key_param_t);
#else
        size_t ser_off = offset;
#endif
        int ser_ret = KmSerialize_old(in_params->params,
                                      sbuf + ser_off,
                                      QSEECOM_BUFFER_SIZE - ser_off,
                                      count, &indirect_len);
        if (ser_ret != 0) {
            KM_LOGE("(keymaster_error_t)KmSerialize_old failed");
            KM_LOGE("ret: %d", ser_ret);
            return static_cast<keymaster_error_t>(ser_ret);
        }
        offset += static_cast<size_t>(count) * sizeof(qti_km_key_param_t) + indirect_len;
    } else {
        req->params_offset = 0;
        req->params_count = 0;
    }

    if (signature != nullptr && signature->data_length != 0 && signature->data != nullptr) {
        req->signature_offset = static_cast<uint32_t>(offset);
        if (old_ec_op_take_if_purpose(operation_handle, KM_PURPOSE_VERIFY)) {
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
            qti_memscpy(sig_base + sig_wire->r_offset, ec_sig.r_len, ec_sig.r, ec_sig.r_len);
            sig_wire->s_offset = sig_wire->r_offset + sig_wire->r_len;
            sig_wire->s_len = static_cast<uint32_t>(ec_sig.s_len);
            qti_memscpy(sig_base + sig_wire->s_offset, ec_sig.s_len, ec_sig.s, ec_sig.s_len);
            uint32_t total_sig = sig_wire->s_offset + sig_wire->s_len;
            free(ec_sig.r);
            free(ec_sig.s);
            req->signature_len = total_sig;
            offset += total_sig;
        } else {
            size_t sig_len = (signature->data_length <= MAX_DATA_CHUNK_SIZE)
                                 ? signature->data_length
                                 : MAX_DATA_CHUNK_SIZE;
            if (sig_len > QSEECOM_BUFFER_SIZE - offset) {
                return KM_ERROR_INVALID_INPUT_LENGTH;
            }
            req->signature_len = static_cast<uint32_t>(sig_len);
            qti_memscpy(sbuf + offset, MAX_DATA_CHUNK_SIZE, signature->data, sig_len);
            offset += sig_len;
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

    bool clk_failed = false;
    int ret = send_cmd_with_clks(km, qsee, req, static_cast<uint32_t>(offset),
                                 resp, resp_cap, __PRETTY_FUNCTION__, &clk_failed);
    if (clk_failed) {
        return static_cast<keymaster_error_t>(ret);
    }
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
        old_ec_op_erase(operation_handle);
        return static_cast<keymaster_error_t>(ret != 0 ? ret : resp->status);
    }

    uint32_t out_len = resp->output_len;
    if (out_len == 0 || resp->output_offset == 0) {
        old_ec_op_erase(operation_handle);
        if (output != nullptr) {
            output->data = nullptr;
            output->data_length = 0;
        }
    } else {
        if (output == nullptr) {
            old_ec_op_erase(operation_handle);
            return KM_ERROR_OUTPUT_PARAMETER_NULL;
        }
        if (out_len > resp_cap || resp->output_offset > resp_cap - out_len) {
            old_ec_op_erase(operation_handle);
            return KM_ERROR_UNKNOWN_ERROR;
        }
        uint8_t* raw_out = reinterpret_cast<uint8_t*>(resp) + resp->output_offset;
        if (old_ec_op_take_if_purpose(operation_handle, KM_PURPOSE_SIGN)) {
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
            qti_memscpy(out_buf, out_len, raw_out, out_len);
        }
    }

    if (out_params != nullptr) {
        out_params->params = nullptr;
        out_params->length = 0;
    }
    return KM_ERROR_OK;
}

/* FUN_00106520 */
keymaster_error_t add_rng_entropy_old(const keymaster1_device_t* dev,
                                      const uint8_t* data,
                                      size_t data_length) {
    if (dev == nullptr || data == nullptr || data_length == 0) {
        return KM_ERROR_UNEXPECTED_NULL_POINTER;
    }
    return KM_ERROR_OK;
}

/* FUN_00106538 */
keymaster_error_t delete_key_old(const struct keymaster1_device* dev,
                                 const keymaster_key_blob_t* key) {
    if (dev == nullptr || key == nullptr || key->key_material == nullptr) {
        return KM_ERROR_UNEXPECTED_NULL_POINTER;
    }

    km_handle_t* km = nullptr;
    struct QSEECom_handle* qsee = nullptr;
    uint8_t* sbuf = nullptr;
    if (!validate_device_context(dev, &km, &qsee, &sbuf)) {
        return KM_ERROR_INVALID_ARGUMENT;
    }

    memset(sbuf, 0, QSEECOM_BUFFER_SIZE);
    auto* req = reinterpret_cast<qti_km_delete_key_req_t*>(sbuf);
    req->cmd_id = KEYMASTER_DELETE_KEY;
    req->key_blob_offset = sizeof(qti_km_delete_key_req_t);
    if (key->key_material_size >= QSEECOM_BUFFER_SIZE - sizeof(qti_km_delete_key_req_t)) {
        return KM_ERROR_INVALID_INPUT_LENGTH;
    }
    req->key_blob_len = static_cast<uint32_t>(key->key_material_size);
    qti_memscpy(sbuf + sizeof(qti_km_delete_key_req_t), key->key_material_size,
                key->key_material, key->key_material_size);

    uint32_t req_len = sizeof(qti_km_delete_key_req_t) + req->key_blob_len;
    auto* resp = reinterpret_cast<qti_km_status_resp_t*>(sbuf + req_len);
    bool clk_failed = false;
    int ret = send_cmd_with_clks(km, qsee, req, req_len,
                                 resp, QSEECOM_BUFFER_SIZE - req_len,
                                 __PRETTY_FUNCTION__, &clk_failed);
    if (clk_failed) {
        return static_cast<keymaster_error_t>(ret);
    }
    if (ret != 0 || resp->status != 0) {
        KM_LOGE("Delete send cmd failed");
        KM_LOGE("ret: %d", ret);
        KM_LOGE("resp->status: %d", resp->status);
        return static_cast<keymaster_error_t>(ret != 0 ? ret : resp->status);
    }
    return KM_ERROR_OK;
}

/* FUN_00106778 */
keymaster_error_t delete_all_keys_old(const struct keymaster1_device* dev) {
    if (dev == nullptr) {
        return KM_ERROR_UNEXPECTED_NULL_POINTER;
    }

    km_handle_t* km = nullptr;
    struct QSEECom_handle* qsee = nullptr;
    uint8_t* sbuf = nullptr;
    if (!validate_device_context(dev, &km, &qsee, &sbuf)) {
        return KM_ERROR_INVALID_ARGUMENT;
    }

    memset(sbuf, 0, QSEECOM_BUFFER_SIZE);
    auto* req = reinterpret_cast<qti_km_delete_all_req_t*>(sbuf);
    req->cmd_id = KEYMASTER_DELETE_ALL_KEYS;

    auto* resp = reinterpret_cast<qti_km_status_resp_t*>(sbuf + sizeof(qti_km_delete_all_req_t));
    bool clk_failed = false;
    int ret = send_cmd_with_clks(
        km, qsee, req, sizeof(qti_km_delete_all_req_t),
        resp, QSEECOM_BUFFER_SIZE - sizeof(qti_km_delete_all_req_t),
        __PRETTY_FUNCTION__, &clk_failed);
    if (clk_failed) {
        return static_cast<keymaster_error_t>(ret);
    }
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

/* --------------------------------------------------------------------------
 * Shared capability query functions (used for both old and new TA versions)
 * -------------------------------------------------------------------------- */

/* FUN_001041dc */
keymaster_error_t get_supported_algorithms(const keymaster1_device_t* dev,
                                           keymaster_algorithm_t** algorithms,
                                           size_t* algorithms_length) {
    if (dev == nullptr) {
        return KM_ERROR_UNEXPECTED_NULL_POINTER;
    }
    if (algorithms == nullptr || algorithms_length == nullptr) {
        return KM_ERROR_OUTPUT_PARAMETER_NULL;
    }

    km_handle_t* km = nullptr;
    struct QSEECom_handle* qsee = nullptr;
    uint8_t* sbuf = nullptr;
    if (!validate_device_context(dev, &km, &qsee, &sbuf)) {
        return KM_ERROR_INVALID_ARGUMENT;
    }

    memset(sbuf, 0, QSEECOM_BUFFER_SIZE);
    auto* req = reinterpret_cast<qti_km_supported_alg_req_t*>(sbuf);
    req->cmd_id = KEYMASTER_GET_SUPPORTED_ALGORITHMS;
    auto* resp = reinterpret_cast<qti_km_supported_resp_t*>(sbuf + 4);

    bool clk_failed = false;
    /* Exact original wire lengths: sbuf_len = 0x40, rbuf = sbuf + 4, rbuf_len = 0xa000. */
    int ret = send_cmd_with_clks(km, qsee, req, 0x40, resp, QSEECOM_BUFFER_SIZE,
                                 __PRETTY_FUNCTION__, &clk_failed);
    if (clk_failed) {
        return static_cast<keymaster_error_t>(ret);
    }
    if (ret != 0 || resp->status != 0) {
        KM_LOGE("Supported algorithms send cmd failed");
        KM_LOGE("ret: %d", ret);
        KM_LOGE("resp->status: %d", resp->status);
        *algorithms = nullptr;
        *algorithms_length = 0;
        return static_cast<keymaster_error_t>(ret != 0 ? ret : resp->status);
    }

    uint32_t data_len = resp->data_length;
    if (data_len > QSEECOM_BUFFER_SIZE - 0x0c) {
        *algorithms = nullptr;
        *algorithms_length = 0;
        return KM_ERROR_UNKNOWN_ERROR;
    }
    auto* out = static_cast<keymaster_algorithm_t*>(malloc(data_len > 0 ? data_len : 1));
    *algorithms = out;
    if (out == nullptr) {
        *algorithms_length = 0;
        return KM_ERROR_MEMORY_ALLOCATION_FAILED;
    }
    qti_memscpy(out, data_len, sbuf + 0x0c, data_len);
    *algorithms_length = data_len >> 2;
    return KM_ERROR_OK;
}

/* FUN_001043e8 */
keymaster_error_t get_supported_block_modes(const keymaster1_device_t* dev,
                                            keymaster_algorithm_t algorithm,
                                            keymaster_purpose_t purpose,
                                            keymaster_block_mode_t** modes,
                                            size_t* modes_length) {
    if (dev == nullptr) {
        return KM_ERROR_UNEXPECTED_NULL_POINTER;
    }
    if (modes == nullptr || modes_length == nullptr) {
        return KM_ERROR_OUTPUT_PARAMETER_NULL;
    }

    km_handle_t* km = nullptr;
    struct QSEECom_handle* qsee = nullptr;
    uint8_t* sbuf = nullptr;
    if (!validate_device_context(dev, &km, &qsee, &sbuf)) {
        return KM_ERROR_INVALID_ARGUMENT;
    }

    memset(sbuf, 0, QSEECOM_BUFFER_SIZE);
    auto* req = reinterpret_cast<qti_km_supported_by_alg_purpose_req_t*>(sbuf);
    req->cmd_id = KEYMASTER_GET_SUPPORTED_BLOCK_MODES;
    req->algorithm = algorithm;
    req->purpose = purpose;

    auto* resp = reinterpret_cast<qti_km_supported_resp_t*>(sbuf + sizeof(*req));
    uint32_t resp_cap = QSEECOM_BUFFER_SIZE - sizeof(*req);
    bool clk_failed = false;
    int ret = send_cmd_with_clks(km, qsee, req, sizeof(*req), resp, resp_cap,
                                 __PRETTY_FUNCTION__, &clk_failed);
    if (clk_failed) {
        return static_cast<keymaster_error_t>(ret);
    }
    if (ret != 0 || resp->status != 0) {
        KM_LOGE("Supported block modes send cmd failed");
        KM_LOGE("ret: %d", ret);
        KM_LOGE("resp->status: %d", resp->status);
        *modes = nullptr;
        *modes_length = 0;
        return static_cast<keymaster_error_t>(ret != 0 ? ret : resp->status);
    }

    uint32_t data_len = resp->data_length;
    if (data_len > resp_cap - sizeof(*resp)) {
        *modes = nullptr;
        *modes_length = 0;
        return KM_ERROR_UNKNOWN_ERROR;
    }
    auto* out = static_cast<keymaster_block_mode_t*>(malloc(data_len > 0 ? data_len : 1));
    *modes = out;
    if (out == nullptr) {
        *modes_length = 0;
        return KM_ERROR_MEMORY_ALLOCATION_FAILED;
    }
    qti_memscpy(out, data_len, sbuf + sizeof(*req) + sizeof(*resp), data_len);
    *modes_length = data_len >> 2;
    return KM_ERROR_OK;
}

/* FUN_00104600 */
keymaster_error_t get_supported_padding_modes(const keymaster1_device_t* dev,
                                              keymaster_algorithm_t algorithm,
                                              keymaster_purpose_t purpose,
                                              keymaster_padding_t** modes,
                                              size_t* modes_length) {
    if (dev == nullptr) {
        return KM_ERROR_UNEXPECTED_NULL_POINTER;
    }
    if (modes == nullptr || modes_length == nullptr) {
        return KM_ERROR_OUTPUT_PARAMETER_NULL;
    }

    km_handle_t* km = nullptr;
    struct QSEECom_handle* qsee = nullptr;
    uint8_t* sbuf = nullptr;
    if (!validate_device_context(dev, &km, &qsee, &sbuf)) {
        return KM_ERROR_INVALID_ARGUMENT;
    }

    memset(sbuf, 0, QSEECOM_BUFFER_SIZE);
    auto* req = reinterpret_cast<qti_km_supported_by_alg_purpose_req_t*>(sbuf);
    req->cmd_id = KEYMASTER_GET_SUPPORTED_PADDING_MODES;
    req->algorithm = algorithm;
    req->purpose = purpose;

    auto* resp = reinterpret_cast<qti_km_supported_resp_t*>(sbuf + sizeof(*req));
    uint32_t resp_cap = QSEECOM_BUFFER_SIZE - sizeof(*req);
    bool clk_failed = false;
    int ret = send_cmd_with_clks(km, qsee, req, sizeof(*req), resp, resp_cap,
                                 __PRETTY_FUNCTION__, &clk_failed);
    if (clk_failed) {
        return static_cast<keymaster_error_t>(ret);
    }
    if (ret != 0 || resp->status != 0) {
        KM_LOGE("Supported padding modes send cmd failed");
        KM_LOGE("ret: %d", ret);
        KM_LOGE("resp->status: %d", resp->status);
        *modes = nullptr;
        *modes_length = 0;
        return static_cast<keymaster_error_t>(ret != 0 ? ret : resp->status);
    }

    uint32_t data_len = resp->data_length;
    if (data_len > resp_cap - sizeof(*resp)) {
        *modes = nullptr;
        *modes_length = 0;
        return KM_ERROR_UNKNOWN_ERROR;
    }
    auto* out = static_cast<keymaster_padding_t*>(malloc(data_len > 0 ? data_len : 1));
    *modes = out;
    if (out == nullptr) {
        *modes_length = 0;
        return KM_ERROR_MEMORY_ALLOCATION_FAILED;
    }
    qti_memscpy(out, data_len, sbuf + sizeof(*req) + sizeof(*resp), data_len);
    *modes_length = data_len >> 2;
    return KM_ERROR_OK;
}

/* FUN_00104818 */
keymaster_error_t get_supported_digests(const keymaster1_device_t* dev,
                                        keymaster_algorithm_t algorithm,
                                        keymaster_purpose_t purpose,
                                        keymaster_digest_t** digests,
                                        size_t* digests_length) {
    if (dev == nullptr) {
        return KM_ERROR_UNEXPECTED_NULL_POINTER;
    }
    if (digests == nullptr || digests_length == nullptr) {
        return KM_ERROR_OUTPUT_PARAMETER_NULL;
    }

    km_handle_t* km = nullptr;
    struct QSEECom_handle* qsee = nullptr;
    uint8_t* sbuf = nullptr;
    if (!validate_device_context(dev, &km, &qsee, &sbuf)) {
        return KM_ERROR_INVALID_ARGUMENT;
    }

    memset(sbuf, 0, QSEECOM_BUFFER_SIZE);
    auto* req = reinterpret_cast<qti_km_supported_by_alg_purpose_req_t*>(sbuf);
    req->cmd_id = KEYMASTER_GET_SUPPORTED_DIGESTS;
    req->algorithm = algorithm;
    req->purpose = purpose;

    auto* resp = reinterpret_cast<qti_km_supported_resp_t*>(sbuf + sizeof(*req));
    uint32_t resp_cap = QSEECOM_BUFFER_SIZE - sizeof(*req);
    bool clk_failed = false;
    int ret = send_cmd_with_clks(km, qsee, req, sizeof(*req), resp, resp_cap,
                                 __PRETTY_FUNCTION__, &clk_failed);
    if (clk_failed) {
        return static_cast<keymaster_error_t>(ret);
    }
    if (ret != 0 || resp->status != 0) {
        KM_LOGE("Supported digests send cmd failed");
        KM_LOGE("ret: %d", ret);
        KM_LOGE("resp->status: %d", resp->status);
        *digests = nullptr;
        *digests_length = 0;
        return static_cast<keymaster_error_t>(ret != 0 ? ret : resp->status);
    }

    uint32_t data_len = resp->data_length;
    if (data_len > resp_cap - sizeof(*resp)) {
        *digests = nullptr;
        *digests_length = 0;
        return KM_ERROR_UNKNOWN_ERROR;
    }
    auto* out = static_cast<keymaster_digest_t*>(malloc(data_len > 0 ? data_len : 1));
    *digests = out;
    if (out == nullptr) {
        *digests_length = 0;
        return KM_ERROR_MEMORY_ALLOCATION_FAILED;
    }
    qti_memscpy(out, data_len, sbuf + sizeof(*req) + sizeof(*resp), data_len);
    *digests_length = data_len >> 2;
    return KM_ERROR_OK;
}

/* FUN_00104a30 */
keymaster_error_t get_supported_import_formats(const keymaster1_device_t* dev,
                                               keymaster_algorithm_t algorithm,
                                               keymaster_key_format_t** formats,
                                               size_t* formats_length) {
    if (dev == nullptr) {
        return KM_ERROR_UNEXPECTED_NULL_POINTER;
    }
    if (formats == nullptr || formats_length == nullptr) {
        return KM_ERROR_OUTPUT_PARAMETER_NULL;
    }

    km_handle_t* km = nullptr;
    struct QSEECom_handle* qsee = nullptr;
    uint8_t* sbuf = nullptr;
    if (!validate_device_context(dev, &km, &qsee, &sbuf)) {
        return KM_ERROR_INVALID_ARGUMENT;
    }

    memset(sbuf, 0, QSEECOM_BUFFER_SIZE);
    auto* req = reinterpret_cast<qti_km_supported_formats_req_t*>(sbuf);
    req->cmd_id = KEYMASTER_GET_SUPPORTED_IMPORT_FORMATS;
    req->algorithm = algorithm;

    /* Exact original wire layout: sbuf_len = 8, rbuf = sbuf + 0x0c, rbuf_len = 0x9ff8. */
    auto* resp = reinterpret_cast<qti_km_supported_resp_t*>(sbuf + 0x0c);
    bool clk_failed = false;
    int ret = send_cmd_with_clks(km, qsee, req, sizeof(*req),
                                 resp, QSEECOM_BUFFER_SIZE - sizeof(*req),
                                 __PRETTY_FUNCTION__, &clk_failed);
    if (clk_failed) {
        return static_cast<keymaster_error_t>(ret);
    }
    if (ret != 0 || resp->status != 0) {
        KM_LOGE("Supported import formats send cmd failed");
        KM_LOGE("ret: %d", ret);
        KM_LOGE("resp->status: %d", resp->status);
        *formats = nullptr;
        *formats_length = 0;
        return static_cast<keymaster_error_t>(ret != 0 ? ret : resp->status);
    }

    uint32_t data_len = resp->data_length;
    if (data_len > QSEECOM_BUFFER_SIZE - 0x14) {
        *formats = nullptr;
        *formats_length = 0;
        return KM_ERROR_UNKNOWN_ERROR;
    }
    auto* out = static_cast<keymaster_key_format_t*>(malloc(data_len > 0 ? data_len : 1));
    *formats = out;
    if (out == nullptr) {
        *formats_length = 0;
        return KM_ERROR_MEMORY_ALLOCATION_FAILED;
    }
    qti_memscpy(out, data_len, sbuf + 0x14, data_len);
    *formats_length = data_len >> 2;
    return KM_ERROR_OK;
}

/* FUN_00104cb0 */
keymaster_error_t get_supported_export_formats(const keymaster1_device_t* dev,
                                               keymaster_algorithm_t algorithm,
                                               keymaster_key_format_t** formats,
                                               size_t* formats_length) {
    if (dev == nullptr) {
        return KM_ERROR_UNEXPECTED_NULL_POINTER;
    }
    if (formats == nullptr || formats_length == nullptr) {
        return KM_ERROR_OUTPUT_PARAMETER_NULL;
    }

    km_handle_t* km = nullptr;
    struct QSEECom_handle* qsee = nullptr;
    uint8_t* sbuf = nullptr;
    if (!validate_device_context(dev, &km, &qsee, &sbuf)) {
        return KM_ERROR_INVALID_ARGUMENT;
    }

    memset(sbuf, 0, QSEECOM_BUFFER_SIZE);
    auto* req = reinterpret_cast<qti_km_supported_formats_req_t*>(sbuf);
    req->cmd_id = KEYMASTER_GET_SUPPORTED_EXPORT_FORMATS;
    req->algorithm = algorithm;

    /* Exact original wire layout: sbuf_len = 8, rbuf = sbuf + 0x0c, rbuf_len = 0x9ff8. */
    auto* resp = reinterpret_cast<qti_km_supported_resp_t*>(sbuf + 0x0c);
    bool clk_failed = false;
    int ret = send_cmd_with_clks(km, qsee, req, sizeof(*req),
                                 resp, QSEECOM_BUFFER_SIZE - sizeof(*req),
                                 __PRETTY_FUNCTION__, &clk_failed);
    if (clk_failed) {
        return static_cast<keymaster_error_t>(ret);
    }
    if (ret != 0 || resp->status != 0) {
        KM_LOGE("Supported export formats send cmd failed");
        KM_LOGE("ret: %d", ret);
        KM_LOGE("resp->status: %d", resp->status);
        *formats = nullptr;
        *formats_length = 0;
        return static_cast<keymaster_error_t>(ret != 0 ? ret : resp->status);
    }

    uint32_t data_len = resp->data_length;
    if (data_len > QSEECOM_BUFFER_SIZE - 0x14) {
        *formats = nullptr;
        *formats_length = 0;
        return KM_ERROR_UNKNOWN_ERROR;
    }
    auto* out = static_cast<keymaster_key_format_t*>(malloc(data_len > 0 ? data_len : 1));
    *formats = out;
    if (out == nullptr) {
        *formats_length = 0;
        return KM_ERROR_MEMORY_ALLOCATION_FAILED;
    }
    qti_memscpy(out, data_len, sbuf + 0x14, data_len);
    *formats_length = data_len >> 2;
    return KM_ERROR_OK;
}

/* --------------------------------------------------------------------------
 * TA >= 2.15 dispatch wrappers (try v2, fallback to *_old on -10000)
 * -------------------------------------------------------------------------- */

/* FUN_00106978 */
keymaster_error_t add_rng_entropy_v2(const keymaster1_device_t* dev,
                                     const uint8_t* data,
                                     size_t data_length) {
    if (dev == nullptr || data == nullptr || data_length == 0) {
        return KM_ERROR_UNEXPECTED_NULL_POINTER;
    }
    return KM_ERROR_OK;
}

/* FUN_00104f30 */
keymaster_error_t generate_key_v2(const keymaster1_device_t* dev,
                                  const keymaster_key_param_set_t* params,
                                  keymaster_key_blob_t* key_blob,
                                  keymaster_key_characteristics_t** characteristics) {
    if (dev == nullptr) {
        return KM_ERROR_UNEXPECTED_NULL_POINTER;
    }
    keymaster_key_characteristics_t* ch = nullptr;
    if (characteristics != nullptr) {
        ch = static_cast<keymaster_key_characteristics_t*>(
            calloc(1, sizeof(keymaster_key_characteristics_t)));
        if (ch == nullptr) {
            return KM_ERROR_MEMORY_ALLOCATION_FAILED;
        }
    }

    keymaster_error_t ret = km_generate_key_new(
        static_cast<km_handle_t*>(dev->context), params, key_blob, ch);
    if (ret == KM_ERROR_OK) {
        if (characteristics != nullptr) {
            *characteristics = ch;
            return KM_ERROR_OK;
        }
    } else if (static_cast<int32_t>(ret) == KM_ERROR_FALLBACK_OLD) {
        free(ch);
        return generate_key_old(dev, params, key_blob, characteristics);
    }

    free(ch);
    return ret;
}

/* FUN_00104fec */
keymaster_error_t get_key_characteristics_v2(const keymaster1_device_t* dev,
                                             const keymaster_key_blob_t* key_blob,
                                             const keymaster_blob_t* client_id,
                                             const keymaster_blob_t* app_data,
                                             keymaster_key_characteristics_t** characteristics) {
    if (dev == nullptr) {
        return KM_ERROR_UNEXPECTED_NULL_POINTER;
    }
    keymaster_key_characteristics_t* ch = nullptr;
    if (characteristics != nullptr) {
        ch = static_cast<keymaster_key_characteristics_t*>(
            calloc(1, sizeof(keymaster_key_characteristics_t)));
        if (ch == nullptr) {
            return KM_ERROR_MEMORY_ALLOCATION_FAILED;
        }
    }

    keymaster_error_t ret = km_get_key_characteristics_new(
        static_cast<km_handle_t*>(dev->context), key_blob, client_id, app_data, ch);
    if (ret == KM_ERROR_OK) {
        if (characteristics != nullptr) {
            *characteristics = ch;
            return KM_ERROR_OK;
        }
    } else if (static_cast<int32_t>(ret) == KM_ERROR_FALLBACK_OLD) {
        free(ch);
        return get_key_characteristics_old(dev, key_blob, client_id, app_data, characteristics);
    }

    free(ch);
    return ret;
}

/* FUN_001050bc */
keymaster_error_t import_key_v2(const struct keymaster1_device* dev,
                                const keymaster_key_param_set_t* params,
                                keymaster_key_format_t key_format,
                                const keymaster_blob_t* key_data,
                                keymaster_key_blob_t* key_blob,
                                keymaster_key_characteristics_t** characteristics) {
    if (dev == nullptr) {
        return KM_ERROR_UNEXPECTED_NULL_POINTER;
    }
    keymaster_key_characteristics_t* ch = nullptr;
    if (characteristics != nullptr) {
        ch = static_cast<keymaster_key_characteristics_t*>(
            calloc(1, sizeof(keymaster_key_characteristics_t)));
        if (ch == nullptr) {
            return KM_ERROR_MEMORY_ALLOCATION_FAILED;
        }
    }

    keymaster_error_t ret = km_import_key_new(
        static_cast<km_handle_t*>(dev->context), params, key_format, key_data, key_blob, ch);
    if (ret == KM_ERROR_OK) {
        if (characteristics != nullptr) {
            *characteristics = ch;
            return KM_ERROR_OK;
        }
    } else if (static_cast<int32_t>(ret) == KM_ERROR_FALLBACK_OLD) {
        free(ch);
        return import_key_old(dev, params, key_format, key_data, key_blob, characteristics);
    }

    free(ch);
    return ret;
}

/* FUN_00105198 */
keymaster_error_t export_key_v2(const struct keymaster1_device* dev,
                                keymaster_key_format_t export_format,
                                const keymaster_key_blob_t* key_to_export,
                                const keymaster_blob_t* client_id,
                                const keymaster_blob_t* app_data,
                                keymaster_blob_t* export_data) {
    if (dev == nullptr) {
        return KM_ERROR_UNEXPECTED_NULL_POINTER;
    }
    keymaster_error_t ret = km_export_key_new(
        static_cast<km_handle_t*>(dev->context),
        export_format, key_to_export, client_id, app_data, export_data);
    if (static_cast<int32_t>(ret) == KM_ERROR_FALLBACK_OLD) {
        return export_key_old(dev, export_format, key_to_export, client_id, app_data, export_data);
    }
    return ret;
}

/* FUN_00106990 */
keymaster_error_t delete_key_v2(const struct keymaster1_device* dev,
                                const keymaster_key_blob_t* key) {
    if (dev == nullptr) {
        return KM_ERROR_UNEXPECTED_NULL_POINTER;
    }
    return km_delete_key_new(static_cast<km_handle_t*>(dev->context), key);
}

/* FUN_001069a4 */
keymaster_error_t delete_all_keys_v2(const struct keymaster1_device* dev) {
    if (dev == nullptr) {
        return KM_ERROR_UNEXPECTED_NULL_POINTER;
    }
    return km_delete_all_keys_new(static_cast<km_handle_t*>(dev->context));
}

/* FUN_00105234 */
keymaster_error_t begin_v2(const struct keymaster1_device* dev,
                           keymaster_purpose_t purpose,
                           const keymaster_key_blob_t* key,
                           const keymaster_key_param_set_t* in_params,
                           keymaster_key_param_set_t* out_params,
                           keymaster_operation_handle_t* operation_handle) {
    if (dev == nullptr) {
        return KM_ERROR_UNEXPECTED_NULL_POINTER;
    }
    keymaster_error_t ret = km_begin_new(
        static_cast<km_handle_t*>(dev->context),
        purpose, key, in_params, out_params, operation_handle);
    if (static_cast<int32_t>(ret) == KM_ERROR_FALLBACK_OLD) {
        return begin_old(dev, purpose, key, in_params, out_params, operation_handle);
    }
    return ret;
}

/* FUN_001052d0 */
keymaster_error_t update_v2(const struct keymaster1_device* dev,
                            keymaster_operation_handle_t operation_handle,
                            const keymaster_key_param_set_t* in_params,
                            const keymaster_blob_t* input,
                            size_t* input_consumed,
                            keymaster_key_param_set_t* out_params,
                            keymaster_blob_t* output) {
    if (dev == nullptr) {
        return KM_ERROR_UNEXPECTED_NULL_POINTER;
    }
    keymaster_error_t ret = km_update_new(
        static_cast<km_handle_t*>(dev->context),
        operation_handle, in_params, input, input_consumed, out_params, output);
    if (static_cast<int32_t>(ret) == KM_ERROR_FALLBACK_OLD) {
        return update_old(dev, operation_handle, in_params, input,
                          input_consumed, out_params, output);
    }
    return ret;
}

/* FUN_00105384 */
keymaster_error_t finish_v2(const struct keymaster1_device* dev,
                            keymaster_operation_handle_t operation_handle,
                            const keymaster_key_param_set_t* in_params,
                            const keymaster_blob_t* signature,
                            keymaster_key_param_set_t* out_params,
                            keymaster_blob_t* output) {
    if (dev == nullptr) {
        return KM_ERROR_UNEXPECTED_NULL_POINTER;
    }
    keymaster_error_t ret = km_finish_new(
        static_cast<km_handle_t*>(dev->context),
        operation_handle, in_params, nullptr, signature, out_params, output);
    if (static_cast<int32_t>(ret) == KM_ERROR_FALLBACK_OLD) {
        return finish_old(dev, operation_handle, in_params, signature, out_params, output);
    }
    return ret;
}

/* FUN_00105424 */
keymaster_error_t abort_v2(const keymaster1_device_t* dev,
                           keymaster_operation_handle_t operation_handle) {
    if (dev == nullptr) {
        return KM_ERROR_UNEXPECTED_NULL_POINTER;
    }
    keymaster_error_t ret = km_abort_new(
        static_cast<km_handle_t*>(dev->context), operation_handle);
    if (static_cast<int32_t>(ret) == KM_ERROR_FALLBACK_OLD) {
        return KmAbort_old(dev, operation_handle);
    }
    return ret;
}

/* --------------------------------------------------------------------------
 * QTI / SOTER ATTK extension methods (0x10001..0x10004)
 * -------------------------------------------------------------------------- */

/* FUN_00105478 */
int generate_attk_key_pair(const struct keymaster1_device* dev, uint8_t copy_num) {
    if (dev == nullptr) {
        KM_LOGE("pointer NULL");
        return KM_ERROR_UNEXPECTED_NULL_POINTER;
    }

    km_handle_t* km = nullptr;
    struct QSEECom_handle* qsee = nullptr;
    uint8_t* sbuf = nullptr;
    if (!validate_device_context(dev, &km, &qsee, &sbuf)) {
        return KM_ERROR_INVALID_ARGUMENT;
    }

    memset(sbuf, 0, QSEECOM_BUFFER_SIZE);
    auto* req = reinterpret_cast<qti_km_attk_req_t*>(sbuf);
    req->cmd_id = KEYMASTER_GENERATE_ATTK_KEY_PAIR;
    req->arg = copy_num;

    auto* resp = reinterpret_cast<qti_km_attk_resp_t*>(sbuf + sizeof(*req));
    uint32_t resp_cap = QSEECOM_BUFFER_SIZE - sizeof(*req);
    resp->data_offset = sizeof(*resp);
    resp->data_len = resp_cap - sizeof(*resp);

    int ret = km->send_cmd(qsee, req, sizeof(*req), resp, resp_cap);
    if (ret != 0 || resp->status != 0) {
        KM_LOGE("Generate ATTK send cmd failed");
        KM_LOGE("ret: %d", ret);
        KM_LOGE("rsp->status: %d", resp->status);
        return (ret != 0) ? ret : resp->status;
    }
    return 0;
}

/* FUN_0010562c */
int verify_attk_key_pair(const struct keymaster1_device* dev) {
    if (dev == nullptr) {
        KM_LOGE("pointer NULL");
        return KM_ERROR_UNEXPECTED_NULL_POINTER;
    }

    km_handle_t* km = nullptr;
    struct QSEECom_handle* qsee = nullptr;
    uint8_t* sbuf = nullptr;
    if (!validate_device_context(dev, &km, &qsee, &sbuf)) {
        return KM_ERROR_INVALID_ARGUMENT;
    }

    memset(sbuf, 0, QSEECOM_BUFFER_SIZE);
    auto* req = reinterpret_cast<qti_km_attk_req_t*>(sbuf);
    req->cmd_id = KEYMASTER_VERIFY_ATTK_KEY_PAIR;

    auto* resp = reinterpret_cast<qti_km_attk_resp_t*>(sbuf + sizeof(*req));
    uint32_t resp_cap = QSEECOM_BUFFER_SIZE - sizeof(*req);
    resp->data_offset = sizeof(*resp);
    resp->data_len = resp_cap - sizeof(*resp);

    int ret = km->send_cmd(qsee, req, sizeof(*req), resp, resp_cap);
    if (ret != 0 || resp->status != 0) {
        KM_LOGE("verify ATTK send cmd failed");
        KM_LOGE("ret: %d", ret);
        KM_LOGE("rsp->status: %d", resp->status);
        return (ret != 0) ? ret : resp->status;
    }
    return 0;
}

/* FUN_001057dc */
int export_attk_public_key(const struct keymaster1_device* dev,
                           uint8_t* pub_key_data,
                           size_t pub_key_data_length) {
    if (dev == nullptr || pub_key_data == nullptr) {
        KM_LOGE("pointer NULL");
        return KM_ERROR_UNEXPECTED_NULL_POINTER;
    }
    if (pub_key_data_length == 0) {
        return KM_ERROR_INVALID_ARGUMENT;
    }

    km_handle_t* km = nullptr;
    struct QSEECom_handle* qsee = nullptr;
    uint8_t* sbuf = nullptr;
    if (!validate_device_context(dev, &km, &qsee, &sbuf)) {
        return KM_ERROR_INVALID_ARGUMENT;
    }

    memset(sbuf, 0, QSEECOM_BUFFER_SIZE);
    auto* req = reinterpret_cast<qti_km_attk_req_t*>(sbuf);
    req->cmd_id = KEYMASTER_EXPORT_ATTK_PUBLIC_KEY;

    auto* resp = reinterpret_cast<qti_km_attk_resp_t*>(sbuf + sizeof(*req));
    uint32_t resp_cap = QSEECOM_BUFFER_SIZE - sizeof(*req);
    resp->data_offset = sizeof(*resp);
    resp->data_len = resp_cap - sizeof(*resp);

    int ret = km->send_cmd(qsee, req, sizeof(*req), resp, resp_cap);
    if (ret != 0 || resp->status != 0) {
        KM_LOGE("export ATTK send cmd failed");
        KM_LOGE("ret: %d", ret);
        KM_LOGE("rsp->status: %d", resp->status);
        return (ret != 0) ? ret : resp->status;
    }

    if (resp->data_offset > resp_cap || resp_cap - resp->data_offset < 4 * sizeof(uint32_t)) {
        return KM_ERROR_KEY_EXPORT_OPTIONS_INVALID;
    }
    const uint8_t* key_ptr = reinterpret_cast<const uint8_t*>(resp) + resp->data_offset;
    uint32_t key_avail = resp_cap - resp->data_offset;

    uint32_t mod_off = 0, mod_len = 0, exp_off = 0, exp_len = 0;
    memcpy(&mod_off, key_ptr + 0, 4);
    memcpy(&mod_len, key_ptr + 4, 4);
    memcpy(&exp_off, key_ptr + 8, 4);
    memcpy(&exp_len, key_ptr + 12, 4);

    if (exp_len == 0 || exp_len > key_avail || exp_off > key_avail - exp_len) {
        KM_LOGE("Key blob appears to have incorrect exponent length");
        return KM_ERROR_KEY_EXPORT_OPTIONS_INVALID;
    }
    if (mod_len == 0 || mod_len > key_avail || mod_off > key_avail - mod_len) {
        KM_LOGE("Key blob appears to have incorrect modulus length");
        return KM_ERROR_KEY_EXPORT_OPTIONS_INVALID;
    }

    RSA* rsa = RSA_new();
    if (rsa == nullptr) {
        KM_LOGE("Could not allocate RSA structure");
        return KM_ERROR_KEY_EXPORT_OPTIONS_INVALID;
    }

    BIGNUM* n = BN_bin2bn(key_ptr + mod_off, static_cast<int>(mod_len), nullptr);
    if (n == nullptr) {
        KM_LOGE("Failed to initialize  modulus");
        RSA_free(rsa);
        return KM_ERROR_KEY_EXPORT_OPTIONS_INVALID;
    }

    BIGNUM* e = BN_bin2bn(key_ptr + exp_off, static_cast<int>(exp_len), nullptr);
    if (e == nullptr) {
        KM_LOGE("Failed to initialize public exponent");
        BN_free(n);
        RSA_free(rsa);
        return KM_ERROR_KEY_EXPORT_OPTIONS_INVALID;
    }

    if (RSA_set0_key(rsa, n, e, nullptr) != 1) {
        KM_LOGE("Failed to assign rsa  parameters \n");
        BN_free(n);
        BN_free(e);
        RSA_free(rsa);
        return KM_ERROR_KEY_EXPORT_OPTIONS_INVALID;
    }

    EVP_PKEY* pkey = EVP_PKEY_new();
    if (pkey == nullptr) {
        KM_LOGE("Could not allocate EVP_PKEY structure");
        RSA_free(rsa);
        return KM_ERROR_KEY_EXPORT_OPTIONS_INVALID;
    }

    if (EVP_PKEY_assign_RSA(pkey, rsa) != 1) {
        KM_LOGE("Failed to assign rsa  parameters \n");
        EVP_PKEY_free(pkey);
        RSA_free(rsa);
        return KM_ERROR_KEY_EXPORT_OPTIONS_INVALID;
    }

    BIO* bio = BIO_new(BIO_s_mem());
    if (bio == nullptr) {
        KM_LOGE("Could not allocate BIO structure");
        EVP_PKEY_free(pkey);
        return KM_ERROR_UNEXPECTED_NULL_POINTER;
    }

    PEM_write_bio_PUBKEY(bio, pkey);
    size_t pending = BIO_ctrl_pending(bio);
    int out_ret;
    if (pending == 0 || pub_key_data_length < pending) {
        out_ret = KM_ERROR_INSUFFICIENT_BUFFER_SPACE;
    } else {
        BIO_read(bio, pub_key_data, static_cast<int>(pending));
        out_ret = 0;
    }

    BIO_free(bio);
    EVP_PKEY_free(pkey);
    return out_ret;
}

/* FUN_00105b6c */
int get_device_id(const struct keymaster1_device* dev,
                  uint8_t* device_id,
                  size_t device_id_length) {
    if (dev == nullptr || device_id == nullptr) {
        KM_LOGE("pointer NULL");
        return KM_ERROR_UNEXPECTED_NULL_POINTER;
    }
    if (device_id_length == 0) {
        return KM_ERROR_INVALID_ARGUMENT;
    }

    km_handle_t* km = nullptr;
    struct QSEECom_handle* qsee = nullptr;
    uint8_t* sbuf = nullptr;
    if (!validate_device_context(dev, &km, &qsee, &sbuf)) {
        return KM_ERROR_INVALID_ARGUMENT;
    }

    memset(sbuf, 0, QSEECOM_BUFFER_SIZE);
    auto* req = reinterpret_cast<qti_km_attk_req_t*>(sbuf);
    req->cmd_id = KEYMASTER_GET_DEVICE_ID;

    auto* resp = reinterpret_cast<qti_km_attk_resp_t*>(sbuf + sizeof(*req));
    uint32_t resp_cap = QSEECOM_BUFFER_SIZE - sizeof(*req);
    resp->data_offset = sizeof(*resp);
    resp->data_len = resp_cap - sizeof(*resp);

    int ret = km->send_cmd(qsee, req, sizeof(*req), resp, resp_cap);
    if (ret != 0 || resp->status != 0) {
        KM_LOGE("get device id send cmd failed");
        KM_LOGE("ret: %d", ret);
        KM_LOGE("rsp->status: %d", resp->status);
        return (ret != 0) ? ret : resp->status;
    }

    if (device_id_length < resp->data_len) {
        return KM_ERROR_INSUFFICIENT_BUFFER_SPACE;
    }
    if (resp->data_len > resp_cap || resp->data_offset > resp_cap - resp->data_len) {
        return KM_ERROR_UNKNOWN_ERROR;
    }

    qti_memscpy(device_id, device_id_length,
                reinterpret_cast<const uint8_t*>(resp) + resp->data_offset,
                resp->data_len);
    return 0;
}

/* --------------------------------------------------------------------------
 * HAL device open / close
 * -------------------------------------------------------------------------- */

/* FUN_0010649c */
int HwKmClose(hw_device_t* dev) {
    if (dev == nullptr) {
        KM_LOGE("HwKmClose");
        KM_LOGE("Context  == NULL");
        return -1;
    }

    auto* km_dev = reinterpret_cast<keymaster1_device_t*>(dev);
    auto* km = static_cast<km_handle_t*>(km_dev->context);
    KM_LOGE("HwKmClose");
    if (km == nullptr || km->qseecom == nullptr) {
        KM_LOGE("Context  == NULL");
        return -1;
    }

    km->shutdown_app(&km->qseecom);
    free(km_dev->context);
    free(dev);
    return 0;
}

/* FUN_00105d64 */
int HwKmOpen(const hw_module_t* module, const char* name, hw_device_t** device) {
    if (name == nullptr || strcmp(name, KEYSTORE_KEYMASTER) != 0) {
        return -EINVAL;
    }
    if (device == nullptr) {
        return -EINVAL;
    }

    auto* km = static_cast<km_handle_t*>(calloc(1, sizeof(km_handle_t)));
    if (km == nullptr) {
        KM_LOGE("Memalloc for keymaster handle failed");
        return -1;
    }

    if (qti_load_qseecom_lib(km) != 0) {
        free(km);
        return -1;
    }

    auto* dev = static_cast<qti_keymaster1_device_t*>(
        calloc(1, sizeof(qti_keymaster1_device_t)));
    if (dev == nullptr) {
        free(km);
        return -1;
    }

    char prop_val[PROPERTY_VALUE_MAX] = {};
    property_get(KM_LOADED_PROP, prop_val, "");
    while (strcmp(prop_val, "true") != 0) {
        usleep(100000);
        property_get(KM_LOADED_PROP, prop_val, "");
    }

    dev->base.context = km;
    int ret = km->start_app(&km->qseecom, KM_TA_PATH, KM_TA_NAME, QSEECOM_BUFFER_SIZE);
    if (ret != 0) {
        KM_LOGE("Loading keymaster app failed");
        free(km);
        free(dev);
        return -1;
    }

    if (km->qseecom == nullptr || km->qseecom->ion_sbuffer == nullptr) {
        KM_LOGE("handle->ion_sbuffer handle NULL");
        km->shutdown_app(&km->qseecom);
        free(km);
        free(dev);
        return KM_ERROR_INVALID_ARGUMENT;
    }

    /* Query TA version (cmd 0x200). */
    uint8_t* sbuf = km->qseecom->ion_sbuffer;
    memset(sbuf, 0, QSEECOM_BUFFER_SIZE);
    auto* ver_req = reinterpret_cast<qti_km_get_version_req_t*>(sbuf);
    ver_req->cmd_id = KEYMASTER_GET_VERSION;
    auto* ver_resp = reinterpret_cast<qti_km_get_version_resp_t*>(sbuf + sizeof(*ver_req));

    bool clk_failed = false;
    ret = send_cmd_with_clks(km, km->qseecom, ver_req, sizeof(*ver_req),
                             ver_resp, QSEECOM_BUFFER_SIZE - sizeof(*ver_req),
                             __PRETTY_FUNCTION__, &clk_failed);
    if (clk_failed) {
        km->shutdown_app(&km->qseecom);
        free(km);
        free(dev);
        return ret;
    }
    if (ret != 0) {
        KM_LOGE("Get Version send cmd failed");
        KM_LOGE("ret: %d", ret);
        KM_LOGE("resp->status: %d", ver_resp->status);
        km->shutdown_app(&km->qseecom);
        free(km);
        free(dev);
        return ret;
    }
    if (ver_resp->status != 0) {
        KM_LOGE("Get Version send cmd failed");
        KM_LOGE("ret: %d", 0);
        KM_LOGE("resp->status: %d", ver_resp->status);
    }

    /* Preserve exact log formatting from original binary. */
    KM_LOGE("TA API Major Verion: %u", ver_resp->api_major);
    KM_LOGE("TA API Minor Verion: %u", ver_resp->api_minor);
    KM_LOGE("TA Major Verion: %u", ver_resp->ta_major);
    KM_LOGE("TA Minor Verion: %u", ver_resp->ta_minor);

    km->api_major_version = ver_resp->api_major;
    km->api_minor_version = ver_resp->api_minor;
    km->ta_major_version  = ver_resp->ta_major;
    km->ta_minor_version  = ver_resp->ta_minor;

    /* Set HAL version/flags in TA (cmd 0x207). */
    sbuf = km->qseecom->ion_sbuffer;
    if (sbuf == nullptr) {
        KM_LOGE("handle->ion_sbuffer handle NULL");
        km->shutdown_app(&km->qseecom);
        free(km);
        free(dev);
        return KM_ERROR_INVALID_ARGUMENT;
    }

    memset(sbuf, 0, QSEECOM_BUFFER_SIZE);
    auto* set_req = reinterpret_cast<qti_km_set_version_req_t*>(sbuf);
    set_req->cmd_id             = KEYMASTER_SET_VERSION;
    set_req->module_api_version = KEYMASTER_MODULE_API_VERSION_1_0; /* 0x100 */
    set_req->api_major          = 1;
    set_req->api_minor          = 1;
    set_req->hal_major          = 1;
    set_req->flags              = 1;
    KM_LOGE("set_version_req->flags: %u", set_req->flags);

    auto* set_resp = reinterpret_cast<qti_km_status_resp_t*>(sbuf + sizeof(*set_req));
    ret = send_cmd_with_clks(km, km->qseecom, set_req, sizeof(*set_req),
                             set_resp, QSEECOM_BUFFER_SIZE - sizeof(*set_req),
                             __PRETTY_FUNCTION__, &clk_failed);
    if (clk_failed) {
        km->shutdown_app(&km->qseecom);
        free(km);
        free(dev);
        return ret;
    }
    if (ret != 0) {
        KM_LOGE("Set Version send cmd failed");
        KM_LOGE("ret: %d", ret);
        KM_LOGE("resp->status: %d", set_resp->status);
        km->shutdown_app(&km->qseecom);
        free(km);
        free(dev);
        return ret;
    }
    if (set_resp->status != 0) {
        KM_LOGE("Set Version send cmd failed");
        KM_LOGE("ret: %d", 0);
        KM_LOGE("resp->status: %d", set_resp->status);
    }

    dev->base.common.tag     = HARDWARE_DEVICE_TAG;
    dev->base.common.version = 1; /* Original 0x106280 sets 1 (not 0x0100). */
    dev->base.common.module  = const_cast<hw_module_t*>(module);
    dev->base.common.close   = HwKmClose;
    dev->base.flags          = KEYMASTER_BLOBS_ARE_STANDALONE; /* 2 */

    dev->base.get_supported_algorithms     = get_supported_algorithms;
    dev->base.get_supported_block_modes    = get_supported_block_modes;
    dev->base.get_supported_padding_modes  = get_supported_padding_modes;
    dev->base.get_supported_digests        = get_supported_digests;
    dev->base.get_supported_import_formats = get_supported_import_formats;
    dev->base.get_supported_export_formats = get_supported_export_formats;

    if (km->ta_major_version < KM_TA_V2_MIN_MAJOR ||
        (km->ta_major_version == KM_TA_V2_MIN_MAJOR &&
         km->ta_minor_version < KM_TA_V2_MIN_MINOR)) {
        dev->base.add_rng_entropy         = add_rng_entropy_old;
        dev->base.generate_key            = generate_key_old;
        dev->base.get_key_characteristics = get_key_characteristics_old;
        dev->base.import_key              = import_key_old;
        dev->base.export_key              = export_key_old;
        dev->base.delete_key              = delete_key_old;
        dev->base.delete_all_keys         = delete_all_keys_old;
        dev->base.begin                   = begin_old;
        dev->base.update                  = update_old;
        dev->base.finish                  = finish_old;
        dev->base.abort                   = KmAbort_old;
    } else {
        dev->base.add_rng_entropy         = add_rng_entropy_v2;
        dev->base.generate_key            = generate_key_v2;
        dev->base.get_key_characteristics = get_key_characteristics_v2;
        dev->base.import_key              = import_key_v2;
        dev->base.export_key              = export_key_v2;
        dev->base.delete_key              = delete_key_v2;
        dev->base.delete_all_keys         = delete_all_keys_v2;
        dev->base.begin                   = begin_v2;
        dev->base.update                  = update_v2;
        dev->base.finish                  = finish_v2;
        dev->base.abort                   = abort_v2;
    }

    dev->generate_attk_key_pair = generate_attk_key_pair;
    dev->verify_attk_key_pair   = verify_attk_key_pair;
    dev->export_attk_public_key = export_attk_public_key;
    dev->get_device_id          = get_device_id;

    *device = &dev->base.common;
    return 0;
}

struct hw_module_methods_t keystore_module_methods = {
    .open = HwKmOpen,
};

}  // namespace

extern "C"
struct keystore_module HAL_MODULE_INFO_SYM = {
    .common = {
        .tag                = HARDWARE_MODULE_TAG,
        .module_api_version = KEYMASTER_MODULE_API_VERSION_1_0,
        .hal_api_version    = HARDWARE_HAL_API_VERSION,
        .id                 = KEYSTORE_HARDWARE_MODULE_ID,
        .name               = "Keymaster QTI HAL",
        .author             = "The Android Open Source Project",
        .methods            = &keystore_module_methods,
        .dso                = nullptr,
        .reserved           = {0},
    },
};

extern "C" int qti_keymaster_open(keymaster1_device_t** out_device) {
    if (out_device == nullptr) {
        return -EINVAL;
    }
    hw_device_t* hw_dev = nullptr;
    int rc = HwKmOpen(&HAL_MODULE_INFO_SYM.common, KEYSTORE_KEYMASTER, &hw_dev);
    if (rc != 0 || hw_dev == nullptr) {
        *out_device = nullptr;
        return (rc != 0) ? rc : -1;
    }
    *out_device = reinterpret_cast<keymaster1_device_t*>(hw_dev);
    return 0;
}
