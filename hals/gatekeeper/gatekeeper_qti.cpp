/*
 * Reconstructed Qualcomm QTI GateKeeper HAL implementation for MSM8952 / MSM8976.
 *
 * Implements the legacy libhardware gatekeeper_device_t interface backed by the
 * QTI "keymaster" TrustZone application over libQSEEComAPI.so (commands 0x1001..0x1004).
 *
 * Define QTI_PRESERVE_ORIG_BUGS=1 to reproduce legacy API 24 allocation (malloc/free)
 * and un-clamped response buffer length formulas verbatim; by default, builds with
 * LineageOS 24.0 / API 37 Scudo allocator parity (new[]/delete[] for output buffers,
 * new/delete for gatekeeper_device_t), qseecom_msm8976.c buffer length bounds
 * (rbuf_len = 0xa000 - sbuf_len), input/response bounds validation, and full cleanup
 * on open failure / close.
 */

#include "gatekeeper_qti.h"

#include <cutils/properties.h>
#include <errno.h>
#include <new>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static gk_handle_t* g_context = nullptr;

static uint8_t* gk_alloc_output(uint32_t length) {
#ifdef QTI_PRESERVE_ORIG_BUGS
    return static_cast<uint8_t*>(malloc(static_cast<size_t>(length)));
#else
    /*
     * hardware/gatekeeper.h and android.hardware.gatekeeper@1.0-impl
     * (hidl_vec::setToExternal(..., true)) release output buffers via delete[].
     */
    return new (std::nothrow) uint8_t[static_cast<size_t>(length)];
#endif
}

static bool gk_compute_frame_lengths(size_t req_raw_len,
                                     uint32_t* out_sbuf_len,
                                     uint32_t* out_rbuf_len) {
#ifndef QTI_PRESERVE_ORIG_BUGS
    if (req_raw_len >= GK_QSEECOM_SBUFF_SIZE - GK_QSEECOM_ALIGN_SIZE) {
        return false;
    }
    uint32_t sbuf_len = gk_qseecom_align(static_cast<uint32_t>(req_raw_len));
    if (sbuf_len >= GK_QSEECOM_SBUFF_SIZE) {
        return false;
    }
    /* Keeps sbuf_len + rbuf_len == GK_QSEECOM_SBUFF_SIZE (64-byte aligned). */
    *out_sbuf_len = sbuf_len;
    *out_rbuf_len = GK_QSEECOM_SBUFF_SIZE - sbuf_len;
    return true;
#else
    uint32_t raw32 = static_cast<uint32_t>(req_raw_len);
    *out_sbuf_len = gk_qseecom_align(raw32);
    *out_rbuf_len = gk_qseecom_align(GK_QSEECOM_SBUFF_SIZE - raw32);
    return true;
#endif
}

/* Reconstructed from FUN_00101680 (size 0x368). */
static int gk_enroll(const struct gatekeeper_device* dev,
                     uint32_t uid,
                     const uint8_t* current_password_handle,
                     uint32_t current_password_handle_length,
                     const uint8_t* current_password,
                     uint32_t current_password_length,
                     const uint8_t* desired_password,
                     uint32_t desired_password_length,
                     uint8_t** enrolled_password_handle,
                     uint32_t* enrolled_password_handle_length) {
    if (desired_password_length == 0 || desired_password == nullptr || dev == nullptr ||
        enrolled_password_handle == nullptr || enrolled_password_handle_length == nullptr) {
        return -EINVAL;
    }

    if (current_password_handle == nullptr || current_password_handle_length == 0 ||
        current_password == nullptr || current_password_length == 0) {
        current_password_handle = nullptr;
        current_password_handle_length = 0;
        current_password = nullptr;
        current_password_length = 0;
    }

    gk_handle_t* handle = g_context;
    struct QSEECom_handle* qseecom = nullptr;
    unsigned char* sbuf = nullptr;
    int status = gk_get_sbuffer(handle, &qseecom, &sbuf);
    if (status != 0) {
        return status;
    }

    size_t req_raw_len = sizeof(gk_enroll_req_t) +
                         static_cast<size_t>(current_password_handle_length) +
                         static_cast<size_t>(current_password_length) +
                         static_cast<size_t>(desired_password_length);
    uint32_t sbuf_len = 0;
    uint32_t rbuf_len = 0;
    if (!gk_compute_frame_lengths(req_raw_len, &sbuf_len, &rbuf_len)) {
        return -EINVAL;
    }

    memset(sbuf, 0, GK_QSEECOM_SBUFF_SIZE);

    auto* req = reinterpret_cast<gk_enroll_req_t*>(sbuf);
    req->cmd_id = GK_CMD_ENROLL;
    req->uid = uid;

    uint32_t cursor = static_cast<uint32_t>(sizeof(gk_enroll_req_t));
    if (current_password_handle != nullptr && current_password_handle_length != 0 &&
        current_password != nullptr && current_password_length != 0) {
        req->current_password_handle_offset = cursor;
        req->current_password_handle_length = current_password_handle_length;
        memcpy(sbuf + cursor, current_password_handle, current_password_handle_length);
        cursor += current_password_handle_length;

        req->current_password_offset = cursor;
        req->current_password_length = current_password_length;
        memcpy(sbuf + cursor, current_password, current_password_length);
        cursor += current_password_length;
    } else {
        req->current_password_handle_offset = 0;
        req->current_password_handle_length = 0;
        req->current_password_offset = 0;
        req->current_password_length = 0;
    }

    req->desired_password_offset = cursor;
    req->desired_password_length = desired_password_length;
    memcpy(sbuf + cursor, desired_password, desired_password_length);

    int ret = handle->scale_bus_bandwidth(qseecom, GK_BW_MODE_HIGH);
    if (ret < 0) {
        GK_LOGE("Enroll command failed (unable to enable clks) ret =%d", ret);
        return ret;
    }

    unsigned char* resp_base = qseecom->ion_sbuffer + sbuf_len;
    auto* resp = reinterpret_cast<gk_enroll_resp_t*>(resp_base);
    ret = handle->send_cmd(qseecom, req, sbuf_len, resp, rbuf_len);

    if (handle->scale_bus_bandwidth(qseecom, GK_BW_MODE_INACTIVE) != 0) {
        GK_LOGE("Enroll command: (unable to disable clks)");
    }

    if (ret != 0 || resp->status != 0) {
        GK_LOGE("Enroll send cmd failed");
        GK_LOGE("ret: %d", ret);
        GK_LOGE("resp->status: %d", resp->status);
        return (ret != 0) ? ret : resp->status;
    }

    uint32_t handle_len = resp->enrolled_handle_length;
    uint32_t handle_off = resp->enrolled_handle_offset;
    if (handle_len == 0) {
        *enrolled_password_handle = nullptr;
        *enrolled_password_handle_length = 0;
        return 0;
    }

#ifndef QTI_PRESERVE_ORIG_BUGS
    if (handle_off < sizeof(gk_enroll_resp_t) || handle_off > rbuf_len ||
        handle_len > rbuf_len - handle_off) {
        return -EINVAL;
    }
#endif

    uint8_t* out = gk_alloc_output(handle_len);
    if (out == nullptr) {
#ifdef QTI_PRESERVE_ORIG_BUGS
        *enrolled_password_handle_length = handle_len;
        *enrolled_password_handle = nullptr;
#endif
        return GK_ERROR_MEMORY_ALLOCATION_FAILED;
    }

    memcpy(out, resp_base + handle_off, handle_len);
    *enrolled_password_handle = out;
    *enrolled_password_handle_length = handle_len;
    return 0;
}

/* Reconstructed from FUN_001013c8 (size 0x2b8). */
static int gk_verify(const struct gatekeeper_device* dev,
                     uint32_t uid,
                     uint64_t challenge,
                     const uint8_t* enrolled_password_handle,
                     uint32_t enrolled_password_handle_length,
                     const uint8_t* provided_password,
                     uint32_t provided_password_length,
                     uint8_t** auth_token,
                     uint32_t* auth_token_length,
                     bool* request_reenroll) {
    if (auth_token_length == nullptr || auth_token == nullptr ||
        provided_password_length == 0 || enrolled_password_handle_length == 0 ||
        dev == nullptr || enrolled_password_handle == nullptr ||
        provided_password == nullptr) {
        return -EINVAL;
    }

    gk_handle_t* handle = g_context;
    struct QSEECom_handle* qseecom = nullptr;
    unsigned char* sbuf = nullptr;
    int status = gk_get_sbuffer(handle, &qseecom, &sbuf);
    if (status != 0) {
        return status;
    }

    size_t req_raw_len = sizeof(gk_verify_req_t) +
                         static_cast<size_t>(enrolled_password_handle_length) +
                         static_cast<size_t>(provided_password_length);
    uint32_t sbuf_len = 0;
    uint32_t rbuf_len = 0;
    if (!gk_compute_frame_lengths(req_raw_len, &sbuf_len, &rbuf_len)) {
        return -EINVAL;
    }

    memset(sbuf, 0, GK_QSEECOM_SBUFF_SIZE);

    auto* req = reinterpret_cast<gk_verify_req_t*>(sbuf);
    req->cmd_id = GK_CMD_VERIFY;
    req->uid = uid;
    req->challenge = challenge;

    uint32_t cursor = static_cast<uint32_t>(sizeof(gk_verify_req_t));
    req->enrolled_password_handle_offset = cursor;
    req->enrolled_password_handle_length = enrolled_password_handle_length;
    memcpy(sbuf + cursor, enrolled_password_handle, enrolled_password_handle_length);
    cursor += enrolled_password_handle_length;

    req->provided_password_offset = cursor;
    req->provided_password_length = provided_password_length;
    memcpy(sbuf + cursor, provided_password, provided_password_length);

    int ret = handle->scale_bus_bandwidth(qseecom, GK_BW_MODE_HIGH);
    if (ret < 0) {
        GK_LOGE("Verify command failed (unable to enable clks) ret =%d", ret);
        return ret;
    }

    unsigned char* resp_base = qseecom->ion_sbuffer + sbuf_len;
    auto* resp = reinterpret_cast<gk_verify_resp_t*>(resp_base);
    ret = handle->send_cmd(qseecom, req, sbuf_len, resp, rbuf_len);

    if (handle->scale_bus_bandwidth(qseecom, GK_BW_MODE_INACTIVE) != 0) {
        GK_LOGE("Verify command: (unable to disable clks)");
    }

    if (ret != 0 || resp->status != 0) {
        GK_LOGE("Verify send cmd failed");
        GK_LOGE("ret: %d", ret);
        GK_LOGE("resp->status: %d", resp->status);
        if (request_reenroll != nullptr) {
            *request_reenroll = false;
        }
        return (ret != 0) ? ret : resp->status;
    }

    uint32_t token_len = resp->auth_token_length;
    uint32_t token_off = resp->auth_token_offset;
    if (token_len == 0) {
        *auth_token = nullptr;
        *auth_token_length = 0;
    } else {
#ifndef QTI_PRESERVE_ORIG_BUGS
        if (token_off < sizeof(gk_verify_resp_t) || token_off > rbuf_len ||
            token_len > rbuf_len - token_off) {
            if (request_reenroll != nullptr) {
                *request_reenroll = false;
            }
            return -EINVAL;
        }
#endif

        uint8_t* out = gk_alloc_output(token_len);
        if (out == nullptr) {
#ifdef QTI_PRESERVE_ORIG_BUGS
            *auth_token_length = token_len;
            *auth_token = nullptr;
#endif
            return GK_ERROR_MEMORY_ALLOCATION_FAILED;
        }

        memcpy(out, resp_base + token_off, token_len);
        *auth_token = out;
        *auth_token_length = token_len;
    }

    if (request_reenroll != nullptr) {
        *request_reenroll = false;
    }
    return 0;
}

/* Reconstructed from delete_user @ 0x100be0 (size 0x1fc). */
static int gk_delete_user(const struct gatekeeper_device* dev, uint32_t uid) {
    if (dev == nullptr) {
        return -EINVAL;
    }

    gk_handle_t* handle = g_context;
    struct QSEECom_handle* qseecom = nullptr;
    unsigned char* sbuf = nullptr;
    int status = gk_get_sbuffer(handle, &qseecom, &sbuf);
    if (status != 0) {
        return status;
    }

    memset(sbuf, 0, GK_QSEECOM_SBUFF_SIZE);

    auto* req = reinterpret_cast<gk_delete_user_req_t*>(sbuf);
    req->cmd_id = GK_CMD_DELETE_USER;
    req->uid = uid;

    int ret = handle->scale_bus_bandwidth(qseecom, GK_BW_MODE_HIGH);
    if (ret < 0) {
        GK_LOGE("Delete User command failed (unable to enable clks) ret =%d", ret);
        return ret;
    }

    constexpr uint32_t sbuf_len = gk_qseecom_align(sizeof(gk_delete_user_req_t));
#ifdef QTI_PRESERVE_ORIG_BUGS
    constexpr uint32_t rbuf_len = GK_QSEECOM_SBUFF_SIZE;
#else
    constexpr uint32_t rbuf_len = GK_QSEECOM_SBUFF_SIZE - sbuf_len;
#endif
    auto* resp = reinterpret_cast<gk_delete_resp_t*>(qseecom->ion_sbuffer + sbuf_len);
    ret = handle->send_cmd(qseecom, req, sbuf_len, resp, rbuf_len);

    if (handle->scale_bus_bandwidth(qseecom, GK_BW_MODE_INACTIVE) != 0) {
        GK_LOGE("Delete User command: (unable to disable clks)");
    }

    if (ret != 0 || resp->status != 0) {
        GK_LOGE("Delete User send cmd failed");
        GK_LOGE("ret: %d", ret);
        GK_LOGE("resp->status: %d", resp->status);
        return (ret != 0) ? ret : resp->status;
    }

    return 0;
}

/* Reconstructed from delete_all_users @ 0x100ddc (size 0x1f8). */
static int gk_delete_all_users(const struct gatekeeper_device* dev) {
    if (dev == nullptr) {
        return -EINVAL;
    }

    gk_handle_t* handle = g_context;
    struct QSEECom_handle* qseecom = nullptr;
    unsigned char* sbuf = nullptr;
    int status = gk_get_sbuffer(handle, &qseecom, &sbuf);
    if (status != 0) {
        return status;
    }

    memset(sbuf, 0, GK_QSEECOM_SBUFF_SIZE);

    auto* req = reinterpret_cast<gk_delete_all_users_req_t*>(sbuf);
    req->cmd_id = GK_CMD_DELETE_ALL_USERS;

    int ret = handle->scale_bus_bandwidth(qseecom, GK_BW_MODE_HIGH);
    if (ret < 0) {
        GK_LOGE("Delete All Users command failed (unable to enable clks) ret =%d", ret);
        return ret;
    }

    constexpr uint32_t sbuf_len = gk_qseecom_align(sizeof(gk_delete_all_users_req_t));
#ifdef QTI_PRESERVE_ORIG_BUGS
    constexpr uint32_t rbuf_len = GK_QSEECOM_SBUFF_SIZE;
#else
    constexpr uint32_t rbuf_len = GK_QSEECOM_SBUFF_SIZE - sbuf_len;
#endif
    auto* resp = reinterpret_cast<gk_delete_resp_t*>(qseecom->ion_sbuffer + sbuf_len);
    ret = handle->send_cmd(qseecom, req, sbuf_len, resp, rbuf_len);

    if (handle->scale_bus_bandwidth(qseecom, GK_BW_MODE_INACTIVE) != 0) {
        GK_LOGE("Delete All Users command: (unable to disable clks)");
    }

    if (ret != 0 || resp->status != 0) {
        GK_LOGE("Delete All Users send cmd failed");
        GK_LOGE("ret: %d", ret);
        GK_LOGE("resp->status: %d", resp->status);
        return (ret != 0) ? ret : resp->status;
    }

    return 0;
}

/* Reconstructed from FUN_00101330 (size 0x98). Original logs "HwKmClose". */
static int HwKmClose(hw_device_t* device) {
    gk_handle_t* handle = g_context;
    GK_LOGE("HwKmClose");
    if (handle == nullptr || handle->qseecom == nullptr) {
        GK_LOGE("Context  == NULL");
        return -1;
    }

    handle->shutdown_app(&handle->qseecom);
#ifndef QTI_PRESERVE_ORIG_BUGS
    gk_qseecom_unload(handle);
#endif
    free(g_context);
    g_context = nullptr;
#ifdef QTI_PRESERVE_ORIG_BUGS
    free(device);
#else
    delete reinterpret_cast<gatekeeper_device_t*>(device);
#endif
    return 0;
}

/* Reconstructed from HwGkOpen @ 0x100fd4 (size 0x35c). */
static int HwGkOpen(const hw_module_t* module, const char* name, hw_device_t** device) {
#ifndef QTI_PRESERVE_ORIG_BUGS
    if (name == nullptr || device == nullptr) {
        return -EINVAL;
    }
#endif
    if (strcmp(name, HARDWARE_GATEKEEPER) != 0) {
        return -EINVAL;
    }

    GK_LOGD("HwGkOpen called");

    auto* gk_handle = static_cast<gk_handle_t*>(malloc(sizeof(gk_handle_t)));
    if (gk_handle == nullptr) {
        GK_LOGE("Memalloc for gk handle failed");
        return -1;
    }

    if (gk_qseecom_load(gk_handle) != 0) {
        free(gk_handle);
        return -1;
    }

    auto* dev = new (std::nothrow) gatekeeper_device_t{};
#ifndef QTI_PRESERVE_ORIG_BUGS
    if (dev == nullptr) {
        gk_qseecom_unload(gk_handle);
        free(gk_handle);
        return -1;
    }
#endif

    char prop[PROPERTY_VALUE_MAX];
    property_get(GK_KEYMASTER_LOADED_PROP, prop, "");
    while (strcmp(prop, "true") != 0) {
        usleep(GK_PROP_POLL_USEC);
        property_get(GK_KEYMASTER_LOADED_PROP, prop, "");
    }

#ifdef QTI_PRESERVE_ORIG_BUGS
    g_context = gk_handle;
#endif
    int ret = gk_handle->start_app(&gk_handle->qseecom,
                                   GK_QSEECOM_APP_PATH,
                                   GK_QSEECOM_APP_NAME,
                                   GK_QSEECOM_SBUFF_SIZE);
    if (ret != 0) {
        GK_LOGE("Loading keymaster app failed");
#ifndef QTI_PRESERVE_ORIG_BUGS
        gk_qseecom_unload(gk_handle);
#endif
        free(gk_handle);
        delete dev;
        return -1;
    }

#ifndef QTI_PRESERVE_ORIG_BUGS
    g_context = gk_handle;
#endif

    dev->common.tag = HARDWARE_DEVICE_TAG;
    dev->common.version = GK_DEVICE_VERSION;
    dev->common.module = const_cast<hw_module_t*>(module);
    dev->common.close = HwKmClose;
    dev->enroll = gk_enroll;
    dev->verify = gk_verify;
    dev->delete_user = gk_delete_user;
    dev->delete_all_users = gk_delete_all_users;

    *device = &dev->common;
    return 0;
}

static struct hw_module_methods_t gatekeeper_module_methods = {
    .open = HwGkOpen,
};

extern "C" {
struct gatekeeper_module HAL_MODULE_INFO_SYM = {
    .common = {
        .tag = HARDWARE_MODULE_TAG,
        .module_api_version = GATEKEEPER_MODULE_API_VERSION_0_1,
        .hal_api_version = HARDWARE_HAL_API_VERSION,
        .id = GATEKEEPER_HARDWARE_MODULE_ID,
        .name = GK_MODULE_NAME,
        .author = GK_MODULE_AUTHOR,
        .methods = &gatekeeper_module_methods,
        .dso = nullptr,
        .reserved = {},
    },
};
}  // extern "C"

int qti_gatekeeper_open(gatekeeper_device_t** out_device) {
    if (out_device == nullptr) {
        return -EINVAL;
    }
    hw_device_t* hw_dev = nullptr;
    int rc = HwGkOpen(&HAL_MODULE_INFO_SYM.common, HARDWARE_GATEKEEPER, &hw_dev);
    if (rc != 0 || hw_dev == nullptr) {
        *out_device = nullptr;
        return (rc != 0) ? rc : -1;
    }
    *out_device = reinterpret_cast<gatekeeper_device_t*>(hw_dev);
    return 0;
}
