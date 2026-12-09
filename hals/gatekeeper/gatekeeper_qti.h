/*
 * Reconstructed Qualcomm QTI GateKeeper HAL header for MSM8952 / MSM8976.
 *
 * Wire structures, command IDs, alignment rules, and QSEECom context layout
 * recovered from gatekeeper.msm8952.so (Android N / API 24, aarch64).
 */

#ifndef GATEKEEPER_QTI_H_
#define GATEKEEPER_QTI_H_

#include <android/log.h>
#include <hardware/gatekeeper.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define GK_LOG_TAG "gatekeeper_device"

#define GK_LOGD(...) __android_log_print(ANDROID_LOG_DEBUG, GK_LOG_TAG, __VA_ARGS__)
#define GK_LOGE(...) __android_log_print(ANDROID_LOG_ERROR, GK_LOG_TAG, __VA_ARGS__)

/* Module metadata matching original HMI (.data @ 0x104010). */
static constexpr char GK_MODULE_NAME[] = "QTI GateKeeper HAL";
static constexpr char GK_MODULE_AUTHOR[] = "QTI";
static constexpr uint32_t GK_DEVICE_VERSION = 1u;

/* TrustZone application & QSEECom parameters. */
static constexpr char GK_QSEECOM_LIB_NAME[] = "libQSEEComAPI.so";
static constexpr char GK_QSEECOM_APP_PATH[] = "/firmware/image";
static constexpr char GK_QSEECOM_APP_NAME[] = "keymaster";
static constexpr char GK_KEYMASTER_LOADED_PROP[] = "sys.keymaster.loaded";
static constexpr uint32_t GK_PROP_POLL_USEC = 100000u; /* 100 ms */

static constexpr uint32_t GK_QSEECOM_SBUFF_SIZE = 0xa000u; /* 40 KiB */
static constexpr uint32_t GK_QSEECOM_ALIGN_SIZE = 0x40u;   /* 64 B */
static constexpr uint32_t GK_QSEECOM_ALIGN_MASK = GK_QSEECOM_ALIGN_SIZE - 1u;

/* Bus bandwidth scaling modes passed to QSEECom_scale_bus_bandwidth(). */
static constexpr int GK_BW_MODE_INACTIVE = 0;
static constexpr int GK_BW_MODE_HIGH = 2;

/* Return code used on output buffer allocation failure (-0x29 / KM_ERROR_MEMORY_ALLOCATION_FAILED). */
static constexpr int GK_ERROR_MEMORY_ALLOCATION_FAILED = -41;

/* QTI Keymaster TA command IDs for GateKeeper operations. */
enum gk_cmd_id_t : uint32_t {
    GK_CMD_ENROLL = 0x1001u,
    GK_CMD_VERIFY = 0x1002u,
    GK_CMD_DELETE_USER = 0x1003u,
    GK_CMD_DELETE_ALL_USERS = 0x1004u,
};

/*
 * QTI QSEECOM_ALIGN(x) macro as compiled in the original binary:
 *   ((x) + 0x40) & ~0x3f
 * Always produces a 64-byte-aligned value strictly greater than x
 * (adds a full 64 bytes when x is already a multiple of 64).
 */
static inline constexpr uint32_t gk_qseecom_align(uint32_t x) {
    return (x + GK_QSEECOM_ALIGN_SIZE) & ~GK_QSEECOM_ALIGN_MASK;
}

#ifndef QSEECOM_API_H_
/* Minimal QSEECom_handle layout (only ion_sbuffer at offset 0 is accessed). */
struct QSEECom_handle {
    unsigned char* ion_sbuffer;
};

struct QSEECom_ion_fd_info;
#endif

using qseecom_start_app_fn = int (*)(struct QSEECom_handle** handle,
                                     const char* path,
                                     const char* fname,
                                     uint32_t sb_size);
using qseecom_shutdown_app_fn = int (*)(struct QSEECom_handle** handle);
using qseecom_send_cmd_fn = int (*)(struct QSEECom_handle* handle,
                                    void* send_buf,
                                    uint32_t sbuf_len,
                                    void* rcv_buf,
                                    uint32_t rbuf_len);
using qseecom_send_modified_cmd_fn = int (*)(struct QSEECom_handle* handle,
                                             void* send_buf,
                                             uint32_t sbuf_len,
                                             void* resp_buf,
                                             uint32_t rbuf_len,
                                             struct QSEECom_ion_fd_info* ifd_data);
using qseecom_set_bandwidth_fn = int (*)(struct QSEECom_handle* handle, bool high);
using qseecom_scale_bus_bandwidth_fn = int (*)(struct QSEECom_handle* handle, int mode);

/* Global GateKeeper QSEECom wrapper context (size = 0x40 bytes). */
struct gk_handle_t {
    struct QSEECom_handle* qseecom;                     /* 0x00 */
    void* lib_handle;                                   /* 0x08 */
    qseecom_start_app_fn start_app;                     /* 0x10 */
    qseecom_shutdown_app_fn shutdown_app;               /* 0x18 */
    qseecom_send_cmd_fn send_cmd;                       /* 0x20 */
    qseecom_send_modified_cmd_fn send_modified_cmd;     /* 0x28 */
    qseecom_set_bandwidth_fn set_bandwidth;             /* 0x30 */
    qseecom_scale_bus_bandwidth_fn scale_bus_bandwidth; /* 0x38 */
};

/*
 * TA IPC wire structures (all little-endian, naturally aligned, packed to
 * guarantee zero compiler-inserted padding across architectures).
 */

/* Command 0x1001: enroll request header (0x20 bytes), followed by variable payloads. */
struct __attribute__((packed)) gk_enroll_req_t {
    uint32_t cmd_id;                         /* 0x00: GK_CMD_ENROLL (0x1001) */
    uint32_t uid;                            /* 0x04 */
    uint32_t current_password_handle_offset; /* 0x08: 0x20 if present, else 0 */
    uint32_t current_password_handle_length; /* 0x0c */
    uint32_t current_password_offset;        /* 0x10: 0x20 + cur_handle_len if present, else 0 */
    uint32_t current_password_length;        /* 0x14 */
    uint32_t desired_password_offset;        /* 0x18: 0x20 + cur_handle_len + cur_pwd_len */
    uint32_t desired_password_length;        /* 0x1c */
};

/* Command 0x1001: enroll response header (0x0c bytes). */
struct __attribute__((packed)) gk_enroll_resp_t {
    int32_t status;                  /* 0x00: 0 = OK, >0 = retry timeout ms, <0 = error */
    uint32_t enrolled_handle_offset; /* 0x04: relative to start of response buffer */
    uint32_t enrolled_handle_length; /* 0x08 */
};

/* Command 0x1002: verify request header (0x20 bytes), followed by variable payloads. */
struct __attribute__((packed)) gk_verify_req_t {
    uint32_t cmd_id;                          /* 0x00: GK_CMD_VERIFY (0x1002) */
    uint32_t uid;                             /* 0x04 */
    uint64_t challenge;                       /* 0x08 */
    uint32_t enrolled_password_handle_offset; /* 0x10: 0x20 */
    uint32_t enrolled_password_handle_length; /* 0x14 */
    uint32_t provided_password_offset;        /* 0x18: 0x20 + enrolled_handle_len */
    uint32_t provided_password_length;        /* 0x1c */
};

/* Command 0x1002: verify response header (0x0c bytes). */
struct __attribute__((packed)) gk_verify_resp_t {
    int32_t status;             /* 0x00: 0 = OK, >0 = retry timeout ms, <0 = error */
    uint32_t auth_token_offset; /* 0x04: relative to start of response buffer */
    uint32_t auth_token_length; /* 0x08 */
};

/* Command 0x1003: delete_user request (0x08 bytes, sent padded to 0x40 bytes). */
struct __attribute__((packed)) gk_delete_user_req_t {
    uint32_t cmd_id; /* 0x00: GK_CMD_DELETE_USER (0x1003) */
    uint32_t uid;    /* 0x04 */
};

/* Command 0x1004: delete_all_users request (0x04 bytes, sent padded to 0x40 bytes). */
struct __attribute__((packed)) gk_delete_all_users_req_t {
    uint32_t cmd_id; /* 0x00: GK_CMD_DELETE_ALL_USERS (0x1004) */
};

/* Commands 0x1003 / 0x1004: delete response (0x04 bytes). */
struct __attribute__((packed)) gk_delete_resp_t {
    int32_t status; /* 0x00: 0 = OK, >0 = retry timeout ms, <0 = error */
};

/* Compile-time ABI assertions for 64-bit targets. */
static_assert(sizeof(struct gatekeeper_module) == 248, "HMI size must be 248 bytes");
static_assert(sizeof(gatekeeper_device_t) == 0x98, "gatekeeper_device_t size must be 0x98");
static_assert(offsetof(gatekeeper_device_t, common.tag) == 0x00, "common.tag offset");
static_assert(offsetof(gatekeeper_device_t, common.version) == 0x04, "common.version offset");
static_assert(offsetof(gatekeeper_device_t, common.module) == 0x08, "common.module offset");
static_assert(offsetof(gatekeeper_device_t, common.close) == 0x70, "common.close offset");
static_assert(offsetof(gatekeeper_device_t, enroll) == 0x78, "enroll offset");
static_assert(offsetof(gatekeeper_device_t, verify) == 0x80, "verify offset");
static_assert(offsetof(gatekeeper_device_t, delete_user) == 0x88, "delete_user offset");
static_assert(offsetof(gatekeeper_device_t, delete_all_users) == 0x90, "delete_all_users offset");

static_assert(sizeof(gk_handle_t) == 0x40, "gk_handle_t size must be 0x40");
static_assert(offsetof(gk_handle_t, qseecom) == 0x00, "qseecom offset");
static_assert(offsetof(gk_handle_t, lib_handle) == 0x08, "lib_handle offset");
static_assert(offsetof(gk_handle_t, start_app) == 0x10, "start_app offset");
static_assert(offsetof(gk_handle_t, shutdown_app) == 0x18, "shutdown_app offset");
static_assert(offsetof(gk_handle_t, send_cmd) == 0x20, "send_cmd offset");
static_assert(offsetof(gk_handle_t, send_modified_cmd) == 0x28, "send_modified_cmd offset");
static_assert(offsetof(gk_handle_t, set_bandwidth) == 0x30, "set_bandwidth offset");
static_assert(offsetof(gk_handle_t, scale_bus_bandwidth) == 0x38, "scale_bus_bandwidth offset");

static_assert(sizeof(gk_enroll_req_t) == 0x20, "gk_enroll_req_t size must be 0x20");
static_assert(sizeof(gk_enroll_resp_t) == 0x0c, "gk_enroll_resp_t size must be 0x0c");
static_assert(sizeof(gk_verify_req_t) == 0x20, "gk_verify_req_t size must be 0x20");
static_assert(sizeof(gk_verify_resp_t) == 0x0c, "gk_verify_resp_t size must be 0x0c");
static_assert(sizeof(gk_delete_user_req_t) == 0x08, "gk_delete_user_req_t size must be 0x08");
static_assert(sizeof(gk_delete_all_users_req_t) == 0x04,
              "gk_delete_all_users_req_t size must be 0x04");
static_assert(sizeof(gk_delete_resp_t) == 0x04, "gk_delete_resp_t size must be 0x04");

static_assert(gk_qseecom_align(sizeof(gk_delete_user_req_t)) == 0x40, "delete_user aligned len");
static_assert(gk_qseecom_align(sizeof(gk_delete_all_users_req_t)) == 0x40,
              "delete_all_users aligned len");

int qti_gatekeeper_open(gatekeeper_device_t** out_device);

/* QSEECom static binding helpers (gatekeeper_qseecom.cpp). */
int gk_qseecom_load(gk_handle_t* handle);
void gk_qseecom_unload(gk_handle_t* handle);
int gk_get_sbuffer(gk_handle_t* handle,
                   struct QSEECom_handle** out_qseecom,
                   unsigned char** out_sbuffer);

#endif /* GATEKEEPER_QTI_H_ */
