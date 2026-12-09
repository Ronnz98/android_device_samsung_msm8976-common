/*
 * Reconstructed Qualcomm QTI Keymaster 1.0 HAL (keystore.msm8952.so)
 *
 * Original artifact:
 *   SHA-256: fbef3b16cd1733c474779118c901fe582c8250ab0f968cd830db25f03aba012e
 *   BuildID: dd71af2bfdbad86c89553d4d361b8d20 (ELF64 AArch64, Android API 24)
 */

#ifndef QTI_KEYMASTER_MSM8952_H
#define QTI_KEYMASTER_MSM8952_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <hardware/hardware.h>
#include <hardware/keymaster1.h>
#include <hardware/keymaster_common.h>
#include <hardware/keymaster_defs.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifndef LOG_TAG
#define LOG_TAG "keymaster1_device"
#endif

#define QTI_KM_LOG_TAG "keymaster1_device"

/* Shared ION command/response buffer size and streaming chunk cap. */
static constexpr uint32_t QSEECOM_BUFFER_SIZE = 0xa000;   /* 40 KiB */
static constexpr size_t   MAX_DATA_CHUNK_SIZE = 0x4000;   /* 16 KiB */

/* QSEECom_scale_bus_bandwidth() modes used by legacy KM1 calls. */
static constexpr int QSEECOM_BANDWIDTH_LOW  = 0;
static constexpr int QSEECOM_BANDWIDTH_HIGH = 2;

/* Sentinel TA status requesting fallback from v2 wire path to *_old path. */
static constexpr int32_t KM_ERROR_FALLBACK_OLD = -10000;

/* TA version threshold gating v2 dispatch wrappers in HwKmOpen(). */
static constexpr uint32_t KM_TA_V2_MIN_MAJOR = 2;
static constexpr uint32_t KM_TA_V2_MIN_MINOR = 15;

/* TA version threshold gating EC PKCS#8 import in import_key_old(). */
static constexpr uint32_t KM_TA_EC_IMPORT_MIN_MAJOR = 1;
static constexpr uint32_t KM_TA_EC_IMPORT_MIN_MINOR = 2;

/* TA version threshold gating SOTER export header field in export_key_old(). */
static constexpr uint32_t KM_TA_SOTER_EXPORT_MIN_MAJOR = 1;
static constexpr uint32_t KM_TA_SOTER_EXPORT_MIN_MINOR = 10;

/* Packed key blob header magic ('KMKD' zero-extended to uint64_t). */
static constexpr uint64_t KM_KMKD_MAGIC    = 0x000000004b4d4b44ULL;
static constexpr size_t   KM_KMKD_MIN_SIZE = 0x18b; /* 395 bytes */

/* Property polled during HwKmOpen() before starting the keymaster TA. */
static constexpr const char* KM_LOADED_PROP = "sys.keymaster.loaded";
static constexpr const char* KM_TA_PATH     = "/firmware/image";
static constexpr const char* KM_TA_NAME     = "keymaster";
static constexpr const char* QSEECOM_LIB    = "libQSEEComAPI.so";

/* QSEE Keymaster Trusted Application command IDs. */
enum qti_km_cmd_id_t : uint32_t {
    KEYMASTER_GET_SUPPORTED_ALGORITHMS     = 0x101,
    KEYMASTER_GET_SUPPORTED_BLOCK_MODES    = 0x102,
    KEYMASTER_GET_SUPPORTED_PADDING_MODES  = 0x103,
    KEYMASTER_GET_SUPPORTED_DIGESTS        = 0x104,
    KEYMASTER_GET_SUPPORTED_IMPORT_FORMATS = 0x105,
    KEYMASTER_GET_SUPPORTED_EXPORT_FORMATS = 0x106,
    KEYMASTER_GENERATE_KEY                 = 0x108,
    KEYMASTER_GET_KEY_CHARACTERISTICS      = 0x109,
    KEYMASTER_IMPORT_KEY                   = 0x10b,
    KEYMASTER_EXPORT_KEY                   = 0x10c,
    KEYMASTER_DELETE_KEY                   = 0x10d,
    KEYMASTER_DELETE_ALL_KEYS              = 0x10e,
    KEYMASTER_BEGIN                        = 0x10f,
    KEYMASTER_UPDATE                       = 0x111,
    KEYMASTER_FINISH                       = 0x112,
    KEYMASTER_ABORT                        = 0x113,

    KEYMASTER_GET_VERSION                  = 0x200,
    KEYMASTER_SET_VERSION                  = 0x207,

    /* QTI / SOTER ATTK extensions. */
    KEYMASTER_GENERATE_ATTK_KEY_PAIR       = 0x10001,
    KEYMASTER_VERIFY_ATTK_KEY_PAIR         = 0x10002,
    KEYMASTER_EXPORT_ATTK_PUBLIC_KEY       = 0x10003,
    KEYMASTER_GET_DEVICE_ID                = 0x10004,
    KEYMASTER_EXPORT_SOTER_KEY             = 0x10005,
};

#ifndef QSEECOM_API_H_
/* Minimal QSEECom_handle layout (only ion_sbuffer at offset 0 is accessed). */
struct QSEECom_handle {
    unsigned char* ion_sbuffer;
};

struct QSEECom_ion_fd_info;
#endif

typedef int (*qseecom_start_app_fn)(struct QSEECom_handle** handle,
                                    const char* path,
                                    const char* fname,
                                    uint32_t sb_size);
typedef int (*qseecom_shutdown_app_fn)(struct QSEECom_handle** handle);
typedef int (*qseecom_send_cmd_fn)(struct QSEECom_handle* handle,
                                   void* send_buf,
                                   uint32_t sbuf_len,
                                   void* rcv_buf,
                                   uint32_t rbuf_len);
typedef int (*qseecom_send_modified_cmd_fn)(struct QSEECom_handle* handle,
                                            void* send_buf,
                                            uint32_t sbuf_len,
                                            void* resp_buf,
                                            uint32_t rbuf_len,
                                            struct QSEECom_ion_fd_info* ifd_data);
typedef int (*qseecom_set_bandwidth_fn)(struct QSEECom_handle* handle, bool high);
typedef int (*qseecom_scale_bus_bandwidth_fn)(struct QSEECom_handle* handle, int mode);

/* Device context allocated in HwKmOpen() (size = 0x50 bytes). */
struct km_handle_t {
    uint32_t api_major_version;                     /* 0x00 */
    uint32_t api_minor_version;                     /* 0x04 */
    uint32_t ta_major_version;                      /* 0x08 */
    uint32_t ta_minor_version;                      /* 0x0c */
    struct QSEECom_handle* qseecom;                 /* 0x10 */
    void* lib_handle;                               /* 0x18 */
    qseecom_start_app_fn start_app;                 /* 0x20 */
    qseecom_shutdown_app_fn shutdown_app;           /* 0x28 */
    qseecom_send_cmd_fn send_cmd;                   /* 0x30 */
    qseecom_send_modified_cmd_fn send_modified_cmd; /* 0x38 */
    qseecom_set_bandwidth_fn set_bandwidth;         /* 0x40 */
    qseecom_scale_bus_bandwidth_fn scale_bus_bandwidth; /* 0x48 */
};

/* Extended keymaster1_device_t with QTI SOTER/ATTK trailing methods (size = 0x168). */
struct qti_keymaster1_device_t {
    keymaster1_device_t base; /* 0x000 .. 0x147 */
    int (*generate_attk_key_pair)(const struct keymaster1_device* dev,
                                  uint8_t copy_num); /* 0x148 */
    int (*verify_attk_key_pair)(const struct keymaster1_device* dev); /* 0x150 */
    int (*export_attk_public_key)(const struct keymaster1_device* dev,
                                  uint8_t* pub_key_data,
                                  size_t pub_key_data_length); /* 0x158 */
    int (*get_device_id)(const struct keymaster1_device* dev,
                         uint8_t* device_id,
                         size_t device_id_length); /* 0x160 */
};

/* --------------------------------------------------------------------------
 * Packed QSEE TA wire structures
 * -------------------------------------------------------------------------- */

struct __attribute__((packed)) qti_km_blob_ref_t {
    uint32_t offset;
    uint32_t data_length;
};

struct __attribute__((packed)) qti_km_key_param_t {
    uint32_t tag;
    union {
        uint32_t enumerated;
        uint8_t  boolean;
        uint32_t integer;
        uint64_t long_integer;
        uint64_t date_time;
        qti_km_blob_ref_t blob;
    };
};

struct __attribute__((packed)) qti_km_get_version_req_t {
    uint32_t cmd_id;
};

struct __attribute__((packed)) qti_km_get_version_resp_t {
    int32_t  status;
    uint32_t api_major;
    uint32_t api_minor;
    uint32_t ta_major;
    uint32_t ta_minor;
};

struct __attribute__((packed)) qti_km_set_version_req_t {
    uint32_t cmd_id;
    uint32_t module_api_version;
    uint32_t api_major;
    uint32_t api_minor;
    uint32_t hal_major;
    uint32_t flags;
};

struct __attribute__((packed)) qti_km_status_resp_t {
    int32_t status;
};

struct __attribute__((packed)) qti_km_supported_alg_req_t {
    uint32_t cmd_id;
};

struct __attribute__((packed)) qti_km_supported_by_alg_purpose_req_t {
    uint32_t cmd_id;
    uint32_t algorithm;
    uint32_t purpose;
};

struct __attribute__((packed)) qti_km_supported_formats_req_t {
    uint32_t cmd_id;
    uint32_t algorithm;
};

struct __attribute__((packed)) qti_km_supported_resp_t {
    int32_t  status;
    uint32_t data_length;
    /* Followed by data_length bytes of uint32_t enum values. */
};

struct __attribute__((packed)) qti_km_gen_key_req_t {
    uint32_t cmd_id;
    uint32_t params_offset;
    uint32_t params_count;
};

struct __attribute__((packed)) qti_km_gen_key_resp_old_t {
    int32_t  status;
    uint32_t reserved;
    uint32_t key_blob_offset;
    uint32_t key_blob_len;
    uint32_t hw_enforced_offset;
    uint32_t hw_enforced_len;
    uint32_t sw_enforced_offset;
    uint32_t sw_enforced_len;
};

struct __attribute__((packed)) qti_km_gen_key_resp_new_t {
    int32_t  status;
    uint32_t reserved;
    uint32_t key_blob_offset;
    uint32_t key_blob_len;
};

struct __attribute__((packed)) qti_km_get_key_char_req_t {
    uint32_t cmd_id;
    uint32_t key_blob_offset;
    uint32_t key_blob_len;
    uint32_t client_id_offset;
    uint32_t client_id_len;
    uint32_t app_data_offset;
    uint32_t app_data_len;
};

struct __attribute__((packed)) qti_km_get_key_char_resp_old_t {
    int32_t  status;
    uint32_t reserved;
    uint32_t hw_enforced_offset;
    uint32_t hw_enforced_len;
    uint32_t sw_enforced_offset;
    uint32_t sw_enforced_len;
};

struct __attribute__((packed)) qti_km_get_key_char_resp_new_t {
    int32_t  status;
    uint32_t reserved;
    uint32_t key_blob_offset;
    uint32_t key_blob_len;
};

struct __attribute__((packed)) qti_km_import_key_req_t {
    uint32_t cmd_id;
    uint32_t key_format;
    uint32_t params_offset;
    uint32_t params_count;
    uint32_t key_data_offset;
    uint32_t key_data_len;
};

struct __attribute__((packed)) qti_km_export_key_req_t {
    uint32_t cmd_id;
    uint32_t key_blob_offset;
    uint32_t key_blob_len;
    uint32_t export_format;
    uint32_t client_id_offset;
    uint32_t client_id_len;
    uint32_t app_data_offset;
    uint32_t app_data_len;
};

struct __attribute__((packed)) qti_km_export_key_resp_t {
    int32_t  status;
    uint32_t reserved;
    uint32_t algorithm;
    uint32_t key_data_offset;
    uint32_t key_data_len;
    uint32_t is_soter; /* Present on TA >= 1.10 (old path only). */
};

struct __attribute__((packed)) qti_km_rsa_pub_key_t {
    uint32_t mod_offset;
    uint32_t mod_len;
    uint32_t exp_offset;
    uint32_t exp_len;
    uint32_t reserved0;
    uint32_t reserved1;
};

struct __attribute__((packed)) qti_km_ec_key_t {
    uint32_t key_size_bits;
    uint32_t priv_offset;
    uint32_t priv_len;
    uint32_t pub_x_offset;
    uint32_t pub_x_len;
    uint32_t pub_y_offset;
    uint32_t pub_y_len;
};

struct __attribute__((packed)) qti_km_ec_sig_t {
    uint32_t r_offset;
    uint32_t r_len;
    uint32_t s_offset;
    uint32_t s_len;
};

struct __attribute__((packed)) qti_km_delete_key_req_t {
    uint32_t cmd_id;
    uint32_t key_blob_offset;
    uint32_t key_blob_len;
};

struct __attribute__((packed)) qti_km_delete_all_req_t {
    uint32_t cmd_id;
};

struct __attribute__((packed)) qti_km_begin_req_t {
    uint32_t cmd_id;
    uint32_t purpose;
    uint32_t key_blob_offset;
    uint32_t key_blob_len;
    uint32_t params_offset;
    uint32_t params_count;
};

struct __attribute__((packed)) qti_km_begin_resp_old_t {
    int32_t  status;
    uint32_t reserved;
    uint32_t out_params_offset;
    uint32_t out_params_count;
    uint64_t op_handle;
    uint32_t algorithm;
};

struct __attribute__((packed)) qti_km_begin_resp_new_t {
    int32_t  status;
    uint32_t reserved;
    uint64_t op_handle;
    uint32_t algorithm;
    uint8_t  nonce[16];
    uint32_t nonce_len;
};

struct __attribute__((packed)) qti_km_update_req_t {
    uint32_t cmd_id;
    uint64_t op_handle;
    uint32_t params_offset;
    uint32_t params_count;
    uint32_t input_offset;
    uint32_t input_len;
};

struct __attribute__((packed)) qti_km_update_resp_t {
    int32_t  status;
    uint32_t reserved;
    uint32_t output_offset;
    uint32_t output_len;
    uint32_t input_consumed;
};

struct __attribute__((packed)) qti_km_finish_req_old_t {
    uint32_t cmd_id;
    uint64_t op_handle;
    uint32_t params_offset;
    uint32_t params_count;
    uint32_t signature_offset;
    uint32_t signature_len;
};

struct __attribute__((packed)) qti_km_finish_req_new_t {
    uint32_t cmd_id;
    uint64_t op_handle;
    uint32_t params_offset;
    uint32_t params_count;
    uint32_t input_offset;
    uint32_t input_len;
    uint32_t signature_offset;
    uint32_t signature_len;
};

struct __attribute__((packed)) qti_km_finish_resp_t {
    int32_t  status;
    uint32_t reserved;
    uint32_t output_offset;
    uint32_t output_len;
};

struct __attribute__((packed)) qti_km_abort_req_t {
    uint32_t cmd_id;
    uint64_t op_handle;
};

struct __attribute__((packed)) qti_km_attk_req_t {
    uint32_t cmd_id;
    uint32_t arg;
};

struct __attribute__((packed)) qti_km_attk_resp_t {
    int32_t  status;
    uint32_t data_offset;
    uint32_t data_len;
};

struct __attribute__((packed)) qti_km_export_soter_req_t {
    uint32_t cmd_id;
    uint32_t key_blob_offset;
    uint32_t key_blob_len;
    uint32_t pub_key_offset;
    uint32_t pub_key_len;
};

/* Packed KMKD key blob characteristics prefix (parsed by FUN_0010835c). */
struct __attribute__((packed)) qti_km_kmkd_blob_t {
    uint64_t magic;                             /* 0x000: KM_KMKD_MAGIC */
    uint8_t  header_pad[0x10];                  /* 0x008..0x017 */

    /* Hardware-enforced characteristics */
    uint32_t hw_param_count;                    /* 0x018 */
    uint32_t purpose[5];                        /* 0x01c..0x02f */
    uint32_t purpose_count;                     /* 0x030 */
    uint8_t  has_algorithm;                     /* 0x034 */
    uint32_t algorithm;                         /* 0x035 */
    uint8_t  has_key_size;                      /* 0x039 */
    uint32_t key_size;                          /* 0x03a */
    uint32_t block_mode[5];                     /* 0x03e..0x051 */
    uint32_t block_mode_count;                  /* 0x052 */
    uint32_t digest[8];                         /* 0x056..0x075 */
    uint32_t digest_count;                      /* 0x076 */
    uint32_t padding[8];                        /* 0x07a..0x099 */
    uint32_t padding_count;                     /* 0x09a */
    uint8_t  caller_nonce;                      /* 0x09e */
    uint8_t  has_min_mac_length;                /* 0x09f */
    uint32_t min_mac_length;                    /* 0x0a0 */
    uint8_t  has_ec_curve;                      /* 0x0a4 */
    uint32_t ec_curve;                          /* 0x0a5 */
    uint8_t  has_rsa_public_exponent;           /* 0x0a9 */
    uint64_t rsa_public_exponent;               /* 0x0aa */
    uint8_t  include_unique_id;                 /* 0x0b2 */
    uint8_t  has_blob_usage_requirements;       /* 0x0b3 */
    uint32_t blob_usage_requirements;           /* 0x0b4 */
    uint8_t  has_min_seconds_between_ops;       /* 0x0b8 */
    uint32_t min_seconds_between_ops;           /* 0x0b9 */
    uint8_t  has_max_uses_per_boot;             /* 0x0bd */
    uint32_t max_uses_per_boot;                 /* 0x0be */
    uint8_t  all_users;                         /* 0x0c2 */
    uint64_t user_secure_id[5];                 /* 0x0c3..0x0ea */
    uint32_t user_secure_id_count;              /* 0x0eb */
    uint8_t  no_auth_required;                  /* 0x0ef */
    uint8_t  has_user_auth_type;                /* 0x0f0 */
    uint32_t user_auth_type;                    /* 0x0f1 */
    uint8_t  has_auth_timeout;                  /* 0x0f5 */
    uint32_t auth_timeout;                      /* 0x0f6 */
    uint8_t  all_applications;                  /* 0x0fa */
    uint8_t  exportable;                        /* 0x0fb */
    uint8_t  has_origin;                        /* 0x0fc */
    uint32_t origin;                            /* 0x0fd */
    uint8_t  rollback_resistant;                /* 0x101 */
    uint8_t  has_os_version;                    /* 0x102 */
    uint32_t os_version;                        /* 0x103 */
    uint8_t  has_os_patchlevel;                 /* 0x107 */
    uint32_t os_patchlevel;                     /* 0x108 */
    uint8_t  hw_tail_pad[5];                    /* 0x10c..0x110 */

    /* Software-enforced characteristics */
    uint32_t sw_param_count;                    /* 0x111 */
    uint8_t  has_active_datetime;               /* 0x115 */
    uint64_t active_datetime;                   /* 0x116 */
    uint8_t  has_origination_expire_datetime;   /* 0x11e */
    uint64_t origination_expire_datetime;       /* 0x11f */
    uint8_t  has_usage_expire_datetime;         /* 0x127 */
    uint64_t usage_expire_datetime;             /* 0x128 */
    uint8_t  has_user_id;                       /* 0x130 */
    uint32_t user_id;                           /* 0x131 */
    uint8_t  allow_while_on_body;               /* 0x135 */
    uint8_t  has_creation_datetime;             /* 0x136 */
    uint64_t creation_datetime;                 /* 0x137 */
    uint8_t  sw_tail_pad[0x18b - 0x13f];        /* 0x13f..0x18a */
};

/* --------------------------------------------------------------------------
 * Internal crypto conversion structs
 * -------------------------------------------------------------------------- */

struct km_internal_ec_priv_t {
    uint8_t* priv_key;
    size_t   priv_key_len;
    uint8_t* pub_x;
    size_t   pub_x_len;
    uint8_t* pub_y;
    size_t   pub_y_len;
    uint32_t key_size_bits;
};

struct km_internal_pub_key_t {
    uint32_t       algorithm;
    const uint8_t* rsa_modulus;
    size_t         rsa_modulus_len;
    const uint8_t* rsa_exponent;
    size_t         rsa_exponent_len;
    const uint8_t* ec_pub_x;
    size_t         ec_pub_x_len;
    const uint8_t* ec_pub_y;
    size_t         ec_pub_y_len;
};

struct km_internal_ec_sig_t {
    uint8_t* r;
    size_t   r_len;
    uint8_t* s;
    size_t   s_len;
};

/* --------------------------------------------------------------------------
 * Static layout assertions (verified against 64-bit keystore.msm8952.so)
 * -------------------------------------------------------------------------- */
#ifdef __cplusplus
static_assert(sizeof(km_handle_t) == 0x50, "km_handle_t must be 0x50 bytes");
static_assert(sizeof(keymaster1_device_t) == 0x148, "keymaster1_device_t must be 0x148 bytes");
static_assert(sizeof(qti_keymaster1_device_t) == 0x168, "qti_keymaster1_device_t must be 0x168 bytes");
static_assert(sizeof(struct keystore_module) == 248, "keystore_module (HMI) must be 248 bytes");
static_assert(sizeof(qti_km_key_param_t) == 0x0c, "qti_km_key_param_t must be 12 bytes");
static_assert(sizeof(qti_km_get_version_req_t) == 0x04, "get_version_req size");
static_assert(sizeof(qti_km_get_version_resp_t) == 0x14, "get_version_resp size");
static_assert(sizeof(qti_km_set_version_req_t) == 0x18, "set_version_req size");
static_assert(sizeof(qti_km_gen_key_req_t) == 0x0c, "gen_key_req size");
static_assert(sizeof(qti_km_gen_key_resp_old_t) == 0x20, "gen_key_resp_old size");
static_assert(sizeof(qti_km_gen_key_resp_new_t) == 0x10, "gen_key_resp_new size");
static_assert(sizeof(qti_km_get_key_char_req_t) == 0x1c, "get_key_char_req size");
static_assert(sizeof(qti_km_get_key_char_resp_old_t) == 0x18, "get_key_char_resp_old size");
static_assert(sizeof(qti_km_import_key_req_t) == 0x18, "import_key_req size");
static_assert(sizeof(qti_km_export_key_req_t) == 0x20, "export_key_req size");
static_assert(sizeof(qti_km_export_key_resp_t) == 0x18, "export_key_resp size");
static_assert(sizeof(qti_km_rsa_pub_key_t) == 0x18, "rsa_pub_key size");
static_assert(sizeof(qti_km_ec_key_t) == 0x1c, "ec_key size");
static_assert(sizeof(qti_km_ec_sig_t) == 0x10, "ec_sig size");
static_assert(sizeof(qti_km_begin_req_t) == 0x18, "begin_req size");
static_assert(sizeof(qti_km_begin_resp_old_t) == 0x1c, "begin_resp_old size");
static_assert(sizeof(qti_km_begin_resp_new_t) == 0x28, "begin_resp_new size");
static_assert(sizeof(qti_km_update_req_t) == 0x1c, "update_req size");
static_assert(sizeof(qti_km_update_resp_t) == 0x14, "update_resp size");
static_assert(sizeof(qti_km_finish_req_old_t) == 0x1c, "finish_req_old size");
static_assert(sizeof(qti_km_finish_req_new_t) == 0x24, "finish_req_new size");
static_assert(sizeof(qti_km_finish_resp_t) == 0x10, "finish_resp size");
static_assert(sizeof(qti_km_abort_req_t) == 0x0c, "abort_req size");
static_assert(sizeof(qti_km_attk_req_t) == 0x08, "attk_req size");
static_assert(sizeof(qti_km_attk_resp_t) == 0x0c, "attk_resp size");
static_assert(sizeof(qti_km_export_soter_req_t) == 0x14, "export_soter_req size");
static_assert(sizeof(qti_km_kmkd_blob_t) == KM_KMKD_MIN_SIZE, "KMKD min size");
static_assert(offsetof(qti_km_kmkd_blob_t, hw_param_count) == 0x018, "hw_param_count");
static_assert(offsetof(qti_km_kmkd_blob_t, purpose_count) == 0x030, "purpose_count");
static_assert(offsetof(qti_km_kmkd_blob_t, algorithm) == 0x035, "algorithm");
static_assert(offsetof(qti_km_kmkd_blob_t, key_size) == 0x03a, "key_size");
static_assert(offsetof(qti_km_kmkd_blob_t, block_mode_count) == 0x052, "block_mode_count");
static_assert(offsetof(qti_km_kmkd_blob_t, digest_count) == 0x076, "digest_count");
static_assert(offsetof(qti_km_kmkd_blob_t, padding_count) == 0x09a, "padding_count");
static_assert(offsetof(qti_km_kmkd_blob_t, caller_nonce) == 0x09e, "caller_nonce");
static_assert(offsetof(qti_km_kmkd_blob_t, min_mac_length) == 0x0a0, "min_mac_length");
static_assert(offsetof(qti_km_kmkd_blob_t, ec_curve) == 0x0a5, "ec_curve");
static_assert(offsetof(qti_km_kmkd_blob_t, rsa_public_exponent) == 0x0aa, "rsa_public_exponent");
static_assert(offsetof(qti_km_kmkd_blob_t, include_unique_id) == 0x0b2, "include_unique_id");
static_assert(offsetof(qti_km_kmkd_blob_t, blob_usage_requirements) == 0x0b4, "blob_usage");
static_assert(offsetof(qti_km_kmkd_blob_t, min_seconds_between_ops) == 0x0b9, "min_seconds");
static_assert(offsetof(qti_km_kmkd_blob_t, max_uses_per_boot) == 0x0be, "max_uses");
static_assert(offsetof(qti_km_kmkd_blob_t, all_users) == 0x0c2, "all_users");
static_assert(offsetof(qti_km_kmkd_blob_t, user_secure_id) == 0x0c3, "user_secure_id");
static_assert(offsetof(qti_km_kmkd_blob_t, user_secure_id_count) == 0x0eb, "user_secure_id_count");
static_assert(offsetof(qti_km_kmkd_blob_t, no_auth_required) == 0x0ef, "no_auth_required");
static_assert(offsetof(qti_km_kmkd_blob_t, user_auth_type) == 0x0f1, "user_auth_type");
static_assert(offsetof(qti_km_kmkd_blob_t, auth_timeout) == 0x0f6, "auth_timeout");
static_assert(offsetof(qti_km_kmkd_blob_t, all_applications) == 0x0fa, "all_applications");
static_assert(offsetof(qti_km_kmkd_blob_t, exportable) == 0x0fb, "exportable");
static_assert(offsetof(qti_km_kmkd_blob_t, origin) == 0x0fd, "origin");
static_assert(offsetof(qti_km_kmkd_blob_t, rollback_resistant) == 0x101, "rollback_resistant");
static_assert(offsetof(qti_km_kmkd_blob_t, os_version) == 0x103, "os_version");
static_assert(offsetof(qti_km_kmkd_blob_t, os_patchlevel) == 0x108, "os_patchlevel");
static_assert(offsetof(qti_km_kmkd_blob_t, sw_param_count) == 0x111, "sw_param_count");
static_assert(offsetof(qti_km_kmkd_blob_t, active_datetime) == 0x116, "active_datetime");
static_assert(offsetof(qti_km_kmkd_blob_t, origination_expire_datetime) == 0x11f, "orig_expire");
static_assert(offsetof(qti_km_kmkd_blob_t, usage_expire_datetime) == 0x128, "usage_expire");
static_assert(offsetof(qti_km_kmkd_blob_t, user_id) == 0x131, "user_id");
static_assert(offsetof(qti_km_kmkd_blob_t, allow_while_on_body) == 0x135, "allow_while_on_body");
static_assert(offsetof(qti_km_kmkd_blob_t, creation_datetime) == 0x137, "creation_datetime");
#endif

/* --------------------------------------------------------------------------
 * Internal module declarations (hidden visibility in shared library)
 * -------------------------------------------------------------------------- */

int qti_keymaster_open(keymaster1_device_t** out_device);
int qti_load_qseecom_lib(km_handle_t* handle);
size_t qti_memscpy(void* dst, size_t dst_size, const void* src, size_t src_size);

keymaster_error_t pkcs8_to_internal(uint32_t algorithm,
                                    const keymaster_blob_t* key_data,
                                    km_internal_ec_priv_t* out);
keymaster_error_t internal_to_x509(const km_internal_pub_key_t* pub_key,
                                   keymaster_blob_t* export_data);
keymaster_error_t ecsig_to_internal(const keymaster_blob_t* der_sig,
                                    km_internal_ec_sig_t* out);
keymaster_error_t internal_to_ecsig(const km_internal_ec_sig_t* raw_sig,
                                    keymaster_blob_t* out_der);

keymaster_error_t km_generate_key_new(km_handle_t* handle,
                                      const keymaster_key_param_set_t* params,
                                      keymaster_key_blob_t* key_blob,
                                      keymaster_key_characteristics_t* characteristics);
keymaster_error_t km_get_key_characteristics_new(km_handle_t* handle,
                                                 const keymaster_key_blob_t* key_blob,
                                                 const keymaster_blob_t* client_id,
                                                 const keymaster_blob_t* app_data,
                                                 keymaster_key_characteristics_t* characteristics);
keymaster_error_t km_import_key_new(km_handle_t* handle,
                                    const keymaster_key_param_set_t* params,
                                    keymaster_key_format_t key_format,
                                    const keymaster_blob_t* key_data,
                                    keymaster_key_blob_t* key_blob,
                                    keymaster_key_characteristics_t* characteristics);
keymaster_error_t km_export_key_new(km_handle_t* handle,
                                    keymaster_key_format_t export_format,
                                    const keymaster_key_blob_t* key_to_export,
                                    const keymaster_blob_t* client_id,
                                    const keymaster_blob_t* app_data,
                                    keymaster_blob_t* export_data);
keymaster_error_t km_begin_new(km_handle_t* handle,
                               keymaster_purpose_t purpose,
                               const keymaster_key_blob_t* key,
                               const keymaster_key_param_set_t* in_params,
                               keymaster_key_param_set_t* out_params,
                               keymaster_operation_handle_t* operation_handle);
keymaster_error_t km_update_new(km_handle_t* handle,
                                keymaster_operation_handle_t operation_handle,
                                const keymaster_key_param_set_t* in_params,
                                const keymaster_blob_t* input,
                                size_t* input_consumed,
                                keymaster_key_param_set_t* out_params,
                                keymaster_blob_t* output);
keymaster_error_t km_finish_new(km_handle_t* handle,
                                keymaster_operation_handle_t operation_handle,
                                const keymaster_key_param_set_t* in_params,
                                const keymaster_blob_t* input,
                                const keymaster_blob_t* signature,
                                keymaster_key_param_set_t* out_params,
                                keymaster_blob_t* output);
keymaster_error_t km_abort_new(km_handle_t* handle,
                               keymaster_operation_handle_t operation_handle);
keymaster_error_t km_delete_key_new(km_handle_t* handle,
                                    const keymaster_key_blob_t* key);
keymaster_error_t km_delete_all_keys_new(km_handle_t* handle);

#ifdef __cplusplus
}
#endif

#endif /* QTI_KEYMASTER_MSM8952_H */
