/*
 * Reconstructed public C API header for Qualcomm libQSEEComAPI.so
 * (MSM8952 / MSM8976, 32-bit ARM and 64-bit AArch64 ABI compatible).
 */

#ifndef QSEECOM_API_H_
#define QSEECOM_API_H_

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define QSEECOM_MAX_ION_FD 4
#define QSEECOM_HASH_SIZE 32

/* Opaque client/listener handle; ion_sbuffer is always at offset 0. */
struct QSEECom_handle {
    unsigned char *ion_sbuffer;
};

struct QSEECom_ion_fd_data {
    int32_t fd;
    uint32_t cmd_buf_offset;
};

struct QSEECom_ion_fd_info {
    struct QSEECom_ion_fd_data data[QSEECOM_MAX_ION_FD];
};

struct QSEECom_app_info {
    bool is_64bit;         /* 1 for ELFCLASS64, 0 for ELFCLASS32 */
    uint32_t app_buf_size; /* 0x1800 for 64-bit TA, 0x1000 for 32-bit TA */
};

enum QSEECom_bandwidth_request_mode {
    QSEECOM_BW_INACTIVE = 0,
    QSEECOM_BW_LOW = 1,
    QSEECOM_BW_MEDIUM = 2,
    QSEECOM_BW_HIGH = 3,
};

enum QSEECom_key_management_usage_type {
    QSEECOM_KM_USAGE_DISK_ENCRYPTION = 1,
    QSEECOM_KM_USAGE_FILE_ENCRYPTION = 2,
    QSEECOM_KM_USAGE_UFS_ICE_DISK_ENCRYPTION = 3,
    QSEECOM_KM_USAGE_SDCC_ICE_DISK_ENCRYPTION = 4,
    QSEECOM_KM_USAGE_MAX = 5,
};

/* Query / key-management status codes observed in libQSEEComAPI.so. */
enum QSEECom_status_code {
    QSEECOM_SUCCESS = 0,
    QSEECOM_ERR_GENERIC = -1,
    QSEECOM_LISTENER_ALREADY_REGISTERED = -2,
    QSEECOM_APP_ALREADY_LOADED = -4,
    QSEECOM_APP_NOT_LOADED = -5,
    QSEECOM_APP_QUERY_FAILED = -6,
    QSEECOM_ERR_CREATE_KEY = -7,
    QSEECOM_ERR_WIPE_KEY = -8,
    QSEECOM_ERR_UPDATE_KEY = -9,
    QSEECOM_ERR_KEY_MAX_RETRY = -10,
    QSEECOM_ERR_CLEAR_KEY = -11,
};

/* TrustZone application lifecycle */
int QSEECom_start_app(struct QSEECom_handle **clnt_handle,
                      const char *path,
                      const char *fname,
                      uint32_t sb_size);

int QSEECom_start_app_V2(struct QSEECom_handle **clnt_handle,
                         const char *fname,
                         const void *trustlet,
                         uint32_t tlen,
                         uint32_t sb_size);

int QSEECom_shutdown_app(struct QSEECom_handle **handle);

int QSEECom_app_load_query(struct QSEECom_handle *handle, const char *app_name);

int QSEECom_get_app_info(struct QSEECom_handle *handle, struct QSEECom_app_info *info);

/* External ELF loading */
int QSEECom_load_external_elf(struct QSEECom_handle **clnt_handle,
                              const char *path,
                              const char *fname);

int QSEECom_unload_external_elf(struct QSEECom_handle **handle);

/* Listener registration & IPC */
int QSEECom_register_listener(struct QSEECom_handle **handle,
                              uint32_t lstnr_id,
                              uint32_t sb_length);

int QSEECom_unregister_listener(struct QSEECom_handle *handle);

int QSEECom_receive_req(struct QSEECom_handle *handle, void *rcv_buf, uint32_t len);

int QSEECom_send_resp(struct QSEECom_handle *handle, void *send_buf, uint32_t len);

int QSEECom_send_modified_resp(struct QSEECom_handle *handle,
                               void *send_buf,
                               uint32_t sbuf_len,
                               struct QSEECom_ion_fd_info *ifd_data);

int QSEECom_send_modified_resp_64(struct QSEECom_handle *handle,
                                  void *send_buf,
                                  uint32_t sbuf_len,
                                  struct QSEECom_ion_fd_info *ifd_data);

/* Client command IPC */
int QSEECom_send_cmd(struct QSEECom_handle *handle,
                     void *send_buf,
                     uint32_t sbuf_len,
                     void *resp_buf,
                     uint32_t rbuf_len);

int QSEECom_send_modified_cmd(struct QSEECom_handle *handle,
                              void *send_buf,
                              uint32_t sbuf_len,
                              void *resp_buf,
                              uint32_t rbuf_len,
                              struct QSEECom_ion_fd_info *ifd_data);

int QSEECom_send_modified_cmd_64(struct QSEECom_handle *handle,
                                 void *send_buf,
                                 uint32_t sbuf_len,
                                 void *resp_buf,
                                 uint32_t rbuf_len,
                                 struct QSEECom_ion_fd_info *ifd_data);

int QSEECom_send_service_cmd(void *send_buf,
                             uint32_t sbuf_len,
                             void *resp_buf,
                             uint32_t rbuf_len,
                             uint32_t cmd_id);

/* Performance / bus bandwidth */
int QSEECom_set_bandwidth(struct QSEECom_handle *handle, bool high);

int QSEECom_scale_bus_bandwidth(struct QSEECom_handle *handle, int mode);

/* Storage / encryption key management */
int QSEECom_create_key(int usage, const unsigned char *hash32);

int QSEECom_wipe_key(int usage);

int QSEECom_clear_key(int usage);

int QSEECom_update_key_user_info(int usage,
                                 const unsigned char *current_hash32,
                                 const unsigned char *new_hash32);

/* Semi-private helpers also exported by original libQSEEComAPI.so */
int __QSEECom_get_handle(struct QSEECom_handle **clnt_handle,
                         int is_app,
                         const char *path,
                         const char *fname,
                         const void *trustlet,
                         uint32_t tlen,
                         uint32_t sb_length,
                         int version);

int __QSEECom_dealloc_memory(struct QSEECom_handle **handle, int cmd);

int __QSEECom_validate_send_cmd_inputs(struct QSEECom_handle *handle,
                                       void *send_buf,
                                       uint32_t sbuf_len,
                                       void *resp_buf,
                                       uint32_t rbuf_len);

int __QSEECom_send_modified_cmd(struct QSEECom_handle *handle,
                                void *send_buf,
                                uint32_t sbuf_len,
                                void *resp_buf,
                                uint32_t rbuf_len,
                                struct QSEECom_ion_fd_info *ifd_data,
                                bool is_64bit);

int __QSEECom_send_modified_resp(struct QSEECom_handle *handle,
                                 void *send_buf,
                                 uint32_t sbuf_len,
                                 struct QSEECom_ion_fd_info *ifd_data,
                                 bool is_64bit);

int __QSEECom_issue_send_service_cmd(struct QSEECom_handle *handle,
                                     void *send_buf,
                                     uint32_t sbuf_len,
                                     void *resp_buf,
                                     uint32_t rbuf_len,
                                     uint32_t cmd_id);

int __QSEECom_wipe_clear_key(int usage, int wipe_key_flag);

#ifdef __cplusplus
}
#endif

#endif /* QSEECOM_API_H_ */
