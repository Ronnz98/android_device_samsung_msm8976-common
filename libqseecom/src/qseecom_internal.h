/*
 * Internal definitions, kernel UAPI ioctl structs, and compile-time ABI assertions
 * for reconstructed libQSEEComAPI.so (both 32-bit ARM and 64-bit AArch64).
 *
 * Uses mainline Linux DMA-BUF CMA heap (/dev/dma_heap/default_cma_region) with
 * explicit DMA_BUF_IOCTL_SYNC cache maintenance and zero /dev/ion dependency.
 */

#ifndef QSEECOM_INTERNAL_H_
#define QSEECOM_INTERNAL_H_

#include "QSEEComAPI.h"

#include <android/log.h>
#include <linux/dma-buf.h>
#include <linux/dma-heap.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/ioctl.h>

#ifndef QSEECOM_EXPORT
#define QSEECOM_EXPORT __attribute__((visibility("default")))
#endif

#define QSEECOM_LOG_TAG "QSEECOMAPI: "
#define LOGD(...) __android_log_print(ANDROID_LOG_DEBUG, QSEECOM_LOG_TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, QSEECOM_LOG_TAG, __VA_ARGS__)

#define QSEECOM_DEVICE_PATH "/dev/qseecom"
#define QSEECOM_DMA_HEAP_PATH "/dev/dma_heap/default_cma_region"

/*
 * Pad/align CMA DMA-BUF allocations to 64 KiB so QSEE XPU/MPU protection never
 * overlaps adjacent CMA allocations on other CPUs (cma_heap aligns allocations
 * to get_order(size) up to CONFIG_CMA_ALIGNMENT, so >= 64 KiB gives >= 64 KiB
 * physical base and end alignment).
 */
#define QSEECOM_CMA_ALIGN_SIZE 0x10000u
#define QSEECOM_CMA_ALIGN_MASK (QSEECOM_CMA_ALIGN_SIZE - 1u)
#define QSEECOM_ALIGN_SIZE 0x40u
#define QSEECOM_ALIGN_MASK (QSEECOM_ALIGN_SIZE - 1u)

#define QSEECOM_SB_EXTRA_V14 0x80u
#define QSEOS_VERSION_1_3 0x13u
#define QSEOS_VERSION_1_4 0x14u

#define QSEECOM_MAX_APP_NAME_SIZE 64u
#define QSEECOM_MAX_PATH_SIZE 0x50u
#define QSEECOM_IMG_PATH_BUF_SIZE 0x94u
#define QSEECOM_MAX_IMG_FILES 100u

#define QSEECOM_ELFCLASS32 1u
#define QSEECOM_ELFCLASS64 2u
#define QSEECOM_ELF_HDR_SIZE 0x40u
#define QSEECOM_ELF32_PHNUM_OFF 0x2cu
#define QSEECOM_ELF64_PHNUM_OFF 0x38u

/* Linux -ERESTARTSYS literal observed in QSEECom_receive_req. */
#define QSEECOM_ERESTARTSYS (-512)

/* Kernel /dev/qseecom ioctl ABI (include/uapi/linux/qseecom.h). */
struct qseecom_register_listener_req {
    uint32_t listener_id;
    int32_t ifd_data_fd;
    void *virt_sb_base;
    uint32_t sb_size;
};

struct qseecom_send_cmd_req {
    void *cmd_req_buf;
    unsigned int cmd_req_len;
    void *resp_buf;
    unsigned int resp_len;
};

struct qseecom_ion_fd_entry {
    int32_t fd;
    uint32_t cmd_buf_offset;
};

struct qseecom_send_modfd_cmd_req {
    void *cmd_req_buf;
    unsigned int cmd_req_len;
    void *resp_buf;
    unsigned int resp_len;
    struct qseecom_ion_fd_entry ifd_data[QSEECOM_MAX_ION_FD];
};

struct qseecom_load_img_req {
    uint32_t mdt_len;
    uint32_t img_len;
    int32_t ifd_data_fd;
    char img_name[QSEECOM_MAX_APP_NAME_SIZE];
    uint32_t app_arch;
    int app_id;
};

struct qseecom_set_sb_mem_param_req {
    int32_t ifd_data_fd;
    void *virt_sb_base;
    uint32_t sb_len;
};

struct qseecom_qseos_version_req {
    unsigned int qseos_version;
};

struct qseecom_qsee_version_req {
    unsigned int qsee_version;
};

struct qseecom_qseos_app_load_query {
    char app_name[QSEECOM_MAX_APP_NAME_SIZE];
    int app_id;
    uint32_t app_arch;
};

struct qseecom_send_svc_cmd_req {
    uint32_t cmd_id;
    void *cmd_req_buf;
    unsigned int cmd_req_len;
    void *resp_buf;
    unsigned int resp_len;
};

struct qseecom_create_key_req {
    unsigned char hash32[QSEECOM_HASH_SIZE];
    int usage;
};

struct qseecom_wipe_key_req {
    int usage;
    int wipe_key_flag;
};

struct qseecom_update_key_userinfo_req {
    unsigned char current_hash32[QSEECOM_HASH_SIZE];
    unsigned char new_hash32[QSEECOM_HASH_SIZE];
    int usage;
};

struct qseecom_send_modfd_listener_resp {
    void *resp_buf_ptr;
    unsigned int resp_len;
    struct qseecom_ion_fd_entry ifd_data[QSEECOM_MAX_ION_FD];
};

#define QSEECOM_IOC_MAGIC 0x97
#define QSEECOM_IOCTL_REGISTER_LISTENER_REQ \
    _IOWR(QSEECOM_IOC_MAGIC, 1, struct qseecom_register_listener_req)
#define QSEECOM_IOCTL_UNREGISTER_LISTENER_REQ _IO(QSEECOM_IOC_MAGIC, 2)
#define QSEECOM_IOCTL_SEND_CMD_REQ _IOWR(QSEECOM_IOC_MAGIC, 3, struct qseecom_send_cmd_req)
#define QSEECOM_IOCTL_SEND_MODFD_CMD_REQ \
    _IOWR(QSEECOM_IOC_MAGIC, 4, struct qseecom_send_modfd_cmd_req)
#define QSEECOM_IOCTL_RECEIVE_REQ _IO(QSEECOM_IOC_MAGIC, 5)
#define QSEECOM_IOCTL_SEND_RESP_REQ _IO(QSEECOM_IOC_MAGIC, 6)
#define QSEECOM_IOCTL_LOAD_APP_REQ _IOWR(QSEECOM_IOC_MAGIC, 7, struct qseecom_load_img_req)
#define QSEECOM_IOCTL_SET_MEM_PARAM_REQ \
    _IOWR(QSEECOM_IOC_MAGIC, 8, struct qseecom_set_sb_mem_param_req)
#define QSEECOM_IOCTL_UNLOAD_APP_REQ _IO(QSEECOM_IOC_MAGIC, 9)
#define QSEECOM_IOCTL_GET_QSEOS_VERSION_REQ \
    _IOWR(QSEECOM_IOC_MAGIC, 10, struct qseecom_qseos_version_req)
#define QSEECOM_IOCTL_PERF_ENABLE_REQ _IO(QSEECOM_IOC_MAGIC, 11)
#define QSEECOM_IOCTL_PERF_DISABLE_REQ _IO(QSEECOM_IOC_MAGIC, 12)
#define QSEECOM_IOCTL_LOAD_EXTERNAL_ELF_REQ \
    _IOWR(QSEECOM_IOC_MAGIC, 13, struct qseecom_load_img_req)
#define QSEECOM_IOCTL_UNLOAD_EXTERNAL_ELF_REQ _IO(QSEECOM_IOC_MAGIC, 14)
#define QSEECOM_IOCTL_APP_LOADED_QUERY_REQ \
    _IOWR(QSEECOM_IOC_MAGIC, 15, struct qseecom_qseos_app_load_query)
#define QSEECOM_IOCTL_SEND_CMD_SERVICE_REQ \
    _IOWR(QSEECOM_IOC_MAGIC, 16, struct qseecom_send_svc_cmd_req)
#define QSEECOM_IOCTL_CREATE_KEY_REQ _IOWR(QSEECOM_IOC_MAGIC, 17, struct qseecom_create_key_req)
#define QSEECOM_IOCTL_WIPE_KEY_REQ _IOWR(QSEECOM_IOC_MAGIC, 18, struct qseecom_wipe_key_req)
#define QSEECOM_IOCTL_SEND_MODFD_RESP \
    _IOWR(QSEECOM_IOC_MAGIC, 21, struct qseecom_send_modfd_listener_resp)
#define QSEECOM_IOCTL_SET_BUS_SCALING_REQ _IOWR(QSEECOM_IOC_MAGIC, 23, int)
#define QSEECOM_IOCTL_UPDATE_KEY_USER_INFO_REQ \
    _IOWR(QSEECOM_IOC_MAGIC, 24, struct qseecom_update_key_userinfo_req)
#define QSEECOM_IOCTL_SEND_MODFD_CMD_64_REQ \
    _IOWR(QSEECOM_IOC_MAGIC, 35, struct qseecom_send_modfd_cmd_req)
#define QSEECOM_IOCTL_SEND_MODFD_RESP_64 \
    _IOWR(QSEECOM_IOC_MAGIC, 36, struct qseecom_send_modfd_listener_resp)
#define QSEECOM_IOCTL_GET_QSEE_VERSION_REQ \
    _IOWR(QSEECOM_IOC_MAGIC, 37, struct qseecom_qsee_version_req)

/*
 * Private handle representation backing struct QSEECom_handle *.
 * Exact layout matches original binaries: 0x30 B (64-bit) / 0x28 B (32-bit).
 * Legacy ion_fd (-1) and ion_handle (0) slots are preserved for ABI layout parity.
 */
struct qseecom_handle_priv {
    unsigned char *ion_sbuffer;   /* 64: +0x00, 32: +0x00 */
    uint32_t qsee_version;        /* 64: +0x08, 32: +0x04 */
    uint32_t ion_sbuffer_len;     /* 64: +0x0c, 32: +0x08 */
    uint32_t id;                  /* 64: +0x10, 32: +0x0c (app_id or listener_id) */
    int fd;                       /* 64: +0x14, 32: +0x10 (/dev/qseecom fd) */
    int reserved_fd;              /* 64: +0x18, 32: +0x14 (unused, always -1) */
    int ifd_data_fd;              /* 64: +0x1c, 32: +0x18 (dma-buf fd) */
    uint32_t qseos_version;       /* 64: +0x20, 32: +0x1c */
    int reserved_handle;          /* 64: +0x24, 32: +0x20 (unused, always 0) */
    uint32_t app_arch;            /* 64: +0x28, 32: +0x24 (1=32-bit, 2=64-bit) */
};

/* Compile-time verification of handle layout and all ioctl encodings. */
_Static_assert(offsetof(struct qseecom_handle_priv, ion_sbuffer) == 0, "ion_sbuffer must be at 0");
_Static_assert(sizeof(struct QSEECom_ion_fd_info) == 32, "QSEECom_ion_fd_info size");
_Static_assert(sizeof(struct QSEECom_app_info) == 8, "QSEECom_app_info size");
_Static_assert(offsetof(struct QSEECom_app_info, app_buf_size) == 4, "app_buf_size offset");

_Static_assert(DMA_HEAP_IOCTL_ALLOC == 0xc0184800u, "DMA_HEAP_IOCTL_ALLOC");
_Static_assert(DMA_BUF_IOCTL_SYNC == 0x40086200u, "DMA_BUF_IOCTL_SYNC");

_Static_assert(QSEECOM_IOCTL_UNREGISTER_LISTENER_REQ == 0x9702u, "UNREGISTER_LISTENER");
_Static_assert(QSEECOM_IOCTL_RECEIVE_REQ == 0x9705u, "RECEIVE_REQ");
_Static_assert(QSEECOM_IOCTL_SEND_RESP_REQ == 0x9706u, "SEND_RESP_REQ");
_Static_assert(QSEECOM_IOCTL_LOAD_APP_REQ == 0xc0549707u, "LOAD_APP_REQ");
_Static_assert(QSEECOM_IOCTL_UNLOAD_APP_REQ == 0x9709u, "UNLOAD_APP_REQ");
_Static_assert(QSEECOM_IOCTL_GET_QSEOS_VERSION_REQ == 0xc004970au, "GET_QSEOS_VERSION");
_Static_assert(QSEECOM_IOCTL_PERF_ENABLE_REQ == 0x970bu, "PERF_ENABLE");
_Static_assert(QSEECOM_IOCTL_PERF_DISABLE_REQ == 0x970cu, "PERF_DISABLE");
_Static_assert(QSEECOM_IOCTL_LOAD_EXTERNAL_ELF_REQ == 0xc054970du, "LOAD_EXTERNAL_ELF");
_Static_assert(QSEECOM_IOCTL_UNLOAD_EXTERNAL_ELF_REQ == 0x970eu, "UNLOAD_EXTERNAL_ELF");
_Static_assert(QSEECOM_IOCTL_APP_LOADED_QUERY_REQ == 0xc048970fu, "APP_LOADED_QUERY");
_Static_assert(QSEECOM_IOCTL_CREATE_KEY_REQ == 0xc0249711u, "CREATE_KEY");
_Static_assert(QSEECOM_IOCTL_WIPE_KEY_REQ == 0xc0089712u, "WIPE_KEY");
_Static_assert(QSEECOM_IOCTL_SET_BUS_SCALING_REQ == 0xc0049717u, "SET_BUS_SCALING");
_Static_assert(QSEECOM_IOCTL_UPDATE_KEY_USER_INFO_REQ == 0xc0449718u, "UPDATE_KEY_USER_INFO");
_Static_assert(QSEECOM_IOCTL_GET_QSEE_VERSION_REQ == 0xc0049725u, "GET_QSEE_VERSION");

#if UINTPTR_MAX > 0xffffffffu
_Static_assert(sizeof(struct qseecom_handle_priv) == 0x30, "64-bit priv handle size");
_Static_assert(offsetof(struct qseecom_handle_priv, ion_sbuffer_len) == 0x0c, "64 sbuffer_len");
_Static_assert(offsetof(struct qseecom_handle_priv, fd) == 0x14, "64 fd");
_Static_assert(offsetof(struct qseecom_handle_priv, reserved_fd) == 0x18, "64 reserved_fd");
_Static_assert(offsetof(struct qseecom_handle_priv, ifd_data_fd) == 0x1c, "64 ifd_data_fd");
_Static_assert(offsetof(struct qseecom_handle_priv, qseos_version) == 0x20, "64 qseos_ver");
_Static_assert(offsetof(struct qseecom_handle_priv, reserved_handle) == 0x24, "64 reserved_handle");
_Static_assert(offsetof(struct qseecom_handle_priv, app_arch) == 0x28, "64 app_arch");
_Static_assert(QSEECOM_IOCTL_REGISTER_LISTENER_REQ == 0xc0189701u, "64 REGISTER_LISTENER");
_Static_assert(QSEECOM_IOCTL_SEND_CMD_REQ == 0xc0209703u, "64 SEND_CMD");
_Static_assert(QSEECOM_IOCTL_SEND_MODFD_CMD_REQ == 0xc0409704u, "64 SEND_MODFD_CMD");
_Static_assert(QSEECOM_IOCTL_SET_MEM_PARAM_REQ == 0xc0189708u, "64 SET_MEM_PARAM");
_Static_assert(QSEECOM_IOCTL_SEND_CMD_SERVICE_REQ == 0xc0289710u, "64 SEND_CMD_SERVICE");
_Static_assert(QSEECOM_IOCTL_SEND_MODFD_RESP == 0xc0309715u, "64 SEND_MODFD_RESP");
_Static_assert(QSEECOM_IOCTL_SEND_MODFD_CMD_64_REQ == 0xc0409723u, "64 SEND_MODFD_CMD_64");
_Static_assert(QSEECOM_IOCTL_SEND_MODFD_RESP_64 == 0xc0309724u, "64 SEND_MODFD_RESP_64");
#else
_Static_assert(sizeof(struct qseecom_handle_priv) == 0x28, "32-bit priv handle size");
_Static_assert(offsetof(struct qseecom_handle_priv, ion_sbuffer_len) == 0x08, "32 sbuffer_len");
_Static_assert(offsetof(struct qseecom_handle_priv, fd) == 0x10, "32 fd");
_Static_assert(offsetof(struct qseecom_handle_priv, reserved_fd) == 0x14, "32 reserved_fd");
_Static_assert(offsetof(struct qseecom_handle_priv, ifd_data_fd) == 0x18, "32 ifd_data_fd");
_Static_assert(offsetof(struct qseecom_handle_priv, qseos_version) == 0x1c, "32 qseos_ver");
_Static_assert(offsetof(struct qseecom_handle_priv, reserved_handle) == 0x20, "32 reserved_handle");
_Static_assert(offsetof(struct qseecom_handle_priv, app_arch) == 0x24, "32 app_arch");
_Static_assert(QSEECOM_IOCTL_REGISTER_LISTENER_REQ == 0xc0109701u, "32 REGISTER_LISTENER");
_Static_assert(QSEECOM_IOCTL_SEND_CMD_REQ == 0xc0109703u, "32 SEND_CMD");
_Static_assert(QSEECOM_IOCTL_SEND_MODFD_CMD_REQ == 0xc0309704u, "32 SEND_MODFD_CMD");
_Static_assert(QSEECOM_IOCTL_SET_MEM_PARAM_REQ == 0xc00c9708u, "32 SET_MEM_PARAM");
_Static_assert(QSEECOM_IOCTL_SEND_CMD_SERVICE_REQ == 0xc0149710u, "32 SEND_CMD_SERVICE");
_Static_assert(QSEECOM_IOCTL_SEND_MODFD_RESP == 0xc0289715u, "32 SEND_MODFD_RESP");
_Static_assert(QSEECOM_IOCTL_SEND_MODFD_CMD_64_REQ == 0xc0309723u, "32 SEND_MODFD_CMD_64");
_Static_assert(QSEECOM_IOCTL_SEND_MODFD_RESP_64 == 0xc0289724u, "32 SEND_MODFD_RESP_64");
#endif

static inline size_t qseecom_cma_align(uint32_t size) {
    return ((size_t)size + (size_t)QSEECOM_CMA_ALIGN_MASK) & ~(size_t)QSEECOM_CMA_ALIGN_MASK;
}

static inline uint32_t qseecom_align_v14(uint32_t len, uint32_t qseos_version) {
    if ((len & QSEECOM_ALIGN_MASK) != 0u && qseos_version == QSEOS_VERSION_1_4) {
        return (len + QSEECOM_ALIGN_SIZE) & ~QSEECOM_ALIGN_MASK;
    }
    return len;
}

static inline bool qseecom_ptr_in_sbuffer(const struct qseecom_handle_priv *priv, const void *ptr) {
    uintptr_t base = (uintptr_t)priv->ion_sbuffer;
    uintptr_t p = (uintptr_t)ptr;
    return p >= base && (p - base) < (uintptr_t)priv->ion_sbuffer_len;
}

/* Host/Bionic portable bounded string copy matching strlcpy semantics. */
void qseecom_copy_app_name(char dst[QSEECOM_MAX_APP_NAME_SIZE], const char *src);

/* Internal DMA-BUF CMA heap + split-ELF image helpers (qseecom_dmabuf.c). */
int qseecom_dmabuf_alloc(struct qseecom_handle_priv *priv, uint32_t size);
int qseecom_dmabuf_free(struct qseecom_handle_priv *priv, uint32_t size);
void qseecom_dmabuf_sync(const struct qseecom_handle_priv *priv, uint64_t flags);
int qseecom_load_image(const char *path,
                       const char *fname,
                       struct qseecom_handle_priv *priv,
                       struct qseecom_load_img_req *load_req,
                       int is_external_elf);

/*
 * Optional syscall hook macros for host unit testing (default straight to libc).
 */
#ifdef QSEECOM_HOST_TEST
#include <sys/types.h>
int qseecom_test_open(const char *pathname, int flags);
int qseecom_test_close(int fd);
int qseecom_test_ioctl(int fd, unsigned long request, ...);
void *qseecom_test_mmap(void *addr, size_t length, int prot, int flags, int fd, off_t offset);
int qseecom_test_munmap(void *addr, size_t length);
#define SYS_OPEN(p, f) qseecom_test_open((p), (f))
#define SYS_CLOSE(fd) qseecom_test_close((fd))
#define SYS_IOCTL(...) qseecom_test_ioctl(__VA_ARGS__)
#define SYS_MMAP(a, l, p, fl, fd, o) qseecom_test_mmap((a), (l), (p), (fl), (fd), (o))
#define SYS_MUNMAP(a, l) qseecom_test_munmap((a), (l))
#else
#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>
#define SYS_OPEN(p, f) open((p), (f))
#define SYS_CLOSE(fd) close((fd))
#define SYS_IOCTL(...) ioctl(__VA_ARGS__)
#define SYS_MMAP(a, l, p, fl, fd, o) mmap((a), (l), (p), (fl), (fd), (o))
#define SYS_MUNMAP(a, l) munmap((a), (l))
#endif

#endif /* QSEECOM_INTERNAL_H_ */
