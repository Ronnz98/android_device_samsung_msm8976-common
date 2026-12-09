/*
 * Reconstructed Qualcomm libQSEEComAPI.so exported C API (30 functions).
 *
 * Implements the userspace /dev/qseecom and /dev/dma_heap/default_cma_region
 * IPC client library for MSM8952 / MSM8976 (compatible with both 32-bit ARM
 * compat_ioctl and 64-bit AArch64 unlocked_ioctl in kernel
 * drivers/misc/qseecom_msm8976.c), with explicit DMA_BUF_IOCTL_SYNC cache
 * maintenance and zero /dev/ion dependency.
 */

#include "qseecom_internal.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

static struct qseecom_handle_priv *alloc_priv_handle(void) {
    struct qseecom_handle_priv *priv =
        (struct qseecom_handle_priv *)malloc(sizeof(struct qseecom_handle_priv));
    if (priv == NULL) {
        return NULL;
    }
    memset(priv, 0, sizeof(*priv));
    priv->fd = -1;
    priv->reserved_fd = -1;
    priv->ifd_data_fd = -1;
    return priv;
}

static bool valid_key_usage(int usage) {
    return (unsigned int)(usage - 1) < 4u;
}

/* Reconstructed from QSEECom_app_load_query @ 0x10196c. */
QSEECOM_EXPORT int QSEECom_app_load_query(struct QSEECom_handle *handle, const char *app_name) {
    struct qseecom_handle_priv *priv = (struct qseecom_handle_priv *)handle;
    struct qseecom_qseos_app_load_query query;
    int ret;

    if (priv == NULL) {
        LOGE("Error::Handle is NULL!!.\n");
        return QSEECOM_APP_QUERY_FAILED;
    }
#ifndef QTI_PRESERVE_ORIG_BUGS
    if (app_name == NULL) {
        LOGE("Error::Handle is NULL!!.\n");
        return QSEECOM_APP_QUERY_FAILED;
    }
#endif

    memset(&query, 0, sizeof(query));
    qseecom_copy_app_name(query.app_name, app_name);

    ret = SYS_IOCTL(priv->fd, QSEECOM_IOCTL_APP_LOADED_QUERY_REQ, &query);
    if (ret == 0) {
        LOGD("App is not loaded in QSEE");
        return QSEECOM_APP_NOT_LOADED;
    }

    if (errno == EEXIST) {
        priv->id = (uint32_t)query.app_id;
        priv->app_arch = query.app_arch;
        LOGD("App is already loaded QSEE and app id = %d", query.app_id);
        return QSEECOM_APP_ALREADY_LOADED;
    }

    LOGE("Error::ioctl call query if app is loaded failed with ret = %d, errno = %d\n", ret, errno);
    return QSEECOM_APP_QUERY_FAILED;
}

static int load_image_v2(struct qseecom_handle_priv *priv,
                         const char *fname,
                         const void *trustlet,
                         uint32_t tlen,
                         struct qseecom_load_img_req *load_req) {
    uint8_t arch;
    int ret;

    if (fname == NULL || trustlet == NULL) {
        LOGE("trustlet or fname is NULL");
        return -1;
    }
    if (tlen == 0u) {
        LOGE("tlen is 0");
        return -1;
    }
    if (tlen < 5u) {
        LOGE("Error:: Invalid tz app architecture %d", 0);
        return -1;
    }

    arch = ((const uint8_t *)trustlet)[4];
    if (arch != QSEECOM_ELFCLASS32 && arch != QSEECOM_ELFCLASS64) {
        LOGE("Error:: Invalid tz app architecture %d", (int)arch);
        return -1;
    }

    if (qseecom_dmabuf_alloc(priv, tlen) != 0) {
        LOGE("Error::DMA-BUF memalloc failed");
        return -ENOMEM;
    }

    memcpy(priv->ion_sbuffer, trustlet, tlen);
    qseecom_dmabuf_sync(priv, DMA_BUF_SYNC_END | DMA_BUF_SYNC_WRITE);
    memset(load_req, 0, sizeof(*load_req));
    load_req->mdt_len = 0u;
    load_req->img_len = tlen;
    load_req->ifd_data_fd = priv->ifd_data_fd;
    load_req->app_arch = (uint32_t)arch;
    priv->app_arch = (uint32_t)arch;
    qseecom_copy_app_name(load_req->img_name, fname);

    ret = SYS_IOCTL(priv->fd, QSEECOM_IOCTL_LOAD_APP_REQ, load_req);
    if (ret == 0) {
        priv->id = (uint32_t)load_req->app_id;
        LOGD("Loaded image: APP id = %d\n", load_req->app_id);
    } else {
        LOGE("Error:: Load image %s with tlen = %d request failed ret = %d, errno = %d",
             fname,
             tlen,
             ret,
             errno);
        ret = -1;
    }

    if (qseecom_dmabuf_free(priv, tlen) != 0) {
        ret = -1;
    }
    return ret;
}

/* Reconstructed from __QSEECom_get_handle @ 0x1013c0. */
QSEECOM_EXPORT int __QSEECom_get_handle(struct QSEECom_handle **clnt_handle,
                                        int is_app,
                                        const char *path,
                                        const char *fname,
                                        const void *trustlet,
                                        uint32_t tlen,
                                        uint32_t sb_length,
                                        int version) {
    struct qseecom_handle_priv *priv = NULL;
    struct qseecom_qseos_version_req ver_req;
    struct qseecom_set_sb_mem_param_req mem_req;
    struct qseecom_load_img_req load_req;
    uint32_t alloc_len;
    int ret;

    LOGD("QSEECom_get_handle sb_length = 0x%x\n", sb_length);

#ifndef QTI_PRESERVE_ORIG_BUGS
    if (clnt_handle == NULL) {
        LOGE("Error::Handle is NULL!!.\n");
        return -1;
    }
#endif
    if (*clnt_handle != NULL) {
        LOGE("Error::Client handle is not null!!!\n");
        return -1;
    }

    priv = alloc_priv_handle();
    if (priv == NULL) {
        LOGE("Error::malloc failed. Could not allocate memory\n");
        return -1;
    }

    priv->fd = SYS_OPEN(QSEECOM_DEVICE_PATH, O_RDWR);
    if (priv->fd < 0) {
        LOGE("Error::Failed to open /dev/qseecom device\n");
        ret = -1;
        goto err_free;
    }

    memset(&ver_req, 0, sizeof(ver_req));
    ret = SYS_IOCTL(priv->fd, QSEECOM_IOCTL_GET_QSEOS_VERSION_REQ, &ver_req);
    if (ret != 0) {
        LOGE("Error::QSEOS version info. ret value = %d", ret);
        goto err_close_fd;
    }

    if (ver_req.qseos_version >= QSEOS_VERSION_1_4) {
#ifndef QTI_PRESERVE_ORIG_BUGS
        if (sb_length > UINT32_MAX - QSEECOM_SB_EXTRA_V14) {
            LOGE("Error::ION mem alloc failed with ret = %d", -1);
            ret = -1;
            goto err_close_fd;
        }
#endif
        alloc_len = sb_length + QSEECOM_SB_EXTRA_V14;
    } else {
        alloc_len = sb_length;
    }

    priv->qseos_version = ver_req.qseos_version;
    priv->ion_sbuffer_len = alloc_len;

    if (is_app != 0) {
        priv->id = 0u;
        if (ver_req.qseos_version >= QSEOS_VERSION_1_4) {
            int qret = QSEECom_app_load_query((struct QSEECom_handle *)priv, fname);
            if (qret == QSEECOM_APP_QUERY_FAILED) {
                ret = QSEECOM_APP_QUERY_FAILED;
                goto err_close_fd;
            }
            if (qret == QSEECOM_APP_NOT_LOADED) {
                if (version == 1) {
                    ret = qseecom_load_image(path, fname, priv, &load_req, 0);
                } else if (version == 2) {
                    ret = load_image_v2(priv, fname, trustlet, tlen, &load_req);
                } else {
                    LOGE("Error::invalid start_app version %d", version);
                    ret = -1;
                }
                if (ret != 0) {
                    LOGE("Error::Loading image failed with ret = %d", ret);
                    goto err_close_fd;
                }
            }
        }
    }

    ret = qseecom_dmabuf_alloc(priv, alloc_len);
    if (ret != 0) {
        LOGE("Error::DMA-BUF mem alloc failed with ret = %d", ret);
        goto err_close_fd;
    }

    memset(priv->ion_sbuffer, 0, alloc_len);
    qseecom_dmabuf_sync(priv, DMA_BUF_SYNC_END | DMA_BUF_SYNC_WRITE);
    memset(&mem_req, 0, sizeof(mem_req));
    mem_req.ifd_data_fd = priv->ifd_data_fd;
    mem_req.virt_sb_base = priv->ion_sbuffer;
    mem_req.sb_len = alloc_len;

    ret = SYS_IOCTL(priv->fd, QSEECOM_IOCTL_SET_MEM_PARAM_REQ, &mem_req);
    if (ret == 0) {
        qseecom_dmabuf_sync(priv, DMA_BUF_SYNC_START | DMA_BUF_SYNC_RW);
        *clnt_handle = (struct QSEECom_handle *)priv;
        return 0;
    }

    LOGE("Error::QSEECOM_IOCTL_SET_MEM_PARAM_REQ failed with ret = %d, errno = %d\n", ret, errno);
    if (qseecom_dmabuf_free(priv, priv->ion_sbuffer_len) != 0) {
        ret = -1;
    }
    *clnt_handle = NULL;

err_close_fd:
    if (priv->fd >= 0) {
        SYS_CLOSE(priv->fd);
    }
err_free:
    free(priv);
    return ret;
}

/* Reconstructed from QSEECom_start_app @ 0x1023cc. */
QSEECOM_EXPORT int QSEECom_start_app(struct QSEECom_handle **clnt_handle,
                                     const char *path,
                                     const char *fname,
                                     uint32_t sb_size) {
    return __QSEECom_get_handle(clnt_handle, 1, path, fname, NULL, 0u, sb_size, 1);
}

/* Reconstructed from QSEECom_start_app_V2 @ 0x1023f8. */
QSEECOM_EXPORT int QSEECom_start_app_V2(struct QSEECom_handle **clnt_handle,
                                        const char *fname,
                                        const void *trustlet,
                                        uint32_t tlen,
                                        uint32_t sb_size) {
    return __QSEECom_get_handle(clnt_handle, 1, NULL, fname, trustlet, tlen, sb_size, 2);
}

/* Reconstructed from __QSEECom_dealloc_memory @ 0x102428. */
QSEECOM_EXPORT int __QSEECom_dealloc_memory(struct QSEECom_handle **handle, int cmd) {
    struct qseecom_handle_priv *priv;
    int ret;

    LOGD("QSEECom_dealloc_memory \n");
    if (handle == NULL) {
        LOGE("Error::Cannot de-alloc memory. handle is NULL!!.");
        return -1;
    }

    priv = (struct qseecom_handle_priv *)*handle;
    if (priv == NULL) {
        LOGE("Error::Cannot de-alloc memory. priv handle is NULL!!.");
        return -1;
    }

    if (priv->qseos_version < QSEOS_VERSION_1_4) {
        LOGE("ERROR: UNLOAD_APP: Invalid qsee version =%d\n", priv->qseos_version);
        return -1;
    }

    if ((unsigned int)cmd == QSEECOM_IOCTL_UNLOAD_APP_REQ) {
        LOGD("QSEECom_shutdown_app, app_id = %d\n", priv->id);
        SYS_IOCTL(priv->fd, QSEECOM_IOCTL_UNLOAD_APP_REQ);
    }

    ret = qseecom_dmabuf_free(priv, priv->ion_sbuffer_len);
    if (priv->fd >= 0) {
        SYS_CLOSE(priv->fd);
    }
    free(*handle);
    *handle = NULL;
    return ret;
}

/* Reconstructed from QSEECom_shutdown_app @ 0x1025d8. */
QSEECOM_EXPORT int QSEECom_shutdown_app(struct QSEECom_handle **handle) {
    return __QSEECom_dealloc_memory(handle, (int)QSEECOM_IOCTL_UNLOAD_APP_REQ);
}

/* Reconstructed from QSEECom_load_external_elf @ 0x1025e0. */
QSEECOM_EXPORT int QSEECom_load_external_elf(struct QSEECom_handle **clnt_handle,
                                             const char *path,
                                             const char *fname) {
    struct qseecom_handle_priv *priv;
    struct qseecom_qseos_version_req ver_req;
    struct qseecom_load_img_req load_req;
    int ret;

    LOGD("QSEECom_load_external_elf\n");
#ifndef QTI_PRESERVE_ORIG_BUGS
    if (clnt_handle == NULL) {
        LOGE("Error::Handle is NULL!!.\n");
        return -1;
    }
#endif
    if (*clnt_handle != NULL) {
        LOGE("Error::Client handle is not null!!!\n");
        return -1;
    }

    priv = alloc_priv_handle();
    if (priv == NULL) {
        LOGE("Error::malloc failed. Could not allocate memory\n");
        return -1;
    }

    priv->fd = SYS_OPEN(QSEECOM_DEVICE_PATH, O_RDWR);
    if (priv->fd < 0) {
        LOGE("Error::Failed to open /dev/qseecom device\n");
        free(priv);
        return -1;
    }

    memset(&ver_req, 0, sizeof(ver_req));
    ret = SYS_IOCTL(priv->fd, QSEECOM_IOCTL_GET_QSEOS_VERSION_REQ, &ver_req);
    if (ret != 0) {
        LOGE("Error::QSEOS version info. ret value = %d", ret);
        goto err_close;
    }

    priv->ion_sbuffer_len = 0u;
    priv->id = 0u;
    priv->qseos_version = ver_req.qseos_version;

    ret = qseecom_load_image(path, fname, priv, &load_req, 1);
    if (ret == 0) {
        *clnt_handle = (struct QSEECom_handle *)priv;
        return 0;
    }

    LOGE("Error::Loading image failed with ret = %d", ret);

err_close:
    if (priv->fd >= 0) {
        SYS_CLOSE(priv->fd);
    }
    free(priv);
    return ret;
}

/* Reconstructed from QSEECom_unload_external_elf @ 0x102770. */
QSEECOM_EXPORT int QSEECom_unload_external_elf(struct QSEECom_handle **handle) {
    struct qseecom_handle_priv *priv;
    int ret;

    LOGD("QSEECom_unload_external_elf \n");
    if (handle == NULL) {
        LOGE("Error::Cannot unload external elf. handle is NULL!!.");
        return -1;
    }

    priv = (struct qseecom_handle_priv *)*handle;
    if (priv == NULL) {
        LOGE("Error::Cannot unload external elf. priv handle is NULL!!.");
        return -1;
    }

    LOGD("QSEECom_unload_external_elf\n");
    ret = SYS_IOCTL(priv->fd, QSEECOM_IOCTL_UNLOAD_EXTERNAL_ELF_REQ);
    if (ret != 0) {
        LOGE("Error::unload external elf req. ioctl failed with ret = %d, errno = %d\n",
             ret,
             errno);
    }

    if (priv->ifd_data_fd >= 0) {
        SYS_CLOSE(priv->ifd_data_fd);
    }
    if (priv->fd >= 0) {
        SYS_CLOSE(priv->fd);
    }
    free(*handle);
    *handle = NULL;
    return ret;
}

static void listener_release_buf(struct qseecom_handle_priv *priv) {
    (void)qseecom_dmabuf_free(priv, priv->ion_sbuffer_len);
}

/* Reconstructed from QSEECom_register_listener @ 0x102868. */
QSEECOM_EXPORT int QSEECom_register_listener(struct QSEECom_handle **handle,
                                             uint32_t lstnr_id,
                                             uint32_t sb_length) {
    struct qseecom_handle_priv *priv;
    struct qseecom_qseos_version_req qseos_req;
    struct qseecom_qsee_version_req qsee_req;
    struct qseecom_register_listener_req reg_req;
    int ret;

    LOGD("QSEECom_register_listener %d sb_length = 0x%x\n", lstnr_id, sb_length);
#ifndef QTI_PRESERVE_ORIG_BUGS
    if (handle == NULL) {
        LOGE("Error::Handle is NULL!!.\n");
        return -1;
    }
#endif
    if (*handle != NULL) {
        LOGE("Error::Listener Handle is not null!!!\n");
        return -1;
    }

    priv = alloc_priv_handle();
    if (priv == NULL) {
        LOGE("Error::malloc failed. Could not allocate memory\n");
        return -1;
    }

    priv->fd = SYS_OPEN(QSEECOM_DEVICE_PATH, O_RDWR);
    if (priv->fd < 0) {
        LOGE("Error::opening QSEECom device\n");
        free(priv);
        return -1;
    }

    memset(&qseos_req, 0, sizeof(qseos_req));
    ret = SYS_IOCTL(priv->fd, QSEECOM_IOCTL_GET_QSEOS_VERSION_REQ, &qseos_req);
    if (ret != 0) {
        LOGE("Error::QSEOS version info. ret = %d, errno = %d\n", ret, errno);
        ret = -1;
        goto err_close;
    }
    priv->qseos_version = qseos_req.qseos_version;

    memset(&qsee_req, 0, sizeof(qsee_req));
    ret = SYS_IOCTL(priv->fd, QSEECOM_IOCTL_GET_QSEE_VERSION_REQ, &qsee_req);
    if (ret != 0) {
        LOGE("Error::QSEE version info. ret = %d, errno = %d\n", ret, errno);
        goto err_close;
    }
    priv->qsee_version = qsee_req.qsee_version;

    ret = qseecom_dmabuf_alloc(priv, sb_length);
    if (ret != 0) {
        LOGE("Error::DMA-BUF memalloc failed lstnr ID %d and ret value = %d\n", lstnr_id, ret);
        goto err_close;
    }

    priv->ion_sbuffer_len = sb_length;
    priv->id = lstnr_id;
    memset(priv->ion_sbuffer, 0, sb_length);
    qseecom_dmabuf_sync(priv, DMA_BUF_SYNC_END | DMA_BUF_SYNC_WRITE);

    memset(&reg_req, 0, sizeof(reg_req));
    reg_req.listener_id = lstnr_id;
    reg_req.ifd_data_fd = priv->ifd_data_fd;
    reg_req.virt_sb_base = priv->ion_sbuffer;
    reg_req.sb_size = sb_length;

    *handle = (struct QSEECom_handle *)priv;
    errno = 0;
    ret = SYS_IOCTL(priv->fd, QSEECOM_IOCTL_REGISTER_LISTENER_REQ, &reg_req);
    if (ret == 0) {
        if (errno == EBUSY) {
            LOGE("Warning::lstnr ID %d already registered", lstnr_id);
            listener_release_buf(priv);
            *handle = NULL;
            ret = QSEECOM_LISTENER_ALREADY_REGISTERED;
            goto err_close;
        }
        return 0;
    }

    LOGE("Error::Register listener ioctl failed for lstnr ID %d & ret=%d\n", lstnr_id, ret);
    listener_release_buf(priv);
    *handle = NULL;
    ret = -1;

err_close:
    if (priv->fd >= 0) {
        SYS_CLOSE(priv->fd);
    }
    free(priv);
    return ret;
}

/* Reconstructed from QSEECom_unregister_listener @ 0x102b94. */
QSEECOM_EXPORT int QSEECom_unregister_listener(struct QSEECom_handle *handle) {
    struct qseecom_handle_priv *priv = (struct qseecom_handle_priv *)handle;
    int ret;

    if (priv == NULL) {
        LOGE("Error::Cannot Unregister. Handle is NULL!!.");
        return -1;
    }
    if (priv->fd <= 0) {
        LOGE("Error::qseecom file descriptor is 0\n");
        return -1;
    }

    LOGD("QSEECom_unregister_listener %d \n", priv->id);
    ret = SYS_IOCTL(priv->fd, QSEECOM_IOCTL_UNREGISTER_LISTENER_REQ);
    if (ret != 0) {
        LOGE("Error::Unregister listener ioctl failed. with ret = %d, errno = %d\n", ret, errno);
        return ret;
    }

    ret = qseecom_dmabuf_free(priv, priv->ion_sbuffer_len);
    SYS_CLOSE(priv->fd);
    free(priv);
    return ret;
}

/* Reconstructed from __QSEECom_validate_send_cmd_inputs @ 0x102d14. */
QSEECOM_EXPORT int __QSEECom_validate_send_cmd_inputs(struct QSEECom_handle *handle,
                                                      void *send_buf,
                                                      uint32_t sbuf_len,
                                                      void *resp_buf,
                                                      uint32_t rbuf_len) {
    struct qseecom_handle_priv *priv = (struct qseecom_handle_priv *)handle;

    if (priv == NULL) {
        LOGE("Error::Handle is NULL!!.\n");
        return -1;
    }
    if (send_buf == NULL || resp_buf == NULL || sbuf_len == 0u || rbuf_len == 0u ||
        sbuf_len > priv->ion_sbuffer_len || rbuf_len > priv->ion_sbuffer_len) {
        LOGE("Error::Invalid input parameters: send_buf = 0x%p,sbuf_len = %d,resp_buf = "
             "0x%p,rbuf_len = %d",
             send_buf,
             sbuf_len,
             resp_buf,
             rbuf_len);
        return -1;
    }
    return 0;
}

/* Reconstructed from QSEECom_send_cmd @ 0x102da8. */
QSEECOM_EXPORT int QSEECom_send_cmd(struct QSEECom_handle *handle,
                                    void *send_buf,
                                    uint32_t sbuf_len,
                                    void *resp_buf,
                                    uint32_t rbuf_len) {
    struct qseecom_handle_priv *priv = (struct qseecom_handle_priv *)handle;
    struct qseecom_send_cmd_req req;
    bool resp_external;
    int ret;

    memset(&req, 0, sizeof(req));
    if (__QSEECom_validate_send_cmd_inputs(handle, send_buf, sbuf_len, resp_buf, rbuf_len) != 0) {
        return -1;
    }

    req.cmd_req_buf = priv->ion_sbuffer;
    req.cmd_req_len = sbuf_len;
    req.resp_len = rbuf_len;

    if (qseecom_ptr_in_sbuffer(priv, send_buf)) {
        req.cmd_req_buf = send_buf;
    } else {
        uint32_t aligned = qseecom_align_v14(sbuf_len, priv->qseos_version);
#ifndef QTI_PRESERVE_ORIG_BUGS
        if (aligned < sbuf_len || aligned > priv->ion_sbuffer_len) {
            LOGE("Error::Invalid input parameters: send_buf = 0x%p,sbuf_len = %d,resp_buf = "
                 "0x%p,rbuf_len = %d",
                 send_buf,
                 sbuf_len,
                 resp_buf,
                 rbuf_len);
            return -1;
        }
#endif
        memcpy(priv->ion_sbuffer, send_buf, sbuf_len);
        req.cmd_req_len = aligned;
    }

    resp_external = !qseecom_ptr_in_sbuffer(priv, resp_buf);
    if (!resp_external) {
        req.resp_buf = resp_buf;
    } else {
        uint32_t aligned_resp = qseecom_align_v14(rbuf_len, priv->qseos_version);
#ifndef QTI_PRESERVE_ORIG_BUGS
        uint32_t avail = priv->ion_sbuffer_len - req.cmd_req_len;
        if (aligned_resp < rbuf_len || aligned_resp > avail) {
            LOGE("Error::rbuf_len = %d >  available space= 0x%x\n", rbuf_len, avail);
            return -1;
        }
#endif
        req.resp_len = aligned_resp;
        req.resp_buf = priv->ion_sbuffer + req.cmd_req_len;
    }

    qseecom_dmabuf_sync(priv, DMA_BUF_SYNC_END | DMA_BUF_SYNC_RW);
    ret = SYS_IOCTL(priv->fd, QSEECOM_IOCTL_SEND_CMD_REQ, &req);
    qseecom_dmabuf_sync(priv, DMA_BUF_SYNC_START | DMA_BUF_SYNC_RW);
    if (ret != 0) {
        LOGE("Error::send command ioctl failed. ret = %d, errno = %d\n", ret, errno);
        return ret;
    }

    if (resp_external) {
        uint32_t avail = priv->ion_sbuffer_len - req.cmd_req_len;
        if (rbuf_len > avail) {
            LOGE("Error::rbuf_len = %d >  available space= 0x%x\n", rbuf_len, avail);
            return -1;
        }
        memcpy(resp_buf, req.resp_buf, rbuf_len);
        memset(priv->ion_sbuffer, 0, priv->ion_sbuffer_len);
    }

    return 0;
}

/* Reconstructed from __QSEECom_send_modified_cmd @ 0x102fec. */
QSEECOM_EXPORT int __QSEECom_send_modified_cmd(struct QSEECom_handle *handle,
                                               void *send_buf,
                                               uint32_t sbuf_len,
                                               void *resp_buf,
                                               uint32_t rbuf_len,
                                               struct QSEECom_ion_fd_info *ifd_data,
                                               bool is_64bit) {
    struct qseecom_handle_priv *priv = (struct qseecom_handle_priv *)handle;
    struct qseecom_send_modfd_cmd_req req;
    bool resp_external;
    int ret;

    if (__QSEECom_validate_send_cmd_inputs(handle, send_buf, sbuf_len, resp_buf, rbuf_len) != 0) {
        return -1;
    }
    if (ifd_data == NULL) {
        LOGE("ion fd is NULL!!.\n");
        return -1;
    }

    memset(&req, 0, sizeof(req));
    req.cmd_req_buf = priv->ion_sbuffer;
    req.cmd_req_len = sbuf_len;
    req.resp_len = rbuf_len;

    if (qseecom_ptr_in_sbuffer(priv, send_buf)) {
        req.cmd_req_buf = send_buf;
    } else {
        uint32_t aligned = qseecom_align_v14(sbuf_len, priv->qseos_version);
#ifndef QTI_PRESERVE_ORIG_BUGS
        if (aligned < sbuf_len || aligned > priv->ion_sbuffer_len) {
            LOGE("Error::Invalid input parameters: send_buf = 0x%p,sbuf_len = %d,resp_buf = "
                 "0x%p,rbuf_len = %d",
                 send_buf,
                 sbuf_len,
                 resp_buf,
                 rbuf_len);
            return -1;
        }
#endif
        memcpy(priv->ion_sbuffer, send_buf, sbuf_len);
        req.cmd_req_len = aligned;
    }

    resp_external = !qseecom_ptr_in_sbuffer(priv, resp_buf);
    if (!resp_external) {
        req.resp_buf = resp_buf;
    } else {
        uint32_t aligned_resp = qseecom_align_v14(rbuf_len, priv->qseos_version);
#ifndef QTI_PRESERVE_ORIG_BUGS
        uint32_t avail = priv->ion_sbuffer_len - req.cmd_req_len;
        if (aligned_resp < rbuf_len || aligned_resp > avail) {
            LOGE("Error::rbuf_len = %d >  available space= 0x%x\n", rbuf_len, avail);
            return -1;
        }
#endif
        req.resp_len = aligned_resp;
        req.resp_buf = priv->ion_sbuffer + req.cmd_req_len;
    }

    memcpy(req.ifd_data, ifd_data->data, sizeof(req.ifd_data));

    qseecom_dmabuf_sync(priv, DMA_BUF_SYNC_END | DMA_BUF_SYNC_RW);
    if (!is_64bit) {
        ret = SYS_IOCTL(priv->fd, QSEECOM_IOCTL_SEND_MODFD_CMD_REQ, &req);
        qseecom_dmabuf_sync(priv, DMA_BUF_SYNC_START | DMA_BUF_SYNC_RW);
        if (ret != 0) {
            LOGE("Error::send modified command ioctl failed wtih ret = %d, errno = %d\n",
                 ret,
                 errno);
            return ret;
        }
    } else {
        ret = SYS_IOCTL(priv->fd, QSEECOM_IOCTL_SEND_MODFD_CMD_64_REQ, &req);
        qseecom_dmabuf_sync(priv, DMA_BUF_SYNC_START | DMA_BUF_SYNC_RW);
        if (ret != 0) {
            LOGE("Error::send_modified_command_64 ioctl failed wtih ret = %d, errno = %d\n",
                 ret,
                 errno);
            return ret;
        }
    }

    if (resp_external) {
        uint32_t avail = priv->ion_sbuffer_len - req.cmd_req_len;
        if (rbuf_len > avail) {
            LOGE("Error::rbuf_len = %d >  available space= 0x%x\n", rbuf_len, avail);
            return -1;
        }
        memcpy(resp_buf, req.resp_buf, rbuf_len);
        memset(priv->ion_sbuffer, 0, priv->ion_sbuffer_len);
    }

    return 0;
}

/* Reconstructed from QSEECom_send_modified_cmd @ 0x1032a0. */
QSEECOM_EXPORT int QSEECom_send_modified_cmd(struct QSEECom_handle *handle,
                                             void *send_buf,
                                             uint32_t sbuf_len,
                                             void *resp_buf,
                                             uint32_t rbuf_len,
                                             struct QSEECom_ion_fd_info *ifd_data) {
    return __QSEECom_send_modified_cmd(
        handle, send_buf, sbuf_len, resp_buf, rbuf_len, ifd_data, false);
}

/* Reconstructed from QSEECom_send_modified_cmd_64 @ 0x1032a8. */
QSEECOM_EXPORT int QSEECom_send_modified_cmd_64(struct QSEECom_handle *handle,
                                                void *send_buf,
                                                uint32_t sbuf_len,
                                                void *resp_buf,
                                                uint32_t rbuf_len,
                                                struct QSEECom_ion_fd_info *ifd_data) {
    return __QSEECom_send_modified_cmd(
        handle, send_buf, sbuf_len, resp_buf, rbuf_len, ifd_data, true);
}

/* Reconstructed from QSEECom_receive_req @ 0x1032b0. */
QSEECOM_EXPORT int QSEECom_receive_req(struct QSEECom_handle *handle, void *rcv_buf, uint32_t len) {
    struct qseecom_handle_priv *priv = (struct qseecom_handle_priv *)handle;
    int ret;

    if (priv == NULL) {
        LOGE("Error::Handle is NULL!!.\n");
        return -1;
    }
    if (rcv_buf == NULL || len == 0u) {
        LOGE("Error::Invalid input parameters: rcv_buf = 0x%p,len = %d", rcv_buf, len);
        return -1;
    }

    ret = SYS_IOCTL(priv->fd, QSEECOM_IOCTL_RECEIVE_REQ);
    if (ret != 0) {
        int err = errno;
        if (err == QSEECOM_ERESTARTSYS) {
            LOGE("Error::receive req ioctl failed with ret = %d, errno = %d\n", ret, err);
            return err;
        }
        LOGE("Error::receive request ioctl failed with ret = %d, errno = %d\n", ret, err);
        return ret;
    }

    qseecom_dmabuf_sync(priv, DMA_BUF_SYNC_START | DMA_BUF_SYNC_RW);

    if (priv->qseos_version == QSEOS_VERSION_1_4 && !qseecom_ptr_in_sbuffer(priv, rcv_buf)) {
        if (len > priv->ion_sbuffer_len) {
            LOGE("Error: len = %d > share buf_len = %d\n", len, priv->ion_sbuffer_len);
            return -1;
        }
        memcpy(rcv_buf, priv->ion_sbuffer, len);
        memset(priv->ion_sbuffer, 0, priv->ion_sbuffer_len);
    }

    return 0;
}

/* Reconstructed from QSEECom_send_resp @ 0x103410. */
QSEECOM_EXPORT int QSEECom_send_resp(struct QSEECom_handle *handle, void *send_buf, uint32_t len) {
    struct qseecom_handle_priv *priv = (struct qseecom_handle_priv *)handle;
    int ret;

    if (priv == NULL) {
        LOGE("Error::Handle is NULL!!.\n");
        return -1;
    }
    if (send_buf == NULL || len == 0u || len > priv->ion_sbuffer_len) {
        LOGE("Error::Invalid input parameters: send_buf = 0x%p, len = %d", send_buf, len);
        return -1;
    }

    if (!qseecom_ptr_in_sbuffer(priv, send_buf)) {
        memcpy(priv->ion_sbuffer, send_buf, len);
    }

    if (priv->qseos_version == QSEOS_VERSION_1_3) {
        uint32_t zero = 0u;
        memcpy(priv->ion_sbuffer, &zero, sizeof(zero));
    }

    qseecom_dmabuf_sync(priv, DMA_BUF_SYNC_END | DMA_BUF_SYNC_RW);
    ret = SYS_IOCTL(priv->fd, QSEECOM_IOCTL_SEND_RESP_REQ);
    if (ret != 0) {
        LOGE("Error::send response request ioctl failed with ret = %d, errno = %d\n", ret, errno);
        return ret;
    }

    return 0;
}

/* Reconstructed from QSEECom_set_bandwidth @ 0x103510. */
QSEECOM_EXPORT int QSEECom_set_bandwidth(struct QSEECom_handle *handle, bool high) {
    struct qseecom_handle_priv *priv = (struct qseecom_handle_priv *)handle;
    unsigned long req_cmd;
    int ret;

    if (priv == NULL) {
        LOGE("Error::Handle is NULL!!.\n");
        return -1;
    }

    req_cmd = high ? QSEECOM_IOCTL_PERF_ENABLE_REQ : QSEECOM_IOCTL_PERF_DISABLE_REQ;
    ret = SYS_IOCTL(priv->fd, req_cmd);
    if (ret != 0) {
        LOGE("Error::ioctl call to enable/disable performance failed with ret = %d, errno = %d\n",
             ret,
             errno);
        return ret;
    }
    return 0;
}

/* Reconstructed from __QSEECom_issue_send_service_cmd @ 0x10359c. */
QSEECOM_EXPORT int __QSEECom_issue_send_service_cmd(struct QSEECom_handle *handle,
                                                    void *send_buf,
                                                    uint32_t sbuf_len,
                                                    void *resp_buf,
                                                    uint32_t rbuf_len,
                                                    uint32_t cmd_id) {
    struct qseecom_handle_priv *priv = (struct qseecom_handle_priv *)handle;
    struct qseecom_send_svc_cmd_req req;
    uint32_t aligned_req;
    uint32_t aligned_resp;
    int ret;

    memset(&req, 0, sizeof(req));
    req.cmd_id = cmd_id;
    req.cmd_req_len = sbuf_len;
    req.resp_len = rbuf_len;

    if (priv == NULL) {
        LOGE("priv handle is NULL!!.\n");
        return -1;
    }

    aligned_req = qseecom_align_v14(sbuf_len, priv->qseos_version);
    aligned_resp = qseecom_align_v14(rbuf_len, priv->qseos_version);

#ifndef QTI_PRESERVE_ORIG_BUGS
    if (send_buf == NULL || aligned_req < sbuf_len || aligned_req > priv->ion_sbuffer_len) {
        LOGE("Error: cmd_req_len = %d > ion share buf_len = %d\n",
             aligned_req,
             priv->ion_sbuffer_len);
        return -1;
    }
#endif

    req.cmd_req_buf = priv->ion_sbuffer;
    memcpy(req.cmd_req_buf, send_buf, sbuf_len);
    req.cmd_req_len = aligned_req;
    req.resp_len = aligned_resp;

    if (req.cmd_req_len > priv->ion_sbuffer_len) {
        LOGE("Error: cmd_req_len = %d > ion share buf_len = %d\n",
             req.cmd_req_len,
             priv->ion_sbuffer_len);
#ifdef QTI_PRESERVE_ORIG_BUGS
        return 0;
#else
        return -1;
#endif
    }

#ifndef QTI_PRESERVE_ORIG_BUGS
    if (aligned_resp < rbuf_len || req.resp_len > priv->ion_sbuffer_len - req.cmd_req_len) {
        LOGE("Error::req.resp_len = %d >  available space= %d\n",
             req.resp_len,
             priv->ion_sbuffer_len - req.cmd_req_len);
        return -1;
    }
#endif

    req.resp_buf = priv->ion_sbuffer + req.cmd_req_len;
    qseecom_dmabuf_sync(priv, DMA_BUF_SYNC_END | DMA_BUF_SYNC_RW);
    ret = SYS_IOCTL(priv->fd, QSEECOM_IOCTL_SEND_CMD_SERVICE_REQ, &req);
    qseecom_dmabuf_sync(priv, DMA_BUF_SYNC_START | DMA_BUF_SYNC_RW);

    if (resp_buf != NULL) {
        if (req.resp_len > UINT32_MAX - req.cmd_req_len ||
            req.cmd_req_len + req.resp_len > priv->ion_sbuffer_len) {
            LOGE("Error::req.resp_len = %d >  available space= %d\n",
                 req.resp_len,
                 priv->ion_sbuffer_len - req.cmd_req_len);
            return ret;
        }
        memcpy(resp_buf, req.resp_buf, rbuf_len);
    }

    if (ret != 0) {
        LOGE("Error::send service command ioctl failed. ret = %d, errno = %d\n", ret, errno);
        return ret;
    }

    return 0;
}

/* Reconstructed from QSEECom_send_service_cmd @ 0x10376c. */
QSEECOM_EXPORT int QSEECom_send_service_cmd(void *send_buf,
                                            uint32_t sbuf_len,
                                            void *resp_buf,
                                            uint32_t rbuf_len,
                                            uint32_t cmd_id) {
    struct QSEECom_handle *handle = NULL;
    uint32_t dummy_send = 0u;
    uint32_t dummy_resp = 0u;
    void *use_send = &dummy_send;
    void *use_resp = &dummy_resp;
    uint32_t use_slen = sizeof(dummy_send);
    uint32_t use_rlen = sizeof(dummy_resp);
    uint32_t sb_length = sizeof(dummy_send);
    int ret;

    switch (cmd_id) {
    /* No-payload commands: dummy 4-byte send & resp buffers. */
    case 0x10u:
    case 0x100u:
        break;

    /* Send-only commands: validate send_buf/sbuf_len, dummy 4-byte resp. */
    case 0x0fu:
    case 0x101u:
    case 0x102u:
    case 0x104u:
    case 0x106u:
    case 0x107u:
    case 0x108u:
        if (send_buf == NULL || sbuf_len == 0u) {
            LOGE("Error::Invalid input parameters: send_buf = 0x%p,sbuf_len = %d",
                 send_buf,
                 sbuf_len);
            return -1;
        }
        use_send = send_buf;
        use_slen = sbuf_len;
        sb_length = sbuf_len;
        break;

    /* Receive-only command: dummy 4-byte send, validate resp_buf/rbuf_len. */
    case 0x1bu:
        if (resp_buf == NULL || rbuf_len == 0u) {
            LOGE("Error::Invalid input parameters: resp_buf = 0x%p,rbuf_len = %d",
                 resp_buf,
                 rbuf_len);
            return -1;
        }
        use_resp = resp_buf;
        use_rlen = rbuf_len;
        sb_length = rbuf_len;
        break;

    /* Bidirectional commands: validate both send and resp buffers. */
    case 0x103u:
    case 0x105u:
    case 0x200u:
    case 0x201u:
    case 0x202u:
        if (send_buf == NULL || sbuf_len == 0u || resp_buf == NULL || rbuf_len == 0u) {
            LOGE("Error::Invalid input parameters: send_buf = 0x%p, resp_buf = 0x%p,sbuf_len = "
                 "%d, rbuf_len = %d",
                 send_buf,
                 resp_buf,
                 sbuf_len,
                 rbuf_len);
            return -1;
        }
#ifndef QTI_PRESERVE_ORIG_BUGS
        if (sbuf_len > UINT32_MAX - rbuf_len) {
            LOGE("Error::Invalid input parameters: send_buf = 0x%p, resp_buf = 0x%p,sbuf_len = "
                 "%d, rbuf_len = %d",
                 send_buf,
                 resp_buf,
                 sbuf_len,
                 rbuf_len);
            return -1;
        }
#endif
        use_send = send_buf;
        use_slen = sbuf_len;
        use_resp = resp_buf;
        use_rlen = rbuf_len;
        sb_length = sbuf_len + rbuf_len;
        break;

    default:
        LOGE("Error: Unsupported CMD_ID %d", cmd_id);
        return -1;
    }

    ret = __QSEECom_get_handle(&handle, 0, NULL, NULL, NULL, 0u, sb_length, 1);
    if (ret != 0) {
        LOGE("QSEECom_get_ion_handle failed, exiting\n");
        ret = -1;
    } else {
        ret = __QSEECom_issue_send_service_cmd(
            handle, use_send, use_slen, use_resp, use_rlen, cmd_id);
        if (ret == 0) {
            LOGD("QSEECom_Send_service_cmd passed\n");
        } else {
            LOGD("QSEECom_Send_service_cmd failed\n");
        }
        __QSEECom_dealloc_memory(&handle, 0);
    }

    if (handle != NULL) {
        struct qseecom_handle_priv *priv = (struct qseecom_handle_priv *)handle;
        if (priv->fd >= 0) {
            SYS_CLOSE(priv->fd);
        }
        free(priv);
    }

    return ret;
}

/* Reconstructed from QSEECom_create_key @ 0x103a0c. */
QSEECOM_EXPORT int QSEECom_create_key(int usage, const unsigned char *hash32) {
    struct qseecom_create_key_req req;
    int fd;
    int ret;

    if (!valid_key_usage(usage)) {
        LOGE("Error:: unsupported usage %d\n", usage);
        return QSEECOM_ERR_CREATE_KEY;
    }

    fd = SYS_OPEN(QSEECOM_DEVICE_PATH, O_RDWR);
    if (fd < 0) {
        LOGE("Error::Failed to open /dev/qseecom device\n");
        return QSEECOM_ERR_CREATE_KEY;
    }

    if (hash32 == NULL) {
        memset(req.hash32, 0, sizeof(req.hash32));
    } else {
        memcpy(req.hash32, hash32, sizeof(req.hash32));
    }
    req.usage = usage;

    ret = SYS_IOCTL(fd, QSEECOM_IOCTL_CREATE_KEY_REQ, &req);
    if (ret == 0) {
        /* Intentional literal typo "SUCESS" matching original binary @ 0x1050ea. */
        LOGE("SUCESS::ioctl call to create encryption key for usage %d success with ret = %d\n",
             usage,
             0);
        SYS_CLOSE(fd);
        return 0;
    }

    {
        int err = errno;
        LOGE("Error::ioctl call to create encryption key for usage %d failed with ret = %d, errno "
             "= %d\n",
             usage,
             ret,
             err);
        SYS_CLOSE(fd);
        return (err == ERANGE) ? QSEECOM_ERR_KEY_MAX_RETRY : QSEECOM_ERR_CREATE_KEY;
    }
}

/* Reconstructed from __QSEECom_wipe_clear_key @ 0x103b80. */
QSEECOM_EXPORT int __QSEECom_wipe_clear_key(int usage, int wipe_key_flag) {
    struct qseecom_wipe_key_req req;
    int fd;
    int ret;

    if (!valid_key_usage(usage)) {
        LOGE("Error:: unsupported usage %d\n", usage);
        return -1;
    }

    fd = SYS_OPEN(QSEECOM_DEVICE_PATH, O_RDWR);
    if (fd < 0) {
        LOGE("Error::Failed to open /dev/qseecom device\n");
        return -1;
    }

    req.usage = usage;
    req.wipe_key_flag = wipe_key_flag;
    ret = SYS_IOCTL(fd, QSEECOM_IOCTL_WIPE_KEY_REQ, &req);
    {
        int saved_errno = errno;
        SYS_CLOSE(fd);
        errno = saved_errno;
    }
    return ret;
}

/* Reconstructed from QSEECom_wipe_key @ 0x103c60. */
QSEECOM_EXPORT int QSEECom_wipe_key(int usage) {
    int ret = __QSEECom_wipe_clear_key(usage, 1);
    if (ret == 0) {
        LOGE("SUCCESS::ioctl call to wipe the encryption key for usage %d success with ret = %d\n",
             usage,
             0);
        return 0;
    }
    LOGE("Error::ioctl call to wipe the encryption key for usage %d failed with ret = %d, errno = "
         "%d\n",
         usage,
         ret,
         errno);
    return QSEECOM_ERR_WIPE_KEY;
}

/* Reconstructed from QSEECom_clear_key @ 0x103d90. */
QSEECOM_EXPORT int QSEECom_clear_key(int usage) {
    int ret = __QSEECom_wipe_clear_key(usage, 0);
    if (ret == 0) {
        LOGE("SUCCESS::ioctl call to wipe the encryption key for usage %d success with ret = %d\n",
             usage,
             0);
        return 0;
    }
    LOGE("Error::ioctl call to wipe the encryption key for usage %d failed with ret = %d, errno = "
         "%d\n",
         usage,
         ret,
         errno);
    return QSEECOM_ERR_CLEAR_KEY;
}

/* Reconstructed from QSEECom_update_key_user_info @ 0x103ebc. */
QSEECOM_EXPORT int QSEECom_update_key_user_info(int usage,
                                                const unsigned char *current_hash32,
                                                const unsigned char *new_hash32) {
    struct qseecom_update_key_userinfo_req req;
    int fd;
    int ret;

    if (!valid_key_usage(usage)) {
        LOGE("Error:: unsupported usage %d\n", usage);
        return QSEECOM_ERR_UPDATE_KEY;
    }

    fd = SYS_OPEN(QSEECOM_DEVICE_PATH, O_RDWR);
    if (fd < 0) {
        LOGE("Error::Failed to open /dev/qseecom device\n");
        return QSEECOM_ERR_UPDATE_KEY;
    }

    if (current_hash32 == NULL) {
        memset(req.current_hash32, 0, sizeof(req.current_hash32));
    } else {
        memcpy(req.current_hash32, current_hash32, sizeof(req.current_hash32));
    }
    if (new_hash32 == NULL) {
        memset(req.new_hash32, 0, sizeof(req.new_hash32));
    } else {
        memcpy(req.new_hash32, new_hash32, sizeof(req.new_hash32));
    }
    req.usage = usage;

    ret = SYS_IOCTL(fd, QSEECOM_IOCTL_UPDATE_KEY_USER_INFO_REQ, &req);
    if (ret == 0) {
        LOGE("SUCCESS::ioctl call to update the encryption key for usage %d success with ret = "
             "%d\n",
             usage,
             0);
        SYS_CLOSE(fd);
        return 0;
    }

    {
        int err = errno;
        LOGE("Error::ioctl call to update the encryption key for usage %d failed with ret = %d, "
             "errno = %d\n",
             usage,
             ret,
             err);
        SYS_CLOSE(fd);
        return (err == ERANGE) ? QSEECOM_ERR_KEY_MAX_RETRY : QSEECOM_ERR_UPDATE_KEY;
    }
}

/* Reconstructed from __QSEECom_send_modified_resp @ 0x104058. */
QSEECOM_EXPORT int __QSEECom_send_modified_resp(struct QSEECom_handle *handle,
                                                void *send_buf,
                                                uint32_t sbuf_len,
                                                struct QSEECom_ion_fd_info *ifd_data,
                                                bool is_64bit) {
    struct qseecom_handle_priv *priv = (struct qseecom_handle_priv *)handle;
    struct qseecom_send_modfd_listener_resp req;
    int ret;

    if (priv == NULL) {
        LOGE("Handle is NULL!!.\n");
        return -1;
    }
    if (send_buf == NULL || sbuf_len == 0u
#ifndef QTI_PRESERVE_ORIG_BUGS
        || sbuf_len > priv->ion_sbuffer_len
#endif
    ) {
        LOGE("Invalid input parameters: send_buf = 0x%p,sbuf_len = %d", send_buf, sbuf_len);
        return -1;
    }
#ifndef QTI_PRESERVE_ORIG_BUGS
    if (ifd_data == NULL) {
        LOGE("ion fd is NULL!!.\n");
        return -1;
    }
#endif

    memset(&req, 0, sizeof(req));
    req.resp_len = sbuf_len;
    if (qseecom_ptr_in_sbuffer(priv, send_buf)) {
        req.resp_buf_ptr = send_buf;
    } else {
        memcpy(priv->ion_sbuffer, send_buf, sbuf_len);
        req.resp_buf_ptr = priv->ion_sbuffer;
    }

    memcpy(req.ifd_data, ifd_data->data, sizeof(req.ifd_data));

    qseecom_dmabuf_sync(priv, DMA_BUF_SYNC_END | DMA_BUF_SYNC_RW);
    if (!is_64bit) {
        ret = SYS_IOCTL(priv->fd, QSEECOM_IOCTL_SEND_MODFD_RESP, &req);
        if (ret != 0) {
            LOGE("send modified resp ioctl failed, ret = %d, errno = %d\n", ret, errno);
            return ret;
        }
    } else {
        ret = SYS_IOCTL(priv->fd, QSEECOM_IOCTL_SEND_MODFD_RESP_64, &req);
        if (ret != 0) {
            LOGE("send modified resp 64 ioctl failed, ret = %d, errno = %d\n", ret, errno);
            return ret;
        }
    }

    return 0;
}

/* Reconstructed from QSEECom_send_modified_resp @ 0x1041e4. */
QSEECOM_EXPORT int QSEECom_send_modified_resp(struct QSEECom_handle *handle,
                                              void *send_buf,
                                              uint32_t sbuf_len,
                                              struct QSEECom_ion_fd_info *ifd_data) {
    return __QSEECom_send_modified_resp(handle, send_buf, sbuf_len, ifd_data, false);
}

/* Reconstructed from QSEECom_send_modified_resp_64 @ 0x1041ec. */
QSEECOM_EXPORT int QSEECom_send_modified_resp_64(struct QSEECom_handle *handle,
                                                 void *send_buf,
                                                 uint32_t sbuf_len,
                                                 struct QSEECom_ion_fd_info *ifd_data) {
    return __QSEECom_send_modified_resp(handle, send_buf, sbuf_len, ifd_data, true);
}

/* Reconstructed from QSEECom_scale_bus_bandwidth @ 0x1041f4. */
QSEECOM_EXPORT int QSEECom_scale_bus_bandwidth(struct QSEECom_handle *handle, int mode) {
    struct qseecom_handle_priv *priv = (struct qseecom_handle_priv *)handle;
    int req_mode = mode;
    int ret;

    if (priv == NULL) {
        LOGE("priv handle is NULL!!.\n");
        return -1;
    }

    ret = SYS_IOCTL(priv->fd, QSEECOM_IOCTL_SET_BUS_SCALING_REQ, &req_mode);
    if (ret != 0) {
        LOGE("Error::ioctl call to scale bus bandwidth to level %d failed with ret = %d, errno = "
             "%d\n",
             req_mode,
             ret,
             errno);
        return ret;
    }
    return 0;
}

/* Reconstructed from QSEECom_get_app_info @ 0x1042b8. */
QSEECOM_EXPORT int QSEECom_get_app_info(struct QSEECom_handle *handle,
                                        struct QSEECom_app_info *info) {
    struct qseecom_handle_priv *priv = (struct qseecom_handle_priv *)handle;

    if (priv == NULL) {
        LOGE("priv handle is NULL!!.\n");
        return -1;
    }
#ifndef QTI_PRESERVE_ORIG_BUGS
    if (info == NULL) {
        LOGE("priv handle is NULL!!.\n");
        return -1;
    }
#endif

    if (priv->app_arch == QSEECOM_ELFCLASS64) {
        info->is_64bit = true;
        info->app_buf_size = 0x1800u;
        return 0;
    }
    if (priv->app_arch == QSEECOM_ELFCLASS32) {
        info->is_64bit = false;
        info->app_buf_size = 0x1000u;
        return 0;
    }

    LOGE("Invalid app arch type %d!!.\n", priv->app_arch);
    return -1;
}
