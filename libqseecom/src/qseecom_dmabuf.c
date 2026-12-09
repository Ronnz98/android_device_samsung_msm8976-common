/*
 * Mainline DMA-BUF CMA heap allocation helper and split-ELF (.mdt + .bXX)
 * TrustZone image loader for reconstructed libQSEEComAPI.
 */

#include "qseecom_internal.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

struct qseecom_img_file {
    int fd;
    off_t size;
};

void qseecom_copy_app_name(char dst[QSEECOM_MAX_APP_NAME_SIZE], const char *src) {
#if defined(__ANDROID__)
    strlcpy(dst, src, QSEECOM_MAX_APP_NAME_SIZE);
#else
    size_t n = strnlen(src, QSEECOM_MAX_APP_NAME_SIZE - 1u);
    memcpy(dst, src, n);
    dst[n] = '\0';
#endif
}

int qseecom_dmabuf_alloc(struct qseecom_handle_priv *priv, uint32_t size) {
    struct dma_heap_allocation_data alloc_data;
    size_t alloc_len;
    int heap_fd;
    int dmabuf_fd;
    int ret;
    int saved_errno;
    void *vaddr;

    if (priv == NULL || size == 0u || size > UINT32_MAX - QSEECOM_CMA_ALIGN_MASK) {
        LOGE("Error::Invalid DMA-BUF allocation size %u\n", size);
        return -1;
    }

    alloc_len = qseecom_cma_align(size);
    heap_fd = SYS_OPEN(QSEECOM_DMA_HEAP_PATH, O_RDONLY | O_CLOEXEC);
    if (heap_fd < 0) {
        LOGE("Error::Cannot open DMA heap %s (errno=%d)\n", QSEECOM_DMA_HEAP_PATH, errno);
        return -1;
    }

    memset(&alloc_data, 0, sizeof(alloc_data));
    alloc_data.len = (uint64_t)alloc_len;
    alloc_data.fd = 0u;
    alloc_data.fd_flags = O_RDWR | O_CLOEXEC;
    alloc_data.heap_flags = 0u;

    ret = SYS_IOCTL(heap_fd, DMA_HEAP_IOCTL_ALLOC, &alloc_data);
    saved_errno = errno;
    SYS_CLOSE(heap_fd);
    if (ret != 0) {
        errno = saved_errno;
        LOGE("Error::DMA_HEAP_IOCTL_ALLOC(%zu) failed (errno=%d)\n", alloc_len, saved_errno);
        return -1;
    }

    dmabuf_fd = (int)alloc_data.fd;
    if (dmabuf_fd < 0) {
        LOGE("Error::DMA heap returned invalid fd %d\n", dmabuf_fd);
        return -1;
    }

    vaddr = SYS_MMAP(NULL, alloc_len, PROT_READ | PROT_WRITE, MAP_SHARED, dmabuf_fd, 0);
    if (vaddr == MAP_FAILED) {
        LOGE("Error::DMA-BUF mmap(%zu) failed (errno=%d)\n", alloc_len, errno);
        SYS_CLOSE(dmabuf_fd);
        return -1;
    }

    priv->reserved_fd = -1;
    priv->reserved_handle = 0;
    priv->ion_sbuffer = (unsigned char *)vaddr;
    priv->ifd_data_fd = dmabuf_fd;
    return 0;
}

int qseecom_dmabuf_free(struct qseecom_handle_priv *priv, uint32_t size) {
    int ret = 0;

    if (priv == NULL) {
        return -1;
    }

    if (priv->ion_sbuffer != NULL && size != 0u) {
        if (SYS_MUNMAP(priv->ion_sbuffer, qseecom_cma_align(size)) != 0) {
            LOGE("Error::Failed to unmap DMA-BUF memory (errno=%d)\n", errno);
            ret = -1;
        }
    }
    priv->ion_sbuffer = NULL;

    if (priv->ifd_data_fd >= 0) {
        SYS_CLOSE(priv->ifd_data_fd);
        priv->ifd_data_fd = -1;
    }
    priv->reserved_fd = -1;
    priv->reserved_handle = 0;
    return ret;
}

void qseecom_dmabuf_sync(const struct qseecom_handle_priv *priv, uint64_t flags) {
    struct dma_buf_sync sync;
    int saved_errno;

    if (priv == NULL || priv->ifd_data_fd < 0) {
        return;
    }

    saved_errno = errno;
    sync.flags = flags;
    if (SYS_IOCTL(priv->ifd_data_fd, DMA_BUF_IOCTL_SYNC, &sync) != 0) {
        LOGE("Error::DMA_BUF_IOCTL_SYNC(0x%llx) failed (errno=%d)\n",
             (unsigned long long)flags,
             errno);
    }
    errno = saved_errno;
}

static void close_img_files(struct qseecom_img_file *files, uint32_t count) {
    for (uint32_t i = 0; i < count; i++) {
        if (files[i].fd >= 0) {
            close(files[i].fd);
            files[i].fd = -1;
        }
    }
}

static int read_full_segment(int fd, unsigned char *dst, size_t len) {
    size_t done = 0;
    while (done < len) {
        ssize_t n = read(fd, dst + done, len - done);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            return -1;
        }
        done += (size_t)n;
    }
    return 0;
}

/* Split-ELF (.mdt + .bXX) TrustZone image loader. */
int qseecom_load_image(const char *path,
                       const char *fname,
                       struct qseecom_handle_priv *priv,
                       struct qseecom_load_img_req *load_req,
                       int is_external_elf) {
    char mdt_path[QSEECOM_IMG_PATH_BUF_SIZE];
    char seg_path[QSEECOM_IMG_PATH_BUF_SIZE];
    unsigned char *ehdr_buf = NULL;
    FILE *mdt_fp = NULL;
    struct qseecom_img_file *files = NULL;
    uint32_t opened_count = 0;
    uint32_t total_files = 0;
    uint32_t total_size = 0;
    uint32_t app_arch;
    uint16_t e_phnum = 0;
    size_t path_len;
    size_t fname_len;
    size_t nread;
    struct stat st;
    int ret = -1;

    memset(mdt_path, 0, sizeof(mdt_path));
    if (path == NULL || fname == NULL) {
        LOGE("path or fname is NULL");
        return -1;
    }

    ehdr_buf = (unsigned char *)malloc(QSEECOM_ELF_HDR_SIZE);
    if (ehdr_buf == NULL) {
        LOGE("Error::malloc failed. Could not allocate memory\n");
        return -1;
    }

    path_len = strnlen(path, QSEECOM_MAX_PATH_SIZE);
    fname_len = strnlen(fname, QSEECOM_MAX_APP_NAME_SIZE);
    if (path_len + fname_len + 6u >= QSEECOM_IMG_PATH_BUF_SIZE) {
        LOGE("length of path, fname and ext is too long (>%zu)", (size_t)QSEECOM_IMG_PATH_BUF_SIZE);
        free(ehdr_buf);
        return -1;
    }

    snprintf(mdt_path, sizeof(mdt_path), "%s/%s.mdt", path, fname);
    mdt_fp = fopen(mdt_path, "r");
    if (mdt_fp == NULL) {
        LOGE("Error::Cannot open the file %s errno = %d\n", mdt_path, errno);
        goto out_free_ehdr;
    }

    memset(ehdr_buf, 0, QSEECOM_ELF_HDR_SIZE);
    nread = fread(ehdr_buf, 1, QSEECOM_ELF_HDR_SIZE, mdt_fp);
    if (ferror(mdt_fp) != 0 || nread < QSEECOM_ELF32_PHNUM_OFF + sizeof(uint16_t)) {
        LOGE("Error:: Error reading from %s.mdt file\n", mdt_path);
        goto out_close_fp;
    }

    app_arch = (uint32_t)ehdr_buf[4];
    if (app_arch == QSEECOM_ELFCLASS64) {
        if (nread < QSEECOM_ELF64_PHNUM_OFF + sizeof(uint16_t)) {
            LOGE("Error:: Error reading from %s.mdt file\n", mdt_path);
            goto out_close_fp;
        }
        memcpy(&e_phnum, ehdr_buf + QSEECOM_ELF64_PHNUM_OFF, sizeof(e_phnum));
    } else if (app_arch == QSEECOM_ELFCLASS32) {
        memcpy(&e_phnum, ehdr_buf + QSEECOM_ELF32_PHNUM_OFF, sizeof(e_phnum));
    } else {
        LOGE("Error:: Invalid tz app architecture %d", app_arch);
        goto out_close_fp;
    }

    total_files = (uint32_t)e_phnum + 1u;
    LOGD("app_arch = %d, total_files = %d\n", app_arch, total_files);
    if (total_files > QSEECOM_MAX_IMG_FILES) {
        LOGE("Number of files reported is %d, max allowed it %d\n",
             total_files,
             QSEECOM_MAX_IMG_FILES);
        goto out_close_fp;
    }

    memset(load_req, 0, sizeof(*load_req));
    load_req->app_arch = app_arch;
    priv->app_arch = app_arch;

    files = (struct qseecom_img_file *)malloc((size_t)total_files * sizeof(*files));
    if (files == NULL) {
        LOGE("Error::malloc failed. Could not allocate memory\n");
        goto out_close_fp;
    }
    for (uint32_t i = 0; i < total_files; i++) {
        files[i].fd = -1;
        files[i].size = 0;
    }

    /* Open and stat .mdt + .b00 .. .b{e_phnum-1}. */
    memset(seg_path, 0, sizeof(seg_path));
    snprintf(seg_path, sizeof(seg_path), "%s/%s.mdt", path, fname);
    {
        int fd = open(seg_path, O_RDONLY);
        if (fd == -1) {
            perror("Cannot open file\n");
            LOGE("Error::Eror in __QSEECom_get_img_file_size()\n");
            goto out_close_files;
        }
        if (fstat(fd, &st) == -1 || st.st_size < 0 || (uint64_t)st.st_size > UINT32_MAX) {
            close(fd);
            perror("failure doing fstat\n");
            LOGE("Error::Eror in __QSEECom_get_img_file_size()\n");
            goto out_close_files;
        }
        files[0].fd = fd;
        files[0].size = st.st_size;
        opened_count = 1u;
        total_size = (uint32_t)st.st_size;
    }

    for (uint32_t i = 0; i < (uint32_t)e_phnum; i++) {
        int fd;
        snprintf(seg_path, sizeof(seg_path), "%s/%s.b%02d", path, fname, (int)i);
        fd = open(seg_path, O_RDONLY);
        if (fd == -1) {
            LOGE("Cannot open the file %s", seg_path);
            LOGE("Error::Eror in __QSEECom_get_img_file_size()\n");
            goto out_close_files;
        }
        if (fstat(fd, &st) == -1 || st.st_size < 0 ||
            (uint64_t)st.st_size > (uint64_t)(UINT32_MAX - total_size)) {
            close(fd);
            perror("failure doing fstat\n");
            LOGE("Error::Eror in __QSEECom_get_img_file_size()\n");
            goto out_close_files;
        }
        files[i + 1u].fd = fd;
        files[i + 1u].size = st.st_size;
        opened_count = i + 2u;
        total_size += (uint32_t)st.st_size;
    }

    if (total_size == 0u || (int)total_size == -1) {
        LOGE("Error::Eror in __QSEECom_get_img_file_size()\n");
        goto out_close_files;
    }

    if (qseecom_dmabuf_alloc(priv, total_size) != 0) {
        LOGE("Error::DMA-BUF memalloc failed\n");
        ret = -ENOMEM;
        goto out_close_files;
    }

    {
        unsigned char *cursor = priv->ion_sbuffer;
        int copy_failed = 0;
        for (uint32_t i = 0; i < total_files; i++) {
            size_t seg_len = (size_t)files[i].size;
            if (read_full_segment(files[i].fd, cursor, seg_len) != 0) {
                LOGE("Error::reading from image segment[%d] failed.\n", (int)i);
                LOGE("Error::Copy Image Addr failed\n");
                ret = -ENOMEM;
                copy_failed = 1;
                break;
            }
            cursor += seg_len;
            close(files[i].fd);
            files[i].fd = -1;
        }

        if (!copy_failed) {
            unsigned long req_cmd = is_external_elf ? QSEECOM_IOCTL_LOAD_EXTERNAL_ELF_REQ
                                                    : QSEECOM_IOCTL_LOAD_APP_REQ;
            int ioc_ret;
            qseecom_dmabuf_sync(priv, DMA_BUF_SYNC_END | DMA_BUF_SYNC_WRITE);
            load_req->mdt_len = (uint32_t)files[0].size;
            load_req->img_len = total_size;
            load_req->ifd_data_fd = priv->ifd_data_fd;
            qseecom_copy_app_name(load_req->img_name, fname);

            ioc_ret = SYS_IOCTL(priv->fd, req_cmd, load_req);
            if (ioc_ret == 0) {
                if (!is_external_elf) {
                    priv->id = (uint32_t)load_req->app_id;
                    LOGD("Loaded image: APP id = %d\n", load_req->app_id);
                }
                ret = 0;
            } else {
                LOGE("Error::Load image request failed ret = %d, errno = %d\n", ioc_ret, errno);
                ret = -1;
            }
        }
    }

    /* Release temporary CMA DMA-BUF load buffer regardless of load outcome. */
    if (qseecom_dmabuf_free(priv, total_size) != 0) {
        ret = -1;
    }

out_close_files:
    close_img_files(files, opened_count);
    free(files);
out_close_fp:
    fclose(mdt_fp);
out_free_ehdr:
    free(ehdr_buf);
    return ret;
}
