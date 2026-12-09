/*
 * Direct static QSEECom binding for the merged android.hardware.keymaster@4.1-service-qti
 * binary. Replaces legacy dlopen("libQSEEComAPI.so") with direct calls to libqseecom_static.
 */

#include <QSEEComAPI.h>
#include "keymaster_qti.h"

#include <string.h>

int qti_load_qseecom_lib(km_handle_t* handle) {
    if (handle == nullptr) {
        return -1;
    }

    handle->lib_handle = nullptr;
    handle->start_app = QSEECom_start_app;
    handle->shutdown_app = QSEECom_shutdown_app;
    handle->send_cmd = QSEECom_send_cmd;
    handle->send_modified_cmd = QSEECom_send_modified_cmd;
    handle->set_bandwidth = QSEECom_set_bandwidth;
    handle->scale_bus_bandwidth = QSEECom_scale_bus_bandwidth;
    return 0;
}

size_t qti_memscpy(void* dst, size_t dst_size, const void* src, size_t src_size) {
    size_t copy_len = (src_size < dst_size) ? src_size : dst_size;
    if (copy_len > 0) {
        memcpy(dst, src, copy_len);
    }
    return copy_len;
}
