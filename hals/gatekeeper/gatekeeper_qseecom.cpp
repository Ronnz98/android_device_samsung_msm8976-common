/*
 * Direct static QSEECom binding for the merged android.hardware.gatekeeper@1.0-service-qti
 * binary. Replaces legacy dlopen("libQSEEComAPI.so") with direct calls to libqseecom_static.
 */

#include <QSEEComAPI.h>
#include "gatekeeper_qti.h"

#include <errno.h>

int gk_qseecom_load(gk_handle_t* handle) {
    if (handle == nullptr) {
        return -1;
    }

    handle->qseecom = nullptr;
    handle->lib_handle = nullptr;
    handle->start_app = QSEECom_start_app;
    handle->shutdown_app = QSEECom_shutdown_app;
    handle->send_cmd = QSEECom_send_cmd;
    handle->send_modified_cmd = QSEECom_send_modified_cmd;
    handle->set_bandwidth = QSEECom_set_bandwidth;
    handle->scale_bus_bandwidth = QSEECom_scale_bus_bandwidth;
    return 0;
}

void gk_qseecom_unload(gk_handle_t* handle) {
    if (handle != nullptr) {
        handle->lib_handle = nullptr;
    }
}

int gk_get_sbuffer(gk_handle_t* handle,
                   struct QSEECom_handle** out_qseecom,
                   unsigned char** out_sbuffer) {
    if (handle == nullptr) {
        GK_LOGE("gk_handle NULL");
        return -ENOSYS;
    }

    struct QSEECom_handle* qseecom = handle->qseecom;
    if (qseecom == nullptr) {
        GK_LOGE("Qseecom handle NULL");
        return -ENOSYS;
    }

    unsigned char* sbuf = qseecom->ion_sbuffer;
    if (sbuf == nullptr) {
        GK_LOGE("handle->ion_sbuffer handle NULL");
        return -ENOSYS;
    }

    *out_qseecom = qseecom;
    *out_sbuffer = sbuf;
    return 0;
}
