/*
 * Copyright (C) 2026 The LineageOS Project
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#define LOG_TAG "android.hardware.gatekeeper-service-qti"

#include <string>

#include <android-base/logging.h>
#include <android/binder_manager.h>
#include <android/binder_process.h>

#include "QtiGatekeeper.h"
#include "gatekeeper_qti.h"

using ::aidl::android::hardware::gatekeeper::qti::QtiGatekeeper;

int main() {
    ABinderProcess_setThreadPoolMaxThreadCount(0);

    gatekeeper_device_t* gk_dev = nullptr;
    int rc = qti_gatekeeper_open(&gk_dev);
    if (rc != 0 || gk_dev == nullptr) {
        LOG(FATAL) << "Failed to open QTI QSEE GateKeeper TA (rc=" << rc << ")";
    }

    auto gatekeeper = ::ndk::SharedRefBase::make<QtiGatekeeper>(gk_dev);
    const std::string instance = std::string(QtiGatekeeper::descriptor) + "/default";
    binder_status_t status =
            AServiceManager_addService(gatekeeper->asBinder().get(), instance.c_str());
    if (status != STATUS_OK) {
        LOG(FATAL) << "Could not register GateKeeper AIDL QTI service (" << status << ")";
    }

    LOG(INFO) << "QTI GateKeeper AIDL V1 TEE service ready";
    ABinderProcess_joinThreadPool();
    return -1;
}
