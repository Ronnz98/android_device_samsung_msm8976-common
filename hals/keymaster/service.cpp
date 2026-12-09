/*
 * Copyright (C) 2026 The LineageOS Project
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#define LOG_TAG "android.hardware.keymaster@4.1-service-qti"

#include <android-base/logging.h>
#include <hidl/HidlTransportSupport.h>

#include "QtiKeymaster41Device.h"
#include "keymaster_qti.h"

int main() {
    android::hardware::configureRpcThreadpool(1, true /* willJoinThreadpool */);

    keymaster1_device_t* km1_dev = nullptr;
    int rc = qti_keymaster_open(&km1_dev);
    if (rc != 0 || km1_dev == nullptr) {
        LOG(FATAL) << "Failed to open QTI QSEE Keymaster TA (rc=" << rc << ")";
    }

    android::sp<keymaster::qti::QtiKeymaster41Device> keymaster =
        new (std::nothrow) keymaster::qti::QtiKeymaster41Device(km1_dev);
    if (keymaster == nullptr || !keymaster->isValid()) {
        LOG(FATAL) << "Failed to initialize QtiKeymaster41Device";
    }

    android::status_t status = keymaster->registerAsService();
    if (status != android::OK) {
        LOG(FATAL) << "Could not register Keymaster 4.1 QTI service (" << status << ")";
    }

    LOG(INFO) << "QTI Keymaster 4.1 TEE service ready";
    android::hardware::joinRpcThreadpool();
    return -1;
}
