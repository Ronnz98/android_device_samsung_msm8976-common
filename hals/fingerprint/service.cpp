/*
 * Copyright (C) 2026 The LineageOS Project
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#define LOG_TAG "android.hardware.biometrics.fingerprint-service-qti"

#include "QtiFingerprint.h"
#include "bauth_engine.h"

#include <android-base/logging.h>
#include <android/binder_manager.h>
#include <android/binder_process.h>

#include <memory>
#include <string>

using ::aidl::android::hardware::biometrics::fingerprint::qti::BAuthEngine;
using ::aidl::android::hardware::biometrics::fingerprint::qti::QtiFingerprint;

int main() {
    ABinderProcess_setThreadPoolMaxThreadCount(2);

    auto engine = std::make_unique<BAuthEngine>();
    if (!engine->initialize()) {
        LOG(FATAL) << "Failed to initialize QTI fingerprint engine";
    }

    auto hal = ::ndk::SharedRefBase::make<QtiFingerprint>(std::move(engine));
    const std::string instance = std::string(QtiFingerprint::descriptor) + "/default";
    binder_status_t status = AServiceManager_addService(hal->asBinder().get(), instance.c_str());
    if (status != STATUS_OK) {
        LOG(FATAL) << "Could not register Fingerprint AIDL V5 QTI service (" << status << ")";
    }

    LOG(INFO) << "QTI Fingerprint AIDL V5 HAL service ready";
    ABinderProcess_joinThreadPool();
    return -1;
}
