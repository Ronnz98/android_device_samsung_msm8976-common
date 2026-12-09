/*
 * Copyright (C) 2026 The LineageOS Project
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#pragma once

#include "QtiSession.h"
#include "bauth_engine.h"

#include <aidl/android/hardware/biometrics/fingerprint/BnFingerprint.h>

#include <memory>
#include <mutex>
#include <vector>

namespace aidl::android::hardware::biometrics::fingerprint::qti {

class QtiFingerprint : public BnFingerprint {
  public:
    explicit QtiFingerprint(std::unique_ptr<BAuthEngine> engine);
    ~QtiFingerprint() override;

    ndk::ScopedAStatus getSensorProps(std::vector<SensorProps>* out) override;
    ndk::ScopedAStatus createSession(int32_t sensorId, int32_t userId,
                                     const std::shared_ptr<ISessionCallback>& cb,
                                     std::shared_ptr<ISession>* out) override;

  private:
    std::unique_ptr<BAuthEngine> engine_;
    std::mutex sessionMutex_;
    std::shared_ptr<QtiSession> session_;
};

}  // namespace aidl::android::hardware::biometrics::fingerprint::qti
