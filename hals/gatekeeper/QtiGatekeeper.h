/*
 * Copyright (C) 2026 The LineageOS Project
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#pragma once

#include <cstdint>
#include <mutex>
#include <vector>

#include <aidl/android/hardware/gatekeeper/BnGatekeeper.h>
#include <hardware/gatekeeper.h>

namespace aidl::android::hardware::gatekeeper::qti {

class QtiGatekeeper : public BnGatekeeper {
  public:
    explicit QtiGatekeeper(gatekeeper_device_t* device);
    ~QtiGatekeeper() override;

    ::ndk::ScopedAStatus enroll(int32_t uid,
                                const std::vector<uint8_t>& currentPasswordHandle,
                                const std::vector<uint8_t>& currentPassword,
                                const std::vector<uint8_t>& desiredPassword,
                                GatekeeperEnrollResponse* rsp) override;

    ::ndk::ScopedAStatus verify(int32_t uid,
                                int64_t challenge,
                                const std::vector<uint8_t>& enrolledPasswordHandle,
                                const std::vector<uint8_t>& providedPassword,
                                GatekeeperVerifyResponse* rsp) override;

    ::ndk::ScopedAStatus deleteUser(int32_t uid) override;
    ::ndk::ScopedAStatus deleteAllUsers() override;

  private:
    std::mutex mutex_;
    gatekeeper_device_t* device_ = nullptr;
};

}  // namespace aidl::android::hardware::gatekeeper::qti
