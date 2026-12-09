/*
 * Copyright (C) 2026 The LineageOS Project
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#define LOG_TAG "android.hardware.gatekeeper-service-qti"

#include "QtiGatekeeper.h"

#include <endian.h>

#include <cstddef>
#include <cstring>
#include <limits>
#include <memory>

#include <android-base/logging.h>
#include <hardware/hw_auth_token.h>

namespace aidl::android::hardware::gatekeeper::qti {

namespace {

using ::aidl::android::hardware::security::keymint::HardwareAuthenticatorType;
using ::aidl::android::hardware::security::keymint::HardwareAuthToken;
using ::ndk::ScopedAStatus;

// Packed gatekeeper::password_handle_t wire format produced by QSEE GateKeeper TA:
//   uint8_t  version          (offset 0,  1 byte)
//   uint64_t user_id          (offset 1,  8 bytes)
//   uint64_t flags            (offset 9,  8 bytes)
//   uint64_t salt             (offset 17, 8 bytes)
//   uint8_t  signature[32]    (offset 25, 32 bytes)
//   bool     hardware_backed  (offset 57, 1 byte)
constexpr size_t kPasswordHandleSize = 58;
constexpr size_t kPasswordHandleUserIdOffset = 1;

static_assert(sizeof(hw_auth_token_t) == 69, "Unexpected hw_auth_token_t size");
static_assert(sizeof(hw_auth_token_t::hmac) == 32, "Unexpected hw_auth_token_t HMAC size");

template <typename T>
T readUnaligned(const uint8_t* base, size_t offset) {
    T value{};
    std::memcpy(&value, base + offset, sizeof(value));
    return value;
}

bool convertAuthToken(const uint8_t* raw, uint32_t length, HardwareAuthToken* out) {
    if (raw == nullptr || length != sizeof(hw_auth_token_t) || out == nullptr) {
        return false;
    }
    if (readUnaligned<uint8_t>(raw, offsetof(hw_auth_token_t, version)) != HW_AUTH_TOKEN_VERSION) {
        return false;
    }

    const uint64_t challenge = readUnaligned<uint64_t>(raw, offsetof(hw_auth_token_t, challenge));
    const uint64_t user_id = readUnaligned<uint64_t>(raw, offsetof(hw_auth_token_t, user_id));
    const uint64_t authenticator_id =
            readUnaligned<uint64_t>(raw, offsetof(hw_auth_token_t, authenticator_id));
    const uint32_t authenticator_type_be =
            readUnaligned<uint32_t>(raw, offsetof(hw_auth_token_t, authenticator_type));
    const uint64_t timestamp_be =
            readUnaligned<uint64_t>(raw, offsetof(hw_auth_token_t, timestamp));

    out->challenge = static_cast<int64_t>(challenge);
    out->userId = static_cast<int64_t>(user_id);
    out->authenticatorId = static_cast<int64_t>(authenticator_id);
    // authenticator_type and timestamp are stored in network (big-endian) order in hw_auth_token_t.
    out->authenticatorType =
            static_cast<HardwareAuthenticatorType>(be32toh(authenticator_type_be));
    out->timestamp.milliSeconds = static_cast<int64_t>(be64toh(timestamp_be));

    const uint8_t* hmac_ptr = raw + offsetof(hw_auth_token_t, hmac);
    out->mac.assign(hmac_ptr, hmac_ptr + sizeof(hw_auth_token_t::hmac));
    return true;
}

bool fitsUint32(size_t size) {
    return size <= std::numeric_limits<uint32_t>::max();
}

ScopedAStatus serviceError(int32_t code) {
    return ScopedAStatus::fromServiceSpecificError(code);
}

}  // namespace

QtiGatekeeper::QtiGatekeeper(gatekeeper_device_t* device) : device_(device) {}

QtiGatekeeper::~QtiGatekeeper() {
    std::lock_guard<std::mutex> lock(mutex_);
    if (device_ != nullptr) {
        int ret = gatekeeper_close(device_);
        if (ret < 0) {
            LOG(ERROR) << "Unable to close QTI GateKeeper device (" << ret << ")";
        }
        device_ = nullptr;
    }
}

ScopedAStatus QtiGatekeeper::enroll(int32_t uid,
                                    const std::vector<uint8_t>& currentPasswordHandle,
                                    const std::vector<uint8_t>& currentPassword,
                                    const std::vector<uint8_t>& desiredPassword,
                                    GatekeeperEnrollResponse* rsp) {
    if (rsp == nullptr) {
        return ScopedAStatus::fromExceptionCode(EX_NULL_POINTER);
    }
    *rsp = {};

    if (desiredPassword.empty() || !fitsUint32(desiredPassword.size()) ||
        !fitsUint32(currentPassword.size())) {
        LOG(ERROR) << "Invalid password length for enroll";
        return serviceError(ERROR_GENERAL_FAILURE);
    }

    if (!currentPasswordHandle.empty()) {
        if (currentPasswordHandle.size() != kPasswordHandleSize) {
            LOG(ERROR) << "Current password handle has invalid length "
                       << currentPasswordHandle.size();
            return serviceError(ERROR_GENERAL_FAILURE);
        }
        if (currentPassword.empty()) {
            LOG(ERROR) << "Trusted re-enroll requires non-empty current password";
            return serviceError(ERROR_GENERAL_FAILURE);
        }
    }

    uint8_t* raw_handle = nullptr;
    uint32_t raw_handle_len = 0;
    int ret = 0;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        ret = device_->enroll(device_, static_cast<uint32_t>(uid),
                              currentPasswordHandle.data(),
                              static_cast<uint32_t>(currentPasswordHandle.size()),
                              currentPassword.data(),
                              static_cast<uint32_t>(currentPassword.size()),
                              desiredPassword.data(),
                              static_cast<uint32_t>(desiredPassword.size()),
                              &raw_handle, &raw_handle_len);
    }
    // gatekeeper_qti.cpp allocates output buffers with new (std::nothrow) uint8_t[].
    std::unique_ptr<uint8_t[]> handle_guard(raw_handle);

    if (ret > 0) {
        *rsp = {ERROR_RETRY_TIMEOUT, ret, 0, {}};
        return ScopedAStatus::ok();
    }
    if (ret < 0) {
        return serviceError(ERROR_GENERAL_FAILURE);
    }
    if (handle_guard == nullptr || raw_handle_len != kPasswordHandleSize) {
        LOG(ERROR) << "TA returned enrolled handle with invalid length " << raw_handle_len;
        return serviceError(ERROR_GENERAL_FAILURE);
    }

    const uint64_t secure_user_id =
            readUnaligned<uint64_t>(handle_guard.get(), kPasswordHandleUserIdOffset);
    rsp->statusCode = STATUS_OK;
    rsp->timeoutMs = 0;
    rsp->secureUserId = static_cast<int64_t>(secure_user_id);
    rsp->data.assign(handle_guard.get(), handle_guard.get() + raw_handle_len);
    return ScopedAStatus::ok();
}

ScopedAStatus QtiGatekeeper::verify(int32_t uid,
                                    int64_t challenge,
                                    const std::vector<uint8_t>& enrolledPasswordHandle,
                                    const std::vector<uint8_t>& providedPassword,
                                    GatekeeperVerifyResponse* rsp) {
    if (rsp == nullptr) {
        return ScopedAStatus::fromExceptionCode(EX_NULL_POINTER);
    }
    *rsp = {};

    if (enrolledPasswordHandle.size() != kPasswordHandleSize) {
        LOG(ERROR) << "Enrolled password handle has invalid length "
                   << enrolledPasswordHandle.size();
        return serviceError(ERROR_GENERAL_FAILURE);
    }
    if (providedPassword.empty() || !fitsUint32(providedPassword.size())) {
        LOG(ERROR) << "Invalid provided password length for verify";
        return serviceError(ERROR_GENERAL_FAILURE);
    }

    uint8_t* raw_token = nullptr;
    uint32_t raw_token_len = 0;
    bool request_reenroll = false;
    int ret = 0;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        ret = device_->verify(device_, static_cast<uint32_t>(uid),
                              static_cast<uint64_t>(challenge),
                              enrolledPasswordHandle.data(),
                              static_cast<uint32_t>(enrolledPasswordHandle.size()),
                              providedPassword.data(),
                              static_cast<uint32_t>(providedPassword.size()),
                              &raw_token, &raw_token_len, &request_reenroll);
    }
    std::unique_ptr<uint8_t[]> token_guard(raw_token);

    if (ret > 0) {
        *rsp = {ERROR_RETRY_TIMEOUT, ret, {}};
        return ScopedAStatus::ok();
    }
    if (ret < 0) {
        return serviceError(ERROR_GENERAL_FAILURE);
    }
    if (!convertAuthToken(token_guard.get(), raw_token_len, &rsp->hardwareAuthToken)) {
        LOG(ERROR) << "TA returned invalid hw_auth_token_t (len=" << raw_token_len << ")";
        *rsp = {};
        return serviceError(ERROR_GENERAL_FAILURE);
    }

    rsp->statusCode = request_reenroll ? static_cast<int32_t>(STATUS_REENROLL)
                                       : static_cast<int32_t>(STATUS_OK);
    rsp->timeoutMs = 0;
    return ScopedAStatus::ok();
}

ScopedAStatus QtiGatekeeper::deleteUser(int32_t uid) {
    int ret = 0;
    bool supported = false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (device_->delete_user != nullptr) {
            supported = true;
            ret = device_->delete_user(device_, static_cast<uint32_t>(uid));
        }
    }
    if (!supported) {
        return serviceError(ERROR_NOT_IMPLEMENTED);
    }
    if (ret == 0) {
        return ScopedAStatus::ok();
    }
    return serviceError(ret > 0 ? static_cast<int32_t>(ERROR_RETRY_TIMEOUT)
                                : static_cast<int32_t>(ERROR_GENERAL_FAILURE));
}

ScopedAStatus QtiGatekeeper::deleteAllUsers() {
    int ret = 0;
    bool supported = false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (device_->delete_all_users != nullptr) {
            supported = true;
            ret = device_->delete_all_users(device_);
        }
    }
    if (!supported) {
        return serviceError(ERROR_NOT_IMPLEMENTED);
    }
    if (ret == 0) {
        return ScopedAStatus::ok();
    }
    return serviceError(ret > 0 ? static_cast<int32_t>(ERROR_RETRY_TIMEOUT)
                                : static_cast<int32_t>(ERROR_GENERAL_FAILURE));
}

}  // namespace aidl::android::hardware::gatekeeper::qti
