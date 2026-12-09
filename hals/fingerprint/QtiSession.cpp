/*
 * Copyright (C) 2026 The LineageOS Project
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#define LOG_TAG "fingerprint-qti-session"

#include "QtiSession.h"

#include <aidl/android/hardware/biometrics/fingerprint/AuthenticateSuccess.h>
#include <android-base/logging.h>
#include <endian.h>

#include <algorithm>
#include <chrono>
#include <cstring>

namespace aidl::android::hardware::biometrics::fingerprint::qti {
namespace {

hw_auth_token_t toLegacyHat(const keymaster::HardwareAuthToken& src) {
    hw_auth_token_t dst{};
    dst.version = HW_AUTH_TOKEN_VERSION;
    dst.challenge = static_cast<uint64_t>(src.challenge);
    dst.user_id = static_cast<uint64_t>(src.userId);
    dst.authenticator_id = static_cast<uint64_t>(src.authenticatorId);
    dst.authenticator_type = htobe32(static_cast<uint32_t>(src.authenticatorType));
    dst.timestamp = htobe64(static_cast<uint64_t>(src.timestamp.milliSeconds));
    const size_t macLen = std::min(src.mac.size(), sizeof(dst.hmac));
    if (macLen > 0) {
        std::memcpy(dst.hmac, src.mac.data(), macLen);
    }
    return dst;
}

keymaster::HardwareAuthToken toAidlHat(const hw_auth_token_t& src) {
    keymaster::HardwareAuthToken dst{};
    dst.challenge = static_cast<int64_t>(src.challenge);
    dst.userId = static_cast<int64_t>(src.user_id);
    dst.authenticatorId = static_cast<int64_t>(src.authenticator_id);
    dst.authenticatorType =
            static_cast<keymaster::HardwareAuthenticatorType>(be32toh(src.authenticator_type));
    dst.timestamp.milliSeconds = static_cast<int64_t>(be64toh(src.timestamp));
    dst.mac.assign(std::begin(src.hmac), std::end(src.hmac));
    return dst;
}

}  // namespace

ndk::ScopedAStatus QtiSession::CancellationSignal::cancel() {
    if (engine_ && token_) {
        engine_->cancelOperation(token_);
    }
    return ndk::ScopedAStatus::ok();
}

QtiSession::QtiSession(BAuthEngine* engine, int32_t userId, std::shared_ptr<ISessionCallback> cb)
    : engine_(engine), userId_(userId), cb_(std::move(cb)) {
    if (cb_) {
        int32_t ver = 1;
        if (cb_->getInterfaceVersion(&ver).isOk() && ver > 0) {
            cbInterfaceVersion_ = ver;
        }
    }
    deathRecipient_ = AIBinder_DeathRecipient_new(&QtiSession::onClientDied);
    AIBinder_DeathRecipient_setOnUnlinked(deathRecipient_, &QtiSession::onDeathCookieUnlinked);
    lockoutThread_ = std::thread(&QtiSession::lockoutTimerLoop, this);
    engine_->enqueueSetActiveGroup(userId_);
    LOG(INFO) << "Created session userId=" << userId_ << " cbVersion=" << cbInterfaceVersion_;
}

QtiSession::~QtiSession() {
    stopLockoutTimer();
    if (deathRecipient_) {
        AIBinder_DeathRecipient_delete(deathRecipient_);
        deathRecipient_ = nullptr;
    }
}

void QtiSession::linkClientDeath(const std::shared_ptr<QtiSession>& self) {
    if (!cb_ || !deathRecipient_) return;
    auto* cookie = new std::weak_ptr<QtiSession>(self);
    binder_status_t st = AIBinder_linkToDeath(cb_->asBinder().get(), deathRecipient_, cookie);
    if (st != STATUS_OK) {
        LOG(WARNING) << "AIBinder_linkToDeath failed: " << st;
        delete cookie;
    }
}

void QtiSession::onClientDied(void* cookie) {
    auto* weak = static_cast<std::weak_ptr<QtiSession>*>(cookie);
    if (!weak) return;
    if (auto session = weak->lock()) {
        LOG(WARNING) << "Fingerprint client died; closing session";
        session->close();
    }
}

void QtiSession::onDeathCookieUnlinked(void* cookie) {
    delete static_cast<std::weak_ptr<QtiSession>*>(cookie);
}

void QtiSession::lockoutTimerLoop() {
    std::unique_lock<std::mutex> lock(lockoutMutex_);
    while (!lockoutTimerStop_) {
        if (!lockoutTimerArmed_) {
            lockoutCv_.wait(lock, [this]() { return lockoutTimerStop_ || lockoutTimerArmed_; });
            continue;
        }
        const int64_t delayMs = lockoutTimerDelayMs_;
        lockoutTimerArmed_ = false;
        const bool interrupted = lockoutCv_.wait_for(
                lock, std::chrono::milliseconds(delayMs),
                [this]() { return lockoutTimerStop_ || lockoutTimerArmed_; });
        if (interrupted || lockoutTimerStop_) continue;

        if (lockout_.getMode() == LockoutMode::NONE) {
            lockout_.reset(false);
            auto cb = cb_;
            lock.unlock();
            if (!isClosed() && cb) {
                cb->onLockoutCleared();
            }
            lock.lock();
        } else if (lockout_.getMode() == LockoutMode::TIMED) {
            lockoutTimerDelayMs_ = std::max<int64_t>(lockout_.getLockoutTimeLeftMs(), 10);
            lockoutTimerArmed_ = true;
        }
    }
}

void QtiSession::scheduleLockoutTimer(int64_t durationMs) {
    {
        std::lock_guard<std::mutex> lock(lockoutMutex_);
        lockoutTimerDelayMs_ = std::max<int64_t>(durationMs, 10);
        lockoutTimerArmed_ = true;
    }
    lockoutCv_.notify_one();
}

void QtiSession::stopLockoutTimer() {
    {
        std::lock_guard<std::mutex> lock(lockoutMutex_);
        lockoutTimerStop_ = true;
        lockoutTimerArmed_ = false;
    }
    lockoutCv_.notify_all();
    if (lockoutThread_.joinable()) {
        lockoutThread_.join();
    }
}

bool QtiSession::checkAndNotifyLockout() {
    LockoutMode mode = LockoutMode::NONE;
    int64_t timeLeftMs = 0;
    {
        std::lock_guard<std::mutex> lock(lockoutMutex_);
        mode = lockout_.getMode();
        if (mode == LockoutMode::TIMED) {
            timeLeftMs = lockout_.getLockoutTimeLeftMs();
        }
    }
    if (mode == LockoutMode::PERMANENT) {
        LOG(WARNING) << "Sensor lockout: permanent";
        if (!isClosed() && cb_) cb_->onLockoutPermanent();
        return true;
    }
    if (mode == LockoutMode::TIMED) {
        LOG(WARNING) << "Sensor lockout: timed (" << timeLeftMs << " ms)";
        if (!isClosed() && cb_) cb_->onLockoutTimed(timeLeftMs);
        scheduleLockoutTimer(timeLeftMs);
        return true;
    }
    return false;
}

void QtiSession::clearLockout(bool clearAttemptCounter) {
    {
        std::lock_guard<std::mutex> lock(lockoutMutex_);
        lockout_.reset(clearAttemptCounter);
        lockoutTimerArmed_ = false;
    }
    lockoutCv_.notify_one();
    if (!isClosed() && cb_) cb_->onLockoutCleared();
}

void QtiSession::notifyAuthSucceeded(int32_t fid, const hw_auth_token_t& hat) {
    if (isClosed() || !cb_) return;
    keymaster::HardwareAuthToken aidlHat = toAidlHat(hat);
    if (cbInterfaceVersion_ >= 5) {
        AuthenticateSuccess result;
        result.enrollmentId = fid;
        result.hat = std::move(aidlHat);
        cb_->onAuthenticationSucceededWithResult(result);
    } else {
        cb_->onAuthenticationSucceeded(fid, aidlHat);
    }
}

ndk::ScopedAStatus QtiSession::generateChallenge() {
    if (isClosed()) return ndk::ScopedAStatus::ok();
    std::weak_ptr<QtiSession> weak = ref<QtiSession>();
    engine_->enqueueGenerateChallenge([weak](int64_t challenge) {
        if (auto self = weak.lock(); self && !self->isClosed() && self->cb_) {
            self->cb_->onChallengeGenerated(challenge);
        }
    });
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus QtiSession::revokeChallenge(int64_t challenge) {
    if (isClosed()) return ndk::ScopedAStatus::ok();
    std::weak_ptr<QtiSession> weak = ref<QtiSession>();
    engine_->enqueueRevokeChallenge(challenge, [weak](int64_t revoked) {
        if (auto self = weak.lock(); self && !self->isClosed() && self->cb_) {
            self->cb_->onChallengeRevoked(revoked);
        }
    });
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus QtiSession::enroll(const keymaster::HardwareAuthToken& hat,
                                      std::shared_ptr<common::ICancellationSignal>* out) {
    auto token = std::make_shared<CancelToken>();
    *out = ndk::SharedRefBase::make<CancellationSignal>(engine_, token);
    if (isClosed()) return ndk::ScopedAStatus::ok();

    // Translate and pass hw_auth_token_t BY VALUE (fixes legacy stack use-after-return race).
    const hw_auth_token_t legacyHat = toLegacyHat(hat);
    std::weak_ptr<QtiSession> weak = ref<QtiSession>();
    BAuthEngine::EnrollCallbacks callbacks{
            .onAcquired =
                    [weak](AcquiredInfo info, int32_t vendorCode) {
                        if (auto self = weak.lock(); self && !self->isClosed() && self->cb_) {
                            self->cb_->onAcquired(info, vendorCode);
                        }
                    },
            .onError =
                    [weak](Error err, int32_t vendorCode) {
                        if (auto self = weak.lock(); self && !self->isClosed() && self->cb_) {
                            self->cb_->onError(err, vendorCode);
                        }
                    },
            .onProgress =
                    [weak](int32_t fid, int32_t remaining) {
                        if (auto self = weak.lock(); self && !self->isClosed() && self->cb_) {
                            self->cb_->onEnrollmentProgress(fid, remaining);
                        }
                    },
    };
    engine_->enqueueEnroll(userId_, legacyHat, std::move(token), std::move(callbacks));
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus QtiSession::authenticate(int64_t operationId,
                                            std::shared_ptr<common::ICancellationSignal>* out) {
    auto token = std::make_shared<CancelToken>();
    *out = ndk::SharedRefBase::make<CancellationSignal>(engine_, token);
    if (isClosed()) return ndk::ScopedAStatus::ok();

    if (checkAndNotifyLockout()) {
        return ndk::ScopedAStatus::ok();
    }

    std::weak_ptr<QtiSession> weak = ref<QtiSession>();
    BAuthEngine::AuthCallbacks callbacks{
            .onAcquired =
                    [weak](AcquiredInfo info, int32_t vendorCode) {
                        if (auto self = weak.lock(); self && !self->isClosed() && self->cb_) {
                            self->cb_->onAcquired(info, vendorCode);
                        }
                    },
            .onError =
                    [weak](Error err, int32_t vendorCode) {
                        if (auto self = weak.lock(); self && !self->isClosed() && self->cb_) {
                            self->cb_->onError(err, vendorCode);
                        }
                    },
            .onSucceeded =
                    [weak](int32_t fid, const hw_auth_token_t& hat) {
                        auto self = weak.lock();
                        if (!self || self->isClosed()) return;
                        {
                            std::lock_guard<std::mutex> lock(self->lockoutMutex_);
                            self->lockout_.reset(true);
                            self->lockoutTimerArmed_ = false;
                        }
                        self->notifyAuthSucceeded(fid, hat);
                    },
            .onFailed =
                    [weak]() -> bool {
                        auto self = weak.lock();
                        if (!self || self->isClosed()) return true;
                        if (self->cb_) self->cb_->onAuthenticationFailed();
                        {
                            std::lock_guard<std::mutex> lock(self->lockoutMutex_);
                            self->lockout_.addFailedAttempt();
                        }
                        return self->checkAndNotifyLockout();
                    },
    };
    engine_->enqueueAuthenticate(userId_, operationId, std::move(token), std::move(callbacks));
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus QtiSession::detectInteraction(
        std::shared_ptr<common::ICancellationSignal>* out) {
    auto token = std::make_shared<CancelToken>();
    *out = ndk::SharedRefBase::make<CancellationSignal>(engine_, token);
    if (!isClosed() && cb_) {
        cb_->onError(Error::UNABLE_TO_PROCESS, 0);
    }
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus QtiSession::enumerateEnrollments() {
    if (isClosed()) return ndk::ScopedAStatus::ok();
    std::weak_ptr<QtiSession> weak = ref<QtiSession>();
    engine_->enqueueEnumerate(userId_, [weak](std::vector<int32_t> fids) {
        if (auto self = weak.lock(); self && !self->isClosed() && self->cb_) {
            self->cb_->onEnrollmentsEnumerated(fids);
        }
    });
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus QtiSession::removeEnrollments(const std::vector<int32_t>& enrollmentIds) {
    if (isClosed()) return ndk::ScopedAStatus::ok();
    std::weak_ptr<QtiSession> weak = ref<QtiSession>();
    engine_->enqueueRemove(userId_, enrollmentIds, [weak](std::vector<int32_t> removed) {
        if (auto self = weak.lock(); self && !self->isClosed() && self->cb_) {
            self->cb_->onEnrollmentsRemoved(removed);
        }
    });
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus QtiSession::getAuthenticatorId() {
    if (isClosed()) return ndk::ScopedAStatus::ok();
    std::weak_ptr<QtiSession> weak = ref<QtiSession>();
    engine_->enqueueGetAuthenticatorId(userId_, [weak](int64_t authId) {
        if (auto self = weak.lock(); self && !self->isClosed() && self->cb_) {
            self->cb_->onAuthenticatorIdRetrieved(authId);
        }
    });
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus QtiSession::invalidateAuthenticatorId() {
    if (isClosed()) return ndk::ScopedAStatus::ok();
    std::weak_ptr<QtiSession> weak = ref<QtiSession>();
    engine_->enqueueInvalidateAuthenticatorId(userId_, [weak](int64_t newAuthId) {
        if (auto self = weak.lock(); self && !self->isClosed() && self->cb_) {
            self->cb_->onAuthenticatorIdInvalidated(newAuthId);
        }
    });
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus QtiSession::resetLockout(const keymaster::HardwareAuthToken& /*hat*/) {
    if (isClosed()) return ndk::ScopedAStatus::ok();
    clearLockout(true);
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus QtiSession::close() {
    if (closed_.exchange(true, std::memory_order_acq_rel)) {
        return ndk::ScopedAStatus::ok();
    }
    LOG(INFO) << "Closing session userId=" << userId_;
    engine_->cancelActive();
    stopLockoutTimer();
    auto cb = cb_;
    engine_->enqueueFlush([cb]() {
        if (cb) cb->onSessionClosed();
    });
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus QtiSession::onPointerDown(int32_t /*pointerId*/, int32_t /*x*/, int32_t /*y*/,
                                             float /*minor*/, float /*major*/) {
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus QtiSession::onPointerUp(int32_t /*pointerId*/) {
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus QtiSession::onUiReady() {
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus QtiSession::authenticateWithContext(
        int64_t operationId, const common::OperationContext& /*context*/,
        std::shared_ptr<common::ICancellationSignal>* out) {
    return authenticate(operationId, out);
}

ndk::ScopedAStatus QtiSession::enrollWithContext(
        const keymaster::HardwareAuthToken& hat, const common::OperationContext& /*context*/,
        std::shared_ptr<common::ICancellationSignal>* out) {
    return enroll(hat, out);
}

ndk::ScopedAStatus QtiSession::detectInteractionWithContext(
        const common::OperationContext& /*context*/,
        std::shared_ptr<common::ICancellationSignal>* out) {
    return detectInteraction(out);
}

ndk::ScopedAStatus QtiSession::onPointerDownWithContext(const PointerContext& /*context*/) {
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus QtiSession::onPointerUpWithContext(const PointerContext& /*context*/) {
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus QtiSession::onContextChanged(const common::OperationContext& /*context*/) {
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus QtiSession::onPointerCancelWithContext(const PointerContext& /*context*/) {
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus QtiSession::setIgnoreDisplayTouches(bool /*shouldIgnore*/) {
    return ndk::ScopedAStatus::ok();
}

}  // namespace aidl::android::hardware::biometrics::fingerprint::qti
