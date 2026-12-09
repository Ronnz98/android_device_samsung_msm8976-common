/*
 * Copyright (C) 2026 The LineageOS Project
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#pragma once

#include "LockoutTracker.h"
#include "bauth_engine.h"

#include <aidl/android/hardware/biometrics/common/BnCancellationSignal.h>
#include <aidl/android/hardware/biometrics/fingerprint/BnSession.h>
#include <aidl/android/hardware/biometrics/fingerprint/ISessionCallback.h>
#include <android/binder_ibinder.h>

#include <atomic>
#include <condition_variable>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>

namespace aidl::android::hardware::biometrics::fingerprint::qti {

class QtiSession : public BnSession {
  public:
    QtiSession(BAuthEngine* engine, int32_t userId, std::shared_ptr<ISessionCallback> cb);
    ~QtiSession() override;

    void linkClientDeath(const std::shared_ptr<QtiSession>& self);
    bool isClosed() const { return closed_.load(std::memory_order_acquire); }

    ndk::ScopedAStatus generateChallenge() override;
    ndk::ScopedAStatus revokeChallenge(int64_t challenge) override;
    ndk::ScopedAStatus enroll(
            const keymaster::HardwareAuthToken& hat,
            std::shared_ptr<common::ICancellationSignal>* out) override;
    ndk::ScopedAStatus authenticate(
            int64_t operationId, std::shared_ptr<common::ICancellationSignal>* out) override;
    ndk::ScopedAStatus detectInteraction(
            std::shared_ptr<common::ICancellationSignal>* out) override;
    ndk::ScopedAStatus enumerateEnrollments() override;
    ndk::ScopedAStatus removeEnrollments(const std::vector<int32_t>& enrollmentIds) override;
    ndk::ScopedAStatus getAuthenticatorId() override;
    ndk::ScopedAStatus invalidateAuthenticatorId() override;
    ndk::ScopedAStatus resetLockout(const keymaster::HardwareAuthToken& hat) override;
    ndk::ScopedAStatus close() override;
    ndk::ScopedAStatus onPointerDown(int32_t pointerId, int32_t x, int32_t y, float minor,
                                     float major) override;
    ndk::ScopedAStatus onPointerUp(int32_t pointerId) override;
    ndk::ScopedAStatus onUiReady() override;
    ndk::ScopedAStatus authenticateWithContext(
            int64_t operationId, const common::OperationContext& context,
            std::shared_ptr<common::ICancellationSignal>* out) override;
    ndk::ScopedAStatus enrollWithContext(
            const keymaster::HardwareAuthToken& hat, const common::OperationContext& context,
            std::shared_ptr<common::ICancellationSignal>* out) override;
    ndk::ScopedAStatus detectInteractionWithContext(
            const common::OperationContext& context,
            std::shared_ptr<common::ICancellationSignal>* out) override;
    ndk::ScopedAStatus onPointerDownWithContext(const PointerContext& context) override;
    ndk::ScopedAStatus onPointerUpWithContext(const PointerContext& context) override;
    ndk::ScopedAStatus onContextChanged(const common::OperationContext& context) override;
    ndk::ScopedAStatus onPointerCancelWithContext(const PointerContext& context) override;
    ndk::ScopedAStatus setIgnoreDisplayTouches(bool shouldIgnore) override;

  private:
    class CancellationSignal : public common::BnCancellationSignal {
      public:
        CancellationSignal(BAuthEngine* engine, std::shared_ptr<CancelToken> token)
            : engine_(engine), token_(std::move(token)) {}
        ndk::ScopedAStatus cancel() override;

      private:
        BAuthEngine* engine_;
        std::shared_ptr<CancelToken> token_;
    };

    static void onClientDied(void* cookie);
    static void onDeathCookieUnlinked(void* cookie);

    bool checkAndNotifyLockout();
    void clearLockout(bool clearAttemptCounter);
    void scheduleLockoutTimer(int64_t durationMs);
    void stopLockoutTimer();
    void lockoutTimerLoop();
    void notifyAuthSucceeded(int32_t fid, const hw_auth_token_t& hat);

    BAuthEngine* engine_;
    const int32_t userId_;
    std::shared_ptr<ISessionCallback> cb_;
    int32_t cbInterfaceVersion_ = 1;
    std::atomic<bool> closed_{false};

    std::mutex lockoutMutex_;
    std::condition_variable lockoutCv_;
    LockoutTracker lockout_;
    bool lockoutTimerArmed_ = false;
    bool lockoutTimerStop_ = false;
    int64_t lockoutTimerDelayMs_ = 0;
    std::thread lockoutThread_;

    AIBinder_DeathRecipient* deathRecipient_ = nullptr;
};

}  // namespace aidl::android::hardware::biometrics::fingerprint::qti
