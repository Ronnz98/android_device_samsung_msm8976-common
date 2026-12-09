/*
 * Copyright (C) 2026 The LineageOS Project
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#pragma once

#include "bauth_tz.h"
#include "template_store.h"
#include "vfsspi_sensor.h"

#include <aidl/android/hardware/biometrics/fingerprint/AcquiredInfo.h>
#include <aidl/android/hardware/biometrics/fingerprint/Error.h>
#include <hardware/hw_auth_token.h>

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace aidl::android::hardware::biometrics::fingerprint::qti {

struct CancelToken {
    std::atomic<bool> canceled{false};
};

// Reconstructed single-worker fingerprint engine replacing libbauthserver.so.
// Serializes all /dev/vfsspi and QSEE TA operations on one dedicated worker thread,
// copies hw_auth_token_t by value (eliminating the legacy BAuthService::enroll stack
// use-after-return race), and unloads securefp cleanly when idle.
class BAuthEngine {
  public:
    struct AuthCallbacks {
        std::function<void(AcquiredInfo, int32_t)> onAcquired;
        std::function<void(Error, int32_t)> onError;
        std::function<void(int32_t fid, const hw_auth_token_t& hat)> onSucceeded;
        // Returns true if authentication should stop immediately (e.g. lockout entered).
        std::function<bool()> onFailed;
    };

    struct EnrollCallbacks {
        std::function<void(AcquiredInfo, int32_t)> onAcquired;
        std::function<void(Error, int32_t)> onError;
        std::function<void(int32_t fid, int32_t remaining)> onProgress;
    };

    BAuthEngine();
    ~BAuthEngine();

    BAuthEngine(const BAuthEngine&) = delete;
    BAuthEngine& operator=(const BAuthEngine&) = delete;

    bool initialize();
    void shutdown();

    void cancelOperation(const std::shared_ptr<CancelToken>& token);
    void cancelActive();

    void enqueueSetActiveGroup(int32_t userId);
    void enqueueGenerateChallenge(std::function<void(int64_t challenge)> onDone);
    void enqueueRevokeChallenge(int64_t challenge, std::function<void(int64_t challenge)> onDone);
    void enqueueEnroll(int32_t userId, hw_auth_token_t hatByValue,
                       std::shared_ptr<CancelToken> cancel, EnrollCallbacks cb);
    void enqueueAuthenticate(int32_t userId, int64_t operationId,
                             std::shared_ptr<CancelToken> cancel, AuthCallbacks cb);
    void enqueueEnumerate(int32_t userId, std::function<void(std::vector<int32_t>)> onDone);
    void enqueueRemove(int32_t userId, std::vector<int32_t> enrollmentIds,
                       std::function<void(std::vector<int32_t>)> onDone);
    void enqueueGetAuthenticatorId(int32_t userId, std::function<void(int64_t)> onDone);
    void enqueueInvalidateAuthenticatorId(int32_t userId, std::function<void(int64_t)> onDone);
    void enqueueFlush(std::function<void()> onDone);

    const std::string& sensorNameString() const { return sensorNameStr_; }

  private:
    enum class Phase {
        Prepare = 0,
        Enroll = 1,
        Identify = 2,
        Control = 5,
    };

    enum class SubPhase {
        Init = 0,
        Do = 1,
        Final = 2,
    };

    enum class OpcodeAction {
        Continue = 0,
        Done = 1,
        Error = 2,
        Canceled = 3,
    };

    struct Task {
        std::shared_ptr<CancelToken> cancel;
        std::function<void()> run;
    };

    void workerLoop();
    void postTask(std::function<void()> fn, std::shared_ptr<CancelToken> cancel = nullptr);

    void detectSensorTypeOnBoot();
    bool ensureSessionPrepared(int32_t prepareMode);
    int32_t runCommonPrepare(int32_t prepareMode);
    void closeSessionAndPowerDown();

    OpcodeAction handleOpcode(uint32_t* opcode, int32_t funcRetVal, Phase phase, SubPhase subPhase,
                              uint32_t timeoutMs, const std::shared_ptr<CancelToken>& cancel,
                              int64_t deadlineMs, bool* captureCompleted,
                              const std::function<void(AcquiredInfo, int32_t)>& onAcquired);

    int32_t runControlOpLoop(uint32_t ctrlOp, const char* userId, const void* inBuf, uint32_t inLen,
                             std::vector<uint8_t>* outBuf, uint32_t outCap);
    int32_t sendStorePath(int32_t userId);
    bool refreshAuthenticatorId(int32_t userId, const std::vector<uint8_t>& secAuthId);
    std::vector<int32_t> enumerateValidatedFids(int32_t userId);
    static std::vector<int32_t> parseIdList(const std::string& idList);
    static void mapQualityToAcquired(uint32_t qualityMask, AcquiredInfo* outInfo,
                                     int32_t* outVendorCode);

    void doSetActiveGroup(int32_t userId);
    void doGenerateChallenge(const std::function<void(int64_t)>& onDone);
    void doRevokeChallenge(int64_t challenge, const std::function<void(int64_t)>& onDone);
    void doEnroll(int32_t userId, const hw_auth_token_t& hat,
                  const std::shared_ptr<CancelToken>& cancel, const EnrollCallbacks& cb);
    void doAuthenticate(int32_t userId, int64_t operationId,
                        const std::shared_ptr<CancelToken>& cancel, const AuthCallbacks& cb);
    void doRemove(int32_t userId, const std::vector<int32_t>& ids,
                  const std::function<void(std::vector<int32_t>)>& onDone);
    void doInvalidateAuthenticatorId(int32_t userId, const std::function<void(int64_t)>& onDone);

    VfsspiSensor sensor_;
    BAuthTzClient tz_;
    TemplateStore store_;

    uint32_t sensorTlId_ = BAuthTzClient::kTlIdSecureFp;
    uint32_t sensorNameCode_ = BAuthTzClient::kSensorNameViper;
    std::string sensorNameStr_ = "VIPER";
    int32_t admEnabled_ = 0;
    bool hwOutOfOrder_ = false;
    bool inEnrollSession_ = false;

    int32_t activeUserId_ = -1;
    uint64_t authenticatorId_ = 0;

    std::mutex queueMutex_;
    std::condition_variable queueCv_;
    std::deque<Task> queue_;
    std::shared_ptr<CancelToken> activeCancel_;
    bool stopping_ = false;
    std::thread worker_;
};

}  // namespace aidl::android::hardware::biometrics::fingerprint::qti
