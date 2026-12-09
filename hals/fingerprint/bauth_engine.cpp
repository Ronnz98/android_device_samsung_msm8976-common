/*
 * Copyright (C) 2026 The LineageOS Project
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#define LOG_TAG "fingerprint-qti-engine"

#include "bauth_engine.h"

#include <android-base/logging.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstring>
#include <limits>

namespace aidl::android::hardware::biometrics::fingerprint::qti {
namespace {

constexpr auto kIdleUnloadDelay = std::chrono::seconds(5);
constexpr int64_t kEnrollTimeoutMs = 60 * 1000;
constexpr int64_t kFinalLoopTimeoutMs = 5 * 1000;
constexpr uint32_t kEnrollModeDefault = 7;  // Observed at FPBAuthService::enroll (0x24020).
constexpr uint32_t kMaxPrepareResets = 5;
constexpr uint32_t kMaxPrepareHmacRetries = 3;

// Opcodes returned by securefp commands (FPBAuthService::check_opcode @ 0x20058).
constexpr uint32_t kOpDone = 0;
constexpr uint32_t kOpStart = 1;
constexpr uint32_t kOpPrepareFresh = 2;
constexpr uint32_t kOpNotifyRemoveFinger = 3;
constexpr uint32_t kOpWaitInterrupt = 4;
constexpr uint32_t kOpFingerDown = 5;
constexpr uint32_t kOpImageCaptured = 6;
constexpr uint32_t kOpSleep = 7;
constexpr uint32_t kOpResetSensor = 8;
constexpr uint32_t kOpPowerCycleSensor = 9;
constexpr uint32_t kOpPrepareWarm = 0x24;
constexpr uint32_t kOpWaitTimeout = 0x28;
constexpr uint32_t kOpDeviceReadyOn = 0x29;
constexpr uint32_t kOpDeviceReadyOff = 0x2a;
constexpr uint32_t kOpNop = 0x33;

// Exact finger_image_quality_map table from libbauthserver.so @ 0x40010.
struct QualityEntry {
    uint32_t mask;
    uint32_t legacyCode;
};

constexpr QualityEntry kQualityMap[] = {
        {0x08000000u, 1},     // FINGERPRINT_ACQUIRED_PARTIAL
        {0x01000000u, 1001},  // VENDOR + 1 (wet / partial quality)
        {0x00002000u, 3},     // FINGERPRINT_ACQUIRED_IMAGER_DIRTY
        {0x00000100u, 4},     // FINGERPRINT_ACQUIRED_TOO_SLOW
        {0x00000008u, 1002},  // VENDOR + 2 (light / short touch)
        {0x00000002u, 5},     // FINGERPRINT_ACQUIRED_TOO_FAST
        {0x80000000u, 2},     // FINGERPRINT_ACQUIRED_INSUFFICIENT
};

int64_t monotonicMs() {
    struct timespec ts {};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<int64_t>(ts.tv_sec) * 1000LL + (ts.tv_nsec / 1000000LL);
}

uint64_t readBe64(const uint8_t* p) {
    return (static_cast<uint64_t>(p[0]) << 56) | (static_cast<uint64_t>(p[1]) << 48) |
           (static_cast<uint64_t>(p[2]) << 40) | (static_cast<uint64_t>(p[3]) << 32) |
           (static_cast<uint64_t>(p[4]) << 24) | (static_cast<uint64_t>(p[5]) << 16) |
           (static_cast<uint64_t>(p[6]) << 8) | static_cast<uint64_t>(p[7]);
}

bool isCanceled(const std::shared_ptr<CancelToken>& token) {
    return token && token->canceled.load(std::memory_order_acquire);
}

bool sleepInterruptibleMs(uint32_t ms, const std::shared_ptr<CancelToken>& cancel) {
    if (ms == 0) return !isCanceled(cancel);
    const int64_t end = monotonicMs() + static_cast<int64_t>(ms);
    while (!isCanceled(cancel)) {
        const int64_t rem = end - monotonicMs();
        if (rem <= 0) return true;
        const useconds_t chunk = static_cast<useconds_t>(std::min<int64_t>(rem, 20) * 1000LL);
        ::usleep(chunk);
    }
    return false;
}

}  // namespace

BAuthEngine::BAuthEngine() = default;

BAuthEngine::~BAuthEngine() {
    shutdown();
}

bool BAuthEngine::initialize() {
    const std::string sysfsName = VfsspiSensor::readSysfsSensorName();
    if (sysfsName.rfind("VIPER", 0) == 0 || sysfsName.empty()) {
        sensorNameCode_ = BAuthTzClient::kSensorNameViper;
        sensorTlId_ = BAuthTzClient::kTlIdSecureFp;
        sensorNameStr_ = "VIPER";
    } else if (sysfsName.rfind("NAMSAN", 0) == 0) {
        sensorNameCode_ = 6;
        sensorTlId_ = 5;
        sensorNameStr_ = "NAMSAN";
    } else if (sysfsName.rfind("CPID", 0) == 0) {
        sensorNameCode_ = 7;
        sensorTlId_ = 6;
        sensorNameStr_ = "CPID";
    } else {
        LOG(WARNING) << "Unknown sysfs sensor name '" << sysfsName << "', defaulting to VIPER";
        sensorNameCode_ = BAuthTzClient::kSensorNameViper;
        sensorTlId_ = BAuthTzClient::kTlIdSecureFp;
        sensorNameStr_ = "VIPER";
    }
    admEnabled_ = VfsspiSensor::readSysfsAdm();

    if (!sensor_.open()) {
        LOG(ERROR) << "Failed to open /dev/vfsspi";
        return false;
    }

    uint32_t orient = 0;
    if (sensor_.getSensorOrientation(&orient)) {
        LOG(INFO) << "Sensor=" << sensorNameStr_ << " tlId=" << sensorTlId_
                  << " orient=" << orient << " adm=" << admEnabled_;
    }

    detectSensorTypeOnBoot();

    stopping_ = false;
    worker_ = std::thread(&BAuthEngine::workerLoop, this);
    return true;
}

void BAuthEngine::shutdown() {
    {
        std::lock_guard<std::mutex> lock(queueMutex_);
        if (stopping_ && !worker_.joinable()) {
            sensor_.close();
            return;
        }
        stopping_ = true;
        if (activeCancel_) {
            activeCancel_->canceled.store(true, std::memory_order_release);
        }
        for (auto& task : queue_) {
            if (task.cancel) {
                task.cancel->canceled.store(true, std::memory_order_release);
            }
        }
        queue_.clear();
    }
    sensor_.signalCancel();
    queueCv_.notify_all();
    if (worker_.joinable()) {
        worker_.join();
    }
    inEnrollSession_ = false;
    closeSessionAndPowerDown();
    sensor_.close();
}

void BAuthEngine::detectSensorTypeOnBoot() {
    int32_t typeCheck = VfsspiSensor::readSysfsTypeCheck();
    if (typeCheck >= 0) {
        std::string saved;
        if (store_.readSensorType(&saved) != TemplateStore::Status::Ok) {
            store_.writeSensorType(sensorNameStr_);
        }
        LOG(INFO) << "Sensor type already initialized in sysfs: " << typeCheck;
        return;
    }

    int32_t detected = -1;
    if (sensor_.deviceControl(true)) {
        if (tz_.openSession(sensorTlId_) == 0) {
            if (sensor_.reset()) {
                int32_t rc = tz_.typeCheck(sensorNameCode_, &detected);
                if (rc != 0) {
                    LOG(WARNING) << "BAuth_Type_Check first attempt failed: " << rc
                                 << ", retrying";
                    rc = tz_.typeCheck(sensorNameCode_, &detected);
                }
                if (rc == 0 && detected >= 0 && detected <= 6) {
                    LOG(INFO) << "BAuth_Type_Check detected type=" << detected;
                    sensor_.setSensorType(detected);
                    std::string saved;
                    if (store_.readSensorType(&saved) != TemplateStore::Status::Ok) {
                        store_.writeSensorType(sensorNameStr_);
                    }
                } else {
                    LOG(WARNING) << "BAuth_Type_Check failed (rc=" << rc
                                 << ", detected=" << detected << ")";
                }
            }
            tz_.closeSession();
        }
        sensor_.deviceControl(false);
    }
}

void BAuthEngine::postTask(std::function<void()> fn, std::shared_ptr<CancelToken> cancel) {
    {
        std::lock_guard<std::mutex> lock(queueMutex_);
        if (stopping_) return;
        queue_.push_back(Task{.cancel = std::move(cancel), .run = std::move(fn)});
    }
    queueCv_.notify_one();
}

void BAuthEngine::cancelOperation(const std::shared_ptr<CancelToken>& token) {
    if (!token) return;
    token->canceled.store(true, std::memory_order_release);
    std::lock_guard<std::mutex> lock(queueMutex_);
    if (activeCancel_ == token) {
        sensor_.signalCancel();
    }
}

void BAuthEngine::cancelActive() {
    std::lock_guard<std::mutex> lock(queueMutex_);
    if (activeCancel_) {
        activeCancel_->canceled.store(true, std::memory_order_release);
        sensor_.signalCancel();
    }
}

void BAuthEngine::workerLoop() {
    for (;;) {
        Task task;
        {
            std::unique_lock<std::mutex> lock(queueMutex_);
            if (queue_.empty() && !stopping_) {
                if (tz_.isOpen() && !inEnrollSession_) {
                    if (queueCv_.wait_for(lock, kIdleUnloadDelay, [this]() {
                            return stopping_ || !queue_.empty();
                        }) == false) {
                        // Idle timeout reached: unload securefp and power down sensor SPI.
                        lock.unlock();
                        closeSessionAndPowerDown();
                        continue;
                    }
                } else {
                    queueCv_.wait(lock, [this]() { return stopping_ || !queue_.empty(); });
                }
            }
            if (stopping_) break;
            if (queue_.empty()) continue;
            task = std::move(queue_.front());
            queue_.pop_front();
            activeCancel_ = task.cancel;
            sensor_.clearCancel();
            if (activeCancel_ && activeCancel_->canceled.load(std::memory_order_acquire)) {
                sensor_.signalCancel();
            }
        }

        task.run();

        {
            std::lock_guard<std::mutex> lock(queueMutex_);
            activeCancel_.reset();
            sensor_.clearCancel();
        }
    }
}

bool BAuthEngine::ensureSessionPrepared(int32_t prepareMode) {
    if (hwOutOfOrder_) {
        LOG(ERROR) << "Sensor marked out of order";
        return false;
    }
    if (tz_.isOpen()) return true;

    if (!sensor_.deviceControl(true)) {
        LOG(ERROR) << "sensor deviceControl(true) failed";
        return false;
    }
    int32_t rc = tz_.openSession(sensorTlId_);
    if (rc != 0) {
        LOG(ERROR) << "tz openSession failed: " << rc;
        sensor_.deviceControl(false);
        return false;
    }
    if (!sensor_.reset()) {
        LOG(ERROR) << "sensor post-open reset failed";
        tz_.closeSession();
        sensor_.deviceControl(false);
        return false;
    }
    rc = runCommonPrepare(prepareMode);
    if (rc != 0) {
        LOG(ERROR) << "runCommonPrepare(" << prepareMode << ") failed: " << rc;
        tz_.closeSession();
        sensor_.deviceControl(false);
        return false;
    }
    return true;
}

int32_t BAuthEngine::runCommonPrepare(int32_t prepareMode) {
    std::vector<uint8_t> inCalib;
    uint32_t initialOp = kOpPrepareFresh;
    if (store_.readCalibration(&inCalib) == TemplateStore::Status::Ok && !inCalib.empty()) {
        initialOp = (prepareMode == 0) ? kOpPrepareWarm : kOpStart;
    } else {
        inCalib.clear();
        initialOp = kOpPrepareFresh;
    }

    const bool strictTimeout = (prepareMode == 0 || prepareMode == 5 || prepareMode == 6 ||
                                prepareMode == 7);
    uint32_t opcode = initialOp;
    uint32_t resetCount = 0;
    uint32_t hmacRetries = 0;
    std::vector<uint8_t> outCalib;
    int32_t rc = 0;

    for (;;) {
        if (rc == BAuthTzClient::kErrHmac) {
            if (++hmacRetries > kMaxPrepareHmacRetries) {
                LOG(ERROR) << "common_prepare exceeded HMAC retries";
                return rc;
            }
            LOG(WARNING) << "common_prepare calibration HMAC mismatch, recalibrating";
            inCalib.clear();
            initialOp = kOpPrepareFresh;
            opcode = initialOp;
        } else if (opcode != kOpWaitInterrupt && opcode != kOpWaitTimeout) {
            opcode = initialOp;
        }

        uint32_t timeoutMs = 0;
        rc = tz_.prepare(&opcode, inCalib, &outCalib, &timeoutMs);

        if (strictTimeout) {
            if (opcode == kOpResetSensor || opcode == kOpPowerCycleSensor) {
                ++resetCount;
                LOG(WARNING) << "common_prepare sensor reset opcode=" << opcode
                             << " count=" << resetCount;
            }
            if (resetCount > kMaxPrepareResets || timeoutMs >= 500) {
                LOG(ERROR) << "common_prepare aborting (resets=" << resetCount
                           << ", timeout=" << timeoutMs << ")";
                sensor_.setDrdyInterrupt(false);
                tz_.cancel(BAuthTzClient::kCancelNormal);
                return BAuthTzClient::kErrSensorRecovery;
            }
        }

        OpcodeAction act =
                handleOpcode(&opcode, rc, Phase::Prepare, SubPhase::Init, timeoutMs, nullptr, 0,
                             nullptr, nullptr);
        if (act == OpcodeAction::Done) break;
        if (act != OpcodeAction::Continue) return rc != 0 ? rc : -1;
    }

    if (!outCalib.empty()) {
        if (TemplateStore::isValidSealedBlob(outCalib)) {
            if (store_.writeCalibration(outCalib) != TemplateStore::Status::Ok) {
                LOG(WARNING) << "Failed to persist updated calib.dat";
            }
        } else {
            LOG(WARNING) << "Ignoring invalid calib.dat blob size=" << outCalib.size();
        }
    }
    return rc;
}

void BAuthEngine::closeSessionAndPowerDown() {
    if (!tz_.isOpen()) return;

    std::vector<uint8_t> inCalib;
    store_.readCalibration(&inCalib);
    std::vector<uint8_t> outCalib;
    int32_t rc = runControlOpLoop(BAuthTzClient::kCtrlCleanup, nullptr,
                                  inCalib.empty() ? nullptr : inCalib.data(),
                                  static_cast<uint32_t>(inCalib.size()), &outCalib,
                                  BAuthTzClient::kMaxCalibLen);
    if (rc == 0 && !outCalib.empty()) {
        if (TemplateStore::isValidSealedBlob(outCalib)) {
            store_.writeCalibration(outCalib);
        } else {
            LOG(WARNING) << "Cleanup returned invalid calib.dat size=" << outCalib.size();
        }
    }

    tz_.closeSession();
    sensor_.setDrdyInterrupt(false);
    sensor_.deviceControl(false);
}

BAuthEngine::OpcodeAction BAuthEngine::handleOpcode(
        uint32_t* opcode, int32_t funcRetVal, Phase phase, SubPhase subPhase, uint32_t timeoutMs,
        const std::shared_ptr<CancelToken>& cancel, int64_t deadlineMs, bool* captureCompleted,
        const std::function<void(AcquiredInfo, int32_t)>& onAcquired) {
    if (funcRetVal != 0) {
        if ((phase == Phase::Enroll || phase == Phase::Identify) &&
            funcRetVal == BAuthTzClient::kErrBadQuality && *opcode == kOpDone) {
            if (captureCompleted) *captureCompleted = false;
            return OpcodeAction::Error;
        }
        if (phase == Phase::Prepare && funcRetVal == BAuthTzClient::kErrHmac) {
            return OpcodeAction::Continue;
        }
        if (funcRetVal == BAuthTzClient::kErrSensorRecovery) {
            hwOutOfOrder_ = true;
        }
        LOG(ERROR) << "TA error ret=" << funcRetVal << " phase=" << static_cast<int>(phase)
                   << " opcode=" << *opcode;
        return OpcodeAction::Error;
    }

    switch (*opcode) {
        case kOpDone:
            return OpcodeAction::Done;

        case kOpNotifyRemoveFinger: {
            if (!sensor_.setDrdyInterrupt(true)) return OpcodeAction::Error;
            WaitResult wr = WaitResult::Interrupt;
            if (timeoutMs != 0) {
                uint32_t waitMs = timeoutMs;
                if (deadlineMs > 0) {
                    int64_t rem = deadlineMs - monotonicMs();
                    if (rem <= 0) {
                        sensor_.setDrdyInterrupt(false);
                        return OpcodeAction::Canceled;
                    }
                    if (waitMs == std::numeric_limits<uint32_t>::max() ||
                        static_cast<int64_t>(waitMs) > rem) {
                        waitMs = static_cast<uint32_t>(rem);
                    }
                }
                wr = sensor_.waitInterrupt(waitMs);
            }
            if (!sensor_.setDrdyInterrupt(false)) return OpcodeAction::Error;
            if (wr == WaitResult::Canceled || isCanceled(cancel)) {
                tz_.cancel(BAuthTzClient::kCancelNormal);
                return OpcodeAction::Canceled;
            }
            if (wr == WaitResult::Error) return OpcodeAction::Error;
            return OpcodeAction::Continue;
        }

        case kOpWaitInterrupt: {
            bool intOk = sensor_.setDrdyInterrupt(true);
            sensor_.setSpiClock(false);  // Release SPI clock while waiting on DRDY IRQ.
            if (!intOk) {
                sensor_.setSpiClock(true);
                return OpcodeAction::Error;
            }

            WaitResult wr = WaitResult::Timeout;
            if (timeoutMs != 0) {
                uint32_t waitMs = timeoutMs;
                if (deadlineMs > 0) {
                    int64_t rem = deadlineMs - monotonicMs();
                    if (rem <= 0) {
                        sensor_.setDrdyInterrupt(false);
                        sensor_.setSpiClock(true);
                        tz_.cancel(BAuthTzClient::kCancelNormal);
                        return OpcodeAction::Canceled;
                    }
                    if (waitMs == std::numeric_limits<uint32_t>::max() ||
                        static_cast<int64_t>(waitMs) > rem) {
                        waitMs = static_cast<uint32_t>(rem);
                    }
                }
                wr = sensor_.waitInterrupt(waitMs);
            }

            sensor_.setSpiClock(true);
            bool disOk = sensor_.setDrdyInterrupt(false);
            if (wr == WaitResult::Canceled || isCanceled(cancel)) {
                tz_.cancel(BAuthTzClient::kCancelNormal);
                return OpcodeAction::Canceled;
            }
            if (!disOk || wr == WaitResult::Error) return OpcodeAction::Error;

            if (wr == WaitResult::Timeout) {
                if (deadlineMs > 0 && monotonicMs() >= deadlineMs) {
                    tz_.cancel(BAuthTzClient::kCancelNormal);
                    return OpcodeAction::Canceled;
                }
                if (phase == Phase::Prepare ||
                    ((phase == Phase::Enroll || phase == Phase::Identify) &&
                     subPhase == SubPhase::Init)) {
                    *opcode = kOpWaitTimeout;
                }
            }
            return OpcodeAction::Continue;
        }

        case kOpFingerDown:
            if (onAcquired && (phase == Phase::Enroll || phase == Phase::Identify)) {
                onAcquired(AcquiredInfo::START, 0);
            }
            return OpcodeAction::Continue;

        case kOpImageCaptured:
            if (captureCompleted && (phase == Phase::Enroll || phase == Phase::Identify)) {
                *captureCompleted = true;
            }
            return OpcodeAction::Continue;

        case kOpSleep: {
            uint32_t ms = timeoutMs;
            if (subPhase == SubPhase::Final && ms == 0) {
                ms = 100;
            }
            if (!sleepInterruptibleMs(ms, cancel)) {
                sensor_.setDrdyInterrupt(false);
                tz_.cancel(BAuthTzClient::kCancelNormal);
                return OpcodeAction::Canceled;
            }
            return OpcodeAction::Continue;
        }

        case kOpResetSensor:
            if (!sensor_.reset()) return OpcodeAction::Error;
            if (isCanceled(cancel) || !sleepInterruptibleMs(timeoutMs, cancel)) {
                tz_.cancel(BAuthTzClient::kCancelNormal);
                return OpcodeAction::Canceled;
            }
            return OpcodeAction::Continue;

        case kOpPowerCycleSensor:
            if (!sensor_.powerControl(false)) return OpcodeAction::Error;
            if (isCanceled(cancel)) {
                sensor_.powerControl(true);
                tz_.cancel(BAuthTzClient::kCancelNormal);
                return OpcodeAction::Canceled;
            }
            sleepInterruptibleMs(timeoutMs, cancel);
            if (!sensor_.powerControl(true)) return OpcodeAction::Error;
            if (isCanceled(cancel)) {
                tz_.cancel(BAuthTzClient::kCancelNormal);
                return OpcodeAction::Canceled;
            }
            return OpcodeAction::Continue;

        case kOpDeviceReadyOn:
        case kOpDeviceReadyOff:
        case kOpNop:
        case 0x3b:
        case 0x3c:
            return OpcodeAction::Continue;

        default:
            LOG(ERROR) << "Unsupported securefp opcode: " << *opcode;
            return OpcodeAction::Error;
    }
}

int32_t BAuthEngine::runControlOpLoop(uint32_t ctrlOp, const char* userId, const void* inBuf,
                                      uint32_t inLen, std::vector<uint8_t>* outBuf,
                                      uint32_t outCap) {
    int32_t rc = 0;
    for (;;) {
        uint32_t op = ctrlOp;
        rc = tz_.controlOp(&op, userId, inBuf, inLen, outBuf, outCap);
        OpcodeAction act =
                handleOpcode(&op, rc, Phase::Control, SubPhase::Init, 0, nullptr, 0, nullptr,
                             nullptr);
        if (act != OpcodeAction::Continue) break;
    }
    return rc;
}

int32_t BAuthEngine::sendStorePath(int32_t userId) {
    std::array<char, BAuthTzClient::kMaxStorePathLen> buf{};
    const std::string path = TemplateStore::tzStorePath(userId);
    const size_t n = std::min(path.size(), buf.size() - 1);
    std::memcpy(buf.data(), path.data(), n);
    return runControlOpLoop(BAuthTzClient::kCtrlSendStorePath, nullptr, buf.data(),
                            static_cast<uint32_t>(buf.size()), nullptr, 0);
}

bool BAuthEngine::refreshAuthenticatorId(int32_t userId, const std::vector<uint8_t>& secAuthId) {
    if (secAuthId.empty()) return false;
    const std::string uid = TemplateStore::userIdString(userId);
    std::vector<uint8_t> out;
    uint32_t op = BAuthTzClient::kCtrlGetAuthId;
    int32_t rc = tz_.controlOp(&op, uid.c_str(), secAuthId.data(),
                               static_cast<uint32_t>(secAuthId.size()), &out, 8);
    if (rc != 0 || out.size() != 8) {
        LOG(ERROR) << "GET_AUTH_ID failed: rc=" << rc << " size=" << out.size();
        return false;
    }
    authenticatorId_ = readBe64(out.data());
    return true;
}

std::vector<int32_t> BAuthEngine::parseIdList(const std::string& idList) {
    std::vector<int32_t> ids;
    int32_t cur = 0;
    bool inNum = false;
    for (char c : idList) {
        if (c >= '0' && c <= '9') {
            cur = cur * 10 + (c - '0');
            inNum = true;
        } else if (c == ':' || c == '\0') {
            if (inNum && cur >= 1 && cur <= static_cast<int32_t>(TemplateStore::kMaxEnrollments)) {
                if (std::find(ids.begin(), ids.end(), cur) == ids.end()) {
                    ids.push_back(cur);
                }
            }
            cur = 0;
            inNum = false;
            if (c == '\0') break;
        }
    }
    if (inNum && cur >= 1 && cur <= static_cast<int32_t>(TemplateStore::kMaxEnrollments)) {
        if (std::find(ids.begin(), ids.end(), cur) == ids.end()) {
            ids.push_back(cur);
        }
    }
    std::sort(ids.begin(), ids.end());
    return ids;
}

void BAuthEngine::mapQualityToAcquired(uint32_t qualityMask, AcquiredInfo* outInfo,
                                       int32_t* outVendorCode) {
    *outVendorCode = 0;
    for (const auto& entry : kQualityMap) {
        if ((qualityMask & entry.mask) != 0) {
            switch (entry.legacyCode) {
                case 1:
                    *outInfo = AcquiredInfo::PARTIAL;
                    return;
                case 2:
                    *outInfo = AcquiredInfo::INSUFFICIENT;
                    return;
                case 3:
                    *outInfo = AcquiredInfo::SENSOR_DIRTY;
                    return;
                case 4:
                    *outInfo = AcquiredInfo::TOO_SLOW;
                    return;
                case 5:
                    *outInfo = AcquiredInfo::TOO_FAST;
                    return;
                default:
                    *outInfo = AcquiredInfo::VENDOR;
                    *outVendorCode = static_cast<int32_t>(entry.legacyCode - 1000);
                    return;
            }
        }
    }
    *outInfo = AcquiredInfo::INSUFFICIENT;
}

std::vector<int32_t> BAuthEngine::enumerateValidatedFids(int32_t userId) {
    std::vector<uint8_t> allTemplates;
    std::vector<uint32_t> diskFids;
    TemplateStore::Status st = store_.readAllTemplates(userId, &allTemplates, &diskFids);
    if (st != TemplateStore::Status::Ok || allTemplates.empty()) {
        return {};
    }

    if (!ensureSessionPrepared(5)) {
        return {};
    }
    if (sendStorePath(userId) != 0) {
        LOG(ERROR) << "enumerate: sendStorePath failed";
        return {};
    }

    const std::string uid = TemplateStore::userIdString(userId);
    std::vector<uint8_t> out;
    int32_t rc = runControlOpLoop(BAuthTzClient::kCtrlGetBioIdxList, uid.c_str(),
                                  allTemplates.data(), static_cast<uint32_t>(allTemplates.size()),
                                  &out, BAuthTzClient::kMaxMultiTemplateLen);
    if (rc != 0 || out.empty()) {
        LOG(WARNING) << "enumerate: securefp returned rc=" << rc << " len=" << out.size();
        return {};
    }
    return parseIdList(std::string(reinterpret_cast<const char*>(out.data()), out.size()));
}

void BAuthEngine::doSetActiveGroup(int32_t userId) {
    if (activeUserId_ != userId) {
        authenticatorId_ = 0;
        tz_.clearCachedHmacKey();
        activeUserId_ = userId;
    }

    if (!ensureSessionPrepared(7)) {
        LOG(ERROR) << "setActiveGroup(" << userId << "): prepare failed";
        return;
    }

    const std::string uid = TemplateStore::userIdString(userId);
    std::string version;
    if (store_.readVersion(userId, &version) == TemplateStore::Status::NotFound) {
        std::vector<uint8_t> secAuthId;
        if (store_.readSecAuthId(userId, &secAuthId) != TemplateStore::Status::Ok) {
            uint32_t op = BAuthTzClient::kCtrlSaveSecAuthId;
            int32_t rc = tz_.controlOp(&op, uid.c_str(), nullptr, 0, &secAuthId,
                                       BAuthTzClient::kMaxControlOutLen);
            if (rc == 0 && !secAuthId.empty()) {
                store_.writeSecAuthId(userId, secAuthId);
            } else {
                LOG(ERROR) << "setActiveGroup: SAVE_SECAUTH_ID failed rc=" << rc;
            }
        }
        store_.writeVersion(userId, TemplateStore::kVersionString);
    }

    std::vector<uint8_t> secAuthId;
    if (store_.readSecAuthId(userId, &secAuthId) == TemplateStore::Status::Ok) {
        refreshAuthenticatorId(userId, secAuthId);
    } else {
        uint32_t op = BAuthTzClient::kCtrlSaveSecAuthId;
        int32_t rc = tz_.controlOp(&op, uid.c_str(), nullptr, 0, &secAuthId,
                                   BAuthTzClient::kMaxControlOutLen);
        if (rc == 0 && !secAuthId.empty()) {
            store_.writeSecAuthId(userId, secAuthId);
            refreshAuthenticatorId(userId, secAuthId);
        }
    }

    int32_t kmRc = tz_.fetchHmacKeyFromKeymaster();
    if (kmRc != 0) {
        LOG(WARNING) << "setActiveGroup: initial HMAC key fetch failed: " << kmRc;
    }
    LOG(INFO) << "Active group user=" << userId << " authId=" << authenticatorId_;
}

void BAuthEngine::doGenerateChallenge(const std::function<void(int64_t)>& onDone) {
    inEnrollSession_ = true;
    uint64_t challenge = 0;
    if (ensureSessionPrepared(5)) {
        std::vector<uint8_t> out;
        int32_t rc = runControlOpLoop(BAuthTzClient::kCtrlPreEnroll, nullptr, nullptr, 0, &out, 8);
        if (rc == 0 && out.size() == 8) {
            challenge = readBe64(out.data());
        } else {
            LOG(ERROR) << "generateChallenge failed rc=" << rc << " len=" << out.size();
        }
    }
    if (onDone) onDone(static_cast<int64_t>(challenge));
}

void BAuthEngine::doRevokeChallenge(int64_t challenge,
                                    const std::function<void(int64_t)>& onDone) {
    if (tz_.isOpen()) {
        int32_t rc = runControlOpLoop(BAuthTzClient::kCtrlPostEnroll, nullptr, nullptr, 0, nullptr,
                                      0);
        if (rc != 0) {
            LOG(WARNING) << "revokeChallenge POST_ENROLL rc=" << rc;
        }
    }
    inEnrollSession_ = false;
    if (onDone) onDone(challenge);
}

void BAuthEngine::doEnroll(int32_t userId, const hw_auth_token_t& hat,
                           const std::shared_ptr<CancelToken>& cancel, const EnrollCallbacks& cb) {
    if (isCanceled(cancel)) {
        if (cb.onError) cb.onError(Error::CANCELED, 0);
        return;
    }
    if (hat.user_id == 0) {
        LOG(ERROR) << "enroll rejected: hat.user_id is 0";
        if (cb.onError) cb.onError(Error::UNABLE_TO_PROCESS, 0);
        return;
    }
    // Pick lowest free finger index in [1..kMaxEnrollments] BEFORE HAT verification
    // so controlOp(0x30/0x0c) never runs between BAuth_Hat_OP and BAuth_Enroll_Init.
    const std::vector<int32_t> existing = enumerateValidatedFids(userId);
    uint32_t fid = 0;
    for (uint32_t candidate = 1; candidate <= TemplateStore::kMaxEnrollments; ++candidate) {
        if (std::find(existing.begin(), existing.end(), static_cast<int32_t>(candidate)) ==
            existing.end()) {
            fid = candidate;
            break;
        }
    }
    if (fid == 0) {
        LOG(ERROR) << "enroll rejected: maximum " << TemplateStore::kMaxEnrollments
                   << " templates reached";
        if (cb.onError) cb.onError(Error::NO_SPACE, 0);
        return;
    }

    if (!ensureSessionPrepared(1)) {
        if (cb.onError) cb.onError(Error::HW_UNAVAILABLE, 0);
        return;
    }

    int32_t rc = tz_.ensureHmacKey();
    if (rc != 0) {
        LOG(ERROR) << "enroll ensureHmacKey failed: " << rc;
        if (cb.onError) cb.onError(Error::UNABLE_TO_PROCESS, 0);
        return;
    }

    uint32_t hatOpType = 1;
    rc = tz_.hatOp(&hatOpType, hat);
    if (rc != 0) {
        LOG(ERROR) << "enroll BAuth_Hat_OP failed: rv=" << rc;
        if (cb.onError) cb.onError(Error::UNABLE_TO_PROCESS, 0);
        return;
    }

    if (admEnabled_ != 0 && sensorTlId_ == BAuthTzClient::kTlIdSecureFp) {
        uint32_t op = BAuthTzClient::kCtrlAdmCheck;
        if (tz_.controlOp(&op, nullptr, nullptr, 0, nullptr, 0) != 0) {
            op = BAuthTzClient::kCtrlAdmCheck;
            if (tz_.controlOp(&op, nullptr, nullptr, 0, nullptr, 0) != 0) {
                LOG(ERROR) << "enroll ADM check failed";
                if (cb.onError) cb.onError(Error::HW_UNAVAILABLE, 0);
                return;
            }
        }
    }

    const std::string uid = TemplateStore::userIdString(userId);
    const std::string storePath = TemplateStore::tzStorePath(userId);
    const int64_t enrollDeadline = monotonicMs() + kEnrollTimeoutMs;
    uint32_t progressPct = 0;

    auto abortWithError = [&](Error err) {
        sensor_.setDrdyInterrupt(false);
        tz_.cancel(BAuthTzClient::kCancelNormal);
        if (cb.onError) cb.onError(err, 0);
    };

    while (progressPct < 100) {
        if (isCanceled(cancel)) {
            abortWithError(Error::CANCELED);
            return;
        }
        if (monotonicMs() >= enrollDeadline) {
            abortWithError(Error::TIMEOUT);
            return;
        }

        // Phase 1: BAuth_Enroll_Init
        uint32_t opcode = kOpStart;
        for (;;) {
            if (opcode != kOpWaitInterrupt && opcode != kOpWaitTimeout) {
                opcode = kOpStart;
            }
            uint32_t timeoutMs = 0;
            rc = tz_.enrollInit(&opcode, uid, fid, kEnrollModeDefault, storePath, &timeoutMs);
            if (rc != 0) {
                LOG(ERROR) << "enrollInit failed: " << rc;
                abortWithError(rc == BAuthTzClient::kErrEnrollReject ? Error::UNABLE_TO_PROCESS
                                                                     : Error::HW_UNAVAILABLE);
                return;
            }
            OpcodeAction act = handleOpcode(&opcode, rc, Phase::Enroll, SubPhase::Init, timeoutMs,
                                            cancel, enrollDeadline, nullptr, cb.onAcquired);
            if (act == OpcodeAction::Done) break;
            if (act == OpcodeAction::Canceled) {
                if (cb.onError) {
                    cb.onError(isCanceled(cancel) ? Error::CANCELED : Error::TIMEOUT, 0);
                }
                return;
            }
            if (act == OpcodeAction::Error) {
                abortWithError(Error::HW_UNAVAILABLE);
                return;
            }
        }

        // Phase 2: BAuth_Enroll_Do
        bool captureCompleted = false;
        BAuthTzClient::EnrollDoResult doRes;
        for (;;) {
            rc = tz_.enrollDo(kOpStart, &doRes);
            if (rc == BAuthTzClient::kErrTempFailure) {
                LOG(ERROR) << "enrollDo temp failure (0x30)";
                abortWithError(Error::UNABLE_TO_PROCESS);
                return;
            }
            if (isCanceled(cancel)) {
                abortWithError(Error::CANCELED);
                return;
            }
            uint32_t op = doRes.opcode;
            OpcodeAction act = handleOpcode(&op, rc, Phase::Enroll, SubPhase::Do, doRes.timeoutMs,
                                            cancel, enrollDeadline, &captureCompleted,
                                            cb.onAcquired);
            if (act == OpcodeAction::Canceled) {
                if (cb.onError) {
                    cb.onError(isCanceled(cancel) ? Error::CANCELED : Error::TIMEOUT, 0);
                }
                return;
            }
            if (act != OpcodeAction::Continue) break;
        }

        if (rc != 0 && rc != BAuthTzClient::kErrBadQuality &&
            rc != BAuthTzClient::kErrEnrollBadQuality) {
            LOG(ERROR) << "enrollDo fatal error: " << rc;
            abortWithError(Error::HW_UNAVAILABLE);
            return;
        }

        if (rc == 0) {
            progressPct = std::min(doRes.progressPct, 100u);
        }

        // Persist encrypted template and update authenticator_id when reaching 100%.
        if (rc == 0 && progressPct == 100) {
            if (store_.writeVersion(userId, TemplateStore::kVersionString) !=
                TemplateStore::Status::Ok) {
                abortWithError(Error::UNABLE_TO_PROCESS);
                return;
            }
            if (!TemplateStore::isValidSealedBlob(doRes.templateData)) {
                LOG(ERROR) << "enroll produced invalid template size="
                           << doRes.templateData.size();
                abortWithError(Error::UNABLE_TO_PROCESS);
                return;
            }
            TemplateStore::Status wrSt = store_.writeTemplate(userId, fid, doRes.templateData);
            if (wrSt != TemplateStore::Status::Ok) {
                LOG(ERROR) << "store_.writeTemplate failed";
                abortWithError(wrSt == TemplateStore::Status::NoSpace ? Error::NO_SPACE
                                                                      : Error::UNABLE_TO_PROCESS);
                return;
            }

            std::vector<uint8_t> secAuthId;
            uint32_t saveOp = BAuthTzClient::kCtrlSaveSecAuthId;
            int32_t authRc = tz_.controlOp(&saveOp, uid.c_str(), nullptr, 0, &secAuthId,
                                           BAuthTzClient::kMaxControlOutLen);
            if (authRc != 0 || secAuthId.empty() ||
                store_.writeSecAuthId(userId, secAuthId) != TemplateStore::Status::Ok) {
                LOG(ERROR) << "enroll failed to save sec_auth_id (rc=" << authRc << ")";
                abortWithError(Error::UNABLE_TO_PROCESS);
                return;
            }
            refreshAuthenticatorId(userId, secAuthId);
            LOG(INFO) << "Enrolled user=" << userId << " fid=" << fid
                      << " size=" << doRes.templateData.size() << " authId=" << authenticatorId_;
        }

        // Phase 3: BAuth_Enroll_Final (reports progress on first iteration, then waits for lift).
        const int64_t finalStart = monotonicMs();
        bool enforceFinalCap = true;
        bool firstFinal = true;
        bool reportedComplete = false;
        int32_t finalRc = 0;

        for (;;) {
            uint32_t fOp = kOpStart;
            uint32_t fTimeout = 0;
            finalRc = tz_.enrollFinal(&fOp, &fTimeout);

            if (isCanceled(cancel)) {
                if (fOp == kOpResetSensor) {
                    sensor_.reset();
                    if (fTimeout > 0) ::usleep(fTimeout * 1000);
                }
                tz_.cancel(BAuthTzClient::kCancelNormal);
                if (!reportedComplete && cb.onError) {
                    cb.onError(Error::CANCELED, 0);
                }
                return;
            }

            if (firstFinal) {
                firstFinal = false;
                if (captureCompleted && rc == 0) {
                    if (cb.onAcquired) cb.onAcquired(AcquiredInfo::GOOD, 0);
                } else {
                    AcquiredInfo info = AcquiredInfo::INSUFFICIENT;
                    int32_t vendorCode = 0;
                    mapQualityToAcquired(doRes.qualityMask, &info, &vendorCode);
                    if (cb.onAcquired) cb.onAcquired(info, vendorCode);
                }
                const int32_t remaining = static_cast<int32_t>(100u - progressPct);
                if (cb.onProgress) cb.onProgress(static_cast<int32_t>(fid), remaining);
                if (remaining == 0) {
                    reportedComplete = true;
                    if (fOp == kOpResetSensor) {
                        sensor_.reset();
                        if (fTimeout > 0) ::usleep(fTimeout * 1000);
                    }
                    // Cancel finger-lift wait cleanly after 100% completion to avoid blocking
                    // the next scheduled framework action (matches cancel_on_enroll_completion).
                    sensor_.setDrdyInterrupt(false);
                    tz_.cancel(BAuthTzClient::kCancelNormal);
                    return;
                }
            }

            OpcodeAction act = handleOpcode(&fOp, finalRc, Phase::Enroll, SubPhase::Final, fTimeout,
                                            cancel, enrollDeadline, nullptr, nullptr);
            if (act == OpcodeAction::Canceled) {
                if (!reportedComplete && cb.onError) {
                    cb.onError(isCanceled(cancel) ? Error::CANCELED : Error::TIMEOUT, 0);
                }
                return;
            }
            if (act != OpcodeAction::Continue) break;

            if (fOp == kOpWaitInterrupt && fTimeout == std::numeric_limits<uint32_t>::max()) {
                enforceFinalCap = false;
            } else if (enforceFinalCap && (monotonicMs() - finalStart) > kFinalLoopTimeoutMs) {
                sensor_.setDrdyInterrupt(false);
                tz_.cancel(BAuthTzClient::kCancelPause);
                finalRc = 0;
                break;
            }
        }

        if (finalRc != 0) {
            LOG(ERROR) << "enrollFinal failed: " << finalRc;
            abortWithError(Error::HW_UNAVAILABLE);
            return;
        }
    }
}

void BAuthEngine::doAuthenticate(int32_t userId, int64_t operationId,
                                 const std::shared_ptr<CancelToken>& cancel,
                                 const AuthCallbacks& cb) {
    const std::string uid = TemplateStore::userIdString(userId);
    const std::string storePath = TemplateStore::tzStorePath(userId);

    auto abortWithError = [&](Error err) {
        sensor_.setDrdyInterrupt(false);
        sensor_.setLockscreenMode(false);
        tz_.cancel(BAuthTzClient::kCancelNormal);
        if (cb.onError) cb.onError(err, 0);
    };

    for (;;) {
        if (isCanceled(cancel)) {
            if (cb.onError) cb.onError(Error::CANCELED, 0);
            return;
        }
        if (!ensureSessionPrepared(2)) {
            if (cb.onError) cb.onError(Error::HW_UNAVAILABLE, 0);
            return;
        }

        std::vector<uint8_t> allTemplates;
        TemplateStore::Status tSt = store_.readAllTemplates(userId, &allTemplates);
        if ((tSt != TemplateStore::Status::Ok && tSt != TemplateStore::Status::BadSize) ||
            allTemplates.empty()) {
            LOG(ERROR) << "authenticate: no valid templates enrolled for user " << userId;
            abortWithError(Error::UNABLE_TO_PROCESS);
            return;
        }

        std::vector<uint8_t> secAuthId;
        if (store_.readSecAuthId(userId, &secAuthId) != TemplateStore::Status::Ok) {
            LOG(ERROR) << "authenticate: missing sec_auth_id.dat for user " << userId;
            abortWithError(Error::UNABLE_TO_PROCESS);
            return;
        }

        int32_t rc = tz_.ensureHmacKey();
        if (rc != 0) {
            LOG(ERROR) << "authenticate ensureHmacKey failed: " << rc;
            abortWithError(Error::UNABLE_TO_PROCESS);
            return;
        }

        if (admEnabled_ != 0 && sensorTlId_ == BAuthTzClient::kTlIdSecureFp) {
            uint32_t op = BAuthTzClient::kCtrlAdmCheck;
            if (tz_.controlOp(&op, nullptr, nullptr, 0, nullptr, 0) != 0) {
                op = BAuthTzClient::kCtrlAdmCheck;
                if (tz_.controlOp(&op, nullptr, nullptr, 0, nullptr, 0) != 0) {
                    abortWithError(Error::HW_UNAVAILABLE);
                    return;
                }
            }
        }

        // Matches FPBAuthService::identify @ 0x2504c: version=0, challenge=operationId,
        // authenticator_type=HW_AUTH_FINGERPRINT (2) in host order going into TZ.
        hw_auth_token_t inHat{};
        inHat.version = HW_AUTH_TOKEN_VERSION;
        inHat.challenge = static_cast<uint64_t>(operationId);
        inHat.authenticator_type = HW_AUTH_FINGERPRINT;

        // Phase 1: BAuth_Identify_Init
        uint32_t opcode = kOpStart;
        std::string idList;
        for (;;) {
            if (opcode != kOpWaitInterrupt && opcode != kOpWaitTimeout) {
                opcode = kOpStart;
            }
            uint32_t timeoutMs = 0;
            rc = tz_.identifyInit(&opcode, uid, allTemplates, secAuthId, inHat, storePath, &idList,
                                  &timeoutMs);
            OpcodeAction act = handleOpcode(&opcode, rc, Phase::Identify, SubPhase::Init, timeoutMs,
                                            cancel, 0, nullptr, cb.onAcquired);
            if (act == OpcodeAction::Done) break;
            if (act == OpcodeAction::Canceled) {
                sensor_.setLockscreenMode(false);
                if (cb.onError) cb.onError(Error::CANCELED, 0);
                return;
            }
            if (act == OpcodeAction::Error) {
                LOG(ERROR) << "identifyInit failed: " << rc;
                abortWithError(Error::HW_UNAVAILABLE);
                return;
            }
        }

        if (idList.empty()) {
            LOG(ERROR) << "identifyInit validated 0 templates";
            abortWithError(Error::UNABLE_TO_PROCESS);
            return;
        }

        // Phase 2: BAuth_Identify_Do
        bool seenFingerDown = false;
        bool captureCompleted = false;
        bool notifiedMatch = false;
        bool earlyLiftRetry = false;
        uint32_t matchedFid = 0;
        uint32_t lastQualityMask = 0;

        for (;;) {
            BAuthTzClient::IdentifyDoResult doRes;
            rc = tz_.identifyDo(kOpStart, &doRes);
            if (rc == BAuthTzClient::kErrTempFailure) {
                LOG(ERROR) << "identifyDo temp failure (0x30)";
                abortWithError(Error::UNABLE_TO_PROCESS);
                return;
            }
            lastQualityMask = doRes.qualityMask;

            // Finger lifted before capture completed (identify @ 0x26090).
            if (seenFingerDown && rc == 0 && doRes.opcode == kOpWaitInterrupt &&
                doRes.timeoutMs == std::numeric_limits<uint32_t>::max()) {
                if (cb.onAcquired) cb.onAcquired(AcquiredInfo::TOO_FAST, 0);
                tz_.cancel(BAuthTzClient::kCancelNormal);
                earlyLiftRetry = true;
                break;
            }

            uint32_t op = doRes.opcode;
            OpcodeAction act = handleOpcode(&op, rc, Phase::Identify, SubPhase::Do, doRes.timeoutMs,
                                            cancel, 0, &captureCompleted, cb.onAcquired);
            if (act == OpcodeAction::Canceled) {
                sensor_.setLockscreenMode(false);
                if (!notifiedMatch && cb.onError) cb.onError(Error::CANCELED, 0);
                return;
            }

            if (doRes.opcode == kOpFingerDown) {
                seenFingerDown = true;
            }

            if (!notifiedMatch && doRes.matchedFid != 0 && captureCompleted) {
                matchedFid = doRes.matchedFid;
                notifiedMatch = true;
                if (cb.onAcquired) cb.onAcquired(AcquiredInfo::GOOD, 0);
                hw_auth_token_t signedHat = doRes.hatValid ? doRes.hat : inHat;
                if (cb.onSucceeded) {
                    cb.onSucceeded(static_cast<int32_t>(matchedFid), signedHat);
                }
                refreshAuthenticatorId(userId, secAuthId);
            }

            if (!doRes.updatedTemplate.empty() && matchedFid != 0) {
                if (TemplateStore::isValidSealedBlob(doRes.updatedTemplate)) {
                    TemplateStore::Status upSt =
                            store_.writeTemplate(userId, matchedFid, doRes.updatedTemplate);
                    if (upSt != TemplateStore::Status::Ok &&
                        upSt != TemplateStore::Status::NoSpace) {
                        LOG(WARNING) << "Adaptive template update failed for fid=" << matchedFid;
                    }
                }
            }

            if (!notifiedMatch && isCanceled(cancel)) {
                abortWithError(Error::CANCELED);
                return;
            }
            if (act != OpcodeAction::Continue) break;
        }

        if (earlyLiftRetry) continue;

        if (rc != 0 && rc != BAuthTzClient::kErrBadQuality &&
            rc != BAuthTzClient::kErrIdentifyFail) {
            LOG(ERROR) << "identifyDo fatal error: " << rc;
            abortWithError(Error::HW_UNAVAILABLE);
            return;
        }

        bool stopAfterFinal = notifiedMatch;
        if (!notifiedMatch) {
            if (rc == BAuthTzClient::kErrBadQuality) {
                AcquiredInfo info = AcquiredInfo::INSUFFICIENT;
                int32_t vendorCode = 0;
                mapQualityToAcquired(lastQualityMask, &info, &vendorCode);
                if (cb.onAcquired) cb.onAcquired(info, vendorCode);
            } else {
                if (cb.onAcquired) cb.onAcquired(AcquiredInfo::GOOD, 0);
                if (cb.onFailed && cb.onFailed()) {
                    stopAfterFinal = true;
                }
            }
        }

        // Phase 3: BAuth_Identify_Final
        const int64_t finalStart = monotonicMs();
        bool enforceFinalCap = true;
        int32_t finalRc = 0;
        for (;;) {
            uint32_t fOp = kOpStart;
            uint32_t fTimeout = 0;
            finalRc = tz_.identifyFinal(&fOp, &fTimeout);

            if (isCanceled(cancel)) {
                if (fOp == kOpResetSensor) {
                    sensor_.reset();
                    if (fTimeout > 0) ::usleep(fTimeout * 1000);
                }
                tz_.cancel(BAuthTzClient::kCancelNormal);
                sensor_.setLockscreenMode(false);
                if (!stopAfterFinal && cb.onError) cb.onError(Error::CANCELED, 0);
                return;
            }

            if (stopAfterFinal && fOp == kOpWaitInterrupt &&
                fTimeout == std::numeric_limits<uint32_t>::max()) {
                // Already matched or entered lockout; don't block waiting for finger lift.
                sensor_.setDrdyInterrupt(false);
                tz_.cancel(BAuthTzClient::kCancelNormal);
                finalRc = 0;
                break;
            }

            OpcodeAction act = handleOpcode(&fOp, finalRc, Phase::Identify, SubPhase::Final,
                                            fTimeout, cancel, 0, nullptr, nullptr);
            if (act == OpcodeAction::Canceled) {
                sensor_.setLockscreenMode(false);
                if (!stopAfterFinal && cb.onError) cb.onError(Error::CANCELED, 0);
                return;
            }
            if (act != OpcodeAction::Continue) break;

            if (fOp == kOpWaitInterrupt && fTimeout == std::numeric_limits<uint32_t>::max()) {
                enforceFinalCap = false;
            } else if (enforceFinalCap && (monotonicMs() - finalStart) > kFinalLoopTimeoutMs) {
                sensor_.setDrdyInterrupt(false);
                tz_.cancel(BAuthTzClient::kCancelPause);
                finalRc = 0;
                break;
            }
        }

        if (stopAfterFinal) {
            sensor_.setLockscreenMode(false);
            return;
        }
        if (finalRc != 0) {
            LOG(ERROR) << "identifyFinal failed: " << finalRc;
            abortWithError(Error::HW_UNAVAILABLE);
            return;
        }
    }
}

void BAuthEngine::doRemove(int32_t userId, const std::vector<int32_t>& ids,
                           const std::function<void(std::vector<int32_t>)>& onDone) {
    const std::string uid = TemplateStore::userIdString(userId);
    std::vector<int32_t> removed;

    for (int32_t rawId : ids) {
        if (rawId < 1 || rawId > static_cast<int32_t>(TemplateStore::kMaxEnrollments)) {
            continue;
        }
        const uint32_t fid = static_cast<uint32_t>(rawId);
        std::vector<uint8_t> tmpl;
        TemplateStore::Status st = store_.readTemplate(userId, fid, &tmpl);

        bool canUnlink = false;
        if (st == TemplateStore::Status::NotFound || st == TemplateStore::Status::BadSize) {
            canUnlink = true;
        } else if (st == TemplateStore::Status::Ok) {
            if (ensureSessionPrepared(5) && sendStorePath(userId) == 0) {
                std::vector<uint8_t> out;
                int32_t rc = runControlOpLoop(BAuthTzClient::kCtrlRemoveTemplate, uid.c_str(),
                                              tmpl.data(), static_cast<uint32_t>(tmpl.size()), &out,
                                              BAuthTzClient::kMaxMultiTemplateLen);
                if (rc == 0 || rc == BAuthTzClient::kErrHmac) {
                    canUnlink = true;
                } else {
                    LOG(ERROR) << "remove template fid=" << fid << " TZ error=" << rc;
                }
            }
        }

        if (canUnlink) {
            TemplateStore::Status delSt = store_.deleteTemplate(userId, fid);
            if (delSt == TemplateStore::Status::Ok || delSt == TemplateStore::Status::NotFound) {
                removed.push_back(rawId);
                LOG(INFO) << "Removed template user=" << userId << " fid=" << fid;
            }
        }
    }

    if (onDone) onDone(std::move(removed));
}

void BAuthEngine::doInvalidateAuthenticatorId(int32_t userId,
                                              const std::function<void(int64_t)>& onDone) {
    if (ensureSessionPrepared(5)) {
        const std::string uid = TemplateStore::userIdString(userId);
        std::vector<uint8_t> newSecAuthId;
        uint32_t op = BAuthTzClient::kCtrlSaveSecAuthId;
        int32_t rc = tz_.controlOp(&op, uid.c_str(), nullptr, 0, &newSecAuthId,
                                   BAuthTzClient::kMaxControlOutLen);
        if (rc == 0 && !newSecAuthId.empty()) {
            std::vector<uint8_t> idBytes;
            uint32_t getOp = BAuthTzClient::kCtrlGetAuthId;
            int32_t getRc = tz_.controlOp(&getOp, uid.c_str(), newSecAuthId.data(),
                                          static_cast<uint32_t>(newSecAuthId.size()), &idBytes, 8);
            if (getRc == 0 && idBytes.size() == 8) {
                uint64_t candidate = readBe64(idBytes.data());
                if (candidate != 0 &&
                    store_.writeSecAuthId(userId, newSecAuthId) == TemplateStore::Status::Ok) {
                    authenticatorId_ = candidate;
                }
            }
        }
    }
    if (onDone) onDone(static_cast<int64_t>(authenticatorId_));
}

void BAuthEngine::enqueueSetActiveGroup(int32_t userId) {
    postTask([this, userId]() { doSetActiveGroup(userId); });
}

void BAuthEngine::enqueueGenerateChallenge(std::function<void(int64_t)> onDone) {
    postTask([this, cb = std::move(onDone)]() { doGenerateChallenge(cb); });
}

void BAuthEngine::enqueueRevokeChallenge(int64_t challenge, std::function<void(int64_t)> onDone) {
    postTask([this, challenge, cb = std::move(onDone)]() { doRevokeChallenge(challenge, cb); });
}

void BAuthEngine::enqueueEnroll(int32_t userId, hw_auth_token_t hatByValue,
                                std::shared_ptr<CancelToken> cancel, EnrollCallbacks cb) {
    postTask(
            [this, userId, hatByValue, cancel, callbacks = std::move(cb)]() {
                doEnroll(userId, hatByValue, cancel, callbacks);
            },
            cancel);
}

void BAuthEngine::enqueueAuthenticate(int32_t userId, int64_t operationId,
                                      std::shared_ptr<CancelToken> cancel, AuthCallbacks cb) {
    postTask(
            [this, userId, operationId, cancel, callbacks = std::move(cb)]() {
                doAuthenticate(userId, operationId, cancel, callbacks);
            },
            cancel);
}

void BAuthEngine::enqueueEnumerate(int32_t userId,
                                   std::function<void(std::vector<int32_t>)> onDone) {
    postTask([this, userId, cb = std::move(onDone)]() {
        auto fids = enumerateValidatedFids(userId);
        if (cb) cb(std::move(fids));
    });
}

void BAuthEngine::enqueueRemove(int32_t userId, std::vector<int32_t> enrollmentIds,
                                std::function<void(std::vector<int32_t>)> onDone) {
    postTask([this, userId, ids = std::move(enrollmentIds), cb = std::move(onDone)]() {
        doRemove(userId, ids, cb);
    });
}

void BAuthEngine::enqueueGetAuthenticatorId(int32_t userId, std::function<void(int64_t)> onDone) {
    postTask([this, userId, cb = std::move(onDone)]() {
        if (activeUserId_ != userId) {
            doSetActiveGroup(userId);
        }
        if (cb) cb(static_cast<int64_t>(authenticatorId_));
    });
}

void BAuthEngine::enqueueInvalidateAuthenticatorId(int32_t userId,
                                                   std::function<void(int64_t)> onDone) {
    postTask([this, userId, cb = std::move(onDone)]() {
        doInvalidateAuthenticatorId(userId, cb);
    });
}

void BAuthEngine::enqueueFlush(std::function<void()> onDone) {
    postTask([cb = std::move(onDone)]() {
        if (cb) cb();
    });
}

}  // namespace aidl::android::hardware::biometrics::fingerprint::qti
