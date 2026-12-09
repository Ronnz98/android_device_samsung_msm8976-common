/*
 * Copyright (C) 2026 The LineageOS Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#define LOG_TAG "GnssQrtr"

#include "Gnss.h"

#include <algorithm>
#include <inttypes.h>
#include <log/log.h>
#include <utils/SystemClock.h>

namespace aidl::android::hardware::gnss {

using ndk::ScopedAStatus;

Gnss::Gnss() {
    mGnssConfiguration = ndk::SharedRefBase::make<GnssConfiguration>();
    mGnssDebug = ndk::SharedRefBase::make<GnssDebug>([this]() { return getLastLocation(); });
    mGnssPowerIndication = ndk::SharedRefBase::make<GnssPowerIndication>();
    mGnssMeasurement = ndk::SharedRefBase::make<GnssMeasurementInterface>();
    mAGnss = ndk::SharedRefBase::make<AGnss>();
    mAGnssRil = ndk::SharedRefBase::make<AGnssRil>();
    mGnssAntennaInfo = ndk::SharedRefBase::make<GnssAntennaInfo>();
    mGnssVisibilityControl = ndk::SharedRefBase::make<GnssVisibilityControl>();
    mGnssAssistance = ndk::SharedRefBase::make<GnssAssistanceInterface>();
    mGnssPsds = ndk::SharedRefBase::make<GnssPsds>([this](const std::vector<uint8_t>& data) {
        ALOGI("injectPsdsData: %zu bytes", data.size());
        return mLocClient != nullptr && mLocClient->injectPredictedOrbitsData(data);
    });

    QrtrLocClient::Callbacks cbs{};
    cbs.onLocation = [this](const GnssLocation& loc) { handleLocation(loc); };
    cbs.onSvStatus = [this](const std::vector<IGnssCallback::GnssSvInfo>& svs) {
        handleSvStatus(svs);
    };
    cbs.onNmea = [this](int64_t tsMs, const std::string& nmea) { handleNmea(tsMs, nmea); };
    cbs.onEngineState = [this](IGnssCallback::GnssStatusValue st) { handleEngineState(st); };
    cbs.onRequestTime = [this]() { handleRequestTime(); };
    cbs.onRequestLocation = [this]() { handleRequestLocation(); };
    cbs.onRequestPredictedOrbits = [this]() { handleRequestPredictedOrbits(); };

    mLocClient = std::make_unique<QrtrLocClient>(std::move(cbs));
    mLocClient->init();
}

Gnss::~Gnss() {
    if (mGnssPsds) {
        mGnssPsds->clearInjectCallback();
    }
    stop();
    if (mLocClient) {
        mLocClient->shutdown();
    }
}

std::shared_ptr<IGnssCallback> Gnss::getCallback() const {
    std::lock_guard<std::mutex> lock(mCallbackMutex);
    return mCallback;
}

std::shared_ptr<GnssLocation> Gnss::getLastLocation() const {
    std::lock_guard<std::mutex> lock(mLastLocMutex);
    return mLastLocation;
}

ScopedAStatus Gnss::setCallback(const std::shared_ptr<IGnssCallback>& callback) {
    ALOGI("setCallback");
    if (callback == nullptr) {
        ALOGE("setCallback: null callback");
        return ScopedAStatus::fromExceptionCode(STATUS_INVALID_OPERATION);
    }

    {
        std::lock_guard<std::mutex> lock(mCallbackMutex);
        mCallback = callback;
    }

    const int capabilities = static_cast<int>(IGnssCallback::CAPABILITY_SCHEDULING |
                                              IGnssCallback::CAPABILITY_ON_DEMAND_TIME |
                                              IGnssCallback::CAPABILITY_SATELLITE_BLOCKLIST);
    auto status = callback->gnssSetCapabilitiesCb(capabilities);
    if (!status.isOk()) {
        ALOGE("gnssSetCapabilitiesCb failed");
    }

    IGnssCallback::GnssSystemInfo systemInfo{};
    systemInfo.yearOfHw = 2016;
    systemInfo.name = "Qualcomm MSM8976 QRTR GNSS HAL";
    status = callback->gnssSetSystemInfoCb(systemInfo);
    if (!status.isOk()) {
        ALOGE("gnssSetSystemInfoCb failed");
    }

    std::vector<GnssSignalType> signals = {
            {
                    .constellation = GnssConstellationType::GPS,
                    .carrierFrequencyHz = 1.57542e+09,
                    .codeType = GnssSignalType::CODE_TYPE_C,
            },
            {
                    .constellation = GnssConstellationType::GLONASS,
                    .carrierFrequencyHz = 1.602e+09,
                    .codeType = GnssSignalType::CODE_TYPE_C,
            },
            {
                    .constellation = GnssConstellationType::BEIDOU,
                    .carrierFrequencyHz = 1.561098e+09,
                    .codeType = GnssSignalType::CODE_TYPE_I,
            },
    };
    status = callback->gnssSetSignalTypeCapabilitiesCb(signals);
    if (!status.isOk()) {
        ALOGE("gnssSetSignalTypeCapabilitiesCb failed");
    }

    return ScopedAStatus::ok();
}

ScopedAStatus Gnss::start() {
    ALOGI("start (minIntervalMs=%u)", mMinIntervalMs.load());
    mIsActive = true;
    handleEngineState(IGnssCallback::GnssStatusValue::SESSION_BEGIN);
    handleRequestTime();
    if (mLocClient) {
        mLocClient->startSession(mRecurrence.load(), mMinIntervalMs.load());
    }
    return ScopedAStatus::ok();
}

ScopedAStatus Gnss::stop() {
    ALOGI("stop");
    bool wasActive = mIsActive.exchange(false);
    if (mLocClient) {
        mLocClient->stopSession();
    }
    if (wasActive) {
        handleEngineState(IGnssCallback::GnssStatusValue::SESSION_END);
    }
    return ScopedAStatus::ok();
}

ScopedAStatus Gnss::close() {
    ALOGI("close");
    stop();
    {
        std::lock_guard<std::mutex> lock(mCallbackMutex);
        mCallback = nullptr;
    }
    return ScopedAStatus::ok();
}

ScopedAStatus Gnss::injectTime(int64_t timeMs, int64_t timeReferenceMs, int uncertaintyMs) {
    int64_t nowRefMs = ::android::elapsedRealtime();
    int64_t adjustedUtcMs = timeMs + std::max<int64_t>(0, nowRefMs - timeReferenceMs);
    uint32_t uncMs = uncertaintyMs > 0 ? static_cast<uint32_t>(uncertaintyMs) : 1000U;
    ALOGD("injectTime: utc=%" PRId64 " unc=%u ms", adjustedUtcMs, uncMs);
    if (mLocClient) {
        mLocClient->injectUtcTime(adjustedUtcMs, uncMs);
    }
    return ScopedAStatus::ok();
}

ScopedAStatus Gnss::injectLocation(const GnssLocation& location) {
    ALOGD("injectLocation: lat=%.6f lon=%.6f acc=%.1f", location.latitudeDegrees,
          location.longitudeDegrees, location.horizontalAccuracyMeters);
    if (mLocClient) {
        mLocClient->injectPosition(location);
    }
    return ScopedAStatus::ok();
}

ScopedAStatus Gnss::injectBestLocation(const GnssLocation& location) {
    return injectLocation(location);
}

ScopedAStatus Gnss::deleteAidingData(GnssAidingData aidingDataFlags) {
    ALOGI("deleteAidingData: flags=0x%x", static_cast<int>(aidingDataFlags));
    if (mLocClient) {
        bool deleteAll = (aidingDataFlags == GnssAidingData::ALL) ||
                         (static_cast<int>(aidingDataFlags) != 0);
        mLocClient->deleteAssistanceData(deleteAll);
    }
    return ScopedAStatus::ok();
}

ScopedAStatus Gnss::setPositionMode(const PositionModeOptions& options) {
    uint32_t intervalMs = static_cast<uint32_t>(std::max(1000, options.minIntervalMs));
    QrtrLocClient::FixRecurrence recurrence =
            (options.recurrence == GnssPositionRecurrence::RECURRENCE_SINGLE)
                    ? QrtrLocClient::RECURRENCE_SINGLE
                    : QrtrLocClient::RECURRENCE_PERIODIC;

    QrtrLocClient::OperationMode opMode = QrtrLocClient::OP_MODE_STANDALONE;
    switch (options.mode) {
        case GnssPositionMode::MS_BASED:
            opMode = QrtrLocClient::OP_MODE_MSB;
            break;
        case GnssPositionMode::MS_ASSISTED:
            opMode = QrtrLocClient::OP_MODE_MSA;
            break;
        case GnssPositionMode::STANDALONE:
        default:
            opMode = QrtrLocClient::OP_MODE_STANDALONE;
            break;
    }

    ALOGI("setPositionMode: mode=%d recurrence=%d interval=%u ms", static_cast<int>(options.mode),
          static_cast<int>(options.recurrence), intervalMs);

    mMinIntervalMs = intervalMs;
    mRecurrence = recurrence;

    if (mLocClient) {
        mLocClient->setOperationMode(opMode);
        if (mIsActive.load()) {
            mLocClient->startSession(recurrence, intervalMs);
        }
    }
    return ScopedAStatus::ok();
}

ScopedAStatus Gnss::startSvStatus() {
    mIsSvStatusActive = true;
    return ScopedAStatus::ok();
}

ScopedAStatus Gnss::stopSvStatus() {
    mIsSvStatusActive = false;
    return ScopedAStatus::ok();
}

ScopedAStatus Gnss::startNmea() {
    mIsNmeaActive = true;
    return ScopedAStatus::ok();
}

ScopedAStatus Gnss::stopNmea() {
    mIsNmeaActive = false;
    return ScopedAStatus::ok();
}

void Gnss::handleLocation(const GnssLocation& location) {
    if (!mIsActive.load()) {
        return;
    }
    {
        std::lock_guard<std::mutex> lock(mLastLocMutex);
        mLastLocation = std::make_shared<GnssLocation>(location);
    }
    auto cb = getCallback();
    if (cb != nullptr) {
        auto status = cb->gnssLocationCb(location);
        if (!status.isOk()) {
            ALOGE("gnssLocationCb failed");
        }
    }
}

void Gnss::handleSvStatus(std::vector<IGnssCallback::GnssSvInfo> svInfoList) {
    if (!mIsSvStatusActive.load()) {
        return;
    }
    if (mGnssConfiguration) {
        for (auto& sv : svInfoList) {
            if (mGnssConfiguration->isBlocklisted(sv)) {
                sv.svFlag &= ~static_cast<int>(IGnssCallback::GnssSvFlags::USED_IN_FIX);
            }
        }
    }
    auto cb = getCallback();
    if (cb != nullptr) {
        auto status = cb->gnssSvStatusCb(svInfoList);
        if (!status.isOk()) {
            ALOGE("gnssSvStatusCb failed");
        }
    }
}

void Gnss::handleNmea(int64_t timestampMs, const std::string& nmea) {
    if (!mIsNmeaActive.load()) {
        return;
    }
    auto cb = getCallback();
    if (cb != nullptr) {
        auto status = cb->gnssNmeaCb(timestampMs, nmea);
        if (!status.isOk()) {
            ALOGE("gnssNmeaCb failed");
        }
    }
}

void Gnss::handleEngineState(IGnssCallback::GnssStatusValue statusValue) {
    auto cb = getCallback();
    if (cb != nullptr) {
        auto status = cb->gnssStatusCb(statusValue);
        if (!status.isOk()) {
            ALOGE("gnssStatusCb failed");
        }
    }
}

void Gnss::handleRequestTime() {
    auto cb = getCallback();
    if (cb != nullptr) {
        cb->gnssRequestTimeCb();
    }
}

void Gnss::handleRequestLocation() {
    auto cb = getCallback();
    if (cb != nullptr) {
        cb->gnssRequestLocationCb(/*independentFromGnss=*/true, /*isUserEmergency=*/false);
    }
}

void Gnss::handleRequestPredictedOrbits() {
    if (mGnssPsds != nullptr) {
        ALOGI("Requesting LONG_TERM PSDS (XTRA) download from framework");
        mGnssPsds->requestDownload(PsdsType::LONG_TERM);
    }
}

// Unimplemented optional extensions must return EX_UNSUPPORTED_OPERATION
// (Android's GnssHal JNI only checks status.isOk() and wraps null pointers if ok).
ScopedAStatus Gnss::getExtensionPsds(std::shared_ptr<IGnssPsds>* out) {
    *out = mGnssPsds;
    return ScopedAStatus::ok();
}

ScopedAStatus Gnss::getExtensionGnssBatching(std::shared_ptr<IGnssBatching>* out) {
    *out = nullptr;
    return ScopedAStatus::fromExceptionCode(EX_UNSUPPORTED_OPERATION);
}

ScopedAStatus Gnss::getExtensionGnssGeofence(std::shared_ptr<IGnssGeofence>* out) {
    *out = nullptr;
    return ScopedAStatus::fromExceptionCode(EX_UNSUPPORTED_OPERATION);
}

ScopedAStatus Gnss::getExtensionGnssNavigationMessage(
        std::shared_ptr<IGnssNavigationMessageInterface>* out) {
    *out = nullptr;
    return ScopedAStatus::fromExceptionCode(EX_UNSUPPORTED_OPERATION);
}

ScopedAStatus Gnss::getExtensionMeasurementCorrections(
        std::shared_ptr<measurement_corrections::IMeasurementCorrectionsInterface>* out) {
    *out = nullptr;
    return ScopedAStatus::fromExceptionCode(EX_UNSUPPORTED_OPERATION);
}

// Non-nullable AIDL extensions.
ScopedAStatus Gnss::getExtensionGnssConfiguration(std::shared_ptr<IGnssConfiguration>* out) {
    *out = mGnssConfiguration;
    return ScopedAStatus::ok();
}

ScopedAStatus Gnss::getExtensionGnssPowerIndication(std::shared_ptr<IGnssPowerIndication>* out) {
    *out = mGnssPowerIndication;
    return ScopedAStatus::ok();
}

ScopedAStatus Gnss::getExtensionGnssMeasurement(std::shared_ptr<IGnssMeasurementInterface>* out) {
    *out = mGnssMeasurement;
    return ScopedAStatus::ok();
}

ScopedAStatus Gnss::getExtensionAGnss(std::shared_ptr<IAGnss>* out) {
    *out = mAGnss;
    return ScopedAStatus::ok();
}

ScopedAStatus Gnss::getExtensionAGnssRil(std::shared_ptr<IAGnssRil>* out) {
    *out = mAGnssRil;
    return ScopedAStatus::ok();
}

ScopedAStatus Gnss::getExtensionGnssDebug(std::shared_ptr<IGnssDebug>* out) {
    *out = mGnssDebug;
    return ScopedAStatus::ok();
}

ScopedAStatus Gnss::getExtensionGnssVisibilityControl(
        std::shared_ptr<visibility_control::IGnssVisibilityControl>* out) {
    *out = mGnssVisibilityControl;
    return ScopedAStatus::ok();
}

ScopedAStatus Gnss::getExtensionGnssAntennaInfo(std::shared_ptr<IGnssAntennaInfo>* out) {
    *out = mGnssAntennaInfo;
    return ScopedAStatus::ok();
}

ScopedAStatus Gnss::getExtensionGnssAssistanceInterface(
        std::shared_ptr<gnss_assistance::IGnssAssistanceInterface>* out) {
    *out = mGnssAssistance;
    return ScopedAStatus::ok();
}

}  // namespace aidl::android::hardware::gnss
