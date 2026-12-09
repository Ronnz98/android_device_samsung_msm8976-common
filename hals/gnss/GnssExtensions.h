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

#pragma once

#include <aidl/android/hardware/gnss/BnAGnss.h>
#include <aidl/android/hardware/gnss/BnAGnssRil.h>
#include <aidl/android/hardware/gnss/BnGnssAntennaInfo.h>
#include <aidl/android/hardware/gnss/BnGnssCallback.h>
#include <aidl/android/hardware/gnss/BnGnssConfiguration.h>
#include <aidl/android/hardware/gnss/BnGnssDebug.h>
#include <aidl/android/hardware/gnss/BnGnssMeasurementInterface.h>
#include <aidl/android/hardware/gnss/BnGnssPowerIndication.h>
#include <aidl/android/hardware/gnss/BnGnssPsds.h>
#include <aidl/android/hardware/gnss/IGnss.h>
#include <aidl/android/hardware/gnss/gnss_assistance/BnGnssAssistanceInterface.h>
#include <aidl/android/hardware/gnss/visibility_control/BnGnssVisibilityControl.h>

#include <chrono>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_set>
#include <vector>

namespace aidl::android::hardware::gnss {

struct BlocklistedSourceHash {
    size_t operator()(const BlocklistedSource& s) const {
        return static_cast<size_t>(static_cast<int>(s.constellation) * 1000 + s.svid);
    }
};

struct BlocklistedSourceEqual {
    bool operator()(const BlocklistedSource& a, const BlocklistedSource& b) const {
        return a.constellation == b.constellation && a.svid == b.svid;
    }
};

class GnssConfiguration : public BnGnssConfiguration {
  public:
    ndk::ScopedAStatus setSuplVersion(int) override { return ndk::ScopedAStatus::ok(); }
    ndk::ScopedAStatus setSuplMode(int) override { return ndk::ScopedAStatus::ok(); }
    ndk::ScopedAStatus setLppProfile(int) override { return ndk::ScopedAStatus::ok(); }
    ndk::ScopedAStatus setGlonassPositioningProtocol(int) override {
        return ndk::ScopedAStatus::ok();
    }
    ndk::ScopedAStatus setEmergencySuplPdn(bool) override { return ndk::ScopedAStatus::ok(); }
    ndk::ScopedAStatus setEsExtensionSec(int) override { return ndk::ScopedAStatus::ok(); }

    ndk::ScopedAStatus setBlocklist(const std::vector<BlocklistedSource>& blocklist) override {
        std::lock_guard<std::mutex> lock(mMutex);
        mBlocklistedSources.clear();
        mBlocklistedConstellations.clear();
        for (const auto& src : blocklist) {
            if (src.svid == 0) {
                mBlocklistedConstellations.insert(src.constellation);
            } else {
                mBlocklistedSources.insert(src);
            }
        }
        return ndk::ScopedAStatus::ok();
    }

    bool isBlocklisted(const IGnssCallback::GnssSvInfo& sv) const {
        std::lock_guard<std::mutex> lock(mMutex);
        if (mBlocklistedConstellations.count(sv.constellation) > 0) {
            return true;
        }
        BlocklistedSource src{};
        src.constellation = sv.constellation;
        src.svid = sv.svid;
        return mBlocklistedSources.count(src) > 0;
    }

  private:
    mutable std::mutex mMutex;
    std::unordered_set<BlocklistedSource, BlocklistedSourceHash, BlocklistedSourceEqual>
            mBlocklistedSources;
    std::unordered_set<GnssConstellationType> mBlocklistedConstellations;
};

class GnssDebug : public BnGnssDebug {
  public:
    using LastLocationProvider = std::function<std::shared_ptr<GnssLocation>()>;

    explicit GnssDebug(LastLocationProvider provider) : mLastLocationProvider(std::move(provider)) {}

    ndk::ScopedAStatus getDebugData(DebugData* debugData) override {
        if (!debugData) {
            return ndk::ScopedAStatus::ok();
        }
        *debugData = DebugData{};
        auto nowMs = std::chrono::duration_cast<std::chrono::milliseconds>(
                             std::chrono::system_clock::now().time_since_epoch())
                             .count();
        debugData->time.timeEstimateMs = nowMs;
        debugData->time.timeUncertaintyNs = 1e6f;
        debugData->time.frequencyUncertaintyNsPerSec = 1000.0f;

        if (mLastLocationProvider) {
            auto loc = mLastLocationProvider();
            if (loc != nullptr && (loc->gnssLocationFlags & GnssLocation::HAS_LAT_LONG)) {
                debugData->position.valid = true;
                debugData->position.latitudeDegrees = loc->latitudeDegrees;
                debugData->position.longitudeDegrees = loc->longitudeDegrees;
                debugData->position.altitudeMeters = static_cast<float>(loc->altitudeMeters);
                debugData->position.speedMetersPerSec = static_cast<float>(loc->speedMetersPerSec);
                debugData->position.bearingDegrees = static_cast<float>(loc->bearingDegrees);
                debugData->position.horizontalAccuracyMeters = loc->horizontalAccuracyMeters;
                debugData->position.verticalAccuracyMeters = loc->verticalAccuracyMeters;
                debugData->position.speedAccuracyMetersPerSecond =
                        loc->speedAccuracyMetersPerSecond;
                debugData->position.bearingAccuracyDegrees = loc->bearingAccuracyDegrees;
                debugData->position.ageSeconds = static_cast<float>(
                        std::max(0.0, static_cast<double>(nowMs - loc->timestampMillis) / 1000.0));
            }
        }
        return ndk::ScopedAStatus::ok();
    }

  private:
    LastLocationProvider mLastLocationProvider;
};

class GnssPowerIndication : public BnGnssPowerIndication {
  public:
    ndk::ScopedAStatus setCallback(
            const std::shared_ptr<IGnssPowerIndicationCallback>& callback) override {
        if (callback != nullptr) {
            callback->setCapabilitiesCb(0);
        }
        return ndk::ScopedAStatus::ok();
    }

    ndk::ScopedAStatus requestGnssPowerStats() override { return ndk::ScopedAStatus::ok(); }
};

class GnssMeasurementInterface : public BnGnssMeasurementInterface {
  public:
    ndk::ScopedAStatus setCallback(const std::shared_ptr<IGnssMeasurementCallback>&, const bool,
                                   const bool) override {
        return ndk::ScopedAStatus::ok();
    }
    ndk::ScopedAStatus close() override { return ndk::ScopedAStatus::ok(); }
    ndk::ScopedAStatus setCallbackWithOptions(const std::shared_ptr<IGnssMeasurementCallback>&,
                                              const Options&) override {
        return ndk::ScopedAStatus::ok();
    }
};

class AGnss : public BnAGnss {
  public:
    ndk::ScopedAStatus setCallback(const std::shared_ptr<IAGnssCallback>&) override {
        return ndk::ScopedAStatus::ok();
    }
    ndk::ScopedAStatus dataConnClosed() override { return ndk::ScopedAStatus::ok(); }
    ndk::ScopedAStatus dataConnFailed() override { return ndk::ScopedAStatus::ok(); }
    ndk::ScopedAStatus setServer(IAGnssCallback::AGnssType, const std::string&, int) override {
        return ndk::ScopedAStatus::ok();
    }
    ndk::ScopedAStatus dataConnOpen(int64_t, const std::string&, ApnIpType) override {
        return ndk::ScopedAStatus::ok();
    }
};

class AGnssRil : public BnAGnssRil {
  public:
    ndk::ScopedAStatus setCallback(const std::shared_ptr<IAGnssRilCallback>&) override {
        return ndk::ScopedAStatus::ok();
    }
    ndk::ScopedAStatus setRefLocation(const AGnssRefLocation&) override {
        return ndk::ScopedAStatus::ok();
    }
    ndk::ScopedAStatus setSetId(SetIdType, const std::string&) override {
        return ndk::ScopedAStatus::ok();
    }
    ndk::ScopedAStatus updateNetworkState(const NetworkAttributes&) override {
        return ndk::ScopedAStatus::ok();
    }
    ndk::ScopedAStatus injectNiSuplMessageData(const std::vector<uint8_t>&, int) override {
        return ndk::ScopedAStatus::ok();
    }
};

class GnssAntennaInfo : public BnGnssAntennaInfo {
  public:
    ndk::ScopedAStatus setCallback(const std::shared_ptr<IGnssAntennaInfoCallback>&) override {
        return ndk::ScopedAStatus::ok();
    }
    ndk::ScopedAStatus close() override { return ndk::ScopedAStatus::ok(); }
};

class GnssVisibilityControl : public visibility_control::BnGnssVisibilityControl {
  public:
    ndk::ScopedAStatus enableNfwLocationAccess(const std::vector<std::string>&) override {
        return ndk::ScopedAStatus::ok();
    }
    ndk::ScopedAStatus setCallback(
            const std::shared_ptr<visibility_control::IGnssVisibilityControlCallback>&) override {
        return ndk::ScopedAStatus::ok();
    }
};

class GnssPsds : public BnGnssPsds {
  public:
    using InjectCallback = std::function<bool(const std::vector<uint8_t>&)>;

    explicit GnssPsds(InjectCallback injectCallback)
        : mInjectCallback(std::move(injectCallback)) {}

    void clearInjectCallback() {
        std::lock_guard<std::mutex> lock(mMutex);
        mInjectCallback = nullptr;
    }

    ndk::ScopedAStatus setCallback(const std::shared_ptr<IGnssPsdsCallback>& callback) override {
        bool triggerPending = false;
        {
            std::lock_guard<std::mutex> lock(mMutex);
            mCallback = callback;
            if (mCallback != nullptr && mPendingLongTermRequest) {
                mPendingLongTermRequest = false;
                triggerPending = true;
            }
        }
        if (triggerPending) {
            callback->downloadRequestCb(PsdsType::LONG_TERM);
        }
        return ndk::ScopedAStatus::ok();
    }

    ndk::ScopedAStatus injectPsdsData(PsdsType psdsType,
                                      const std::vector<uint8_t>& psdsData) override {
        if (psdsType != PsdsType::LONG_TERM || psdsData.empty()) {
            return ndk::ScopedAStatus::fromServiceSpecificError(IGnss::ERROR_INVALID_ARGUMENT);
        }
        InjectCallback inject;
        {
            std::lock_guard<std::mutex> lock(mMutex);
            inject = mInjectCallback;
        }
        if (!inject || !inject(psdsData)) {
            return ndk::ScopedAStatus::fromServiceSpecificError(IGnss::ERROR_GENERIC);
        }
        return ndk::ScopedAStatus::ok();
    }

    void requestDownload(PsdsType psdsType) {
        std::shared_ptr<IGnssPsdsCallback> cb;
        {
            std::lock_guard<std::mutex> lock(mMutex);
            cb = mCallback;
            if (cb == nullptr && psdsType == PsdsType::LONG_TERM) {
                mPendingLongTermRequest = true;
            }
        }
        if (cb != nullptr) {
            cb->downloadRequestCb(psdsType);
        }
    }

  private:
    mutable std::mutex mMutex;
    std::shared_ptr<IGnssPsdsCallback> mCallback;
    InjectCallback mInjectCallback;
    bool mPendingLongTermRequest = false;
};

class GnssAssistanceInterface : public gnss_assistance::BnGnssAssistanceInterface {
  public:
    ndk::ScopedAStatus setCallback(
            const std::shared_ptr<gnss_assistance::IGnssAssistanceCallback>&) override {
        return ndk::ScopedAStatus::ok();
    }
    ndk::ScopedAStatus injectGnssAssistance(const gnss_assistance::GnssAssistance&) override {
        return ndk::ScopedAStatus::ok();
    }
};

}  // namespace aidl::android::hardware::gnss
