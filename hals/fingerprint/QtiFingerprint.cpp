/*
 * Copyright (C) 2026 The LineageOS Project
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#define LOG_TAG "fingerprint-qti"

#include "QtiFingerprint.h"

#include <aidl/android/hardware/biometrics/common/ComponentInfo.h>
#include <aidl/android/hardware/biometrics/common/SensorStrength.h>
#include <aidl/android/hardware/biometrics/fingerprint/FingerprintSensorType.h>
#include <aidl/android/hardware/biometrics/fingerprint/SensorLocation.h>
#include <aidl/android/hardware/biometrics/fingerprint/SensorLocationData.h>
#include <aidl/android/hardware/biometrics/fingerprint/SensorShape.h>
#include <aidl/android/hardware/biometrics/fingerprint/location/HomeButtonLocation.h>
#include <android-base/logging.h>
#include <cutils/properties.h>

#include <algorithm>
#include <string>

namespace aidl::android::hardware::biometrics::fingerprint::qti {
namespace {

constexpr int32_t kSensorId = 0;
constexpr int32_t kDefaultMaxEnrollments = 4;

FingerprintSensorType resolveSensorType() {
    char prop[PROPERTY_VALUE_MAX] = {};
    property_get("ro.vendor.fingerprint.type", prop, "home");
    const std::string val(prop);
    if (val == "home") return FingerprintSensorType::HOME_BUTTON;
    if (val == "rear" || val == "default") return FingerprintSensorType::REAR;
    if (val == "side") return FingerprintSensorType::POWER_BUTTON;
    if (val == "udfps") return FingerprintSensorType::UNDER_DISPLAY_ULTRASONIC;
    if (val == "udfps_optical") return FingerprintSensorType::UNDER_DISPLAY_OPTICAL;
    if (val == "standalone") return FingerprintSensorType::STANDALONE;
    return FingerprintSensorType::HOME_BUTTON;
}

}  // namespace

QtiFingerprint::QtiFingerprint(std::unique_ptr<BAuthEngine> engine) : engine_(std::move(engine)) {}

QtiFingerprint::~QtiFingerprint() {
    std::shared_ptr<QtiSession> session;
    {
        std::lock_guard<std::mutex> lock(sessionMutex_);
        session = std::move(session_);
    }
    if (session && !session->isClosed()) {
        session->close();
    }
    if (engine_) {
        engine_->shutdown();
    }
}

ndk::ScopedAStatus QtiFingerprint::getSensorProps(std::vector<SensorProps>* out) {
    if (!out) return ndk::ScopedAStatus::fromExceptionCode(EX_ILLEGAL_ARGUMENT);

    common::ComponentInfo hwInfo;
    hwInfo.componentId = "fingerprintSensor";
    hwInfo.hardwareVersion = "Synaptics/VFS7xxx/" + engine_->sensorNameString();
    hwInfo.firmwareVersion = "1.01";
    hwInfo.serialNumber = "00000001";
    hwInfo.softwareVersion = "";

    common::ComponentInfo swInfo;
    swInfo.componentId = "matchingAlgorithm";
    swInfo.hardwareVersion = "";
    swInfo.firmwareVersion = "";
    swInfo.serialNumber = "";
    swInfo.softwareVersion = "qti-bauth-v5/1.0";

    const int32_t maxEnroll = std::clamp<int32_t>(
            property_get_int32("ro.vendor.fingerprint.max_enrollments", kDefaultMaxEnrollments), 1,
            static_cast<int32_t>(TemplateStore::kMaxEnrollments));

    common::CommonProps commonProps;
    commonProps.sensorId = kSensorId;
    commonProps.sensorStrength = common::SensorStrength::STRONG;
    commonProps.maxEnrollmentsPerUser = maxEnroll;
    commonProps.componentInfo = {std::move(hwInfo), std::move(swInfo)};

    const FingerprintSensorType sensorType = resolveSensorType();

    SensorLocation loc;
    loc.displayId = 0;
    loc.sensorLocationX = 0;
    loc.sensorLocationY = 0;
    loc.sensorRadius = 0;
    loc.display = "";
    loc.sensorShape = SensorShape::CIRCLE;
    if (sensorType == FingerprintSensorType::HOME_BUTTON) {
        loc.sensorLocationData = SensorLocationData::make<SensorLocationData::homeButtonLocation>(
                location::HomeButtonLocation{});
    }

    SensorProps props;
    props.commonProps = std::move(commonProps);
    props.sensorType = sensorType;
    props.sensorLocations = {std::move(loc)};
    props.supportsNavigationGestures = false;
    props.supportsDetectInteraction = false;
    props.halHandlesDisplayTouches = false;
    props.halControlsIllumination = false;

    *out = {std::move(props)};
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus QtiFingerprint::createSession(int32_t sensorId, int32_t userId,
                                                 const std::shared_ptr<ISessionCallback>& cb,
                                                 std::shared_ptr<ISession>* out) {
    if (!cb || !out || sensorId != kSensorId) {
        return ndk::ScopedAStatus::fromExceptionCode(EX_ILLEGAL_ARGUMENT);
    }

    std::lock_guard<std::mutex> lock(sessionMutex_);
    if (session_ && !session_->isClosed()) {
        LOG(WARNING) << "Replacing existing active fingerprint session";
        session_->close();
    }

    auto session = ndk::SharedRefBase::make<QtiSession>(engine_.get(), userId, cb);
    session->linkClientDeath(session);
    session_ = session;
    *out = std::move(session);
    return ndk::ScopedAStatus::ok();
}

}  // namespace aidl::android::hardware::biometrics::fingerprint::qti
