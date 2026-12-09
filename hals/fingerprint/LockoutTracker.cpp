/*
 * Copyright (C) 2026 The LineageOS Project
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include "LockoutTracker.h"

#include <time.h>

namespace aidl::android::hardware::biometrics::fingerprint::qti {

int64_t LockoutTracker::bootTimeMs() {
    struct timespec ts {};
    clock_gettime(CLOCK_BOOTTIME, &ts);
    return static_cast<int64_t>(ts.tv_sec) * 1000LL + (ts.tv_nsec / 1000000LL);
}

void LockoutTracker::reset(bool clearAttemptCounter) {
    if (clearAttemptCounter) {
        failedCount_ = 0;
    }
    timedStartMs_ = 0;
    mode_ = LockoutMode::NONE;
}

void LockoutTracker::addFailedAttempt() {
    ++failedCount_;
    if (failedCount_ >= kPermanentThreshold) {
        mode_ = LockoutMode::PERMANENT;
        timedStartMs_ = 0;
    } else if (failedCount_ >= kTimedThreshold) {
        mode_ = LockoutMode::TIMED;
        timedStartMs_ = bootTimeMs();
    }
}

LockoutMode LockoutTracker::getMode() {
    if (mode_ == LockoutMode::TIMED && getLockoutTimeLeftMs() <= 0) {
        mode_ = LockoutMode::NONE;
        timedStartMs_ = 0;
    }
    return mode_;
}

int64_t LockoutTracker::getLockoutTimeLeftMs() const {
    if (mode_ != LockoutMode::TIMED || timedStartMs_ <= 0) return 0;
    const int64_t elapsed = bootTimeMs() - timedStartMs_;
    const int64_t remaining = kTimedDurationMs - elapsed;
    return remaining > 0 ? remaining : 0;
}

}  // namespace aidl::android::hardware::biometrics::fingerprint::qti
