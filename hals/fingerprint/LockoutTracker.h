/*
 * Copyright (C) 2026 The LineageOS Project
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#pragma once

#include <cstdint>

namespace aidl::android::hardware::biometrics::fingerprint::qti {

enum class LockoutMode {
    NONE,
    TIMED,
    PERMANENT,
};

class LockoutTracker {
  public:
    static constexpr int32_t kTimedThreshold = 5;
    static constexpr int64_t kTimedDurationMs = 30 * 1000;
    static constexpr int32_t kPermanentThreshold = 20;

    void reset(bool clearAttemptCounter);
    void addFailedAttempt();
    LockoutMode getMode();
    int64_t getLockoutTimeLeftMs() const;

  private:
    static int64_t bootTimeMs();

    int32_t failedCount_ = 0;
    int64_t timedStartMs_ = 0;
    LockoutMode mode_ = LockoutMode::NONE;
};

}  // namespace aidl::android::hardware::biometrics::fingerprint::qti
