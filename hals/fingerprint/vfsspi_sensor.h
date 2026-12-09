/*
 * Copyright (C) 2026 The LineageOS Project
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#pragma once

#include <cstdint>
#include <string>

namespace aidl::android::hardware::biometrics::fingerprint::qti {

enum class WaitResult {
    Interrupt,
    Timeout,
    Canceled,
    Error,
};

// Userspace control interface for /dev/vfsspi (Validity/Synaptics VFS7xxx in TZ SPI mode).
// Uses an async-signal-safe self-pipe for SIGUSR2 DRDY interrupts plus a dedicated cancel pipe
// so waitInterrupt() wakes immediately without polling loops or unsafe mutex locks in a signal handler.
class VfsspiSensor {
  public:
    VfsspiSensor() = default;
    ~VfsspiSensor();

    VfsspiSensor(const VfsspiSensor&) = delete;
    VfsspiSensor& operator=(const VfsspiSensor&) = delete;

    bool open();
    void close();
    bool isOpen() const { return fd_ >= 0; }

    // Matches fpDeviceLDOCtrl (BAuthDeviceCtrl): toggles power control & SPI clock/suspend.
    bool deviceControl(bool on);

    // Matches fpDevicePowerCtrl (BAuthDevicePowerCtrl): full power rail & reset cycle.
    bool powerControl(bool on);

    // Matches fpDeviceReset (BAuthDeviceReset / BAuthPostDeviceCtrl).
    bool reset();

    // Matches fpDeviceSpiCtl (BAuthDeviceSpiCtrl): 9.6 MHz SPI clock enable/disable.
    bool setSpiClock(bool on);

    // Matches fpDeviceEnableInt (BAuthDeviceEnableInt).
    bool setDrdyInterrupt(bool enable);

    // Wait for DRDY IRQ (timeoutMs == UINT32_MAX waits until IRQ or cancel).
    WaitResult waitInterrupt(uint32_t timeoutMs);

    // Wake any in-flight waitInterrupt() call immediately.
    void signalCancel();
    void clearCancel();

    // Matches fpDeviceSensorType / fpGetSensorOrient / fpDeviceSetFingerLock.
    bool setSensorType(int32_t sensorType);
    bool getSensorOrientation(uint32_t* orientation);
    bool setLockscreenMode(bool enabled);

    // Sysfs helpers under /sys/class/fingerprint/fingerprint/.
    static std::string readSysfsSensorName();
    static int32_t readSysfsTypeCheck();
    static int32_t readSysfsAdm();

  private:
    static void drdySignalHandler(int sig);
    static void drainPipe(int rdFd);
    bool ensureOpen();

    int fd_ = -1;
    int drdyPipe_[2] = {-1, -1};
    int cancelPipe_[2] = {-1, -1};
};

}  // namespace aidl::android::hardware::biometrics::fingerprint::qti
