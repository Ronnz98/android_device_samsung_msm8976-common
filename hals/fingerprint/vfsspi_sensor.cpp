/*
 * Copyright (C) 2026 The LineageOS Project
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#define LOG_TAG "fingerprint-qti-vfsspi"

#include "vfsspi_sensor.h"

#include <android-base/logging.h>
#include <cerrno>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <linux/ioctl.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <time.h>
#include <unistd.h>

#include <atomic>
#include <limits>

namespace aidl::android::hardware::biometrics::fingerprint::qti {
namespace {

constexpr char kDevicePath[] = "/dev/vfsspi";
constexpr char kSysfsName[] = "/sys/class/fingerprint/fingerprint/name";
constexpr char kSysfsTypeCheck[] = "/sys/class/fingerprint/fingerprint/type_check";
constexpr char kSysfsAdm[] = "/sys/class/fingerprint/fingerprint/adm";

constexpr uint8_t kIoctlMagic = 'k';
constexpr unsigned long kIoctlDeviceReset = _IO(kIoctlMagic, 2);
constexpr unsigned long kIoctlSetClk = _IOW(kIoctlMagic, 3, unsigned int);
constexpr unsigned long kIoctlRegisterDrdySignal = _IOW(kIoctlMagic, 5, unsigned int);
constexpr unsigned long kIoctlSetDrdyInt = _IOW(kIoctlMagic, 8, unsigned int);
constexpr unsigned long kIoctlDeviceSuspend = _IO(kIoctlMagic, 9);
constexpr unsigned long kIoctlPowerOn = _IO(kIoctlMagic, 13);
constexpr unsigned long kIoctlPowerOff = _IO(kIoctlMagic, 14);
constexpr unsigned long kIoctlDisableSpiClock = _IO(kIoctlMagic, 15);
constexpr unsigned long kIoctlGetSensorOrient = _IOR(kIoctlMagic, 18, unsigned int);
constexpr unsigned long kIoctlSetSensorType = _IOW(kIoctlMagic, 20, unsigned int);
constexpr unsigned long kIoctlSetLockscreen = _IOW(kIoctlMagic, 22, unsigned int);
constexpr unsigned long kIoctlPowerControl = _IOW(kIoctlMagic, 23, unsigned int);

// 9600 kHz = 9.6 MHz SPI clock (0x2580), matching fpDeviceOpen / fpDeviceSpiCtl.
constexpr uint16_t kSpiClockKhz = 0x2580;

// SIGUSR2 (12), matching fpDeviceOpen (0x0c).
constexpr int kDrdySignal = SIGUSR2;

struct VfsspiRegisterSignal {
    int32_t user_pid;
    int32_t signal_id;
};

std::atomic<int> sDrdyPipeWrFd{-1};

int64_t monotonicMs() {
    struct timespec ts {};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<int64_t>(ts.tv_sec) * 1000LL + (ts.tv_nsec / 1000000LL);
}

int ioctlRetry(int fd, unsigned long req, void* arg) {
    int rc;
    do {
        rc = ::ioctl(fd, req, arg);
    } while (rc < 0 && errno == EINTR);
    return rc;
}

bool readSysfsSmall(const char* path, char* buf, size_t bufLen) {
    int fd = ::open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    ssize_t n;
    do {
        n = ::read(fd, buf, bufLen - 1);
    } while (n < 0 && errno == EINTR);
    ::close(fd);
    if (n <= 0) return false;
    buf[n] = '\0';
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r' || buf[n - 1] == ' ')) {
        buf[--n] = '\0';
    }
    return true;
}

}  // namespace

VfsspiSensor::~VfsspiSensor() {
    close();
}

void VfsspiSensor::drdySignalHandler(int sig) {
    if (sig != kDrdySignal) return;
    int wr = sDrdyPipeWrFd.load(std::memory_order_acquire);
    if (wr < 0) return;
    const int savedErrno = errno;
    const uint8_t byte = 1;
    ssize_t r;
    do {
        r = ::write(wr, &byte, 1);
    } while (r < 0 && errno == EINTR);
    (void)r;
    errno = savedErrno;
}

void VfsspiSensor::drainPipe(int rdFd) {
    if (rdFd < 0) return;
    uint8_t buf[64];
    for (;;) {
        ssize_t n = ::read(rdFd, buf, sizeof(buf));
        if (n > 0) continue;
        if (n < 0 && errno == EINTR) continue;
        break;
    }
}

bool VfsspiSensor::open() {
    if (fd_ >= 0) return true;

    if (::pipe2(drdyPipe_, O_NONBLOCK | O_CLOEXEC) != 0) {
        PLOG(ERROR) << "Failed to create DRDY pipe";
        close();
        return false;
    }
    if (::pipe2(cancelPipe_, O_NONBLOCK | O_CLOEXEC) != 0) {
        PLOG(ERROR) << "Failed to create cancel pipe";
        close();
        return false;
    }

    fd_ = ::open(kDevicePath, O_RDWR | O_CLOEXEC);
    if (fd_ < 0) {
        PLOG(ERROR) << "Failed to open " << kDevicePath;
        close();
        return false;
    }

    uint16_t disable = 0;
    if (ioctlRetry(fd_, kIoctlSetDrdyInt, &disable) != 0) {
        PLOG(ERROR) << "VFSSPI_IOCTL_SET_DRDY_INT(0) failed";
        close();
        return false;
    }

    sDrdyPipeWrFd.store(drdyPipe_[1], std::memory_order_release);

    struct sigaction sa {};
    sa.sa_handler = &VfsspiSensor::drdySignalHandler;
    sa.sa_flags = SA_RESTART;
    sigemptyset(&sa.sa_mask);
    if (::sigaction(kDrdySignal, &sa, nullptr) != 0) {
        PLOG(ERROR) << "sigaction(SIGUSR2) failed";
        close();
        return false;
    }

    VfsspiRegisterSignal reg{
            .user_pid = static_cast<int32_t>(::getpid()),
            .signal_id = kDrdySignal,
    };
    if (ioctlRetry(fd_, kIoctlRegisterDrdySignal, &reg) != 0) {
        PLOG(ERROR) << "VFSSPI_IOCTL_REGISTER_DRDY_SIGNAL failed";
        close();
        return false;
    }

    uint16_t clk = kSpiClockKhz;
    if (ioctlRetry(fd_, kIoctlSetClk, &clk) != 0) {
        PLOG(ERROR) << "VFSSPI_IOCTL_SET_CLK failed";
        close();
        return false;
    }

    LOG(INFO) << "Opened " << kDevicePath << " (SIGUSR2 DRDY registered, pid=" << reg.user_pid
              << ")";
    return true;
}

void VfsspiSensor::close() {
    if (fd_ >= 0) {
        uint16_t disable = 0;
        ioctlRetry(fd_, kIoctlSetDrdyInt, &disable);
        ioctlRetry(fd_, kIoctlDisableSpiClock, nullptr);
        ::close(fd_);
        fd_ = -1;
    }

    sDrdyPipeWrFd.store(-1, std::memory_order_release);

    for (int& p : drdyPipe_) {
        if (p >= 0) {
            ::close(p);
            p = -1;
        }
    }
    for (int& p : cancelPipe_) {
        if (p >= 0) {
            ::close(p);
            p = -1;
        }
    }
}

bool VfsspiSensor::ensureOpen() {
    return fd_ >= 0 || open();
}

bool VfsspiSensor::deviceControl(bool on) {
    if (!ensureOpen()) return false;
    int32_t val = on ? 1 : 0;
    if (!on) {
        if (ioctlRetry(fd_, kIoctlDeviceSuspend, nullptr) != 0) {
            PLOG(ERROR) << "VFSSPI_IOCTL_DEVICE_SUSPEND failed";
            return false;
        }
        ioctlRetry(fd_, kIoctlDisableSpiClock, nullptr);
        if (ioctlRetry(fd_, kIoctlPowerControl, &val) != 0) {
            PLOG(ERROR) << "VFSSPI_IOCTL_POWER_CONTROL(0) failed";
            return false;
        }
        return true;
    }
    if (ioctlRetry(fd_, kIoctlPowerControl, &val) != 0) {
        PLOG(ERROR) << "VFSSPI_IOCTL_POWER_CONTROL(1) failed";
        return false;
    }
    uint16_t clk = kSpiClockKhz;
    if (ioctlRetry(fd_, kIoctlSetClk, &clk) != 0) {
        PLOG(ERROR) << "VFSSPI_IOCTL_SET_CLK failed";
        return false;
    }
    return true;
}

bool VfsspiSensor::powerControl(bool on) {
    if (!ensureOpen()) return false;
    if (!on) {
        if (ioctlRetry(fd_, kIoctlDeviceSuspend, nullptr) != 0) {
            PLOG(ERROR) << "VFSSPI_IOCTL_DEVICE_SUSPEND failed";
            return false;
        }
        if (ioctlRetry(fd_, kIoctlPowerOff, nullptr) != 0) {
            PLOG(ERROR) << "VFSSPI_IOCTL_POWER_OFF failed";
            return false;
        }
        ioctlRetry(fd_, kIoctlDisableSpiClock, nullptr);
        return true;
    }
    uint16_t clk = kSpiClockKhz;
    if (ioctlRetry(fd_, kIoctlSetClk, &clk) != 0) {
        PLOG(ERROR) << "VFSSPI_IOCTL_SET_CLK failed";
        return false;
    }
    if (ioctlRetry(fd_, kIoctlPowerOn, nullptr) != 0) {
        PLOG(ERROR) << "VFSSPI_IOCTL_POWER_ON failed";
        return false;
    }
    if (ioctlRetry(fd_, kIoctlDeviceReset, nullptr) != 0) {
        PLOG(ERROR) << "VFSSPI_IOCTL_DEVICE_RESET failed";
        return false;
    }
    return true;
}

bool VfsspiSensor::reset() {
    if (!ensureOpen()) return false;
    if (ioctlRetry(fd_, kIoctlDeviceReset, nullptr) != 0) {
        PLOG(ERROR) << "VFSSPI_IOCTL_DEVICE_RESET failed";
        return false;
    }
    return true;
}

bool VfsspiSensor::setSpiClock(bool on) {
    if (!ensureOpen()) return false;
    if (!on) {
        ioctlRetry(fd_, kIoctlDisableSpiClock, nullptr);
        return true;
    }
    uint16_t clk = kSpiClockKhz;
    if (ioctlRetry(fd_, kIoctlSetClk, &clk) != 0) {
        PLOG(ERROR) << "VFSSPI_IOCTL_SET_CLK failed";
        return false;
    }
    return true;
}

bool VfsspiSensor::setDrdyInterrupt(bool enable) {
    if (!ensureOpen()) return false;
    if (enable) {
        drainPipe(drdyPipe_[0]);
    }
    uint16_t val = enable ? 1 : 0;
    if (ioctlRetry(fd_, kIoctlSetDrdyInt, &val) != 0) {
        PLOG(ERROR) << "VFSSPI_IOCTL_SET_DRDY_INT(" << val << ") failed";
        return false;
    }
    if (!enable) {
        drainPipe(drdyPipe_[0]);
    }
    return true;
}

WaitResult VfsspiSensor::waitInterrupt(uint32_t timeoutMs) {
    if (drdyPipe_[0] < 0 || cancelPipe_[0] < 0) return WaitResult::Error;

    const bool infinite = (timeoutMs == std::numeric_limits<uint32_t>::max());
    const int64_t deadline = infinite ? 0 : (monotonicMs() + static_cast<int64_t>(timeoutMs));

    for (;;) {
        int pollTimeout = -1;
        if (!infinite) {
            int64_t rem = deadline - monotonicMs();
            if (rem <= 0) {
                pollTimeout = 0;
            } else if (rem > std::numeric_limits<int>::max()) {
                pollTimeout = std::numeric_limits<int>::max();
            } else {
                pollTimeout = static_cast<int>(rem);
            }
        }

        struct pollfd fds[2] = {
                {.fd = cancelPipe_[0], .events = POLLIN, .revents = 0},
                {.fd = drdyPipe_[0], .events = POLLIN, .revents = 0},
        };
        int rc = ::poll(fds, 2, pollTimeout);
        if (rc < 0) {
            if (errno == EINTR) continue;
            PLOG(ERROR) << "poll(vfsspi) failed";
            return WaitResult::Error;
        }
        if (rc == 0) {
            return WaitResult::Timeout;
        }
        if (fds[0].revents & POLLIN) {
            return WaitResult::Canceled;
        }
        if (fds[1].revents & POLLIN) {
            drainPipe(drdyPipe_[0]);
            return WaitResult::Interrupt;
        }
        return WaitResult::Error;
    }
}

void VfsspiSensor::signalCancel() {
    if (cancelPipe_[1] < 0) return;
    const uint8_t byte = 1;
    ssize_t r;
    do {
        r = ::write(cancelPipe_[1], &byte, 1);
    } while (r < 0 && errno == EINTR);
    (void)r;
}

void VfsspiSensor::clearCancel() {
    drainPipe(cancelPipe_[0]);
}

bool VfsspiSensor::setSensorType(int32_t sensorType) {
    if (!ensureOpen()) return false;
    int32_t val = sensorType;
    if (ioctlRetry(fd_, kIoctlSetSensorType, &val) != 0) {
        PLOG(ERROR) << "VFSSPI_IOCTL_SET_SENSOR_TYPE(" << val << ") failed";
        return false;
    }
    return true;
}

bool VfsspiSensor::getSensorOrientation(uint32_t* orientation) {
    if (!orientation || !ensureOpen()) return false;
    uint32_t val = 0;
    if (ioctlRetry(fd_, kIoctlGetSensorOrient, &val) != 0) {
        PLOG(ERROR) << "VFSSPI_IOCTL_GET_SENSOR_ORIENT failed";
        return false;
    }
    *orientation = val;
    return true;
}

bool VfsspiSensor::setLockscreenMode(bool enabled) {
    if (!ensureOpen()) return false;
    uint32_t val = enabled ? 1 : 0;
    if (ioctlRetry(fd_, kIoctlSetLockscreen, &val) != 0) {
        PLOG(ERROR) << "VFSSPI_IOCTL_SET_LOCKSCREEN(" << val << ") failed";
        return false;
    }
    return true;
}

std::string VfsspiSensor::readSysfsSensorName() {
    char buf[32] = {};
    if (!readSysfsSmall(kSysfsName, buf, sizeof(buf))) return "";
    return std::string(buf);
}

int32_t VfsspiSensor::readSysfsTypeCheck() {
    char buf[16] = {};
    if (!readSysfsSmall(kSysfsTypeCheck, buf, sizeof(buf))) return -1;
    return static_cast<int32_t>(std::atoi(buf));
}

int32_t VfsspiSensor::readSysfsAdm() {
    char buf[16] = {};
    if (!readSysfsSmall(kSysfsAdm, buf, sizeof(buf))) return 0;
    return static_cast<int32_t>(std::atoi(buf));
}

}  // namespace aidl::android::hardware::biometrics::fingerprint::qti
