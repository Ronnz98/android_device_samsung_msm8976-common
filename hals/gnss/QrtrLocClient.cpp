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

#define LOG_TAG "QrtrLocClient"

#include "QrtrLocClient.h"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <cstring>
#include <ctime>
#include <inttypes.h>
#include <limits>
#include <linux/qrtr.h>
#include <log/log.h>
#include <poll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <unistd.h>
#include <utils/SystemClock.h>

#ifndef AF_QIPCRTR
#define AF_QIPCRTR 42
#endif

namespace aidl::android::hardware::gnss {
namespace {

// Qualcomm QMI Location Service (LOC v02) constants verified against libqmi
// (data/qmi-service-loc.json) and Linux drivers/soc/qcom/qmi_interface.c.
constexpr uint32_t kQmiLocServiceId = 0x0010;
constexpr uint8_t kDefaultSessionId = 1;

// QMI wire message types
constexpr uint8_t kQmiTypeRequest = 0x00;
constexpr uint8_t kQmiTypeResponse = 0x02;
constexpr uint8_t kQmiTypeIndication = 0x04;

// QMI_LOC message IDs
constexpr uint16_t kQmiLocRegEventsReq = 0x0021;
constexpr uint16_t kQmiLocStartReq = 0x0022;
constexpr uint16_t kQmiLocStopReq = 0x0023;
constexpr uint16_t kQmiLocEventPositionReportInd = 0x0024;
constexpr uint16_t kQmiLocEventGnssSvInfoInd = 0x0025;
constexpr uint16_t kQmiLocEventNmeaInd = 0x0026;
constexpr uint16_t kQmiLocEventInjectTimeReqInd = 0x0028;
constexpr uint16_t kQmiLocEventInjectPredictedOrbitsReqInd = 0x0029;
constexpr uint16_t kQmiLocEventInjectPositionReqInd = 0x002A;
constexpr uint16_t kQmiLocEventEngineStateInd = 0x002B;
constexpr uint16_t kQmiLocInjectPredictedOrbitsDataReq = 0x0035;
constexpr uint16_t kQmiLocInjectPredictedOrbitsDataInd = 0x0035;
constexpr uint16_t kQmiLocGetPredictedOrbitsSourceReq = 0x0036;
constexpr uint16_t kQmiLocGetPredictedOrbitsSourceInd = 0x0036;
constexpr uint16_t kQmiLocGetPredictedOrbitsValidityReq = 0x0037;
constexpr uint16_t kQmiLocGetPredictedOrbitsValidityInd = 0x0037;
constexpr uint16_t kQmiLocInjectUtcTimeReq = 0x0038;
constexpr uint16_t kQmiLocInjectPositionReq = 0x0039;
constexpr uint16_t kQmiLocDeleteAssistanceDataReq = 0x0044;
constexpr uint16_t kQmiLocSetOperationModeReq = 0x004A;
constexpr uint16_t kQmiLocSetXtraVersionCheckReq = 0x0085;

// QMI_LOC event registration bitmask (QmiLocEventRegistrationFlag)
constexpr uint64_t kQmiLocEventMaskPositionReport = 1ULL << 0;
constexpr uint64_t kQmiLocEventMaskGnssSvInfo = 1ULL << 1;
constexpr uint64_t kQmiLocEventMaskNmea = 1ULL << 2;
constexpr uint64_t kQmiLocEventMaskInjectTimeReq = 1ULL << 4;
constexpr uint64_t kQmiLocEventMaskInjectPredictedOrbitsReq = 1ULL << 5;
constexpr uint64_t kQmiLocEventMaskInjectPositionReq = 1ULL << 6;
constexpr uint64_t kQmiLocEventMaskEngineState = 1ULL << 7;

// QMI_LOC indication status (QmiLocIndicationStatus)
constexpr uint32_t kQmiLocIndicationStatusSuccess = 0;

// QMI_LOC session status (QmiLocSessionStatus)
constexpr uint32_t kQmiLocSessionStatusSuccess = 0;

// QMI_LOC horizontal accuracy level (qmiLocAccuracyLevelEnumT_v02)
constexpr uint32_t kQmiLocAccuracyHigh = 3;

// QMI_LOC predicted orbits (XTRA) constants (libqmi qmi-service-loc.json)
constexpr uint32_t kQmiLocPredictedOrbitsFormatXtra = 0;
constexpr uint32_t kQmiLocXtraVersionCheckDisabled = 0;
constexpr uint32_t kQmiLocMaxPredictedOrbitsPartLen = 1024;
constexpr auto kPredictedOrbitsPartAckTimeout = std::chrono::milliseconds(5000);
// Sanity floor (2023-11-14 UTC) so unsynced 1970 RTC is never injected into MPSS.
constexpr int64_t kMinValidUtcMillis = 1700000000000LL;

// QMI_LOC intermediate report state (QmiLocIntermediateReportState)
constexpr uint32_t kQmiLocIntermediateReportEnable = 1;

// QMI_LOC engine state (QmiLocEngineState)
constexpr int32_t kQmiLocEngineStateOn = 1;
constexpr int32_t kQmiLocEngineStateOff = 2;

// QMI_LOC SV valid information flags (QmiLocSatelliteValidInformation)
constexpr uint32_t kSvValidSystem = 1U << 0;
constexpr uint32_t kSvValidId = 1U << 1;
constexpr uint32_t kSvValidInfoMask = 1U << 4;
constexpr uint32_t kSvValidElevation = 1U << 5;
constexpr uint32_t kSvValidAzimuth = 1U << 6;
constexpr uint32_t kSvValidSnr = 1U << 7;

// QMI_LOC SV navigation data bitmask
constexpr uint8_t kSvInfoHasEphemeris = 0x01;
constexpr uint8_t kSvInfoHasAlmanac = 0x02;

// QMI_LOC system enum (qmiLocSvSystemEnumT_v02)
constexpr uint32_t kQmiLocSystemGps = 1;
constexpr uint32_t kQmiLocSystemGalileo = 2;
constexpr uint32_t kQmiLocSystemSbas = 3;
constexpr uint32_t kQmiLocSystemCompass = 4;
constexpr uint32_t kQmiLocSystemGlonass = 5;
constexpr uint32_t kQmiLocSystemBds = 6;
constexpr uint32_t kQmiLocSystemQzss = 7;

struct __attribute__((packed)) QmiHeader {
    uint8_t type;
    uint16_t txnId;
    uint16_t msgId;
    uint16_t msgLen;
};

struct __attribute__((packed)) QmiTlvHeader {
    uint8_t type;
    uint16_t len;
};

struct __attribute__((packed)) QmiLocSvInfoWire {
    uint32_t validMask;
    uint32_t system;
    uint16_t gnssSvId;
    uint8_t healthStatus;
    uint32_t svStatus;
    uint8_t svInfoMask;
    float elevation;
    float azimuth;
    float snr;
};

static_assert(sizeof(QmiHeader) == 7, "QMI header must be 7 bytes");
static_assert(sizeof(QmiTlvHeader) == 3, "QMI TLV header must be 3 bytes");
static_assert(sizeof(QmiLocSvInfoWire) == 28, "QMI LOC SV entry must be 28 bytes");

template <typename T>
void appendTlv(std::vector<uint8_t>& out, uint8_t type, const T& value) {
    QmiTlvHeader hdr{type, static_cast<uint16_t>(sizeof(T))};
    const auto* hp = reinterpret_cast<const uint8_t*>(&hdr);
    out.insert(out.end(), hp, hp + sizeof(hdr));
    const auto* vp = reinterpret_cast<const uint8_t*>(&value);
    out.insert(out.end(), vp, vp + sizeof(T));
}

template <typename T>
bool readPod(const uint8_t* data, size_t len, T* out) {
    if (len < sizeof(T)) {
        return false;
    }
    std::memcpy(out, data, sizeof(T));
    return true;
}

int64_t currentUtcMillis() {
    auto now = std::chrono::system_clock::now().time_since_epoch();
    return std::chrono::duration_cast<std::chrono::milliseconds>(now).count();
}

void logPredictedOrbitsServerList(const char* sourceTag, const uint8_t* val, size_t vlen) {
    if (vlen < 1) {
        return;
    }
    uint8_t count = val[0];
    size_t off = 1;
    for (uint8_t i = 0; i < count && off < vlen; ++i) {
        uint8_t slen = val[off++];
        if (off + slen > vlen) {
            break;
        }
        const char* str = reinterpret_cast<const char*>(val + off);
        size_t cleanLen = strnlen(str, slen);
        if (cleanLen > 0) {
            ALOGI("%s XTRA server[%u]: %.*s", sourceTag, i, static_cast<int>(cleanLen), str);
        }
        off += slen;
    }
}

}  // namespace

QrtrLocClient::QrtrLocClient(Callbacks callbacks) : mCallbacks(std::move(callbacks)) {}

QrtrLocClient::~QrtrLocClient() {
    shutdown();
}

bool QrtrLocClient::init() {
    if (mRunning.exchange(true)) {
        return true;
    }

    mWakeFd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (mWakeFd < 0) {
        ALOGE("eventfd() failed: %s", strerror(errno));
        mRunning = false;
        return false;
    }

    mWorkerThread = std::thread(&QrtrLocClient::workerLoop, this);
    return true;
}

void QrtrLocClient::shutdown() {
    if (!mRunning.exchange(false)) {
        return;
    }

    cancelPendingOrbitsAck();

    if (mWakeFd >= 0) {
        uint64_t val = 1;
        TEMP_FAILURE_RETRY(write(mWakeFd, &val, sizeof(val)));
    }

    if (mWorkerThread.joinable()) {
        mWorkerThread.join();
    }

    closeQrtrSocket();

    if (mWakeFd >= 0) {
        close(mWakeFd);
        mWakeFd = -1;
    }
}

bool QrtrLocClient::openQrtrSocket() {
    int fd = socket(AF_QIPCRTR, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        ALOGW("socket(AF_QIPCRTR) failed: %s (waiting for qrtr kernel module)", strerror(errno));
        return false;
    }

    struct sockaddr_qrtr localSq {};
    socklen_t slen = sizeof(localSq);
    if (getsockname(fd, reinterpret_cast<struct sockaddr*>(&localSq), &slen) < 0) {
        ALOGE("getsockname(AF_QIPCRTR) failed: %s", strerror(errno));
        close(fd);
        return false;
    }

    {
        std::lock_guard<std::mutex> lock(mSendMutex);
        mSockFd = fd;
        mLocalNode = localSq.sq_node;
    }

    ALOGI("Opened QRTR socket fd=%d local_node=%u local_port=%u", fd, localSq.sq_node,
          localSq.sq_port);
    return sendLookupRequest();
}

void QrtrLocClient::closeQrtrSocket() {
    {
        std::lock_guard<std::mutex> lock(mSendMutex);
        mServerReady = false;
        mServerNode = 0;
        mServerPort = 0;
        if (mSockFd >= 0) {
            close(mSockFd);
            mSockFd = -1;
        }
    }
    cancelPendingOrbitsAck();
}

void QrtrLocClient::cancelPendingOrbitsAck() {
    {
        std::lock_guard<std::mutex> lock(mOrbitsAckMutex);
        mOrbitsAckPending = false;
    }
    mOrbitsAckCv.notify_all();
}

bool QrtrLocClient::sendLookupRequest() {
    struct qrtr_ctrl_pkt pkt {};
    pkt.cmd = QRTR_TYPE_NEW_LOOKUP;
    pkt.server.service = kQmiLocServiceId;
    pkt.server.instance = 0;  // wildcard version & instance (matches any QMI_LOC)

    struct sockaddr_qrtr ctrlSq {};
    ctrlSq.sq_family = AF_QIPCRTR;
    ctrlSq.sq_node = mLocalNode;
    ctrlSq.sq_port = QRTR_PORT_CTRL;

    std::lock_guard<std::mutex> lock(mSendMutex);
    if (mSockFd < 0) {
        return false;
    }

    ssize_t rc = sendto(mSockFd, &pkt, sizeof(pkt), 0,
                        reinterpret_cast<const struct sockaddr*>(&ctrlSq), sizeof(ctrlSq));
    if (rc < 0) {
        ALOGE("sendto(QRTR_TYPE_NEW_LOOKUP for QMI_LOC) failed: %s", strerror(errno));
        return false;
    }

    ALOGI("Registered QRTR lookup for QMI_LOC service 0x%04x", kQmiLocServiceId);
    return true;
}

void QrtrLocClient::workerLoop() {
    std::vector<uint8_t> rxBuf(8192);

    while (mRunning.load()) {
        if (mSockFd < 0) {
            if (!openQrtrSocket()) {
                // Wait up to 2 seconds or until woken by shutdown()
                struct pollfd pfd {
                    .fd = mWakeFd,
                    .events = POLLIN,
                    .revents = 0,
                };
                poll(&pfd, 1, 2000);
                continue;
            }
        }

        struct pollfd pfds[2] = {
                {.fd = mSockFd, .events = POLLIN, .revents = 0},
                {.fd = mWakeFd, .events = POLLIN, .revents = 0},
        };

        int ret = TEMP_FAILURE_RETRY(poll(pfds, 2, -1));
        if (ret < 0) {
            ALOGE("poll() failed: %s", strerror(errno));
            continue;
        }

        if (pfds[1].revents & POLLIN) {
            uint64_t val = 0;
            TEMP_FAILURE_RETRY(read(mWakeFd, &val, sizeof(val)));
            if (!mRunning.load()) {
                break;
            }
        }

        if (pfds[0].revents & (POLLERR | POLLHUP | POLLNVAL)) {
            ALOGW("QRTR socket error/hangup (revents=0x%x), reopening", pfds[0].revents);
            closeQrtrSocket();
            continue;
        }

        if (pfds[0].revents & POLLIN) {
            struct sockaddr_qrtr from {};
            socklen_t fromLen = sizeof(from);
            ssize_t n = TEMP_FAILURE_RETRY(recvfrom(mSockFd, rxBuf.data(), rxBuf.size(), 0,
                                                    reinterpret_cast<struct sockaddr*>(&from),
                                                    &fromLen));
            if (n < 0) {
                if (errno != EAGAIN && errno != EWOULDBLOCK) {
                    ALOGE("recvfrom(AF_QIPCRTR) failed: %s", strerror(errno));
                }
                continue;
            }

            if (from.sq_port == QRTR_PORT_CTRL) {
                handleControlPacket(rxBuf.data(), static_cast<size_t>(n));
            } else {
                handleQmiPacket(rxBuf.data(), static_cast<size_t>(n));
            }
        }
    }
}

void QrtrLocClient::handleControlPacket(const uint8_t* buf, size_t len) {
    if (len < sizeof(struct qrtr_ctrl_pkt)) {
        return;
    }

    struct qrtr_ctrl_pkt pkt {};
    std::memcpy(&pkt, buf, sizeof(pkt));

    switch (pkt.cmd) {
        case QRTR_TYPE_NEW_SERVER: {
            // End-of-listing marker from net/qrtr/ns.c has all-zero fields.
            if (pkt.server.service == 0 && pkt.server.node == 0 && pkt.server.port == 0) {
                return;
            }
            if (pkt.server.service != kQmiLocServiceId) {
                return;
            }

            {
                std::lock_guard<std::mutex> lock(mSendMutex);
                mServerNode = pkt.server.node;
                mServerPort = pkt.server.port;
                mServerReady = true;
            }

            ALOGI("Discovered QMI_LOC server: service=0x%x instance=0x%x node=%u port=%u",
                  pkt.server.service, pkt.server.instance, pkt.server.node, pkt.server.port);

            sendRegisterEvents();
            {
                std::vector<uint8_t> vcTlvs;
                appendTlv(vcTlvs, 0x01, kQmiLocXtraVersionCheckDisabled);
                sendQmiRequest(kQmiLocSetXtraVersionCheckReq, vcTlvs);
            }
            sendGetPredictedOrbitsSource();
            if (mCallbacks.onRequestTime) {
                mCallbacks.onRequestTime();
            }

            std::lock_guard<std::mutex> stateLock(mStateMutex);
            if (mTrackingDesired) {
                ALOGI("Replaying active GNSS tracking session on QMI_LOC server");
                sendStartLocked();
            }
            break;
        }
        case QRTR_TYPE_DEL_SERVER: {
            bool wasMine = false;
            {
                std::lock_guard<std::mutex> lock(mSendMutex);
                if (mServerReady.load() && pkt.server.node == mServerNode &&
                    pkt.server.port == mServerPort) {
                    mServerReady = false;
                    mServerNode = 0;
                    mServerPort = 0;
                    wasMine = true;
                }
            }
            if (wasMine) {
                cancelPendingOrbitsAck();
                ALOGW("QMI_LOC server removed (MPSS reset/offline)");
                if (mCallbacks.onEngineState) {
                    mCallbacks.onEngineState(IGnssCallback::GnssStatusValue::ENGINE_OFF);
                }
            }
            break;
        }
        default:
            break;
    }
}

uint16_t QrtrLocClient::allocateTxnId() {
    uint16_t txnId = mNextTxnId.fetch_add(1);
    if (txnId == 0) {
        txnId = mNextTxnId.fetch_add(1);
    }
    return txnId;
}

bool QrtrLocClient::sendQmiRequest(uint16_t msgId, const std::vector<uint8_t>& tlvs) {
    return sendQmiRequestWithTxn(allocateTxnId(), msgId, tlvs);
}

bool QrtrLocClient::sendQmiRequestWithTxn(uint16_t txnId, uint16_t msgId,
                                          const std::vector<uint8_t>& tlvs) {
    if (!mServerReady.load()) {
        ALOGW("Cannot send QMI_LOC msg 0x%04x: server not ready", msgId);
        return false;
    }
    if (tlvs.size() > std::numeric_limits<uint16_t>::max()) {
        ALOGE("QMI_LOC msg 0x%04x TLV payload too large: %zu bytes", msgId, tlvs.size());
        return false;
    }

    QmiHeader hdr{};
    hdr.type = kQmiTypeRequest;
    hdr.txnId = txnId;
    hdr.msgId = msgId;
    hdr.msgLen = static_cast<uint16_t>(tlvs.size());

    std::vector<uint8_t> pkt(sizeof(hdr) + tlvs.size());
    std::memcpy(pkt.data(), &hdr, sizeof(hdr));
    if (!tlvs.empty()) {
        std::memcpy(pkt.data() + sizeof(hdr), tlvs.data(), tlvs.size());
    }

    std::lock_guard<std::mutex> lock(mSendMutex);
    if (mSockFd < 0 || !mServerReady.load()) {
        return false;
    }

    struct sockaddr_qrtr dst {};
    dst.sq_family = AF_QIPCRTR;
    dst.sq_node = mServerNode;
    dst.sq_port = mServerPort;

    ssize_t rc = sendto(mSockFd, pkt.data(), pkt.size(), 0,
                        reinterpret_cast<const struct sockaddr*>(&dst), sizeof(dst));
    if (rc < 0) {
        ALOGE("sendto(QMI_LOC msg=0x%04x) failed: %s", msgId, strerror(errno));
        return false;
    }
    return true;
}

bool QrtrLocClient::sendRegisterEvents() {
    uint64_t mask = kQmiLocEventMaskPositionReport | kQmiLocEventMaskGnssSvInfo |
                    kQmiLocEventMaskNmea | kQmiLocEventMaskInjectTimeReq |
                    kQmiLocEventMaskInjectPredictedOrbitsReq | kQmiLocEventMaskInjectPositionReq |
                    kQmiLocEventMaskEngineState;
    std::vector<uint8_t> tlvs;
    appendTlv(tlvs, 0x01, mask);
    ALOGD("Sending QMI_LOC_REG_EVENTS_REQ mask=0x%llx", static_cast<unsigned long long>(mask));
    return sendQmiRequest(kQmiLocRegEventsReq, tlvs);
}

bool QrtrLocClient::sendGetPredictedOrbitsSource() {
    return sendQmiRequest(kQmiLocGetPredictedOrbitsSourceReq, {});
}

bool QrtrLocClient::setOperationMode(OperationMode mode) {
    {
        std::lock_guard<std::mutex> lock(mStateMutex);
        mOperationMode = mode;
    }
    if (!mServerReady.load()) {
        return true;  // Will be applied when server arrives
    }
    std::vector<uint8_t> tlvs;
    uint32_t wireMode = static_cast<uint32_t>(mode);
    appendTlv(tlvs, 0x01, wireMode);
    return sendQmiRequest(kQmiLocSetOperationModeReq, tlvs);
}

bool QrtrLocClient::sendStartLocked() {
    if (!mServerReady.load()) {
        return false;
    }

    // Apply current operation mode before starting the fix session.
    {
        std::vector<uint8_t> modeTlvs;
        uint32_t wireMode = static_cast<uint32_t>(mOperationMode);
        appendTlv(modeTlvs, 0x01, wireMode);
        sendQmiRequest(kQmiLocSetOperationModeReq, modeTlvs);
    }

    std::vector<uint8_t> tlvs;
    appendTlv(tlvs, 0x01, kDefaultSessionId);
    uint32_t recurrence = static_cast<uint32_t>(mRecurrence);
    appendTlv(tlvs, 0x10, recurrence);
    appendTlv(tlvs, 0x11, kQmiLocAccuracyHigh);
    appendTlv(tlvs, 0x12, kQmiLocIntermediateReportEnable);
    appendTlv(tlvs, 0x13, mMinIntervalMs);

    ALOGI("Sending QMI_LOC_START_REQ recurrence=%u accuracy=%u minIntervalMs=%u", recurrence,
          kQmiLocAccuracyHigh, mMinIntervalMs);
    return sendQmiRequest(kQmiLocStartReq, tlvs);
}

bool QrtrLocClient::startSession(FixRecurrence recurrence, uint32_t minIntervalMs) {
    std::lock_guard<std::mutex> lock(mStateMutex);
    mTrackingDesired = true;
    mRecurrence = recurrence;
    mMinIntervalMs = minIntervalMs;
    if (!mServerReady.load()) {
        ALOGW("QMI_LOC server not ready yet; tracking will start once discovered");
        return true;
    }
    return sendStartLocked();
}

bool QrtrLocClient::stopSession() {
    {
        std::lock_guard<std::mutex> lock(mStateMutex);
        mTrackingDesired = false;
        mUsedSvIds.clear();
    }
    if (!mServerReady.load()) {
        return true;
    }
    std::vector<uint8_t> tlvs;
    appendTlv(tlvs, 0x01, kDefaultSessionId);
    ALOGI("Sending QMI_LOC_STOP_REQ");
    return sendQmiRequest(kQmiLocStopReq, tlvs);
}

bool QrtrLocClient::injectUtcTime(int64_t timeMs, uint32_t uncertaintyMs) {
    if (!mServerReady.load() || timeMs <= 0) {
        return false;
    }
    std::vector<uint8_t> tlvs;
    uint64_t utcMs = static_cast<uint64_t>(timeMs);
    appendTlv(tlvs, 0x01, utcMs);
    appendTlv(tlvs, 0x02, uncertaintyMs);
    return sendQmiRequest(kQmiLocInjectUtcTimeReq, tlvs);
}

bool QrtrLocClient::injectPosition(const GnssLocation& location) {
    if (!mServerReady.load()) {
        return false;
    }
    if ((location.gnssLocationFlags & GnssLocation::HAS_LAT_LONG) == 0) {
        return false;
    }

    std::vector<uint8_t> tlvs;
    appendTlv(tlvs, 0x10, location.latitudeDegrees);
    appendTlv(tlvs, 0x11, location.longitudeDegrees);
    if (location.gnssLocationFlags & GnssLocation::HAS_HORIZONTAL_ACCURACY) {
        float horUnc = static_cast<float>(location.horizontalAccuracyMeters);
        appendTlv(tlvs, 0x12, horUnc);
    }
    if (location.gnssLocationFlags & GnssLocation::HAS_ALTITUDE) {
        float alt = static_cast<float>(location.altitudeMeters);
        appendTlv(tlvs, 0x15, alt);
    }
    if (location.gnssLocationFlags & GnssLocation::HAS_VERTICAL_ACCURACY) {
        float vertUnc = static_cast<float>(location.verticalAccuracyMeters);
        appendTlv(tlvs, 0x17, vertUnc);
    }
    if (location.timestampMillis > 0) {
        uint64_t ts = static_cast<uint64_t>(location.timestampMillis);
        appendTlv(tlvs, 0x1B, ts);
    }

    return sendQmiRequest(kQmiLocInjectPositionReq, tlvs);
}

bool QrtrLocClient::injectPredictedOrbitsData(const std::vector<uint8_t>& data) {
    std::lock_guard<std::mutex> injectLock(mOrbitsInjectMutex);

    if (!mServerReady.load() || !mRunning.load()) {
        ALOGW("Cannot inject predicted orbits: QMI_LOC server not ready");
        return false;
    }
    if (data.empty()) {
        ALOGW("Cannot inject empty predicted orbits payload");
        return false;
    }

    uint32_t maxFileSize = 0;
    uint32_t maxPartSize = 0;
    {
        std::lock_guard<std::mutex> ackLock(mOrbitsAckMutex);
        maxFileSize = mMaxOrbitFileSize;
        maxPartSize = mMaxOrbitPartSize;
    }

    if (data.size() > std::numeric_limits<uint32_t>::max() || data.size() > maxFileSize) {
        ALOGE("Predicted orbits file too large: %zu bytes (max %u)", data.size(), maxFileSize);
        return false;
    }

    const uint32_t partSize = std::clamp(maxPartSize, 1U, kQmiLocMaxPredictedOrbitsPartLen);
    const size_t totalPartsSz = (data.size() + partSize - 1) / partSize;
    if (totalPartsSz == 0 || totalPartsSz > std::numeric_limits<uint16_t>::max()) {
        ALOGE("Predicted orbits part count out of range: %zu", totalPartsSz);
        return false;
    }

    // Ensure MPSS has valid UTC time before validating the injected XTRA3 epoch.
    const int64_t nowUtcMs = currentUtcMillis();
    if (nowUtcMs >= kMinValidUtcMillis) {
        injectUtcTime(nowUtcMs, 1000U);
    }

    const uint32_t totalSize = static_cast<uint32_t>(data.size());
    const uint16_t totalParts = static_cast<uint16_t>(totalPartsSz);
    std::vector<uint8_t> tlvs;
    tlvs.reserve(64 + partSize);

    for (uint16_t partNum = 1; partNum <= totalParts; ++partNum) {
        const size_t offset = static_cast<size_t>(partNum - 1) * partSize;
        const uint16_t chunkLen =
                static_cast<uint16_t>(std::min<size_t>(partSize, data.size() - offset));

        tlvs.clear();
        appendTlv(tlvs, 0x01, totalSize);
        appendTlv(tlvs, 0x02, totalParts);
        appendTlv(tlvs, 0x03, partNum);

        // TLV 0x04: uint16 length prefix + raw part bytes
        QmiTlvHeader dataHdr{0x04, static_cast<uint16_t>(sizeof(uint16_t) + chunkLen)};
        const auto* dhp = reinterpret_cast<const uint8_t*>(&dataHdr);
        tlvs.insert(tlvs.end(), dhp, dhp + sizeof(dataHdr));
        const auto* clp = reinterpret_cast<const uint8_t*>(&chunkLen);
        tlvs.insert(tlvs.end(), clp, clp + sizeof(chunkLen));
        tlvs.insert(tlvs.end(), data.data() + offset, data.data() + offset + chunkLen);

        appendTlv(tlvs, 0x10, kQmiLocPredictedOrbitsFormatXtra);

        const uint16_t txnId = allocateTxnId();
        {
            std::lock_guard<std::mutex> ackLock(mOrbitsAckMutex);
            mOrbitsAckPending = true;
            mOrbitsAckReceived = false;
            mOrbitsPendingTxnId = txnId;
            mOrbitsAckStatus = 1;
            mOrbitsAckHasPartNum = false;
            mOrbitsAckPartNum = 0;
        }

        if (!sendQmiRequestWithTxn(txnId, kQmiLocInjectPredictedOrbitsDataReq, tlvs)) {
            cancelPendingOrbitsAck();
            return false;
        }

        std::unique_lock<std::mutex> ackLock(mOrbitsAckMutex);
        const bool signaled = mOrbitsAckCv.wait_for(ackLock, kPredictedOrbitsPartAckTimeout, [&]() {
            return mOrbitsAckReceived || !mRunning.load() || !mServerReady.load();
        });
        if (!signaled || !mOrbitsAckReceived) {
            mOrbitsAckPending = false;
            ALOGW("Timed out or interrupted waiting for XTRA ACK on part %u/%u", partNum,
                  totalParts);
            return false;
        }
        if (mOrbitsAckStatus != kQmiLocIndicationStatusSuccess) {
            ALOGW("XTRA inject failed on part %u/%u: status=%u reportedPart=%s%u", partNum,
                  totalParts, mOrbitsAckStatus, mOrbitsAckHasPartNum ? "" : "(none):",
                  mOrbitsAckPartNum);
            return false;
        }
    }

    ALOGI("Injected XTRA predicted orbits: %u bytes (%u parts of <= %u bytes)", totalSize,
          totalParts, partSize);
    sendQmiRequest(kQmiLocGetPredictedOrbitsValidityReq, {});
    return true;
}

bool QrtrLocClient::deleteAssistanceData(bool deleteAll) {
    if (!mServerReady.load()) {
        return false;
    }
    std::vector<uint8_t> tlvs;
    uint8_t flag = deleteAll ? 1 : 0;
    appendTlv(tlvs, 0x01, flag);
    return sendQmiRequest(kQmiLocDeleteAssistanceDataReq, tlvs);
}

void QrtrLocClient::handleQmiPacket(const uint8_t* buf, size_t len) {
    if (len < sizeof(QmiHeader)) {
        return;
    }

    QmiHeader hdr{};
    std::memcpy(&hdr, buf, sizeof(hdr));
    if (sizeof(hdr) + hdr.msgLen > len) {
        ALOGW("Truncated QMI packet msg=0x%04x msgLen=%u rxLen=%zu", hdr.msgId, hdr.msgLen, len);
        return;
    }

    const uint8_t* payload = buf + sizeof(hdr);
    size_t payloadLen = hdr.msgLen;

    if (hdr.type == kQmiTypeResponse) {
        handleQmiResponse(hdr.msgId, hdr.txnId, payload, payloadLen);
        return;
    }

    if (hdr.type != kQmiTypeIndication) {
        return;
    }

    switch (hdr.msgId) {
        case kQmiLocEventPositionReportInd:
            handlePositionReportInd(payload, payloadLen);
            break;
        case kQmiLocEventGnssSvInfoInd:
            handleGnssSvInfoInd(payload, payloadLen);
            break;
        case kQmiLocEventNmeaInd:
            handleNmeaInd(payload, payloadLen);
            break;
        case kQmiLocEventEngineStateInd:
            handleEngineStateInd(payload, payloadLen);
            break;
        case kQmiLocEventInjectTimeReqInd:
            if (mCallbacks.onRequestTime) {
                mCallbacks.onRequestTime();
            }
            break;
        case kQmiLocEventInjectPredictedOrbitsReqInd:
            handleInjectPredictedOrbitsReqInd(payload, payloadLen);
            break;
        case kQmiLocEventInjectPositionReqInd:
            if (mCallbacks.onRequestLocation) {
                mCallbacks.onRequestLocation();
            }
            break;
        case kQmiLocInjectPredictedOrbitsDataInd:
            handleInjectPredictedOrbitsDataInd(payload, payloadLen);
            break;
        case kQmiLocGetPredictedOrbitsSourceInd:
            handleGetPredictedOrbitsSourceInd(payload, payloadLen);
            break;
        case kQmiLocGetPredictedOrbitsValidityInd:
            handleGetPredictedOrbitsValidityInd(payload, payloadLen);
            break;
        default:
            break;
    }
}

void QrtrLocClient::handleQmiResponse(uint16_t msgId, uint16_t txnId, const uint8_t* payload,
                                      size_t len) {
    size_t off = 0;
    while (off + sizeof(QmiTlvHeader) <= len) {
        QmiTlvHeader tlv{};
        std::memcpy(&tlv, payload + off, sizeof(tlv));
        off += sizeof(tlv);
        if (off + tlv.len > len) {
            break;
        }
        // Standard QMI Operation Result TLV (0x02): uint16 result, uint16 error
        if (tlv.type == 0x02 && tlv.len >= 4) {
            uint16_t result = 0;
            uint16_t err = 0;
            std::memcpy(&result, payload + off, 2);
            std::memcpy(&err, payload + off + 2, 2);
            if (result != 0) {
                ALOGW("QMI_LOC msg=0x%04x failed: result=%u err=%u", msgId, result, err);
                if (msgId == kQmiLocInjectPredictedOrbitsDataReq) {
                    bool notify = false;
                    {
                        std::lock_guard<std::mutex> ackLock(mOrbitsAckMutex);
                        if (mOrbitsAckPending && mOrbitsPendingTxnId == txnId) {
                            mOrbitsAckStatus = err != 0 ? err : 1U;
                            mOrbitsAckHasPartNum = false;
                            mOrbitsAckPartNum = 0;
                            mOrbitsAckReceived = true;
                            mOrbitsAckPending = false;
                            notify = true;
                        }
                    }
                    if (notify) {
                        mOrbitsAckCv.notify_all();
                    }
                }
            }
        }
        off += tlv.len;
    }
}

void QrtrLocClient::handlePositionReportInd(const uint8_t* payload, size_t len) {
    uint32_t sessionStatus = 0xFFFFFFFF;
    bool hasLat = false;
    bool hasLon = false;
    bool hasAltEllipsoid = false;
    float altSeaLevel = 0.0f;
    bool hasAltSeaLevel = false;

    GnssLocation loc{};
    loc.gnssLocationFlags = 0;

    std::unordered_set<uint16_t> usedSvs;
    bool hasUsedSvs = false;

    size_t off = 0;
    while (off + sizeof(QmiTlvHeader) <= len) {
        QmiTlvHeader tlv{};
        std::memcpy(&tlv, payload + off, sizeof(tlv));
        off += sizeof(tlv);
        if (off + tlv.len > len) {
            break;
        }
        const uint8_t* val = payload + off;
        size_t vlen = tlv.len;

        switch (tlv.type) {
            case 0x01:  // Session Status (uint32)
                readPod(val, vlen, &sessionStatus);
                break;
            case 0x10: {  // Latitude (double)
                double v = 0.0;
                if (readPod(val, vlen, &v) && std::isfinite(v)) {
                    loc.latitudeDegrees = v;
                    hasLat = true;
                }
                break;
            }
            case 0x11: {  // Longitude (double)
                double v = 0.0;
                if (readPod(val, vlen, &v) && std::isfinite(v)) {
                    loc.longitudeDegrees = v;
                    hasLon = true;
                }
                break;
            }
            case 0x12: {  // Horizontal Uncertainty Circular (float, meters)
                float v = 0.0f;
                if (readPod(val, vlen, &v) && std::isfinite(v) && v >= 0.0f) {
                    loc.horizontalAccuracyMeters = v;
                    loc.gnssLocationFlags |= GnssLocation::HAS_HORIZONTAL_ACCURACY;
                }
                break;
            }
            case 0x18: {  // Horizontal Speed (float, m/s)
                float v = 0.0f;
                if (readPod(val, vlen, &v) && std::isfinite(v) && v >= 0.0f) {
                    loc.speedMetersPerSec = v;
                    loc.gnssLocationFlags |= GnssLocation::HAS_SPEED;
                }
                break;
            }
            case 0x19: {  // Speed Uncertainty (float, m/s)
                float v = 0.0f;
                if (readPod(val, vlen, &v) && std::isfinite(v) && v >= 0.0f) {
                    loc.speedAccuracyMetersPerSecond = v;
                    loc.gnssLocationFlags |= GnssLocation::HAS_SPEED_ACCURACY;
                }
                break;
            }
            case 0x1A: {  // Altitude from Ellipsoid (float, meters)
                float v = 0.0f;
                if (readPod(val, vlen, &v) && std::isfinite(v)) {
                    loc.altitudeMeters = v;
                    loc.gnssLocationFlags |= GnssLocation::HAS_ALTITUDE;
                    hasAltEllipsoid = true;
                }
                break;
            }
            case 0x1B: {  // Altitude from Sea Level (float, meters, fallback)
                float v = 0.0f;
                if (readPod(val, vlen, &v) && std::isfinite(v)) {
                    altSeaLevel = v;
                    hasAltSeaLevel = true;
                }
                break;
            }
            case 0x1C: {  // Vertical Uncertainty (float, meters)
                float v = 0.0f;
                if (readPod(val, vlen, &v) && std::isfinite(v) && v >= 0.0f) {
                    loc.verticalAccuracyMeters = v;
                    loc.gnssLocationFlags |= GnssLocation::HAS_VERTICAL_ACCURACY;
                }
                break;
            }
            case 0x20: {  // Heading (float, degrees)
                float v = 0.0f;
                if (readPod(val, vlen, &v) && std::isfinite(v)) {
                    loc.bearingDegrees = v;
                    loc.gnssLocationFlags |= GnssLocation::HAS_BEARING;
                }
                break;
            }
            case 0x21: {  // Heading Uncertainty (float, degrees)
                float v = 0.0f;
                if (readPod(val, vlen, &v) && std::isfinite(v) && v >= 0.0f) {
                    loc.bearingAccuracyDegrees = v;
                    loc.gnssLocationFlags |= GnssLocation::HAS_BEARING_ACCURACY;
                }
                break;
            }
            case 0x25: {  // UTC Timestamp (uint64, milliseconds since epoch)
                uint64_t ts = 0;
                if (readPod(val, vlen, &ts) && ts > 0) {
                    loc.timestampMillis = static_cast<int64_t>(ts);
                }
                break;
            }
            case 0x2C: {  // Satellites Used array (uint8 count + uint16[])
                if (vlen >= 1) {
                    uint8_t count = val[0];
                    size_t avail = (vlen - 1) / sizeof(uint16_t);
                    size_t n = std::min<size_t>(count, avail);
                    for (size_t i = 0; i < n; ++i) {
                        uint16_t svId = 0;
                        std::memcpy(&svId, val + 1 + i * sizeof(uint16_t), sizeof(uint16_t));
                        usedSvs.insert(svId);
                    }
                    hasUsedSvs = true;
                }
                break;
            }
            default:
                break;
        }
        off += tlv.len;
    }

    if (hasUsedSvs) {
        std::lock_guard<std::mutex> lock(mStateMutex);
        mUsedSvIds = std::move(usedSvs);
    }

    if (sessionStatus != kQmiLocSessionStatusSuccess || !hasLat || !hasLon) {
        return;
    }

    loc.gnssLocationFlags |= GnssLocation::HAS_LAT_LONG;
    if (!hasAltEllipsoid && hasAltSeaLevel) {
        loc.altitudeMeters = altSeaLevel;
        loc.gnssLocationFlags |= GnssLocation::HAS_ALTITUDE;
    }
    if (loc.timestampMillis == 0) {
        loc.timestampMillis = currentUtcMillis();
    }

    loc.elapsedRealtime.flags =
            ElapsedRealtime::HAS_TIMESTAMP_NS | ElapsedRealtime::HAS_TIME_UNCERTAINTY_NS;
    loc.elapsedRealtime.timestampNs = ::android::elapsedRealtimeNano();
    loc.elapsedRealtime.timeUncertaintyNs = 10000000.0;  // ~10 ms conservative bound

    if (mCallbacks.onLocation) {
        mCallbacks.onLocation(loc);
    }
}

void QrtrLocClient::handleGnssSvInfoInd(const uint8_t* payload, size_t len) {
    std::vector<IGnssCallback::GnssSvInfo> svList;
    std::unordered_set<uint16_t> usedSnapshot;
    {
        std::lock_guard<std::mutex> lock(mStateMutex);
        usedSnapshot = mUsedSvIds;
    }

    size_t off = 0;
    while (off + sizeof(QmiTlvHeader) <= len) {
        QmiTlvHeader tlv{};
        std::memcpy(&tlv, payload + off, sizeof(tlv));
        off += sizeof(tlv);
        if (off + tlv.len > len) {
            break;
        }

        if (tlv.type == 0x10 && tlv.len >= 1) {
            const uint8_t* val = payload + off;
            uint8_t count = val[0];
            size_t avail = (tlv.len - 1) / sizeof(QmiLocSvInfoWire);
            size_t n = std::min<size_t>(count, avail);
            svList.reserve(n);

            for (size_t i = 0; i < n; ++i) {
                QmiLocSvInfoWire w{};
                std::memcpy(&w, val + 1 + i * sizeof(QmiLocSvInfoWire), sizeof(w));

                if ((w.validMask & (kSvValidSystem | kSvValidId)) !=
                    (kSvValidSystem | kSvValidId)) {
                    continue;
                }

                IGnssCallback::GnssSvInfo sv{};
                int svid = static_cast<int>(w.gnssSvId);
                switch (w.system) {
                    case kQmiLocSystemGps:
                        sv.constellation = GnssConstellationType::GPS;
                        sv.carrierFrequencyHz = 1575420000LL;
                        break;
                    case kQmiLocSystemGlonass:
                        sv.constellation = GnssConstellationType::GLONASS;
                        if (svid >= 65 && svid <= 96) {
                            svid -= 64;
                        }
                        sv.carrierFrequencyHz = 1602000000LL;
                        break;
                    case kQmiLocSystemCompass:
                    case kQmiLocSystemBds:
                        sv.constellation = GnssConstellationType::BEIDOU;
                        if (svid > 200) {
                            svid -= 200;
                        }
                        sv.carrierFrequencyHz = 1561098000LL;
                        break;
                    case kQmiLocSystemQzss:
                        sv.constellation = GnssConstellationType::QZSS;
                        sv.carrierFrequencyHz = 1575420000LL;
                        break;
                    case kQmiLocSystemGalileo:
                        sv.constellation = GnssConstellationType::GALILEO;
                        if (svid > 300) {
                            svid -= 300;
                        }
                        sv.carrierFrequencyHz = 1575420000LL;
                        break;
                    case kQmiLocSystemSbas:
                        sv.constellation = GnssConstellationType::SBAS;
                        sv.carrierFrequencyHz = 1575420000LL;
                        break;
                    default:
                        sv.constellation = GnssConstellationType::UNKNOWN;
                        sv.carrierFrequencyHz = 0;
                        break;
                }
                sv.svid = svid;
                sv.cN0Dbhz = ((w.validMask & kSvValidSnr) && std::isfinite(w.snr)) ? w.snr : 0.0f;
                sv.basebandCN0DbHz = sv.cN0Dbhz;
                sv.elevationDegrees =
                        ((w.validMask & kSvValidElevation) && std::isfinite(w.elevation))
                                ? w.elevation
                                : 0.0f;
                sv.azimuthDegrees = ((w.validMask & kSvValidAzimuth) && std::isfinite(w.azimuth))
                                            ? w.azimuth
                                            : 0.0f;

                int flags = 0;
                if (w.validMask & kSvValidInfoMask) {
                    if (w.svInfoMask & kSvInfoHasEphemeris) {
                        flags |= static_cast<int>(IGnssCallback::GnssSvFlags::HAS_EPHEMERIS_DATA);
                    }
                    if (w.svInfoMask & kSvInfoHasAlmanac) {
                        flags |= static_cast<int>(IGnssCallback::GnssSvFlags::HAS_ALMANAC_DATA);
                    }
                }
                if (usedSnapshot.count(w.gnssSvId) > 0) {
                    flags |= static_cast<int>(IGnssCallback::GnssSvFlags::USED_IN_FIX);
                }
                if (sv.carrierFrequencyHz > 0) {
                    flags |= static_cast<int>(IGnssCallback::GnssSvFlags::HAS_CARRIER_FREQUENCY);
                }
                sv.svFlag = flags;

                svList.push_back(std::move(sv));
            }
        }
        off += tlv.len;
    }

    if (!svList.empty() && mCallbacks.onSvStatus) {
        mCallbacks.onSvStatus(svList);
    }
}

void QrtrLocClient::handleNmeaInd(const uint8_t* payload, size_t len) {
    size_t off = 0;
    while (off + sizeof(QmiTlvHeader) <= len) {
        QmiTlvHeader tlv{};
        std::memcpy(&tlv, payload + off, sizeof(tlv));
        off += sizeof(tlv);
        if (off + tlv.len > len) {
            break;
        }
        if (tlv.type == 0x01 && tlv.len > 0) {
            const char* str = reinterpret_cast<const char*>(payload + off);
            size_t slen = strnlen(str, tlv.len);
            if (slen > 0 && mCallbacks.onNmea) {
                mCallbacks.onNmea(currentUtcMillis(), std::string(str, slen));
            }
        }
        off += tlv.len;
    }
}

void QrtrLocClient::handleEngineStateInd(const uint8_t* payload, size_t len) {
    size_t off = 0;
    while (off + sizeof(QmiTlvHeader) <= len) {
        QmiTlvHeader tlv{};
        std::memcpy(&tlv, payload + off, sizeof(tlv));
        off += sizeof(tlv);
        if (off + tlv.len > len) {
            break;
        }
        if (tlv.type == 0x01 && tlv.len >= sizeof(int32_t)) {
            int32_t state = 0;
            std::memcpy(&state, payload + off, sizeof(state));
            if (mCallbacks.onEngineState) {
                if (state == kQmiLocEngineStateOn) {
                    mCallbacks.onEngineState(IGnssCallback::GnssStatusValue::ENGINE_ON);
                } else if (state == kQmiLocEngineStateOff) {
                    mCallbacks.onEngineState(IGnssCallback::GnssStatusValue::ENGINE_OFF);
                }
            }
        }
        off += tlv.len;
    }
}

void QrtrLocClient::handleInjectPredictedOrbitsReqInd(const uint8_t* payload, size_t len) {
    size_t off = 0;
    while (off + sizeof(QmiTlvHeader) <= len) {
        QmiTlvHeader tlv{};
        std::memcpy(&tlv, payload + off, sizeof(tlv));
        off += sizeof(tlv);
        if (off + tlv.len > len) {
            break;
        }
        const uint8_t* val = payload + off;
        if (tlv.type == 0x01 && tlv.len >= 8) {
            uint32_t maxFile = 0;
            uint32_t maxPart = 0;
            std::memcpy(&maxFile, val, sizeof(maxFile));
            std::memcpy(&maxPart, val + sizeof(maxFile), sizeof(maxPart));
            if (maxFile > 0 && maxPart > 0) {
                std::lock_guard<std::mutex> ackLock(mOrbitsAckMutex);
                mMaxOrbitFileSize = maxFile;
                mMaxOrbitPartSize = std::min(maxPart, kQmiLocMaxPredictedOrbitsPartLen);
            }
            ALOGI("QMI_LOC requested XTRA injection: maxFile=%u maxPart=%u", maxFile, maxPart);
        } else if (tlv.type == 0x10) {
            logPredictedOrbitsServerList("InjectReq", val, tlv.len);
        }
        off += tlv.len;
    }

    if (mCallbacks.onRequestPredictedOrbits) {
        mCallbacks.onRequestPredictedOrbits();
    }
}

void QrtrLocClient::handleInjectPredictedOrbitsDataInd(const uint8_t* payload, size_t len) {
    uint32_t status = 1;
    bool hasStatus = false;
    bool hasPartNum = false;
    uint16_t partNum = 0;

    size_t off = 0;
    while (off + sizeof(QmiTlvHeader) <= len) {
        QmiTlvHeader tlv{};
        std::memcpy(&tlv, payload + off, sizeof(tlv));
        off += sizeof(tlv);
        if (off + tlv.len > len) {
            break;
        }
        const uint8_t* val = payload + off;
        if (tlv.type == 0x01 && readPod(val, tlv.len, &status)) {
            hasStatus = true;
        } else if (tlv.type == 0x10 && readPod(val, tlv.len, &partNum)) {
            hasPartNum = true;
        }
        off += tlv.len;
    }

    if (!hasStatus) {
        return;
    }

    bool notify = false;
    {
        std::lock_guard<std::mutex> ackLock(mOrbitsAckMutex);
        if (mOrbitsAckPending) {
            mOrbitsAckStatus = status;
            mOrbitsAckHasPartNum = hasPartNum;
            mOrbitsAckPartNum = partNum;
            mOrbitsAckReceived = true;
            mOrbitsAckPending = false;
            notify = true;
        }
    }
    if (notify) {
        mOrbitsAckCv.notify_all();
    }
}

void QrtrLocClient::handleGetPredictedOrbitsSourceInd(const uint8_t* payload, size_t len) {
    uint32_t status = 1;
    uint32_t maxFile = 0;
    uint32_t maxPart = 0;
    bool hasSizes = false;

    size_t off = 0;
    while (off + sizeof(QmiTlvHeader) <= len) {
        QmiTlvHeader tlv{};
        std::memcpy(&tlv, payload + off, sizeof(tlv));
        off += sizeof(tlv);
        if (off + tlv.len > len) {
            break;
        }
        const uint8_t* val = payload + off;
        if (tlv.type == 0x01) {
            readPod(val, tlv.len, &status);
        } else if (tlv.type == 0x10 && tlv.len >= 8) {
            std::memcpy(&maxFile, val, sizeof(maxFile));
            std::memcpy(&maxPart, val + sizeof(maxFile), sizeof(maxPart));
            hasSizes = true;
        } else if (tlv.type == 0x11) {
            logPredictedOrbitsServerList("DataSource", val, tlv.len);
        }
        off += tlv.len;
    }

    if (status == kQmiLocIndicationStatusSuccess && hasSizes && maxFile > 0 && maxPart > 0) {
        {
            std::lock_guard<std::mutex> ackLock(mOrbitsAckMutex);
            mMaxOrbitFileSize = maxFile;
            mMaxOrbitPartSize = std::min(maxPart, kQmiLocMaxPredictedOrbitsPartLen);
        }
        ALOGI("Predicted orbits source: maxFile=%u maxPart=%u", maxFile, maxPart);
    } else if (status != kQmiLocIndicationStatusSuccess) {
        ALOGW("QMI_LOC_GET_PREDICTED_ORBITS_DATA_SOURCE_IND status=%u", status);
    }
}

void QrtrLocClient::handleGetPredictedOrbitsValidityInd(const uint8_t* payload, size_t len) {
    uint32_t status = 1;
    uint64_t startUtcSec = 0;
    uint16_t durationHours = 0;
    bool hasValidity = false;

    size_t off = 0;
    while (off + sizeof(QmiTlvHeader) <= len) {
        QmiTlvHeader tlv{};
        std::memcpy(&tlv, payload + off, sizeof(tlv));
        off += sizeof(tlv);
        if (off + tlv.len > len) {
            break;
        }
        const uint8_t* val = payload + off;
        if (tlv.type == 0x01) {
            readPod(val, tlv.len, &status);
        } else if (tlv.type == 0x10 && tlv.len >= sizeof(uint64_t) + sizeof(uint16_t)) {
            std::memcpy(&startUtcSec, val, sizeof(startUtcSec));
            std::memcpy(&durationHours, val + sizeof(startUtcSec), sizeof(durationHours));
            hasValidity = true;
        }
        off += tlv.len;
    }

    if (status == kQmiLocIndicationStatusSuccess && hasValidity) {
        ALOGI("Predicted orbits validity: startUtc=%" PRIu64 " duration=%u hours", startUtcSec,
              durationHours);
    } else {
        ALOGW("QMI_LOC_GET_PREDICTED_ORBITS_DATA_VALIDITY_IND status=%u hasValidity=%d", status,
              hasValidity ? 1 : 0);
    }
}

}  // namespace aidl::android::hardware::gnss
