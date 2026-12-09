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

#include <aidl/android/hardware/gnss/GnssLocation.h>
#include <aidl/android/hardware/gnss/IGnssCallback.h>

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_set>
#include <vector>

namespace aidl::android::hardware::gnss {

/**
 * Open-source Qualcomm QMI_LOC (Service ID 0x10) client over Linux mainline
 * QRTR (AF_QIPCRTR, socket family 42) + in-kernel QRTR nameserver (net/qrtr/ns.c).
 *
 * Replaces legacy Android 8 AF_MSM_IPC (domain 27) proprietary GPS blobs
 * (libloc_api_v02.so / libqmi_cci.so / loc_launcher) on Linux 6.x kernels.
 */
class QrtrLocClient {
  public:
    struct Callbacks {
        std::function<void(const GnssLocation&)> onLocation;
        std::function<void(const std::vector<IGnssCallback::GnssSvInfo>&)> onSvStatus;
        std::function<void(int64_t timestampMs, const std::string& nmea)> onNmea;
        std::function<void(IGnssCallback::GnssStatusValue)> onEngineState;
        std::function<void()> onRequestTime;
        std::function<void()> onRequestLocation;
        std::function<void()> onRequestPredictedOrbits;
    };

    // QMI_LOC operation modes (QmiLocOperationMode)
    enum OperationMode : uint32_t {
        OP_MODE_DEFAULT = 1,
        OP_MODE_MSB = 2,
        OP_MODE_MSA = 3,
        OP_MODE_STANDALONE = 4,
    };

    // QMI_LOC fix recurrence types (QmiLocFixRecurrenceType)
    enum FixRecurrence : uint32_t {
        RECURRENCE_PERIODIC = 1,
        RECURRENCE_SINGLE = 2,
    };

    explicit QrtrLocClient(Callbacks callbacks);
    ~QrtrLocClient();

    QrtrLocClient(const QrtrLocClient&) = delete;
    QrtrLocClient& operator=(const QrtrLocClient&) = delete;

    // Lifecycle of the QRTR receiver & service-discovery loop.
    bool init();
    void shutdown();

    // Session & engine control.
    bool setOperationMode(OperationMode mode);
    bool startSession(FixRecurrence recurrence, uint32_t minIntervalMs);
    bool stopSession();
    bool injectUtcTime(int64_t timeMs, uint32_t uncertaintyMs);
    bool injectPosition(const GnssLocation& location);
    bool injectPredictedOrbitsData(const std::vector<uint8_t>& data);
    bool deleteAssistanceData(bool deleteAll);

    bool isServerReady() const { return mServerReady.load(); }

  private:
    void workerLoop();
    bool openQrtrSocket();
    void closeQrtrSocket();
    bool sendLookupRequest();
    void handleControlPacket(const uint8_t* buf, size_t len);
    void handleQmiPacket(const uint8_t* buf, size_t len);
    void handleQmiResponse(uint16_t msgId, uint16_t txnId, const uint8_t* payload, size_t len);
    void handlePositionReportInd(const uint8_t* payload, size_t len);
    void handleGnssSvInfoInd(const uint8_t* payload, size_t len);
    void handleNmeaInd(const uint8_t* payload, size_t len);
    void handleEngineStateInd(const uint8_t* payload, size_t len);
    void handleInjectPredictedOrbitsReqInd(const uint8_t* payload, size_t len);
    void handleInjectPredictedOrbitsDataInd(const uint8_t* payload, size_t len);
    void handleGetPredictedOrbitsSourceInd(const uint8_t* payload, size_t len);
    void handleGetPredictedOrbitsValidityInd(const uint8_t* payload, size_t len);

    bool sendRegisterEvents();
    bool sendGetPredictedOrbitsSource();
    bool sendStartLocked();
    uint16_t allocateTxnId();
    bool sendQmiRequest(uint16_t msgId, const std::vector<uint8_t>& tlvs);
    bool sendQmiRequestWithTxn(uint16_t txnId, uint16_t msgId, const std::vector<uint8_t>& tlvs);
    void cancelPendingOrbitsAck();

    Callbacks mCallbacks;

    std::atomic<bool> mRunning{false};
    std::atomic<bool> mServerReady{false};
    std::atomic<uint16_t> mNextTxnId{1};

    int mWakeFd = -1;
    int mSockFd = -1;
    uint32_t mLocalNode = 0;
    uint32_t mServerNode = 0;
    uint32_t mServerPort = 0;

    // Desired state (replayed automatically after MPSS restart / NEW_SERVER).
    mutable std::mutex mStateMutex;
    bool mTrackingDesired = false;
    OperationMode mOperationMode = OP_MODE_STANDALONE;
    FixRecurrence mRecurrence = RECURRENCE_PERIODIC;
    uint32_t mMinIntervalMs = 1000;
    std::unordered_set<uint16_t> mUsedSvIds;

    // Predicted orbits (XTRA/PSDS) chunked injection serialization & per-part ACK state.
    std::mutex mOrbitsInjectMutex;
    std::mutex mOrbitsAckMutex;
    std::condition_variable mOrbitsAckCv;
    uint32_t mMaxOrbitFileSize = 1024U * 1024U;
    uint32_t mMaxOrbitPartSize = 1024U;
    bool mOrbitsAckPending = false;
    bool mOrbitsAckReceived = false;
    uint16_t mOrbitsPendingTxnId = 0;
    uint32_t mOrbitsAckStatus = 1;
    bool mOrbitsAckHasPartNum = false;
    uint16_t mOrbitsAckPartNum = 0;

    std::mutex mSendMutex;
    std::thread mWorkerThread;
};

}  // namespace aidl::android::hardware::gnss
