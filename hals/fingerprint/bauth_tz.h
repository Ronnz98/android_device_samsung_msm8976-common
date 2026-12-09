/*
 * Copyright (C) 2026 The LineageOS Project
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#pragma once

#include <hardware/hw_auth_token.h>

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

struct QSEECom_handle;

namespace aidl::android::hardware::biometrics::fingerprint::qti {

// Reconstructed QSEE TA client replacing libbauthtzcommon.so.
// Directly calls libqseecom_static (DMA-BUF CMA, zero /dev/ion, zero dlopen).
class BAuthTzClient {
  public:
    static constexpr uint32_t kMaxUserIdLen = 0x100;
    static constexpr uint32_t kMaxStorePathLen = 100;
    static constexpr uint32_t kMaxCalibLen = 0xa000;
    static constexpr uint32_t kMaxSingleTemplateLen = 0x3d400;
    static constexpr uint32_t kMaxMultiTemplateLen = 0xf5000;
    static constexpr uint32_t kMaxControlOutLen = 0xa000;
    static constexpr uint32_t kMaxSecAuthIdLen = 0x400;
    static constexpr uint32_t kMaxHatDataLen = 0x400;
    static constexpr uint32_t kMaxIdListLen = 399;
    static constexpr uint32_t kMaxWrappedKeyLen = 0xa000;

    static constexpr int32_t kErrInvalidHandle = 0x1d;     // 29
    static constexpr int32_t kErrHmac = 0x1c;              // 28
    static constexpr int32_t kErrIdentifyFail = 0x20;      // 32
    static constexpr int32_t kErrSensorRecovery = 0x26;    // 38
    static constexpr int32_t kErrBadQuality = 0x27;        // 39
    static constexpr int32_t kErrEnrollBadQuality = 0x29;  // 41
    static constexpr int32_t kErrEnrollReject = 0x2c;      // 44
    static constexpr int32_t kErrTempFailure = 0x30;       // 48
    static constexpr int32_t kErrEmptyKey = 0x3f;          // 63

    // Sensor TL IDs (BAuth_SessionOpen): 1 = VIPER (securefp), 3 = dualfp, 5 = NAMSAN, 6 = CPID.
    static constexpr uint32_t kTlIdSecureFp = 1;
    // Sensor name codes (BAuth_Type_Check): 2 = VIPER.
    static constexpr uint32_t kSensorNameViper = 2;

    // BAuth_Cancel reason codes.
    static constexpr uint32_t kCancelNormal = 0x19;  // 25
    static constexpr uint32_t kCancelPause = 0x1a;   // 26

    // BAuth_Control_OP opcodes.
    static constexpr uint32_t kCtrlGetBioIdxList = 0x0c;
    static constexpr uint32_t kCtrlRemoveTemplate = 0x11;
    static constexpr uint32_t kCtrlCleanup = 0x1e;
    static constexpr uint32_t kCtrlPreDecrypt = 0x25;
    static constexpr uint32_t kCtrlPreEnroll = 0x2b;
    static constexpr uint32_t kCtrlPostEnroll = 0x2c;
    static constexpr uint32_t kCtrlSaveSecAuthId = 0x2d;
    static constexpr uint32_t kCtrlGetAuthId = 0x2e;
    static constexpr uint32_t kCtrlSendStorePath = 0x30;
    static constexpr uint32_t kCtrlSendHmacKey = 0x31;
    static constexpr uint32_t kCtrlAdmCheck = 0x32;

    struct EnrollDoResult {
        uint32_t opcode = 0;
        uint32_t timeoutMs = 0;
        uint32_t qualityMask = 0;
        uint32_t progressPct = 0;
        std::vector<uint8_t> templateData;
    };

    struct IdentifyDoResult {
        uint32_t opcode = 0;
        uint32_t timeoutMs = 0;
        uint32_t qualityMask = 0;
        uint32_t matchResult = 0;
        uint32_t matchedFid = 0;
        bool hatValid = false;
        hw_auth_token_t hat{};
        std::vector<uint8_t> updatedTemplate;
    };

    BAuthTzClient() = default;
    ~BAuthTzClient();

    BAuthTzClient(const BAuthTzClient&) = delete;
    BAuthTzClient& operator=(const BAuthTzClient&) = delete;

    int32_t openSession(uint32_t tlId = kTlIdSecureFp);
    int32_t closeSession();
    bool isOpen() const { return fpHandle_ != nullptr; }

    // cmd 0x01: BAuth_Prepare
    int32_t prepare(uint32_t* opcode, const std::vector<uint8_t>& inCalib,
                    std::vector<uint8_t>* outCalib, uint32_t* outTimeoutMs);

    // cmd 0x02: BAuth_Enroll_Init
    int32_t enrollInit(uint32_t* opcode, const std::string& userId, uint32_t bioIndex,
                       uint32_t mode, const std::string& storePath, uint32_t* outTimeoutMs);

    // cmd 0x03: BAuth_Enroll_Do
    int32_t enrollDo(uint32_t opcode, EnrollDoResult* result);

    // cmd 0x04: BAuth_Enroll_Final
    int32_t enrollFinal(uint32_t* opcode, uint32_t* outTimeoutMs);

    // cmd 0x05: BAuth_Identify_Init
    int32_t identifyInit(uint32_t* opcode, const std::string& userId,
                         const std::vector<uint8_t>& allTemplates,
                         const std::vector<uint8_t>& secAuthId, const hw_auth_token_t& inHat,
                         const std::string& storePath, std::string* outIdList,
                         uint32_t* outTimeoutMs);

    // cmd 0x06: BAuth_Identify_Do
    int32_t identifyDo(uint32_t opcode, IdentifyDoResult* result);

    // cmd 0x07: BAuth_Identify_Final
    int32_t identifyFinal(uint32_t* opcode, uint32_t* outTimeoutMs);

    // cmd 0x0a: BAuth_Cancel
    int32_t cancel(uint32_t reason = kCancelNormal);

    // cmd 0x0c: BAuth_Control_OP
    // If outBuf != nullptr, outCapacity is pre-written to the response length field before IPC.
    int32_t controlOp(uint32_t* opcode, const char* userId, const void* inBuf, uint32_t inLen,
                      std::vector<uint8_t>* outBuf, uint32_t outCapacity);

    // cmd 0x0d: BAuth_Hat_OP
    int32_t hatOp(uint32_t* opType, const hw_auth_token_t& hat, const void* inBuf = nullptr,
                  uint32_t inLen = 0, std::vector<uint8_t>* outBuf = nullptr);

    // cmd 0x0f: BAuth_Decap_Key
    int32_t decapKey(const void* encapKey, uint32_t encapKeyLen,
                     std::vector<uint8_t>* outWrappedKey);

    // cmd 0x10: BAuth_Type_Check
    int32_t typeCheck(uint32_t sensorName, int32_t* outSensorType);

    // Exchanges HMAC verification key from keymaster (or skeymast if mdfpp) via authhat into
    // securefp, and caches the re-wrapped key blob for fast re-load on subsequent TA restarts.
    int32_t fetchHmacKeyFromKeymaster();
    int32_t ensureHmacKey();
    void clearCachedHmacKey();

  private:
    int32_t setHighBandwidth();
    uint8_t* sharedBuf() const;

    static int32_t authHatDecap(QSEECom_handle* handle, const uint8_t* key, uint32_t keyLen);
    static int32_t authHatEncap(QSEECom_handle* handle, uint32_t targetId, uint8_t* outKey,
                                size_t outCap, uint32_t* outLen);
    static int32_t qkmEncapKey(QSEECom_handle* handle, uint8_t* outKey, size_t outCap,
                               uint32_t* outLen);
    static int32_t skmEncapKey(QSEECom_handle* handle, uint8_t* outKey, size_t outCap,
                               uint32_t* outLen);

    QSEECom_handle* fpHandle_ = nullptr;
    uint32_t tlId_ = kTlIdSecureFp;
    bool highBandwidth_ = false;
    std::vector<uint8_t> cachedWrappedKey_;
};

}  // namespace aidl::android::hardware::biometrics::fingerprint::qti
