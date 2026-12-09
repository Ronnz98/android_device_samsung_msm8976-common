/*
 * Copyright (C) 2026 The LineageOS Project
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#define LOG_TAG "fingerprint-qti-tz"

#include "bauth_tz.h"

#include <QSEEComAPI.h>
#include <android-base/logging.h>
#include <cutils/properties.h>

#include <algorithm>
#include <array>
#include <cstring>

namespace aidl::android::hardware::biometrics::fingerprint::qti {
namespace {

static_assert(sizeof(hw_auth_token_t) == 0x45, "hw_auth_token_t must be packed 69 bytes");

constexpr char kFirmwarePath[] = "/firmware/image";
constexpr uint32_t kSecureFpSbSize = 0x1ea600;  // 2,008,576 bytes
constexpr uint32_t kAuthHatSbSize = 0x800;
constexpr uint32_t kQkmSbSize = 0x40000;
constexpr uint32_t kSkmSbSize = 0x140c0;

constexpr uint32_t kCmdPrepare = 0x01;
constexpr uint32_t kCmdEnrollInit = 0x02;
constexpr uint32_t kCmdEnrollDo = 0x03;
constexpr uint32_t kCmdEnrollFinal = 0x04;
constexpr uint32_t kCmdIdentifyInit = 0x05;
constexpr uint32_t kCmdIdentifyDo = 0x06;
constexpr uint32_t kCmdIdentifyFinal = 0x07;
constexpr uint32_t kCmdCancel = 0x0a;
constexpr uint32_t kCmdControlOp = 0x0c;
constexpr uint32_t kCmdHatOp = 0x0d;
constexpr uint32_t kCmdDecapKey = 0x0f;
constexpr uint32_t kCmdTypeCheck = 0x10;

constexpr uint32_t kQkmCmdGetAuthTokenKey = 0x205;
constexpr uint32_t kQkmAppTypeFingerprint = 2;
constexpr uint32_t kSkmCmdEncapKey = 0x203;
constexpr uint32_t kAuthHatCmdDecap = 1;
constexpr uint32_t kAuthHatCmdEncap = 2;

inline void writeU32(uint8_t* base, size_t off, uint32_t val) {
    std::memcpy(base + off, &val, sizeof(val));
}

inline uint32_t readU32(const uint8_t* base, size_t off) {
    uint32_t val = 0;
    std::memcpy(&val, base + off, sizeof(val));
    return val;
}

inline int32_t readI32(const uint8_t* base, size_t off) {
    int32_t val = 0;
    std::memcpy(&val, base + off, sizeof(val));
    return val;
}

void secureZero(void* ptr, size_t len) {
    volatile uint8_t* p = static_cast<volatile uint8_t*>(ptr);
    while (len--) {
        *p++ = 0;
    }
}

struct ScopedTaHandle {
    QSEECom_handle* handle = nullptr;
    bool bwSet = false;
    ~ScopedTaHandle() {
        if (handle) {
            if (bwSet) {
                QSEECom_set_bandwidth(handle, false);
            }
            QSEECom_shutdown_app(&handle);
        }
    }
};

}  // namespace

BAuthTzClient::~BAuthTzClient() {
    closeSession();
    clearCachedHmacKey();
}

uint8_t* BAuthTzClient::sharedBuf() const {
    return fpHandle_ ? fpHandle_->ion_sbuffer : nullptr;
}

int32_t BAuthTzClient::openSession(uint32_t tlId) {
    if (fpHandle_ != nullptr) return 0;

    const char* appName = nullptr;
    if (tlId == 3) {
        appName = "dualfp";
    } else if (tlId == 1 || tlId == 5 || tlId == 6) {
        appName = "securefp";
    } else {
        LOG(ERROR) << "Unsupported sensor TL id: " << tlId;
        return kErrInvalidHandle;
    }

    QSEECom_handle* handle = nullptr;
    int rc = QSEECom_start_app(&handle, kFirmwarePath, appName, kSecureFpSbSize);
    if (rc != 0 || handle == nullptr || handle->ion_sbuffer == nullptr) {
        LOG(ERROR) << "QSEECom_start_app(" << appName << ") failed: " << rc;
        if (handle != nullptr) {
            QSEECom_shutdown_app(&handle);
        }
        return kErrInvalidHandle;
    }

    fpHandle_ = handle;
    tlId_ = tlId;
    highBandwidth_ = false;
    LOG(INFO) << "Loaded TA " << appName << " (sb=" << kSecureFpSbSize << ")";
    return 0;
}

int32_t BAuthTzClient::closeSession() {
    if (fpHandle_ == nullptr) return 0;

    if (highBandwidth_) {
        QSEECom_set_bandwidth(fpHandle_, false);
        highBandwidth_ = false;
    }
    int rc = QSEECom_shutdown_app(&fpHandle_);
    fpHandle_ = nullptr;
    if (rc != 0) {
        LOG(WARNING) << "QSEECom_shutdown_app(securefp) failed: " << rc;
        return kErrInvalidHandle;
    }
    LOG(INFO) << "Unloaded TA securefp";
    return 0;
}

int32_t BAuthTzClient::setHighBandwidth() {
    if (fpHandle_ == nullptr) return kErrInvalidHandle;
    if (highBandwidth_) return 0;
    int rc = QSEECom_set_bandwidth(fpHandle_, true);
    if (rc != 0) {
        LOG(ERROR) << "QSEECom_set_bandwidth(true) failed: " << rc;
        return rc;
    }
    highBandwidth_ = true;
    return 0;
}

int32_t BAuthTzClient::prepare(uint32_t* opcode, const std::vector<uint8_t>& inCalib,
                               std::vector<uint8_t>* outCalib, uint32_t* outTimeoutMs) {
    uint8_t* sb = sharedBuf();
    if (!sb || !opcode || !outTimeoutMs) return kErrInvalidHandle;

    constexpr size_t kReqLen = 0xa040;
    constexpr size_t kRspOff = 0xa040;
    constexpr size_t kRspLen = 0xa040;
    std::memset(sb, 0, kReqLen + kRspLen);

    writeU32(sb, 0x00, kCmdPrepare);
    writeU32(sb, 0x08, *opcode);
    const uint32_t inLen =
            inCalib.size() <= kMaxCalibLen ? static_cast<uint32_t>(inCalib.size()) : 0;
    writeU32(sb, 0xa00c, inLen);
    if (inLen > 0) {
        std::memcpy(sb + 0x0c, inCalib.data(), inLen);
    }

    int32_t rc = setHighBandwidth();
    if (rc != 0) return rc;

    rc = QSEECom_send_cmd(fpHandle_, sb, kReqLen, sb + kRspOff, kRspLen);
    if (rc != 0) {
        LOG(ERROR) << "prepare QSEECom_send_cmd failed: " << rc;
        return rc;
    }

    *opcode = readU32(sb, kRspOff + 0x00);
    const int32_t taRet = readI32(sb, kRspOff + 0x04);
    *outTimeoutMs = readU32(sb, kRspOff + 0x08);
    const uint32_t outLen = readU32(sb, kRspOff + 0xa00c);
    if (outCalib) {
        outCalib->clear();
        if (outLen > 0 && outLen <= kMaxCalibLen) {
            outCalib->assign(sb + kRspOff + 0x0c, sb + kRspOff + 0x0c + outLen);
        }
    }
    return taRet;
}

int32_t BAuthTzClient::enrollInit(uint32_t* opcode, const std::string& userId, uint32_t bioIndex,
                                  uint32_t mode, const std::string& storePath,
                                  uint32_t* outTimeoutMs) {
    uint8_t* sb = sharedBuf();
    if (!sb || !opcode || !outTimeoutMs) return kErrInvalidHandle;

    constexpr size_t kReqLen = 0x180;
    constexpr size_t kRspOff = 0x180;
    constexpr size_t kRspLen = 0x40;
    std::memset(sb, 0, kReqLen + kRspLen);

    writeU32(sb, 0x00, kCmdEnrollInit);
    writeU32(sb, 0x08, *opcode);
    if (!userId.empty() && userId.size() <= kMaxUserIdLen) {
        std::memcpy(sb + 0x0c, userId.data(), userId.size());
    }
    writeU32(sb, 0x10c, bioIndex);
    writeU32(sb, 0x110, mode);
    if (!storePath.empty() && storePath.size() <= kMaxStorePathLen) {
        std::memcpy(sb + 0x114, storePath.data(), storePath.size());
    }

    int32_t rc = setHighBandwidth();
    if (rc != 0) return rc;

    rc = QSEECom_send_cmd(fpHandle_, sb, kReqLen, sb + kRspOff, kRspLen);
    if (rc != 0) {
        LOG(ERROR) << "enrollInit QSEECom_send_cmd failed: " << rc;
        return rc;
    }

    *opcode = readU32(sb, kRspOff + 0x00);
    const int32_t taRet = readI32(sb, kRspOff + 0x04);
    *outTimeoutMs = readU32(sb, kRspOff + 0x08);
    return taRet;
}

int32_t BAuthTzClient::enrollDo(uint32_t opcode, EnrollDoResult* result) {
    uint8_t* sb = sharedBuf();
    if (!sb || !result) return kErrInvalidHandle;

    constexpr size_t kReqLen = 0x40;
    constexpr size_t kRspOff = 0x40;
    constexpr size_t kRspLen = 0x42440;
    std::memset(sb, 0, kReqLen + kRspLen);

    writeU32(sb, 0x00, kCmdEnrollDo);
    writeU32(sb, 0x08, opcode);

    int32_t rc = setHighBandwidth();
    if (rc != 0) return rc;

    rc = QSEECom_send_cmd(fpHandle_, sb, kReqLen, sb + kRspOff, kRspLen);
    if (rc != 0) {
        LOG(ERROR) << "enrollDo QSEECom_send_cmd failed: " << rc;
        return rc;
    }

    result->opcode = readU32(sb, kRspOff + 0x00);
    const int32_t taRet = readI32(sb, kRspOff + 0x04);
    result->timeoutMs = readU32(sb, kRspOff + 0x08);
    result->qualityMask = readU32(sb, kRspOff + 0x0c);
    result->progressPct = readU32(sb, kRspOff + 0x10);
    result->templateData.clear();

    const uint32_t tmplLen = readU32(sb, 0x3d45c);
    if (tmplLen > 0 && tmplLen <= kMaxSingleTemplateLen) {
        result->templateData.assign(sb + 0x5c, sb + 0x5c + tmplLen);
    }
    return taRet;
}

int32_t BAuthTzClient::enrollFinal(uint32_t* opcode, uint32_t* outTimeoutMs) {
    uint8_t* sb = sharedBuf();
    if (!sb || !opcode || !outTimeoutMs) return kErrInvalidHandle;

    constexpr size_t kReqLen = 0x40;
    constexpr size_t kRspOff = 0x40;
    constexpr size_t kRspLen = 0x5040;
    std::memset(sb, 0, kReqLen + kRspLen);

    writeU32(sb, 0x00, kCmdEnrollFinal);
    writeU32(sb, 0x08, *opcode);

    int32_t rc = setHighBandwidth();
    if (rc != 0) return rc;

    rc = QSEECom_send_cmd(fpHandle_, sb, kReqLen, sb + kRspOff, kRspLen);
    if (rc != 0) {
        LOG(ERROR) << "enrollFinal QSEECom_send_cmd failed: " << rc;
        return rc;
    }

    *opcode = readU32(sb, kRspOff + 0x00);
    const int32_t taRet = readI32(sb, kRspOff + 0x04);
    *outTimeoutMs = readU32(sb, kRspOff + 0x10);
    return taRet;
}

int32_t BAuthTzClient::identifyInit(uint32_t* opcode, const std::string& userId,
                                    const std::vector<uint8_t>& allTemplates,
                                    const std::vector<uint8_t>& secAuthId,
                                    const hw_auth_token_t& inHat, const std::string& storePath,
                                    std::string* outIdList, uint32_t* outTimeoutMs) {
    uint8_t* sb = sharedBuf();
    if (!sb || !opcode || !outTimeoutMs) return kErrInvalidHandle;

    constexpr size_t kReqLen = 0xf55c0;
    constexpr size_t kRspOff = 0xf55c0;
    constexpr size_t kRspLen = 0x1c0;
    std::memset(sb, 0, kReqLen + kRspLen);

    writeU32(sb, 0x00, kCmdIdentifyInit);
    writeU32(sb, 0x08, *opcode);
    if (!userId.empty() && userId.size() <= kMaxUserIdLen) {
        std::memcpy(sb + 0x0c, userId.data(), userId.size());
    }

    const uint32_t tmplLen = (!allTemplates.empty() && allTemplates.size() <= kMaxMultiTemplateLen)
                                     ? static_cast<uint32_t>(allTemplates.size())
                                     : 0;
    writeU32(sb, 0xf510c, tmplLen);
    if (tmplLen > 0) {
        std::memcpy(sb + 0x10c, allTemplates.data(), tmplLen);
    }

    const uint32_t authIdLen = (!secAuthId.empty() && secAuthId.size() <= kMaxSecAuthIdLen)
                                       ? static_cast<uint32_t>(secAuthId.size())
                                       : 0;
    writeU32(sb, 0xf5510, authIdLen);
    if (authIdLen > 0) {
        std::memcpy(sb + 0xf5110, secAuthId.data(), authIdLen);
    }

    std::memcpy(sb + 0xf5514, &inHat, sizeof(inHat));
    if (!storePath.empty() && storePath.size() <= kMaxStorePathLen) {
        std::memcpy(sb + 0xf5559, storePath.data(), storePath.size());
    }

    int32_t rc = setHighBandwidth();
    if (rc != 0) return rc;

    rc = QSEECom_send_cmd(fpHandle_, sb, kReqLen, sb + kRspOff, kRspLen);
    if (rc != 0) {
        LOG(ERROR) << "identifyInit QSEECom_send_cmd failed: " << rc;
        return rc;
    }

    *opcode = readU32(sb, kRspOff + 0x00);
    const int32_t taRet = readI32(sb, kRspOff + 0x04);
    *outTimeoutMs = readU32(sb, kRspOff + 0x08);

    const uint32_t idListLen = readU32(sb, kRspOff + 0x19c);
    if (outIdList) {
        outIdList->clear();
        if (idListLen > 0 && idListLen <= kMaxIdListLen) {
            outIdList->assign(reinterpret_cast<const char*>(sb + kRspOff + 0x0c), idListLen);
        }
    }
    return taRet;
}

int32_t BAuthTzClient::identifyDo(uint32_t opcode, IdentifyDoResult* result) {
    uint8_t* sb = sharedBuf();
    if (!sb || !result) return kErrInvalidHandle;

    constexpr size_t kReqLen = 0x40;
    constexpr size_t kRspOff = 0x40;
    constexpr size_t kRspLen = 0x424c0;
    std::memset(sb, 0, kReqLen + kRspLen);

    writeU32(sb, 0x00, kCmdIdentifyDo);
    writeU32(sb, 0x08, opcode);

    int32_t rc = setHighBandwidth();
    if (rc != 0) return rc;

    rc = QSEECom_send_cmd(fpHandle_, sb, kReqLen, sb + kRspOff, kRspLen);
    if (rc != 0) {
        LOG(ERROR) << "identifyDo QSEECom_send_cmd failed: " << rc;
        return rc;
    }

    result->opcode = readU32(sb, kRspOff + 0x00);
    const int32_t taRet = readI32(sb, kRspOff + 0x04);
    result->timeoutMs = readU32(sb, kRspOff + 0x08);
    result->qualityMask = readU32(sb, kRspOff + 0x0c);
    result->matchResult = readU32(sb, kRspOff + 0x10);
    result->matchedFid = readU32(sb, kRspOff + 0x14);
    result->updatedTemplate.clear();

    const uint32_t tmplLen = readU32(sb, 0x3d478);
    if (tmplLen > 0 && tmplLen <= kMaxSingleTemplateLen) {
        result->updatedTemplate.assign(sb + 0x78, sb + 0x78 + tmplLen);
    }

    result->hatValid = (readI32(sb, 0x424c5) == 1);
    if (result->hatValid) {
        std::memcpy(&result->hat, sb + 0x42480, sizeof(result->hat));
    } else {
        std::memset(&result->hat, 0, sizeof(result->hat));
    }
    return taRet;
}

int32_t BAuthTzClient::identifyFinal(uint32_t* opcode, uint32_t* outTimeoutMs) {
    uint8_t* sb = sharedBuf();
    if (!sb || !opcode || !outTimeoutMs) return kErrInvalidHandle;

    constexpr size_t kReqLen = 0x40;
    constexpr size_t kRspOff = 0x40;
    constexpr size_t kRspLen = 0x5040;
    std::memset(sb, 0, kReqLen + kRspLen);

    writeU32(sb, 0x00, kCmdIdentifyFinal);
    writeU32(sb, 0x08, *opcode);

    int32_t rc = setHighBandwidth();
    if (rc != 0) return rc;

    rc = QSEECom_send_cmd(fpHandle_, sb, kReqLen, sb + kRspOff, kRspLen);
    if (rc != 0) {
        LOG(ERROR) << "identifyFinal QSEECom_send_cmd failed: " << rc;
        return rc;
    }

    *opcode = readU32(sb, kRspOff + 0x00);
    const int32_t taRet = readI32(sb, kRspOff + 0x04);
    *outTimeoutMs = readU32(sb, kRspOff + 0x10);
    return taRet;
}

int32_t BAuthTzClient::cancel(uint32_t reason) {
    uint8_t* sb = sharedBuf();
    if (!sb) return kErrInvalidHandle;

    constexpr size_t kReqLen = 0x40;
    constexpr size_t kRspOff = 0x40;
    constexpr size_t kRspLen = 0x40;
    std::memset(sb, 0, kReqLen + kRspLen);

    writeU32(sb, 0x00, kCmdCancel);
    writeU32(sb, 0x04, reason);  // Note: BAuth_Cancel uses offset +4 (__s[1]), not +8.

    int32_t rc = setHighBandwidth();
    if (rc != 0) return rc;

    rc = QSEECom_send_cmd(fpHandle_, sb, kReqLen, sb + kRspOff, kRspLen);
    if (rc != 0) {
        LOG(ERROR) << "cancel QSEECom_send_cmd failed: " << rc;
        return rc;
    }
    return readI32(sb, kRspOff + 0x04);
}

int32_t BAuthTzClient::controlOp(uint32_t* opcode, const char* userId, const void* inBuf,
                                 uint32_t inLen, std::vector<uint8_t>* outBuf,
                                 uint32_t outCapacity) {
    if (!opcode) return kErrInvalidHandle;
    if (*opcode == kCtrlSendHmacKey && inLen == 0) {
        return kErrEmptyKey;
    }

    uint8_t* sb = sharedBuf();
    if (!sb) return kErrInvalidHandle;

    constexpr size_t kReqLen = 0xf5140;
    constexpr size_t kRspOff = 0xf5140;
    constexpr size_t kRspLen = 0xf5040;
    constexpr size_t kRspOutOff = 0xf514c;
    constexpr size_t kRspOutLenOff = 0x1ea14c;
    std::memset(sb, 0, kReqLen + kRspLen);

    const uint32_t sentOp = *opcode;
    writeU32(sb, 0x00, kCmdControlOp);
    writeU32(sb, 0x08, sentOp);
    writeU32(sb, kRspOutLenOff, outBuf ? outCapacity : 0);

    if (userId != nullptr) {
        const size_t uidLen = ::strnlen(userId, kMaxUserIdLen);
        if (uidLen > 0) {
            std::memcpy(sb + 0x0c, userId, uidLen);
        }
    }

    writeU32(sb, 0xf510c, inLen);
    if (inBuf != nullptr && inLen > 0 && inLen <= kMaxMultiTemplateLen) {
        std::memcpy(sb + 0x10c, inBuf, inLen);
    }

    int32_t rc = setHighBandwidth();
    if (rc != 0) return rc;

    rc = QSEECom_send_cmd(fpHandle_, sb, kReqLen, sb + kRspOff, kRspLen);
    if (sentOp == kCtrlPreDecrypt) {
        int bwRc = QSEECom_set_bandwidth(fpHandle_, false);
        highBandwidth_ = false;
        if (rc == 0) rc = bwRc;
    }
    if (rc != 0) {
        LOG(ERROR) << "controlOp(" << sentOp << ") QSEECom_send_cmd failed: " << rc;
        return rc;
    }

    if (outBuf != nullptr) {
        outBuf->clear();
        const uint32_t outLen = readU32(sb, kRspOutLenOff);
        if (outLen > 0 && outLen <= kMaxControlOutLen && outLen <= outCapacity) {
            outBuf->assign(sb + kRspOutOff, sb + kRspOutOff + outLen);
        } else if (outLen > kMaxControlOutLen || outLen > outCapacity) {
            LOG(WARNING) << "controlOp(" << sentOp << ") outLen=" << outLen
                         << " exceeds cap=" << outCapacity;
        }
    }

    *opcode = readU32(sb, kRspOff + 0x00);
    return readI32(sb, kRspOff + 0x04);
}

int32_t BAuthTzClient::hatOp(uint32_t* opType, const hw_auth_token_t& hat, const void* inBuf,
                             uint32_t inLen, std::vector<uint8_t>* outBuf) {
    uint8_t* sb = sharedBuf();
    if (!sb || !opType) return kErrInvalidHandle;

    constexpr size_t kReqLen = 0x480;
    constexpr size_t kRspOff = 0x480;
    constexpr size_t kRspLen = 0x440;
    std::memset(sb, 0, kReqLen + kRspLen);

    writeU32(sb, 0x00, kCmdHatOp);
    std::memcpy(sb + 0x04, &hat, sizeof(hat));
    writeU32(sb, 0x49, *opType);
    writeU32(sb, 0x44d, inLen);
    if (inBuf != nullptr && inLen > 0 && inLen <= kMaxHatDataLen) {
        std::memcpy(sb + 0x4d, inBuf, inLen);
    }

    int32_t rc = setHighBandwidth();
    if (rc != 0) return rc;

    rc = QSEECom_send_cmd(fpHandle_, sb, kReqLen, sb + kRspOff, kRspLen);
    if (rc != 0) {
        LOG(ERROR) << "hatOp QSEECom_send_cmd failed: " << rc;
        return rc;
    }

    if (outBuf != nullptr) {
        outBuf->clear();
        const uint32_t outLen = readU32(sb, kRspOff + 0x408);
        if (outLen > 0 && outLen <= kMaxHatDataLen) {
            outBuf->assign(sb + kRspOff + 0x08, sb + kRspOff + 0x08 + outLen);
        }
    }

    *opType = readU32(sb, kRspOff + 0x00);
    return readI32(sb, kRspOff + 0x04);
}

int32_t BAuthTzClient::decapKey(const void* encapKey, uint32_t encapKeyLen,
                                std::vector<uint8_t>* outWrappedKey) {
    uint8_t* sb = sharedBuf();
    if (!sb) return kErrInvalidHandle;

    constexpr size_t kReqLen = 0x440;
    constexpr size_t kRspOff = 0x440;
    constexpr size_t kRspLen = 0xa040;
    std::memset(sb, 0, kReqLen + kRspLen);

    writeU32(sb, 0x00, kCmdDecapKey);
    if (encapKey != nullptr && encapKeyLen <= 0x400) {
        std::memcpy(sb + 0x04, encapKey, encapKeyLen);
        writeU32(sb, 0x404, encapKeyLen);
    }

    int32_t rc = setHighBandwidth();
    if (rc != 0) return rc;

    rc = QSEECom_send_cmd(fpHandle_, sb, kReqLen, sb + kRspOff, kRspLen);
    if (rc != 0) {
        LOG(ERROR) << "decapKey QSEECom_send_cmd failed: " << rc;
        return rc;
    }

    const int32_t taRet = readI32(sb, kRspOff + 0x04);
    const uint32_t outLen = readU32(sb, kRspOff + 0xa008);
    if (outWrappedKey != nullptr && outLen > 0 && outLen <= kMaxWrappedKeyLen) {
        outWrappedKey->assign(sb + kRspOff + 0x08, sb + kRspOff + 0x08 + outLen);
    }
    return taRet;
}

int32_t BAuthTzClient::typeCheck(uint32_t sensorName, int32_t* outSensorType) {
    uint8_t* sb = sharedBuf();
    if (!sb || !outSensorType) return kErrInvalidHandle;

    constexpr size_t kReqLen = 0x40;
    constexpr size_t kRspOff = 0x40;
    constexpr size_t kRspLen = 0x40;
    std::memset(sb, 0, kReqLen + kRspLen);

    writeU32(sb, 0x00, kCmdTypeCheck);
    writeU32(sb, 0x04, sensorName);  // Note: BAuth_Type_Check uses offset +4 (__s[1]).

    int32_t rc = setHighBandwidth();
    if (rc != 0) return rc;

    rc = QSEECom_send_cmd(fpHandle_, sb, kReqLen, sb + kRspOff, kRspLen);
    if (rc != 0) {
        LOG(ERROR) << "typeCheck QSEECom_send_cmd failed: " << rc;
        return rc;
    }

    // Note: BAuth_Type_Check response returns ret_val at +0 and sensor_type at +4.
    const int32_t taRet = readI32(sb, kRspOff + 0x00);
    *outSensorType = readI32(sb, kRspOff + 0x04);
    return taRet;
}

int32_t BAuthTzClient::authHatDecap(QSEECom_handle* handle, const uint8_t* key, uint32_t keyLen) {
    if (!handle || !handle->ion_sbuffer) return kErrInvalidHandle;
    uint8_t* sb = handle->ion_sbuffer;

    constexpr size_t kReqLen = 0x400;
    constexpr size_t kRspOff = 0x400;
    constexpr size_t kRspLen = 0x40;
    std::memset(sb, 0, kReqLen + kRspLen);

    writeU32(sb, 0x00, kAuthHatCmdDecap);
    if (key != nullptr && keyLen <= 1000) {
        std::memcpy(sb + 0x04, key, keyLen);
        writeU32(sb, 0x3ec, keyLen);
    }

    QSEECom_set_bandwidth(handle, true);
    int rc = QSEECom_send_cmd(handle, sb, kReqLen, sb + kRspOff, kRspLen);
    if (rc != 0) return rc;
    return readI32(sb, kRspOff + 0x00);
}

int32_t BAuthTzClient::authHatEncap(QSEECom_handle* handle, uint32_t targetId, uint8_t* outKey,
                                    size_t outCap, uint32_t* outLen) {
    if (!handle || !handle->ion_sbuffer || !outKey || !outLen) return kErrInvalidHandle;
    uint8_t* sb = handle->ion_sbuffer;

    constexpr size_t kReqLen = 0x40;
    constexpr size_t kRspOff = 0x40;
    constexpr size_t kRspLen = 0x400;
    std::memset(sb, 0, kReqLen + kRspLen);

    writeU32(sb, 0x00, kAuthHatCmdEncap);
    writeU32(sb, 0x04, targetId);

    QSEECom_set_bandwidth(handle, true);
    int rc = QSEECom_send_cmd(handle, sb, kReqLen, sb + kRspOff, kRspLen);
    if (rc != 0) return rc;

    const uint32_t len = readU32(sb, 0x428);
    const int32_t taRet = readI32(sb, 0x42c);
    if (len > 0 && len <= 1000 && len <= outCap) {
        std::memcpy(outKey, sb + kRspOff, len);
        *outLen = len;
    } else if (len > 0) {
        LOG(ERROR) << "authHatEncap returned oversized key len=" << len;
        return kErrInvalidHandle;
    }
    return taRet;
}

int32_t BAuthTzClient::qkmEncapKey(QSEECom_handle* handle, uint8_t* outKey, size_t outCap,
                                   uint32_t* outLen) {
    if (!handle || !handle->ion_sbuffer || !outKey || !outLen) return kErrInvalidHandle;
    uint8_t* sb = handle->ion_sbuffer;

    constexpr size_t kReqLen = 0x40;
    constexpr size_t kRspOff = 0x40;
    constexpr size_t kRspLen = 0xc0;
    std::memset(sb, 0, kReqLen + kRspLen);

    writeU32(sb, 0x00, kQkmCmdGetAuthTokenKey);
    writeU32(sb, 0x04, kQkmAppTypeFingerprint);

    QSEECom_set_bandwidth(handle, true);
    int rc = QSEECom_send_cmd(handle, sb, kReqLen, sb + kRspOff, kRspLen);
    if (rc != 0) return rc;

    const int32_t status = readI32(sb, kRspOff + 0x00);
    if (status != 0) {
        LOG(ERROR) << "keymaster cmd 0x205 status=" << status;
        return status;
    }

    const uint32_t offset = readU32(sb, kRspOff + 0x04);
    const uint32_t len = readU32(sb, kRspOff + 0x08);
    if (offset > kRspLen || len > kRspLen - offset || len > outCap) {
        LOG(ERROR) << "keymaster cmd 0x205 invalid bounds off=" << offset << " len=" << len;
        return kErrInvalidHandle;
    }

    std::memcpy(outKey, sb + kRspOff + offset, len);
    *outLen = len;
    return 0;
}

int32_t BAuthTzClient::skmEncapKey(QSEECom_handle* handle, uint8_t* outKey, size_t outCap,
                                   uint32_t* outLen) {
    if (!handle || !handle->ion_sbuffer || !outKey || !outLen) return kErrInvalidHandle;
    uint8_t* sb = handle->ion_sbuffer;

    constexpr size_t kReqLen = 0x14080;
    constexpr size_t kRspOff = 0x14080;
    constexpr size_t kRspLen = 0x40;
    std::memset(sb, 0, kSkmSbSize);

    writeU32(sb, 0x00, kSkmCmdEncapKey);
    writeU32(sb, 0x04, 8);
    writeU32(sb, 0x08, 0xa000);
    static constexpr char kPeerName[8] = {'a', 'u', 't', 'h', 'h', 'a', 't', '\0'};
    std::memcpy(sb + 0x10, kPeerName, sizeof(kPeerName));

    QSEECom_set_bandwidth(handle, true);
    int rc = QSEECom_send_cmd(handle, sb, kReqLen, sb + kRspOff, kRspLen);
    if (rc != 0) return rc;

    const uint32_t len = readU32(sb, 0x08);
    const int32_t status = readI32(sb, 0x0c);
    if (status != 0) {
        LOG(ERROR) << "skeymast cmd 0x203 status=" << status;
        return status;
    }
    if (len == 0 || len > 0xa000 || len > outCap) {
        LOG(ERROR) << "skeymast cmd 0x203 invalid len=" << len;
        return kErrInvalidHandle;
    }

    std::memcpy(outKey, sb + 0xa010, len);
    *outLen = len;
    return 0;
}

int32_t BAuthTzClient::fetchHmacKeyFromKeymaster() {
    if (!fpHandle_) return kErrInvalidHandle;

    char kmProp[PROPERTY_VALUE_MAX] = {};
    property_get("ro.hardware.keystore", kmProp, "");
    const bool useSkm = (std::strcmp(kmProp, "mdfpp") == 0);

    ScopedTaHandle authHat;
    int rc = QSEECom_start_app(&authHat.handle, kFirmwarePath, "authhat", kAuthHatSbSize);
    if (rc != 0 || !authHat.handle) {
        LOG(ERROR) << "QSEECom_start_app(authhat) failed: " << rc;
        return rc != 0 ? rc : kErrInvalidHandle;
    }
    authHat.bwSet = true;

    ScopedTaHandle km;
    const char* kmName = useSkm ? "skeymast" : "keymaster";
    const uint32_t kmSbSize = useSkm ? kSkmSbSize : kQkmSbSize;
    rc = QSEECom_start_app(&km.handle, kFirmwarePath, kmName, kmSbSize);
    if (rc != 0 || !km.handle) {
        LOG(ERROR) << "QSEECom_start_app(" << kmName << ") failed: " << rc;
        return kErrInvalidHandle;
    }
    km.bwSet = true;

    std::array<uint8_t, 1000> keyBuf{};
    uint32_t keyLen = 0;

    int32_t status = useSkm ? skmEncapKey(km.handle, keyBuf.data(), keyBuf.size(), &keyLen)
                            : qkmEncapKey(km.handle, keyBuf.data(), keyBuf.size(), &keyLen);
    if (status == 0) {
        status = authHatDecap(authHat.handle, keyBuf.data(), keyLen);
        if (status != 0) {
            LOG(ERROR) << "authHatDecap failed: " << status;
        }
    }

    if (status == 0) {
        secureZero(keyBuf.data(), keyBuf.size());
        keyLen = 0;
        const uint32_t targetId = (tlId_ == 3) ? 2 : 1;
        status = authHatEncap(authHat.handle, targetId, keyBuf.data(), keyBuf.size(), &keyLen);
        if (status != 0) {
            LOG(ERROR) << "authHatEncap failed: " << status;
        }
    }

    if (status == 0) {
        std::vector<uint8_t> wrapped;
        status = decapKey(keyBuf.data(), keyLen, &wrapped);
        if (status == 0) {
            clearCachedHmacKey();
            cachedWrappedKey_ = std::move(wrapped);
            LOG(INFO) << "Provisioned HAT HMAC key via " << kmName
                      << " (wrapped=" << cachedWrappedKey_.size() << " B)";
        } else {
            LOG(ERROR) << "securefp decapKey failed: " << status;
        }
    }

    secureZero(keyBuf.data(), keyBuf.size());
    return status;
}

int32_t BAuthTzClient::ensureHmacKey() {
    if (!cachedWrappedKey_.empty()) {
        uint32_t op = kCtrlSendHmacKey;
        int32_t rc = controlOp(&op, nullptr, cachedWrappedKey_.data(),
                               static_cast<uint32_t>(cachedWrappedKey_.size()), nullptr, 0);
        if (rc == 0) return 0;
        LOG(WARNING) << "Cached HMAC key rejected (rc=" << rc << "), re-fetching from keymaster";
    }
    return fetchHmacKeyFromKeymaster();
}

void BAuthTzClient::clearCachedHmacKey() {
    if (!cachedWrappedKey_.empty()) {
        secureZero(cachedWrappedKey_.data(), cachedWrappedKey_.size());
        cachedWrappedKey_.clear();
    }
}

}  // namespace aidl::android::hardware::biometrics::fingerprint::qti
