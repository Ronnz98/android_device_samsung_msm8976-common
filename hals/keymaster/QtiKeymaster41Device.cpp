/*
 * Copyright (C) 2026 The LineageOS Project
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#define LOG_TAG "android.hardware.keymaster@4.1-service-qti"

#include "QtiKeymaster41Device.h"
#include "QtiKeymasterContext.h"

#include <string.h>
#include <vector>

#include <keymaster/android_keymaster.h>
#include <keymaster/android_keymaster_messages.h>
#include <keymaster/keymaster_configuration.h>
#include <keymasterV4_0/keymaster_utils.h>
#include <log/log.h>

namespace keymaster::qti {

namespace {

using ::android::hardware::keymaster::V4_0::HardwareAuthenticatorType;
using ::android::hardware::keymaster::V4_0::Tag;
using ::android::hardware::keymaster::V4_0::support::authToken2HidlVec;
using V41Tag = ::android::hardware::keymaster::V4_1::Tag;

constexpr size_t kOperationTableSize = 16;
constexpr size_t kAuthTokenMacSize = 32;

inline keymaster_tag_t toKmTag(Tag value) {
    return static_cast<keymaster_tag_t>(value);
}

inline Tag toHidlTag(keymaster_tag_t value) {
    return static_cast<Tag>(value);
}

inline keymaster_purpose_t toKmPurpose(KeyPurpose value) {
    return static_cast<keymaster_purpose_t>(value);
}

inline keymaster_key_format_t toKmFormat(KeyFormat value) {
    return static_cast<keymaster_key_format_t>(value);
}

inline SecurityLevel toHidlSecLevel(keymaster_security_level_t value) {
    return static_cast<SecurityLevel>(value);
}

inline hw_authenticator_type_t toKmAuthType(HardwareAuthenticatorType value) {
    return static_cast<hw_authenticator_type_t>(value);
}

inline ErrorCode toHidlError(keymaster_error_t value) {
    return static_cast<ErrorCode>(value);
}

inline V41ErrorCode toHidl41Error(keymaster_error_t value) {
    return static_cast<V41ErrorCode>(value);
}

keymaster_key_param_set_t hidlKeyParams2Km(const hidl_vec<KeyParameter>& keyParams) {
    keymaster_key_param_set_t set = {nullptr, 0};
    if (keyParams.size() == 0) {
        return set;
    }

    set.params = new (std::nothrow) keymaster_key_param_t[keyParams.size()];
    if (set.params == nullptr) {
        return set;
    }
    set.length = keyParams.size();

    for (size_t i = 0; i < keyParams.size(); ++i) {
        auto tag = toKmTag(keyParams[i].tag);
        switch (keymaster_tag_get_type(tag)) {
            case KM_ENUM:
            case KM_ENUM_REP:
                set.params[i] = keymaster_param_enum(tag, keyParams[i].f.integer);
                break;
            case KM_UINT:
            case KM_UINT_REP:
                set.params[i] = keymaster_param_int(tag, keyParams[i].f.integer);
                break;
            case KM_ULONG:
            case KM_ULONG_REP:
                set.params[i] = keymaster_param_long(tag, keyParams[i].f.longInteger);
                break;
            case KM_DATE:
                set.params[i] = keymaster_param_date(tag, keyParams[i].f.dateTime);
                break;
            case KM_BOOL:
                if (keyParams[i].f.boolValue) {
                    set.params[i] = keymaster_param_bool(tag);
                } else {
                    set.params[i].tag = KM_TAG_INVALID;
                }
                break;
            case KM_BIGNUM:
            case KM_BYTES:
                set.params[i] =
                    keymaster_param_blob(tag, keyParams[i].blob.data(), keyParams[i].blob.size());
                break;
            case KM_INVALID:
            default:
                set.params[i].tag = KM_TAG_INVALID;
                break;
        }
    }
    return set;
}

class KmParamSet : public keymaster_key_param_set_t {
  public:
    explicit KmParamSet(const hidl_vec<KeyParameter>& keyParams)
        : keymaster_key_param_set_t(hidlKeyParams2Km(keyParams)) {}
    KmParamSet(KmParamSet&& other) noexcept
        : keymaster_key_param_set_t{other.params, other.length} {
        other.params = nullptr;
        other.length = 0;
    }
    KmParamSet(const KmParamSet&) = delete;
    KmParamSet& operator=(const KmParamSet&) = delete;
    ~KmParamSet() { delete[] params; }
};

inline hidl_vec<uint8_t> kmBlob2hidlVec(const keymaster_key_blob_t& blob) {
    hidl_vec<uint8_t> result;
    result.setToExternal(const_cast<uint8_t*>(blob.key_material), blob.key_material_size);
    return result;
}

inline hidl_vec<uint8_t> kmBlob2hidlVec(const keymaster_blob_t& blob) {
    hidl_vec<uint8_t> result;
    result.setToExternal(const_cast<uint8_t*>(blob.data), blob.data_length);
    return result;
}

inline hidl_vec<uint8_t> kmBuffer2hidlVec(const ::keymaster::Buffer& buf) {
    hidl_vec<uint8_t> result;
    result.setToExternal(const_cast<uint8_t*>(buf.peek_read()), buf.available_read());
    return result;
}

hidl_vec<hidl_vec<uint8_t>> kmCertChain2Hidl(const keymaster_cert_chain_t& cert_chain) {
    hidl_vec<hidl_vec<uint8_t>> result;
    if (cert_chain.entry_count == 0 || cert_chain.entries == nullptr) {
        return result;
    }
    result.resize(cert_chain.entry_count);
    for (size_t i = 0; i < cert_chain.entry_count; ++i) {
        result[i] = kmBlob2hidlVec(cert_chain.entries[i]);
    }
    return result;
}

bool hasTag(const std::vector<KeyParameter>& params, Tag tag) {
    for (const auto& p : params) {
        if (p.tag == tag) {
            return true;
        }
    }
    return false;
}

hidl_vec<KeyParameter> kmParamSet2Hidl(const keymaster_key_param_set_t& set,
                                       bool normalize_rollback_tag = false,
                                       bool append_unlocked_device_required = false) {
    std::vector<KeyParameter> out;
    out.reserve(set.length + (append_unlocked_device_required ? 1 : 0));

    bool has_rollback_resistance = false;
    if (normalize_rollback_tag && set.params != nullptr) {
        for (size_t i = 0; i < set.length; ++i) {
            if (set.params[i].tag == KM_TAG_ROLLBACK_RESISTANCE) {
                has_rollback_resistance = true;
                break;
            }
        }
    }

    for (size_t i = 0; i < set.length && set.params != nullptr; ++i) {
        const auto& src = set.params[i];
        keymaster_tag_t tag = src.tag;

        // QSEE Keymaster 1.0 TA implements RPMB key deletion revocation and reports the
        // legacy KM1 tag KM_TAG_ROLLBACK_RESISTANT (0x700002bf) in hw_enforced. Map it to
        // the KM 4.0/4.1 tag TAG_ROLLBACK_RESISTANCE (0x7000012f) when set.
        if (normalize_rollback_tag && tag == KM_TAG_ROLLBACK_RESISTANT) {
            if (!src.boolean || has_rollback_resistance) {
                continue;
            }
            tag = KM_TAG_ROLLBACK_RESISTANCE;
            has_rollback_resistance = true;
        }

        KeyParameter kp = {};
        kp.tag = toHidlTag(tag);
        switch (keymaster_tag_get_type(tag)) {
            case KM_ENUM:
            case KM_ENUM_REP:
                kp.f.integer = src.enumerated;
                break;
            case KM_UINT:
            case KM_UINT_REP:
                kp.f.integer = src.integer;
                break;
            case KM_ULONG:
            case KM_ULONG_REP:
                kp.f.longInteger = src.long_integer;
                break;
            case KM_DATE:
                kp.f.dateTime = src.date_time;
                break;
            case KM_BOOL:
                if (!src.boolean) {
                    continue;
                }
                kp.f.boolValue = true;
                break;
            case KM_BIGNUM:
            case KM_BYTES:
                kp.blob.setToExternal(const_cast<uint8_t*>(src.blob.data), src.blob.data_length);
                break;
            case KM_INVALID:
            default:
                continue;
        }
        out.push_back(std::move(kp));
    }

    if (append_unlocked_device_required && !hasTag(out, Tag::UNLOCKED_DEVICE_REQUIRED)) {
        KeyParameter kp = {};
        kp.tag = Tag::UNLOCKED_DEVICE_REQUIRED;
        kp.f.boolValue = true;
        out.push_back(kp);
    }

    hidl_vec<KeyParameter> result;
    result.resize(out.size());
    for (size_t i = 0; i < out.size(); ++i) {
        result[i] = std::move(out[i]);
    }
    return result;
}

void addClientAndAppData(const hidl_vec<uint8_t>& clientId, const hidl_vec<uint8_t>& appData,
                         ::keymaster::AuthorizationSet* params) {
    params->Clear();
    if (clientId.size() > 0) {
        params->push_back(::keymaster::TAG_APPLICATION_ID, clientId.data(), clientId.size());
    }
    if (appData.size() > 0) {
        params->push_back(::keymaster::TAG_APPLICATION_DATA, appData.data(), appData.size());
    }
}

void maybeAppendAuthToken(const HardwareAuthToken& authToken,
                          ::keymaster::AuthorizationSet* params) {
    // Only forward populated tokens; authToken2HidlVec() synthesizes a 69-byte all-zero
    // buffer when mac is empty, which unauthenticated operations should not send to QSEE.
    if (authToken.mac.size() != kAuthTokenMacSize) {
        return;
    }
    hidl_vec<uint8_t> token_vec = authToken2HidlVec(authToken);
    params->push_back(::keymaster::TAG_AUTH_TOKEN, token_vec.data(), token_vec.size());
}

}  // namespace

QtiKeymaster41Device::QtiKeymaster41Device(keymaster1_device_t* km1_device) {
    if (km1_device == nullptr) {
        ALOGE("QtiKeymaster41Device initialized with null keymaster1_device_t");
        return;
    }

    auto* ctx = new (std::nothrow) QtiKeymasterContext(km1_device);
    if (ctx == nullptr) {
        ALOGE("Failed to allocate QtiKeymasterContext");
        km1_device->common.close(reinterpret_cast<hw_device_t*>(km1_device));
        return;
    }

    uint32_t os_version = GetOsVersion();
    uint32_t os_patchlevel = GetOsPatchlevel();
    uint32_t vendor_patchlevel = GetVendorPatchlevel();
    ctx->SetSystemVersion(os_version, os_patchlevel);
    ctx->SetVendorPatchlevel(vendor_patchlevel);
    ctx->SetBootPatchlevel(os_patchlevel * 100 + 1);

    auto* km = new (std::nothrow) ::keymaster::AndroidKeymaster(ctx, kOperationTableSize);
    if (km == nullptr) {
        ALOGE("Failed to allocate AndroidKeymaster");
        delete ctx;
        return;
    }

    context_ = ctx;
    impl_.reset(km);
    ALOGI("Initialized QTI Keymaster 4.1 TEE wrapper (os=%u patch=%u vendor_patch=%u)",
          os_version, os_patchlevel, vendor_patchlevel);
}

QtiKeymaster41Device::~QtiKeymaster41Device() = default;

ErrorCode QtiKeymaster41Device::validateCreationParams(
    const hidl_vec<KeyParameter>& keyParams, bool* requested_unlocked_device_required) const {
    if (requested_unlocked_device_required != nullptr) {
        *requested_unlocked_device_required = false;
    }

    for (const auto& kp : keyParams) {
        auto raw_tag = static_cast<uint32_t>(kp.tag);
        if (raw_tag == static_cast<uint32_t>(V41Tag::STORAGE_KEY) && kp.f.boolValue) {
            return ErrorCode::UNSUPPORTED_TAG;
        }
        if (kp.tag == Tag::TRUSTED_USER_PRESENCE_REQUIRED && kp.f.boolValue) {
            return ErrorCode::UNSUPPORTED_TAG;
        }
        if (kp.tag == Tag::TRUSTED_CONFIRMATION_REQUIRED && kp.f.boolValue) {
            return ErrorCode::UNSUPPORTED_TAG;
        }
        if (raw_tag == static_cast<uint32_t>(V41Tag::EARLY_BOOT_ONLY) && kp.f.boolValue) {
            if (context_ != nullptr && !context_->in_early_boot()) {
                return static_cast<ErrorCode>(V41ErrorCode::EARLY_BOOT_ENDED);
            }
            return ErrorCode::UNSUPPORTED_TAG;
        }
        if (kp.tag == Tag::UNLOCKED_DEVICE_REQUIRED && kp.f.boolValue) {
            if (requested_unlocked_device_required != nullptr) {
                *requested_unlocked_device_required = true;
            }
        }
    }
    return ErrorCode::OK;
}

Return<void> QtiKeymaster41Device::getHardwareInfo(getHardwareInfo_cb _hidl_cb) {
    _hidl_cb(SecurityLevel::TRUSTED_ENVIRONMENT, "KeymasterQtiDevice", "Qualcomm");
    return Void();
}

Return<void>
QtiKeymaster41Device::getHmacSharingParameters(getHmacSharingParameters_cb _hidl_cb) {
    std::unique_lock<std::mutex> lock(mutex_);
    auto response = impl_->GetHmacSharingParameters();
    lock.unlock();

    HmacSharingParameters params;
    params.seed.setToExternal(const_cast<uint8_t*>(response.params.seed.data),
                              response.params.seed.data_length);
    static_assert(sizeof(response.params.nonce) == params.nonce.size(), "Nonce sizes don't match");
    memcpy(params.nonce.data(), response.params.nonce, params.nonce.size());
    _hidl_cb(toHidlError(response.error), params);
    return Void();
}

Return<void> QtiKeymaster41Device::computeSharedHmac(const hidl_vec<HmacSharingParameters>& params,
                                                     computeSharedHmac_cb _hidl_cb) {
    std::unique_lock<std::mutex> lock(mutex_);
    ComputeSharedHmacRequest request(impl_->message_version());
    if (params.size() > 0) {
        request.params_array.params_array =
            new (std::nothrow) keymaster::HmacSharingParameters[params.size()];
        if (request.params_array.params_array == nullptr) {
            lock.unlock();
            _hidl_cb(ErrorCode::MEMORY_ALLOCATION_FAILED, {});
            return Void();
        }
        request.params_array.num_params = params.size();
        for (size_t i = 0; i < params.size(); ++i) {
            request.params_array.params_array[i].seed = {params[i].seed.data(),
                                                         params[i].seed.size()};
            static_assert(sizeof(request.params_array.params_array[i].nonce) ==
                              decltype(params[i].nonce)::size(),
                          "Nonce sizes don't match");
            memcpy(request.params_array.params_array[i].nonce, params[i].nonce.data(),
                   params[i].nonce.size());
        }
    }

    auto response = impl_->ComputeSharedHmac(request);
    lock.unlock();

    hidl_vec<uint8_t> sharing_check;
    if (response.error == KM_ERROR_OK) {
        sharing_check = kmBlob2hidlVec(response.sharing_check);
    }
    _hidl_cb(toHidlError(response.error), sharing_check);
    return Void();
}

Return<void> QtiKeymaster41Device::verifyAuthorization(
    uint64_t challenge, const hidl_vec<KeyParameter>& parametersToVerify,
    const HardwareAuthToken& authToken, verifyAuthorization_cb _hidl_cb) {
    std::unique_lock<std::mutex> lock(mutex_);
    VerifyAuthorizationRequest request(impl_->message_version());
    request.challenge = challenge;
    request.parameters_to_verify.Reinitialize(KmParamSet(parametersToVerify));
    request.auth_token.challenge = authToken.challenge;
    request.auth_token.user_id = authToken.userId;
    request.auth_token.authenticator_id = authToken.authenticatorId;
    request.auth_token.authenticator_type = toKmAuthType(authToken.authenticatorType);
    request.auth_token.timestamp = authToken.timestamp;
    KeymasterBlob mac(authToken.mac.data(), authToken.mac.size());
    request.auth_token.mac = mac;

    auto response = impl_->VerifyAuthorization(request);
    lock.unlock();

    VerificationToken token;
    token.challenge = response.token.challenge;
    token.timestamp = response.token.timestamp;
    token.parametersVerified = kmParamSet2Hidl(response.token.parameters_verified);
    token.securityLevel = toHidlSecLevel(response.token.security_level);
    token.mac = kmBlob2hidlVec(response.token.mac);

    _hidl_cb(toHidlError(response.error), token);
    return Void();
}

Return<ErrorCode> QtiKeymaster41Device::addRngEntropy(const hidl_vec<uint8_t>& data) {
    if (data.size() == 0) {
        return ErrorCode::OK;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    AddEntropyRequest request(impl_->message_version());
    request.random_data.Reinitialize(data.data(), data.size());

    AddEntropyResponse response(impl_->message_version());
    impl_->AddRngEntropy(request, &response);
    return toHidlError(response.error);
}

Return<void> QtiKeymaster41Device::generateKey(const hidl_vec<KeyParameter>& keyParams,
                                               generateKey_cb _hidl_cb) {
    std::unique_lock<std::mutex> lock(mutex_);
    bool req_unlocked = false;
    ErrorCode check_err = validateCreationParams(keyParams, &req_unlocked);
    if (check_err != ErrorCode::OK) {
        lock.unlock();
        _hidl_cb(check_err, {}, {});
        return Void();
    }

    GenerateKeyRequest request(impl_->message_version());
    request.key_description.Reinitialize(KmParamSet(keyParams));

    GenerateKeyResponse response(impl_->message_version());
    impl_->GenerateKey(request, &response);
    lock.unlock();

    KeyCharacteristics resultCharacteristics;
    hidl_vec<uint8_t> resultKeyBlob;
    if (response.error == KM_ERROR_OK) {
        resultKeyBlob = kmBlob2hidlVec(response.key_blob);
        resultCharacteristics.hardwareEnforced =
            kmParamSet2Hidl(response.enforced, true /* normalize_rollback_tag */);
        bool hw_has_unlocked = response.enforced.Contains(::keymaster::TAG_UNLOCKED_DEVICE_REQUIRED);
        resultCharacteristics.softwareEnforced = kmParamSet2Hidl(
            response.unenforced, false, req_unlocked && !hw_has_unlocked);
    }
    _hidl_cb(toHidlError(response.error), resultKeyBlob, resultCharacteristics);
    return Void();
}

Return<void> QtiKeymaster41Device::getKeyCharacteristics(const hidl_vec<uint8_t>& keyBlob,
                                                         const hidl_vec<uint8_t>& clientId,
                                                         const hidl_vec<uint8_t>& appData,
                                                         getKeyCharacteristics_cb _hidl_cb) {
    std::unique_lock<std::mutex> lock(mutex_);
    GetKeyCharacteristicsRequest request(impl_->message_version());
    request.SetKeyMaterial(keyBlob.data(), keyBlob.size());
    addClientAndAppData(clientId, appData, &request.additional_params);

    GetKeyCharacteristicsResponse response(impl_->message_version());
    impl_->GetKeyCharacteristics(request, &response);
    lock.unlock();

    KeyCharacteristics resultCharacteristics;
    if (response.error == KM_ERROR_OK) {
        resultCharacteristics.hardwareEnforced =
            kmParamSet2Hidl(response.enforced, true /* normalize_rollback_tag */);
        resultCharacteristics.softwareEnforced = kmParamSet2Hidl(response.unenforced);
    }
    _hidl_cb(toHidlError(response.error), resultCharacteristics);
    return Void();
}

Return<void> QtiKeymaster41Device::importKey(const hidl_vec<KeyParameter>& params,
                                             KeyFormat keyFormat, const hidl_vec<uint8_t>& keyData,
                                             importKey_cb _hidl_cb) {
    std::unique_lock<std::mutex> lock(mutex_);
    bool req_unlocked = false;
    ErrorCode check_err = validateCreationParams(params, &req_unlocked);
    if (check_err != ErrorCode::OK) {
        lock.unlock();
        _hidl_cb(check_err, {}, {});
        return Void();
    }

    ImportKeyRequest request(impl_->message_version());
    request.key_description.Reinitialize(KmParamSet(params));
    request.key_format = toKmFormat(keyFormat);
    request.key_data = KeymasterKeyBlob(keyData.data(), keyData.size());

    ImportKeyResponse response(impl_->message_version());
    impl_->ImportKey(request, &response);
    lock.unlock();

    KeyCharacteristics resultCharacteristics;
    hidl_vec<uint8_t> resultKeyBlob;
    if (response.error == KM_ERROR_OK) {
        resultKeyBlob = kmBlob2hidlVec(response.key_blob);
        resultCharacteristics.hardwareEnforced =
            kmParamSet2Hidl(response.enforced, true /* normalize_rollback_tag */);
        bool hw_has_unlocked = response.enforced.Contains(::keymaster::TAG_UNLOCKED_DEVICE_REQUIRED);
        resultCharacteristics.softwareEnforced = kmParamSet2Hidl(
            response.unenforced, false, req_unlocked && !hw_has_unlocked);
    }
    _hidl_cb(toHidlError(response.error), resultKeyBlob, resultCharacteristics);
    return Void();
}

Return<void> QtiKeymaster41Device::importWrappedKey(
    const hidl_vec<uint8_t>& /* wrappedKeyData */, const hidl_vec<uint8_t>& /* wrappingKeyBlob */,
    const hidl_vec<uint8_t>& /* maskingKey */, const hidl_vec<KeyParameter>& /* unwrappingParams */,
    uint64_t /* passwordSid */, uint64_t /* biometricSid */, importWrappedKey_cb _hidl_cb) {
    _hidl_cb(ErrorCode::UNIMPLEMENTED, {}, {});
    return Void();
}

Return<void> QtiKeymaster41Device::exportKey(KeyFormat exportFormat,
                                             const hidl_vec<uint8_t>& keyBlob,
                                             const hidl_vec<uint8_t>& clientId,
                                             const hidl_vec<uint8_t>& appData,
                                             exportKey_cb _hidl_cb) {
    std::unique_lock<std::mutex> lock(mutex_);
    ExportKeyRequest request(impl_->message_version());
    request.key_format = toKmFormat(exportFormat);
    request.SetKeyMaterial(keyBlob.data(), keyBlob.size());
    addClientAndAppData(clientId, appData, &request.additional_params);

    ExportKeyResponse response(impl_->message_version());
    impl_->ExportKey(request, &response);
    lock.unlock();

    hidl_vec<uint8_t> resultKeyBlob;
    if (response.error == KM_ERROR_OK) {
        resultKeyBlob.setToExternal(response.key_data, response.key_data_length);
    }
    _hidl_cb(toHidlError(response.error), resultKeyBlob);
    return Void();
}

Return<void> QtiKeymaster41Device::attestKey(const hidl_vec<uint8_t>& keyToAttest,
                                             const hidl_vec<KeyParameter>& attestParams,
                                             attestKey_cb _hidl_cb) {
    std::unique_lock<std::mutex> lock(mutex_);
    AttestKeyRequest request(impl_->message_version());
    request.SetKeyMaterial(keyToAttest.data(), keyToAttest.size());
    request.attest_params.Reinitialize(KmParamSet(attestParams));

    AttestKeyResponse response(impl_->message_version());
    impl_->AttestKey(request, &response);
    lock.unlock();

    hidl_vec<hidl_vec<uint8_t>> resultCertChain;
    if (response.error == KM_ERROR_OK) {
        resultCertChain = kmCertChain2Hidl(response.certificate_chain);
    }
    _hidl_cb(toHidlError(response.error), resultCertChain);
    return Void();
}

Return<void> QtiKeymaster41Device::upgradeKey(const hidl_vec<uint8_t>& keyBlobToUpgrade,
                                              const hidl_vec<KeyParameter>& upgradeParams,
                                              upgradeKey_cb _hidl_cb) {
    std::unique_lock<std::mutex> lock(mutex_);
    UpgradeKeyRequest request(impl_->message_version());
    request.SetKeyMaterial(keyBlobToUpgrade.data(), keyBlobToUpgrade.size());
    request.upgrade_params.Reinitialize(KmParamSet(upgradeParams));

    UpgradeKeyResponse response(impl_->message_version());
    impl_->UpgradeKey(request, &response);
    lock.unlock();

    if (response.error == KM_ERROR_OK) {
        _hidl_cb(ErrorCode::OK, kmBlob2hidlVec(response.upgraded_key));
    } else {
        _hidl_cb(toHidlError(response.error), {});
    }
    return Void();
}

Return<ErrorCode> QtiKeymaster41Device::deleteKey(const hidl_vec<uint8_t>& keyBlob) {
    std::lock_guard<std::mutex> lock(mutex_);
    DeleteKeyRequest request(impl_->message_version());
    request.SetKeyMaterial(keyBlob.data(), keyBlob.size());

    DeleteKeyResponse response(impl_->message_version());
    impl_->DeleteKey(request, &response);
    return toHidlError(response.error);
}

Return<ErrorCode> QtiKeymaster41Device::deleteAllKeys() {
    std::lock_guard<std::mutex> lock(mutex_);
    DeleteAllKeysRequest request(impl_->message_version());
    DeleteAllKeysResponse response(impl_->message_version());
    impl_->DeleteAllKeys(request, &response);
    return toHidlError(response.error);
}

Return<ErrorCode> QtiKeymaster41Device::destroyAttestationIds() {
    return ErrorCode::UNIMPLEMENTED;
}

Return<void> QtiKeymaster41Device::begin(KeyPurpose purpose, const hidl_vec<uint8_t>& key,
                                         const hidl_vec<KeyParameter>& inParams,
                                         const HardwareAuthToken& authToken, begin_cb _hidl_cb) {
    std::unique_lock<std::mutex> lock(mutex_);
    BeginOperationRequest request(impl_->message_version());
    request.purpose = toKmPurpose(purpose);
    request.SetKeyMaterial(key.data(), key.size());
    request.additional_params.Reinitialize(KmParamSet(inParams));
    maybeAppendAuthToken(authToken, &request.additional_params);

    BeginOperationResponse response(impl_->message_version());
    impl_->BeginOperation(request, &response);
    lock.unlock();

    hidl_vec<KeyParameter> resultParams;
    if (response.error == KM_ERROR_OK) {
        resultParams = kmParamSet2Hidl(response.output_params);
    }
    _hidl_cb(toHidlError(response.error), resultParams, response.op_handle);
    return Void();
}

Return<void> QtiKeymaster41Device::update(uint64_t operationHandle,
                                          const hidl_vec<KeyParameter>& inParams,
                                          const hidl_vec<uint8_t>& input,
                                          const HardwareAuthToken& authToken,
                                          const VerificationToken& /* verificationToken */,
                                          update_cb _hidl_cb) {
    std::unique_lock<std::mutex> lock(mutex_);
    UpdateOperationRequest request(impl_->message_version());
    request.op_handle = operationHandle;
    request.input.Reinitialize(input.data(), input.size());
    request.additional_params.Reinitialize(KmParamSet(inParams));
    maybeAppendAuthToken(authToken, &request.additional_params);

    UpdateOperationResponse response(impl_->message_version());
    impl_->UpdateOperation(request, &response);
    lock.unlock();

    uint32_t resultConsumed = 0;
    hidl_vec<KeyParameter> resultParams;
    hidl_vec<uint8_t> resultBlob;
    if (response.error == KM_ERROR_OK) {
        resultConsumed = response.input_consumed;
        resultParams = kmParamSet2Hidl(response.output_params);
        resultBlob = kmBuffer2hidlVec(response.output);
    }
    _hidl_cb(toHidlError(response.error), resultConsumed, resultParams, resultBlob);
    return Void();
}

Return<void> QtiKeymaster41Device::finish(uint64_t operationHandle,
                                          const hidl_vec<KeyParameter>& inParams,
                                          const hidl_vec<uint8_t>& input,
                                          const hidl_vec<uint8_t>& signature,
                                          const HardwareAuthToken& authToken,
                                          const VerificationToken& /* verificationToken */,
                                          finish_cb _hidl_cb) {
    std::unique_lock<std::mutex> lock(mutex_);
    FinishOperationRequest request(impl_->message_version());
    request.op_handle = operationHandle;
    request.input.Reinitialize(input.data(), input.size());
    request.signature.Reinitialize(signature.data(), signature.size());
    request.additional_params.Reinitialize(KmParamSet(inParams));
    maybeAppendAuthToken(authToken, &request.additional_params);

    FinishOperationResponse response(impl_->message_version());
    impl_->FinishOperation(request, &response);
    lock.unlock();

    hidl_vec<KeyParameter> resultParams;
    hidl_vec<uint8_t> resultBlob;
    if (response.error == KM_ERROR_OK) {
        resultParams = kmParamSet2Hidl(response.output_params);
        resultBlob = kmBuffer2hidlVec(response.output);
    }
    _hidl_cb(toHidlError(response.error), resultParams, resultBlob);
    return Void();
}

Return<ErrorCode> QtiKeymaster41Device::abort(uint64_t operationHandle) {
    std::lock_guard<std::mutex> lock(mutex_);
    AbortOperationRequest request(impl_->message_version());
    request.op_handle = operationHandle;

    AbortOperationResponse response(impl_->message_version());
    impl_->AbortOperation(request, &response);
    return toHidlError(response.error);
}

Return<V41ErrorCode> QtiKeymaster41Device::deviceLocked(
    bool passwordOnly, const VerificationToken& verificationToken) {
    std::lock_guard<std::mutex> lock(mutex_);
    keymaster::VerificationToken serializableToken;
    serializableToken.challenge = verificationToken.challenge;
    serializableToken.timestamp = verificationToken.timestamp;
    serializableToken.parameters_verified.Reinitialize(
        KmParamSet(verificationToken.parametersVerified));
    serializableToken.security_level =
        static_cast<keymaster_security_level_t>(verificationToken.securityLevel);
    serializableToken.mac =
        KeymasterBlob(verificationToken.mac.data(), verificationToken.mac.size());
    return toHidl41Error(impl_->DeviceLocked(DeviceLockedRequest(impl_->message_version(),
                                                                 passwordOnly,
                                                                 std::move(serializableToken)))
                             .error);
}

Return<V41ErrorCode> QtiKeymaster41Device::earlyBootEnded() {
    std::lock_guard<std::mutex> lock(mutex_);
    return toHidl41Error(impl_->EarlyBootEnded().error);
}

}  // namespace keymaster::qti
