/*
 * Copyright (C) 2026 The LineageOS Project
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include "QtiKeymasterContext.h"

#include <iterator>

namespace keymaster::qti {

namespace {

constexpr uint32_t kMaxAccessTimeMapSize = 64;
constexpr uint32_t kMaxAccessCountMapSize = 64;

constexpr keymaster_algorithm_t kSupportedAlgorithms[] = {
    KM_ALGORITHM_RSA,
    KM_ALGORITHM_EC,
    KM_ALGORITHM_AES,
    KM_ALGORITHM_HMAC,
};

}  // namespace

QtiKeymasterContext::QtiKeymasterContext(keymaster1_device_t* dev)
    : Keymaster1PassthroughContext(KmVersion::KEYMASTER_4_1, dev),
      enforcement_(kMaxAccessTimeMapSize, kMaxAccessCountMapSize) {}

const keymaster_algorithm_t*
QtiKeymasterContext::GetSupportedAlgorithms(size_t* algorithms_count) const {
    if (algorithms_count != nullptr) {
        *algorithms_count = std::size(kSupportedAlgorithms);
    }
    return kSupportedAlgorithms;
}

keymaster_error_t QtiKeymasterContext::SetVendorPatchlevel(uint32_t vendor_patchlevel) {
    if (vendor_patchlevel_.has_value() && vendor_patchlevel != *vendor_patchlevel_) {
        return KM_ERROR_INVALID_ARGUMENT;
    }
    vendor_patchlevel_ = vendor_patchlevel;
    return KM_ERROR_OK;
}

keymaster_error_t QtiKeymasterContext::SetBootPatchlevel(uint32_t boot_patchlevel) {
    if (boot_patchlevel_.has_value() && boot_patchlevel != *boot_patchlevel_) {
        return KM_ERROR_INVALID_ARGUMENT;
    }
    boot_patchlevel_ = boot_patchlevel;
    return KM_ERROR_OK;
}

}  // namespace keymaster::qti
