/*
 * Copyright (C) 2026 The LineageOS Project
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#pragma once

#include <optional>

#include <hardware/keymaster1.h>
#include <keymaster/contexts/keymaster1_passthrough_context.h>
#include <keymaster/km_openssl/soft_keymaster_enforcement.h>

namespace keymaster::qti {

class QtiKeymasterEnforcement : public SoftKeymasterEnforcement {
  public:
    QtiKeymasterEnforcement(uint32_t max_access_time_map_size, uint32_t max_access_count_map_size)
        : SoftKeymasterEnforcement(max_access_time_map_size, max_access_count_map_size) {}
    ~QtiKeymasterEnforcement() override = default;

    keymaster_security_level_t SecurityLevel() const override {
        return KM_SECURITY_LEVEL_TRUSTED_ENVIRONMENT;
    }
};

class QtiKeymasterContext : public Keymaster1PassthroughContext {
  public:
    explicit QtiKeymasterContext(keymaster1_device_t* dev);
    ~QtiKeymasterContext() override = default;

    const keymaster_algorithm_t* GetSupportedAlgorithms(size_t* algorithms_count) const override;
    KeymasterEnforcement* enforcement_policy() override { return &enforcement_; }

    bool in_early_boot() const { return enforcement_.in_early_boot(); }

    keymaster_error_t SetVendorPatchlevel(uint32_t vendor_patchlevel) override;
    keymaster_error_t SetBootPatchlevel(uint32_t boot_patchlevel) override;
    std::optional<uint32_t> GetVendorPatchlevel() const override { return vendor_patchlevel_; }
    std::optional<uint32_t> GetBootPatchlevel() const override { return boot_patchlevel_; }

  private:
    QtiKeymasterEnforcement enforcement_;
    std::optional<uint32_t> vendor_patchlevel_;
    std::optional<uint32_t> boot_patchlevel_;
};

}  // namespace keymaster::qti
