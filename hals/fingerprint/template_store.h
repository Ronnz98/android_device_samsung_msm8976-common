/*
 * Copyright (C) 2026 The LineageOS Project
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace aidl::android::hardware::biometrics::fingerprint::qti {

// On-disk template and metadata storage under /data/vendor/biometrics,
// layout-compatible with existing Samsung bauth files bind-mounted at /data/biometrics.
class TemplateStore {
  public:
    static constexpr uint32_t kMaxEnrollments = 4;
    static constexpr size_t kBlobTrailerSize = 0x74;
    static constexpr char kVersionString[] = "01.01";

    enum class Status {
        Ok = 0,
        NotFound,
        BadSize,
        NoSpace,
        IoError,
    };

    explicit TemplateStore(std::string rootDir = "/data/vendor/biometrics");

    // Validates Samsung TZ sealed blob header: be32(data[0..3]) + 0x74 == size.
    static bool isValidSealedBlob(const std::vector<uint8_t>& data);

    // Returns canonical TZ user id ("User_<uid>") and TZ AAD storepath
    // ("/data/biometrics/fp/User_<uid>"). Keep "/data/biometrics" for TZ compatibility
    // with already-enrolled templates on disk.
    static std::string userIdString(int32_t userId);
    static std::string tzStorePath(int32_t userId);

    // Calibration blob: <root>/meta/calib.dat
    Status readCalibration(std::vector<uint8_t>* out) const;
    Status writeCalibration(const std::vector<uint8_t>& data) const;

    // Sensor type marker: <root>/type/type_check.dat
    Status readSensorType(std::string* out) const;
    Status writeSensorType(const std::string& typeName) const;

    // User version marker: <root>/info/User_<uid>/version.dat
    Status readVersion(int32_t userId, std::string* out) const;
    Status writeVersion(int32_t userId, const std::string& version = kVersionString) const;

    // TZ-sealed authenticator ID blob: <root>/info/User_<uid>/sec_auth_id.dat
    Status readSecAuthId(int32_t userId, std::vector<uint8_t>* out) const;
    Status writeSecAuthId(int32_t userId, const std::vector<uint8_t>& data) const;

    // Individual encrypted template: <root>/fp/User_<uid>/User_<uid>_<fid>tmpl.dat (fid 1..4)
    Status readTemplate(int32_t userId, uint32_t fid, std::vector<uint8_t>* out) const;
    Status writeTemplate(int32_t userId, uint32_t fid, const std::vector<uint8_t>& data) const;
    Status deleteTemplate(int32_t userId, uint32_t fid) const;

    // Concatenates all valid templates (fid 1..4) for userId into outConcat.
    // Returns validCount and optionally the fids present on disk.
    Status readAllTemplates(int32_t userId, std::vector<uint8_t>* outConcat,
                            std::vector<uint32_t>* outFids = nullptr) const;

  private:
    std::string calibrationPath() const;
    std::string sensorTypePath() const;
    std::string userInfoDir(int32_t userId) const;
    std::string userFpDir(int32_t userId) const;
    std::string templatePath(int32_t userId, uint32_t fid) const;

    static bool ensureDir(const std::string& path);
    static bool hasFreeSpace(const std::string& path, uint64_t minBytes);
    static Status readRawFile(const std::string& path, size_t maxSize,
                              std::vector<uint8_t>* out);
    static Status writeFileAtomic(const std::string& path, const void* data, size_t size);

    std::string rootDir_;
};

}  // namespace aidl::android::hardware::biometrics::fingerprint::qti
