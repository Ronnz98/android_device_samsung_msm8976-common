/*
 * Copyright (C) 2026 The LineageOS Project
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#define LOG_TAG "fingerprint-qti-store"

#include "template_store.h"

#include <android-base/logging.h>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <unistd.h>

namespace aidl::android::hardware::biometrics::fingerprint::qti {
namespace {

constexpr uint64_t kMinFreeBytes = 1024ULL * 1024ULL;  // 1 MiB, matches writeTemplate statfs check.
constexpr size_t kMaxTemplateFileSize = 0x3d400;
constexpr size_t kMaxMultiTemplateSize = 0xf5000;
constexpr size_t kMaxMetaFileSize = 0xa000;

uint32_t readBe32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
}

void fsyncParentDir(const std::string& filePath) {
    const size_t slash = filePath.rfind('/');
    if (slash == std::string::npos || slash == 0) return;
    const std::string dir = filePath.substr(0, slash);
    int dfd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd >= 0) {
        ::fsync(dfd);
        ::close(dfd);
    }
}

}  // namespace

TemplateStore::TemplateStore(std::string rootDir) : rootDir_(std::move(rootDir)) {}

bool TemplateStore::isValidSealedBlob(const std::vector<uint8_t>& data) {
    if (data.size() < kBlobTrailerSize) return false;
    const uint32_t payloadLen = readBe32(data.data());
    return static_cast<size_t>(payloadLen) == (data.size() - kBlobTrailerSize);
}

std::string TemplateStore::userIdString(int32_t userId) {
    return "User_" + std::to_string(userId);
}

std::string TemplateStore::tzStorePath(int32_t userId) {
    return "/data/biometrics/fp/" + userIdString(userId);
}

std::string TemplateStore::calibrationPath() const {
    return rootDir_ + "/meta/calib.dat";
}

std::string TemplateStore::sensorTypePath() const {
    return rootDir_ + "/type/type_check.dat";
}

std::string TemplateStore::userInfoDir(int32_t userId) const {
    return rootDir_ + "/info/" + userIdString(userId);
}

std::string TemplateStore::userFpDir(int32_t userId) const {
    return rootDir_ + "/fp/" + userIdString(userId);
}

std::string TemplateStore::templatePath(int32_t userId, uint32_t fid) const {
    const std::string uid = userIdString(userId);
    return userFpDir(userId) + "/" + uid + "_" + std::to_string(fid) + "tmpl.dat";
}

bool TemplateStore::ensureDir(const std::string& path) {
    if (path.empty()) return false;
    struct stat st {};
    if (::stat(path.c_str(), &st) == 0) {
        return S_ISDIR(st.st_mode);
    }

    std::string cur;
    cur.reserve(path.size());
    for (size_t i = 0; i < path.size(); ++i) {
        cur.push_back(path[i]);
        if (path[i] == '/' && cur.size() > 1) {
            if (::mkdir(cur.c_str(), 0700) != 0 && errno != EEXIST) {
                PLOG(ERROR) << "mkdir(" << cur << ") failed";
                return false;
            }
        }
    }
    if (::mkdir(cur.c_str(), 0700) != 0 && errno != EEXIST) {
        PLOG(ERROR) << "mkdir(" << cur << ") failed";
        return false;
    }
    return true;
}

bool TemplateStore::hasFreeSpace(const std::string& path, uint64_t minBytes) {
    struct statfs sfs {};
    if (::statfs(path.c_str(), &sfs) != 0) {
        if (::statfs("/data", &sfs) != 0) {
            return true;  // Best effort if statfs is restricted.
        }
    }
    const uint64_t bsize = static_cast<uint64_t>(sfs.f_bsize);
    const uint64_t avail = static_cast<uint64_t>(sfs.f_bavail);
    if (bsize == 0) return true;
    return avail >= (minBytes / bsize);
}

TemplateStore::Status TemplateStore::readRawFile(const std::string& path, size_t maxSize,
                                                 std::vector<uint8_t>* out) {
    if (!out) return Status::IoError;
    out->clear();

    int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return (errno == ENOENT) ? Status::NotFound : Status::IoError;
    }

    struct stat st {};
    if (::fstat(fd, &st) != 0 || st.st_size < 0) {
        ::close(fd);
        return Status::IoError;
    }
    const size_t fileSize = static_cast<size_t>(st.st_size);
    if (fileSize == 0 || fileSize > maxSize) {
        ::close(fd);
        return Status::BadSize;
    }

    std::vector<uint8_t> buf(fileSize);
    size_t total = 0;
    while (total < fileSize) {
        ssize_t n = ::read(fd, buf.data() + total, fileSize - total);
        if (n < 0) {
            if (errno == EINTR) continue;
            ::close(fd);
            return Status::IoError;
        }
        if (n == 0) break;
        total += static_cast<size_t>(n);
    }
    ::close(fd);

    if (total != fileSize) return Status::IoError;
    *out = std::move(buf);
    return Status::Ok;
}

TemplateStore::Status TemplateStore::writeFileAtomic(const std::string& path, const void* data,
                                                     size_t size) {
    if (!data || size == 0) return Status::BadSize;

    const size_t slash = path.rfind('/');
    if (slash != std::string::npos && slash > 0) {
        if (!ensureDir(path.substr(0, slash))) return Status::IoError;
    }

    const std::string tmpPath = path + ".tmp";
    int fd = ::open(tmpPath.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) {
        PLOG(ERROR) << "open(" << tmpPath << ") failed";
        return (errno == ENOSPC) ? Status::NoSpace : Status::IoError;
    }

    const uint8_t* ptr = static_cast<const uint8_t*>(data);
    size_t written = 0;
    while (written < size) {
        ssize_t n = ::write(fd, ptr + written, size - written);
        if (n < 0) {
            if (errno == EINTR) continue;
            const int err = errno;
            ::close(fd);
            ::unlink(tmpPath.c_str());
            LOG(ERROR) << "write(" << tmpPath << ") failed: " << std::strerror(err);
            return (err == ENOSPC) ? Status::NoSpace : Status::IoError;
        }
        written += static_cast<size_t>(n);
    }

    if (::fchmod(fd, 0600) != 0) {
        PLOG(WARNING) << "fchmod(" << tmpPath << ") failed";
    }

    if (::fsync(fd) != 0) {
        const int err = errno;
        ::close(fd);
        ::unlink(tmpPath.c_str());
        LOG(ERROR) << "fsync(" << tmpPath << ") failed: " << std::strerror(err);
        return (err == ENOSPC) ? Status::NoSpace : Status::IoError;
    }
    ::close(fd);

    if (::rename(tmpPath.c_str(), path.c_str()) != 0) {
        PLOG(ERROR) << "rename(" << tmpPath << " -> " << path << ") failed";
        ::unlink(tmpPath.c_str());
        return Status::IoError;
    }

    fsyncParentDir(path);
    return Status::Ok;
}

TemplateStore::Status TemplateStore::readCalibration(std::vector<uint8_t>* out) const {
    return readRawFile(calibrationPath(), kMaxMetaFileSize, out);
}

TemplateStore::Status TemplateStore::writeCalibration(const std::vector<uint8_t>& data) const {
    if (!isValidSealedBlob(data)) return Status::BadSize;
    return writeFileAtomic(calibrationPath(), data.data(), data.size());
}

TemplateStore::Status TemplateStore::readSensorType(std::string* out) const {
    if (!out) return Status::IoError;
    std::vector<uint8_t> buf;
    Status st = readRawFile(sensorTypePath(), 128, &buf);
    if (st != Status::Ok) return st;
    out->assign(reinterpret_cast<const char*>(buf.data()), buf.size());
    while (!out->empty() && (out->back() == '\0' || out->back() == '\n' || out->back() == '\r')) {
        out->pop_back();
    }
    return Status::Ok;
}

TemplateStore::Status TemplateStore::writeSensorType(const std::string& typeName) const {
    return writeFileAtomic(sensorTypePath(), typeName.data(), typeName.size());
}

TemplateStore::Status TemplateStore::readVersion(int32_t userId, std::string* out) const {
    if (!out) return Status::IoError;
    std::vector<uint8_t> buf;
    Status st = readRawFile(userInfoDir(userId) + "/version.dat", 64, &buf);
    if (st != Status::Ok) return st;
    out->assign(reinterpret_cast<const char*>(buf.data()), buf.size());
    return Status::Ok;
}

TemplateStore::Status TemplateStore::writeVersion(int32_t userId,
                                                  const std::string& version) const {
    return writeFileAtomic(userInfoDir(userId) + "/version.dat", version.data(), version.size());
}

TemplateStore::Status TemplateStore::readSecAuthId(int32_t userId,
                                                   std::vector<uint8_t>* out) const {
    return readRawFile(userInfoDir(userId) + "/sec_auth_id.dat", kMaxMetaFileSize, out);
}

TemplateStore::Status TemplateStore::writeSecAuthId(int32_t userId,
                                                    const std::vector<uint8_t>& data) const {
    return writeFileAtomic(userInfoDir(userId) + "/sec_auth_id.dat", data.data(), data.size());
}

TemplateStore::Status TemplateStore::readTemplate(int32_t userId, uint32_t fid,
                                                  std::vector<uint8_t>* out) const {
    if (fid < 1 || fid > kMaxEnrollments) return Status::NotFound;
    Status st = readRawFile(templatePath(userId, fid), kMaxTemplateFileSize, out);
    if (st != Status::Ok) return st;
    if (!isValidSealedBlob(*out)) {
        LOG(ERROR) << "Template fid=" << fid << " failed sealed blob size check (size="
                   << out->size() << ")";
        out->clear();
        return Status::BadSize;
    }
    return Status::Ok;
}

TemplateStore::Status TemplateStore::writeTemplate(int32_t userId, uint32_t fid,
                                                   const std::vector<uint8_t>& data) const {
    if (fid < 1 || fid > kMaxEnrollments || data.size() > kMaxTemplateFileSize ||
        !isValidSealedBlob(data)) {
        return Status::BadSize;
    }
    if (!hasFreeSpace(rootDir_, kMinFreeBytes)) {
        LOG(ERROR) << "Insufficient free space under " << rootDir_;
        return Status::NoSpace;
    }
    return writeFileAtomic(templatePath(userId, fid), data.data(), data.size());
}

TemplateStore::Status TemplateStore::deleteTemplate(int32_t userId, uint32_t fid) const {
    if (fid < 1 || fid > kMaxEnrollments) return Status::NotFound;
    const std::string path = templatePath(userId, fid);
    if (::unlink(path.c_str()) != 0) {
        if (errno == ENOENT) return Status::NotFound;
        PLOG(ERROR) << "unlink(" << path << ") failed";
        return Status::IoError;
    }
    fsyncParentDir(path);
    return Status::Ok;
}

TemplateStore::Status TemplateStore::readAllTemplates(int32_t userId,
                                                      std::vector<uint8_t>* outConcat,
                                                      std::vector<uint32_t>* outFids) const {
    if (!outConcat) return Status::IoError;
    outConcat->clear();
    if (outFids) outFids->clear();

    bool sawBadSize = false;
    for (uint32_t fid = 1; fid <= kMaxEnrollments; ++fid) {
        std::vector<uint8_t> tmpl;
        Status st = readTemplate(userId, fid, &tmpl);
        if (st == Status::NotFound) continue;
        if (st == Status::BadSize) {
            sawBadSize = true;
            continue;
        }
        if (st != Status::Ok) return st;
        if (outConcat->size() + tmpl.size() > kMaxMultiTemplateSize) {
            LOG(WARNING) << "Combined template buffer limit reached at fid=" << fid;
            break;
        }
        outConcat->insert(outConcat->end(), tmpl.begin(), tmpl.end());
        if (outFids) outFids->push_back(fid);
    }

    if (outConcat->empty() && sawBadSize) return Status::BadSize;
    return Status::Ok;
}

}  // namespace aidl::android::hardware::biometrics::fingerprint::qti
