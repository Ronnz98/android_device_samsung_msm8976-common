/*
 * Copyright (C) 2026 The LineageOS Project
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Lightweight Qualcomm Remote Filesystem (RMTFS) daemon over Linux QRTR
 * (AF_QIPCRTR) and qcom_rmtfs_mem. Serves modemst1/modemst2/fsg/fsc to MPSS
 * so the Qualcomm GNSS/modem DSP completes initialization on mainline kernels.
 */

#define LOG_TAG "rmtfs-qrtr"

#include <cerrno>
#include <cinttypes>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <linux/qrtr.h>
#include <log/log.h>
#include <string>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#include <unordered_map>
#include <vector>

#ifndef AF_QIPCRTR
#define AF_QIPCRTR 42
#endif

namespace {

constexpr uint32_t kRmtfsQmiService = 14;
constexpr uint32_t kRmtfsQmiVersion = 1;
constexpr uint32_t kRmtfsQmiInstance = 0;

constexpr uint8_t kQmiTypeRequest = 0x00;
constexpr uint8_t kQmiTypeResponse = 0x02;

constexpr uint16_t kQmiRmtfsOpen = 0x0001;
constexpr uint16_t kQmiRmtfsClose = 0x0002;
constexpr uint16_t kQmiRmtfsRwIovec = 0x0003;
constexpr uint16_t kQmiRmtfsAllocBuff = 0x0004;
constexpr uint16_t kQmiRmtfsGetDevError = 0x0005;

constexpr uint16_t kQmiResultSuccess = 0;
constexpr uint16_t kQmiResultFailure = 1;
constexpr uint16_t kQmiErrNone = 0;
constexpr uint16_t kQmiErrInternal = 1;
constexpr uint16_t kQmiErrMalformedMsg = 2;

constexpr uint64_t kSectorSize = 512;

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

struct __attribute__((packed)) QmiResultTlv {
    uint16_t result;
    uint16_t error;
};

struct __attribute__((packed)) RmtfsIovecEntry {
    uint32_t sectorAddr;
    uint32_t physOffset;
    uint32_t numSector;
};

struct PartitionMap {
    const char* rmtPath;
    const char* devPath;
    bool readOnly;
};

constexpr PartitionMap kPartitions[] = {
        {"/boot/modem_fs1", "/dev/block/bootdevice/by-name/modemst1", false},
        {"/boot/modem_fs2", "/dev/block/bootdevice/by-name/modemst2", false},
        {"/boot/modem_fsg", "/dev/block/bootdevice/by-name/fsg", true},
        {"/boot/modem_fsc", "/dev/block/bootdevice/by-name/fsc", false},
};

struct OpenHandle {
    int fd = -1;
    bool readOnly = false;
    std::string rmtPath;
    std::string devPath;
};

template <typename T>
void appendTlv(std::vector<uint8_t>& out, uint8_t type, const T& val) {
    QmiTlvHeader hdr{type, static_cast<uint16_t>(sizeof(T))};
    const auto* hp = reinterpret_cast<const uint8_t*>(&hdr);
    out.insert(out.end(), hp, hp + sizeof(hdr));
    const auto* vp = reinterpret_cast<const uint8_t*>(&val);
    out.insert(out.end(), vp, vp + sizeof(T));
}

bool readSysfsU64(const char* path, uint64_t* out) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    char buf[64] = {};
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return false;
    char* end = nullptr;
    unsigned long long v = std::strtoull(buf, &end, 0);
    if (end == buf) return false;
    *out = static_cast<uint64_t>(v);
    return true;
}

bool readAll(int fd, uint8_t* dst, size_t len, off_t off) {
    size_t done = 0;
    while (done < len) {
        ssize_t n = pread(fd, dst + done, len - done, off + static_cast<off_t>(done));
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) {
            std::memset(dst + done, 0, len - done);
            break;
        }
        done += static_cast<size_t>(n);
    }
    return true;
}

bool writeAll(int fd, const uint8_t* src, size_t len, off_t off) {
    size_t done = 0;
    while (done < len) {
        ssize_t n = pwrite(fd, src + done, len - done, off + static_cast<off_t>(done));
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        done += static_cast<size_t>(n);
    }
    return true;
}

class RmtfsServer {
  public:
    bool init() {
        for (int attempt = 0; attempt < 50; ++attempt) {
            if (readSysfsU64("/sys/class/rmtfs/qcom_rmtfs_mem1/phys_addr", &mRmemPhys) &&
                readSysfsU64("/sys/class/rmtfs/qcom_rmtfs_mem1/size", &mRmemSize)) {
                mRmemFd = open("/dev/qcom_rmtfs_mem1", O_RDWR | O_CLOEXEC);
                if (mRmemFd >= 0) break;
            }
            usleep(100000);
        }
        if (mRmemFd < 0 || mRmemSize == 0) {
            ALOGE("Failed to open /dev/qcom_rmtfs_mem1: %s (phys=0x%" PRIx64 " size=0x%" PRIx64 ")",
                  std::strerror(errno), mRmemPhys, mRmemSize);
            return false;
        }

        void* ptr = mmap(nullptr, static_cast<size_t>(mRmemSize), PROT_READ | PROT_WRITE,
                         MAP_SHARED, mRmemFd, 0);
        if (ptr == MAP_FAILED) {
            ALOGE("mmap /dev/qcom_rmtfs_mem1 failed: %s", std::strerror(errno));
            return false;
        }
        mRmemBase = static_cast<uint8_t*>(ptr);
        ALOGI("Mapped qcom_rmtfs_mem1 phys=0x%" PRIx64 " size=0x%" PRIx64, mRmemPhys, mRmemSize);

        mSock = socket(AF_QIPCRTR, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        if (mSock < 0) {
            ALOGE("socket(AF_QIPCRTR) failed: %s", std::strerror(errno));
            return false;
        }

        sockaddr_qrtr sq{};
        socklen_t slen = sizeof(sq);
        if (getsockname(mSock, reinterpret_cast<sockaddr*>(&sq), &slen) < 0) {
            ALOGE("getsockname(AF_QIPCRTR) failed: %s", std::strerror(errno));
            return false;
        }
        if (sq.sq_port == 0) {
            if (bind(mSock, reinterpret_cast<sockaddr*>(&sq), sizeof(sq)) < 0) {
                ALOGE("bind(AF_QIPCRTR) failed: %s", std::strerror(errno));
                return false;
            }
            slen = sizeof(sq);
            if (getsockname(mSock, reinterpret_cast<sockaddr*>(&sq), &slen) < 0) {
                ALOGE("getsockname(AF_QIPCRTR) after bind failed: %s", std::strerror(errno));
                return false;
            }
        }
        mLocalSq = sq;

        qrtr_ctrl_pkt pkt{};
        pkt.cmd = QRTR_TYPE_NEW_SERVER;
        pkt.server.service = kRmtfsQmiService;
        pkt.server.instance = (kRmtfsQmiInstance << 8) | kRmtfsQmiVersion;
        pkt.server.node = mLocalSq.sq_node;
        pkt.server.port = mLocalSq.sq_port;

        sockaddr_qrtr ctrl{};
        ctrl.sq_family = AF_QIPCRTR;
        ctrl.sq_node = mLocalSq.sq_node;
        ctrl.sq_port = QRTR_PORT_CTRL;

        if (sendto(mSock, &pkt, sizeof(pkt), 0, reinterpret_cast<sockaddr*>(&ctrl), sizeof(ctrl)) !=
            static_cast<ssize_t>(sizeof(pkt))) {
            ALOGE("Failed to publish RMTFS service: %s", std::strerror(errno));
            return false;
        }

        ALOGI("Published QMI RMTFS service=%u ver=%u inst=%u on qrtr %u:%u", kRmtfsQmiService,
              kRmtfsQmiVersion, kRmtfsQmiInstance, mLocalSq.sq_node, mLocalSq.sq_port);
        return true;
    }

    void run() {
        std::vector<uint8_t> buf(4096);
        for (;;) {
            sockaddr_qrtr from{};
            socklen_t fromLen = sizeof(from);
            ssize_t n = recvfrom(mSock, buf.data(), buf.size(), 0,
                                 reinterpret_cast<sockaddr*>(&from), &fromLen);
            if (n < 0) {
                if (errno == EINTR) continue;
                ALOGE("recvfrom failed: %s", std::strerror(errno));
                usleep(50000);
                continue;
            }
            if (from.sq_port == QRTR_PORT_CTRL) {
                if (static_cast<size_t>(n) >= sizeof(uint32_t)) {
                    uint32_t cmd = 0;
                    std::memcpy(&cmd, buf.data(), sizeof(cmd));
                    ALOGI("QRTR ctrl cmd=%u from %u:%u", cmd, from.sq_node, from.sq_port);
                }
                continue;
            }
            handlePacket(from, buf.data(), static_cast<size_t>(n));
        }
    }

  private:
    void sendResponse(const sockaddr_qrtr& to, uint16_t txnId, uint16_t msgId,
                      const std::vector<uint8_t>& tlvs) {
        std::vector<uint8_t> pkt(sizeof(QmiHeader) + tlvs.size());
        QmiHeader hdr{};
        hdr.type = kQmiTypeResponse;
        hdr.txnId = txnId;
        hdr.msgId = msgId;
        hdr.msgLen = static_cast<uint16_t>(tlvs.size());
        std::memcpy(pkt.data(), &hdr, sizeof(hdr));
        if (!tlvs.empty()) {
            std::memcpy(pkt.data() + sizeof(hdr), tlvs.data(), tlvs.size());
        }
        if (sendto(mSock, pkt.data(), pkt.size(), 0, reinterpret_cast<const sockaddr*>(&to),
                   sizeof(to)) < 0) {
            ALOGE("sendto(%u:%u) msgId=0x%04x failed: %s", to.sq_node, to.sq_port, msgId,
                  std::strerror(errno));
        }
    }

    void handlePacket(const sockaddr_qrtr& from, const uint8_t* data, size_t len) {
        if (len < sizeof(QmiHeader)) return;
        QmiHeader hdr{};
        std::memcpy(&hdr, data, sizeof(hdr));
        if (hdr.type != kQmiTypeRequest) return;
        if (sizeof(QmiHeader) + hdr.msgLen > len) return;

        const uint8_t* payload = data + sizeof(QmiHeader);
        const size_t payloadLen = hdr.msgLen;

        switch (hdr.msgId) {
            case kQmiRmtfsOpen:
                handleOpen(from, hdr.txnId, payload, payloadLen);
                break;
            case kQmiRmtfsClose:
                handleClose(from, hdr.txnId, payload, payloadLen);
                break;
            case kQmiRmtfsRwIovec:
                handleRwIovec(from, hdr.txnId, payload, payloadLen);
                break;
            case kQmiRmtfsAllocBuff:
                handleAllocBuff(from, hdr.txnId, payload, payloadLen);
                break;
            case kQmiRmtfsGetDevError:
                handleGetDevError(from, hdr.txnId, payload, payloadLen);
                break;
            default: {
                ALOGW("Unknown RMTFS msgId=0x%04x from %u:%u", hdr.msgId, from.sq_node,
                      from.sq_port);
                std::vector<uint8_t> tlvs;
                appendTlv(tlvs, 0x02, QmiResultTlv{kQmiResultFailure, kQmiErrMalformedMsg});
                sendResponse(from, hdr.txnId, hdr.msgId, tlvs);
                break;
            }
        }
    }

    void handleOpen(const sockaddr_qrtr& from, uint16_t txnId, const uint8_t* p, size_t len) {
        std::string path;
        size_t off = 0;
        while (off + sizeof(QmiTlvHeader) <= len) {
            QmiTlvHeader th{};
            std::memcpy(&th, p + off, sizeof(th));
            off += sizeof(th);
            if (off + th.len > len) break;
            if (th.type == 0x01) {
                path.assign(reinterpret_cast<const char*>(p + off), th.len);
                while (!path.empty() && path.back() == '\0') path.pop_back();
            }
            off += th.len;
        }

        std::vector<uint8_t> tlvs;
        const PartitionMap* matched = nullptr;
        for (const auto& entry : kPartitions) {
            if (path == entry.rmtPath) {
                matched = &entry;
                break;
            }
        }
        if (!matched) {
            ALOGW("OPEN unknown path='%s'", path.c_str());
            appendTlv(tlvs, 0x02, QmiResultTlv{kQmiResultFailure, kQmiErrInternal});
            sendResponse(from, txnId, kQmiRmtfsOpen, tlvs);
            return;
        }

        int flags = (matched->readOnly ? O_RDONLY : O_RDWR) | O_CLOEXEC;
        int fd = open(matched->devPath, flags);
        if (fd < 0 && !matched->readOnly) {
            fd = open(matched->devPath, O_RDONLY | O_CLOEXEC);
        }
        if (fd < 0) {
            ALOGE("OPEN path='%s' -> '%s' failed: %s", path.c_str(), matched->devPath,
                  std::strerror(errno));
            appendTlv(tlvs, 0x02, QmiResultTlv{kQmiResultFailure, kQmiErrInternal});
            sendResponse(from, txnId, kQmiRmtfsOpen, tlvs);
            return;
        }

        uint32_t callerId = mNextCallerId++;
        mHandles[callerId] = OpenHandle{fd, matched->readOnly, path, matched->devPath};
        ALOGI("OPEN path='%s' -> '%s' (ro=%d) => caller_id=%u", path.c_str(), matched->devPath,
              matched->readOnly ? 1 : 0, callerId);

        appendTlv(tlvs, 0x02, QmiResultTlv{kQmiResultSuccess, kQmiErrNone});
        appendTlv(tlvs, 0x10, callerId);
        sendResponse(from, txnId, kQmiRmtfsOpen, tlvs);
    }

    void handleClose(const sockaddr_qrtr& from, uint16_t txnId, const uint8_t* p, size_t len) {
        uint32_t callerId = 0;
        bool hasId = false;
        size_t off = 0;
        while (off + sizeof(QmiTlvHeader) <= len) {
            QmiTlvHeader th{};
            std::memcpy(&th, p + off, sizeof(th));
            off += sizeof(th);
            if (off + th.len > len) break;
            if (th.type == 0x01 && th.len == sizeof(uint32_t)) {
                std::memcpy(&callerId, p + off, sizeof(callerId));
                hasId = true;
            }
            off += th.len;
        }

        std::vector<uint8_t> tlvs;
        auto it = hasId ? mHandles.find(callerId) : mHandles.end();
        if (it == mHandles.end()) {
            appendTlv(tlvs, 0x02, QmiResultTlv{kQmiResultFailure, kQmiErrInternal});
        } else {
            ALOGI("CLOSE caller_id=%u (%s)", callerId, it->second.rmtPath.c_str());
            close(it->second.fd);
            mHandles.erase(it);
            appendTlv(tlvs, 0x02, QmiResultTlv{kQmiResultSuccess, kQmiErrNone});
        }
        sendResponse(from, txnId, kQmiRmtfsClose, tlvs);
    }

    void handleAllocBuff(const sockaddr_qrtr& from, uint16_t txnId, const uint8_t* p, size_t len) {
        uint32_t callerId = 0;
        uint32_t buffSize = 0;
        size_t off = 0;
        while (off + sizeof(QmiTlvHeader) <= len) {
            QmiTlvHeader th{};
            std::memcpy(&th, p + off, sizeof(th));
            off += sizeof(th);
            if (off + th.len > len) break;
            if (th.type == 0x01 && th.len == sizeof(uint32_t)) {
                std::memcpy(&callerId, p + off, sizeof(callerId));
            } else if (th.type == 0x02 && th.len == sizeof(uint32_t)) {
                std::memcpy(&buffSize, p + off, sizeof(buffSize));
            }
            off += th.len;
        }

        std::vector<uint8_t> tlvs;
        if (buffSize == 0 || buffSize > mRmemSize) {
            ALOGE("ALLOC_BUFF caller_id=%u size=0x%x exceeds rmem 0x%" PRIx64, callerId, buffSize,
                  mRmemSize);
            appendTlv(tlvs, 0x02, QmiResultTlv{kQmiResultFailure, kQmiErrInternal});
        } else {
            ALOGI("ALLOC_BUFF caller_id=%u size=0x%x => phys=0x%" PRIx64, callerId, buffSize,
                  mRmemPhys);
            appendTlv(tlvs, 0x02, QmiResultTlv{kQmiResultSuccess, kQmiErrNone});
            appendTlv(tlvs, 0x10, mRmemPhys);
        }
        sendResponse(from, txnId, kQmiRmtfsAllocBuff, tlvs);
    }

    void handleRwIovec(const sockaddr_qrtr& from, uint16_t txnId, const uint8_t* p, size_t len) {
        uint32_t callerId = 0;
        uint8_t direction = 0;
        uint8_t forceSync = 0;
        std::vector<RmtfsIovecEntry> entries;

        size_t off = 0;
        while (off + sizeof(QmiTlvHeader) <= len) {
            QmiTlvHeader th{};
            std::memcpy(&th, p + off, sizeof(th));
            off += sizeof(th);
            if (off + th.len > len) break;
            if (th.type == 0x01 && th.len == sizeof(uint32_t)) {
                std::memcpy(&callerId, p + off, sizeof(callerId));
            } else if (th.type == 0x02 && th.len == sizeof(uint8_t)) {
                direction = p[off];
            } else if (th.type == 0x03 && th.len >= 1) {
                uint8_t count = p[off];
                if (1 + static_cast<size_t>(count) * sizeof(RmtfsIovecEntry) <= th.len) {
                    entries.resize(count);
                    std::memcpy(entries.data(), p + off + 1, count * sizeof(RmtfsIovecEntry));
                }
            } else if (th.type == 0x04 && th.len == sizeof(uint8_t)) {
                forceSync = p[off];
            }
            off += th.len;
        }

        std::vector<uint8_t> tlvs;
        auto it = mHandles.find(callerId);
        if (it == mHandles.end()) {
            ALOGE("RW_IOVEC unknown caller_id=%u", callerId);
            appendTlv(tlvs, 0x02, QmiResultTlv{kQmiResultFailure, kQmiErrInternal});
            sendResponse(from, txnId, kQmiRmtfsRwIovec, tlvs);
            return;
        }

        const bool isWrite = (direction != 0);
        bool ok = true;
        for (const auto& e : entries) {
            uint64_t physOff = e.physOffset;
            if (physOff >= mRmemPhys && physOff < mRmemPhys + mRmemSize) {
                physOff -= mRmemPhys;
            }
            const uint64_t byteLen = static_cast<uint64_t>(e.numSector) * kSectorSize;
            const uint64_t devOff = static_cast<uint64_t>(e.sectorAddr) * kSectorSize;
            if (physOff + byteLen > mRmemSize) {
                ALOGE("RW_IOVEC out-of-bounds physOff=0x%" PRIx64 " len=0x%" PRIx64
                      " rmem=0x%" PRIx64,
                      physOff, byteLen, mRmemSize);
                ok = false;
                break;
            }

            if (isWrite) {
                if (it->second.readOnly) {
                    ALOGD("RW_IOVEC ignoring write to read-only %s (%u sectors)",
                          it->second.rmtPath.c_str(), e.numSector);
                    continue;
                }
                if (!writeAll(it->second.fd, mRmemBase + physOff, static_cast<size_t>(byteLen),
                              static_cast<off_t>(devOff))) {
                    ALOGE("RW_IOVEC write failed on %s: %s", it->second.rmtPath.c_str(),
                          std::strerror(errno));
                    ok = false;
                    break;
                }
            } else {
                if (!readAll(it->second.fd, mRmemBase + physOff, static_cast<size_t>(byteLen),
                             static_cast<off_t>(devOff))) {
                    ALOGE("RW_IOVEC read failed on %s: %s", it->second.rmtPath.c_str(),
                          std::strerror(errno));
                    ok = false;
                    break;
                }
                __sync_synchronize();
            }
        }

        if (ok && isWrite && forceSync && !it->second.readOnly) {
            fsync(it->second.fd);
        }

        ALOGI("RW_IOVEC caller_id=%u (%s) dir=%s count=%zu force_sync=%u => %s", callerId,
              it->second.rmtPath.c_str(), isWrite ? "W" : "R", entries.size(), forceSync,
              ok ? "OK" : "FAIL");

        appendTlv(tlvs, 0x02,
                  QmiResultTlv{ok ? kQmiResultSuccess : kQmiResultFailure,
                               ok ? kQmiErrNone : kQmiErrInternal});
        sendResponse(from, txnId, kQmiRmtfsRwIovec, tlvs);
    }

    void handleGetDevError(const sockaddr_qrtr& from, uint16_t txnId, const uint8_t* p,
                           size_t len) {
        uint32_t callerId = 0;
        size_t off = 0;
        while (off + sizeof(QmiTlvHeader) <= len) {
            QmiTlvHeader th{};
            std::memcpy(&th, p + off, sizeof(th));
            off += sizeof(th);
            if (off + th.len > len) break;
            if (th.type == 0x01 && th.len == sizeof(uint32_t)) {
                std::memcpy(&callerId, p + off, sizeof(callerId));
            }
            off += th.len;
        }

        std::vector<uint8_t> tlvs;
        if (mHandles.find(callerId) == mHandles.end()) {
            appendTlv(tlvs, 0x02, QmiResultTlv{kQmiResultFailure, kQmiErrInternal});
        } else {
            appendTlv(tlvs, 0x02, QmiResultTlv{kQmiResultSuccess, kQmiErrNone});
            uint8_t status = 0;
            appendTlv(tlvs, 0x10, status);
        }
        sendResponse(from, txnId, kQmiRmtfsGetDevError, tlvs);
    }

    int mRmemFd = -1;
    uint8_t* mRmemBase = nullptr;
    uint64_t mRmemPhys = 0;
    uint64_t mRmemSize = 0;

    int mSock = -1;
    sockaddr_qrtr mLocalSq{};
    uint32_t mNextCallerId = 1;
    std::unordered_map<uint32_t, OpenHandle> mHandles;
};

}  // namespace

int main() {
    RmtfsServer server;
    if (!server.init()) {
        return 1;
    }
    server.run();
    return 0;
}
