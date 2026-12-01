// SPDX-License-Identifier: Apache-2.0
/*
 * Loads the per-device Bluetooth BD_ADDR from EFS (ro.bt.bdaddr_path,
 * defaulting to /efs/bluetooth/bt_addr) and applies it to Linux hci0 via
 * MGMT_OP_SET_PUBLIC_ADDRESS so mainline hci_qca / AIDL Bluetooth HAL
 * uses the device's factory Bluetooth MAC without hardcoding it in DTS.
 */

#define LOG_TAG "bt_bdaddr_loader"

#include <cutils/properties.h>
#include <log/log.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>

#define BTPROTO_HCI 1
#define HCI_CHANNEL_CONTROL 3
#define HCI_DEV_NONE 0xffff

#define MGMT_INDEX_NONE 0xffff
#define MGMT_OP_READ_INDEX_LIST 0x0003
#define MGMT_OP_READ_UNCONFIG_INDEX_LIST 0x0038
#define MGMT_OP_SET_PUBLIC_ADDRESS 0x0039

#define MGMT_EV_CMD_COMPLETE 0x0001
#define MGMT_EV_CMD_STATUS 0x0002
#define MGMT_EV_INDEX_ADDED 0x0004
#define MGMT_EV_UNCONF_INDEX_ADDED 0x0024

struct sockaddr_hci {
    sa_family_t hci_family;
    unsigned short hci_dev;
    unsigned short hci_channel;
};

struct mgmt_hdr {
    uint16_t opcode;
    uint16_t index;
    uint16_t len;
} __attribute__((packed));

struct mgmt_pkt {
    struct mgmt_hdr hdr;
    uint8_t data[1024];
} __attribute__((packed));

static bool read_bdaddr_from_efs(uint8_t bdaddr_le[6]) {
    char path[PROPERTY_VALUE_MAX] = {};
    property_get("ro.bt.bdaddr_path", path, "/efs/bluetooth/bt_addr");

    FILE* fp = fopen(path, "r");
    if (!fp) {
        ALOGE("Failed to open %s: %s", path, strerror(errno));
        return false;
    }

    char line[64] = {};
    bool ok = (fgets(line, sizeof(line), fp) != nullptr);
    fclose(fp);
    if (!ok) {
        ALOGE("Failed to read %s", path);
        return false;
    }

    unsigned int b[6] = {};
    if (sscanf(line, "%02x:%02x:%02x:%02x:%02x:%02x",
               &b[5], &b[4], &b[3], &b[2], &b[1], &b[0]) != 6) {
        ALOGE("Invalid BD_ADDR format in %s", path);
        return false;
    }

    bool all_zero = true;
    for (int i = 0; i < 6; i++) {
        bdaddr_le[i] = static_cast<uint8_t>(b[i]);
        if (bdaddr_le[i] != 0) all_zero = false;
    }
    if (all_zero) {
        ALOGE("All-zero BD_ADDR in %s", path);
        return false;
    }

    ALOGI("Loaded BD_ADDR from %s (ending in :%02X:%02X)", path, bdaddr_le[1], bdaddr_le[0]);
    return true;
}

static bool send_mgmt(int fd, uint16_t opcode, uint16_t index, const void* payload, uint16_t len) {
    struct mgmt_pkt pkt = {};
    pkt.hdr.opcode = opcode;
    pkt.hdr.index = index;
    pkt.hdr.len = len;
    if (len > 0 && payload) {
        memcpy(pkt.data, payload, len);
    }
    ssize_t total = sizeof(struct mgmt_hdr) + len;
    ssize_t ret = write(fd, &pkt, total);
    if (ret != total) {
        ALOGE("mgmt write(0x%04x) failed: %s", opcode, strerror(errno));
        return false;
    }
    return true;
}

static bool has_index_in_list(const struct mgmt_pkt& pkt, uint16_t target) {
    if (pkt.hdr.len < 5) return false;
    uint16_t count = 0;
    memcpy(&count, pkt.data + 3, sizeof(count));
    for (uint16_t i = 0; i < count && (5 + (i + 1) * 2) <= pkt.hdr.len; i++) {
        uint16_t idx = 0;
        memcpy(&idx, pkt.data + 5 + i * 2, sizeof(idx));
        if (idx == target) return true;
    }
    return false;
}

int main() {
    uint8_t bdaddr[6] = {};
    if (!read_bdaddr_from_efs(bdaddr)) {
        return 1;
    }

    int fd = socket(PF_BLUETOOTH, SOCK_RAW | SOCK_CLOEXEC, BTPROTO_HCI);
    if (fd < 0) {
        ALOGE("socket(PF_BLUETOOTH) failed: %s", strerror(errno));
        return 1;
    }

    struct sockaddr_hci addr = {};
    addr.hci_family = AF_BLUETOOTH;
    addr.hci_dev = HCI_DEV_NONE;
    addr.hci_channel = HCI_CHANNEL_CONTROL;
    if (bind(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) < 0) {
        ALOGE("bind(HCI_CHANNEL_CONTROL) failed: %s", strerror(errno));
        close(fd);
        return 1;
    }

    const uint16_t hci_index = 0;
    send_mgmt(fd, MGMT_OP_READ_UNCONFIG_INDEX_LIST, MGMT_INDEX_NONE, nullptr, 0);
    send_mgmt(fd, MGMT_OP_READ_INDEX_LIST, MGMT_INDEX_NONE, nullptr, 0);

    bool hci_ready = false;
    bool sent_set_addr = false;
    struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };

    for (int iter = 0; iter < 60; iter++) {
        int pr = poll(&pfd, 1, 500);
        if (pr <= 0) {
            if (!hci_ready && iter % 4 == 3) {
                send_mgmt(fd, MGMT_OP_READ_UNCONFIG_INDEX_LIST, MGMT_INDEX_NONE, nullptr, 0);
            }
            continue;
        }

        struct mgmt_pkt rsp = {};
        ssize_t n = read(fd, &rsp, sizeof(rsp));
        if (n < static_cast<ssize_t>(sizeof(struct mgmt_hdr))) continue;

        uint16_t ev = rsp.hdr.opcode;
        if (ev == MGMT_EV_UNCONF_INDEX_ADDED || ev == MGMT_EV_INDEX_ADDED) {
            if (rsp.hdr.index == hci_index) {
                hci_ready = true;
            }
        } else if (ev == MGMT_EV_CMD_COMPLETE && rsp.hdr.len >= 3) {
            uint16_t cmd_op = 0;
            memcpy(&cmd_op, rsp.data, sizeof(cmd_op));
            uint8_t status = rsp.data[2];
            if ((cmd_op == MGMT_OP_READ_UNCONFIG_INDEX_LIST || cmd_op == MGMT_OP_READ_INDEX_LIST) &&
                status == 0 && has_index_in_list(rsp, hci_index)) {
                hci_ready = true;
            } else if (cmd_op == MGMT_OP_SET_PUBLIC_ADDRESS) {
                ALOGI("MGMT_OP_SET_PUBLIC_ADDRESS complete: status=%u", status);
                close(fd);
                return status == 0 ? 0 : 1;
            }
        } else if (ev == MGMT_EV_CMD_STATUS && rsp.hdr.len >= 3) {
            uint16_t cmd_op = 0;
            memcpy(&cmd_op, rsp.data, sizeof(cmd_op));
            uint8_t status = rsp.data[2];
            if (cmd_op == MGMT_OP_SET_PUBLIC_ADDRESS) {
                ALOGE("MGMT_OP_SET_PUBLIC_ADDRESS status=%u", status);
                close(fd);
                return status == 0 ? 0 : 1;
            }
        }

        if (hci_ready && !sent_set_addr) {
            ALOGI("Setting public BD_ADDR on hci%u via mgmt", hci_index);
            if (!send_mgmt(fd, MGMT_OP_SET_PUBLIC_ADDRESS, hci_index, bdaddr, sizeof(bdaddr))) {
                close(fd);
                return 1;
            }
            sent_set_addr = true;
        }
    }

    ALOGE("Timed out waiting for hci%u to configure BD_ADDR", hci_index);
    close(fd);
    return 1;
}
