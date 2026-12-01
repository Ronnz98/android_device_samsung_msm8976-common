#
# Copyright (C) 2026 The LineageOS Project
#
# SPDX-License-Identifier: Apache-2.0
#
# Custom QCDT v2 + SEANDROIDENFORCE boot/recovery image rules for
# Samsung MSM8976 ABOOT (SM-T813 / gts210vewifi).
#

MKQCDTBOOTIMG := device/samsung/msm8976-common/tools/mkqcdtbootimg.py
QCDT_KERNEL_OUT := $(TARGET_OUT_INTERMEDIATES)/KERNEL_OBJ
QCDT_DTB_FILE := $(QCDT_KERNEL_OUT)/arch/$(TARGET_ARCH)/boot/dts/$(TARGET_KERNEL_DTB)
QCDT_IMAGE_UNCOMPRESSED := $(QCDT_KERNEL_OUT)/arch/$(TARGET_ARCH)/boot/Image
QCDT_BOARD_NAME := FPRPG21W000KU
QCDT_MAX_UNCOMPRESSED_IMAGE := 31424512

$(INSTALLED_BOOTIMAGE_TARGET): $(INSTALLED_KERNEL_TARGET) $(INSTALLED_RAMDISK_TARGET) $(MKQCDTBOOTIMG)
	$(call pretty,"Target QCDT boot image: $@")
	$(hide) img_size=$$(stat -c %s "$(QCDT_IMAGE_UNCOMPRESSED)"); \
	if [ "$$img_size" -ge "$(QCDT_MAX_UNCOMPRESSED_IMAGE)" ]; then \
	    echo "ERROR: Uncompressed Image ($$img_size bytes) exceeds Samsung ABOOT ceiling ($(QCDT_MAX_UNCOMPRESSED_IMAGE) bytes)!" >&2; \
	    exit 1; \
	fi
	$(hide) python3 $(MKQCDTBOOTIMG) \
	    --kernel $(INSTALLED_KERNEL_TARGET) \
	    --ramdisk $(INSTALLED_RAMDISK_TARGET) \
	    --dtb $(QCDT_DTB_FILE) \
	    --board "$(QCDT_BOARD_NAME)" \
	    --cmdline "$(strip $(BOARD_KERNEL_CMDLINE))" \
	    --dt-out $(PRODUCT_OUT)/dt.img \
	    --output $@
	$(call assert-max-image-size,$@,$(BOARD_BOOTIMAGE_PARTITION_SIZE))

UNMOUNTED_NOTICE_VENDOR_DEPS += $(INSTALLED_BOOTIMAGE_TARGET)

ifneq ($(INSTALLED_RECOVERYIMAGE_TARGET),)
$(INSTALLED_RECOVERYIMAGE_TARGET): $(recoveryimage-deps) $(MKQCDTBOOTIMG)
	$(call pretty,"Target QCDT recovery image: $@")
	$(hide) python3 $(MKQCDTBOOTIMG) \
	    --kernel $(recovery_kernel) \
	    --ramdisk $(recovery_ramdisk) \
	    --dtb $(QCDT_DTB_FILE) \
	    --board "$(QCDT_BOARD_NAME)" \
	    --cmdline "$(strip $(BOARD_KERNEL_CMDLINE))" \
	    --output $@
	$(call assert-max-image-size,$@,$(BOARD_RECOVERYIMAGE_PARTITION_SIZE))
endif
