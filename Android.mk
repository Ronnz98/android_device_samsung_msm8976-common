#
# Copyright (C) 2016 The CyanogenMod Project
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#

# This contains the module build definitions for the hardware-specific
# components for this device.
#
# As much as possible, those components should be built unconditionally,
# with device-specific names to avoid collisions, to avoid device-specific
# bitrot and build breakages. Building a component unconditionally does
# *not* include it on all devices, so it is safe even with hardware-specific
# components.

LOCAL_PATH := $(call my-dir)

ifneq ($(filter gts210velte gts210vewifi gts28velte gts28vewifi,$(TARGET_DEVICE)),)

include $(call first-makefiles-under,$(LOCAL_PATH))

include $(CLEAR_VARS)

RFS_MSM_ADSP_SYMLINKS := \
    $(TARGET_OUT)/rfs/msm/adsp/ramdumps \
    $(TARGET_OUT)/rfs/msm/adsp/readwrite \
    $(TARGET_OUT)/rfs/msm/adsp/shared \
    $(TARGET_OUT)/rfs/msm/adsp/hlos \
    $(TARGET_OUT)/rfs/msm/adsp/readonly/firmware

$(TARGET_OUT)/rfs/msm/adsp/ramdumps:
	@mkdir -p $(dir $@)
	$(hide) ln -sf /data/tombstones/lpass $@

$(TARGET_OUT)/rfs/msm/adsp/readwrite:
	@mkdir -p $(dir $@)
	$(hide) ln -sf /persist/rfs/msm/adsp $@

$(TARGET_OUT)/rfs/msm/adsp/shared:
	@mkdir -p $(dir $@)
	$(hide) ln -sf /persist/rfs/shared $@

$(TARGET_OUT)/rfs/msm/adsp/hlos:
	@mkdir -p $(dir $@)
	$(hide) ln -sf /persist/hlos_rfs/shared $@

$(TARGET_OUT)/rfs/msm/adsp/readonly/firmware:
	@mkdir -p $(dir $@)
	$(hide) ln -sf /firmware $@

RFS_MSM_MPSS_SYMLINKS := \
    $(TARGET_OUT)/rfs/msm/mpss/ramdumps \
    $(TARGET_OUT)/rfs/msm/mpss/readwrite \
    $(TARGET_OUT)/rfs/msm/mpss/shared \
    $(TARGET_OUT)/rfs/msm/mpss/hlos \
    $(TARGET_OUT)/rfs/msm/mpss/readonly/firmware

$(TARGET_OUT)/rfs/msm/mpss/ramdumps:
	@mkdir -p $(dir $@)
	$(hide) ln -sf /data/tombstones/modem $@

$(TARGET_OUT)/rfs/msm/mpss/readwrite:
	@mkdir -p $(dir $@)
	$(hide) ln -sf /persist/rfs/msm/mpss $@

$(TARGET_OUT)/rfs/msm/mpss/shared:
	@mkdir -p $(dir $@)
	$(hide) ln -sf /persist/rfs/shared $@

$(TARGET_OUT)/rfs/msm/mpss/hlos:
	@mkdir -p $(dir $@)
	$(hide) ln -sf /persist/hlos_rfs/shared $@

$(TARGET_OUT)/rfs/msm/mpss/readonly/firmware:
	@mkdir -p $(dir $@)
	$(hide) ln -sf /firmware $@

ALL_DEFAULT_INSTALLED_MODULES += $(RFS_MSM_ADSP_SYMLINKS) $(RFS_MSM_MPSS_SYMLINKS)

endif
