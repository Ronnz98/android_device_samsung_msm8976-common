ifneq (,$(filter $(TARGET_ARCH), arm arm64))

LOCAL_PATH := $(call my-dir)

include $(CLEAR_VARS)

LOCAL_SRC_FILES := \
        util/QCameraCmdThread.cpp \
        util/QCameraQueue.cpp \
        util/QCameraBufferMaps.cpp \
        util/QCameraFlash.cpp \
        QCamera2Hal.cpp \
        QCamera2Factory.cpp \
        HAL3/QCamera3HWI.cpp \
        HAL3/QCamera3Mem.cpp \
        HAL3/QCamera3Stream.cpp \
        HAL3/QCamera3Channel.cpp \
        HAL3/QCamera3VendorTags.cpp \
        HAL3/QCamera3PostProc.cpp \
        HAL3/QCamera3CropRegionMapper.cpp

LOCAL_CFLAGS := -Wall -Wextra -Wno-error -Wformat
LOCAL_CFLAGS += -DHAS_MULTIMEDIA_HINTS -DDEFAULT_DENOISE_MODE_ON -DHAL3
LOCAL_CFLAGS += -DLEGACY_CAPABILITY -DUSE_ION -DVENUS_PRESENT

LOCAL_C_INCLUDES := \
        $(LOCAL_PATH) \
        $(LOCAL_PATH)/stack/common \
        $(LOCAL_PATH)/stack/mm-camera-interface/inc \
        $(LOCAL_PATH)/stack/mm-jpeg-interface/inc \
        $(LOCAL_PATH)/../mm-image-codec/qexif \
        $(LOCAL_PATH)/../mm-image-codec/qomx_core \
        $(LOCAL_PATH)/util \
        $(LOCAL_PATH)/HAL3 \
        system/media/camera/include \
        system/media/private/camera/include

LOCAL_HEADER_LIBRARIES := \
        generated_kernel_headers \
        msm8952_kernel_uapi_headers \
        display_intf_headers \
        display_headers \
        libomxcore_headers \
        libstagefrighthw_headers \
        media_plugin_headers

LOCAL_STATIC_LIBRARIES := \
        android.hardware.camera.common-helper

LOCAL_SHARED_LIBRARIES := \
        liblog \
        libhardware \
        libutils \
        libcutils \
        libdl \
        libmmcamera_interface \
        libmmjpeg_interface \
        libui \
        libcamera_metadata \
        libqdMetaData \
        libnativewindow \
        libexif \
        libgralloctypes \
        libhidlbase

LOCAL_MODULE_RELATIVE_PATH := hw
LOCAL_MODULE := camera.$(TARGET_BOARD_PLATFORM)
LOCAL_VENDOR_MODULE := true
LOCAL_MODULE_TAGS := optional

LOCAL_32_BIT_ONLY := $(BOARD_QTI_CAMERA_32BIT_ONLY)
include $(BUILD_SHARED_LIBRARY)

include $(call first-makefiles-under,$(LOCAL_PATH))

endif
