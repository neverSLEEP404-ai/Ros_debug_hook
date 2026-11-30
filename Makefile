ARCHS = arm64
TARGET = iphone:clang:latest:14.0
include $(THEOS)/makefiles/common.mk

TWEAK_NAME = Redirector DebugHook
Redirector_FILES = Redirector.m fishhook.c
Redirector_CFLAGS = -fobjc-arc
Redirector_LDFLAGS = -framework Foundation
DebugHook_FILES = debug_hook.m fishhook.c
DebugHook_CFLAGS = -fobjc-arc
DebugHook_LDFLAGS = -framework Foundation -lcommonCrypto

include $(THEOS_MAKE_PATH)/tweak.mk
