# SPDX-License-Identifier: GPL-2.0-only
include $(TOPDIR)/rules.mk
PKG_NAME:=ax6-guard
PKG_VERSION:=1.0
PKG_RELEASE:=1
PKG_LICENSE:=GPL-2.0-only

include $(INCLUDE_DIR)/package.mk

define Package/ax6-guard
  SECTION:=utils
  CATEGORY:=Utilities
  TITLE:=AX6 local metadata guard
  DEPENDS:=@aarch64 @KERNEL_SECCOMP @KERNEL_SECCOMP_FILTER
endef

define Build/Prepare
	$(INSTALL_DIR) $(PKG_BUILD_DIR)
	$(CP) ./src/guard.c $(PKG_BUILD_DIR)/
endef

define Build/Compile
	$(TARGET_CC) $(TARGET_CPPFLAGS) $(TARGET_CFLAGS) -std=c11 -Wall -Wextra \
		-fstack-protector-strong -fPIE $(PKG_BUILD_DIR)/guard.c \
		$(TARGET_LDFLAGS) -pie -Wl,-z,relro,-z,now,-z,noexecstack -o $(PKG_BUILD_DIR)/ax6-guard
endef

define Package/ax6-guard/install
	$(INSTALL_DIR) $(1)/usr/sbin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/ax6-guard $(1)/usr/sbin/ax6-guard
	chmod 0700 $(1)/usr/sbin/ax6-guard
endef
$(eval $(call BuildPackage,ax6-guard))
