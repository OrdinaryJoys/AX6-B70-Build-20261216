# SPDX-License-Identifier: GPL-2.0-only
include $(TOPDIR)/rules.mk
PKG_NAME:=ax6-guard-net
PKG_VERSION:=0.2
PKG_RELEASE:=18
PKG_LICENSE:=GPL-2.0-only

include $(INCLUDE_DIR)/package.mk

define Package/ax6-guard-net
  SECTION:=utils
  CATEGORY:=Utilities
  TITLE:=AX6 Guard V2 local policy and lease supervisor
  DEPENDS:=@aarch64 +python3-light +python3-ctypes +python3-uuid +python3-openssl +python3-logging +ucode +ucode-mod-ubus +ucode-mod-uci +uci +curl +ip-full +kmod-nf-conntrack-netlink +nftables-json +usign +ubus +dnsmasq-full +kmod-inet-diag +libopenssl +openssl-util
  USERID:=ax6proxy=51951:ax6proxy=51951 ax6dns=51952:ax6dns=51952
endef

define Build/Prepare
	$(INSTALL_DIR) $(PKG_BUILD_DIR)
	$(CP) ./src/*.c $(PKG_BUILD_DIR)/
endef

define Build/Compile
	$(foreach prog,guard-net guard-exec, \
		$(TARGET_CC) $(TARGET_CPPFLAGS) $(TARGET_CFLAGS) -std=c11 -Wall -Wextra -Werror \
		-fstack-protector-strong -fPIE $(PKG_BUILD_DIR)/$(prog).c \
		$(TARGET_LDFLAGS) -pie -Wl,-z,relro,-z,now,-z,noexecstack -o $(PKG_BUILD_DIR)/ax6-$(prog) &&) true
endef

define Package/ax6-guard-net/install
	$(INSTALL_DIR) $(1)/usr/sbin $(1)/usr/libexec $(1)/etc/init.d $(1)/usr/lib/ax6-guard
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/ax6-guard-net $(1)/usr/sbin/
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/ax6-guard-exec $(1)/usr/libexec/
	$(INSTALL_BIN) ./files/ax6-guard-event $(1)/usr/sbin/
	$(INSTALL_BIN) ./files/ax6-guard-v2 $(1)/usr/sbin/
	$(INSTALL_BIN) ./files/ax6-guard-resolver $(1)/usr/libexec/
	$(INSTALL_BIN) ./files/service $(1)/etc/init.d/ax6-guard-v2
	$(INSTALL_BIN) ./files/resolver $(1)/etc/init.d/ax6-guard-resolver
	$(CP) ./runtime/. $(1)/usr/lib/ax6-guard/
	chmod 0700 $(1)/usr/sbin/ax6-guard-* $(1)/usr/lib/ax6-guard
endef

define Package/ax6-guard-net/postinst
#!/bin/sh
if [ -n "$${IPKG_INSTROOT}" ] && [ -f "$${IPKG_INSTROOT}/usr/lib/opkg/info/luci-app-openclash.list" ]; then
	cnt=$$(LC_ALL=C sort "$${IPKG_INSTROOT}/usr/lib/opkg/info/luci-app-openclash.list" | wc -l | tr -d ' ') || exit 1
	sha=$$(LC_ALL=C sort "$${IPKG_INSTROOT}/usr/lib/opkg/info/luci-app-openclash.list" | sha256sum | awk '{print $$1}') || exit 1
	printf '%s %s\n' "$$cnt" "$$sha" > "$${IPKG_INSTROOT}/etc/ax6-openclash-inventory.sha256" || exit 1
	chmod 0644 "$${IPKG_INSTROOT}/etc/ax6-openclash-inventory.sha256" || exit 1
fi
exit 0
endef
$(eval $(call BuildPackage,ax6-guard-net))
