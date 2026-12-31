module("luci.controller.openclash", package.seeall)

function index()
	if not nixio.fs.access("/etc/config/openclash") then
		return
	end

	local page

	page = entry({"admin", "services", "openclash"}, alias("admin", "services", "openclash", "client"), _("OpenClash"), 50)
	page.dependent = true
	page.acl_depends = { "luci-app-openclash" }
	entry({"admin", "services", "openclash", "client"},form("openclash/client"),_("Overviews"), 20).leaf = true
	entry({"admin", "services", "openclash", "conn_status"},call("action_conn_status")).leaf=true
	entry({"admin", "services", "openclash", "status"},call("action_status")).leaf=true
	entry({"admin", "services", "openclash", "translate_js"},call("action_translate_js")).leaf=true
	entry({"admin", "services", "openclash", "startlog"},call("action_start")).leaf=true
	entry({"admin", "services", "openclash", "refresh_log"},call("action_refresh_log"))
	entry({"admin", "services", "openclash", "del_log"},call("action_del_log"))
	entry({"admin", "services", "openclash", "del_start_log"},call("action_del_start_log"))
	entry({"admin", "services", "openclash", "close_all_connection"},call("action_close_all_connection"))
	entry({"admin", "services", "openclash", "reload_firewall"},call("action_reload_firewall"))
	entry({"admin", "services", "openclash", "save_corever_branch"},call("action_save_corever_branch"))
	entry({"admin", "services", "openclash", "update"},call("action_update"))
	entry({"admin", "services", "openclash", "last_version"},call("action_last_version"))
	entry({"admin", "services", "openclash", "opupdate"},post("action_opupdate"))
	entry({"admin", "services", "openclash", "coreupdate"},call("action_coreupdate"))
	entry({"admin", "services", "openclash", "flush_dns_cache"}, call("action_flush_dns_cache"))
	entry({"admin", "services", "openclash", "flush_smart_cache"}, call("action_flush_smart_cache"))
	entry({"admin", "services", "openclash", "update_config"}, post("action_update_config"))
	entry({"admin", "services", "openclash", "download_rule"}, call("action_download_rule"))
	entry({"admin", "services", "openclash", "restore"}, call("action_restore_config"))
	entry({"admin", "services", "openclash", "backup"}, call("action_backup"))
	entry({"admin", "services", "openclash", "backup_ex_core"}, call("action_backup_ex_core"))
	entry({"admin", "services", "openclash", "backup_only_core"}, call("action_backup_only_core"))
	entry({"admin", "services", "openclash", "backup_only_config"}, call("action_backup_only_config"))
	entry({"admin", "services", "openclash", "backup_only_rule"}, call("action_backup_only_rule"))
	entry({"admin", "services", "openclash", "backup_only_proxy"}, call("action_backup_only_proxy"))
	entry({"admin", "services", "openclash", "remove_all_core"}, call("action_remove_all_core"))
	entry({"admin", "services", "openclash", "one_key_update"}, post("action_one_key_update"))
	entry({"admin", "services", "openclash", "ax6_plugin_status"}, call("action_ax6_plugin_status"))
	entry({"admin", "services", "openclash", "one_key_update_check"}, call("action_one_key_update_check"))
	entry({"admin", "services", "openclash", "switch_mode"}, call("action_switch_mode"))
	entry({"admin", "services", "openclash", "op_mode"}, call("action_op_mode"))
	entry({"admin", "services", "openclash", "sub_info_get"}, call("sub_info_get"))
	entry({"admin", "services", "openclash", "config_name"}, call("action_config_name"))
	entry({"admin", "services", "openclash", "switch_config"}, post("action_switch_config"))
	entry({"admin", "services", "openclash", "toolbar_show"}, call("action_toolbar_show"))
	entry({"admin", "services", "openclash", "toolbar_show_sys"}, call("action_toolbar_show_sys"))
	entry({"admin", "services", "openclash", "diag_connection"}, call("action_diag_connection"))
	entry({"admin", "services", "openclash", "diag_dns"}, call("action_diag_dns"))
	entry({"admin", "services", "openclash", "gen_debug_logs"}, call("action_gen_debug_logs"))
	entry({"admin", "services", "openclash", "get_debug_logs"}, call("action_get_debug_logs"))
	entry({"admin", "services", "openclash", "log_level"}, call("action_log_level"))
	entry({"admin", "services", "openclash", "switch_log"}, call("action_switch_log"))
	entry({"admin", "services", "openclash", "rule_mode"}, call("action_rule_mode"))
	entry({"admin", "services", "openclash", "switch_rule_mode"}, call("action_switch_rule_mode"))
	entry({"admin", "services", "openclash", "switch_run_mode"}, call("action_switch_run_mode"))
	entry({"admin", "services", "openclash", "dashboard_type"}, call("action_dashboard_type"))
	entry({"admin", "services", "openclash", "switch_dashboard"}, post("action_switch_dashboard"))
	entry({"admin", "services", "openclash", "delete_dashboard"}, post("action_delete_dashboard"))
	entry({"admin", "services", "openclash", "default_dashboard"}, call("action_default_dashboard"))
	entry({"admin", "services", "openclash", "get_run_mode"}, call("action_get_run_mode"))
	entry({"admin", "services", "openclash", "create_file"}, post("create_file"))
	entry({"admin", "services", "openclash", "rename_file"}, post("rename_file"))
	entry({"admin", "services", "openclash", "manual_stream_unlock_test"}, call("manual_stream_unlock_test"))
	entry({"admin", "services", "openclash", "all_proxies_stream_test"}, call("all_proxies_stream_test"))
	entry({"admin", "services", "openclash", "set_subinfo_url"}, post("set_subinfo_url"))
	entry({"admin", "services", "openclash", "check_core"}, call("action_check_core"))
	entry({"admin", "services", "openclash", "core_download"}, call("core_download"))
	entry({"admin", "services", "openclash", "announcement"}, call("action_announcement"))
	entry({"admin", "services", "openclash", "settings"},cbi("openclash/settings"),_("Plugin Settings"), 30).leaf = true
	entry({"admin", "services", "openclash", "config-overwrite"},cbi("openclash/config-overwrite"),_("Overwrite Settings"), 40).leaf = true
	entry({"admin", "services", "openclash", "config-subscribe"},cbi("openclash/config-subscribe"),_("Config Subscribe"), 60).leaf = true
	entry({"admin", "services", "openclash", "servers"},cbi("openclash/servers"),nil).leaf = true
	entry({"admin", "services", "openclash", "other-rules-edit"},cbi("openclash/other-rules-edit"), nil).leaf = true
	entry({"admin", "services", "openclash", "custom-dns-edit"},cbi("openclash/custom-dns-edit"), nil).leaf = true
	entry({"admin", "services", "openclash", "other-file-edit"},cbi("openclash/other-file-edit"), nil).leaf = true
	entry({"admin", "services", "openclash", "proxy-providers-file-manage"},form("openclash/proxy-providers-file-manage"), nil).leaf = true
	entry({"admin", "services", "openclash", "rule-providers-file-manage"},form("openclash/rule-providers-file-manage"), nil).leaf = true
	entry({"admin", "services", "openclash", "config-subscribe-edit"},cbi("openclash/config-subscribe-edit"), nil).leaf = true
	entry({"admin", "services", "openclash", "proxies-config"},cbi("openclash/proxies-config"), nil).leaf = true
	entry({"admin", "services", "openclash", "proxy-groups-config"},cbi("openclash/proxy-groups-config"), nil).leaf = true
	entry({"admin", "services", "openclash", "proxy-providers-config"},cbi("openclash/proxy-providers-config"), nil).leaf = true
	entry({"admin", "services", "openclash", "config"},form("openclash/config"),_("Config Manage"), 80).leaf = true
	entry({"admin", "services", "openclash", "log"},cbi("openclash/log"),_("Server Logs"), 90).leaf = true
	entry({"admin", "services", "openclash", "myip_check"}, call("action_myip_check"))
	entry({"admin", "services", "openclash", "website_check"}, call("action_website_check"))
	entry({"admin", "services", "openclash", "unlock_check"}, call("action_unlock_check"))
	entry({"admin", "services", "openclash", "unlock_services"}, call("action_unlock_services"))
	entry({"admin", "services", "openclash", "version_history"}, call("action_version_history"))
	entry({"admin", "services", "openclash", "addr_info"}, call("action_cdn_info"))
	entry({"admin", "services", "openclash", "save_github_address_mod"}, call("action_save_github_address_mod"))
	entry({"admin", "services", "openclash", "save_custom_addr"}, call("action_save_custom_addr"))
	entry({"admin", "services", "openclash", "proxy_info"}, call("action_proxy_info"))
	entry({"admin", "services", "openclash", "oc_settings"}, call("action_oc_settings"))
	entry({"admin", "services", "openclash", "switch_oc_setting"}, call("action_switch_oc_setting"))
	entry({"admin", "services", "openclash", "generate_pac"}, call("action_generate_pac"))
	entry({"admin", "services", "openclash", "action"}, post("action_oc_action"))
	entry({"admin", "services", "openclash", "config_file_list"}, call("action_config_file_list"))
	entry({"admin", "services", "openclash", "config_file_read"}, call("action_config_file_read"))
	entry({"admin", "services", "openclash", "config_file_save"}, call("action_config_file_save"))
	entry({"admin", "services", "openclash", "upload_config"}, call("action_upload_config"))
	entry({"admin", "services", "openclash", "restore_backup"}, call("action_restore_backup"))
	entry({"admin", "services", "openclash", "add_subscription"}, post("action_add_subscription"))
	entry({"admin", "services", "openclash", "config_stats"}, call("action_config_stats"))
	entry({"admin", "services", "openclash", "runtime_stats"}, call("action_runtime_stats"))
	entry({"admin", "services", "openclash", "template_preview"}, call("action_template_preview"))
	entry({"admin", "services", "openclash", "subconverter_version"}, call("action_subconverter_version"))
	entry({"admin", "services", "openclash", "generate_age_key"}, call("action_generate_age_key"))
	entry({"admin", "services", "openclash", "cal_age_public_key"}, call("action_cal_age_public_key"))
	entry({"admin", "services", "openclash", "add_age_config"}, call("action_add_age_config"))
	entry({"admin", "services", "openclash", "upload_overwrite"}, call("action_upload_overwrite"))
	entry({"admin", "services", "openclash", "overwrite_subscribe_info"}, call("action_overwrite_subscribe_info"))
	entry({"admin", "services", "openclash", "overwrite_file_list"}, call("action_overwrite_file_list"))
	entry({"admin", "services", "openclash", "delete_overwrite_file"}, call("delete_overwrite_file"))
	entry({"admin", "services", "openclash", "get_subscribe_data"}, call("action_get_subscribe_data"))
	entry({"admin", "services", "openclash", "get_subscribe_info_data"}, call("action_get_subscribe_info_data"))
	entry({"admin", "services", "openclash", "oix_info"}, call("oix_info"))
	entry({"admin", "services", "openclash", "oix_checkin"}, call("oix_checkin"))
	entry({"admin", "services", "openclash", "oix_logout"}, call("oix_logout"))
	entry({"admin", "services", "openclash", "oix_login"}, call("oix_login"))
	entry({"admin", "services", "openclash", "oix_login_info_save"}, call("oix_login_info_save"))
	entry({"admin", "services", "openclash", "oix_params_sync"}, call("oix_params_sync"))
	entry({"admin", "services", "openclash", "oix_params_get"}, call("oix_params_get"))
	entry({"admin", "services", "openclash", "theme_get"}, call("action_theme_get"))
	entry({"admin", "services", "openclash", "theme_save"}, call("action_theme_save"))
end

local SYS = require "luci.sys"
local HTTP = require "luci.http"
local DISP = require "luci.dispatcher"
local UTIL = require "luci.util"
local fs = require "luci.openclash"
local json = require "luci.jsonc"
local uci = require("luci.model.uci").cursor()
local datatype = require "luci.cbi.datatypes"
local opkg
local device_name = uci:get("system", "@system[0]", "hostname")
local device_arh = SYS.exec("uname -m |tr -d '\n'")

if pcall(require, "luci.model.ipkg") then
	opkg = require "luci.model.ipkg"
else
	opkg = nil
end

local meta_core_path="/etc/openclash/core/clash_meta"

local function is_running()
	return SYS.call("pidof clash >/dev/null") == 0
end

-- the procd instance state is the authority after an init.d restart, pidof can still
-- see a dying process; nil means ubus itself is unavailable
local function service_running()
	local out = SYS.exec("ubus call service list '{\"name\":\"openclash\"}' 2>/dev/null")
	if not out or out == "" then
		return nil
	end
	local ok, data = pcall(json.parse, out)
	if not ok or type(data) ~= "table" or type(data.openclash) ~= "table" then
		return nil
	end
	local instances = data.openclash.instances
	if type(instances) ~= "table" then
		return false
	end
	for _, inst in pairs(instances) do
		if type(inst) == "table" and inst.running == true then
			return true
		end
	end
	return false
end

local CONFIG_PATH_PREFIX = "/etc/openclash/config/"
local CONFIG_PATH_PREFIX_LEN = #CONFIG_PATH_PREFIX + 1

local function is_start()
	return process_status("/etc/init.d/openclash")
end

local function cn_port()
	return fs.uci_get_config("config", "cn_port") or "9090"
end

local function mode()
	return fs.uci_get_config("config", "en_mode")
end

local function daip()
	return "127.0.0.1"
end

local function dase()
	return fs.uci_get_config("config", "dashboard_password")
end

local function dashboard_forward_domain()
	return fs.uci_get_config("config", "dashboard_forward_domain")
end

local function dashboard_forward_port()
	return fs.uci_get_config("config", "dashboard_forward_port")
end

local function dashboard_forward_ssl()
	return fs.uci_get_config("config", "dashboard_forward_ssl") or 0
end

local function dashboard_custom_url()
	return fs.uci_get_config("config", "dashboard_custom_url")
end

local function dashboard_custom_clash_compatible()
	return fs.uci_get_config("config", "dashboard_custom_clash_compatible") or 0
end

local function coremodel()
	local rel = fs.readfile("/etc/openwrt_release")
	if rel then
		local arch = rel:match("DISTRIB_ARCH='([^']+)'")
		if arch and arch ~= "" then
			return arch
		end
	end
	if opkg then
		local info = opkg.info("libc")
		if info and info["libc"] and info["libc"]["Architecture"] then
			return info["libc"]["Architecture"]
		end
	end
	if fs.pkg_type() == "opkg" then
		return fs.read_pkg_field("libc", "Architecture")
	else
		return fs.read_pkg_field("libc", "A")
	end
end

local function check_core()
	if not fs.access(meta_core_path) then
		return "0"
	else
		return "1"
	end
end

local function parse_subconverter_version_url(raw_url)
	raw_url = (raw_url or ""):gsub("^%s+", ""):gsub("%s+$", "")
	if raw_url == "" then return nil, "empty" end
	if not raw_url:match("^[a-zA-Z][a-zA-Z0-9+%.%-]*://") then
		raw_url = "https://" .. raw_url
	end

	local scheme, authority, path = raw_url:match("^(https?)://([^/?#]+)([^?#]*)")
	if not scheme or not authority then return nil, "invalid" end
	if authority:find("@", 1, true) then return nil, "invalid" end
	if authority:match("%s") then return nil, "invalid" end
	if raw_url:find("?", 1, true) or raw_url:find("#", 1, true) then return nil, "invalid" end

	local host, port
	if authority:sub(1, 1) == "[" then
		host, port = authority:match("^(%[[0-9a-fA-F:%.]+%]):?(%d*)$")
	else
		host, port = authority:match("^([^:]+):?(%d*)$")
	end
	if not host or host == "" then return nil, "invalid" end
	if port and port ~= "" then
		port = tonumber(port)
		if not port or port < 1 or port > 65535 then return nil, "invalid" end
	end

	path = (path and path ~= "") and path or "/"
	if path ~= "/version" and not path:match("/version$") then return nil, "invalid" end

	return scheme .. "://" .. authority .. path
end

local function sanitize_subconverter_version_text(text)
	text = tostring(text or ""):gsub("\r", "\n")
	local lines = {}
	for line in text:gmatch("[^\n]+") do
		line = line:gsub("^%s+", ""):gsub("%s+$", "")
		if line ~= "" then lines[#lines + 1] = line end
	end
	text = table.concat(lines, " "):gsub("%s+", " "):gsub("^%s+", ""):gsub("%s+$", "")
	if text == "" or #text > 220 then return "" end
	if text:match("<%s*/?%s*[%a!][^>]*>") then
		return ""
	end
	if not text:lower():match("subconverter") and not text:lower():match("backend") and not text:lower():match("version") and not text:match("v?%d+%.%d+") then
		return ""
	end
	return text
end

local ov = dofile("/usr/share/openclash/openclash_version.lua")

local function coremetacv()
	if not fs.access(meta_core_path) then
		return "0"
	end

	local st = nixio.fs.stat(meta_core_path)
	local key = st and (tostring(st.mtime) .. "-" .. tostring(st.size)) or ""

	local v = fs.cached_value("core_cv_cache", key, function()
		local out = SYS.exec("/usr/libexec/ax6-guard-exec version 2>/dev/null |awk 'NR==1{printf \"%s\",$3}'")
		if not out or out == "" then return nil end
		return out
	end)

	return v or "0"
end

function release_branch()
	return fs.uci_get_config("config", "release_branch") or "master"
end

local function smart_enable()
	return fs.uci_get_config("config", "smart_enable") or "0"
end

local function is_oix()
	local token = fs.uci_get_config("config", "oix_token")
	return token ~= nil and token ~= ""
end

local function corever()
	return fs.uci_get_config("config", "core_version") or "0"
end

local function corelv()
	local core_meta_lv = ""
	local core_smart_enable = fs.uci_get_config("config", "smart_enable") or "0"
	local oix_token = fs.uci_get_config("config", "oix_token") or ""

	local cache = ov.fetch_version_history(release_branch(), false)
	if cache then
		if oix_token ~= "" then
			core_meta_lv = cache.oix_ver or ""
		elseif core_smart_enable == "1" then
			core_meta_lv = (cache.core_smart and cache.core_smart[1] and cache.core_smart[1].version) or ""
		else
			core_meta_lv = (cache.core_meta and cache.core_meta[1] and cache.core_meta[1].version) or ""
		end
	end

	if core_meta_lv and core_meta_lv ~= "" then
		return core_meta_lv
	end

	return "loading..."
end

local function opcv()
	local v
	local info = opkg and opkg.info("luci-app-openclash")
	if info and info["luci-app-openclash"] and info["luci-app-openclash"]["Version"] and info["luci-app-openclash"]["Installed-Time"] then
		v = info["luci-app-openclash"]["Version"]
	else
		v = fs.oc_version()
		if v == "0" then
			return "0"
		end
		if fs.pkg_type() ~= "opkg" then
			v = v:match("[%d%.]+") or ""
		end
	end
	if v and v ~= "" then
		return "v" .. v
	else
		return "0"
	end
end

local function oplv()
	local oplv = ""

	local cache = ov.fetch_version_history(release_branch(), false)
	if cache and cache.plugin and cache.plugin[1] and cache.plugin[1].version then
		return cache.plugin[1].version
	end

	return "loading..."
end

local function ax6_reply(status, tx, code, version)
	HTTP.header("Cache-Control", "no-store")
	HTTP.prepare_content("application/json")
	HTTP.write_json({status=status, tx=tx, rc=code, version=version})
end

local function ax6_id(id)
	return type(id) == "string" and #id == 32 and id:match("^[a-f0-9]+$")
end

local function ax6_file(path)
	local f = io.open(path, "r")
	if not f then return "" end
	local data = f:read(512) or ""
	f:close()
	if #data == 512 then return "" end
	return data
end

local function ax6_submit()
	-- Both activated routes use dispatcher's POST plus session token check.
	if HTTP.getenv("REQUEST_METHOD") ~= "POST" or HTTP.formvalue("update_type") ~= "plugin" then
		return ax6_reply("unsupported")
	end
	for _, k in ipairs({"url","download_url","version","sha","tx","core_type"}) do
		if HTTP.formvalue(k) ~= nil then return ax6_reply("unsupported") end
	end
	local tx = ax6_file("/proc/sys/kernel/random/uuid"):gsub("[-\n]", "")
	if not ax6_id(tx) then return ax6_reply("failed") end
	local rc = SYS.call("tx=" .. tx .. "\n" .. [=[
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
base=/var/run/ax6-openclash-update
runner=/usr/libexec/ax6-openclash-transaction
report() {
	local next
	next=$(mktemp "$base.tmp.XXXXXXXX") || return 1
	printf 'v1 %s %s %s\n' "$tx" "$1" "$2" > "$next" &&
		mv -f "$next" "$base.result" && return 0
	rm -f "$next"
	return 1
}
exec 7>>"$base.lock" || exit 1
flock -n 7 || exit 75
"$runner" check 7>&- </dev/null >/dev/null 2>&1
rc=$?
if [ "$rc" != 0 ]; then
	label=failed
	[ "$rc" != 75 ] || label=busy
	report "$label" "$rc" || exit 1
	exit "$rc"
fi
report queued 0 || exit 1
(
	"$runner" apply "$tx" 7>&-
	rc=$?
	case "$rc" in 0) label=done ;; 75) label=busy ;; *) label=failed ;; esac
	report "$label" "$rc"
) </dev/null >/dev/null 2>&1 &
]=])
	if rc == 0 then return ax6_reply("queued", tx) end
	return ax6_reply(rc == 75 and "busy" or "failed", tx, rc)
end

function action_ax6_plugin_status()
	local tx = HTTP.formvalue("tx")
	if not ax6_id(tx) then return ax6_reply("unsupported") end
	local base = "/etc/ax6-openclash-transaction/"
	local row = ax6_file("/var/run/ax6-openclash-update.result")
	local current, kind, code = row:match("^v1 ([a-f0-9]+) ([a-z]+) (%d+)\n$")
	if tx ~= current or #code > 3 or tonumber(code) > 255 then return ax6_reply("unknown", tx) end
	if kind == "failed" and code ~= "0" then return ax6_reply("failed", tx, tonumber(code)) end
	if kind == "busy" and code == "75" then return ax6_reply("busy", tx, 75) end
	if code ~= "0" then return ax6_reply("unknown", tx) end
	if kind == "queued" then
		-- A dead supervisor may leave a persistent journal. Never poll forever.
		local active = SYS.call("exec 7>>/var/run/ax6-openclash-update.lock && flock -n 7 || exit 75")
		if active == 75 then return ax6_reply("queued", tx) end
		if ax6_file("/var/run/ax6-openclash-update.result") ~= row then return ax6_reply("queued", tx) end
		return ax6_reply("interrupted", tx)
	end
	if kind == "done" and not nixio.fs.lstat(base .. "state") then
		local id, outcome, version = ax6_file(base .. "result"):match(
			"^v1 ([a-f0-9]+) ([a-z%-]+) %d+%.%d+%.%d+ (%d+%.%d+%.%d+)\n$")
		if id == tx and (outcome == "committed" or outcome == "committed-stopped") then
			return ax6_reply(outcome, tx, 0, version)
		end
	end
	return ax6_reply("unknown", tx)
end

local function coreup() return 77 end

local function save_corever_branch()
	if HTTP.formvalue("core_ver") then
		uci:set("openclash", "config", "core_version", HTTP.formvalue("core_ver"))
	end
	if HTTP.formvalue("release_branch") then
		uci:set("openclash", "config", "release_branch", HTTP.formvalue("release_branch"))
	end
	if HTTP.formvalue("smart_enable") then
		uci:set("openclash", "config", "smart_enable", HTTP.formvalue("smart_enable"))
	end
	uci:commit("openclash")
	return "success"
end

function core_download()
	HTTP.prepare_content("application/json")
	HTTP.write_json({status = "error", message = "Disabled by AX6 protected core profile"})
end

function action_flush_dns_cache()
	local fake_ip_state = ""
	local dns_state = ""
	if is_running() then
		local daip = daip()
		local dase = dase() or ""
		local cn_port = cn_port()
		if daip and cn_port then
			local auth_hdr = UTIL.shellquote("Authorization: Bearer " .. tostring(dase))
			local api_base = "http://" .. tostring(daip) .. ":" .. tostring(cn_port)
			fake_ip_state = SYS.exec(string.format('curl -sL -m 3 --retry 2 -H "Content-Type: application/json" -H %s -XPOST %s', auth_hdr, UTIL.shellquote(api_base .. "/cache/fakeip/flush")))
			dns_state = SYS.exec(string.format('curl -sL -m 3 --retry 2 -H "Content-Type: application/json" -H %s -XPOST %s', auth_hdr, UTIL.shellquote(api_base .. "/cache/dns/flush")))
		end
	end
	HTTP.prepare_content("application/json")
	HTTP.write_json({
		fakeip_flush = fake_ip_state;
		dns_flush = dns_state;
		flush_status = (fake_ip_state == "" and dns_state == "") and "" or (fake_ip_state ~= "" and fake_ip_state or dns_state);
	})
end

function action_flush_smart_cache()
	local flush_state = ""
	if is_running() then
		local daip = daip()
		local dase = dase() or ""
		local cn_port = cn_port()
		if daip and cn_port then
			flush_state = SYS.exec(string.format('curl -sL -m 3 --retry 2 -H "Content-Type: application/json" -H %s -XPOST %s', UTIL.shellquote("Authorization: Bearer " .. tostring(dase)), UTIL.shellquote("http://" .. tostring(daip) .. ":" .. tostring(cn_port) .. "/cache/smart/flush")))
		end
	end
	HTTP.prepare_content("application/json")
	HTTP.write_json({
		flush_status = flush_state;
	})
end

-- no_restart is passed by the config upload flow, which restarts at its own switch step
function action_update_config()
	-- filename is basename
	local filename = HTTP.formvalue("filename")

	HTTP.prepare_content("application/json")

	local flag = HTTP.formvalue("no_restart")
	local name = fs.ax6_name(filename, true) or fs.ax6_name(filename, false)
	if not name or (flag and flag ~= "1" and flag ~= "0") then
		HTTP.write_json({status = "error", message = "Invalid subscription target"})
		return
	end
	local restart_arg = flag == "1" and " defer" or " apply"
	local update_result = SYS.call("/usr/sbin/ax6-guard-v2 oc-refresh " .. UTIL.shellquote(name) ..
		restart_arg .. " >/dev/null 2>&1")

	if update_result == 0 then
		HTTP.write_json({
			status = "success",
			message = "Config update completed",
			filename = filename
		})
	else
		HTTP.write_json({
			status = "error",
			message = "Failed to update config"
		})
	end
end

function action_restore_config()
	uci:set("openclash", "config", "enable", "0")
	uci:commit("openclash")
	SYS.call("mkdir -p /etc/openclash/custom >/dev/null 2>&1")
	SYS.call("mkdir -p /etc/openclash/overwrite >/dev/null 2>&1")
	SYS.call("mkdir -p /etc/openclash/rule_provider >/dev/null 2>&1")
	SYS.call("/etc/init.d/openclash stop >/dev/null 2>&1")
	SYS.call("cp -f /usr/share/openclash/backup/openclash /etc/config/openclash >/dev/null 2>&1 &")
	SYS.call("cp -f /usr/share/openclash/backup/openclash_custom* /etc/openclash/custom/ >/dev/null 2>&1 &")
	SYS.call("cp -f /usr/share/openclash/backup/openclash_force_sniffing* /etc/openclash/custom/ >/dev/null 2>&1 &")
	SYS.call("cp -f /usr/share/openclash/backup/openclash_sniffing* /etc/openclash/custom/ >/dev/null 2>&1 &")
	SYS.call("cp -f /usr/share/openclash/backup/china_ip_route.ipset /etc/openclash/china_ip_route.ipset >/dev/null 2>&1 &")
	SYS.call("cp -f /usr/share/openclash/backup/china_ip6_route.ipset /etc/openclash/china_ip6_route.ipset >/dev/null 2>&1 &")
	SYS.call("cp -f /usr/share/openclash/backup/overwrite/default /etc/openclash/overwrite/default >/dev/null 2>&1 &")
	SYS.call("cp -f /usr/share/openclash/backup/oc-cn-domain.mrs /etc/openclash/rule_provider/oc-cn-domain.mrs >/dev/null 2>&1 &")
	SYS.call("rm -rf /etc/openclash/history/* >/dev/null 2>&1 &")
end

function action_remove_all_core()
	HTTP.prepare_content("application/json")
	HTTP.write_json({status = "error", message = "Disabled by AX6 protected core profile"})
end

function action_one_key_update()
	return ax6_submit()
end

local function config_name()
	local e,a={}
	for t,o in ipairs(fs.glob("/etc/openclash/config/*"))do
		a=fs.stat(o)
		if a then
			e[t]={}
			e[t].name=fs.basename(o)
		end
	end
	return e
end

local function config_path()
	local p = fs.uci_get_config("config", "config_path")
	return p and string.sub(p, CONFIG_PATH_PREFIX_LEN) or ""
end

function action_switch_config()
	local path = HTTP.formvalue("config_file")
	local name = HTTP.formvalue("config_name")
	local leaf = path and fs.ax6_leaf(path) or (not path and fs.ax6_name(name, true))
	HTTP.prepare_content("application/json")
	if not leaf or (name and name ~= leaf) or not fs.ax6_control("switch", leaf) then
		HTTP.write_json({status = "error", message = "Configuration switch not confirmed"})
		return
	end
	HTTP.write_json({status = "success", config_file = "/etc/openclash/config/" .. leaf})
end

function set_subinfo_url()
	local filename, url, info
	filename = HTTP.formvalue("filename")
	url = HTTP.formvalue("url")
	if not filename then
		info = "Oops: The config file name seems to be incorrect"
	end
	if url and url ~= "" and not string.find(url, "http") then
		info = "Oops: The url link format seems to be incorrect"
	end
	if not info then
		uci:foreach("openclash", "subscribe_info",
			function(s)
				if s.name == filename then
					if not url or url == "" then
						uci:delete("openclash", s[".name"])
						uci:commit("openclash")
						info = "Delete success"
						return false
					else
						local url_list = {}
						for line in string.gmatch(url, "[^\n]+") do
							if line ~= "" then
								table.insert(url_list, line)
							end
						end
						uci:delete("openclash", s[".name"], "url")
						uci:set_list("openclash", s[".name"], "url", url_list)
						uci:commit("openclash")
						info = "Success"
						return false
					end
				end
			end
		)
		if not info then
			if not url or url == "" then
				info = "Delete success"
			else
				local url_list = {}
				for line in string.gmatch(url, "[^\n]+") do
					if line ~= "" then
						url_list[#url_list + 1] = line
					end
				end
				uci:section("openclash", "subscribe_info", nil, {name = filename, url = url_list})
				uci:commit("openclash")
				info = "Success"
			end
		end
	end
	HTTP.prepare_content("application/json")
	HTTP.write_json({
		info = info;
	})
end

function fetch_sub_info(sub_url, sub_ua, sub_headers, raw_info)
	local info, upload, download, total, day_expire, http_code
	local used, expire, day_left, percent, surplus

	info = raw_info or fs.ax6_info(sub_url, sub_ua, sub_headers)

	local http_match = string.match(info, "http_code=(%d+)")
	if info and http_match then
		http_code = http_match
		if tonumber(http_code) == 200 then
			info = string.lower(info)
			if string.find(info, "subscription%-userinfo") then
				local sub_info_line = ""
				for line in info:gmatch("[^\r\n]+") do
					if string.find(line, "subscription%-userinfo") then
						sub_info_line = line
						break
					end
				end
				info = sub_info_line
				local upload_match = string.match(info, "upload=(%d+)")
				local download_match = string.match(info, "download=(%d+)")
				local total_match = string.match(info, "total=(%d+)")
				local expire_match = string.match(info, "expire=(%d+)")

				upload = upload_match and tonumber(upload_match) or nil
				download = download_match and tonumber(download_match) or nil
				total = total_match and tonumber(string.format("%.1f", total_match)) or nil
				used = upload and download and tonumber(string.format("%.1f", upload + download)) or nil
				day_expire = expire_match and tonumber(expire_match) or nil

				if day_expire and day_expire == 0 then
					expire = luci.i18n.translate("Long-term")
				elseif day_expire then
					expire = os.date("%Y-%m-%d %H:%M:%S", day_expire) or "null"
				else
					expire = "null"
				end

				if day_expire and day_expire ~= 0 and os.time() <= day_expire then
					day_left = math.ceil((day_expire - os.time()) / (3600*24))
					if math.ceil(day_left / 365) > 50 then
						day_left = "∞"
					end
				elseif day_expire and day_expire == 0 then
					day_left = "∞"
				elseif day_expire == nil then
					day_left = "null"
				else
					day_left = 0
				end

				if used and total and used <= total and total > 0 then
					percent = string.format("%.1f",((total-used)/total)*100) or "100"
					surplus = fs.filesize(total - used)
				elseif used and total and used > total and total > 0 then
					percent = "0"
					surplus = "-"..fs.filesize(total - used)
				elseif used and total and used < total and total == 0.0 then
					percent = "0"
					surplus = fs.filesize(total - used)
				elseif used and total and used == total and total == 0.0 then
					percent = "0"
					surplus = "0.0 KB"
				elseif used and total and used > total and total == 0.0 then
					percent = "100"
					surplus = fs.filesize(total - used)
				elseif used == nil and total and total > 0.0 then
					percent = 100
					surplus = fs.filesize(total)
				elseif used == nil and total and total == 0.0 then
					percent = 100
					surplus = "∞"
				else
					percent = 0
					surplus = "null"
				end

				local total_formatted, used_formatted
				if total and total > 0 then
					total_formatted = fs.filesize(total)
				elseif total and total == 0.0 then
					total_formatted = "∞"
				else
					total_formatted = "null"
				end
				used_formatted = fs.filesize(used)

				return {
					http_code = http_code,
					surplus = surplus,
					used = used_formatted,
					total = total_formatted,
					percent = percent,
					day_left = day_left,
					expire = expire
				}
			end
		end
	end

	return nil
end

local function parse_url_with_name(raw_url, default_name)
	local url, name = string.match(raw_url, "^(.-)#name=(.+)$")
	if url then
		return url, name
	else
		return raw_url, default_name
	end
end

function get_sub_url(filename)
	if not fs.ax6_name(filename, false) then return nil end
	local sub_url = nil
	local info_tb = {}
	local providers = {}

	-- Priority 1: subscribe_info
	uci:foreach("openclash", "subscribe_info",
		function(s)
			if s.name == filename and s.url then
				if type(s.url) == "table" then
					for _, v in ipairs(s.url) do
						info_tb[#info_tb + 1] = v
					end
				else
					string.gsub(s.url, '[^\n]+', function(w) info_tb[#info_tb + 1] = w end)
				end
				if #info_tb == 1 then
					local url, name = parse_url_with_name(info_tb[1], filename)
					if url ~= info_tb[1] then
						providers[#providers + 1] = {name = name, url = url}
					else
						sub_url = url
					end
				elseif #info_tb > 1 then
					for _, raw in ipairs(info_tb) do
						local url, name = parse_url_with_name(raw, filename)
						providers[#providers + 1] = {name = name, url = url}
					end
				end
				return false
			end
		end
	)

	if sub_url then
		return {type = "single", url = sub_url}
	end

	if #providers > 0 then
		return {type = "multiple", providers = providers}
	end

	-- Provider URLs in a downloaded document are not a trusted destination
	-- for a privileged, credential-bearing status query. Use the explicitly
	-- configured metadata or subscription endpoints only.
	-- Priority 3: config_subscribe table (last fallback)
	uci:foreach("openclash", "config_subscribe",
		function(s)
			if s.name == filename and s.address and string.find(s.address, "http") then
				string.gsub(s.address, '[^\n]+', function(w) info_tb[#info_tb + 1] = w end)
				if #info_tb == 1 then
					local url, _ = parse_url_with_name(info_tb[1], filename)
					sub_url = url
				elseif #info_tb > 1 then
					for _, raw in ipairs(info_tb) do
						local url, name = parse_url_with_name(raw, filename)
						providers[#providers + 1] = {name = name, url = url}
					end
				end
			end
		end
	)

	if sub_url then
		return {type = "single", url = sub_url}
	end

	if #providers > 0 then
		return {type = "multiple", providers = providers}
	end

	return nil
end

function sub_info_get()
	local sub_ua, sub_headers, filename, sub_info, url_result
	local providers_data, configured = {}, nil

	filename = HTTP.formvalue("filename")
	sub_info = ""
	sub_ua = "Clash"
	sub_headers = ""

	-- the config list passes the file name; subscription entries are keyed by the bare config name
	local base = filename and filename:gsub("%.ya?ml$", "") or filename
	uci:foreach("openclash", "config_subscribe",
		function(s)
			if s.name == filename or s.name == base then
				configured = s.address
				if s.sub_ua then
					sub_ua = s.sub_ua
				end
				local raw = uci:get_list("openclash", s['.name'], "sub_headers")
				if raw then
					sub_headers = table.concat(raw, "\n")
				end
				return false
			end
		end
	)

	if base and not is_start() then
		url_result = get_sub_url(base)

		if url_result then
			local providers = url_result.providers or {{url=url_result.url}}
			if #providers > 4 then HTTP.status(409, "Too many status endpoints"); return end
			for _, provider in ipairs(providers) do
				local same = configured and provider.url == configured
				local info = fetch_sub_info(provider.url, same and sub_ua or "Clash", same and sub_headers or "")
				if info then
					info.provider_name = provider.name
					providers_data[#providers_data + 1] = info
				end
			end
		end
	end

	if #providers_data == 0 then
		if not url_result then
			HTTP.status(500, "Subscription information not found")
			return
		end
	end

	HTTP.prepare_content("application/json")
	HTTP.write_json({
		providers = providers_data,
		get_time = os.time(),
		url_result = url_result and {type=url_result.type} or nil
	})
end

function action_rule_mode(internal)
	local mode
	if is_running() then
		local daip_val = daip()
		local dase_val = dase() or ""
		local cn_port_val = cn_port()
		if daip_val and cn_port_val then
			local info = json.parse(SYS.exec(string.format(
				'curl -sL -m 3 --retry 2 -H "Content-Type: application/json" -H %s -XGET %s',
				UTIL.shellquote("Authorization: Bearer " .. tostring(dase_val)),
				UTIL.shellquote("http://" .. tostring(daip_val) .. ":" .. tostring(cn_port_val) .. "/configs"))))
			if info and info["mode"] then
				mode = info["mode"]
			end
		end
	end
	mode = mode or fs.uci_get_config("config", "proxy_mode") or "rule"
	if internal then return { mode = mode } end
	HTTP.prepare_content("application/json")
	HTTP.write_json({ mode = mode })
end

function action_switch_rule_mode()
	local mode, info
	local daip = daip()
	local dase = dase() or ""
	local cn_port = cn_port()
	mode = HTTP.formvalue("rule_mode")

	local allowed_modes = { rule = true, global = true, direct = true }
	if not mode or not allowed_modes[string.lower(mode)] then
		HTTP.status(400, "Invalid parameters")
		return
	end
	mode = string.lower(mode)

	if is_running() then
		if not daip or not cn_port then HTTP.status(500, "Switch Failed") return end
		info = SYS.exec(string.format('curl -sL -m 3 --retry 2 -H "Content-Type: application/json" -H %s -XPATCH %s -d %s', UTIL.shellquote("Authorization: Bearer " .. tostring(dase)), UTIL.shellquote("http://" .. tostring(daip) .. ":" .. tostring(cn_port) .. "/configs"), UTIL.shellquote(string.format('{"mode": "%s"}', mode))))
		if info ~= "" then
			HTTP.status(500, "Switch Failed")
		end
		HTTP.prepare_content("application/json")
		HTTP.write_json({
			info = info;
		})
	end
	uci:set("openclash", "config", "proxy_mode", mode)
	uci:set("openclash", "@overwrite[0]", "proxy_mode", mode)
	uci:commit("openclash")
end

function action_get_run_mode()
	if mode() then
		HTTP.prepare_content("application/json")
		HTTP.write_json({
			mode = mode();
		})
	else
		HTTP.status(500, "Get Failed")
		return
	end
end

function action_switch_run_mode()
	local mode, operation_mode
	mode = HTTP.formvalue("run_mode")
	operation_mode = fs.uci_get_config("config", "operation_mode")
	if operation_mode == "redir-host" then
		uci:set("openclash", "config", "en_mode", "redir-host"..mode)
		uci:set("openclash", "@overwrite[0]", "en_mode", "redir-host"..mode)
	elseif operation_mode == "fake-ip" then
		uci:set("openclash", "config", "en_mode", "fake-ip"..mode)
		uci:set("openclash", "@overwrite[0]", "en_mode", "fake-ip"..mode)
	end
	uci:commit("openclash")
	if is_running() then
		SYS.exec("/etc/init.d/openclash restart >/dev/null 2>&1")
	end
end

function action_log_level()
	local level, info
	if is_running() then
		local daip = daip()
		local dase = dase() or ""
		local cn_port = cn_port()
		if not daip or not cn_port then return end
		info = json.parse(SYS.exec(string.format('curl -sL -m 3 --retry 2 -H "Content-Type: application/json" -H %s -XGET %s', UTIL.shellquote("Authorization: Bearer " .. tostring(dase)), UTIL.shellquote("http://" .. tostring(daip) .. ":" .. tostring(cn_port) .. "/configs"))))
		if info then
			level = info["log-level"]
		else
			level = fs.uci_get_config("config", "log_level") or "info"
		end
	else
		level = fs.uci_get_config("config", "log_level") or "info"
	end
	HTTP.prepare_content("application/json")
	HTTP.write_json({
		log_level = level;
	})
end

function action_switch_log()
	local level, info
	if is_running() then
		local daip = daip()
		local dase = dase() or ""
		local cn_port = cn_port()
		level = HTTP.formvalue("log_level")
		local allowed_levels = { silent = true, error = true, warning = true, info = true, debug = true }
		if not daip or not cn_port or not level or not allowed_levels[string.lower(level)] then HTTP.status(400, "Invalid parameters") return end
		level = string.lower(level)
		info = SYS.exec(string.format('curl -sL -m 3 --retry 2 -H "Content-Type: application/json" -H %s -XPATCH %s -d %s', UTIL.shellquote("Authorization: Bearer " .. tostring(dase)), UTIL.shellquote("http://" .. tostring(daip) .. ":" .. tostring(cn_port) .. "/configs"), UTIL.shellquote(string.format('{"log-level": "%s"}', level))))
		if info ~= "" then
			HTTP.status(500, "Switch Failed")
		end
	else
		HTTP.status(500, "Switch Failed")
	end
	HTTP.prepare_content("application/json")
	HTTP.write_json({
		info = info;
	})
end

local function proc_cpu_count()
	local content = nixio.fs.readfile("/proc/cpuinfo")
	if not content then
		return "1"
	end
	local count = 0
	for line in content:gmatch("[^\n]+") do
		if line:match("^processor") then
			count = count + 1
		end
	end
	return count > 0 and tostring(count) or "1"
end

local function proc_find_core_pid()
	local iter = nixio.fs.dir("/proc")
	if not iter then
		return nil
	end
	local pids = {}
	for entry in iter do
		if entry:match("^%d+$") then
			pids[#pids + 1] = tonumber(entry)
		end
	end
	table.sort(pids)
	for _, pid in ipairs(pids) do
		local cmdline = nixio.fs.readfile("/proc/" .. pid .. "/cmdline")
		if cmdline and cmdline:gsub("%z", " "):match("^[^ ]*clash") then
			return tostring(pid)
		end
	end
	return nil
end

local function proc_core_cpu_percent(pid)
	if nixio.fs.access("/sys/fs/cgroup/cpuacct") then
		local dir = "/sys/fs/cgroup/cpuacct/openclash"
		if not nixio.fs.access(dir) then
			SYS.exec("mkdir -p " .. dir .. " 2>/dev/null")
		end
		if nixio.fs.access(dir) then
			local f = io.open(dir .. "/cgroup.procs", "w")
			if f then
				f:write(pid, "\n")
				f:close()
				local usage_file = dir .. "/cpuacct.usage"
				local function read_usage()
					local raw = fs.readfile(usage_file)
					if not raw then
						return nil
					end
					return tonumber(raw:match("^(%d+)"))
				end
				local u1 = read_usage()
				if u1 then
					local up1 = tonumber((fs.readfile("/proc/uptime") or ""):match("^(%S+)"))
					nixio.nanosleep(0, 200000000)
					local u2 = read_usage()
					local up2 = tonumber((fs.readfile("/proc/uptime") or ""):match("^(%S+)"))
					if u2 and up1 and up2 and up2 > up1 then
						return (u2 - u1) / ((up2 - up1) * 1e9)
					end
				end
			end
		end
	end

	if nixio.fs.access("/sys/fs/cgroup/cgroup.controllers") then
		local cg = fs.readfile("/proc/" .. pid .. "/cgroup")
		if cg then
			local path = cg:match("0::([^\n]+)")
			if path and path ~= "/" and path ~= "" then
				local usage_file = "/sys/fs/cgroup" .. path .. "/cpu.stat"
				local function read_usage()
					local raw = fs.readfile(usage_file)
					if not raw then
						return nil
					end
					return tonumber(raw:match("usage_usec%s+(%d+)"))
				end
				local u1 = read_usage()
				if u1 then
					local up1 = tonumber((fs.readfile("/proc/uptime") or ""):match("^(%S+)"))
					nixio.nanosleep(0, 200000000)
					local u2 = read_usage()
					local up2 = tonumber((fs.readfile("/proc/uptime") or ""):match("^(%S+)"))
					if u2 and up1 and up2 and up2 > up1 then
						return (u2 - u1) / ((up2 - up1) * 1e6)
					end
				end
			end
		end
	end

	local function read_sample()
		local uptime = fs.readfile("/proc/uptime")
		local stat = fs.readfile("/proc/" .. pid .. "/stat")
		if not uptime or not stat then
			return nil
		end
		local up = tonumber(uptime:match("^(%S+)"))
		local last_bracket = 0
		for pos in stat:gmatch("()%)") do
			last_bracket = pos
		end
		if not up or up <= 0 or last_bracket == 0 then
			return nil
		end
		local fields = {}
		for field in stat:sub(last_bracket + 1):gmatch("%S+") do
			fields[#fields + 1] = field
		end
		local utime = tonumber(fields[12])
		local stime = tonumber(fields[13])
		if not utime or not stime then
			return nil
		end
		return up, utime + stime
	end

	local up1, total1 = read_sample()
	if not up1 then
		return nil
	end
	nixio.nanosleep(0, 200000000)
	local up2, total2 = read_sample()
	if not up2 then
		return nil
	end
	local elapsed = up2 - up1
	if elapsed <= 0 then
		return nil
	end
	return (total2 - total1) / elapsed
end

function action_toolbar_show_sys()
	local cpu = "0"
	local load_avg = "0"
	local cpu_count = proc_cpu_count()
	local pid = proc_find_core_pid()

	if pid and pid ~= "" then
		local usage = proc_core_cpu_percent(pid)
		if usage then
			cpu = usage
		end

		local loadavg = nixio.fs.readfile("/proc/loadavg")
		if loadavg then
			load_avg = loadavg:match("^%S+%s+(%S+)") or "0"
		end

		if not string.match(load_avg, "^[0-9]*%.?[0-9]*$") then
			load_avg = "0"
		end
	end

	HTTP.prepare_content("application/json")
	HTTP.write_json({
		cpu = tostring(cpu),
		load_avg = tostring(tonumber(load_avg) / tonumber(cpu_count) * 100);
	})
end

function action_toolbar_show()
	local pid = proc_find_core_pid()
	local traffic, connections, connection, up, down, up_total, down_total, mem, cpu, load_avg, cpu_count
	connection = "0"
	up = "0"
	down = "0"
	up_total = "0"
	down_total = "0"
	mem = 0
	cpu = 0
	load_avg = "0"
	cpu_count = proc_cpu_count()
	if pid and pid ~= "" then
		local daip = daip()
		local dase = dase() or ""
		local cn_port = cn_port()
		if not daip or not cn_port then return end

		-- Parallel curl helper
		local function fork_curl(endpoint)
			local fdi, fdo = nixio.pipe()
			if not fdi or not fdo then return nil end
			local cmd = string.format(
				'curl -sL -m 3 -H "Content-Type: application/json" -H %s -XGET %s',
				UTIL.shellquote("Authorization: Bearer " .. tostring(dase)),
				UTIL.shellquote("http://" .. tostring(daip) .. ":" .. tostring(cn_port) .. "/" .. tostring(endpoint))
			)
			local child = nixio.fork()
			if child > 0 then
				fdo:close()
				return {pid = child, fdi = fdi, buf = ""}
			elseif child == 0 then
				nixio.dup(fdo, nixio.stdout)
				fdi:close()
				fdo:close()
				nixio.exec("/bin/sh", "-c", cmd)
			else
				if fdi then fdi:close() end
				if fdo then fdo:close() end
				return nil
			end
		end

		local t_job = fork_curl("traffic")
		local c_job = fork_curl("connections")

		if t_job and c_job then
			local t_done, c_done = false, false
			local delay = 50000000
			local max_wait = 40
			for _ = 1, max_wait do
				if not t_done then
					local buf = try_read(t_job.fdi, 4096)
					if buf then t_job.buf = t_job.buf .. buf end
					if nixio.waitpid(t_job.pid, "nohang") then
						while true do
							local b = try_read(t_job.fdi, 4096)
							if not b then break end
							t_job.buf = t_job.buf .. b
						end
						pcall(t_job.fdi.close, t_job.fdi)
						t_done = true
					end
				end
				if not c_done then
					local buf = try_read(c_job.fdi, 4096)
					if buf then c_job.buf = c_job.buf .. buf end
					if nixio.waitpid(c_job.pid, "nohang") then
						while true do
							local b = try_read(c_job.fdi, 4096)
							if not b then break end
							c_job.buf = c_job.buf .. b
						end
						pcall(c_job.fdi.close, c_job.fdi)
						c_done = true
					end
				end
				if t_done and c_done then break end
				nixio.nanosleep(0, delay)
				delay = math.min(delay * 2, 200000000)
			end
			if not t_done then
				pcall(t_job.fdi.close, t_job.fdi)
				nixio.kill(t_job.pid, 9)
			end
			if not c_done then
				pcall(c_job.fdi.close, c_job.fdi)
				nixio.kill(c_job.pid, 9)
			end
			traffic = t_done and t_job.buf ~= "" and json.parse(t_job.buf) or nil
			connections = c_done and c_job.buf ~= "" and json.parse(c_job.buf) or nil
		else
			if t_job then pcall(t_job.fdi.close, t_job.fdi) end
			if c_job then pcall(c_job.fdi.close, c_job.fdi) end
			local auth_hdr = UTIL.shellquote("Authorization: Bearer " .. tostring(dase))
			local api_base = "http://" .. tostring(daip) .. ":" .. tostring(cn_port)
			traffic = json.parse(SYS.exec(string.format('curl -sL -m 3 --retry 2 -H "Content-Type: application/json" -H %s -XGET %s', auth_hdr, UTIL.shellquote(api_base .. "/traffic"))))
			connections = json.parse(SYS.exec(string.format('curl -sL -m 3 --retry 2 -H "Content-Type: application/json" -H %s -XGET %s', auth_hdr, UTIL.shellquote(api_base .. "/connections"))))
		end

		if traffic and connections and connections.connections then
			connection = #(connections.connections)
			up = traffic.up
			down = traffic.down
			up_total = connections.uploadTotal
			down_total = connections.downloadTotal
		else
			up = "0"
			down = "0"
			up_total = "0"
			down_total = "0"
			connection = "0"
		end

		mem = tonumber(SYS.exec(string.format("cat /proc/%s/status 2>/dev/null |grep -w VmRSS |awk '{print $2}'", pid)))
		cpu = proc_core_cpu_percent(pid)

		if mem then
			mem = mem * 1024
		else
			mem = 0
		end
		cpu = cpu or 0

		load_avg = SYS.exec("awk '{print $2; exit}' /proc/loadavg 2>/dev/null"):gsub("\n", "") or "0"
		cpu_count = SYS.exec("grep -c ^processor /proc/cpuinfo 2>/dev/null"):gsub("\n", "") or 1

		if not string.match(load_avg, "^[0-9]*%.?[0-9]*$") then
			load_avg = "0"
		end
	end

	HTTP.prepare_content("application/json")
	HTTP.write_json({
		connections = connection,
		up = up,
		down = down,
		up_total = up_total,
		down_total = down_total,
		mem = mem,
		cpu = tostring(cpu),
		load_avg = tostring(tonumber(load_avg) / tonumber(cpu_count) * 100);
	})
end

function action_config_name()
	HTTP.prepare_content("application/json")
	HTTP.write_json({
		config_name = config_name(),
		config_path = config_path();
	})
end

function action_save_corever_branch()
	HTTP.prepare_content("application/json")
	HTTP.write_json({
		save_corever_branch = save_corever_branch();
	})
end

function action_one_key_update_check()
	HTTP.prepare_content("application/json")
	HTTP.write_json({
		corever = corever();
	})
end

function action_dashboard_type()
	local dashboard_type = fs.uci_get_config("config", "dashboard_type") or "Official"
	local yacd_type = fs.uci_get_config("config", "yacd_type") or "Official"
	local default_dashboard = fs.uci_get_config("config", "default_dashboard") or ""
	if not fs.isdirectory("/usr/share/openclash/ui/" .. default_dashboard) then
		default_dashboard = ""
	end
	HTTP.prepare_content("application/json")
	HTTP.write_json({
		dashboard_type = dashboard_type,
		yacd_type = yacd_type,
		yacd = fs.isdirectory("/usr/share/openclash/ui/yacd"),
		dashboard = fs.isdirectory("/usr/share/openclash/ui/dashboard"),
		metacubexd = fs.isdirectory("/usr/share/openclash/ui/metacubexd"),
		zashboard = fs.isdirectory("/usr/share/openclash/ui/zashboard"),
		default_dashboard = default_dashboard;
	})
end

function action_default_dashboard()
	local default_dashboard = HTTP.formvalue("name")
	if not default_dashboard or (default_dashboard ~= "Dashboard" and default_dashboard ~= "Yacd" and default_dashboard ~= "Metacubexd" and default_dashboard ~= "Zashboard") then
		HTTP.status(500, "Set Failed")
		return
	end
	if not fs.isdirectory("/usr/share/openclash/ui/" .. string.lower(default_dashboard)) then
		HTTP.status(500, "Set Failed")
		return
	end
	uci:set("openclash", "config", "default_dashboard", string.lower(default_dashboard))
	uci:commit("openclash")
	HTTP.prepare_content("application/json")
	HTTP.write_json({
		default_dashboard = default_dashboard;
	})
end

function action_switch_dashboard()
	local switch_name = HTTP.formvalue("name")
	local switch_type = HTTP.formvalue("type") or ""
	local allowed_names = { Dashboard = true, Yacd = true, Metacubexd = true, Zashboard = true }
	local allowed_types = { Official = true, Meta = true, Razord = true, MetaCubeXD = true, Zashboard = true, [""] = true }
	if not switch_name or not allowed_names[switch_name] or not allowed_types[switch_type] then
		HTTP.status(400, "Invalid dashboard parameters")
		HTTP.prepare_content("application/json")
		HTTP.write_json({ download_state = 1, error = "Invalid dashboard parameters" })
		return
	end
	local state = SYS.call(string.format('/usr/share/openclash/openclash_download_dashboard.sh %s %s >/dev/null 2>&1', UTIL.shellquote(switch_name), UTIL.shellquote(switch_type)))
	if switch_name == "Dashboard" and tonumber(state) == 0 then
		if switch_type == "Official" then
			uci:set("openclash", "config", "dashboard_type", "Official")
			uci:commit("openclash")
		else
			uci:set("openclash", "config", "dashboard_type", "Meta")
			uci:commit("openclash")
		end
	elseif switch_name == "Yacd" and tonumber(state) == 0 then
		if switch_type == "Official" then
			uci:set("openclash", "config", "yacd_type", "Official")
			uci:commit("openclash")
		else
			uci:set("openclash", "config", "yacd_type", "Meta")
			uci:commit("openclash")
		end
	end
	HTTP.prepare_content("application/json")
	HTTP.write_json({
		download_state = state;
	})
end

function action_delete_dashboard()
	local delete_name = HTTP.formvalue("name")
	local allowed_delete = { Dashboard = "dashboard", Yacd = "yacd", Metacubexd = "metacubexd", Zashboard = "zashboard" }
	if not delete_name or not allowed_delete[delete_name] then
		HTTP.status(400, "Invalid dashboard name")
		HTTP.prepare_content("application/json")
		HTTP.write_json({ delete_state = 0, error = "Invalid dashboard name" })
		return
	end
	local delete_path = "/usr/share/openclash/ui/" .. allowed_delete[delete_name]

	local panels = {
		"/usr/share/openclash/ui/dashboard",
		"/usr/share/openclash/ui/yacd",
		"/usr/share/openclash/ui/metacubexd",
		"/usr/share/openclash/ui/zashboard"
	}
	local existing_panels = 0
	for _, path in ipairs(panels) do
		if fs.isdirectory(path) then
			existing_panels = existing_panels + 1
		end
	end

	if existing_panels <= 1 then
		HTTP.prepare_content("application/json")
		HTTP.write_json({
			delete_state = 0,
			error = "Cannot delete the last remaining dashboard"
		})
		return
	end

	local state = SYS.call(string.format("rm -rf -- %s >/dev/null 2>&1", UTIL.shellquote(delete_path))) == 0 and 1 or 0
	if tonumber(state) == 1 then
		if delete_name == "Dashboard" then
			uci:set("openclash", "config", "dashboard_type", "Official")
			uci:commit("openclash")
		elseif delete_name == "Yacd" then
			uci:set("openclash", "config", "yacd_type", "Official")
			uci:commit("openclash")
		end
		if fs.uci_get_config("config", "default_dashboard") == string.lower(delete_name) then
			uci:set("openclash", "config", "default_dashboard", "")
			uci:commit("openclash")
		end
	end
	HTTP.prepare_content("application/json")
	HTTP.write_json({
		delete_state = state;
	})
end

function action_op_mode()
	local op_mode = fs.uci_get_config("config", "operation_mode")
	HTTP.prepare_content("application/json")
	HTTP.write_json({
		op_mode = op_mode;
	})
end

function action_switch_mode()
	local switch_mode = fs.uci_get_config("config", "operation_mode")
	if switch_mode == "redir-host" then
		uci:set("openclash", "config", "operation_mode", "fake-ip")
		uci:commit("openclash")
	else
		uci:set("openclash", "config", "operation_mode", "redir-host")
		uci:commit("openclash")
	end
	HTTP.prepare_content("application/json")
	HTTP.write_json({
		switch_mode = switch_mode;
	})
end

function action_conn_status(internal)
	local data = {
		clash = uci:get("openclash", "config", "enable") == "1",
		daip = daip(),
		dase = dase(),
		-- Keep the misspelled JSON keys for compatibility with existing views.
		db_foward_port = dashboard_forward_port(),
		db_foward_domain = dashboard_forward_domain(),
		db_forward_ssl = dashboard_forward_ssl(),
		cn_port = cn_port()
	}
	if internal then return data end
	HTTP.prepare_content("application/json")
	HTTP.write_json(data)
end

-- Serve page js files with translations compiled server-side: the <%:Message%> markers and
-- <%=...%> islands inside them are only valid after this rendering step.
function action_translate_js()
	local name = HTTP.formvalue("f") or ""
	local src = name:match("^[%w_]+$") and fs.readfile("/www/luci-static/resources/openclash/js/" .. name .. ".js")
	if not src then
		HTTP.status(404, "Not Found")
		return
	end
	-- loadc is absent on the ucode-based LuCI, where the catalogs load with the language
	local i18n = require("luci.i18n")
	if i18n.loadc then i18n.loadc("openclash") end
	HTTP.prepare_content("application/javascript; charset=UTF-8")
	-- safe to cache long: the htm templates stamp the script URL per release
	HTTP.header("Cache-Control", "private, max-age=31536000, immutable")
	require("luci.template").render_string(src)
end

function action_status()
	local status_data = action_conn_status(true)
	local rule_data = action_rule_mode(true)
	local oc_data = action_oc_settings(true)
	local proxy_data = action_proxy_info(true)

	local result = {
		-- status fields
		clash = status_data.clash,
		daip = status_data.daip,
		dase = status_data.dase,
		db_foward_port = status_data.db_foward_port,
		db_foward_domain = status_data.db_foward_domain,
		db_forward_ssl = status_data.db_forward_ssl,
		dashboard_custom_url = dashboard_custom_url(),
		dashboard_custom_clash_compatible = dashboard_custom_clash_compatible(),
		cn_port = status_data.cn_port,
		yacd = fs.isdirectory("/usr/share/openclash/ui/yacd"),
		dashboard = fs.isdirectory("/usr/share/openclash/ui/dashboard"),
		metacubexd = fs.isdirectory("/usr/share/openclash/ui/metacubexd"),
		zashboard = fs.isdirectory("/usr/share/openclash/ui/zashboard"),
		core_type = fs.uci_get_config("config", "core_type") or "Meta",
		-- run_mode
		run_mode = mode(),
		-- rule_mode
		rule_mode = rule_data.mode,
		-- oc_settings
		meta_sniffer = oc_data.meta_sniffer,
		respect_rules = oc_data.respect_rules,
		oversea = oc_data.oversea,
		stream_unlock = oc_data.stream_unlock,
		-- proxy_info
		mixed_port = proxy_data.mixed_port,
		auth_user = proxy_data.auth_user,
		auth_pass = proxy_data.auth_pass,
	}

	HTTP.prepare_content("application/json")
	HTTP.write_json(result)
end

-- Streaming write.
-- New LuCI buffers luci.http.write in C stdio and io.flush cannot reach it, so L.http:write
-- is used there; old LuCI has no L global and writes immediately.
-- pcall must never wrap write_padded: on old LuCI HTTP.write yields and Lua 5.1 cannot
-- yield across a C call. The first line fills the old path's buffer, the X-Accel-Buffering
-- header makes nginx forward every chunk, uhttpd passes it through.
local write_padded_first = true

local function write_padded(data)
	if write_padded_first then
		if L and L.http then
			L.http:header("X-Accel-Buffering", "no")
		else
			HTTP.header("X-Accel-Buffering", "no")
		end
		if L and L.http then
			L.http:write(string.rep(" ", 8192) .. "\n")
			L.http:write(data .. "\n")
		else
			HTTP.write(string.rep(" ", 8192) .. "\n")
			HTTP.write(data .. "\n")
		end
		write_padded_first = false
	else
		if L and L.http then
			L.http:write(data .. "\n")
		else
			HTTP.write(data .. "\n")
		end
	end
	io.flush()
end

function try_read(fd, maxlen)
	local pfds = {
		{ fd = fd, events = nixio.poll_flags("in", "hup", "err") }
	}
	local nfds = nixio.poll(pfds, 0)
	if nfds and nfds > 0 then
		local buf = fd:read(maxlen or 4096)
		if buf and #buf > 0 then
			return buf
		end
	end
	return nil
end

function trans_line(data)
	if data == nil or data == "" then
		return ""
	end

	local line_trans = ""

	local has_timestamp = string.len(data) >= 19 and string.match(string.sub(data, 1, 19), "%d%d%d%d%-%d%d%-%d%d %d%d:%d%d:%d%d")
	local time_part = ""
	local level_part = ""
	local content_start = has_timestamp and 21 or 1

	if has_timestamp then
		time_part = string.sub(data, 1, 20)
		local level_start, level_end, level_content = string.find(data, "%[([^%]]+)%]", 21)
		if level_start and level_end and level_start == 21 then
			level_part = "[" .. luci.i18n.translate(level_content) .. "] "
			content_start = level_end + 2
		end
	end

	local segments = {}
	local last_pos = content_start
	local pos = string.find(data, "【", content_start)

	while pos do
		if pos > last_pos then
			segments[#segments + 1] = {
				type = "trans",
				text = string.sub(data, last_pos, pos - 1)
			}
		end

		local close_pos = string.find(data, "】", pos + 1)
		if not close_pos then
			segments[#segments + 1] = {
				type = "trans",
				text = string.sub(data, pos, -1)
			}
			break
		end

		segments[#segments + 1] = {
			type = "no_trans",
			text = string.sub(data, pos, close_pos + 2)
		}

		last_pos = close_pos + 3
		pos = string.find(data, "【", last_pos)
	end

	if last_pos <= string.len(data) then
		segments[#segments + 1] = {
			type = "trans",
			text = string.sub(data, last_pos, -1)
		}
	end

	line_trans = time_part .. level_part
	for _, seg in ipairs(segments) do
		if seg.type == "trans" then
			line_trans = line_trans .. luci.i18n.translate(seg.text)
		else
			line_trans = line_trans .. seg.text
		end
	end

	return line_trans
end

function process_status(name)
	local cmd = string.format("%s |grep '%s' |grep -v grep", fs.ps_cmd(), name)
	local result = SYS.exec(cmd)
	return result ~= nil and result ~= "" and not result:match("^%s*$")
end

local START_SCRIPT_PATTERNS = {
	["init"] = { "/etc/init.d/[o]penclash" },
	["openclash.sh"] = { "[o]penclash\\.sh", "/etc/init\\.d/[o]penclash" },
	["openclash_core.sh"] = { "[o]penclash_core\\.sh", "/etc/init\\.d/[o]penclash" },

}

local function stream_log_and_parse(reader)
	local buf = ""

	while true do
		local chunk = reader()
		if not chunk then break end
		buf = buf .. chunk
		while true do
			local nl = buf:find("\n")
			if not nl then break end
			local line = buf:sub(1, nl - 1)
			buf = buf:sub(nl + 1)
			line = line:gsub("^%s+", ""):gsub("%s+$", "")
			if line ~= "" then
				if line == "##FINISHED##" or line == "##CONTINUE##" then
					write_padded(line)
				else
					write_padded(trans_line(line))
				end
			end
		end
	end
	reader.kill()
end

function action_start()
	HTTP.prepare_content("text/plain; charset=utf-8")
	local logfile = "/tmp/openclash_start.log"
	local patterns = START_SCRIPT_PATTERNS[HTTP.formvalue("script")]
	if type(patterns) == "string" then
		patterns = { patterns }
	end

	local cmd
	if patterns then
		local pattern_cases = {}
		for idx, p in ipairs(patterns) do
			pattern_cases[#pattern_cases + 1] = string.format(
				"%d) %s | grep -v grep | grep \"%s\" | grep -v \"openclash_start\" | grep -c \"^\";;",
				idx, "$PS_CMD", p
			)
		end
		local check_fn = string.format(
			"check_liveness() { case \"$1\" in %s *) echo 0;; esac; }; ",
			table.concat(pattern_cases, " ")
		)
		cmd = string.format(
			"logfile='%s'; " ..
			check_fn ..
			"if [ \"$(ps --version 2>&1 | grep -c procps-ng)\" -eq 1 ]; then PS_CMD='ps -efw'; else PS_CMD='ps -w'; fi; " ..
			"bytes=$(wc -c < \"$logfile\" 2>/dev/null); bytes=${bytes:-0}; " ..
			"[ \"$bytes\" -gt 0 ] && tail -c +1 \"$logfile\" 2>/dev/null; " ..
			"seen=0; [ \"$bytes\" -gt 0 ] && seen=1; " ..
			"elapsed=0; i=1; miss=0; total=%d; " ..
			"while true; do " ..
			"new_bytes=$(wc -c < \"$logfile\" 2>/dev/null); new_bytes=${new_bytes:-0}; " ..
			"if [ \"$new_bytes\" -gt \"$bytes\" ] 2>/dev/null; then " ..
			"if [ \"$(tail -c 1 \"$logfile\" 2>/dev/null)\" = \"$(printf '\\n')\" ]; then " ..
			"tail -c +$((bytes + 1)) \"$logfile\" 2>/dev/null; bytes=$new_bytes; " ..
			"else tail -c +$((bytes + 1)) \"$logfile\" 2>/dev/null | awk '{ if (p) printf \"%%s\\n\", prev; prev = $0; p = 1 }'; " ..
			"bytes=$((new_bytes - $(tail -c +$((bytes + 1)) \"$logfile\" 2>/dev/null | awk 'END { print length($0) }'))); " ..
			"fi; seen=1; " ..
			"elif [ \"$new_bytes\" -lt \"$bytes\" ] 2>/dev/null; then " ..
			"if [ \"$(tail -c 1 \"$logfile\" 2>/dev/null)\" = \"$(printf '\\n')\" ]; then " ..
			"tail -c +1 \"$logfile\" 2>/dev/null; bytes=$new_bytes; " ..
			"else tail -c +1 \"$logfile\" 2>/dev/null | awk '{ if (p) printf \"%%s\\n\", prev; prev = $0; p = 1 }'; " ..
			"bytes=$((new_bytes - $(tail -c +1 \"$logfile\" 2>/dev/null | awk 'END { print length($0) }'))); " ..
			"fi; seen=1; " ..
			"fi; " ..
			"found=0; i=1; " ..
			"while [ \"$i\" -le \"$total\" ]; do " ..
			"liveness=$(check_liveness \"$i\"); " ..
			"if [ \"$liveness\" -gt 0 ] 2>/dev/null; then found=1; seen=1; break; fi; " ..
			"i=$((i + 1)); " ..
			"done; " ..
			"if [ \"$found\" = \"1\" ]; then miss=0; " ..
			"if [ \"$elapsed\" -ge 50 ]; then echo '##CONTINUE##'; exit 0; fi; " ..
			"else " ..
			"miss=$((miss + 1)); " ..
			"if [ \"$seen\" -eq 1 ] && [ \"$miss\" -ge 3 ]; then echo '##FINISHED##'; exit 0; fi; " ..
			"if [ \"$elapsed\" -ge 8 ]; then echo '##FINISHED##'; exit 0; fi; " ..
			"fi; " ..
			"sleep 1; elapsed=$((elapsed + 1)); " ..
			"done",
			logfile, #patterns
		)
	else
		cmd = string.format(
			"logfile='%s'; " ..
			"bytes=$(wc -c < \"$logfile\" 2>/dev/null); bytes=${bytes:-0}; " ..
			"[ \"$bytes\" -gt 0 ] && tail -c +1 \"$logfile\" 2>/dev/null; " ..
			"observed=0; [ \"$bytes\" -gt 0 ] && observed=1; " ..
			"elapsed=0; idle=0; " ..
			"while true; do " ..
			"new_bytes=$(wc -c < \"$logfile\" 2>/dev/null); new_bytes=${new_bytes:-0}; " ..
			"if [ \"$new_bytes\" -gt \"$bytes\" ] 2>/dev/null; then " ..
			"if [ \"$(tail -c 1 \"$logfile\" 2>/dev/null)\" = \"$(printf '\\n')\" ]; then " ..
			"tail -c +$((bytes + 1)) \"$logfile\" 2>/dev/null; bytes=$new_bytes; " ..
			"else tail -c +$((bytes + 1)) \"$logfile\" 2>/dev/null | awk '{ if (p) printf \"%%s\\n\", prev; prev = $0; p = 1 }'; " ..
			"bytes=$((new_bytes - $(tail -c +$((bytes + 1)) \"$logfile\" 2>/dev/null | awk 'END { print length($0) }'))); " ..
			"fi; observed=1; idle=0; " ..
			"elif [ \"$new_bytes\" -lt \"$bytes\" ] 2>/dev/null; then " ..
			"if [ \"$(tail -c 1 \"$logfile\" 2>/dev/null)\" = \"$(printf '\\n')\" ]; then " ..
			"tail -c +1 \"$logfile\" 2>/dev/null; bytes=$new_bytes; " ..
			"else tail -c +1 \"$logfile\" 2>/dev/null | awk '{ if (p) printf \"%%s\\n\", prev; prev = $0; p = 1 }'; " ..
			"bytes=$((new_bytes - $(tail -c +1 \"$logfile\" 2>/dev/null | awk 'END { print length($0) }'))); " ..
			"fi; observed=1; idle=0; " ..
			"else idle=$((idle + 1)); fi; " ..
			"if [ \"$observed\" -eq 1 ] && [ \"$idle\" -ge 10 ]; then echo '##FINISHED##'; exit 0; fi; " ..
			"if [ \"$elapsed\" -ge 50 ]; then echo '##FINISHED##'; exit 0; fi; " ..
			"if [ \"$observed\" -eq 0 ] && [ \"$elapsed\" -ge 3 ]; then echo '##FINISHED##'; exit 0; fi; " ..
			"sleep 1; elapsed=$((elapsed + 1)); " ..
			"done",
			logfile
		)
	end

	local reader = ltn12_popen(cmd)
	if not reader then return end

	stream_log_and_parse(reader)
end

function action_update()
	HTTP.prepare_content("application/json")
	HTTP.write_json({
		coremodel = coremodel(),
		corever = corever(),
		release_branch = release_branch(),
		smart_enable = smart_enable(),
		oix_core = is_oix(),
		pkg_type = fs.pkg_type(),
		coremetacv = coremetacv(),
		opcv = opcv(),
		github_address_mod = fs.uci_get_config("config", "github_address_mod") or "0",
		cdn_list = fs.cdn_list();
	})
end

function action_save_github_address_mod()
	local value = HTTP.formvalue("value") or ""
	uci:set("openclash", "config", "github_address_mod", value)
	uci:commit("openclash")
	HTTP.prepare_content("application/json")
	HTTP.write_json({
		success = true;
	})
end

function action_save_custom_addr()
	local addr = HTTP.formvalue("addr") or ""
	addr = addr:gsub("^%s+", ""):gsub("%s+$", "")
	local success = false
	if addr ~= "" and #addr <= 256 and addr:match("^https?://%S+$") then
		local list = {}
		local seen = {}
		local custom = uci:get("openclash", "config", "github_addr_custom")
		if type(custom) == "table" then
			for _, v in ipairs(custom) do
				if v ~= "" and not seen[v] then
					seen[v] = true
					list[#list + 1] = v
				end
			end
		elseif type(custom) == "string" then
			for v in custom:gmatch("%S+") do
				if not seen[v] then
					seen[v] = true
					list[#list + 1] = v
				end
			end
		end
		if not seen[addr] then
			list[#list + 1] = addr
			uci:set_list("openclash", "config", "github_addr_custom", list)
			uci:commit("openclash")
		end
		success = true
	end
	HTTP.prepare_content("application/json")
	HTTP.write_json({
		success = success;
	})
end

function action_last_version()
	HTTP.prepare_content("application/json")
	HTTP.write_json({
		corelv = corelv(),
		oplv = oplv();
	})
end

function action_opupdate()
	return ax6_submit()
end

function action_check_core()
	HTTP.prepare_content("application/json")
	HTTP.write_json({
		core_status = check_core();
	})
end

function action_coreupdate()
	HTTP.prepare_content("application/json")
	HTTP.write_json({
		coreup = coreup();
	})
end

function action_close_all_connection()
	return SYS.call("sh /usr/share/openclash/openclash_history_get.sh 'close_all_conection'")
end

function action_reload_firewall()
	return SYS.call("/etc/init.d/openclash reload 'manual' >/dev/null 2>&1 &")
end

function action_download_rule()
	HTTP.prepare_content("application/json")
	HTTP.write_json({
		rule_download_status = download_rule();
	})
end

function action_refresh_log()
	HTTP.prepare_content("application/json")
	local logfile = "/tmp/openclash.log"
	local log_len = tonumber(HTTP.formvalue("log_len")) or 0
	local core_refresh = HTTP.formvalue("core_refresh") == "true"

	if not fs.access(logfile) then
		HTTP.write_json({
			len = 0,
			update = false,
			core_log = "",
			oc_log = ""
		})
		return
	end

	local total_lines = tonumber(SYS.exec("wc -l < " .. logfile)) or 0

	if total_lines == log_len and log_len > 0 then
		HTTP.write_json({
			len = total_lines,
			update = false,
			core_log = "",
			oc_log = ""
		})
		return
	end

	local exclude_pattern = "UDP%-Receive%-Buffer%-Size|^Sec%-Fetch%-Mode|^User%-Agent|^Access%-Control|^Accept|^Origin|^Referer|^Connection|^Pragma|^Cache%-"
	local core_pattern = "level=|^time="
	local limit = core_refresh and 2500 or 5000
	local start_line = (log_len > 0 and total_lines > log_len) and (log_len + 1) or 1
	local read_count = math.max(0, total_lines - start_line + 1)
	local core_raw, oc_raw
	local oc_truncated = false
	local core_truncated = false
	local core_log = ""
	local oc_log = ""

	local sed_range = string.format("sed -n '%d,%dp' '%s'", start_line, start_line + read_count - 1, logfile)

	local oc_cmd = string.format(
		"%s | grep -v -E '%s' | grep -v -E '%s' | tail -n %d",
		sed_range, exclude_pattern, core_pattern, limit + 1
	)

	oc_raw = SYS.exec(oc_cmd)

	if oc_raw and oc_raw ~= "" then
		local oc_logs = {}
		local oc_count = 0
		for line in oc_raw:gmatch("[^\n]+") do
			oc_count = oc_count + 1
			if not string.match(string.sub(line, 1, 19), "%d%d%d%d%-%d%d%-%d%d %d%d:%d%d:%d%d") then
				line = os.date("%Y-%m-%d %H:%M:%S") .. ' [Fatal] ' .. line
			end
			oc_logs[#oc_logs + 1] = trans_line(line)
		end

		oc_truncated = (oc_count > limit)
		if oc_truncated and #oc_logs > limit then
			local kept = {}
			for i = #oc_logs - limit + 1, #oc_logs do
				kept[#kept + 1] = oc_logs[i]
			end
			oc_logs = kept
		end
		oc_log = #oc_logs > 0 and table.concat(oc_logs, "\n") or ""
	end

	if core_refresh then
		local core_cmd = string.format(
			"%s | grep -v -E '%s' | grep -E '%s' | tail -n %d",
			sed_range, exclude_pattern, core_pattern, limit + 1
		)
		core_raw = SYS.exec(core_cmd)

		if core_raw and core_raw ~= "" then
			local _, core_count = core_raw:gsub("\n", "")
			if core_raw:sub(-1) ~= "\n" then
				core_count = core_count + 1
			end

			core_truncated = (core_count > limit)
			if core_truncated then
				core_log = core_raw:match("\n(.+)") or ""
				core_log = core_log:gsub("\n$", "")
			else
				core_log = core_raw:gsub("\n$", "")
			end
		end
	end

	if core_truncated and core_log ~= "" then
		core_log = "...\n" .. core_log
	end
	if oc_truncated and oc_log ~= "" then
		oc_log = "...\n" .. oc_log
	end

	HTTP.write_json({
		len = total_lines,
		update = true,
		core_log = core_log,
		oc_log = oc_log
	})
end

function action_del_log()
	local log_type = HTTP.formvalue("type")
	if log_type == "debug" then
		SYS.exec(": > /tmp/openclash_debug.log")
	else
		SYS.exec(": > /tmp/openclash.log")
	end
	return
end

function action_del_start_log()
	fs.writefile("/tmp/openclash_start.log", "")
end

function action_diag_connection()
	local addr = HTTP.formvalue("addr")
	if addr and (datatype.hostname(addr) or datatype.ipaddr(addr)) then
		local cmd = string.format("/usr/share/openclash/openclash_debug_getcon.lua %s", addr)
		HTTP.prepare_content("text/plain")
		local reader = ltn12_popen(cmd)
		if not reader then return end
		local buf = ""
		while true do
			local chunk = reader()
			if not chunk then break end
			buf = buf .. chunk
			while true do
				local nl = buf:find("\n")
				if not nl then break end
				local line = buf:sub(1, nl - 1)
				buf = buf:sub(nl + 1)
				write_padded(line)
			end
		end
		reader.kill()
		return
	end
	HTTP.status(500, "Bad address")
end

function action_diag_dns()
	local addr = HTTP.formvalue("addr")
	if addr and datatype.hostname(addr)then
		local cmd = string.format("/usr/share/openclash/openclash_debug_dns.lua %s", addr)
		HTTP.prepare_content("text/plain")
		local reader = ltn12_popen(cmd)
		if not reader then return end
		local buf = ""
		while true do
			local chunk = reader()
			if not chunk then break end
			buf = buf .. chunk
			while true do
				local nl = buf:find("\n")
				if not nl then break end
				local line = buf:sub(1, nl - 1)
				buf = buf:sub(nl + 1)
				write_padded(line)
			end
		end
		reader.kill()
		return
	end
	HTTP.status(500, "Bad address")
end

function action_gen_debug_logs()
	HTTP.prepare_content("text/plain; charset=utf-8")
	local logfile = "/tmp/openclash_debug.log"

	local cmd = string.format(
		"logfile='%s'; : > \"$logfile\"; " ..
		"/usr/share/openclash/openclash_debug.sh >/dev/null 2>&1 & DEBUG_PID=$!; " ..
		"bytes=0; elapsed=0; while true; do " ..
		"new_bytes=$(wc -c < \"$logfile\" 2>/dev/null); new_bytes=${new_bytes:-0}; " ..
		"if [ \"$new_bytes\" -gt \"$bytes\" ] 2>/dev/null; then " ..
		"if [ \"$(tail -c 1 \"$logfile\" 2>/dev/null)\" = \"$(printf '\\n')\" ]; then " ..
		"tail -c +$((bytes + 1)) \"$logfile\" 2>/dev/null; bytes=$new_bytes; " ..
		"else tail -c +$((bytes + 1)) \"$logfile\" 2>/dev/null | awk '{ if (p) printf \"%%s\\n\", prev; prev = $0; p = 1 }'; " ..
		"bytes=$((new_bytes - $(tail -c +$((bytes + 1)) \"$logfile\" 2>/dev/null | awk 'END { print length($0) }'))); " ..
		"fi; elapsed=0; fi; " ..
		"if ! kill -0 $DEBUG_PID 2>/dev/null; then " ..
		"exit 0; " ..
		"fi; sleep 1; elapsed=$((elapsed + 1)); " ..
		"if [ $elapsed -ge 60 ]; then exit 0; fi; done",
		logfile
	)
	local reader = ltn12_popen(cmd)
	if not reader then return end

	local buf = ""

	while true do
		local chunk = reader()
		if not chunk then break end
		buf = buf .. chunk
		while true do
			local nl = buf:find("\n")
			if not nl then break end
			local line = buf:sub(1, nl - 1)
			buf = buf:sub(nl + 1)
			write_padded(line)
		end
	end
	reader.kill()
end

function action_get_debug_logs()
	local logfile = "/tmp/openclash_debug.log"
	if not fs.access(logfile) then
		return
	end
	HTTP.prepare_content("text/plain; charset=utf-8")
	local reader = ltn12_popen("exec cat '" .. logfile .. "'")
	luci.ltn12.pump.all(reader, HTTP.write)
	reader.kill()
end

function action_backup()
	local config = SYS.call("cp /etc/config/openclash /etc/openclash/openclash >/dev/null 2>&1")
	local reader = ltn12_popen("exec tar -C '/etc/openclash/' -cz . 2>/dev/null")

	HTTP.header(
		'Content-Disposition', 'attachment; filename="Backup-OpenClash-%s-%s-%s.tar.gz"' %{
			device_name, device_arh, os.date("%Y-%m-%d-%H-%M-%S")
		})

	HTTP.prepare_content("application/x-targz")
	luci.ltn12.pump.all(reader, HTTP.write)
	reader.kill()
	SYS.call("rm -rf /etc/openclash/openclash >/dev/null 2>&1")
end

function action_backup_ex_core()
	local config = SYS.call("cp /etc/config/openclash /etc/openclash/openclash >/dev/null 2>&1")
	local reader = ltn12_popen("echo 'core' > /tmp/oc_exclude.txt && exec tar -C '/etc/openclash/' -X '/tmp/oc_exclude.txt' -cz . 2>/dev/null")

	HTTP.header(
		'Content-Disposition', 'attachment; filename="Backup-OpenClash-Exclude-Cores-%s-%s-%s.tar.gz"' %{
			device_name, device_arh, os.date("%Y-%m-%d-%H-%M-%S")
		})

	HTTP.prepare_content("application/x-targz")
	luci.ltn12.pump.all(reader, HTTP.write)
	reader.kill()
	SYS.call("rm -rf /etc/openclash/openclash >/dev/null 2>&1")
end

function action_backup_only_config()
	local reader = ltn12_popen("exec tar -C '/etc/openclash' -cz './config' 2>/dev/null")

	HTTP.header(
		'Content-Disposition', 'attachment; filename="Backup-OpenClash-Config-%s-%s-%s.tar.gz"' %{
			device_name, device_arh, os.date("%Y-%m-%d-%H-%M-%S")
		})

	HTTP.prepare_content("application/x-targz")
	luci.ltn12.pump.all(reader, HTTP.write)
	reader.kill()
end

function action_backup_only_core()
	local reader = ltn12_popen("exec tar -C '/etc/openclash' -cz './core' 2>/dev/null")

	HTTP.header(
		'Content-Disposition', 'attachment; filename="Backup-OpenClash-Cores-%s-%s-%s.tar.gz"' %{
			device_name, device_arh, os.date("%Y-%m-%d-%H-%M-%S")
		})

	HTTP.prepare_content("application/x-targz")
	luci.ltn12.pump.all(reader, HTTP.write)
	reader.kill()
end

function action_backup_only_rule()
	local reader = ltn12_popen("exec tar -C '/etc/openclash' -cz './rule_provider' 2>/dev/null")

	HTTP.header(
		'Content-Disposition', 'attachment; filename="Backup-OpenClash-Only-Rule-Provider-%s-%s-%s.tar.gz"' %{
			device_name, device_arh, os.date("%Y-%m-%d-%H-%M-%S")
		})

	HTTP.prepare_content("application/x-targz")
	luci.ltn12.pump.all(reader, HTTP.write)
	reader.kill()
end

function action_backup_only_proxy()
	local reader = ltn12_popen("exec tar -C '/etc/openclash' -cz './proxy_provider' 2>/dev/null")

	HTTP.header(
		'Content-Disposition', 'attachment; filename="Backup-OpenClash-Proxy-Provider-%s-%s-%s.tar.gz"' %{
			device_name, device_arh, os.date("%Y-%m-%d-%H-%M-%S")
		})

	HTTP.prepare_content("application/x-targz")
	luci.ltn12.pump.all(reader, HTTP.write)
	reader.kill()
end

function ltn12_popen(command)
	local fdi, fdo = nixio.pipe()
	if not fdi or not fdo then return nil end

	local pid = nixio.fork()

	if pid > 0 then
		fdo:close()
		local reaped = false

		local function pipe_read()
			local ok_r, buffer = pcall(try_read, fdi, 16384)
			if ok_r and buffer then
				return buffer
			end

			if not reaped then
				local ok_w, wpid = pcall(nixio.waitpid, pid, "nohang")
				if ok_w and wpid then
					reaped = true
				end
			end

			if reaped then
				local ok_l, last = pcall(try_read, fdi, 16384)
				if ok_l and last then
					return last
				end
				pcall(fdi.close, fdi)
				return nil
			else
				nixio.nanosleep(0, 50000000)
				return ""
			end
		end

		local function pipe_kill()
			if not reaped then
				pcall(nixio.kill, pid, nixio.const.SIGTERM)
				nixio.nanosleep(0, 100000000)
				pcall(nixio.kill, pid, nixio.const.SIGKILL)
				nixio.waitpid(pid)
				reaped = true
			end
			pcall(fdi.close, fdi)
		end

		-- Lua 5.1 does not allow setting fields on functions.
		-- Use a callable table: reader() invokes __call, reader.kill() is a table field.
		local wrapper = { kill = pipe_kill }
		setmetatable(wrapper, { __call = function(_, ...) return pipe_read(...) end })
		return wrapper
	elseif pid == 0 then
		nixio.dup(fdo, nixio.stdout)
		fdi:close()
		fdo:close()
		nixio.exec("/bin/sh", "-c", command)
		os.exit(127)
	else
		fdi:close()
		fdo:close()
		return nil
	end
end

function create_file()
	local leaf = HTTP.formvalue("filename")
	local path = HTTP.formvalue("filepath")
	local kind = ({["/etc/openclash/config/"]="config", ["/etc/openclash/proxy_provider/"]="proxy-provider",
	               ["/etc/openclash/rule_provider/"]="rule-provider"})[path]
	if not kind or not fs.ax6_name(leaf,true) or
	   SYS.call("/usr/sbin/ax6-guard-v2 oc-create " .. kind .. " " .. UTIL.shellquote(leaf) .. " >/dev/null 2>&1")~=0 then
		HTTP.status(409,"File creation refused")
		return
	end
	HTTP.status(200,"Created")
end

function rename_file()
	local new = HTTP.formvalue("new_file_name")
	local dir = HTTP.formvalue("file_path")
	local old = HTTP.formvalue("file_name")
	local kind = ({["/etc/openclash/config/"]="config", ["/etc/openclash/proxy_provider/"]="proxy-provider",
	               ["/etc/openclash/rule_provider/"]="rule-provider"})[dir]
	if not kind or not fs.ax6_name(old, true) or not fs.ax6_name(new, true) or
	   SYS.call("/usr/sbin/ax6-guard-v2 oc-rename " .. kind .. " " .. UTIL.shellquote(old) .. " " ..
	            UTIL.shellquote(new) .. " >/dev/null 2>&1") ~= 0 then
		HTTP.status(409, "File rename refused")
		return
	end
	if kind == "config" then fs.config_refs(old, new) end
	HTTP.status(200, "Rename File Successful")
end

-- The guarded profile cannot use router self-proxy. Its stream
-- checks cannot run and must not spawn a separate root shell.
local function ax6_stream_unavailable()
    HTTP.status(409, "Unsupported in guarded profile")
    HTTP.prepare_content("application/json")
    HTTP.write_json({status="unsupported", auto_ready=false})
end

function manual_stream_unlock_test()
    return ax6_stream_unavailable()
end

function all_proxies_stream_test()
    return ax6_stream_unavailable()
end

function action_announcement()
	if not fs.access("/tmp/openclash_announcement") or fs.readfile("/tmp/openclash_announcement") == "" or fs.mtime("/tmp/openclash_announcement") < (os.time() - 86400) then
		local HTTP_CODE = SYS.exec("curl -SsL -m 5 -w '%{http_code}' -o /tmp/openclash_announcement https://raw.githubusercontent.com/vernesong/OpenClash/dev/announcement 2>/dev/null")
		if HTTP_CODE ~= "200" then
			fs.unlink("/tmp/openclash_announcement")
		end
	end
	local info = SYS.exec("cat /tmp/openclash_announcement 2>/dev/null") or ""
	HTTP.prepare_content("application/json")
	HTTP.write_json({
		content = info;
	})
end

function action_myip_check()
	local result = {}
	local random = math.random(100000000)
	HTTP.prepare_content("text/plain; charset=utf-8")

	local services = {
		{
			name = "pcol",
			url = string.format("https://whois.pconline.com.cn/ipJson.jsp?json=true&z=%d", random),
			parser = function(data)
				if data and data ~= "" then
					-- json.parse tolerates GBK bytes in string values (JSON structure is ASCII)
					local ok, parsed = pcall(json.parse, data)
					if ok and parsed and parsed.ip then
						local geo_parts = {}
						if parsed.pro and parsed.pro ~= "" then
							table.insert(geo_parts, parsed.pro)
						end
						if parsed.city and parsed.city ~= "" then
							table.insert(geo_parts, parsed.city)
						end
						if parsed.addr and parsed.addr ~= "" then
							local isp = string.match(parsed.addr, "%s(%S+)$")
							if isp then
								table.insert(geo_parts, isp)
							end
						end
						local geo = table.concat(geo_parts, " ")
						return {
							ip = parsed.ip,
							geo = HTTP.urlencode(geo),
							raw = true
						}
					end
				end
				return nil
			end
		},
		{
			name = "ipip",
			url = string.format("http://myip.ipip.net?z=%d", random),
			parser = function(data)
				if data and data ~= "" then
					local ip = string.match(data, "当前 IP：([%x:%.]+)")
					local geo = string.match(data, "来自于：(.+)")

					if ip and geo then
						geo = string.gsub(geo, "%s+", " ")
						geo = string.gsub(geo, "^%s*(.-)%s*$", "%1")

						return {
							ip = ip,
							geo = geo
						}
					end
				end
				return nil
			end
		},
		{
			name = "ipsb",
			url = string.format("https://api.ip.sb/geoip?z=%d", random),
			parser = function(data)
				if data and data ~= "" then
					local ok, ipsb_json = pcall(json.parse, data)
					if ok and ipsb_json and ipsb_json.ip then
						local geo_parts = {}
						if ipsb_json.country and ipsb_json.country ~= "" then
							table.insert(geo_parts, ipsb_json.country)
						end
						if ipsb_json.isp and ipsb_json.isp ~= "" then
							table.insert(geo_parts, ipsb_json.isp)
						end

						return {
							ip = ipsb_json.ip,
							geo = table.concat(geo_parts, " ")
						}
					end
				end
				return nil
			end
		},
		{
			name = "ipify",
			url = string.format("https://api.ipify.org/?format=json&z=%d", random),
			parser = function(data)
				if data and data ~= "" then
					local ok, ipify_json = pcall(json.parse, data)
					if ok and ipify_json and ipify_json.ip then
						return {
							ip = ipify_json.ip,
							geo = ""
						}
					end
				end
				return nil
			end
		}
	}

	local function create_concurrent_query(service)
		local fdi, fdo = nixio.pipe()
		if not fdi or not fdo then
			return nil
		end

		local cmd = string.format(
			'curl -SsL -m 10 -A "%s" "%s" 2>/dev/null',
			fs.user_agent, service.url
		)

		local pid = nixio.fork()

		if pid > 0 then
			fdo:close()
			return {
				pid = pid,
				service_name = service.name,
				fdi = fdi,
				closed = false,
				reader = function()
					return try_read(fdi, 4096)
				end,
				close = function()
					if fdi and not fdi.closed then
						pcall(fdi.close, fdi)
						fdi.closed = true
					end
				end
			}
		elseif pid == 0 then
			nixio.dup(fdo, nixio.stdout)
			fdi:close()
			fdo:close()

			nixio.exec("/bin/sh", "-c", cmd)
		else
			if fdi then fdi:close() end
			if fdo then fdo:close() end
			return nil
		end
	end

	local queries = {}
	local pending_services = {}
	local MAX_CONCURRENT = 3

	for _, service in ipairs(services) do
		table.insert(pending_services, service)
	end

	for _ = 1, MAX_CONCURRENT do
		if #pending_services == 0 then break end
		local s = table.remove(pending_services, 1)
		local query = create_concurrent_query(s)
		if query then
			queries[s.name] = {
				query = query,
				parser = s.parser,
				data = ""
			}
		end
	end

	if next(queries) == nil then
		HTTP.prepare_content("application/json")
		HTTP.write_json({
			error = "Failed to create any queries"
		})
		return
	end

	local max_iterations = 150
	local iteration = 0
	local delay = 50000000
	local completed = {}

	while iteration < max_iterations do
		iteration = iteration + 1
		local new_queries = {}

		for name, info in pairs(queries) do
			if not completed[name] then
				local ok_w, wpid = pcall(nixio.waitpid, info.query.pid, "nohang")
				local ok_r, buffer = pcall(info.query.reader)

				if ok_r and buffer then
					info.data = info.data .. buffer
				end

				if ok_w and wpid then
					pcall(info.query.close)
					completed[name] = true

					local parsed_result = info.parser(info.data)
					if parsed_result then
						result[name] = parsed_result
						local ok_j, jdata = pcall(json.stringify, {
							service = name,
							ip = parsed_result.ip,
							geo = parsed_result.geo,
							raw = parsed_result.raw
						})
						if ok_j and jdata then write_padded(jdata) end
					end

					while #pending_services > 0 do
						local next_s = table.remove(pending_services, 1)
						local next_q = create_concurrent_query(next_s)
						if next_q then
							new_queries[next_s.name] = {
								query = next_q,
								parser = next_s.parser,
								data = ""
							}
							break
						end
					end
				else
					local ok_k, still_running = pcall(nixio.kill, info.query.pid, 0)
					if not (ok_k and still_running) then
						pcall(info.query.close)
						completed[name] = true

						local parsed_result = info.parser(info.data)
						if parsed_result then
							result[name] = parsed_result
							local ok_j, jdata = pcall(json.stringify, {
								service = name,
								ip = parsed_result.ip,
								geo = parsed_result.geo,
								raw = parsed_result.raw
							})
							if ok_j and jdata then write_padded(jdata) end
						end

						while #pending_services > 0 do
							local next_s = table.remove(pending_services, 1)
							local next_q = create_concurrent_query(next_s)
							if next_q then
								new_queries[next_s.name] = {
									query = next_q,
									parser = next_s.parser,
									data = ""
								}
								break
							end
						end
					end
				end
			end
		end

		for name, _ in pairs(queries) do
			if completed[name] then
				queries[name] = nil
			end
		end
		for name, info in pairs(new_queries) do
			queries[name] = info
		end

		if next(queries) == nil then
			break
		end

		nixio.nanosleep(0, delay)
		delay = math.min(delay * 2, 200000000)
	end

	for name, info in pairs(queries) do
		if not completed[name] then
			result[name] = { ip = "", geo = "", error = "timeout" }
			write_padded(json.stringify({ service = name, error = "timeout" }))
			pcall(nixio.kill, info.query.pid, nixio.const.SIGTERM)
			local reaped = false
			for _ = 1, 20 do
				local ok_w, wpid = pcall(nixio.waitpid, info.query.pid, "nohang")
				if ok_w and wpid then reaped = true break end
				local ok_k, alive = pcall(nixio.kill, info.query.pid, 0)
				if not (ok_k and alive) then
					pcall(nixio.waitpid, info.query.pid, 0)
					reaped = true
					break
				end
				nixio.nanosleep(0, 50000000)
			end
			if not reaped then
				pcall(nixio.kill, info.query.pid, nixio.const.SIGKILL)
				pcall(nixio.waitpid, info.query.pid, 0)
			end
			pcall(info.query.close)
		end
	end

	if result.ipify and result.ipify.ip and result.ipify.ip ~= "" then
		local geo_cmd = string.format(
			'curl -sL -m 10 --retry 2 -A "%s" "https://api.ip.sb/geoip/%s" 2>/dev/null',
			fs.user_agent, result.ipify.ip
		)
		local geo_data = SYS.exec(geo_cmd)

		if geo_data and geo_data ~= "" then
			local ok_geo, geo_json = pcall(json.parse, geo_data)
			if ok_geo and geo_json and geo_json.ip then
				local geo_parts = {}
				if geo_json.country and geo_json.country ~= "" then
					table.insert(geo_parts, geo_json.country)
				end
				if geo_json.isp and geo_json.isp ~= "" then
					table.insert(geo_parts, geo_json.isp)
				end
				local geo = table.concat(geo_parts, " ")
				result.ipify.geo = geo
				write_padded(json.stringify({ service = "ipify", geo = geo }))
			end
		end
	end

	write_padded(json.stringify({ complete = true }))
end

function latency_test(addr, on_result)
	local result = { success = false, response_time = 0, error = "" }

	if not addr then
		result.error = "Missing domain parameter"
		return result
	end

	if addr:match("^https?://") then
		addr = addr:gsub("^https?://([^/]+)/?.*$", "%1")
	end

	local urls = {}
	table.insert(urls, "https://" .. addr .. "/favicon.ico")
	table.insert(urls, "https://" .. addr)

	local queries = {}
	for _, test_url in ipairs(urls) do
		local fdi, fdo = nixio.pipe()
		if fdi and fdo then
			local cmd = string.format(
				'curl -sI -m 10 --connect-timeout 3 -w "%%{http_code},%%{time_total},%%{time_connect},%%{time_appconnect}" "%s" -o /dev/null 2>/dev/null',
				test_url
			)
			local pid = nixio.fork()
			if pid > 0 then
				fdo:close()
				table.insert(queries, { pid = pid, fdi = fdi, data = "" })
			elseif pid == 0 then
				nixio.dup(fdo, nixio.stdout)
				fdi:close()
				fdo:close()
				nixio.exec("/bin/sh", "-c", cmd)
			else
				if fdi then fdi:close() end
				if fdo then fdo:close() end
			end
		end
	end

	local function parse_output(data)
		if not data or data == "" then
			return nil, "No response"
		end
		local http_code, time_total, time_connect, time_appconnect =
			data:match("(%d+),([%d%.]+),([%d%.]+),([%d%.]+)")
		if not http_code then
			http_code, time_total, time_appconnect = data:match("(%d+),([%d%.]+),([%d%.]+)")
		end
		if http_code and tonumber(http_code) then
			local code = tonumber(http_code)
			local rt = 0
			if time_appconnect and tonumber(time_appconnect) > 0 then
				rt = math.floor(tonumber(time_appconnect) * 1000)
			elseif time_connect and tonumber(time_connect) > 0 then
				rt = math.floor(tonumber(time_connect) * 1000)
			else
				rt = math.floor((tonumber(time_total) or 0) * 1000)
			end
			if (code >= 200 and code < 400) or code == 403 or code == 404 then
				return rt, nil
			else
				return rt, "HTTP " .. code
			end
		end
		return nil, "Invalid response"
	end

	local completed = {}
	local delay = 50000000
	local max_iter = 140
	local iter = 0
	local first_success = nil
	local last_failure = { response_time = 0, error = "No response" }

	while iter < max_iter do
		iter = iter + 1
		for i, q in ipairs(queries) do
			if not completed[i] then
				local ok_r, buf = pcall(try_read, q.fdi, 4096)
				if ok_r and buf then q.data = q.data .. buf end
				local ok_w, wpid = pcall(nixio.waitpid, q.pid, "nohang")
				if ok_w and wpid then
					while true do
						local ok_b, b = pcall(try_read, q.fdi, 4096)
						if not ok_b or not b then break end
						q.data = q.data .. b
					end
					pcall(q.fdi.close, q.fdi)
					completed[i] = true
					local rt, err = parse_output(q.data)
					if rt and not err then
						if not first_success then
							first_success = rt
						end
					else
						last_failure.response_time = rt or 0
						last_failure.error = err or "No response"
					end
				else
					local ok_k, alive = pcall(nixio.kill, q.pid, 0)
					if not (ok_k and alive) then
						while true do
							local ok_b, b = pcall(try_read, q.fdi, 4096)
							if not ok_b or not b then break end
							q.data = q.data .. b
						end
						pcall(q.fdi.close, q.fdi)
						completed[i] = true
						local rt, err = parse_output(q.data)
						if rt and not err then
							if not first_success then
								first_success = rt
							end
						else
							last_failure.response_time = rt or 0
							last_failure.error = err or "No response"
						end
					end
				end
			end
		end

		if first_success then
			for i, q in ipairs(queries) do
				if not completed[i] then
					pcall(nixio.kill, q.pid, nixio.const.SIGTERM)
					local reaped = false
					for _ = 1, 20 do
						local ok_w, wpid = pcall(nixio.waitpid, q.pid, "nohang")
						if ok_w and wpid then reaped = true break end
						local ok_k, alive = pcall(nixio.kill, q.pid, 0)
						if not (ok_k and alive) then
							pcall(nixio.waitpid, q.pid, 0)
							reaped = true
							break
						end
						nixio.nanosleep(0, 50000000)
					end
					if not reaped then
						pcall(nixio.kill, q.pid, nixio.const.SIGKILL)
						pcall(nixio.waitpid, q.pid, 0)
					end
					pcall(q.fdi.close, q.fdi)
				end
			end
			result.success = true
			result.response_time = first_success
			result.error = ""
			if on_result then on_result(result) end
			return result
		end

		local remaining = 0
		for i, _ in ipairs(queries) do
			if not completed[i] then remaining = remaining + 1 end
		end
		if remaining == 0 then break end

		nixio.nanosleep(0, delay)
		delay = math.min(delay * 2, 200000000)
	end

	for i, q in ipairs(queries) do
		if not completed[i] then
			pcall(nixio.kill, q.pid, nixio.const.SIGTERM)
			local reaped = false
			for _ = 1, 20 do
				local ok_w, wpid = pcall(nixio.waitpid, q.pid, "nohang")
				if ok_w and wpid then reaped = true break end
				local ok_k, alive = pcall(nixio.kill, q.pid, 0)
				if not (ok_k and alive) then
					pcall(nixio.waitpid, q.pid, 0)
					reaped = true
					break
				end
				nixio.nanosleep(0, 50000000)
			end
			if not reaped then
				pcall(nixio.kill, q.pid, nixio.const.SIGKILL)
				pcall(nixio.waitpid, q.pid, 0)
			end
			pcall(q.fdi.close, q.fdi)
		end
	end

	result.success = false
	result.response_time = last_failure.response_time
	result.error = last_failure.error
	if on_result then on_result(result) end
	return result
end

function action_unlock_check()
    return ax6_stream_unavailable()
end

function action_unlock_services()
    if HTTP.formvalue("services") then return ax6_stream_unavailable() end
    HTTP.prepare_content("application/json")
    HTTP.write_json({services={},enable=false,auto_ready=false})
end

function action_website_check()
	local domains_raw = HTTP.formvalue("domains")
	local domain = HTTP.formvalue("domain")

	local domain_list = {}
	if domains_raw and domains_raw ~= "" then
		for d in domains_raw:gmatch("[^,]+") do
			d = d:gsub("^%s+", ""):gsub("%s+$", "")
			if d ~= "" then domain_list[#domain_list + 1] = d end
		end
	elseif domain and domain ~= "" then
		domain_list[#domain_list + 1] = domain
	end

	if #domain_list == 0 then
		HTTP.prepare_content("application/json")
		HTTP.write_json({
			success = false,
			response_time = 0,
			error = "Missing domain parameter"
		})
		return
	end

	HTTP.prepare_content("text/plain; charset=utf-8")

	if #domain_list == 1 then
		latency_test(domain_list[1], function(r)
			write_padded(json.stringify(r))
		end)
		return
	end

	local MAX_CONCURRENT_DOMAINS = 2
	local pending_domains = {}
	for _, d in ipairs(domain_list) do
		table.insert(pending_domains, d)
	end

	local function launch_domain(d)
		local urls = {
			"https://" .. d .. "/favicon.ico",
			"https://" .. d
		}
		local sub_queries = {}
		for _, test_url in ipairs(urls) do
			local fdi, fdo = nixio.pipe()
			if fdi and fdo then
				local cmd = string.format(
					'curl -sI -m 10 --connect-timeout 3 -w "%%{http_code},%%{time_total},%%{time_connect},%%{time_appconnect}" "%s" -o /dev/null 2>/dev/null',
					test_url
				)
				local pid = nixio.fork()
				if pid > 0 then
					fdo:close()
					sub_queries[#sub_queries + 1] = { pid = pid, fdi = fdi, data = "", done = false }
				elseif pid == 0 then
					nixio.dup(fdo, nixio.stdout)
					fdi:close()
					fdo:close()
					nixio.exec("/bin/sh", "-c", cmd)
				else
					if fdi then fdi:close() end
					if fdo then fdo:close() end
				end
			end
		end
		return sub_queries
	end

	local function kill_domain_queries(sub_queries)
		for _, sq in ipairs(sub_queries) do
			if not sq.done then
				pcall(nixio.kill, sq.pid, nixio.const.SIGTERM)
				local reaped = false
				for _ = 1, 20 do
					local ok_w, wpid = pcall(nixio.waitpid, sq.pid, "nohang")
					if ok_w and wpid then reaped = true break end
					local ok_k, alive = pcall(nixio.kill, sq.pid, 0)
					if not (ok_k and alive) then
						pcall(nixio.waitpid, sq.pid, 0)
						reaped = true
						break
					end
					nixio.nanosleep(0, 50000000)
				end
				if not reaped then
					pcall(nixio.kill, sq.pid, nixio.const.SIGKILL)
					pcall(nixio.waitpid, sq.pid, 0)
				end
				pcall(sq.fdi.close, sq.fdi)
				sq.done = true
			end
		end
	end

	local function parse_latency(data)
		if not data or data == "" then return nil, "No response" end
		local http_code, time_total, time_connect, time_appconnect =
			data:match("(%d+),([%d%.]+),([%d%.]+),([%d%.]+)")
		if not http_code then
			http_code, time_total, time_appconnect = data:match("(%d+),([%d%.]+),([%d%.]+)")
		end
		if http_code and tonumber(http_code) then
			local code = tonumber(http_code)
			local rt = 0
			if time_appconnect and tonumber(time_appconnect) > 0 then
				rt = math.floor(tonumber(time_appconnect) * 1000)
			elseif time_connect and tonumber(time_connect) > 0 then
				rt = math.floor(tonumber(time_connect) * 1000)
			else
				rt = math.floor((tonumber(time_total) or 0) * 1000)
			end
			if (code >= 200 and code < 400) or code == 403 or code == 404 then
				return rt, nil
			else
				return rt, "HTTP " .. code
			end
		end
		return nil, "Invalid response"
	end

	local function check_sub_query(sq)
		local ok_r, buf = pcall(try_read, sq.fdi, 4096)
		if ok_r and buf then sq.data = sq.data .. buf end
		local ok_w, wpid = pcall(nixio.waitpid, sq.pid, "nohang")
		if ok_w and wpid then
			while true do
				local ok_b, b = pcall(try_read, sq.fdi, 4096)
				if not ok_b or not b then break end
				sq.data = sq.data .. b
			end
			pcall(sq.fdi.close, sq.fdi)
			sq.done = true
			return parse_latency(sq.data)
		else
			local ok_k, alive = pcall(nixio.kill, sq.pid, 0)
			if not (ok_k and alive) then
				while true do
					local ok_b, b = pcall(try_read, sq.fdi, 4096)
					if not ok_b or not b then break end
					sq.data = sq.data .. b
				end
				pcall(sq.fdi.close, sq.fdi)
				sq.done = true
				return parse_latency(sq.data)
			end
		end
		return nil, nil  -- still running
	end

	local active_domains = {}  -- { [domain] = { sub_queries, domain_done } }
	local domains_completed = {}
	local delay = 50000000
	local max_iter = 150
	local iter = 0

	while #pending_domains > 0 and #active_domains < MAX_CONCURRENT_DOMAINS do
		local d = table.remove(pending_domains, 1)
		local sqs = launch_domain(d)
		if #sqs > 0 then
			active_domains[d] = { sub_queries = sqs, domain_done = false }
		else
			domains_completed[d] = true
			write_padded(json.stringify({ domain = d, success = false, response_time = 0, error = "Failed to launch" }))
		end
	end

	while iter < max_iter do
		iter = iter + 1

		for d, ad in pairs(active_domains) do
			if not ad.domain_done then
				local first_success_result = nil
				local last_failure_result = nil
				local all_done = true

				for _, sq in ipairs(ad.sub_queries) do
					if not sq.done then
						local rt, err = check_sub_query(sq)
						if rt and not err then
							first_success_result = { success = true, response_time = rt, error = "" }
						elseif rt or err then
							last_failure_result = { success = false, response_time = rt or 0, error = err or "No response" }
						else
							all_done = false
						end
					end
				end

				if first_success_result or all_done then
					ad.domain_done = true
					domains_completed[d] = true
					kill_domain_queries(ad.sub_queries)

					local result = first_success_result or last_failure_result or { success = false, response_time = 0, error = "No response" }
					result.domain = d
					write_padded(json.stringify(result))

					while #pending_domains > 0 do
						local next_d = table.remove(pending_domains, 1)
						local sqs = launch_domain(next_d)
						if #sqs > 0 then
							active_domains[next_d] = { sub_queries = sqs, domain_done = false }
							break
						else
							domains_completed[next_d] = true
							write_padded(json.stringify({ domain = next_d, success = false, response_time = 0, error = "Failed to launch" }))
						end
					end
				end
			end
		end

		local all_done = true
		for _, d in ipairs(domain_list) do
			if not domains_completed[d] then all_done = false; break end
		end
		if all_done then break end

		nixio.nanosleep(0, delay)
		delay = math.min(delay * 2, 200000000)
	end

	for d, ad in pairs(active_domains) do
		if not domains_completed[d] then
			kill_domain_queries(ad.sub_queries)
			domains_completed[d] = true
			write_padded(json.stringify({ domain = d, success = false, response_time = 0, error = "timeout" }))
		end
	end

	for _, d in ipairs(pending_domains) do
		write_padded(json.stringify({ domain = d, success = false, response_time = 0, error = "timeout" }))
	end
end

function action_version_history()
	local branch = HTTP.formvalue("branch") or "master"
	local force = HTTP.formvalue("force") == "1"
	local parsed = ov.fetch_version_history(branch, force)

	HTTP.prepare_content("text/plain; charset=utf-8")
	if parsed.plugin then
		for _, entry in ipairs(parsed.plugin) do
			entry.type = "plugin"
			write_padded(json.stringify(entry))
		end
	end
	if parsed.core_meta then
		for _, entry in ipairs(parsed.core_meta) do
			entry.type = "core_meta"
			write_padded(json.stringify(entry))
		end
	end
	if parsed.core_smart then
		for _, entry in ipairs(parsed.core_smart) do
			entry.type = "core_smart"
			write_padded(json.stringify(entry))
		end
	end
	local complete_line = {complete = true}
	if parsed.error then
		complete_line.error = parsed.error
	end
	write_padded(json.stringify(complete_line))
end

-- action_cdn_info: stream per-CDN plugin/core version + latency via forked
-- subprocesses (text/plain JSON-lines, one line per CDN + a complete line).
-- LuCI ucode-bridge caveats that were fixed here:
--   * fork children must not call uci/fs.uci_get_config (inherits the parent
--     uci lock -> deadlock); build all URLs and the shell cmd in the parent.
--   * children must do zero Lua work and exec immediately, otherwise the
--     leftover LuCI/ucode runtime renders a 500 page into the pipe.
--   * MAX_CONCURRENT=4; curl -m 5 and max_iter=250: the poll loop waits at
--     most ~50s (delay ramps 50ms->200ms), covering 15 CDNs / 4 waves x 15s
--     (2 curls + core fallback at 5s each), still within the uhttpd 60s
--     script_timeout; core curl falls back to raw.githubusercontent.com
--     when the CDN fails.
function action_cdn_info()
	HTTP.prepare_content("text/plain; charset=utf-8")
	local cdns_raw = HTTP.formvalue("addrs")
	local branch = HTTP.formvalue("branch") or "dev"
	local plugin_ver = HTTP.formvalue("plugin_ver") or ""
	local core_ver = HTTP.formvalue("core_ver") or ""

	if not cdns_raw or cdns_raw == "" then
		write_padded('{"complete":true,"error":"Missing addrs parameter"}')
		return
	end

	local cdns = {}
	local seen = {}
	for c in cdns_raw:gmatch("[^,]+") do
		c = c:gsub("^%s+", ""):gsub("%s+$", "")
		if c ~= "" and not seen[c] then
			seen[c] = true
			table.insert(cdns, c)
		end
	end

	if #cdns == 0 then
		write_padded('{"complete":true,"error":"No valid CDNs"}')
		return
	end

	-- Read cache (skip if forced refresh)
	local force = HTTP.formvalue("force") == "1"
	local merge = HTTP.formvalue("merge") == "1"
	local cur_oix = is_oix()
	local function version_ident(v)
		if v ~= "" and v ~= "__latest__" then return v end
		return nil
	end
	local p_ident = version_ident(plugin_ver)
	local c_ident = version_ident(core_ver)
	local ver_key
	if p_ident and c_ident then
		ver_key = (p_ident == c_ident) and p_ident or (p_ident .. "_" .. c_ident)
	elseif p_ident then
		ver_key = p_ident
	elseif c_ident then
		ver_key = c_ident
	else
		ver_key = "latest"
	end
	local cache_key = branch .. "_" .. ver_key
	local cache_file = "/tmp/openclash_cdn_info.json"
	local parsed_cache = nil
	if fs.access(cache_file) then
		local cached = fs.readfile(cache_file)
		if cached then
			local ok, parsed = pcall(json.parse, cached)
			if ok and parsed and type(parsed) == "table" then
				local entry = parsed[cache_key]
				if entry and entry.cached_at and entry.oix == cur_oix then
					local ttl = entry.cache_ttl or 300
					if (os.time() - entry.cached_at) < ttl then
						parsed_cache = entry
					end
				end
			end
		end
	end

	if not force and not merge and parsed_cache then
		if parsed_cache.result then
			for cdn, info in pairs(parsed_cache.result) do
				info.addr = cdn
				write_padded(json.stringify(info))
			end
		end
		local complete_line = {complete = true}
		if parsed_cache.result and parsed_cache.result.error then
			complete_line.error = parsed_cache.result.error
		end
		write_padded(json.stringify(complete_line))
		return
	end

	local function classify_cdn(url)
		if not url or url == "" then return "raw" end
		if url:match("raw%.githubusercontent%.com") then return "raw" end
		if url:match("jsdelivr") or url:match("fastly") or url:match("testingcf") then return "jsdelivr" end
		if url:match("dl%.dler%.io") then return "dler" end
		return "proxy"
	end

	local function build_version_url(cdn, file_type)
		if file_type == "core" and is_oix() then
			local oix_version = "https://github.com/vernesong/mihomo-oix/releases/download/Pre-Alpha/version.txt"
			local oix_dler = "https://dl.dler.io/mihomo-oix/version.txt?tag=Pre-Alpha"
			local ctype = classify_cdn(cdn)
			if ctype == "dler" then
				return oix_dler
			elseif ctype == "proxy" then
				return cdn .. oix_version
			elseif ctype == "jsdelivr" then
				return oix_dler
			end
			return oix_version
		end

		local file = file_type == "plugin" and branch .. "/version" or branch .. "/core_version"
		local ref
		if file_type == "plugin" then
			ref = (plugin_ver ~= "" and plugin_ver ~= "__latest__") and plugin_ver or "package"
		else
			ref = (core_ver ~= "" and core_ver ~= "__latest__") and core_ver or "core"
		end
		local ctype = classify_cdn(cdn)

		if ctype == "raw" then
			return "https://raw.githubusercontent.com/vernesong/OpenClash/" .. ref .. "/" .. file
		elseif ctype == "jsdelivr" then
			return cdn .. "gh/vernesong/OpenClash@" .. ref .. "/" .. file
		else
			return cdn .. "https://raw.githubusercontent.com/vernesong/OpenClash/" .. ref .. "/" .. file
		end
	end

	local function parse_cdn_data(data)
		if not data or data == "" then return nil end
		local ok, parsed = pcall(json.parse, data)
		if not ok or not parsed or type(parsed) ~= "table" then return nil end
		if parsed.plugin_ver and not ov.is_valid_version(parsed.plugin_ver) then parsed.plugin_ver = "" end
		if parsed.core_meta_ver and not ov.is_valid_version(parsed.core_meta_ver) then parsed.core_meta_ver = "" end
		if parsed.core_smart_ver and not ov.is_valid_version(parsed.core_smart_ver) then parsed.core_smart_ver = "" end
		return parsed
	end

	local queries = {}
	local result = {}
	local pending_cdns = {}
	local MAX_CONCURRENT = 4
	local active = 0
	local completed = {}
	local delay = 50000000
	local max_iter = 250
	local iter = 0

	local oix_mode, oix_core_ver, oix_core_error = ov.prepare_oix_cdn_data(force)

	if merge and parsed_cache and parsed_cache.result then
		for cdn, info in pairs(parsed_cache.result) do
			if seen[cdn] and type(info) == "table" and not result[cdn] then
				result[cdn] = info
				result[cdn].addr = cdn
				write_padded(json.stringify(info))
			end
		end
	end

	for _, cdn in ipairs(cdns) do
		if not result[cdn] then
			table.insert(pending_cdns, cdn)
		end
	end

	local function launch_cdn(cdn)
		pcall(io.flush)
		local plugin_url = build_version_url(cdn, "plugin")
		local core_url = build_version_url(cdn, "core")
		local raw_core_url = ""
		if not is_oix() then
			local raw_ref = (core_ver ~= "" and core_ver ~= "__latest__") and core_ver or "core"
			raw_core_url = "https://raw.githubusercontent.com/vernesong/OpenClash/" .. raw_ref .. "/" .. branch .. "/core_version"
		end
		local cmd = string.format([[
PLUGIN_VER=""
CORE_META_VER="%s"
CORE_SMART_VER=""
CORE_ERR="%s"
OIX_MODE="%s"
RAW_CORE_URL="%s"
LATENCY="null"

PLUGIN_RAW=$(curl -sL -m 5 -w '\n%%{http_code} %%{time_starttransfer}' "%s" 2>/dev/null)
P_EXIT=$?

if [ $P_EXIT -eq 0 ] && [ -n "$PLUGIN_RAW" ]; then
	P_CODE=$(echo "$PLUGIN_RAW" | tail -1 | awk '{print $1}')
	P_TIME=$(echo "$PLUGIN_RAW" | tail -1 | awk '{printf "%%d", $2 * 1000}')
	if [ "$P_CODE" -ge 200 ] 2>/dev/null && [ "$P_CODE" -lt 400 ] 2>/dev/null && [ "$P_TIME" -gt 0 ] 2>/dev/null; then
		PLUGIN_VER=$(echo "$PLUGIN_RAW" | sed '$d' | head -1 | tr -d '\n\r')
		LATENCY=$P_TIME
	else
		[ "$P_CODE" = "404" ] && LATENCY=-3 || LATENCY=-2
	fi
elif [ $P_EXIT -ne 0 ]; then
	LATENCY=-1
else
	LATENCY=-2
fi

CORE_RAW=$(curl -sL -m 5 -w '\n%%{http_code} %%{time_starttransfer}' "%s" 2>/dev/null)
C_EXIT=$?
if [ $C_EXIT -ne 0 ] && [ -n "$RAW_CORE_URL" ]; then
	CORE_RAW=$(curl -sL -m 5 -w '\n%%{http_code} %%{time_starttransfer}' "$RAW_CORE_URL" 2>/dev/null)
	C_EXIT=$?
fi

if [ $C_EXIT -eq 0 ] && [ -n "$CORE_RAW" ]; then
	C_CODE=$(echo "$CORE_RAW" | tail -1 | awk '{print $1}')
	C_TIME=$(echo "$CORE_RAW" | tail -1 | awk '{printf "%%d", $2 * 1000}')
	if [ "$C_CODE" -ge 200 ] 2>/dev/null && [ "$C_CODE" -lt 400 ] 2>/dev/null && [ "$C_TIME" -gt 0 ] 2>/dev/null; then
		CORE_META_VER=$(echo "$CORE_RAW" | sed '$d' | sed -n '1p' | tr -d '\n\r')
		CORE_SMART_VER=$(echo "$CORE_RAW" | sed '$d' | sed -n '2p' | tr -d '\n\r')
		CORE_ERR=""
		if [ "$LATENCY" = "null" ] || [ "$C_TIME" -lt "$LATENCY" ] 2>/dev/null; then
			LATENCY=$C_TIME
		fi
	elif [ "$LATENCY" != "null" ] && [ "$LATENCY" != "-3" ]; then
		CORE_ERR="denied"
	else
		[ "$C_CODE" = "404" ] && LATENCY=-3 || LATENCY=-2
		CORE_ERR="denied"
	fi
elif [ $C_EXIT -ne 0 ]; then
	[ "$LATENCY" = "null" ] && LATENCY=-1
	CORE_ERR="timeout"
else
	[ "$LATENCY" = "null" ] && LATENCY=-2
	CORE_ERR="denied"
fi

printf '{"plugin_ver":"%%s","core_meta_ver":"%%s","core_smart_ver":"%%s","latency":%%s,"core_error":"%%s"}\n' \
	"$PLUGIN_VER" "$CORE_META_VER" "$CORE_SMART_VER" "${LATENCY:-null}" "$CORE_ERR"
]], oix_core_ver, oix_core_error, oix_mode and "1" or "0", raw_core_url, plugin_url, core_url)
		local fdi, fdo = nixio.pipe()
		if fdi and fdo then
			local pid = nixio.fork()
			if pid > 0 then
				fdo:close()
				queries[cdn] = { pid = pid, fdi = fdi, data = "" }
				active = active + 1
			elseif pid == 0 then
				nixio.dup(fdo, nixio.stdout)
				fdi:close()
				fdo:close()
				nixio.exec("/bin/sh", "-c", cmd)
			else
				if fdi then fdi:close() end
				if fdo then fdo:close() end
			end
		end
	end

	while active < MAX_CONCURRENT do
		local next_cdn = nil
		for i, cdn in ipairs(pending_cdns) do
			if not completed[cdn] then
				next_cdn = cdn
				table.remove(pending_cdns, i)
				break
			end
		end
		if not next_cdn then break end
		launch_cdn(next_cdn)
	end

	if next(queries) == nil then
		if next(result) == nil then
			write_padded('{"complete":true,"error":"Failed to create queries"}')
			return
		end
	end

	iter = 0

	while iter < max_iter do
		iter = iter + 1

		for cdn, q in pairs(queries) do
			if not completed[cdn] then
				local ok_r, buf = pcall(try_read, q.fdi, 4096)
				if ok_r and buf then q.data = q.data .. buf end
				local ok_w, wpid = pcall(nixio.waitpid, q.pid, "nohang")
				if ok_w and wpid then
					while true do
						local ok_b, b = pcall(try_read, q.fdi, 4096)
						if not ok_b or not b then break end
						q.data = q.data .. b
					end
					pcall(q.fdi.close, q.fdi)
					completed[cdn] = true
					active = active - 1
					local parsed = parse_cdn_data(q.data)
					if parsed then result[cdn] = parsed end
					if not result[cdn] then
						result[cdn] = { plugin_ver = "", core_meta_ver = "", latency = -1 }
					end
					result[cdn].addr = cdn
					local ok_j, jdata = pcall(json.stringify, result[cdn])
					if ok_j and jdata then write_padded(jdata) end
					queries[cdn] = nil
				else
					local ok_k, alive = pcall(nixio.kill, q.pid, 0)
					if not (ok_k and alive) then
						while true do
							local ok_b, b = pcall(try_read, q.fdi, 4096)
							if not ok_b or not b then break end
							q.data = q.data .. b
						end
						pcall(q.fdi.close, q.fdi)
						completed[cdn] = true
						active = active - 1
						local parsed = parse_cdn_data(q.data)
						if parsed then result[cdn] = parsed end
						if not result[cdn] then
							result[cdn] = { plugin_ver = "", core_meta_ver = "", latency = -1 }
						end
						result[cdn].addr = cdn
						local ok_j, jdata = pcall(json.stringify, result[cdn])
						if ok_j and jdata then write_padded(jdata) end
						queries[cdn] = nil
					end
				end
			end
		end

		while active < MAX_CONCURRENT do
			local next_cdn = nil
			for i, cdn in ipairs(pending_cdns) do
				if not completed[cdn] then
					next_cdn = cdn
					table.remove(pending_cdns, i)
					break
				end
			end
			if not next_cdn then break end
			launch_cdn(next_cdn)
		end

		local remaining = 0
		for _ in pairs(queries) do remaining = remaining + 1 end
		for _ in pairs(pending_cdns) do remaining = remaining + 1 end
		if remaining == 0 then break end

		nixio.nanosleep(0, delay)
		delay = math.min(delay * 2, 200000000)
	end

	for cdn, q in pairs(queries) do
		if not completed[cdn] then
			pcall(nixio.kill, q.pid, nixio.const.SIGTERM)
			local reaped = false
			for _ = 1, 20 do
				local ok_w, wpid = pcall(nixio.waitpid, q.pid, "nohang")
				if ok_w and wpid then reaped = true break end
				local ok_k, alive = pcall(nixio.kill, q.pid, 0)
				if not (ok_k and alive) then
					pcall(nixio.waitpid, q.pid, 0)
					reaped = true
					break
				end
				nixio.nanosleep(0, 50000000)
			end
			if not reaped then
				pcall(nixio.kill, q.pid, nixio.const.SIGKILL)
				pcall(nixio.waitpid, q.pid, 0)
			end
			while true do
				local ok_b, b = pcall(try_read, q.fdi, 4096)
				if not ok_b or not b then break end
				q.data = q.data .. b
			end
			pcall(q.fdi.close, q.fdi)
			local parsed = parse_cdn_data(q.data)
			if parsed then result[cdn] = parsed end
			if not result[cdn] then
				result[cdn] = { plugin_ver = "", core_meta_ver = "", latency = -1 }
			end
			result[cdn].addr = cdn
			local ok_j, jdata = pcall(json.stringify, result[cdn])
			if ok_j and jdata then write_padded(jdata) end
		end
	end

	for _, cdn in ipairs(pending_cdns) do
		if not result[cdn] then
			result[cdn] = { plugin_ver = "", core_meta_ver = "", latency = -1 }
			result[cdn].addr = cdn
			local ok_j, jdata = pcall(json.stringify, result[cdn])
			if ok_j and jdata then write_padded(jdata) end
		end
	end

	-- Determine cache TTL
	local cache_ttl = 300
	local has_data = false
	local all_stale = true
	for _, v in pairs(result) do
		if (v.plugin_ver and v.plugin_ver ~= "") or (v.core_meta_ver and v.core_meta_ver ~= "") or (v.latency and v.latency > 0) then
			has_data = true
			all_stale = false
			break
		end
		if v.latency ~= -3 then
			all_stale = false
		end
	end
	if not has_data then
		cache_ttl = 5
	end
	if all_stale and next(result) ~= nil then
		result.error = "version_stale"
		write_padded('{"complete":true,"error":"version_stale"}')
	else
		write_padded('{"complete":true}')
	end

	local cdn_cache = {}
	if fs.access(cache_file) then
		local cached = fs.readfile(cache_file)
		if cached then
			local ok, parsed = pcall(json.parse, cached)
			if ok and parsed and type(parsed) == "table" then
				cdn_cache = parsed
			end
		end
	end
	local now = os.time()
	for k, v in pairs(cdn_cache) do
		if type(v) == "table" and v.cached_at then
			local ttl = v.cache_ttl or 300
			if now - v.cached_at > ttl then
				cdn_cache[k] = nil
			end
		end
	end
	cdn_cache[cache_key] = {
		result = result,
		cache_ttl = cache_ttl,
		cached_at = now,
		oix = cur_oix
	}
	fs.writefile(cache_file, json.stringify(cdn_cache))
end

function action_proxy_info(internal)
	local result = {
		mixed_port = "",
		auth_user = "",
		auth_pass = ""
	}

	local mixed_port = fs.uci_get_config("config", "mixed_port")
	if mixed_port and mixed_port ~= "" then
		result.mixed_port = mixed_port
	else
		result.mixed_port = "7893"
	end

	uci:foreach("openclash", "authentication", function(section)
		if section.enabled == "1" and result.auth_user == "" then
			if section.username and section.username ~= "" then
				result.auth_user = section.username
			end
			if section.password and section.password ~= "" then
				result.auth_pass = section.password
			end
			return false
		end
	end)

	if internal then return result end
	HTTP.prepare_content("application/json")
	HTTP.write_json(result)
end

function action_oc_settings(internal)
	local result = {
		meta_sniffer = "0",
		respect_rules = "0",
		oversea = "0",
		stream_unlock = "0"
	}

	local meta_sniffer = fs.uci_get_config("config", "enable_meta_sniffer")
	if meta_sniffer == "1" then
		result.meta_sniffer = "1"
	end

	local respect_rules = fs.uci_get_config("config", "enable_respect_rules")
	if respect_rules == "1" then
		result.respect_rules = "1"
	end

	local oversea = fs.uci_get_config("config", "china_ip_route")
	if oversea == "1" then
		result.oversea = "1"
	elseif oversea == "2" then
		result.oversea = "2"
	else
		result.oversea = "0"
	end



	if internal then return result end
	HTTP.prepare_content("application/json")
	HTTP.write_json(result)
end

function action_switch_oc_setting()
	local setting = HTTP.formvalue("setting")
	local value = HTTP.formvalue("value")

	if not setting or not value then
		HTTP.status(500, "Missing parameters")
		return
	end

	local function get_runtime_config_path()
		local config_path = fs.uci_get_config("config", "config_path")
		if not config_path then
			return nil
		end
		local config_filename = fs.basename(config_path)
		return "/etc/openclash/" .. config_filename
	end

	local function update_runtime_config(ruby_cmd)
		local runtime_config_path = get_runtime_config_path()
		if not runtime_config_path then
			HTTP.status(500, "No config path found")
			return false
		end

		local ruby_result = SYS.call(ruby_cmd)
		if ruby_result ~= 0 then
			HTTP.status(500, "Failed to modify config file")
			return false
		end

		local daip = daip()
		local dase = dase() or ""
		local cn_port = cn_port()
		if not daip or not cn_port then
			HTTP.status(500, "Switch Failed")
			return false
		end

		local reload_result = SYS.exec(string.format('curl -sL -m 5 --connect-timeout 2 --retry 2 -H "Content-Type: application/json" -H %s -XPUT %s -d %s 2>&1', UTIL.shellquote("Authorization: Bearer " .. tostring(dase)), UTIL.shellquote("http://" .. tostring(daip) .. ":" .. tostring(cn_port) .. "/configs?force=true"), UTIL.shellquote(json.stringify({ path = runtime_config_path }))))

		if reload_result ~= "" then
			HTTP.status(500, "Switch Failed")
			return false
		end

		return true
	end

	if setting == "meta_sniffer" then
		if is_running() then
			local runtime_config_path = get_runtime_config_path()
			local ruby_cmd

			if value == "1" then
				ruby_cmd = string.format([[
					ruby -ryaml -rYAML -I "/usr/share/openclash" -E UTF-8 -e "
					begin
						config_path = '%s'

						config = File.exist?(config_path) ? YAML.load_file(config_path) : {}
						config ||= {}

						if config['sniffer']&.dig('enable') == true &&
						   config['sniffer']&.dig('parse-pure-ip') == true &&
						   config['sniffer']&.dig('sniff')
							exit 0
						end

						config['sniffer'] = {
							'enable' => true,
							'parse-pure-ip' => true,
							'override-destination' => false
						}

						custom_sniffer_path = '/etc/openclash/custom/openclash_custom_sniffer.yaml'
						if File.exist?(custom_sniffer_path)
							begin
								custom_sniffer = YAML.load_file(custom_sniffer_path)
								if custom_sniffer&.dig('sniffer')
									config['sniffer'].merge!(custom_sniffer['sniffer'])
								end
							rescue
							end
						end

						unless config['sniffer']['sniff']
							config['sniffer']['sniff'] = {
								'QUIC' => { 'ports' => [443] },
								'TLS' => { 'ports' => [443, '8443'] },
								'HTTP' => { 'ports' => [80, '8080-8880'], 'override-destination' => false }
							}
						end

						unless config['sniffer']['force-domain']
							config['sniffer']['force-domain'] = ['+.netflix.com', '+.nflxvideo.net', '+.amazonaws.com']
						end

						unless config['sniffer']['skip-domain']
							config['sniffer']['skip-domain'] = ['+.apple.com', 'Mijia Cloud', 'dlg.io.mi.com']
						end

						YAML.dump(config, config_path)

					rescue => e
						exit 1
					end
					" 2>/dev/null
				]], runtime_config_path)
			else
				ruby_cmd = string.format([[
					ruby -ryaml -rYAML -I "/usr/share/openclash" -E UTF-8 -e "
					begin
						config_path = '%s'

						if File.exist?(config_path)
							config = YAML.load_file(config_path)
							if config&.dig('sniffer', 'enable') == false
								exit 0
							end
						else
							config = {}
						end

						config ||= {}
						config['sniffer'] = { 'enable' => false }

						YAML.dump(config, config_path)

					rescue => e
						exit 1
					end
					" 2>/dev/null
				]], runtime_config_path)
			end

			if not update_runtime_config(ruby_cmd) then
				return
			end
		end
		uci:set("openclash", "config", "enable_meta_sniffer", tonumber(value))
		uci:set("openclash", "config", "enable_meta_sniffer_pure_ip", tonumber(value))
		uci:set("openclash", "@overwrite[0]", "enable_meta_sniffer", tonumber(value))
		uci:set("openclash", "@overwrite[0]", "enable_meta_sniffer_pure_ip", tonumber(value))
		uci:commit("openclash")
	elseif setting == "respect_rules" then
		if is_running() then
			local runtime_config_path = get_runtime_config_path()
			local target_value = (value == "1") and "true" or "false"

			local ruby_cmd = string.format([[
				ruby -ryaml -rYAML -I "/usr/share/openclash" -E UTF-8 -e "
				begin
					config_path = '%s'
					target_value = %s

					if File.exist?(config_path)
						config = YAML.load_file(config_path)
						if config&.dig('dns', 'respect-rules') == target_value
							if target_value == true && (!config&.dig('dns', 'proxy-server-nameserver') || config['dns']['proxy-server-nameserver'].empty?)
							else
								exit 0
							end
						end
					else
						config = {}
					end

					config ||= {}
					config['dns'] ||= {}
					config['dns']['respect-rules'] = target_value

					if target_value == true
						if !config['dns']['proxy-server-nameserver'] || config['dns']['proxy-server-nameserver'].empty?
							config['dns']['proxy-server-nameserver'] = ['114.114.114.114', '119.29.29.29', '8.8.8.8', '1.1.1.1']
						end
					end

					YAML.dump(config, config_path)

				rescue => e
					exit 1
				end
				" 2>/dev/null
			]], runtime_config_path, target_value)

			if not update_runtime_config(ruby_cmd) then
				return
			end
		end
		uci:set("openclash", "config", "enable_respect_rules", tonumber(value))
		uci:set("openclash", "@overwrite[0]", "enable_respect_rules", tonumber(value))
		uci:commit("openclash")
	elseif setting == "oversea" then
		oversea_v6_setting = fs.uci_get_config("config", "ipv6_enable") or "0"
		if oversea_v6_setting ~= "0" then
			uci:set("openclash", "config", "china_ip6_route", value)
		end
		uci:set("openclash", "config", "china_ip_route", value)
		uci:commit("openclash")
		if is_running() then
			if oversea_v6_setting ~= "0" then
				uci:set("openclash", "@overwrite[0]", "china_ip6_route", value)
			end
			uci:set("openclash", "@overwrite[0]", "china_ip_route", value)
			uci:commit("openclash")
			SYS.exec("/etc/init.d/openclash restart >/dev/null 2>&1")
		end
	elseif setting == "stream_unlock" then
		return ax6_stream_unavailable()
	else
		HTTP.status(500, "Invalid setting")
		return
	end

	HTTP.prepare_content("application/json")
	HTTP.write_json({
		status = "success",
		setting = setting,
		value = value
	})
end

function action_generate_pac()
	local result = {
		pac_url = "",
		error = ""
	}

	local auth_user = ""
	local auth_pass = ""

	uci:foreach("openclash", "authentication", function(section)
		if section.enabled == "1" and section.username and section.username ~= ""
			and section.password and section.password ~= "" then
			auth_user = section.username
			auth_pass = section.password
			return false
		end
	end)

	local proxy_ip = daip()
	local mixed_port = fs.uci_get_config("config", "mixed_port") or "7893"

	if not proxy_ip then
		result.error = luci.i18n.translate("Unable to get proxy IP")
		HTTP.prepare_content("application/json")
		HTTP.write_json(result)
		return
	end

	local function generate_random_string()
		local random_cmd = "tr -cd 'a-zA-Z0-9' </dev/urandom 2>/dev/null| head -c16 || date +%N| md5sum |head -c16"
		local random_string = SYS.exec(random_cmd):gsub("\n", "")
		return random_string
	end

	local function count_pac_lines(content)
		if not content or content == "" then
			return 0
		end
		local lines = 0
		for _ in content:gmatch("[^\n]*\n?") do
			lines = lines + 1
		end
		if not content:match("\n$") then
			lines = lines - 1
		end
		return lines
	end

	local new_proxy_string = string.format("PROXY %s:%s; DIRECT", proxy_ip, mixed_port)
	local new_pac_content = generate_pac_content(proxy_ip, mixed_port, auth_user, auth_pass)
	local new_pac_lines = count_pac_lines(new_pac_content)

	local pac_dir = "/www/luci-static/resources/openclash/pac/"
	local pac_filename = nil
	local pac_file_path = nil
	local random_suffix = nil
	local need_update = true

	SYS.call("mkdir -p " .. pac_dir)

	local find_cmd = "find " .. pac_dir .. " -name 'pac_*' -type f 2>/dev/null"
	local existing_files = SYS.exec(find_cmd)
	if existing_files and existing_files ~= "" then
		for file_path in existing_files:gmatch("[^\n]+") do
			if fs.access(file_path) then
				local file_content = fs.readfile(file_path)
				if file_content then
					local existing_proxy = string.match(file_content, 'return%s+"(PROXY%s+[^"]*)"')
					if not existing_proxy then
						existing_proxy = string.match(file_content, 'return%s*"(PROXY%s+[^"]*)"')
					end

					if existing_proxy and existing_proxy == new_proxy_string then
						local existing_lines = count_pac_lines(file_content)
						if existing_lines == new_pac_lines then
							pac_filename = file_path:match("([^/]+)$")
							pac_file_path = file_path
							random_suffix = pac_filename:match("^pac_(.+)$")
							need_update = false
							break
						else
							local file = io.open(file_path, "w")
							if file then
								file:write(new_pac_content)
								file:close()
								SYS.call("chmod 644 " .. file_path)

								pac_filename = file_path:match("([^/]+)$")
								pac_file_path = file_path
								random_suffix = pac_filename:match("^pac_(.+)$")
								need_update = false
								break
							end
						end
					elseif existing_proxy and string.find(existing_proxy, "^PROXY%s+[%d%.]+:[%d]+") then
						local updated_content = string.gsub(file_content,
							'return%s*"PROXY%s+[^"]*"',
							'return "' .. new_proxy_string .. '"')

						if updated_content ~= file_content then
							local updated_lines = count_pac_lines(updated_content)
							local final_content

							if updated_lines == new_pac_lines then
								final_content = updated_content
							else
								final_content = new_pac_content
							end

							local file = io.open(file_path, "w")
							if file then
								file:write(final_content)
								file:close()
								SYS.call("chmod 644 " .. file_path)

								pac_filename = file_path:match("([^/]+)$")
								pac_file_path = file_path
								random_suffix = pac_filename:match("^pac_(.+)$")
								need_update = false
								break
							end
						end
					end
				end
			end
		end
	end

	if need_update then
		SYS.call("rm -f " .. pac_dir .. "pac_* 2>/dev/null")

		random_suffix = generate_random_string()
		pac_filename = "pac_" .. random_suffix
		pac_file_path = pac_dir .. pac_filename

		local file = io.open(pac_file_path, "w")
		if file then
			file:write(new_pac_content)
			file:close()

			SYS.call("chmod 644 " .. pac_file_path)
		else
			result.error = luci.i18n.translate("Failed to write PAC file")
			HTTP.prepare_content("application/json")
			HTTP.write_json(result)
			return
		end
	else
		SYS.call(string.format("find %s -name 'pac_*' -type f ! -name '%s' -delete 2>/dev/null", pac_dir, pac_filename))
	end

	local pac_url = generate_pac_url_with_client_info(pac_filename, random_suffix)
	result.pac_url = pac_url

	if not auth_exists then
		result.error = luci.i18n.translate("No authentication configured, please be aware of the risk of information leakage!")
	end

	HTTP.prepare_content("application/json")
	HTTP.write_json(result)
end

function generate_pac_url_with_client_info(pac_filename, random_suffix)
	local client_protocol = HTTP.formvalue("client_protocol")
	local client_hostname = HTTP.formvalue("client_hostname")
	local client_host = HTTP.formvalue("client_host")
	local client_port = HTTP.formvalue("client_port")

	local request_scheme = "http"
	local host = "localhost"

	if client_protocol and (client_protocol == "http" or client_protocol == "https") then
		request_scheme = client_protocol
	else
		if HTTP.getenv("HTTPS") == "on" or
		   HTTP.getenv("HTTP_X_FORWARDED_PROTO") == "https" or
		   HTTP.getenv("REQUEST_SCHEME") == "https" then
			request_scheme = "https"
		end
	end

	if client_host and client_host ~= "" then
		host = client_host
	elseif client_hostname and client_hostname ~= "" then
		host = client_hostname
		if client_port and client_port ~= "" then
			if (request_scheme == "http" and client_port ~= "80") or
			   (request_scheme == "https" and client_port ~= "443") then
				host = host .. ":" .. client_port
			end
		end
	else
		local server_name = HTTP.getenv("SERVER_NAME")
		local http_host = HTTP.getenv("HTTP_HOST")
		local server_port = HTTP.getenv("SERVER_PORT")
		local proxy_ip = daip()

		if http_host and http_host ~= "" then
			host = http_host
		elseif server_name and server_name ~= "" then
			host = server_name
			if server_port and server_port ~= "" then
				if (request_scheme == "http" and server_port ~= "80") or
				   (request_scheme == "https" and server_port ~= "443") then
					host = host .. ":" .. server_port
				end
			end
		elseif proxy_ip and proxy_ip ~= "" then
			host = proxy_ip
			if server_port and server_port ~= "" then
				if (request_scheme == "http" and server_port ~= "80") or
				   (request_scheme == "https" and server_port ~= "443") then
					host = host .. ":" .. server_port
				end
			end
		end
	end

	local random_param = ""
	if random_suffix and #random_suffix >= 8 then
		math.randomseed(os.time())
		for i = 1, 8 do
			local pos = math.random(1, #random_suffix)
			random_param = random_param .. string.sub(random_suffix, pos, pos)
		end
	else
		random_param = random_suffix or tostring(os.time())
	end

	local pac_url = request_scheme .. "://" .. host .. "/luci-static/resources/openclash/pac/" .. pac_filename .. "?v=" .. random_param

	return pac_url
end

function generate_pac_content(proxy_ip, proxy_port, auth_user, auth_pass)
	local proxy_string = string.format("PROXY %s:%s; DIRECT", proxy_ip, proxy_port)

	local ipv4_networks = {}
	local ipv4_file = "/etc/openclash/custom/openclash_custom_localnetwork_ipv4.list"
	if fs.access(ipv4_file) then
		local content = fs.readfile(ipv4_file)
		if content then
			for line in content:gmatch("[^\r\n]+") do
				line = line:match("^%s*(.-)%s*$")
				if line and line ~= "" and not line:match("^//") and not line:match("^#") then
					local network, mask = line:match("([%d%.]+)/(%d+)")
					if network and mask then
						local mask_bits = tonumber(mask)
						if mask_bits and mask_bits >= 0 and mask_bits <= 32 then
							local subnet_masks = {
								[0] = "0.0.0.0", [1] = "128.0.0.0", [2] = "192.0.0.0", [3] = "224.0.0.0",
								[4] = "240.0.0.0", [5] = "248.0.0.0", [6] = "252.0.0.0", [7] = "254.0.0.0",
								[8] = "255.0.0.0", [9] = "255.128.0.0", [10] = "255.192.0.0", [11] = "255.224.0.0",
								[12] = "255.240.0.0", [13] = "255.248.0.0", [14] = "255.252.0.0", [15] = "255.254.0.0",
								[16] = "255.255.0.0", [17] = "255.255.128.0", [18] = "255.255.192.0", [19] = "255.255.224.0",
								[20] = "255.255.240.0", [21] = "255.255.248.0", [22] = "255.255.252.0", [23] = "255.255.254.0",
								[24] = "255.255.255.0", [25] = "255.255.255.128", [26] = "255.255.255.192", [27] = "255.255.255.224",
								[28] = "255.255.255.240", [29] = "255.255.255.248", [30] = "255.255.255.252", [31] = "255.255.255.254",
								[32] = "255.255.255.255"
							}
							local subnet_mask = subnet_masks[mask_bits]
							if subnet_mask then
								table.insert(ipv4_networks, {network = network, mask = subnet_mask})
							end
						end
					else
						local single_ip = line:match("^([%d%.]+)$")
						if single_ip and single_ip:match("^%d+%.%d+%.%d+%.%d+$") then
							table.insert(ipv4_networks, {network = single_ip, mask = "255.255.255.255"})
						end
					end
				end
			end
		end
	end

	local ipv6_networks = {}
	local ipv6_file = "/etc/openclash/custom/openclash_custom_localnetwork_ipv6.list"
	if fs.access(ipv6_file) then
		local content = fs.readfile(ipv6_file)
		if content then
			for line in content:gmatch("[^\r\n]+") do
				line = line:match("^%s*(.-)%s*$")
				if line and line ~= "" and not line:match("^//") and not line:match("^#") then
					local prefix, prefix_len = line:match("([:%da-fA-F]+)/(%d+)")
					if prefix and prefix_len then
						table.insert(ipv6_networks, {prefix = prefix, prefix_len = tonumber(prefix_len)})
					else
						local single_ipv6 = line:match("^([:%da-fA-F]+)$")
						if single_ipv6 and single_ipv6:match("^[:%da-fA-F]+$") then
							table.insert(ipv6_networks, {prefix = single_ipv6, prefix_len = 128})
						end
					end
				end
			end
		end
	end

	local ipv4_checks = {}
	for _, net in ipairs(ipv4_networks) do
		table.insert(ipv4_checks, string.format('isInNet(resolved_ip, "%s", "%s")', net.network, net.mask))
	end
	local ipv4_check_code = ""
	if #ipv4_checks > 0 then
		ipv4_check_code = "if (" .. table.concat(ipv4_checks, " ||\n			") .. ") {\n			return \"DIRECT\";\n		}"
	end

	local ipv6_checks = {}
	for _, net in ipairs(ipv6_networks) do
		if net.prefix_len == 128 then
			table.insert(ipv6_checks, string.format('resolved_ipv6 === "%s"', net.prefix))
		else
			local prefix_hex = net.prefix:gsub(":+$", "")
			table.insert(ipv6_checks, string.format('resolved_ipv6.indexOf("%s") === 0', prefix_hex))
		end
	end
	local ipv6_check_code = ""
	if #ipv6_checks > 0 then
		ipv6_check_code = "if (" .. table.concat(ipv6_checks, " ||\n			") .. ") {\n			return \"DIRECT\";\n		}"
	end

	local pac_script = string.format([[
// OpenClash PAC File
var failureCount = 0;
var lastCheckTime = 0;
var isProxyDown = false;
var checkInterval = 300000; // 5分钟 = 300000毫秒

// Access Check
function checkNetworkConnectivity() {
	var currentTime = Date.now();

	if (currentTime - lastCheckTime < checkInterval) {
		return !isProxyDown;
	}

	lastCheckTime = currentTime;

	try {
		var test1 = dnsResolve("www.gstatic.com");
		var test2 = dnsResolve("captive.apple.com");

		if (test1 || test2) {
			if (isProxyDown) {
				isProxyDown = false;
				failureCount = 0;
			}
			return true;
		} else {
			failureCount++;
			if (failureCount >= 3) {
				isProxyDown = true;
			}
			return false;
		}
	} catch (e) {
		failureCount++;
		if (failureCount >= 3) {
			isProxyDown = true;
		}
		return false;
	}
}

function FindProxyForURL(url, host) {
	if (isPlainHostName(host) ||
		host === "127.0.0.1" ||
		host === "::1" ||
		host === "localhost") {
		return "DIRECT";
	}

	// IPv4
	var resolved_ip = dnsResolve(host);
	if (resolved_ip) {
		%s
	}

	// IPv6
	var resolved_ipv6 = dnsResolveEx(host);
	if (resolved_ipv6) {
		%s
	}

	if (checkNetworkConnectivity()) {
		return "%s";
	} else {
		return "DIRECT";
	}
}

function FindProxyForURLEx(url, host) {
	return FindProxyForURL(url, host);
}
]], ipv4_check_code, ipv6_check_code, proxy_string)

	return pac_script
end

local function is_safe_filename(filename)
	return filename and filename:match("^[%w%._%-]+$") and not filename:match("^%.")
end

function action_oc_action()
	local action = HTTP.formvalue("action")
	local config_file = HTTP.formvalue("config_file")
	if config_file == "" then config_file = nil end
	if type(config_file) == "string" then config_file = fs.ax6_leaf(config_file) or config_file end
	HTTP.prepare_content("application/json")
	if (action ~= "start" and action ~= "restart" and action ~= "stop") or
	   not fs.ax6_control(action, config_file) then
		HTTP.status(409, "Service transaction not confirmed")
		HTTP.write_json({status = "error", message = "Service transaction not confirmed"})
		return
	end
	HTTP.write_json({status = "success", action = action})
end

function action_config_file_list()
	local config_files = {}
	local age_files = {}
	local current_config = ""
	local config_path = fs.uci_get_config("config", "config_path")

	if config_path then
		current_config = config_path
	end

	uci:foreach("openclash", "config_age_secret", function(a)
		if a.name and (a.secret or a.public) then
			table.insert(age_files, {
				name = a.name,
				secret = a.secret or "",
				public = a.public or ""
			})
		else
			uci:delete("openclash", "config_age_secret", a[".name"])
			uci:commit("openclash")
		end
	end)

	local config_dir = "/etc/openclash/config/"
	local fingerprint_parts = {}
	local cache_valid = false
	local client_fp = HTTP.formvalue("fingerprint")

	if fs.access(config_dir) then
		local files = fs.dir(config_dir)
		if files then
			local yaml_files = {}
			for _, f in ipairs(files) do
				if string.match(f, "%.ya?ml$") then
					local stat = fs.stat(config_dir .. f)
					if stat and stat.type == "regular" then
						yaml_files[#yaml_files + 1] = f .. ":" .. (stat.mtime or 0)
					end
				end
			end
			table.sort(yaml_files)
			fingerprint_parts[#fingerprint_parts + 1] = table.concat(yaml_files, "|")
		end
	end
	for _, a in ipairs(age_files) do
		fingerprint_parts[#fingerprint_parts + 1] = "AGE:" .. a.name .. ":" .. (a.secret ~= "" and "1" or "0")
	end
	local fingerprint = table.concat(fingerprint_parts, "||")

	if client_fp and client_fp == fingerprint then
		cache_valid = true
	end

	if fs.access(config_dir) then
		local files = fs.dir(config_dir)
		if files then
			for _, file in ipairs(files) do
				local full_path = config_dir .. file
				local stat = fs.stat(full_path)
				local name_no_ext = file:match("^(.*)%.ya?ml$")
				if stat and stat.type == "regular" and string.match(file, "%.ya?ml$") then
					if name_no_ext and #age_files > 0 and not cache_valid then
						local cfile = io.open(full_path,"r")
						if cfile then
							local content = cfile:read(1024)
							local age_symbol = content and content:find("BEGIN AGE ENCRYPTED FILE", 1, true)
							for _, age in pairs(age_files) do
								if age.name == name_no_ext and age.secret and age_symbol then
									stat.age = true
									break
								end
							end
							cfile:close()
						end
					end
					table.insert(config_files, {
						name = file,
						path = full_path,
						size = stat.size,
						mtime = stat.mtime,
						age = stat.age or false
					})
				end
			end
		end

		table.sort(config_files, function(a, b)
			return string.lower(a.name) < string.lower(b.name)
		end)
	end

	HTTP.prepare_content("application/json")
	HTTP.write_json({
		config_files = config_files,
		current_config = current_config,
		total_count = #config_files,
		fingerprint = fingerprint
	})
end

local function ax6_upload(edit)
	-- Dispatcher's post() consumes multipart data before a stream handler
	-- is installed. Verify the same session token after the stream closes
	-- and before calling the only publication helper.
	if HTTP.getenv("REQUEST_METHOD") ~= "POST" then HTTP.status(405, "POST required"); return end
	local consume, finish = fs.ax6_stream(function(meta)
		if edit then
			return "config", fs.ax6_leaf(HTTP.formvalue("config_file", true))
		end
		local name = meta.file
		if type(name) == "string" and not name:match("%.ya?ml$") then name = name .. ".yaml" end
		return "config", name
	end)
	HTTP.setfilehandler(consume)
	local parsed = pcall(HTTP.formvalue, "config_file")
	local expected = DISP.context.authtoken
	local authorized = parsed and type(expected) == "string" and expected ~= "" and
		HTTP.formvalue("token", true) == expected
	local ok, name, count = finish(authorized)
	if not authorized then HTTP.status(403, "Session token required"); return end
	HTTP.prepare_content("application/json")
	if not ok then
		HTTP.write_json({status = "error", message = "YAML upload refused or activation pending"})
		return
	end
	local path = "/etc/openclash/config/" .. name
	local attrs = fs.stat(path) or {}
	HTTP.write_json({status = "success", message = "Configuration stored. Activate to apply.",
		filename = name, file_path = path, file_size = count, readable_size = fs.filesize(count),
		file_info = {path = path, size = count, mtime = attrs.mtime, readable_size = fs.filesize(count)}})
end

function action_upload_config()
	ax6_upload(false)
end

function action_restore_backup()
	HTTP.prepare_content("application/json")
	HTTP.write_json({status = "error", message = "Disabled by AX6 protected core profile"})
end

function action_config_file_read()
	local config_file = HTTP.formvalue("config_file")

	if not config_file then
		HTTP.status(400, "Missing config_file parameter")
		return
	end

	local allow = false
	if config_file == "/etc/openclash/custom/openclash_custom_overwrite.sh" then
		allow = true
	elseif config_file:match("^/etc/openclash/overwrite/[^/]+$") and not string.find(config_file, "%.%.") then
		allow = true
	elseif config_file:match("^/etc/openclash/[^/]+%.ya?ml$") then
		allow = true
	elseif config_file:match("^/etc/openclash/config/[^/]+%.ya?ml$") and not string.find(config_file, "%.%.") then
		allow = true
	end

	if not allow or require("nixio.fs").readlink(config_file) then
		HTTP.status(403, "Invalid config file path")
		return
	end

	local stat = fs.stat(config_file)
	if stat and stat.type ~= "regular" then
		HTTP.status(500, "Config file is not a regular file")
		return
	end

	HTTP.header("X-Oc-Size", stat and tostring(stat.size) or "0")
	HTTP.header("X-Oc-Mtime", stat and tostring(stat.mtime) or "0")
	HTTP.prepare_content("text/plain; charset=utf-8")

	if not stat then
		return
	end

	local reader = ltn12_popen("exec cat " .. UTIL.shellquote(config_file))
	if not reader then
		return
	end
	luci.ltn12.pump.all(reader, HTTP.write)
	reader.kill()
end

function action_config_file_save()
	-- Executable overwrite hooks are maintained only by the trusted overlay.
	ax6_upload(true)
end

function action_add_subscription()
	HTTP.prepare_content("application/json")
	local fields = {name="", address="", sub_ua="clash-verge/v2.4.5", sub_convert="0", convert_address="",
		template="", custom_template_url="", emoji="false", udp="false", skip_cert_verify="false",
		sort="false", node_type="false", rule_provider="false", tfo="false", tls13="false",
		custom_params="", keyword_option="0", keyword="", ex_keyword="", de_ex_keyword="", sub_headers=""}
	for k,default in pairs(fields) do
		local value=HTTP.formvalue(k)
		if value~=nil and type(value)~="string" then
			HTTP.write_json({status="error", message="Invalid subscription fields"})
			return
		end
		fields[k]=(value or default):gsub("\r\n?", "\n")
	end
	if not fs.ax6_name(fields.name,false) or not fs.ax6_subscribe(fields) then
		HTTP.write_json({status="error", message="Subscription validation or publication failed"})
		return
	end
	HTTP.write_json({status="success", name=fields.name, message="Subscription and YAML saved. Activate to apply."})
end

function action_config_stats()
	local filename = HTTP.formvalue("filename")
	HTTP.prepare_content("application/json")

	if not filename or filename == "" then
		HTTP.write_json({ status = "error", message = "Missing filename" })
		return
	end

	local base = filename:match("([^/]+)$")
	if not base or not is_safe_filename(base) then
		HTTP.write_json({ status = "error", message = "Invalid filename" })
		return
	end

	local path = "/etc/openclash/config/" .. base
	if not fs.access(path) and not base:match("%.ya?ml$") then
		path = path .. ".yaml"
	end
	if not fs.access(path) then
		HTTP.write_json({ status = "error", message = "Config file not found" })
		return
	end

	-- a running config is answered by the core; static=1 parses the stored file instead (core unreachable)
	local active_path = fs.uci_get_config("config", "config_path")
	if active_path == path and HTTP.formvalue("static") ~= "1" then
		local st = fs.stat(path)
		HTTP.write_json({
			status = "success",
			active = true,
			size = (st and st.size) or 0,
			mtime = (st and st.mtime) and os.date("%Y-%m-%d %H:%M:%S", st.mtime) or ""
		})
		return
	end

	local stats = SYS.exec(string.format("/usr/share/openclash/yml_stats_get.sh %s 2>/dev/null", UTIL.shellquote(path)))
	stats = stats:gsub("%s+$", "")
	if stats == "" or not stats:find("{", 1, true) then
		HTTP.write_json({ status = "error", message = "Stats unavailable" })
		return
	end
	local decoded = json.parse(stats)
	if decoded and type(decoded) == "table" then
		local st = fs.stat(path)
		decoded.size = (st and st.size) or 0
		HTTP.write_json(decoded)
	else
		HTTP.write(stats)
	end
end

local function core_api_get(path)
	local ip = daip()
	local port = cn_port()
	local secret = dase() or ""
	if not ip or not port then
		return nil
	end

	local cmd = string.format('curl -sL -m 5 --retry 1 -H %s http://"%s":"%s"%s 2>/dev/null',
		UTIL.shellquote("Authorization: Bearer " .. secret), ip, port, path)
	local out = SYS.exec(cmd)
	if not out or out == "" then
		return nil
	end
	return out
end

function action_runtime_stats()
	HTTP.prepare_content("application/json")

	local service_up = service_running()
	local offline = { status = "success", online = false }
	if service_up ~= nil then offline.service_running = service_up end

	if not is_running() then
		HTTP.write_json(offline)
		return
	end

	local version_data = nil
	local version_raw = core_api_get("/version")
	if version_raw and version_raw:find("version") then
		version_data = json.parse(version_raw)
	end
	if not version_data then
		HTTP.write_json(offline)
		return
	end

	local result = {
		status = "success",
		online = true,
		version = version_data.version or "",
		nodes = { total = 0, types = {} },
		rules = { total = 0, types = {} },
		providers = { total = 0, items = {} }
	}
	if service_up ~= nil then result.service_running = service_up end

	local proxies_raw = core_api_get("/proxies")
	local proxies = proxies_raw and json.parse(proxies_raw) or nil
	if proxies and type(proxies.proxies) == "table" then
		-- the core reports group types in CamelCase without dashes (Selector, URLTest, ...)
		local group_types = { select = true, urltest = true, fallback = true, loadbalance = true, smart = true, relay = true, selector = true }
		local builtin_types = { direct = true, reject = true, rejectdrop = true, pass = true, passrule = true, compatible = true }
		local group_names = {}
		for name, p in pairs(proxies.proxies) do
			local t = string.lower(p.type or "")
			if group_types[(t:gsub("%-", ""))] and name ~= "GLOBAL" then
				group_names[name] = true
			end
		end
		for name, p in pairs(proxies.proxies) do
			-- provider nodes are not listed in /proxies, the rest are groups and builtin entries
			local t = p.type or "unknown"
			local tk = string.lower(t):gsub("%-", "")
			if name ~= "GLOBAL" and not group_names[name] and not builtin_types[tk] then
				result.nodes.total = result.nodes.total + 1
				result.nodes.types[t] = (result.nodes.types[t] or 0) + 1
			end
		end
		local ref_counts = {}
		for name, p in pairs(proxies.proxies) do
			if group_names[name] and type(p.all) == "table" then
				local seen = {}
				for _, m in ipairs(p.all) do
					if type(m) == "string" and m ~= name and group_names[m] and not seen[m] then
						seen[m] = true
						ref_counts[m] = (ref_counts[m] or 0) + 1
					end
				end
			end
		end
		local groups_out = {}
		for name, p in pairs(proxies.proxies) do
			if group_names[name] and type(p.all) == "table" then
				local members, seen = {}, {}
				local node_count = 0
				for _, m in ipairs(p.all) do
					if type(m) == "string" and m ~= name and not seen[m] then
						seen[m] = true
						if m == "DIRECT" then
							members[#members + 1] = { k = "direct", v = "DIRECT" }
						elseif m:match("^REJECT") or m == "PASS" then
							members[#members + 1] = { k = "reject", v = m }
						elseif group_names[m] then
							members[#members + 1] = { k = "ref", v = m }
						else
							node_count = node_count + 1
						end
					end
				end
				if node_count > 0 then
					members[#members + 1] = { k = "nodes", v = node_count }
				end
				groups_out[#groups_out + 1] = { n = name, t = p.type, refs = ref_counts[name] or 0, members = members }
			end
		end
		table.sort(groups_out, function(a, b)
			if a.refs ~= b.refs then return a.refs > b.refs end
			return a.n < b.n
		end)
		result.structure = result.structure or {}
		result.structure.groups = groups_out
	end

	local rules_raw = core_api_get("/rules")
	local rules = rules_raw and json.parse(rules_raw) or nil
	if rules and type(rules.rules) == "table" then
		result.rules.total = #rules.rules
		-- map the core's CamelCase types (DomainSuffix / RuleSet) back to the config
		-- spelling so both stats sources feed the same charts
		local rule_type_names = {
			domain = "DOMAIN", domainsuffix = "DOMAIN-SUFFIX", domainkeyword = "DOMAIN-KEYWORD",
			domainregex = "DOMAIN-REGEX", domainwildcard = "DOMAIN-WILDCARD", geosite = "GEOSITE",
			geoip = "GEOIP", srcgeoip = "SRC-GEOIP", ipasn = "IP-ASN", srcipasn = "SRC-IP-ASN",
			ipcidr = "IP-CIDR", srcipcidr = "SRC-IP-CIDR", ipsuffix = "IP-SUFFIX", srcipsuffix = "SRC-IP-SUFFIX",
			srcport = "SRC-PORT", dstport = "DST-PORT", inport = "IN-PORT", dscp = "DSCP",
			inuser = "IN-USER", inname = "IN-NAME", intype = "IN-TYPE",
			processname = "PROCESS-NAME", processpath = "PROCESS-PATH",
			processnameregex = "PROCESS-NAME-REGEX", processpathregex = "PROCESS-PATH-REGEX",
			processnamewildcard = "PROCESS-NAME-WILDCARD", processpathwildcard = "PROCESS-PATH-WILDCARD",
			rematchname = "REMATCH-NAME", ruleset = "RULE-SET", match = "MATCH", network = "NETWORK",
			uid = "UID", ["and"] = "AND", ["or"] = "OR", ["not"] = "NOT",
		}
		local targets, order = {}, {}
		for _, r in ipairs(rules.rules) do
			local raw_type = type(r) == "table" and type(r.type) == "string" and r.type or ""
			local tkey = raw_type ~= "" and (string.lower(raw_type):gsub("[^%w]", "")) or ""
			local tname = rule_type_names[tkey]
			if tname then
				result.rules.types[tname] = (result.rules.types[tname] or 0) + 1
			elseif raw_type ~= "" then
				result.rules.types[raw_type] = (result.rules.types[raw_type] or 0) + 1
			end
			local target = type(r) == "table" and r.proxy or nil
			if type(target) == "string" and target ~= "" then
				local entry = targets[target]
				if not entry then
					entry = { t = target, c = 0, sets = {}, rules = {} }
					targets[target] = entry
					order[#order + 1] = target
				end
				entry.c = entry.c + 1
				local label = type(r.payload) == "string" and r.payload or ""
				if tkey == "ruleset" then
					if #entry.sets < 48 and label ~= "" then
						entry.sets[#entry.sets + 1] = label
					end
				elseif #entry.rules < 48 and label ~= "" then
					entry.rules[#entry.rules + 1] = label
				end
			end
		end
		local target_list = {}
		for _, name in ipairs(order) do
			target_list[#target_list + 1] = targets[name]
		end
		result.structure = result.structure or {}
		result.structure.rules = { targets = target_list }
	end

	local rprov_raw = core_api_get("/providers/rules")
	local rprov = rprov_raw and json.parse(rprov_raw) or nil
	if rprov and type(rprov.providers) == "table" then
		local prov_count = 0
		for _ in pairs(rprov.providers) do
			prov_count = prov_count + 1
		end
		result.rules.sets = prov_count
	end

	local prov_raw = core_api_get("/providers/proxies")
	local prov = prov_raw and json.parse(prov_raw) or nil
	if prov and type(prov.providers) == "table" then
		for name, info in pairs(prov.providers) do
			-- the smart core exposes every group as a compatible provider, only real ones count
			if info.vehicleType ~= "Compatible" then
				local items = type(info.proxies) == "table" and info.proxies or {}
				local ptypes = {}
				for _, px in ipairs(items) do
					local t = type(px) == "table" and px.type or nil
					if type(t) == "string" and t ~= "" then
						ptypes[t] = (ptypes[t] or 0) + 1
					end
				end
				table.insert(result.providers.items, { name = name, count = #items, types = ptypes })
				result.providers.total = result.providers.total + #items
				result.nodes.total = result.nodes.total + #items
			end
		end
	end

	HTTP.write_json(result)
end

local TPL_CACHE_DIR = "/tmp/openclash_tpl_cache"
local TPL_CACHE_TTL = 1800

local function tpl_cache_path(id)
	local safe = id:gsub("[^%w%.%-]", "_")
	if #safe > 96 then safe = safe:sub(1, 96) end
	return TPL_CACHE_DIR .. "/" .. safe
end

-- The github address mod is tried before the direct URL (same rewriting as yml_rules_change.sh).
local function tpl_source_urls(url)
	local mod = fs.uci_get_config("config", "github_address_mod") or "0"
	if mod == "" or mod == "0" then
		return { url }
	end
	if mod == "https://cdn.jsdelivr.net/" or mod == "https://fastly.jsdelivr.net/" or mod == "https://testingcf.jsdelivr.net/" then
		local owner, repo, file = url:match("^https://raw%.githubusercontent%.com/([^/]+)/([^/]+)/(.+)$")
		if not owner then
			return { url }
		end
		return { mod .. "gh/" .. owner .. "/" .. repo .. "@" .. file, url }
	end
	if url:match("^https://raw%.githubusercontent%.com/") or url:match("^https://gist%.githubusercontent%.com/") or url:match("^https://raw%.github%.com/") then
		return { mod .. url, url }
	end
	return { url }
end

-- Returns ok, fetched; a failed download keeps the expired cache for offline preview.
local function tpl_fetch(url, path, force)
	fs.mkdir(TPL_CACHE_DIR)
	local st = fs.stat(path)
	if st and st.size > 0 and not force and (os.time() - st.mtime) < TPL_CACHE_TTL then
		return true, false
	end
	for _, source in ipairs(tpl_source_urls(url)) do
		SYS.call(string.format("curl -sL -m 15 --retry 1 -A %s -o %s %s 2>/dev/null",
			UTIL.shellquote(fs.user_agent), UTIL.shellquote(path), UTIL.shellquote(source)))
		local st2 = fs.stat(path)
		if st2 and st2.size > 0 then
			return true, true
		end
	end
	return false, false
end

local function tpl_add_group(acc, line)
	local parts = {}
	for tok in line:gmatch("[^`]+") do
		parts[#parts + 1] = tok
	end
	local name = parts[1]
	if not name or name == "" then return end
	local members = {}
	for i = 3, #parts do
		local arg = parts[i]
		local k, label
		local ref = arg:match("^%[%](.+)$")
		if arg == ".*" then
			k, label = "all", ".*"
		elseif ref then
			if ref == "DIRECT" then
				k, label = "direct", "DIRECT"
			elseif ref == "REJECT" or ref:match("^REJECT") or ref == "PASS" then
				k, label = "reject", ref
			else
				k, label = "ref", ref
			end
		elseif arg:match("^https?://") then
			k, label = "test", arg
		elseif arg:match("^%d+[%d,]*$") then
			k, label = "param", arg
		elseif arg:match("[%%%*%[%]%(%)|%^%$\\]") then
			k, label = "filter", arg
		else
			k, label = "node", arg
		end
		members[#members + 1] = { k = k, v = label }
	end
	acc.groups[#acc.groups + 1] = { name = name, type = parts[2] or "", members = members }
end

local function tpl_add_ruleset(acc, rest)
	local target, body = rest:match("^([^,]+),(.+)$")
	if not target then return end
	local kind, label
	if body:match("^%[%]") then
		kind, label = "rule", body:sub(3)
	else
		kind = "file"
		label = body:match("^[^,]+") or body
		label = label:match("([^/]+)$") or label
	end
	acc.rulesets[#acc.rulesets + 1] = { target = target, kind = kind, label = label }
end

local function tpl_parse(path, acc, depth, force)
	local file = io.open(path, "r")
	if not file then return end
	local content = file:read("*a")
	file:close()
	for line in content:gmatch("[^\r\n]+") do
		local t = line:gsub("^%s+", ""):gsub("%s+$", "")
		if t ~= "" and not t:match("^[;#]") and not t:match("^%[.*%]$") then
			-- imported lists carry bare lines (NAME`type`members / TARGET,url); the main file prefixes them
			local value, is_group
			if t:match("^custom_proxy_group=") then
				value, is_group = t:sub(20), true
			elseif t:match("^ruleset=") then
				value = t:sub(9)
			elseif not t:match("=") and t:match("`") then
				value, is_group = t, true
			elseif not t:match("=") and t:match("^[^,]+,.+$") then
				value = t
			end
			local iurl = value and value:match("^!!import:(.+)$") or nil
			if iurl then
				if depth < 3 then
					local ipath = tpl_cache_path(iurl)
					if tpl_fetch(iurl, ipath, force) then
						tpl_parse(ipath, acc, depth + 1, force)
					end
				end
			elseif value and is_group then
				tpl_add_group(acc, value)
			elseif value then
				tpl_add_ruleset(acc, value)
			else
				local key, val = t:match("^([^=]+)=(.*)$")
				if key then
					acc.extra[#acc.extra + 1] = { k = key, v = val }
				end
			end
		end
	end
end

function action_template_preview()
	HTTP.prepare_content("application/json")
	local name = HTTP.formvalue("name") or ""
	local custom = HTTP.formvalue("url") or ""
	local force = HTTP.formvalue("force") == "1"

	local url, cache_id, label
	if custom ~= "" then
		if not custom:match("^https?://") then
			HTTP.write_json({ status = "error", message = "Invalid template URL" })
			return
		end
		url = custom
		cache_id = "custom_" .. custom
		label = custom:match("([^/]+)$") or custom
	else
		local file = io.open("/usr/share/openclash/res/sub_ini.list", "r")
		local tpl_file
		if file then
			for line in file:lines() do
				local n, fl, u = line:match("^([^,]*),([^,]*),(.+)$")
				if n == name and u then
					url, tpl_file = u, fl
					break
				end
			end
			file:close()
		end
		if not url then
			HTTP.write_json({ status = "error", message = "Template not found" })
			return
		end
		cache_id = tpl_file or name
		label = name
	end

	local path = tpl_cache_path(cache_id)
	local ok, fetched = tpl_fetch(url, path, force)
	if not ok then
		HTTP.write_json({ status = "error", message = "Failed to fetch template" })
		return
	end

	local acc = { groups = {}, rulesets = {}, extra = {} }
	tpl_parse(path, acc, 0, force)
	if #acc.groups == 0 and #acc.rulesets == 0 then
		-- the newer YAML templates only fill their structure in at generation time
		local is_yaml = url:match("%.ya?ml") ~= nil
		if not is_yaml then
			local f = io.open(path, "r")
			if f then
				local head = f:read(512) or ""
				f:close()
				is_yaml = head:match("^%s*custom%s*:") ~= nil
			end
		end
		if is_yaml then
			HTTP.write_json({ status = "error", message = "YAML template" })
		else
			HTTP.write_json({ status = "error", message = "Unsupported template format" })
		end
		return
	end

	local refs = {}
	local tests, smart = 0, 0
	for _, g in ipairs(acc.groups) do
		if g.type == "url-test" or g.type == "fallback" or g.type == "load-balance" then
			tests = tests + 1
		elseif g.type == "smart" then
			smart = smart + 1
		end
		for _, m in ipairs(g.members) do
			if m.k == "ref" then
				refs[m.v] = (refs[m.v] or 0) + 1
			end
		end
	end
	for _, g in ipairs(acc.groups) do
		g.refs = refs[g.name] or 0
	end

	local st = fs.stat(path)
	HTTP.write_json({
		status = "success",
		source = { name = label, url = url, age = st and (os.time() - st.mtime) or 0, from_cache = not fetched },
		summary = { groups = #acc.groups, sets = #acc.rulesets, tests = tests, smart = smart },
		groups = acc.groups,
		rulesets = acc.rulesets,
		extra = acc.extra
	})
end

function action_upload_overwrite()
	local overwrite_dir = "/etc/openclash/overwrite/"
	local started, fp, filename, target_path, file_size, stream_err = false, nil, nil, nil, 0, nil

	HTTP.setfilehandler(function(meta, chunk, eof)
		if stream_err then
			return
		end

		if not started then
			if not chunk then
				return
			end

			started = true

			local name = (meta and meta.file) or ""
			if name == "" or not is_safe_filename(name) then
				stream_err = "Invalid filename"
				return
			end

			filename = name
			target_path = overwrite_dir .. name

			SYS.call("mkdir -p " .. overwrite_dir)

			fp = io.open(target_path, "w")
			if not fp then
				stream_err = "Failed to save file to disk"
				return
			end
		end

		if #chunk > 0 then
			if not fp:write(chunk) then
				stream_err = "Failed to save file to disk"
				return
			end

			file_size = file_size + #chunk
		end

		if eof then
			fp:close()
			fp = nil
		end
	end)

	HTTP.formvalue("config_file")
	HTTP.prepare_content("application/json")

	if stream_err then
		if target_path then
			fs.unlink(target_path)
		end

		HTTP.write_json({status = "error", message = stream_err})
		return
	end

	if not target_path then
		HTTP.write_json({status = "error", message = "No file uploaded"})
		return
	end

	if file_size == 0 then
		fs.unlink(target_path)
		HTTP.write_json({status = "error", message = "Uploaded file is empty"})
		return
	end

	local config_values = {}
	local raw_config = HTTP.formvalue("config") or ""
	if raw_config ~= "" then
		for line in raw_config:gmatch("[^\n]+") do
			local config_value = line:match("^%s*(.-)%s*$")
			if config_value and config_value ~= "" then
				table.insert(config_values, config_value)
			end
		end
	end
	local enable = HTTP.formvalue("enable")
	local order = HTTP.formvalue("order")

	if target_path then
		local section_name = filename
		local found = false

		uci:foreach("openclash", "config_overwrite", function(s)
			if s.name == section_name then
				found = true
				uci:delete("openclash", s[".name"], "config")
				if #config_values > 0 then
					uci:set_list("openclash", s[".name"], "config", config_values)
				end
				if s.enable == nil or (s.enable ~= nil and enable ~= nil) then
					if enable == nil then
						enable = 0
					end
					uci:set("openclash", s[".name"], "enable", tostring(enable))
				end
				-- an uploaded local file replaces the remote source of this module
				uci:set("openclash", s[".name"], "type", "file")
				uci:set("openclash", s[".name"], "url", "")
				if order ~= nil then
					uci:set("openclash", s[".name"], "order", tostring(tonumber(order) or 0))
				end
				return false
			end
		end)
		if not found then
			local sid = uci:add("openclash", "config_overwrite")
			uci:set("openclash", sid, "name", section_name)
			uci:set("openclash", sid, "type", "file")
			uci:delete("openclash", sid, "config")
			if #config_values > 0 then
				uci:set_list("openclash", sid, "config", config_values)
			end
			if enable ~= nil then
				uci:set("openclash", sid, "enable", tostring(enable))
			else
				uci:set("openclash", sid, "enable", 0)
			end
			if order ~= nil then
				uci:set("openclash", sid, "order", tostring(order))
			else
				local max_order = -1
				uci:foreach("openclash", "config_overwrite", function(s)
					local o = tonumber(s.order)
					if o and o > max_order then max_order = o end
				end)
				uci:set("openclash", sid, "order", tostring(max_order + 1))
			end
		end

		uci:commit("openclash")

		HTTP.write_json({
			status = "success",
			message = "Overwrite file uploaded successfully",
			filename = filename,
			file_path = target_path,
			file_size = file_size,
			readable_size = fs.filesize(file_size)
		})
	end
end

function action_overwrite_subscribe_info()
	local method = HTTP.getenv("REQUEST_METHOD")
	local filename = HTTP.formvalue("filename")
	local old_filename = HTTP.formvalue("old_filename")
	local typ = HTTP.formvalue("type") or "file"
	local section_name = nil
	local old_section_name = nil

	if filename and not is_safe_filename(filename) then
		HTTP.prepare_content("application/json")
		HTTP.write_json({status = "error", message = "Invalid filename"})
		return
	end
	if old_filename and old_filename ~= "" and not is_safe_filename(old_filename) then
		HTTP.prepare_content("application/json")
		HTTP.write_json({status = "error", message = "Invalid old filename"})
		return
	end

	if filename then
		section_name = filename:match("([^/]+)$")
	end
	if old_filename then
		old_section_name = old_filename:match("([^/]+)$")
	end

	if method == "GET" then
		local result = {}
		uci:foreach("openclash", "config_overwrite", function(s)
			if s.name then
				local config_value = ""
				if s.config then
					local config_items = type(s.config) == "table" and s.config or { s.config }
					local config_list = {}
					for _, item in ipairs(config_items) do
						if item and item ~= "" then
							table.insert(config_list, tostring(item))
						end
					end
					if #config_list > 0 then
						config_value = config_list
					end
				end

				result[s.name] = {
					url = s.url or "",
					config = config_value,
					update_days = s.update_days or "",
					update_hour = s.update_hour or "",
					order = tonumber(s.order) or 0,
					type = s.type or "file",
					param = s.param or "",
					official = tonumber(s.official) or 0,
					enable = tonumber(s.enable) or 0
				}
			end
		end)
		HTTP.prepare_content("application/json")
		HTTP.write_json({status="success", data=result})
		return
	elseif method == "POST" then
		if not section_name then
			HTTP.status(500, "Missing filename")
			return
		end
		local url = HTTP.formvalue("url") or ""
		local update_days = HTTP.formvalue("update_days") or ""
		local update_hour = HTTP.formvalue("update_hour") or ""
		local order = HTTP.formvalue("order")
		local param = HTTP.formvalue("param") or ""
		local config_values = {}
		local raw_config = HTTP.formvalue("config") or ""
		if raw_config ~= "" then
			for line in raw_config:gmatch("[^\n]+") do
				local config_value = line:match("^%s*(.-)%s*$")
				if config_value and config_value ~= "" then
					table.insert(config_values, config_value)
				end
			end
		end
		typ = HTTP.formvalue("type") or typ or "file"
		local enable = HTTP.formvalue("enable")

		if typ == "http" then
			if not url or url == "" then
				HTTP.prepare_content("application/json")
				HTTP.write_json({
					status = "error",
					message = "Subscribe URL cannot be empty"
				})
				return
			end
			local is_valid_url = false
			if url:match("^https?://[%w%.%-_~:/%?#%[%]@!$&'%(%)%*%+,;=%%]+$") and not url:find("[%s%c"`$\\|;&]") then
				is_valid_url = true
			end
			if not is_valid_url then
				HTTP.prepare_content("application/json")
				HTTP.write_json({
					status = "error",
					message = "Invalid subscribe URL format, only single HTTP/HTTPS link is supported"
				})
				return
			end
		end

		-- locate the section to update (rename source or the section with the target name)
		local target_section = nil
		local rename_source = nil
		uci:foreach("openclash", "config_overwrite", function(s)
			if s.name == section_name then
				target_section = s
			end
			if old_section_name and old_section_name ~= "" and old_section_name ~= section_name and s.name == old_section_name then
				rename_source = s
			end
		end)

		local file_path = "/etc/openclash/overwrite/" .. section_name
		-- only refresh the module body when it is really needed (new url / explicit refresh / missing file)
		local need_download = false
		if typ == "http" and url ~= "" then
			local known_url = ""
			if target_section and target_section.url then
				known_url = target_section.url
			elseif rename_source and rename_source.url then
				known_url = rename_source.url
			end
			if HTTP.formvalue("refresh") == "1" or known_url ~= url or not fs.access(file_path) then
				need_download = true
			end
		end

		if need_download then
			local tmp_file = "/tmp/openclash_overwrite_download"
			SYS.call("rm -f " .. tmp_file)
			local ret = SYS.call(string.format('curl -fsSL --connect-timeout 5 -m 30 --retry 2 -- %s -o %s', UTIL.shellquote(url), UTIL.shellquote(tmp_file)))
			local stat = fs.stat(tmp_file)
			if ret ~= 0 or not stat or stat.type ~= "regular" or stat.size == 0 then
				SYS.call("rm -f " .. tmp_file)
				HTTP.prepare_content("application/json")
				HTTP.write_json({status="error", message="Download failed"})
				return
			end
			SYS.call(string.format("mkdir -p /etc/openclash/overwrite && mv -f '%s' '%s' && chmod 644 '%s'", tmp_file, file_path, file_path))
			if not fs.access(file_path) then
				HTTP.prepare_content("application/json")
				HTTP.write_json({status="error", message="Failed to save downloaded file"})
				return
			end
		end

		if old_section_name and old_section_name ~= "" and old_section_name ~= section_name then
			local old_file = "/etc/openclash/overwrite/" .. old_section_name
			if fs.access(old_file) then
				if need_download or fs.access(file_path) then
					fs.unlink(old_file)
				else
					fs.rename(old_file, file_path)
				end
			end
		end

		if not fs.access(file_path) then
			fs.writefile(file_path, "")
		end
		local section = rename_source or target_section
		local sid = nil
		if section then
			sid = section[".name"]
			if section_name ~= old_section_name and rename_source and rename_source[".name"] == sid then
				uci:set("openclash", sid, "name", section_name)
			end
		else
			-- never register a module without a config match: it would stay inactive forever
			if #config_values == 0 then
				HTTP.prepare_content("application/json")
				HTTP.write_json({status="error", message="Config file match cannot be empty"})
				return
			end
			sid = uci:add("openclash", "config_overwrite")
			uci:set("openclash", sid, "name", section_name)
		end
		uci:set("openclash", sid, "type", typ)
		uci:set("openclash", sid, "url", url)
		uci:set("openclash", sid, "update_days", update_days)
		uci:set("openclash", sid, "update_hour", update_hour)
		uci:set("openclash", sid, "param", param)
		if #config_values > 0 then
			uci:delete("openclash", sid, "config")
			uci:set_list("openclash", sid, "config", config_values)
		end
		local order_num = tonumber(order)
		if order_num == nil then
			order_num = section and tonumber(section.order) or nil
		end
		if order_num == nil then
			local max_order = -1
			uci:foreach("openclash", "config_overwrite", function(s)
				local o = tonumber(s.order)
				if o and o > max_order then max_order = o end
			end)
			order_num = max_order + 1
		end
		uci:set("openclash", sid, "order", tostring(order_num))
		local enable_num = tonumber(enable)
		if enable_num == nil then
			enable_num = section and tonumber(section.enable) or 0
		end
		uci:set("openclash", sid, "enable", tostring(enable_num == 1 and 1 or 0))
		uci:commit("openclash")

		HTTP.prepare_content("application/json")
		HTTP.write_json({status="success"})
		return
	else
		HTTP.status(500, "Method Not Allowed")
	end
end

function action_overwrite_file_list()
	local overwrite_files = {}
	local custom_file = "/etc/openclash/custom/openclash_custom_overwrite.sh"

	if fs.access(custom_file) then
		local stat = fs.stat(custom_file)
		if stat and stat.type == "regular" then
			table.insert(overwrite_files, {
				name = "openclash_custom_overwrite.sh",
				path = custom_file,
				size = stat.size,
				mtime = stat.mtime
			})
		end
	end

	local overwrite_dir = "/etc/openclash/overwrite/"
	if fs.access(overwrite_dir) then
		local files = fs.dir(overwrite_dir)
		if files then
			for _, file in ipairs(files) do
				local full_path = overwrite_dir .. file
				local stat = fs.stat(full_path)
				if stat and stat.type == "regular" and file:sub(1, 1) ~= "." and not file:match("%.backup%.") and not file:match("%.tmp$") then
					table.insert(overwrite_files, {
						name = file,
						path = full_path,
						size = stat.size,
						mtime = stat.mtime
					})
				end
			end
		end
	end

	table.sort(overwrite_files, function(a, b)
		return (a.mtime or 0) > (b.mtime or 0)
	end)

	HTTP.prepare_content("application/json")
	HTTP.write_json({
		overwrite_files = overwrite_files,
		total_count = #overwrite_files
	})
end

function delete_overwrite_file()
	local filename = HTTP.formvalue("filename")
	if not filename or filename == "" then
		HTTP.prepare_content("application/json")
		HTTP.write_json({status="error", message="Missing filename"})
		return
	end
	if not is_safe_filename(filename) then
		HTTP.prepare_content("application/json")
		HTTP.write_json({status="error", message="Invalid filename"})
		return
	end
	local overwrite_dir = "/etc/openclash/overwrite/"
	local file_path = overwrite_dir .. filename

	if fs.access(file_path) then
		fs.unlink(file_path)
	end

	uci:foreach("openclash", "config_overwrite", function(s)
		if s.name == filename then
			uci:delete("openclash", s[".name"])
			return false
		end
	end)
	uci:commit("openclash")

	local order_list = {}
	uci:foreach("openclash", "config_overwrite", function(s)
		table.insert(order_list, { section = s[".name"], order = tonumber(s.order) or 0 })
	end)
	table.sort(order_list, function(a, b) return a.order < b.order end)
	for idx, item in ipairs(order_list) do
		uci:set("openclash", item.section, "order", tostring(idx))
	end
	uci:commit("openclash")

	HTTP.prepare_content("application/json")
	HTTP.write_json({status="success"})
end

function action_get_subscribe_data()
	local filename = HTTP.formvalue("filename")
	if not filename then
		HTTP.status(500, "Bad Request")
		return
	end

	local data = {}
	-- the config list passes the file name; subscription entries are keyed by the bare config name
	local base = filename:gsub("%.ya?ml$", "")
	uci:foreach("openclash", "config_subscribe", function(s)
		if s.name == filename or s.name == base then
			data = s
			-- UCI list fields: convert to newline-separated strings for frontend
			local sid = s['.name']
			for _, field in ipairs({"sub_headers", "keyword", "ex_keyword", "custom_params"}) do
				local raw = uci:get_list("openclash", sid, field)
				if raw then
					data[field] = table.concat(raw, "\n")
				end
			end
			return false
		end
	end)

	uci:foreach("openclash", "config_age_secret", function(a)
		if (a.name == filename or a.name == base) and (not a.hidden or a.hidden ~= "true") then
			if a.secret then data.config_age_hidden = true end
			if a.public then data.config_age_public = a.public end
			if a.algo then data.config_age_algo = a.algo end
			return false
		end
		if (a.name == filename or a.name == base) and a.hidden and a.hidden == "true" then
			data.config_age_hidden = true
			return false
		end
	end)

	HTTP.prepare_content("application/json")
	HTTP.header("Cache-Control","no-store")
	HTTP.write_json(data)
end

function action_get_subscribe_info_data()
	local filename = HTTP.formvalue("filename")
	if not filename then
		HTTP.status(500, "Bad Request")
		return
	end
	HTTP.prepare_content("application/json")
	HTTP.header("Cache-Control","no-store")
	HTTP.write_json(get_sub_url(filename))
end

function action_subconverter_version()
	local raw_url = HTTP.formvalue("url") or ""
	local version_url, err = parse_subconverter_version_url(raw_url)
	HTTP.prepare_content("application/json")

	if not version_url then
		HTTP.write_json({status = "error", message = err or "invalid"})
		return
	end

	local cmd = table.concat({
		"curl -fsS --connect-timeout 3 -m 6 --retry 0",
		"-H " .. UTIL.shellquote("Accept: text/plain, */*"),
		"-H " .. UTIL.shellquote("Origin: https://openclash.local"),
		"-H " .. UTIL.shellquote("Sec-Fetch-Mode: cors"),
		"-H " .. UTIL.shellquote("Sec-Fetch-Dest: empty"),
		"-H " .. UTIL.shellquote("User-Agent: OpenClash Subconverter Version Check"),
		UTIL.shellquote(version_url),
		"2>/dev/null | head -c 4096"
	}, " ")
	local version = sanitize_subconverter_version_text(SYS.exec(cmd))

	if version == "" then
		HTTP.write_json({status = "unrecognized"})
	else
		HTTP.write_json({status = "success", version = version})
	end
end

function action_generate_age_key()
	HTTP.prepare_content("application/json")
	HTTP.write_json({status = "error", message = "Disabled by AX6 protected core profile"})
end

function action_cal_age_public_key()
	HTTP.prepare_content("application/json")
	HTTP.write_json({status = "error", message = "Disabled by AX6 protected core profile"})
end

function action_add_age_config()
	HTTP.prepare_content("application/json")
	HTTP.write_json({status = "error", message = "Disabled by AX6 protected core profile"})
end

-- The signed AX6 core profile already rejects OIX_TOKEN / OIX_PARAMS.
-- Do not collect credentials or start a different distribution on its behalf.
local function oix_unsupported()
	HTTP.status(409, "Unsupported core profile")
	HTTP.prepare_content("application/json")
	HTTP.write_json({status="error", message="OIX requires a different core. Configure an HTTPS subscription instead."})
end
oix_login_info_save = oix_unsupported
oix_params_sync = oix_unsupported
oix_params_get = oix_unsupported
oix_login = oix_unsupported
oix_logout = oix_unsupported
oix_info = oix_unsupported
oix_checkin = oix_unsupported

function action_theme_get()
	local result = {
		mode = uci:get("openclash", "config", "theme_mode") or "",
		name = uci:get("openclash", "config", "theme_name") or "",
		custom = uci:get("openclash", "config", "theme_custom") or ""
	}
	HTTP.prepare_content("application/json")
	HTTP.write_json(result)
end

function action_theme_save()
	local mode = HTTP.formvalue("mode") or ""
	local name = HTTP.formvalue("name") or ""
	local custom = HTTP.formvalue("custom")
	if mode ~= "" then
		if mode ~= "light" and mode ~= "dark" and mode ~= "auto" then
			HTTP.status(400, "Invalid mode")
			HTTP.write_json({status = "error", msg = "invalid mode"})
			return
		end
		uci:set("openclash", "config", "theme_mode", mode)
	end
	if name ~= "" then
		local valid = {classic = true, cyan = true, indigo = true, graphite = true, amber = true, imperial = true, rose = true, smoky = true, custom = true}
		if not valid[name] then
			HTTP.status(400, "Invalid theme")
			HTTP.write_json({status = "error", msg = "invalid theme"})
			return
		end
		uci:set("openclash", "config", "theme_name", name)
	end
	if custom ~= nil then
		custom = custom:lower()
		if custom == "" then
			uci:delete("openclash", "config", "theme_custom")
		elseif custom:match("^#%x%x%x%x%x%x$") then
			uci:set("openclash", "config", "theme_custom", custom)
		else
			HTTP.status(400, "Invalid color")
			HTTP.write_json({status = "error", msg = "invalid color"})
			return
		end
	end
	uci:commit("openclash")
	HTTP.prepare_content("application/json")
	HTTP.write_json({status = "success"})
end
