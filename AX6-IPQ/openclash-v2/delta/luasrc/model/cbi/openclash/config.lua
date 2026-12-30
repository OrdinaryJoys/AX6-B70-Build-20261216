
local NXFS = require "nixio.fs"
local SYS = require "luci.sys"
local HTTP = require "luci.http"
local DISP = require "luci.dispatcher"
local UTIL = require "luci.util"
local fs = require "luci.openclash"
local uci = require("luci.model.uci").cursor()
local CHIF = "0"

font_green = [[<b class="oc-txt-good">]]
font_off = [[</b>]]
bold_on = [[<strong>]]
bold_off = [[</strong>]]
align_mid = [[<p align="center">]]
align_mid_off = [[</p>]]

ful = SimpleForm("upload", translate("Config Manage"), nil)
ful.reset = false
ful.submit = false

sul =ful:section(SimpleSection, "")
o = sul:option(FileUpload, "")
o.template = "openclash/upload"
o.cfgvalue = function(self, section)
	return self.value
end

local conf = fs.uci_get_config("config", "config_path")
if not fs.ax6_leaf(conf) or NXFS.readlink(conf) then conf = "/etc/openclash/config/config.yaml" end
local consume, finish = fs.ax6_stream(function(meta)
	if meta.name == "oc_editor_content" then return "config", fs.ax6_leaf(conf) end
	return HTTP.formvalue("file_type", true), meta.file
end)
local streamed = false
HTTP.setfilehandler(function(meta, chunk, eof)
	streamed = true
	consume(meta, chunk, eof)
end)
local valid, posted = pcall(HTTP.formvalue, "upload")
if streamed then
	CHIF = "1"
	if not finish(valid) then
		HTTP.status(409, "Upload refused")
		return
	end
	o.value = translate("File saved")
elseif not valid then
	HTTP.status(400, "Invalid multipart form")
	return
end

if posted then
	if not o.value then
		o.value = translate("No Specify Upload File")
	end
end

local e,a={}
for t,o in ipairs(fs.glob("/etc/openclash/config/*"))do
a=fs.stat(o)
if a and a.type=="regular" and not NXFS.readlink(o) and fs.ax6_leaf(o) then
t=#e+1
e[t]={}
e[t].name=fs.basename(o)
e[t].mtime=os.date("%Y-%m-%d %H:%M:%S",a.mtime)
if fs.uci_get_config("config", "config_path") and string.sub(fs.uci_get_config("config", "config_path"), 23, -1) == e[t].name then
	e[t].state="Enabled"
else
	e[t].state="Disabled"
end
e[t].size=fs.filesize(a.size)
e[t].remove=0
end
end

form=SimpleForm("config_file_list",translate("Config File List"))
form.reset=false
form.submit=false
tb=form:section(Table,e)
st=tb:option(DummyValue,"state",translate("State"))
nm=tb:option(DummyValue,"name",translate("Config Alias"))
sb=tb:option(DummyValue,"name",translate("Subscription Info"))
mt=tb:option(DummyValue,"mtime",translate("Update Time"))
sz=tb:option(DummyValue,"size",translate("Size"))
st.template="openclash/cfg_check"
sb.template="openclash/sub_info_show"

btnis=tb:option(Button,"switch",translate("SwiTch"))
btnis.render=function(o,t,a)
	if not e[t] then return false end
	if fs.IsYamlExt(e[t].name) then
		a.display=""
	else
		a.display="none"
	end
	o.inputstyle="apply"
	Button.render(o,t,a)
end
btnis.write=function(a,t)
	if not e[t] or not fs.ax6_control("select", e[t].name) then
		HTTP.status(409, "Profile selection refused")
		return
	end
	HTTP.redirect(DISP.build_url("admin", "services", "openclash", "config"))
end

btned=tb:option(Button,"edit",translate("Edit"))
btned.inputstyle="apply"
btned.write=function(a,t)
	local file_path = "/etc/openclash/config/" .. fs.basename(e[t].name)
	HTTP.redirect(DISP.build_url("admin", "services", "openclash", "other-file-edit", "config") .. "?file=" .. HTTP.urlencode(file_path))
end

btnrn=tb:option(DummyValue,"/etc/openclash/config/",translate("Rename"))
btnrn.template="openclash/input_rename"
btnrn.rawhtml = true
btnrn.render=function(c,t,a)
	if not e[t] then return end
	c.value = e[t].name
	DummyValue.render(c,t,a)
end

local actions = tb:option(ListValue, "actions", translate("Other"))
actions.render = function(self, t, a)
	if not e[t] then return end
	self.keylist = {}
	self.vallist = {}
	-- Servers manage
	table.insert(self.keylist, "servers_manage")
	table.insert(self.vallist, translate("Servers Manage"))

	-- Copy
	if fs.IsYamlExt(e[t].name) then
		table.insert(self.keylist, "copy")
		table.insert(self.vallist, translate("Copy Config"))
	end

	-- Download
	table.insert(self.keylist, "download")
	table.insert(self.vallist, translate("Download Config"))

	-- Download Running
	if NXFS.access("/etc/openclash/"..e[t].name) then
		table.insert(self.keylist, "download_run")
		table.insert(self.vallist, translate("Download Running Config"))
	end

	-- Remove
	table.insert(self.keylist, "remove")
	table.insert(self.vallist, translate("Remove"))

	ListValue.render(self, t, a)
end

local btnapply = tb:option(Button, "apply", translate("Apply"))
btnapply.inputstyle = "apply"
btnapply.write = function(self, t)
	if not e[t] then return end
	local action = self.map:formvalue("cbid." .. self.map.config .. "." .. t .. ".actions")

	if action == "servers_manage" then
		local file_path = "/etc/openclash/config/" .. fs.basename(e[t].name)
		HTTP.redirect(DISP.build_url("admin", "services", "openclash", "servers") .. "?file=" .. HTTP.urlencode(file_path))
	elseif action == "copy" then
		local copy
		for num=2,256 do
			local alias = fs.filename(e[t].name) .. "-" .. num .. ".yaml"
			if not fs.access("/etc/openclash/config/" .. alias) then
				copy = fs.ax6_save(alias, fs.readfile("/etc/openclash/config/"..e[t].name))
				break
			end
		end
		if not copy then HTTP.status(409, "Profile copy refused"); return end
		HTTP.redirect(DISP.build_url("admin", "services", "openclash", "config"))
	elseif action == "download" then
		local sPath, sFile, fd, block
		sPath = "/etc/openclash/config/"..e[t].name
		sFile = NXFS.basename(sPath)
		if fs.isdirectory(sPath) then
			fd = io.popen('tar -C "%s" -cz .' % {sPath}, "r")
			sFile = sFile .. ".tar.gz"
		else
			fd = nixio.open(sPath, "r")
		end
		if not fd then return end
		HTTP.header('Content-Disposition', 'attachment; filename="%s"' % {sFile})
		HTTP.prepare_content("application/octet-stream")
		while true do
			block = fd:read(nixio.const.buffersize)
			if (not block) or (#block == 0) then break end
			HTTP.write(block)
		end
		fd:close()
		HTTP.close()
	elseif action == "download_run" then
		local sPath, sFile, fd, block
		sPath = "/etc/openclash/"..e[t].name
		sFile = NXFS.basename(sPath)
		if fs.isdirectory(sPath) then
			fd = io.popen('tar -C "%s" -cz .' % {sPath}, "r")
			sFile = sFile .. ".tar.gz"
		else
			fd = nixio.open(sPath, "r")
		end
		if not fd then return end
		HTTP.header('Content-Disposition', 'attachment; filename="%s"' % {sFile})
		HTTP.prepare_content("application/octet-stream")
		while true do
			block = fd:read(nixio.const.buffersize)
			if (not block) or (#block == 0) then break end
			HTTP.write(block)
		end
		fd:close()
		HTTP.close()
	elseif action == "remove" then
		local file_name = fs.basename(e[t].name)
		if not fs.ax6_name(file_name, true) or SYS.call("/usr/sbin/ax6-guard-v2 oc-remove " ..
		   UTIL.shellquote(file_name) .. " >/dev/null 2>&1") ~= 0 then
			HTTP.status(409, "Select another profile before removal")
			return
		end
		fs.config_refs(file_name)
		table.remove(e,t)
		HTTP.redirect(DISP.build_url("admin", "services", "openclash","config"))
	end
end

p = SimpleForm("provider_file_manage",translate("Provider File Manage"))
p.reset = false
p.submit = false

local provider_manage = {
	{proxy_mg, rule_mg}
}

promg = p:section(Table, provider_manage)

o = promg:option(Button, "proxy_mg", " ")
o.inputtitle = translate("Proxy Provider File List")
o.inputstyle = "reload"
o.write = function()
	HTTP.redirect(DISP.build_url("admin", "services", "openclash", "proxy-providers-file-manage"))
end

o = promg:option(Button, "rule_mg", " ")
o.inputtitle = translate("Rule Providers File List")
o.inputstyle = "reload"
o.write = function()
	HTTP.redirect(DISP.build_url("admin", "services", "openclash", "rule-providers-file-manage"))
end

m = SimpleForm("openclash",translate("Config File Edit"))
m.reset = false
m.submit = false

local tab = {
	{user, default}
}

s = m:section(Table, tab)
s.anonymous = true
s.addremove = false

local dconf = "/usr/share/openclash/res/default.yaml"
local conf_name = fs.basename(conf)
if not conf_name then conf_name = "config.yaml"  end
local sconf = "/etc/openclash/"..conf_name

s.description = align_mid..translate("Current Config")..": "..font_green..bold_on..conf_name..bold_off..font_off..align_mid_off

sev = s:option(TextValue, "user")
---sev.description = align_mid..translate("Modify Your Config file:").." "..font_green..bold_on..conf_name..bold_off..font_off.." "..translate("Here, Except The Settings That Were Taken Over")..align_mid_off
sev.rows = 40
sev.wrap = "off"
sev.cfgvalue = function(self, section)
	return fs.readfile(conf) or fs.readfile(dconf) or ""
end
sev.write = function(self, section, value)
if (CHIF == "0" and value and value ~= "oc-editor-streamed") then
	value = value:gsub("\r\n?", "\n")
	local old_value = fs.readfile(conf)
	if value ~= old_value then
		if not fs.ax6_save(fs.ax6_leaf(conf), value) then
			HTTP.status(409, "Profile save refused")
			return false
		end
	end
end
end

def = s:option(TextValue, "default")
if fs.isfile(sconf) then
	---def.description = align_mid..translate("Config File Edited By OpenClash For Running")..align_mid_off
else
	---def.description = align_mid..translate("Default Config File With Correct Template")..align_mid_off
end
def.rows = 40
def.wrap = "off"
def.readonly = true
def.cfgvalue = function(self, section)
	return fs.readfile(sconf) or fs.readfile(dconf) or ""
end
def.write = function(self, section, value)
end

local t = {
	{Commit, Create, Apply}
}

a = m:section(Table, t)

o = a:option(Button, "Commit", " ")
o.inputtitle = translate("Commit Settings")
o.inputstyle = "apply"
o.write = function()
	uci:commit("openclash")
end

o = a:option(DummyValue, "Create", " ")
o.rawhtml = true
o.template = "openclash/input_file_name"
o.value = "/etc/openclash/config/"

o = a:option(Button, "Apply", " ")
o.inputtitle = translate("Apply Settings")
o.inputstyle = "apply"
o.write = function()
	if not fs.ax6_control("restart") then HTTP.status(409, "Activation failed"); return end
	HTTP.redirect(DISP.build_url("admin", "services", "openclash"))
end

m:append(Template("openclash/config_merge_editor"))
m:append(Template("openclash/config_upload"))

return ful , form , p , m
