-- 上网设置页的后台（uhttpd CGI，/www/fleet-setup/cgi-bin/api 调它）。
--
-- 家里设备打开 http://192.168.10.1 就是这个页面（完整后台 LuCI、SSH、网页终端只能经 Headscale 内网打开）：
--   * 不用登录：看状态（宽带、海外网络、到期、时区）和客服二维码（扫码打开客服网站：续费、客服、售后、问题反馈）；
--     服务器没开客服网站时直接显示收款码、联系方式和“我已付款”；
--   * 用管理密码登录：宽带设置（自动获取 / 宽带拨号 / 静态 IP）、改 WiFi 名字和密码、改管理密码、
--     手动升级固件（只认我们签过名的升级包）。
--     管理密码（1.4.7）：出厂和 WiFi 初始密码是同一个（固件里的 /etc/fleet/wifi-default），客户登录后自己改；
--     改过的只存加盐的 SHA-256（/etc/fleet/setup-pass），升级保留。固件没带初始密码时沿用老办法：用 WiFi 密码登录。
--
-- 安全：
--   * 只认 IP 直写、单个词或 .lan 结尾的访问地址（防 DNS 重绑定）；
--   * 写操作只收 JSON 或二进制、带 Origin 时必须和访问地址一致（别的网站借浏览器发不过来）；
--   * 登录凭据放 Authorization 头（不用 Cookie，没有跨站请求伪造的问题）；连错 5 次锁 10 分钟；
--   * 升级包：两个文件（firmware.bin + firmware.bin.sig）的 tar，用固件里的公钥验签、sysupgrade -T 检查都过了才让刷。

local agent = FLEET_SETUP_AGENT
if not agent then
	FLEET_AGENT_LIBRARY = true
	agent = dofile("/usr/bin/fleet-agent")
end

local M = { agent = agent }
M.STATE_DIR = "/tmp/fleet-setup"
M.SESSIONS = M.STATE_DIR .. "/sessions.json"
M.FAILS = M.STATE_DIR .. "/fails.json"
M.PAID_STAMP = M.STATE_DIR .. "/paid.stamp"
M.PASS_FILE = "/etc/fleet/setup-pass"
-- 登记码（1.4.8）：管理通道一直连不上（多半是固件里带的登记密钥失效了）时，客服在服务器上生成一个一次性的
-- 登记码念给客户，客户在这个页面填进去，路由器用它重新登记
M.ENROLL_KEY_FILE = "/etc/ts-authkey"
-- 远程协助（1.4.8）：管理通道连不上、客服又要进路由器查问题时，客户在这个页面点“开始远程协助”：
-- 路由器用 tailcat 临时开一条加密通道（只通到本机的后台 80、网页终端 7681、SSH 22，进去照样要 root 密码），
-- 页面显示一串地址，客户发给客服。半小时自动关，每次的地址都是新的，关了就作废。
M.ASSIST_BIN = "/usr/bin/tailcat"
M.ASSIST_DIR = "/tmp/fleet/assist"
M.ASSIST_SECONDS = 1800
M.ASSIST_PORTS = "80,7681,22"
M.UPGRADE_DIR = "/tmp/fleet-manual"
M.SESSION_IDLE = 1800
M.MAX_SESSIONS = 8
M.MAX_FAILS = 5
M.LOCK_SECONDS = 600
M.MAX_PACKAGE = 80 * 1024 * 1024
M.MIN_PACKAGE = 1024 * 1024

local shell_quote = agent.shell_quote

M.env = {
	getenv = os.getenv,
	read_stdin = function(n) return io.stdin:read(n) end,
	write_stdout = function(s) io.stdout:write(s) end,
	random_hex = function(bytes)
		local f = io.open("/dev/urandom", "rb")
		if not f then return nil end
		local raw = f:read(bytes)
		f:close()
		if not raw or #raw ~= bytes then return nil end
		return (raw:gsub(".", function(ch) return string.format("%02x", ch:byte()) end))
	end,
	-- 把请求体写进文件（升级包）：边读边写，不整个放进内存
	save_stdin = function(path, length)
		local f = io.open(path, "wb")
		if not f then return false end
		local left = length
		while left > 0 do
			local chunk = io.stdin:read(math.min(65536, left))
			if not chunk or #chunk == 0 then break end
			f:write(chunk)
			left = left - #chunk
		end
		f:close()
		return left == 0
	end,
}

local function json()
	return require("luci.jsonc")
end

local function trim(s)
	return (tostring(s or ""):gsub("^%s+", ""):gsub("%s+$", ""))
end

-- ---------------------------------------------------------------- 请求检查

-- 防 DNS 重绑定：只认 IP 直写（可以带端口）、单个词的名字、.lan 结尾、localhost
function M.host_ok(host)
	host = tostring(host or ""):lower()
	local name = host:match("^%[([%x:]+)%]:?%d*$") or host:match("^([^:]+):?%d*$")
	if not name or name == "" then return false end
	if agent.is_ipv4(name) or agent.is_ipv6(name) then return true end
	if not name:match("^[%w%-%.]+$") then return false end
	if name == "localhost" or not name:find("%.") then return true end
	return name:match("%.lan$") ~= nil
end

-- 写操作：只收 JSON 或二进制（别的网站用表单发不过来）；带 Origin 时必须和访问地址一致
function M.write_ok(req, want_type)
	if req.method ~= "POST" then return false end
	local ctype = (req.content_type or ""):lower():match("^([^;%s]+)") or ""
	if ctype ~= want_type then return false end
	if req.origin and req.origin ~= "" and req.origin ~= "null" then
		local origin_host = req.origin:lower():match("^https?://([^/]+)$")
		if origin_host ~= tostring(req.host or ""):lower() then return false end
	end
	return true
end

-- ---------------------------------------------------------------- 登录

local function now() return agent.env.now() end

function M.wifi_password()
	local _, key = agent.wifi_info(agent.env.cursor())
	return key
end

local function pass_hash(salt, password)
	return agent.env.exec("printf '%s' " .. shell_quote(salt .. ":" .. password) .. " | sha256sum"):match("^(%x+)")
end

-- 客户改过的管理密码：返回 盐, 哈希；没改过返回 nil
local function stored_pass()
	local salt, hash = (agent.env.read(M.PASS_FILE) or ""):match("^(%x+):(%x+)%s*$")
	if salt and #hash == 64 then return salt, hash end
	return nil
end

-- 管理密码还是不是出厂的那个（页面据此提醒客户改）
function M.pass_is_default()
	return stored_pass() == nil and agent.wifi_default() ~= nil
end

local function same(a, b)
	if type(a) ~= "string" or type(b) ~= "string" or #a ~= #b then return false end
	local diff = 0
	for i = 1, #a do
		if a:byte(i) ~= b:byte(i) then diff = diff + 1 end
	end
	return diff == 0
end

-- 这个密码对不对。第二个返回值 false 表示路由器上根本没有可用的密码（不算输错）
function M.check_password(password)
	local salt, hash = stored_pass()
	local key = (not salt) and (agent.wifi_default() or M.wifi_password()) or nil
	if not salt and not key then return false, false end
	if type(password) ~= "string" or #password == 0 or #password > 64 then return false, true end
	if salt then return same(pass_hash(salt, password) or "", hash), true end
	return same(password, key), true
end

-- 改管理密码：要先报对现在的。返回 true 或 nil, 原因
function M.set_password(old, new)
	if not M.check_password(old) then return nil, "现在的密码不对" end
	if not agent.wifi_key_ok(new) then
		return nil, "新密码要 8 到 63 位，只能用英文字母、数字和常见符号，不能有空格和引号"
	end
	local salt = M.env.random_hex(8)
	local hash = salt and pass_hash(salt, new)
	if not hash or #hash ~= 64 then return nil, "没改成，再试一次" end
	if not agent.env.write(M.PASS_FILE, salt .. ":" .. hash .. "\n") then return nil, "没改成，再试一次" end
	agent.env.run("chmod 600 " .. M.PASS_FILE)
	agent.env.log("客户在上网设置页改了管理密码")
	return true
end

-- ------------------------------------------------------------ 登记码
-- 返回 true 或 nil, 原因
function M.enroll(code)
	if type(code) ~= "string" then return nil, "请填登记码" end
	code = code:gsub("%s", "")
	if #code < 16 or #code > 200 or not code:match("^[%w_%-]+$") then
		return nil, "登记码不对：应该是客服给的一串英文字母和数字，中间没有空格"
	end
	local st = agent.status_info()
	if st.ts_up then return nil, "管理通道是正常的，不需要登记码" end
	if not st.wan_up then return nil, "宽带还没连上，先把宽带接通再填登记码" end
	if not agent.env.write(M.ENROLL_KEY_FILE, code) then return nil, "没保存成功，再试一次" end
	agent.env.run("chmod 600 " .. M.ENROLL_KEY_FILE)
	agent.env.run("/usr/bin/ts-autologin.sh --enroll >/dev/null 2>&1 &")
	agent.env.log("客户在上网设置页填了登记码，正在重新登记")
	return true
end

-- ------------------------------------------------------------ 远程协助
local function assist_pid()
	local pid = (agent.env.read(M.ASSIST_DIR .. "/pid") or ""):match("^(%d+)")
	if pid and (agent.env.read("/proc/" .. pid .. "/cmdline") or ""):find("tailcat", 1, true) then return pid end
	return nil
end

function M.assist_view()
	local view = { available = agent.env.exists(M.ASSIST_BIN) and true or false, running = false }
	local pid = assist_pid()
	local log = agent.env.read(M.ASSIST_DIR .. "/log") or ""
	if pid then
		view.running = true
		view.address = log:match("Server listening with new address: (tc[%w_%-]+)")
		local started = tonumber((agent.env.read(M.ASSIST_DIR .. "/started") or ""):match("^(%d+)"))
		local up = agent.uptime()
		if started and up then view.left = math.max(0, M.ASSIST_SECONDS - (up - started)) end
	elseif log ~= "" then
		-- 没起来或者已经退出：把最后一行说明带给页面（不含地址）
		local last
		for line in log:gmatch("[^\n]+") do
			if not line:find("tc" .. ("[%w_%-]"):rep(30)) then last = line end
		end
		view.note = last and last:sub(1, 200) or nil
	end
	return view
end

function M.assist_stop()
	local pid = assist_pid()
	if pid then agent.env.run("kill " .. pid .. " 2>/dev/null") end
	agent.env.run("rm -f " .. M.ASSIST_DIR .. "/pid " .. M.ASSIST_DIR .. "/log " .. M.ASSIST_DIR .. "/started")
	if pid then agent.env.log("远程协助已关闭") end
	return true
end

-- 返回 true 或 nil, 原因
function M.assist_start()
	if not agent.env.exists(M.ASSIST_BIN) then return nil, "这个固件没带远程协助" end
	if assist_pid() then return true end
	local c = agent.env.cursor()
	local env = "HOME=" .. M.ASSIST_DIR
	-- 默认用 tailcat 官方的中继；国内连不上的话在路由器上设自己的中继表：
	--   uci set fleet.main.assist_derpmap=https://… && uci commit fleet
	local map = c:get("fleet", "main", "assist_derpmap")
	if map and map:match("^https://[%w%.%-_/:%%?=&]+$") then env = env .. " TAILCAT_DERPMAP_URL=" .. shell_quote(map) end
	local d = M.ASSIST_DIR
	agent.env.run("mkdir -p " .. d .. " && chmod 700 " .. d .. " && rm -f " .. d .. "/log " .. d .. "/pid"
		.. " && cut -d. -f1 /proc/uptime > " .. d .. "/started"
		.. " && ( " .. env .. " " .. M.ASSIST_BIN .. " --key=new serve " .. M.ASSIST_PORTS .. " >" .. d .. "/log 2>&1 &"
		.. " P=$!; echo $P > " .. d .. "/pid; sleep " .. M.ASSIST_SECONDS
		.. "; grep -q tailcat /proc/$P/cmdline 2>/dev/null && kill $P ) </dev/null >/dev/null 2>&1 &")
	agent.env.log("客户在上网设置页开了远程协助（半小时自动关）")
	return true
end

local function load_sessions()
	local s = agent.read_json(M.SESSIONS)
	return type(s) == "table" and s or {}
end

-- 返回 true 或 nil, 原因（locked 时第三个值是还要等几秒）
function M.login(password)
	agent.env.run("mkdir -p " .. M.STATE_DIR .. " && chmod 700 " .. M.STATE_DIR)
	local fails = agent.read_json(M.FAILS) or {}
	local t = now()
	local locked_until = tonumber(fails["until"]) or 0
	if locked_until > t then return nil, "locked", locked_until - t end
	local ok, usable = M.check_password(password)
	if not usable then return nil, "no_password" end
	if not ok then
		local count = (t - (tonumber(fails.since) or 0) < M.LOCK_SECONDS) and (tonumber(fails.count) or 0) + 1 or 1
		local new = { count = count, since = (count == 1) and t or fails.since }
		if count >= M.MAX_FAILS then new["until"] = t + M.LOCK_SECONDS end
		agent.write_json(M.FAILS, new)
		agent.env.log("上网设置页登录失败（第 " .. count .. " 次）")
		if new["until"] then return nil, "locked", M.LOCK_SECONDS end
		return nil, "bad_password"
	end
	agent.env.remove(M.FAILS)
	local token = M.env.random_hex(16)
	if not token then return nil, "internal" end
	local sessions, list = load_sessions(), {}
	for tok, last in pairs(sessions) do
		if type(tok) == "string" and t - (tonumber(last) or 0) < M.SESSION_IDLE then list[#list + 1] = { tok, last } end
	end
	table.sort(list, function(a, b) return a[2] > b[2] end)
	local keep = { [token] = t }
	for i = 1, math.min(#list, M.MAX_SESSIONS - 1) do keep[list[i][1]] = list[i][2] end
	agent.write_json(M.SESSIONS, keep)
	return token
end

function M.session_ok(auth)
	local token = tostring(auth or ""):match("^Bearer%s+(%x+)$")
	if not token or #token ~= 32 then return false end
	local sessions = load_sessions()
	local last = tonumber(sessions[token])
	if not last or now() - last >= M.SESSION_IDLE then return false end
	if now() - last > 60 then -- 一分钟最多写一次
		sessions[token] = now()
		agent.write_json(M.SESSIONS, sessions)
	end
	return true, token
end

function M.logout(token)
	local sessions = load_sessions()
	sessions[token] = nil
	agent.write_json(M.SESSIONS, sessions)
end

-- ---------------------------------------------------------------- 宽带设置

-- 子网掩码：二进制是一串 1 后面跟一串 0，/8 到 /30
local function is_mask(m)
	if not agent.is_ipv4(m) then return false end
	local ones, seen_zero = 0, false
	for o in m:gmatch("%d+") do
		local v = tonumber(o)
		for bit = 7, 0, -1 do
			local set = math.floor(v / 2 ^ bit) % 2 == 1
			if set then
				if seen_zero then return false end
				ones = ones + 1
			else
				seen_zero = true
			end
		end
	end
	return ones >= 8 and ones <= 30
end

local function ip_num(ip)
	local n = 0
	for o in tostring(ip):gmatch("%d+") do n = n * 256 + tonumber(o) end
	return n
end

local function same_subnet(a, b, mask)
	local m = ip_num(mask)
	local function band(x, y)
		local r, bit = 0, 1
		for _ = 1, 32 do
			if x % 2 == 1 and y % 2 == 1 then r = r + bit end
			x, y, bit = math.floor(x / 2), math.floor(y / 2), bit * 2
		end
		return r
	end
	return band(ip_num(a), m) == band(ip_num(b), m)
end

function M.lan_ip(c)
	local ip = c:get("network", "lan", "ipaddr")
	if type(ip) == "table" then ip = ip[1] end
	return type(ip) == "string" and ip:match("^([%d%.]+)") or nil
end

-- ---------------------------------------------------------------- 设备设置脚本下载
-- 检测页的“一键设置这台电脑 / 下载修复脚本”：按出口时区把静态模板里的参数填好再发。
-- 参数只接受白名单枚举（系统、时区、语言、模式、修复项），任何别的值一律拒绝，
-- 填进脚本的永远是映射表里的固定字符串，不拼用户输入，防注入。
M.DEVICE_SETUP_DIR = "/usr/share/fleet/device-setup"
local SETUP_OS = { windows = "windows.cmd", mac = "mac.command" }
local SETUP_ITEMS = { tz = true, lang = true, locale = true, geo = true }

-- query：{ os, tz, lang, mode, items }（都是字符串或 nil）
-- 成功返回 200, {}, raw（脚本文件）；参数不对返回 400, { error }
function M.device_setup(query)
	query = type(query) == "table" and query or {}
	local file = SETUP_OS[query.os or ""]
	if not file then return 400, { error = "os" } end
	-- 时区缺省用路由器当前时区；给了就必须在映射表里
	local zone = query.tz
	if zone == nil or zone == "" then zone = agent.portal_status().tz_iana end
	local profile = agent.tz_profile(zone)
	if not profile then return 400, { error = "tz" } end
	if query.lang ~= nil and query.lang ~= "" and query.lang ~= agent.TARGET_LANG then
		return 400, { error = "lang" }
	end
	local mode = query.mode or "preset"
	if mode ~= "preset" and mode ~= "fix" then return 400, { error = "mode" } end
	local items = {}
	if mode == "fix" then
		for item in (query.items or ""):gmatch("[^,]+") do
			if not SETUP_ITEMS[item] then return 400, { error = "items" } end
			items[#items + 1] = item
		end
		if #items == 0 then return 400, { error = "items" } end
	end
	local tpl = agent.env.read(M.DEVICE_SETUP_DIR .. "/" .. file)
	if not tpl then return 500, { error = "template" } end
	local values = {
		IANA_TZ = zone, WINDOWS_TZ = profile.win, CITY = profile.city,
		MODE = mode, FIX_ITEMS = table.concat(items, ","),
	}
	local body = tpl:gsub("{{([%w_]+)}}", function(k) return values[k] or "" end)
	if query.os == "windows" then
		-- cmd.exe 只认 CRLF 行尾：模板是 LF，直接发下去会被当成一整行，
		-- @echo off 后直接退出，窗口一闪而过、什么都不显示。发之前统一转 CRLF。
		body = body:gsub("\r\n", "\n"):gsub("\n", "\r\n")
	end
	local name = query.os == "windows" and "device-setup.cmd" or "device-setup.command"
	return 200, {}, { content_type = "text/plain", body = body, disposition = 'attachment; filename="' .. name .. '"' }
end

function M.wan_view()
	local c = agent.env.cursor()
	local dns = c:get("network", "wan", "dns")
	if type(dns) == "string" then dns = { dns } end
	local out = { proto = c:get("network", "wan", "proto") or "dhcp" }
	if out.proto == "pppoe" then
		out.username = c:get("network", "wan", "username") or ""
		out.has_password = (c:get("network", "wan", "password") or "") ~= ""
	elseif out.proto == "static" then
		out.ipaddr = c:get("network", "wan", "ipaddr") or ""
		out.netmask = c:get("network", "wan", "netmask") or ""
		out.gateway = c:get("network", "wan", "gateway") or ""
		out.dns = agent.array(type(dns) == "table" and dns or {})
	end
	return out
end

-- 看着像可以打的字（不含换行、引号以外的控制字符）
local function printable(s, max)
	return type(s) == "string" and #s >= 1 and #s <= max and not s:find("[%z\1-\31\127]")
end

-- 返回 true 或 nil, 给客户看的原因
function M.set_wan(w)
	if type(w) ~= "table" then return nil, "格式不对" end
	local c = agent.env.cursor()
	if c:get("network", "wan") ~= "interface" then return nil, "这台路由器没有 wan 接口" end
	local proto = w.proto
	local clear = { "username", "password", "ipaddr", "netmask", "gateway", "dns", "service", "ac" }
	if proto == "dhcp" then
		for _, k in ipairs(clear) do c:delete("network", "wan", k) end
		c:set("network", "wan", "proto", "dhcp")
	elseif proto == "pppoe" then
		local user, pass = w.username, w.password
		if not printable(user, 64) or user:find("[%s'\"\\]") then return nil, "宽带账号不对（不能有空格、引号）" end
		local old_pass = c:get("network", "wan", "password")
		if pass == nil or pass == "" then
			if c:get("network", "wan", "proto") ~= "pppoe" or not old_pass or old_pass == "" then
				return nil, "请填宽带密码"
			end
			pass = old_pass
		elseif not printable(pass, 64) then
			return nil, "宽带密码不对（1 到 64 个字符）"
		end
		for _, k in ipairs(clear) do c:delete("network", "wan", k) end
		c:set("network", "wan", "proto", "pppoe")
		c:set("network", "wan", "username", user)
		c:set("network", "wan", "password", pass)
		c:set("network", "wan", "ipv6", "0") -- 固件只用 IPv4
	elseif proto == "static" then
		local ip, mask, gw = trim(w.ipaddr), trim(w.netmask), trim(w.gateway)
		if not agent.is_ipv4(ip) then return nil, "IP 地址不对" end
		if not is_mask(mask) then return nil, "子网掩码不对" end
		if not agent.is_ipv4(gw) then return nil, "网关不对" end
		if not same_subnet(ip, gw, mask) then return nil, "网关和 IP 地址不在一个网段" end
		local lan = M.lan_ip(c)
		if lan and same_subnet(ip, lan, "255.255.255.0") then return nil, "这个地址和路由器的内网（" .. lan .. "）冲突" end
		local dns = {}
		for _, d in ipairs(type(w.dns) == "table" and w.dns or {}) do
			d = trim(d)
			if d ~= "" then
				if not agent.is_ipv4(d) or #dns >= 2 then return nil, "DNS 不对（最多两个 IPv4 地址）" end
				dns[#dns + 1] = d
			end
		end
		for _, k in ipairs(clear) do c:delete("network", "wan", k) end
		c:set("network", "wan", "proto", "static")
		c:set("network", "wan", "ipaddr", ip)
		c:set("network", "wan", "netmask", mask)
		c:set("network", "wan", "gateway", gw)
		if #dns > 0 then c:set("network", "wan", "dns", dns) end
	else
		return nil, "上网方式不对"
	end
	c:commit("network")
	agent.env.log("上网设置页改了宽带设置：" .. proto)
	agent.env.run("( sleep 1; /etc/init.d/network reload ) >/dev/null 2>&1 &")
	return true
end

-- ---------------------------------------------------------------- 手动升级

local function free_tmp_bytes()
	local kb = tonumber(agent.env.exec("df -k /tmp 2>/dev/null | awk 'NR==2 {print $4}'"):match("%d+") or "0")
	return kb * 1024
end

-- 升级包：只能有 firmware.bin 和 firmware.bin.sig 两个普通文件（busybox tar -tv 的输出）。返回两个成员名或 nil
function M.check_members(listing)
	local found = {}
	local n = 0
	for line in tostring(listing or ""):gmatch("[^\n]+") do
		n = n + 1
		local kind = line:sub(1, 1)
		local name = line:match("%s(%S+)$")
		if kind ~= "-" or not name then return nil end
		local plain = name:gsub("^%./", "")
		if plain ~= "firmware.bin" and plain ~= "firmware.bin.sig" then return nil end
		if found[plain] then return nil end
		found[plain] = name
	end
	if n ~= 2 or not found["firmware.bin"] or not found["firmware.bin.sig"] then return nil end
	return found["firmware.bin"], found["firmware.bin.sig"]
end

-- 收下上传的升级包并检查。返回 { size = 固件大小 } 或 nil, 原因
function M.receive_upgrade(length)
	local dir = M.UPGRADE_DIR
	local pkg, img, sig = dir .. "/pkg.tar", dir .. "/firmware.bin", dir .. "/firmware.bin.sig"
	local function fail(why)
		agent.env.run("rm -rf " .. dir)
		return nil, why
	end
	if not length or length < M.MIN_PACKAGE or length > M.MAX_PACKAGE then return nil, "文件大小不对，不像升级包" end
	local pub = agent.env.read(agent.PUBKEY)
	if not pub or pub == "" or not agent.env.exec("command -v usign 2>/dev/null"):match("usign") then
		return nil, "这版固件不支持手动升级（没有签名公钥）"
	end
	agent.env.run("rm -rf " .. dir)
	if free_tmp_bytes() < length * 2 + 32 * 1024 * 1024 then return nil, "路由器内存不够，重启路由器后再试" end
	agent.env.run("mkdir -p " .. dir .. " && chmod 700 " .. dir)
	if not M.env.save_stdin(pkg, length) then return fail("上传没完成，再试一次") end
	local a, b = M.check_members(agent.env.exec("tar -tvf " .. shell_quote(pkg) .. " 2>/dev/null"))
	if not a then return fail("不是升级包（要用发给你的 .tar 升级包，别解压）") end
	if agent.env.run("tar -xf " .. shell_quote(pkg) .. " -C " .. shell_quote(dir) .. " " .. shell_quote(a) .. " "
		.. shell_quote(b) .. " >/dev/null 2>&1") ~= 0 then
		return fail("升级包解不开")
	end
	agent.env.run("rm -f " .. shell_quote(pkg))
	if a ~= "firmware.bin" then agent.env.run("mv -f " .. shell_quote(dir .. "/" .. a) .. " " .. shell_quote(img)) end
	if b ~= "firmware.bin.sig" then agent.env.run("mv -f " .. shell_quote(dir .. "/" .. b) .. " " .. shell_quote(sig)) end
	if agent.env.run("usign -V -q -m " .. shell_quote(img) .. " -p " .. shell_quote(agent.PUBKEY) .. " -x "
		.. shell_quote(sig)) ~= 0 then
		agent.env.log("上网设置页：手动升级包签名不对，拒绝")
		return fail("签名不对：这不是我们发布的固件，不能刷")
	end
	if agent.env.run("sysupgrade -T " .. shell_quote(img) .. " >/dev/null 2>&1") ~= 0 then
		return fail("这个固件不适合这台路由器（型号不对）")
	end
	local size = tonumber((agent.env.exec("wc -c < " .. shell_quote(img)):match("%d+")) or "0")
	agent.env.write(dir .. "/verified", tostring(now()))
	agent.env.log("上网设置页：手动升级包校验通过（" .. math.floor(size / 1048576) .. "MB）")
	return { size = size }
end

function M.start_flash()
	local dir = M.UPGRADE_DIR
	local stamp = tonumber(agent.env.read(dir .. "/verified") or "")
	if not stamp or now() - stamp > 1800 or not agent.env.exists(dir .. "/firmware.bin") then
		return nil, "先上传升级包"
	end
	agent.env.log("上网设置页：开始手动升级（保留配置），路由器会自动重启")
	agent.env.upgrade(dir .. "/firmware.bin")
	return true
end

-- ---------------------------------------------------------------- 请求处理

-- req：{ method, action, host, origin, content_type, length, auth, body（JSON 请求才有） }
-- 返回 HTTP 状态码, 回复（Lua 表）
function M.handle(req)
	-- 连通性探测（uhttpd 的 404 处理送来的，见 Fleet.sh 的 error_page）：只认 GET；
	-- 探测域名不在 host_ok 的白名单里，所以这条分支放最前面
	if req.action == "probe" and req.method == "GET" then return M.probe(req) end
	if not M.host_ok(req.host) then return 403, { error = "bad_host" } end
	local action = req.action
	local authed, token = M.session_ok(req.auth)

	if action == "status" and req.method == "GET" then
		local info = agent.status_info()
		info.wan_proto = agent.env.cursor():get("network", "wan", "proto") or ""
		info.logged_in = authed
		info.default_pass = M.pass_is_default()
		return 200, info
	end

	if action == "portal-status" and req.method == "GET" then
		-- 检测页要的路由器侧状态（不用登录；不含任何密钥）
		return 200, agent.portal_status(req.remote)
	end

	if action == "device-setup" and req.method == "GET" then
		-- 一键设置脚本下载（不用登录，和 portal-status 同级；参数白名单在 M.device_setup 里）
		return M.device_setup(req.query)
	end

	if action == "portal-done" then
		-- 检测页点“完成”：记一次（一天内不再弹），时区照 tzcheck 的路子记
		if not M.write_ok(req, "application/json") then return 403, { error = "csrf" } end
		local body = type(req.body) == "table" and req.body or {}
		local lang = body.lang
		if lang ~= nil and (type(lang) ~= "string" or #lang > 20 or not lang:match("^[%w%-]+$")) then
			return 400, { error = "lang" }
		end
		if body.tz ~= nil or body.offset ~= nil then
			local res, why = agent.record_client_tz(req.remote, body.tz, body.offset)
			-- 时区格式不对才 400；ARP 里查不到这台设备只是记不上，不卡用户
			if not res and why ~= "mac" then return 400, { error = why } end
		end
		agent.record_portal(req.remote, "done", body.tz, lang)
		return 200, { ok = true }
	end

	if action == "portal-optout" then
		-- 检测页点“这台设备不再提示”：以后不再弹
		if not M.write_ok(req, "application/json") then return 403, { error = "csrf" } end
		agent.record_portal(req.remote, "optout")
		return 200, { ok = true }
	end

	if action == "status" and req.method == "GET" then
		local info = agent.status_info()
		info.wan_proto = agent.env.cursor():get("network", "wan", "proto") or ""
		info.logged_in = authed
		info.default_pass = M.pass_is_default()
		return 200, info
	end

	if action == "tzcheck" then
		-- 页面读出这台设备的时区报上来：只用来提醒，不拦上网
		if not M.write_ok(req, "application/json") then return 403, { error = "csrf" } end
		local body = type(req.body) == "table" and req.body or {}
		local res, why = agent.record_client_tz(req.remote, body.tz, body.offset)
		if not res then return 400, { error = why } end
		return 200, res
	end

	if action == "upload" then
		if not M.write_ok(req, "application/octet-stream") then return 403, { error = "csrf" } end
		if not authed then return 401, { error = "login" } end
		local res, why = M.receive_upgrade(req.length)
		if not res then return 400, { error = "upgrade", message = why } end
		return 200, { ok = true, size = res.size }
	end

	if req.method == "GET" and action == "wan" then
		if not authed then return 401, { error = "login" } end
		return 200, M.wan_view()
	end

	if req.method == "GET" and action == "assist" then
		if not authed then return 401, { error = "login" } end
		return 200, M.assist_view()
	end

	if req.method == "GET" and action == "wifi" then
		if not authed then return 401, { error = "login" } end
		-- 只给名字：密码不回显（客户自己知道；忘了就改一个新的）
		return 200, { ssid = agent.wifi_info(agent.env.cursor()) or "" }
	end

	if not M.write_ok(req, "application/json") then return 403, { error = "csrf" } end
	local body = type(req.body) == "table" and req.body or {}

	if action == "login" then
		local tok, why, wait = M.login(body.password)
		if not tok then return (why == "locked") and 429 or 401, { error = why, wait = wait } end
		return 200, { ok = true, token = tok }
	elseif action == "paid" then
		-- 不用登录（到期的客户最需要）；两分钟最多一次，服务器那边同一台 30 分钟只记一次
		local last = tonumber(agent.env.read(M.PAID_STAMP) or "") or 0
		if now() - last < 120 then return 200, { ok = true, repeated = true } end
		local ok, why = agent.paid(body.channel, body.plan)
		if not ok then return 503, { error = why or "server" } end
		agent.env.run("mkdir -p " .. M.STATE_DIR)
		agent.env.write(M.PAID_STAMP, tostring(now()))
		return 200, { ok = true }
	end

	if not authed then return 401, { error = "login" } end
	if action == "logout" then
		M.logout(token)
		return 200, { ok = true }
	elseif action == "wan" then
		local ok, why = M.set_wan(body)
		if not ok then return 400, { error = "wan", message = why } end
		return 200, { ok = true }
	elseif action == "wifi" then
		local ok, why = agent.wifi_set(agent.env.cursor(), body.ssid, body.key)
		if not ok then return 400, { error = "wifi", message = why } end
		return 200, { ok = true }
	elseif action == "enroll" then
		local ok, why = M.enroll(body.code)
		if not ok then return 400, { error = "enroll", message = why } end
		return 200, { ok = true }
	elseif action == "assist" then
		if body.stop then
			M.assist_stop()
			return 200, M.assist_view()
		end
		local ok, why = M.assist_start()
		if not ok then return 400, { error = "assist", message = why } end
		return 200, M.assist_view()
	elseif action == "password" then
		local ok, why = M.set_password(body.old, body.new)
		if not ok then return 400, { error = "password", message = why } end
		-- 别的设备上登录着的都退出，只留现在这一个
		agent.write_json(M.SESSIONS, { [token] = now() })
		return 200, { ok = true }
	elseif action == "flash" then
		local ok, why = M.start_flash()
		if not ok then return 400, { error = "upgrade", message = why } end
		return 200, { ok = true }
	end
	return 404, { error = "not_found" }
end

local REASONS = { [200] = "OK", [204] = "No Content", [302] = "Found", [400] = "Bad Request", [401] = "Unauthorized", [403] = "Forbidden",
	[404] = "Not Found", [413] = "Payload Too Large", [429] = "Too Many Requests", [500] = "Internal Server Error",
	[503] = "Service Unavailable" }

-- 连通性探测（uhttpd 的 404 处理把探测请求送到这里）：
-- 该弹检测页就 302 到检测页（同时记一次弹出）；否则回探测本来要的成功响应。
-- 返回 code, body, raw：raw 有值时 cgi() 用 respond_raw 回非 JSON 响应。
M.PORTAL_WINDOW = 120 -- 弹出以后这么多秒内，小窗口来取页面都带去检测页
function M.probe(req)
	local status, ctype, body = agent.probe_response(req.host)
	if not status then
		-- 打开的是路由器自己的地址、但没有这个页面（比如以前收藏的完整后台地址）：回到上网设置页，不给一行看不懂的代码
		local lan = M.lan_ip(agent.env.cursor())
		local host = tostring(req.host or ""):gsub(":%d+$", "")
		if lan and host == lan and req.method == "GET" then
			return 302, {}, { location = "http://" .. lan .. "/" }
		end
		return 404, { error = "not_found" }
	end
	-- Windows 的探测分两步（1.4.30）：系统先悄悄取 /connecttest.txt，被我们 302 以后，它再打开浏览器去
	-- www.msftconnecttest.com/redirect。第一步已经记了“弹过”，第二步要是照旧回成功响应，用户看到的就是
	-- 一页“Microsoft Connect Test”。浏览器来的这一步一律带去检测页。
	-- 认法：路径是 /redirect；拿不到路径时看是不是系统探测自己的名字（Microsoft NCSI）。
	local browser = false
	if status == 200 and body == "Microsoft Connect Test\n" then
		local uri = type(req.uri) == "string" and req.uri or nil
		if uri and not uri:match("^/cgi%-bin/") then
			browser = uri:lower():match("^/redirect") ~= nil
		elseif type(req.ua) == "string" and req.ua ~= "" then
			browser = req.ua:find("Microsoft NCSI", 1, true) == nil
		end
	end
	-- 苹果（Mac、iPhone、iPad）和安卓也是两步，而且两步取的是同一个地址：系统探测被 302 → 弹出小窗口，
	-- 小窗口自己再取一遍。第二遍要是回“Success”，小窗口就是一页 Success 或者一闪就关。
	-- 认法：刚弹过（两分钟内），来的又不是系统探测自己（苹果的探测叫 CaptiveNetworkSupport；安卓小窗口的名字里带 Android）。
	-- 系统探测自己接着来问，照旧回成功：小窗口右上角才会变成“完成”。
	if not browser and type(req.ua) == "string" and req.ua ~= "" then
		local kind = agent.PROBE_HOSTS[(tostring(req.host or ""):lower():match("^([^:]+)") or "")]
		local window = (kind == "apple" and req.ua:find("CaptiveNetworkSupport", 1, true) == nil and req.ua:find("Mozilla", 1, true) ~= nil)
			or (kind == "android" and req.ua:find("Android", 1, true) ~= nil)
		if window and agent.portal_recent(req.remote, M.PORTAL_WINDOW) then browser = true end
	end
	if browser or agent.portal_due(req.remote) then
		agent.record_portal(req.remote, "shown")
		local lan = M.lan_ip(agent.env.cursor())
		local loc = lan and ("http://" .. lan .. "/portal.html") or "/portal.html"
		return 302, {}, { location = loc }
	end
	return status, {}, { content_type = ctype, body = body }
end

function M.respond(code, body)
	local data = agent.encode_json(body)
	M.env.write_stdout(string.format("Status: %d %s\r\nContent-Type: application/json; charset=utf-8\r\n"
		.. "Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nContent-Length: %d\r\n\r\n%s",
		code, REASONS[code] or "OK", #data, data))
end

-- 非 JSON 响应（连通性探测的 204 / 302 / 200 纯文本）：状态行 + 头 + 体
function M.respond_raw(code, raw)
	local body = raw.body or ""
	local head = string.format("Status: %d %s\r\nCache-Control: no-store\r\n", code, REASONS[code] or "OK")
	if raw.location then head = head .. "Location: " .. raw.location .. "\r\n" end
	if raw.disposition then head = head .. "Content-Disposition: " .. raw.disposition .. "\r\n" end
	if raw.content_type then head = head .. "Content-Type: " .. raw.content_type .. "; charset=utf-8\r\n" end
	head = head .. string.format("Content-Length: %d\r\n\r\n", #body)
	M.env.write_stdout(head .. body)
end

function M.cgi()
	local env = M.env.getenv
	local query = env("QUERY_STRING") or ""
	-- 参数解析：只收 key=value，值做百分号解码；action 带连字符（portal-status 这类）也要认
	local params = {}
	for k, v in query:gmatch("([%w_%-]+)=([^&]*)") do
		params[k] = v:gsub("%%(%x%x)", function(h) return string.char(tonumber(h, 16)) end)
	end
	local req = {
		method = env("REQUEST_METHOD") or "GET",
		action = params.a or "",
		query = params,
		host = env("HTTP_HOST") or "",
		origin = env("HTTP_ORIGIN"),
		content_type = env("CONTENT_TYPE") or "",
		length = tonumber(env("CONTENT_LENGTH") or ""),
		auth = env("HTTP_AUTHORIZATION"),
		remote = env("REMOTE_ADDR"),
		uri = env("REQUEST_URI"),
		ua = env("HTTP_USER_AGENT"),
	}
	local ctype = req.content_type:lower():match("^([^;%s]+)") or ""
	if req.method == "POST" and ctype == "application/json" then
		if not req.length or req.length > 8192 then
			M.respond(413, { error = "too_big" })
			return
		end
		local raw = req.length > 0 and M.env.read_stdin(req.length) or ""
		local ok, v = pcall(json().parse, raw or "")
		req.body = ok and type(v) == "table" and v or {}
	end
	local ok, code, body, raw = pcall(M.handle, req)
	if not ok then
		agent.env.log("上网设置页出错：" .. tostring(code))
		M.respond(500, { error = "internal" })
		return
	end
	if raw then M.respond_raw(code, raw) else M.respond(code, body) end
end

return M
