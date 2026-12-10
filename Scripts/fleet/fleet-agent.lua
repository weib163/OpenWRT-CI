#!/usr/bin/lua
-- fleet-agent：从下发服务拉取本机配置，生成 sing-box 配置（家里设备：国内直连，海外 → VPN 节点，节点再按客户
-- 转到他的住宅 IP；住宅 IP 的账号密码不进路由器；链路断了海外就断网），按住宅 IP 所在地设时区（DHCP 也发给家里设备），
-- 下载收款码给“上网设置”页；同步时顺带上报 CPU 温度、版本、WiFi、出口 IP 和出错情况，按下发服务的安排做批量升级（OTA）。
--
-- 开机运行一次，之后每 10 分钟由 cron 运行；调试时执行 fleet-agent --now（跳过随机等待）。
-- fleet-agent --health 由 cron 每分钟运行：超温告警开始或解除时、服务器说有变化（续费、改设置）时马上同步一次，
--   代理进程或它的防火墙规则没了就重启代理，设置还没完成的 WiFi，
--   并在雅典娜屏幕上插播提示（断网、管理通道断开、链路断开、到期倒计时、后台留言、改手机时区），
--   屏幕编号旁边显示 WiFi 密码。
-- 1.4.3 起：同步时还报健康数据（开机时长、7 天内意外重启和代理崩溃次数、可用内存、家里最近 10 分钟的流量），
--   升级后新系统开机 4 分钟自检（WiFi、宽带、家里网络、代理、海外链路、管理通道、屏幕、上网设置页、DNS）并报给服务器；
--   家里正在用网就先不刷机；执行管理页点的远程操作（只有重启、重启代理、诊断三种，不能下发任意命令）。
-- fleet-agent --status：给“上网设置”页看的状态（JSON，不含密钥）。
-- fleet-agent --proxy-init：代理服务启动前调用，没有配置时先写一份“海外断开、国内照常”的配置。
-- fleet-agent --wifi-init：刷机或恢复出厂后第一次开机调用，设置这台的 WiFi 名字和密码。
-- Tailscale 掉了登录（比如服务器重装过）时，用固件里的登录密钥自己重新登录（一小时最多一次）。
-- 日志：logread -e fleet-agent；代理日志：logread -e sing-box
--
-- 依赖固件里已有的 lua、luci-lib-jsonc（luci.jsonc）、libuci-lua（uci）、uclient-fetch、curl、tailscale、sing-box；
-- 批量升级另外要 usign 和 /etc/fleet/fw-sign.pub。

local M = {}
M.VERSION = "1.4.31"
M.STATE_FILE = "/etc/fleet/state.json"
M.LAST_FILE = "/etc/fleet/last.json"
M.ERROR_FILE = "/etc/fleet/last_error"
M.OTA_FILE = "/etc/fleet/ota.json"
-- 编译号（编译时间，如 26.11.23-14.05.33）：批量升级靠它认版本，每次编译都不一样
M.BUILD_FILE = "/etc/fleet/build_id"
M.PUBKEY = "/etc/fleet/fw-sign.pub"
M.OTA_DIR = "/tmp/fleet-ota"
M.OTA_MAX_TRIES = 2
M.RELOGIN_STAMP = "/tmp/fleet-relogin"
M.LOCK_DIR = "/var/lock/fleet-agent.lock"
M.FLEET_TAG = "tag:fleet"
-- 温度和屏幕：状态都放内存盘（/tmp），每分钟写也不伤闪存
M.HEALTH_FILE = "/tmp/fleet/health.json"
M.REPORTED_FILE = "/tmp/fleet/reported"
M.HEALTH_LOCK_DIR = "/var/lock/fleet-health.lock"
M.TEMP_ALERT_DEFAULT = 90
M.TEMP_HYSTERESIS = 3
M.SCREEN = "athena_led"
-- 占位符不能以 - 开头：屏幕程序把它当命令行参数收，会被当成选项而启动失败
M.SCREEN_PLACEHOLDER = "??????"
-- 断网这类紧急提示每分钟插播 8 秒；到期、留言这类长期提示每 2 分钟插播 15 秒（屏幕程序每次插播都记一行日志）
M.SCREEN_URGENT_SECONDS = 8
M.SCREEN_NOTE_SECONDS = 15
M.PROXY_RESTART_STAMP = "/tmp/fleet/proxy-restart"
-- 健康数据、升级后自检、远程操作（1.4.3）。写闪存的只有：每次开机一次、代理崩溃最多 10 分钟一次、升级前后、远程操作前后
M.UPGRADE_FILE = "/etc/fleet/upgrade.json" -- 随升级保留：这版的编译号、升级前的状态、新系统的自检结果
M.HEALTH_LOG = "/etc/fleet/health-log.json" -- 随升级保留：7 天内的开机、代理崩溃记录
M.CRASH_PENDING = "/tmp/fleet/proxy-crash.json" -- 还没写进闪存的代理崩溃
M.PROXY_PID_FILE = "/tmp/fleet/proxy-pid"
M.PROXY_PLANNED = "/tmp/fleet/proxy-planned" -- 自己重启代理的时间：之后 2 分钟内进程号变了不算崩溃
M.PLANNED_REBOOT = "/etc/fleet/planned-reboot" -- 自己要重启前写：下次开机不算意外重启
M.TRAFFIC_FILE = "/tmp/fleet/traffic.json"
M.CHECK_TRIES_FILE = "/tmp/fleet/check-tries"
M.ACTION_FILE = "/etc/fleet/action.json" -- 最近一次远程操作和它的回执有没有送到
M.DIAG_FILE = "/tmp/fleet/diag.txt"
-- 开机自检自愈（1.4.20）：每次开机一份结果，放内存盘
M.BOOT_CHECK_FILE = "/tmp/fleet/bootcheck.json"
M.HEAL_WAIT = 20 -- 重启完服务等多少秒再查一遍
M.HEALTH_DAYS = 7
M.CHECK_AFTER = 240 -- 开机 4 分钟后自检
M.CHECK_TRIES = 5 -- 连续 5 分钟不过才算不过（宽带临时断一下这种不算）
M.ACTIONS = { reboot = "重启", restart_proxy = "重启代理", diagnose = "诊断" }
-- 升级包在后台单独下载（fleet-agent --ota），同步照常进行
M.OTA_LOCK_DIR = "/var/lock/fleet-ota.lock"
M.OTA_OFFER = "/tmp/fleet/ota-offer.json" -- 服务器发来的升级信息
M.OTA_RESULT = "/tmp/fleet/ota-result" -- 这次没升成的原因：下次同步报上去
M.OTA_BUSY = "/tmp/fleet/ota-busy" -- 正在下载（download）还是正在写入（flash）：指示灯用
M.OTA_SLOW_BPS = 20000 -- 连续 OTA_SLOW_SECS 秒不到这个速度（字节/秒）就先停
M.OTA_SLOW_SECS = 120
M.OTA_MAX_SECS = 1800 -- 一次最多下这么久；下了一半的留着，下次接着下
-- 卡住多久算卡死（秒）：到时间就结束掉重来
M.LOCK_MAX = { sync = 1800, health = 900, ota = 4500 }
M.SYNC_OK_FILE = "/tmp/fleet/sync-ok" -- 上次同步成功时开机了多少秒
-- 断网记录：正在断的记在内存盘里，恢复后把“什么时候、多久、原因”写进闪存（随升级保留），同步时报最近 7 天的
M.OUTAGE_NOW = "/tmp/fleet/outage.json"
M.OUTAGE_LOG = "/etc/fleet/outages.json"
M.OUTAGE_MIN_SECS = 120 -- 不到 2 分钟的抖动不记
M.OUTAGE_KEEP = 20
M.NET_FILE = "/tmp/fleet/net.json" -- 每分钟查的宽带情况：通不通、国内延迟
M.QUALITY_FILE = "/tmp/fleet/quality.json" -- 上次同步时经整条链路测到的海外延迟（ms：新开网页共多久；rt：往返一次）
M.TS_RESTART_STAMP = "/tmp/fleet/ts-restart"
-- 底部指示灯（红、绿、蓝三颗，只能开关）：{红, 绿, 蓝, 闪烁时亮和灭各多少毫秒}
M.LED_DIR = "/sys/class/leds"
M.LED_COLORS = { "red", "green", "blue" }
M.LED_PATTERNS = {
	ok = { 0, 1, 0 }, -- 绿：国内、海外都通
	net = { 1, 0, 0 }, -- 红：宽带不通
	pay = { 1, 1, 0 }, -- 黄：到期、超流量、停用
	chain = { 1, 0, 1 }, -- 紫：宽带通，海外线路不通
	setup = { 0, 0, 1 }, -- 蓝：还没开通好
	hot = { 1, 0, 0, 1000 }, -- 红色慢闪：温度过高
	download = { 0, 0, 1, 1000 }, -- 蓝色慢闪：正在下载升级包
	flash = { 0, 0, 1, 150 }, -- 蓝色快闪：正在写入固件，不能断电
}
-- 指定域名停用名单（16 个）：环境检测不达标时自动拦，达标时放行。
-- 服务器每次同步也会下发一份名单（domain_block_domains），有下发的用下发的，没有就用这里这份。
M.BLOCK_DOMAINS = { "claude.ai", "anthropic.com", "claude.com", "claudeusercontent.com",
	"claude.app", "claudemcpcontent.com", "clau.de", "api-iam.intercom.io", "nexus-websocket-a.intercom.io",
	"us5.datadoghq.com", "http-intake.logs.us5.datadoghq.com", "browser-intake-us5-datadoghq.com",
	"r.stripe.com", "us.sentry.io", "siftscience.com", "fcmtoken.googleapis.com" }

-- 每天一次联网检测弹窗（1.4.2）：设备连上 WiFi 时系统自己会发连通性探测
-- （苹果、安卓、Windows 各有自己的探测地址，都是明文 HTTP），
-- 探测域名解析到路由器内网 IP（见 ensure_portal_dns），探测请求就打到路由器上的上网设置页。
-- 这台设备 24 小时内没弹过、且没选“不再提示”，就 302 到检测页，手机自动弹出窗口；
-- 否则直接返回探测本来期望的成功响应，手机认为网络正常，不弹。
M.PORTAL_CLIENTS = "/etc/fleet/portal-clients.json"
M.PORTAL_INTERVAL = 86400 -- 每天最多弹一次
M.PORTAL_DAYS = 30 -- 30 天没再检测的记录作废
-- 探测域名（按手机厂商的探测地址列出）→ 探测本来要的成功响应
M.PROBE_HOSTS = {
	["captive.apple.com"] = "apple",
	["connectivitycheck.gstatic.com"] = "android",
	["www.gstatic.com"] = "android",
	["clients3.google.com"] = "android",
	["www.msftconnecttest.com"] = "msft",
	["www.msftncsi.com"] = "msft-ncsi",
	["detectportal.firefox.com"] = "firefox",
	-- 国产安卓各家自己的探测地址（1.4.7），都是要 204
	["connectivitycheck.android.com"] = "android",
	["connectivitycheck.platform.hicloud.com"] = "android", -- 华为
	["connectivitycheck.cbg-app.huawei.com"] = "android", -- 华为
	["connectivitycheck.platform.hihonorcloud.com"] = "android", -- 荣耀
	["connect.rom.miui.com"] = "android", -- 小米、红米
	["conn1.oppomobile.com"] = "android", -- OPPO、一加、真我
	["conn2.oppomobile.com"] = "android",
	["wifi.vivo.com.cn"] = "android", -- vivo、iQOO
}
-- 第一种接法：域名直接解析到路由器（dnsmasq address=）。只给“只用明文 HTTP 探测”的系统用：
-- 苹果（手机、平板、电脑同一个地址）、Windows、火狐。固定顺序（写 DNS 覆盖和测试时用）
M.PROBE_DOMAINS = {
	"captive.apple.com", "www.msftconnecttest.com", "www.msftncsi.com", "detectportal.firefox.com",
}
-- 第二种接法：只截 80 端口（1.4.7）。安卓会同时用 HTTPS 探测同一个域名，www.gstatic.com 上还有很多网站要用的
-- 文件，整个域名解析到路由器的话 HTTPS 那一路全断：手机一直显示“已连接但无法上网”、网页缺东西。
-- 所以域名照常解析，dnsmasq 把解析出来的地址记进 nftables 的集合，防火墙只把去这些地址 80 端口的请求
-- 转到上网设置页；443 照常出去。哪一环没生效，结果只是不弹窗，不影响上网。
M.PROBE_NFT_DOMAINS = {
	"connectivitycheck.gstatic.com", "www.gstatic.com", "clients3.google.com", "connectivitycheck.android.com",
	"connectivitycheck.platform.hicloud.com", "connectivitycheck.cbg-app.huawei.com",
	"connectivitycheck.platform.hihonorcloud.com", "connect.rom.miui.com",
	"conn1.oppomobile.com", "conn2.oppomobile.com", "wifi.vivo.com.cn",
}
M.PROBE_NFT_TABLE = "fleet_probe"
M.DNSMASQ_CONF = "/etc/dnsmasq.conf"
M.PROBE_NFT_MARK = "# fleet-probe"

-- 探测域名本来要的成功响应（手机只认这个）；不是探测域名返回 nil
-- apple：200 + Success；android：204 空；msft：200 + Microsoft Connect Test；
-- msft-ncsi：200 + Microsoft NCSI；firefox：200 + success
function M.probe_response(host)
	local name = tostring(host or ""):lower():match("^([^:]+)") or ""
	local kind = M.PROBE_HOSTS[name]
	if kind == "apple" then return 200, "text/html", "Success\n" end
	if kind == "android" then return 204, nil, "" end
	if kind == "msft" then return 200, "text/plain", "Microsoft Connect Test\n" end
	if kind == "msft-ncsi" then return 200, "text/plain", "Microsoft NCSI\n" end
	if kind == "firefox" then return 200, "text/plain", "success\n" end
	return nil
end

local STATUSES = { active = true, unchanged = true, pending = true, expired = true,
	limited = true, disabled = true, no_nodes = true }
local FINGERPRINTS = { chrome = true, firefox = true, edge = true, safari = true, ["360"] = true,
	qq = true, ios = true, android = true, random = true, randomized = true }

-- ------------------------------------------------------------ 校验
local function str(v)
	if type(v) == "string" then return v end
	return nil
end

function M.is_ipv4(s)
	if type(s) ~= "string" then return false end
	local a, b, c, d = s:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
	if not a then return false end
	for _, o in ipairs({ a, b, c, d }) do
		if #o > 3 or tonumber(o) > 255 then return false end
	end
	return true
end

function M.is_ipv6(s)
	return type(s) == "string" and #s >= 2 and #s <= 39 and s:find(":", 1, true) ~= nil
		and s:match("^[%x:]+$") ~= nil
end

function M.is_hostname(s)
	if type(s) ~= "string" or #s < 1 or #s > 253 then return false end
	if s:sub(-1) == "." then s = s:sub(1, -2) end
	if s == "" or s:find("..", 1, true) or s:sub(1, 1) == "." then return false end
	local last
	for label in s:gmatch("[^%.]+") do
		if #label > 63 or not label:match("^[%w][%w%-]*$") or label:sub(-1) == "-" then return false end
		last = label
	end
	-- 最后一段全是数字的其实是 IP，不算域名
	return last ~= nil and not last:match("^%d+$")
end

function M.is_address(s)
	return M.is_ipv4(s) or M.is_ipv6(s) or M.is_hostname(s)
end

-- 节点地址只收 IPv4 和域名：翻墙只走 IPv4
function M.is_node_address(s)
	return M.is_ipv4(s) or M.is_hostname(s)
end

function M.is_cidr(s)
	if type(s) ~= "string" then return false end
	local ip, len = s:match("^([%d%.]+)/(%d+)$")
	if ip and M.is_ipv4(ip) and tonumber(len) <= 32 then return true end
	ip, len = s:match("^([%x:]+)/(%d+)$")
	return ip ~= nil and M.is_ipv6(ip) and tonumber(len) <= 128
end

function M.is_uuid(s)
	return type(s) == "string"
		and s:match("^%x%x%x%x%x%x%x%x%-%x%x%x%x%-%x%x%x%x%-%x%x%x%x%-%x%x%x%x%x%x%x%x%x%x%x%x$") ~= nil
end

function M.is_path(s)
	return type(s) == "string" and #s <= 201 and s:match("^/[%w%._~%%!%$&%(%)%*%+,;=:@/%?%-]*$") ~= nil
end

function M.is_build_id(s)
	return type(s) == "string" and s:match("^%d%d%.%d%d%.%d%d%-%d%d%.%d%d%.%d%d$") ~= nil
end

-- 去掉控制字符和引号，按 UTF-8 安全地截到 limit 字节
function M.clean_remark(s, fallback, limit)
	limit = limit or 96
	if type(s) ~= "string" then return fallback end
	s = s:gsub("[%c\"'\\`]", "")
	if #s > limit then
		s = s:sub(1, limit)
		-- 找到最后一个字符的起点，不完整就去掉
		local i = #s
		while i > 0 and s:byte(i) >= 0x80 and s:byte(i) < 0xC0 do i = i - 1 end
		if i > 0 then
			local lead = s:byte(i)
			local need = (lead >= 0xF0 and 4) or (lead >= 0xE0 and 3) or (lead >= 0xC0 and 2) or 1
			if #s - i + 1 < need then s = s:sub(1, i - 1) end
		end
	end
	s = s:gsub("^%s+", ""):gsub("%s+$", "")
	if s == "" then return fallback end
	return s
end

-- 屏幕留言：只留屏幕字库里有的字符（字母按大写显示），最多 24 个；不合格返回 nil
function M.clean_notice(s)
	if type(s) ~= "string" then return nil end
	s = s:upper():gsub("%s+", " "):gsub("^ ", ""):gsub(" $", "")
	if s == "" or #s > 24 or not s:match("^[A-Z0-9 %.:%+%-=/%*%%%(%)%?~_]+$") then return nil end
	return s
end

local function interval_seconds(s)
	local n, unit = s:match("^(%d+)([smh]?)$")
	if not n then return nil end
	n = tonumber(n)
	if unit == "m" then return n * 60 elseif unit == "h" then return n * 3600 end
	return n
end

function M.validate_node(n)
	if type(n) ~= "table" then return nil, "不是对象" end
	local id = str(n.id)
	if not id or #id > 24 or not id:match("^[%w_]+$") then return nil, "id" end
	if n.protocol ~= "vless" then return nil, "protocol" end
	local address = str(n.address)
	if not address or not M.is_node_address(address) then return nil, "address" end
	local port = tonumber(n.port)
	if not port or port ~= math.floor(port) or port < 1 or port > 65535 then return nil, "port" end
	local uuid = str(n.uuid)
	if not uuid or not M.is_uuid(uuid) then return nil, "uuid" end
	if n.tls ~= true then return nil, "tls" end
	local transport = n.transport
	if transport ~= "tcp" and transport ~= "ws" then return nil, "transport" end
	local fp = str(n.fingerprint) or "chrome"
	if not FINGERPRINTS[fp] then fp = "chrome" end
	-- 校验后的结果再校验一次也要通过（last.json 存的就是它）
	local node = { id = id, protocol = "vless", tls = true, remarks = M.clean_remark(n.remarks, id),
		address = address, port = port, uuid = uuid, transport = transport, fingerprint = fp,
		reality = (n.reality == true) }
	if n.flow ~= nil then
		if n.flow ~= "xtls-rprx-vision" or transport ~= "tcp" then return nil, "flow" end
		node.flow = n.flow
	end
	if n.sni ~= nil then
		if not M.is_hostname(n.sni) then return nil, "sni" end
		node.sni = n.sni
	end
	if node.reality then
		if not node.sni then return nil, "reality 缺伪装域名" end
		local pbk = str(n.public_key)
		if not pbk or #pbk < 42 or #pbk > 46 or not pbk:match("^[%w_%-]+=?=?$") then return nil, "public_key" end
		local sid = n.short_id or ""
		if type(sid) ~= "string" or #sid > 16 or not sid:match("^%x*$") then return nil, "short_id" end
		node.public_key, node.short_id = pbk, sid
	elseif n.alpn ~= nil then
		local alpn = str(n.alpn)
		if not alpn or #alpn > 64 or not alpn:match("^[%w%./,%-]+$") then return nil, "alpn" end
		node.alpn = alpn
	end
	if transport == "ws" then
		local path = n.ws_path or "/"
		if not M.is_path(path) then return nil, "ws_path" end
		node.ws_path = path
		if n.ws_host ~= nil then
			if not M.is_hostname(n.ws_host) then return nil, "ws_host" end
			node.ws_host = n.ws_host
		end
	end
	return node
end

-- 时区：IANA 名（America/Los_Angeles）、POSIX 写法（PST8PDT,M3.2.0,M11.1.0）、屏幕上显示的简称（UTC-8）
function M.validate_timezone(t)
	if type(t) ~= "table" then return nil, "不是对象" end
	local zone, posix, label = str(t.zone), str(t.posix), str(t.label)
	if not zone or #zone > 40 or not zone:match("^[%a][%w_]*/?[%w_/+%-]*$") then return nil, "zone" end
	if not posix or #posix > 60 or not posix:match("^[%w<>+,.:/%-]+$") then return nil, "posix" end
	if label and (#label > 12 or not label:match("^[A-Z0-9+:%-]+$")) then return nil, "label" end
	return { zone = zone, posix = posix, label = label }
end

-- 收款码：管理页上传的图片清单（名字、sha256、大小）和价格说明；图片另外下载
M.PAY_DIR = "/www/fleet-setup/pay"
function M.validate_pay(p)
	if type(p) ~= "table" then return nil, "不是对象" end
	local version = str(p.version)
	if not version or #version > 64 or not version:match("^%x+$") then return nil, "version" end
	local text = p.text
	if text ~= nil and (type(text) ~= "string" or #text > 1500 or text:find("[%z\1-\9\11-\31\127]")) then
		return nil, "text"
	end
	local contact = p.contact
	if contact ~= nil and (type(contact) ~= "string" or #contact > 600 or contact:find("[%z\1-\9\11-\31\127]")) then
		return nil, "contact"
	end
	local files = {}
	if type(p.files) ~= "table" or #p.files > 4 then return nil, "files" end
	for _, f in ipairs(p.files) do
		if type(f) ~= "table" then return nil, "files" end
		local name, sha, size = str(f.name), str(f.sha256), tonumber(f.size)
		if not name or #name > 40 or not name:match("^[%w_%-]+%.png$") and not name:match("^[%w_%-]+%.jpg$") then
			return nil, "files.name"
		end
		if not sha or #sha ~= 64 or not sha:match("^%x+$") then return nil, "files.sha256" end
		if not size or size < 1 or size > 1048576 then return nil, "files.size" end
		files[#files + 1] = { name = name, sha256 = sha:lower(), size = math.floor(size) }
	end
	-- 价格表（1.4.9 起；服务器没开“给客户看价格”就没有这一项）：套餐编号、名字、每期多少分、一期多少天。
	-- 只是拿来在登录页上显示、让客户点选，不影响别的；格式不对就整项不要，不让它卡住同步
	local prices = {}
	if type(p.prices) == "table" and #p.prices <= 12 then
		for _, x in ipairs(p.prices) do
			local id, pname = type(x) == "table" and str(x.id), type(x) == "table" and str(x.name)
			local fen, days = type(x) == "table" and tonumber(x.fen), type(x) == "table" and tonumber(x.days)
			if id and #id <= 32 and id:match("^[a-z0-9][a-z0-9_%-]*$") and pname and #pname >= 1 and #pname <= 120
				and not pname:find("[%z\1-\31\127]") and fen and fen >= 1 and fen <= 10000000 and fen == math.floor(fen)
				and days and days >= 1 and days <= 3660 and days == math.floor(days) then
				local item = { id = id, name = pname, fen = fen, days = days }
				-- 1.4.18 起：流量包（kind = traffic、gb = 多少 G），登录页上单独一排、不按“每月”显示
				local gb = tonumber(x.gb)
				if x.kind == "traffic" and gb and gb >= 1 and gb <= 100000 and gb == math.floor(gb) then
					item.kind, item.gb = "traffic", gb
				end
				prices[#prices + 1] = item
			else
				prices = {}
				break
			end
		end
	end
	-- 1.4.19 起：登录页上默认选哪一档（上次买的流量包，一键再买）；得是价格表里有的
	local prefer = str(p.prefer)
	local has = false
	for _, x in ipairs(prices) do if x.id == prefer then has = true end end
	return { version = version:lower(), text = text or "", contact = contact or "", files = files, prices = prices,
		prefer = has and prefer or nil }
end

-- 客服网站：地址（https://kf.域名/?d=设备码）和这台的二维码图片（另外下载，按 sha256 核对）
M.SUPPORT_QR = "/www/fleet-setup/kf.png"
M.SUPPORT_INFO = "/www/fleet-setup/kf.json"
function M.validate_support(v)
	if type(v) ~= "table" or type(v.qr) ~= "table" then return nil, "不是对象" end
	local url = str(v.url)
	if not url or #url > 200 or not url:match("^https://[%w%.%-]+/%?d=[%x]+$") then return nil, "url" end
	local sha, size = str(v.qr.sha256), tonumber(v.qr.size)
	if not sha or #sha ~= 64 or not sha:match("^%x+$") then return nil, "qr.sha256" end
	if not size or size < 1 or size > 200000 then return nil, "qr.size" end
	return { url = url, qr = { sha256 = sha:lower(), size = math.floor(size) } }
end

local function bool_or(v, default)
	if v == nil then return default end
	if type(v) ~= "boolean" then return nil end
	return v
end

-- 校验下发服务的回复；任何一项不合格就整份丢弃（继续用旧配置）
function M.validate(r)
	if type(r) ~= "table" then return nil, "回复不是 JSON 对象" end
	local st = r.status
	if type(st) ~= "string" or not STATUSES[st] then return nil, "status 不合法" end
	local out = { status = st }
	if r.version ~= nil then
		if type(r.version) ~= "string" or #r.version > 64 or not r.version:match("^%x*$") then
			return nil, "version 不合法"
		end
		out.version = r.version
	end
	local refresh = tonumber(r.refresh_seconds)
	out.refresh = (refresh and refresh >= 60 and refresh <= 86400) and math.floor(refresh) or 600
	-- 留言只是屏幕上显示的字，不合格就当没有，不影响节点配置
	out.notice = M.clean_notice(r.notice)
	if st == "unchanged" then return out end

	-- 不管什么状态都带的：直连名单（管理通道）、到期时间、时区、收款码
	out.direct = {}
	if r.direct ~= nil then
		if type(r.direct) ~= "table" or #r.direct > 20 then return nil, "direct 不合法" end
		for _, d in ipairs(r.direct) do
			if not (M.is_address(d) or M.is_cidr(d)) then return nil, "direct 里有不合法的项" end
			out.direct[#out.direct + 1] = d
		end
	end
	if r.expire_at ~= nil then
		local e = tonumber(r.expire_at)
		if not e or e < 0 or e > 4102444800 then return nil, "expire_at 不合法" end
		out.expire_at = math.floor(e)
	end
	if r.timezone ~= nil then
		local tz, why = M.validate_timezone(r.timezone)
		if not tz then return nil, "timezone 不合法：" .. why end
		out.timezone = tz
	end
	if r.support ~= nil then
		local sup, why = M.validate_support(r.support)
		if not sup then return nil, "support 不合法：" .. why end
		out.support = sup
	end
	if r.pay ~= nil then
		local pay, why = M.validate_pay(r.pay)
		if not pay then return nil, "pay 不合法：" .. why end
		out.pay = pay
	end
	if st ~= "active" then return out end

	if type(r.nodes) ~= "table" or #r.nodes < 1 or #r.nodes > 60 then return nil, "nodes 不合法" end
	out.nodes = {}
	local seen = {}
	for i, n in ipairs(r.nodes) do
		local node, err = M.validate_node(n)
		if not node then return nil, "第 " .. i .. " 个节点不合法：" .. err end
		if seen[node.id] then return nil, "节点 id 重复：" .. node.id end
		seen[node.id] = true
		out.nodes[#out.nodes + 1] = node
	end

	local a = type(r.auto) == "table" and r.auto or {}
	local url = str(a.url) or "https://www.gstatic.com/generate_204"
	if #url > 200 or not url:match("^https?://[%w%.%-]+:?%d*/?[%w%._~%%/%?=&%-]*$") then return nil, "auto.url 不合法" end
	local interval = str(a.interval) or "3m"
	local secs = interval_seconds(interval)
	if not secs or secs < 10 then return nil, "auto.interval 不合法" end
	if secs > 1800 then interval = "30m" end -- 测速间隔不能超过空闲超时（30m）
	local tol = tonumber(a.tolerance) or 50
	if tol < 0 or tol > 10000 then return nil, "auto.tolerance 不合法" end
	out.auto = { url = url, interval = interval, tolerance = math.floor(tol) }

	-- 住宅 IP 不支持 UDP（服务器实测）：海外 UDP 在路由器上就拒绝，网页马上改走 TCP
	out.udp = bool_or(r.udp, true)
	-- 全部走 VPN：不做国内直连（专门养号的设备）
	out.global = bool_or(r.global, false)
	-- 服务器有没有给这个用户分配住宅 IP；没分配时服务器那头是拒绝的，屏幕显示 NO IP
	out.has_residential = bool_or(r.has_residential, true)
	if out.udp == nil or out.global == nil or out.has_residential == nil then return nil, "udp/global/has_residential 不合法" end
	-- 指定域名停用规则：服务器说了拦（domain_block=true）才拦；没说就不拦。
	-- 名单用服务器下发的，服务器没下发就用固件里那份（M.BLOCK_DOMAINS）。
	out.domain_block = r.domain_block == true
	local block_domains = {}
	if type(r.domain_block_domains) == "table" then
		for _, d in ipairs(r.domain_block_domains) do
			if M.is_hostname(d) and #block_domains < 20 then block_domains[#block_domains + 1] = d:lower() end
		end
	end
	out.domain_block_domains = block_domains
	-- 1.4.19 起：本月套餐流量用了八成（80）、九成五（95）：登录页、屏幕提醒加流量。别的值不认
	local q = tonumber(r.quota_warn)
	out.quota_warn = (q == 80 or q == 95) and q or nil
	-- 1.4.20 起：到期宽限。原到期日（expire_at）过了，海外还能用到 grace_until；不对的值不认（不影响别的）
	local g = tonumber(r.grace_until)
	if g and g > 0 and g <= 4102444800 and (not out.expire_at or g > out.expire_at) then out.grace_until = math.floor(g) end
	return out
end

-- 升级信息：版本、型号、下载路径、校验和、大小都得对得上，否则不理
function M.validate_ota(o, board)
	if type(o) ~= "table" then return nil, "不是对象" end
	local v = str(o.version)
	if not M.is_build_id(v) then return nil, "version" end
	if str(o.board) ~= board or not board or board == "" then return nil, "board" end
	local pat = "^/ota/([%d%.%-]+)/[%w%._,%+%-]+$"
	local url, sig = str(o.url), str(o.sig)
	if not url or url:match(pat) ~= v or not sig or sig ~= url .. ".sig" then return nil, "url" end
	local sha = str(o.sha256)
	if not sha or #sha ~= 64 or not sha:match("^%x+$") then return nil, "sha256" end
	local size = tonumber(o.size)
	if not size or size ~= math.floor(size) or size < 1024 or size > 200 * 1024 * 1024 then return nil, "size" end
	-- 1.4.3：家里流量超过 idle（kbit/s）就先不刷机；0 或没给 = 不看
	if o.idle ~= nil and type(o.idle) ~= "number" then return nil, "idle" end
	local idle = o.idle or 0
	if idle ~= math.floor(idle) or idle < 0 or idle > 10000000 then return nil, "idle" end
	return { version = v, board = board, url = url, sig = sig, sha256 = sha:lower(), size = size, idle = idle }
end

-- 管理页点的远程操作：{id=编号, do=reboot|restart_proxy|diagnose}，别的一律不认
function M.validate_action(a)
	if type(a) ~= "table" then return nil end
	local id = tonumber(a.id)
	if not id or id ~= math.floor(id) or id < 1 or id > 9999999999 then return nil end
	local act = a["do"]
	if type(act) ~= "string" or not M.ACTIONS[act] then return nil end
	return { id = id, act = act }
end

-- ------------------------------------------------------------ JSON（键排好序：同样的配置每次生成的文字一模一样）
local ARRAY = {}
-- 标成数组：空表也按 [] 输出
local function array(t)
	return setmetatable(t or {}, ARRAY)
end
M.array = array

local JSON_ESCAPES = { ['"'] = '\\"', ["\\"] = "\\\\", ["\n"] = "\\n", ["\r"] = "\\r", ["\t"] = "\\t" }

local function json_string(s)
	return '"' .. (s:gsub('[%c"\\]', function(ch)
		return JSON_ESCAPES[ch] or string.format("\\u%04x", ch:byte())
	end)) .. '"'
end

local function is_array(t)
	return getmetatable(t) == ARRAY or t[1] ~= nil
end

function M.encode_json(v, indent)
	indent = indent or ""
	local t = type(v)
	if t == "string" then return json_string(v) end
	if t == "boolean" then return v and "true" or "false" end
	if t == "number" then
		if v == math.floor(v) then return string.format("%d", v) end
		return tostring(v)
	end
	if t ~= "table" then error("不能转成 JSON：" .. t) end
	local inner = indent .. "\t"
	local parts = {}
	if is_array(v) then
		for _, x in ipairs(v) do parts[#parts + 1] = inner .. M.encode_json(x, inner) end
		if #parts == 0 then return "[]" end
		return "[\n" .. table.concat(parts, ",\n") .. "\n" .. indent .. "]"
	end
	local keys = {}
	for k in pairs(v) do keys[#keys + 1] = tostring(k) end
	table.sort(keys)
	for _, k in ipairs(keys) do parts[#parts + 1] = inner .. json_string(k) .. ": " .. M.encode_json(v[k], inner) end
	if #parts == 0 then return "{}" end
	return "{\n" .. table.concat(parts, ",\n") .. "\n" .. indent .. "}"
end

-- ------------------------------------------------------------ sing-box 配置
-- 家里的设备（br-lan）进 TUN：国内直连；海外 → VPN 节点（服务器再转到住宅 IP）。链路断了海外就断，没有直连退路。
-- 路由器自己的流量（Tailscale、本脚本、对时）不进 TUN，所以代理出问题时照样能远程管理。
M.PROXY_FILE = "/etc/fleet/proxy.json"
M.RULE_DIR = "/usr/share/fleet"
M.DNS_PORT = 1053 -- dnsmasq 把查询转给它
M.PROBE_PORT = 7891 -- 只在本机监听：本脚本经整条链路查出口 IP、测海外延迟（从这个口进来的一律走 VPN，不看国内名单）
M.LOCAL_DNS = { "223.5.5.5", "119.29.29.29" }
M.REMOTE_DNS = "1.1.1.1"
M.TUN_NAME = "fleet-tun"
-- 内网、Tailscale、组播：不进代理
-- 一定走 VPN（住宅 IP）的域名：苹果、微软。国内名单（geosite-cn）里有它们的中国节点，默认会直连，
-- 账号就会看到中国的 IP；放在国内名单前面，海外开通时走 VPN，没开通时（到期、没分 IP）跟海外一样断开。
-- 带 .cn 的（apple.com.cn、icloud.com.cn 是国内运营的）不在里面，照常直连。
-- 联网检测（captive.apple.com、www.msftconnecttest.com）在 dnsmasq 那一层就解析到路由器了，不受影响。
M.PROXY_DOMAINS = {
	-- 苹果
	"apple.com", "icloud.com", "mzstatic.com", "apple-cloudkit.com", "cdn-apple.com",
	"aaplimg.com", "apple.news", "itunes.com", "me.com", "mac.com", "apple-dns.net", "apple-livephotoskit.com",
	"applemusic.com",
	-- 微软
	"microsoft.com", "microsoftonline.com", "microsoft365.com", "microsoftstore.com", "live.com", "live.net",
	"hotmail.com", "outlook.com", "office.com", "office.net", "office365.com", "onedrive.com", "sharepoint.com",
	"onenote.com", "windows.com", "windows.net", "msn.com", "bing.com", "bingapis.com",
	"azure.com", "azureedge.net", "msftauth.net", "msauth.net", "msidentity.com", "msecnd.net", "msedge.net",
	"s-microsoft.com", "sfx.ms", "gfx.ms", "aka.ms", "skype.com", "xbox.com", "xboxlive.com", "visualstudio.com",
	-- Telegram（电报）
	"telegram.org", "telegram.me", "t.me", "telegra.ph", "telesco.pe", "tdesktop.com", "cdn-telegram.org",
	"telegram-cdn.org", "graph.org", "comments.app", "fragment.com", "tg.dev",
}
-- 谷歌登录页、验证码用的文件，和查出口 IP 的网站：也在国内名单里（会用家里宽带的中国 IP 去取）。
-- 海外开通时走 VPN；没开通时不动（照国内名单直连），免得到期后安卓、Chrome 的联网检测（www.gstatic.com）不通。
-- 谷歌字体、统计、广告、更新、connectivitycheck.gstatic.com 不在里面：很多国内网站也用，照常直连。
M.VPN_ONLY_DOMAINS = { "www.gstatic.com", "ssl.gstatic.com", "recaptcha.net", "ipinfo.io", "ip.sb" }
-- 指定域名停用名单那一组服务和它的关联域名（支付、风控、客服、统计、报错、验证码）：
-- 必须和主会话同一个出口。以前它们不在任何强制名单里，靠“海外默认走 VPN”兜底，
-- 一旦被国内名单（geosite-cn/geoip-cn）收进去、或被下发的直连名单带上，就会用家里
-- 宽带直连，主会话是海外 IP、支付/风控域名却是中国 IP。现在显式锁定：排在直连名单
-- 和国内名单前面，海外开通时走 VPN（DNS 也经 VPN 查），没开通时断开，绝不直连。
-- 后缀匹配：stripe.com 覆盖 r.stripe.com、api.stripe.com 等全部子域。
M.SAME_EXIT_DOMAINS = {
	"claude.ai", "anthropic.com", "claude.com", "claudeusercontent.com",
	"claude.app", "claudemcpcontent.com", "clau.de",
	"stripe.com", "stripe.network",
	"intercom.io", "intercomcdn.com",
	"statsigapi.net", "sentry.io", "datadoghq.com", "siftscience.com",
	"challenges.cloudflare.com", "cloudflarechallenge.com",
}
-- Telegram 的软件不查域名、直接连它自己的服务器 IP，所以这些 IP 段也一定走 VPN（Telegram 公布的段）
M.PROXY_IPS = {
	"91.105.192.0/23", "91.108.4.0/22", "91.108.8.0/21", "91.108.16.0/21", "91.108.56.0/22",
	"95.161.64.0/20", "149.154.160.0/20", "185.76.151.0/24",
}
-- 例外：苹果、微软里费流量、又跟账号无关的“大文件下载”照常直连（动不动几个 GB，走 VPN 太费流量；
-- 这些下载服务器只管发文件，不看是谁的账号）。放在上面那条前面，所以 microsoft.com、apple.com 下面的这些也直连。
-- 登录、iCloud、OneDrive、邮件、Office 文档这些跟账号有关的，照旧走 VPN。
M.UPDATE_DIRECT_DOMAINS = {
	-- 微软：Windows 更新、应用商店下载、Office 安装和更新、Visual Studio 安装包
	"windowsupdate.com", "update.microsoft.com", "windowsupdate.microsoft.com", "delivery.mp.microsoft.com",
	"download.microsoft.com", "officecdn.microsoft.com", "emdl.ws.microsoft.com",
	"download.visualstudio.microsoft.com",
	-- 微软：Xbox 游戏下载
	"assets1.xboxlive.com", "assets2.xboxlive.com", "dlassets.xboxlive.com", "dlassets2.xboxlive.com",
	"xvcf1.xboxlive.com", "xvcf2.xboxlive.com",
	-- 苹果：系统更新
	"updates.cdn-apple.com", "updates-http.cdn-apple.com", "swcdn.apple.com", "swdist.apple.com",
	"swscan.apple.com", "mesu.apple.com", "appldnld.apple.com", "oscdn.apple.com",
	-- 苹果：App Store、Mac App Store 下载应用
	"iosapps.itunes.apple.com", "osxapps.itunes.apple.com",
	-- 苹果：Apple Music、Apple TV 的音视频流
	"aod.itunes.apple.com", "audio-ssl.itunes.apple.com", "streamingaudio.itunes.apple.com",
	"hls.itunes.apple.com", "hls-svod.itunes.apple.com", "hls-amt.itunes.apple.com",
	-- 苹果：开发者视频、下载
	"devstreaming-cdn.apple.com", "download.developer.apple.com",
	-- 苹果：iCloud 照片、整机备份、iCloud 云盘的文件内容（一次几十 GB）。登录和同步记录照旧走 VPN
	"icloud-content.com",
}
-- iCloud 上传照片、备份走 p数字-content.icloud.com，只能用这种写法对上
M.UPDATE_DIRECT_REGEX = { "^p[0-9]+-content\\.icloud\\.com$" }
M.PRIVATE = { "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
	"192.168.0.0/16", "224.0.0.0/4", "255.255.255.255/32" }

local function vless_outbound(node)
	local tls = { enabled = true, server_name = node.sni,
		utls = { enabled = true, fingerprint = node.fingerprint } }
	if node.reality then
		tls.reality = { enabled = true, public_key = node.public_key }
		if node.short_id ~= "" then tls.reality.short_id = node.short_id end
	elseif node.transport == "ws" then
		-- WebSocket 只能走 HTTP/1.1：协商成 h2 会连不上
		tls.alpn = array({ "http/1.1" })
	elseif node.alpn then
		local list = array()
		for a in node.alpn:gmatch("[^,]+") do list[#list + 1] = a end
		tls.alpn = list
	end
	local o = { type = "vless", tag = "node_" .. node.id, server = node.address, server_port = node.port,
		uuid = node.uuid, flow = node.flow, packet_encoding = "xudp", tls = tls }
	if node.transport == "ws" then
		-- Xray 的写法把 0-RTT 写在路径里（/path?ed=2048）；sing-box 要拆出来，用和 Xray 兼容的请求头
		local path, ed = node.ws_path, nil
		local base, query = path:match("^([^?]*)%?(.*)$")
		if base then
			local rest = {}
			for kv in query:gmatch("[^&]+") do
				local n = kv:match("^ed=(%d+)$")
				if n then ed = tonumber(n) else rest[#rest + 1] = kv end
			end
			if ed then path = base .. (#rest > 0 and ("?" .. table.concat(rest, "&")) or "") end
		end
		o.transport = { type = "ws", path = path }
		if ed and ed > 0 then
			o.transport.max_early_data = ed
			o.transport.early_data_header_name = "Sec-WebSocket-Protocol"
		end
		if node.ws_host then o.transport.headers = { Host = node.ws_host } end
	end
	return o
end

-- 代理模式：vpn = 正常（海外进 VPN 节点，服务器再按客户转到他的住宅 IP）；
-- noip = 开通了但服务器还没分配住宅 IP：海外断开（绝不从机房 IP 出去），屏幕显示 NO IP；
-- block = 其他情况（到期、停用、待开通……）：海外断开，国内照常
function M.proxy_mode(cfg)
	if cfg and cfg.status == "active" and cfg.nodes then
		return (cfg.has_residential == false) and "noip" or "vpn"
	end
	return "block"
end

-- cfg：校验过的下发配置（或只带 direct 的空壳）；rules：国内名单文件在不在
function M.proxy_config(cfg, rules)
	local mode = M.proxy_mode(cfg)
	local global = mode == "vpn" and cfg.global == true
	local domains, ips = array(), array()
	for _, d in ipairs((cfg and cfg.direct) or {}) do
		if M.is_ipv4(d) or M.is_ipv6(d) or M.is_cidr(d) then ips[#ips + 1] = d else domains[#domains + 1] = d end
	end

	local dns_rules, route_rules, outbounds = array(), array(), array({ { type = "direct", tag = "direct" } })
	route_rules[#route_rules + 1] = { inbound = array({ "dns-in" }), action = "hijack-dns" }
	route_rules[#route_rules + 1] = { action = "sniff" }
	route_rules[#route_rules + 1] = { protocol = array({ "dns" }), action = "hijack-dns" }
	-- 双保险：IPv6 一律拒绝（固件本来就只用 IPv4）
	route_rules[#route_rules + 1] = { ip_cidr = array({ "::/0" }), action = "reject" }
	-- 本机的检测口（probe-in）一律走 VPN，放在所有直连规则前面。
	-- 以前它也照国内名单分流：诊断里拿 www.gstatic.com 测“海外”，可这个域名在国内名单里（谷歌在国内有服务器），
	-- 实际走的是家里宽带直连，测出来一百多毫秒，和管理页上经整条线路测的一秒左右对不上。
	if mode == "vpn" then
		route_rules[#route_rules + 1] = { inbound = array({ "probe-in" }), action = "route", outbound = "vpn" }
	end
	route_rules[#route_rules + 1] = { ip_cidr = array(M.PRIVATE), action = "route", outbound = "direct" }
	if #ips > 0 then route_rules[#route_rules + 1] = { ip_cidr = ips, action = "route", outbound = "direct" } end
	-- 指定域名停用规则：这一轮要拦时，名单里的域名在 DNS 和路由两层都拒绝；
	-- 不要拦时不加，照常走 VPN。排在下发的直连名单前面：直连名单里就算有这些
	-- 域名，也不能把停用规则绕过去。
	local block_domains = array()
	if cfg and cfg.domain_block == true then
		local src = (cfg.domain_block_domains and #cfg.domain_block_domains > 0)
			and cfg.domain_block_domains or M.BLOCK_DOMAINS
		for _, d in ipairs(src) do block_domains[#block_domains + 1] = d end
	end
	if #block_domains > 0 then
		route_rules[#route_rules + 1] = { domain_suffix = block_domains, action = "reject" }
		dns_rules[#dns_rules + 1] = { domain_suffix = block_domains, action = "reject" }
	end
	-- 同出口锁定（见 M.SAME_EXIT_DOMAINS）：排在直连名单和国内名单前面，
	-- 海外开通时走 VPN，没开通时断开，任何情况下不直连。
	local same_exit = array()
	for _, d in ipairs(M.SAME_EXIT_DOMAINS) do same_exit[#same_exit + 1] = d end
	if mode == "vpn" then
		route_rules[#route_rules + 1] = { domain_suffix = same_exit, action = "route", outbound = "vpn" }
		dns_rules[#dns_rules + 1] = { domain_suffix = same_exit, action = "route", server = "remote" }
	else
		route_rules[#route_rules + 1] = { domain_suffix = same_exit, action = "reject" }
		dns_rules[#dns_rules + 1] = { domain_suffix = same_exit, action = "reject" }
	end
	if #domains > 0 then
		route_rules[#route_rules + 1] = { domain_suffix = domains, action = "route", outbound = "direct" }
		dns_rules[#dns_rules + 1] = { domain_suffix = domains, action = "route", server = "local" }
	end
	-- 苹果、微软：海外开通时走 VPN（DNS 也经 VPN 查），没开通时断开；插在国内名单前面
	local update_domains = array()
	for _, d in ipairs(M.UPDATE_DIRECT_DOMAINS) do update_domains[#update_domains + 1] = d end
	local update_regex = array()
	for _, d in ipairs(M.UPDATE_DIRECT_REGEX) do update_regex[#update_regex + 1] = d end
	route_rules[#route_rules + 1] = { domain_suffix = update_domains, domain_regex = update_regex,
		action = "route", outbound = "direct" }
	dns_rules[#dns_rules + 1] = { domain_suffix = update_domains, domain_regex = update_regex,
		action = "route", server = "local" }
	local proxy_domains = array()
	for _, d in ipairs(M.PROXY_DOMAINS) do proxy_domains[#proxy_domains + 1] = d end
	local proxy_ips = array()
	for _, d in ipairs(M.PROXY_IPS) do proxy_ips[#proxy_ips + 1] = d end
	if mode == "vpn" then
		for _, d in ipairs(M.VPN_ONLY_DOMAINS) do proxy_domains[#proxy_domains + 1] = d end
		route_rules[#route_rules + 1] = { domain_suffix = proxy_domains, action = "route", outbound = "vpn" }
		route_rules[#route_rules + 1] = { ip_cidr = proxy_ips, action = "route", outbound = "vpn" }
		dns_rules[#dns_rules + 1] = { domain_suffix = proxy_domains, action = "route", server = "remote" }
	else
		route_rules[#route_rules + 1] = { domain_suffix = proxy_domains, action = "reject" }
		route_rules[#route_rules + 1] = { ip_cidr = proxy_ips, action = "reject" }
		dns_rules[#dns_rules + 1] = { domain_suffix = proxy_domains, action = "reject" }
	end
	local rule_set
	if rules and not global then
		rule_set = array({
			{ type = "local", tag = "geosite-cn", format = "binary", path = M.RULE_DIR .. "/geosite-cn.srs" },
			{ type = "local", tag = "geoip-cn", format = "binary", path = M.RULE_DIR .. "/geoip-cn.srs" },
		})
		route_rules[#route_rules + 1] = { rule_set = array({ "geosite-cn", "geoip-cn" }), action = "route", outbound = "direct" }
		dns_rules[#dns_rules + 1] = { rule_set = array({ "geosite-cn" }), action = "route", server = "local" }
	end

	local dns_servers = array({ { type = "udp", tag = "local", server = M.LOCAL_DNS[1] } })
	local inbounds = array({
		{ type = "tun", tag = "tun-in", interface_name = M.TUN_NAME, address = array({ "172.19.0.1/30" }),
			auto_route = true, auto_redirect = true, include_interface = array({ "br-lan" }),
			route_exclude_address = array(M.PRIVATE) },
		{ type = "direct", tag = "dns-in", listen = "127.0.0.1", listen_port = M.DNS_PORT },
	})
	local final, dns_final = "direct", "local"
	if mode ~= "vpn" then
		-- 海外一律拒绝；国内照常
		route_rules[#route_rules + 1] = { action = "reject" }
	else
		local members = array()
		for _, node in ipairs(cfg.nodes) do
			local o = vless_outbound(node)
			outbounds[#outbounds + 1] = o
			members[#members + 1] = o.tag
		end
		outbounds[#outbounds + 1] = { type = "urltest", tag = "vpn", outbounds = members, url = cfg.auto.url,
			interval = cfg.auto.interval, tolerance = cfg.auto.tolerance, idle_timeout = "30m",
			interrupt_exist_connections = false }
		-- 海外的域名经 VPN 用 DoH 去查（443 端口、加密）：服务器把这个客户的流量（包括 DNS）都转到他的住宅 IP，
		-- 所以 DNS 和数据同一个出口、同一个地区
		dns_servers[#dns_servers + 1] = { type = "https", tag = "remote", server = M.REMOTE_DNS, detour = "vpn" }
		dns_final, final = "remote", "vpn"
		inbounds[#inbounds + 1] = { type = "mixed", tag = "probe-in", listen = "127.0.0.1", listen_port = M.PROBE_PORT }
		-- 住宅 IP 不支持 UDP：海外 UDP 在路由器上就拒绝（网页马上改走 TCP），绝不直连
		if cfg.udp == false then route_rules[#route_rules + 1] = { network = array({ "udp" }), action = "reject" } end
	end

	local conf = {
		log = { level = "warn", timestamp = false },
		dns = { servers = dns_servers, rules = dns_rules, final = dns_final, strategy = "ipv4_only" },
		inbounds = inbounds,
		outbounds = outbounds,
		route = { rules = route_rules, rule_set = rule_set, final = final, auto_detect_interface = true,
			default_domain_resolver = { server = "local", strategy = "ipv4_only" } },
	}
	-- 流量按大类统计（1.4.29）要用 sing-box 的统计接口：只在本机开，而且只在这个 sing-box 带了这个功能时才写，
	-- 不然配置检查过不了，以后的配置就都换不上去了
	if mode == "vpn" and M.stats_ok() then
		conf.experimental = { clash_api = { external_controller = M.STATS_ADDR } }
	end
	return conf
end

-- sing-box 的统计接口（clash_api）：只听本机，家里的设备连不到
M.STATS_ADDR = "127.0.0.1:7892"
function M.stats_ok()
	return M.env.exec("sing-box version 2>/dev/null"):find("with_clash_api", 1, true) ~= nil
end

function M.rules_ok()
	return M.env.exists(M.RULE_DIR .. "/geosite-cn.srs") and M.env.exists(M.RULE_DIR .. "/geoip-cn.srs")
end

-- 写配置：内容没变就不写闪存；先用 sing-box check 检查，不合格就保留旧的。返回 changed, 错误代码
function M.apply_proxy(text)
	if M.env.read(M.PROXY_FILE) == text then return false end
	local tmp = M.PROXY_FILE .. ".new"
	if not M.env.write(tmp, text) then return false, "proxy_write" end
	if M.env.run("sing-box check -c " .. tmp .. " >/dev/null 2>&1") ~= 0 then
		M.env.remove(tmp)
		return false, "proxy_check"
	end
	M.env.remove(tmp)
	if not M.env.write(M.PROXY_FILE, text) then return false, "proxy_write" end
	M.env.run("chmod 600 " .. M.PROXY_FILE)
	return true
end

-- ------------------------------------------------------------ DNS（dnsmasq → sing-box）
-- 管理要用的域名（Headscale、对时、下发服务的直连名单）始终直接问国内 DNS：代理挂了也能远程连上路由器
function M.mgmt_domains(c, cfg)
	local list, seen = {}, {}
	local function add(d)
		d = type(d) == "string" and d:lower() or nil
		if d and M.is_hostname(d) and not seen[d] then
			seen[d] = true
			list[#list + 1] = d
		end
	end
	for _, path in ipairs({ "/etc/ts-loginserver", "/rom/etc/ts-loginserver" }) do
		local url = (M.env.read(path) or ""):gsub("%s", "")
		add(url:match("^%a+://([^/:%[%]]+)"))
	end
	for _, d in ipairs((cfg and cfg.direct) or {}) do add(d) end
	c:foreach("system", "timeserver", function(s)
		local servers = s.server
		if type(servers) == "string" then servers = { servers } end
		for _, d in ipairs(type(servers) == "table" and servers or {}) do add(d) end
	end)
	return list
end

function M.dns_servers(domains)
	local out = { "127.0.0.1#" .. M.DNS_PORT }
	for _, d in ipairs(domains) do
		for _, ip in ipairs(M.LOCAL_DNS) do out[#out + 1] = "/" .. d .. "/" .. ip end
	end
	return out
end

-- 返回 changed
function M.ensure_dns(c, domains)
	local sec
	c:foreach("dhcp", "dnsmasq", function(s) sec = sec or s[".name"] end)
	if not sec then return false end
	local want = M.dns_servers(domains)
	local cur = c:get("dhcp", sec, "server")
	if type(cur) ~= "table" then cur = cur and { cur } or {} end
	local same = #cur == #want
	for i = 1, #want do
		if cur[i] ~= want[i] then same = false end
	end
	local changed = false
	if not same then
		c:set("dhcp", sec, "server", want)
		changed = true
	end
	if c:get("dhcp", sec, "noresolv") ~= "1" then
		c:set("dhcp", sec, "noresolv", "1")
		changed = true
	end
	if changed then c:commit("dhcp") end
	return changed
end

-- 内网地址（uci 里 network.lan.ipaddr）
function M.lan_ip(c)
	local ip = c:get("network", "lan", "ipaddr")
	if type(ip) == "table" then ip = ip[1] end
	return type(ip) == "string" and ip:match("^([%d%.]+)") or nil
end

-- 探测域名解析到路由器内网 IP（手机的连通性探测才会打到路由器上的检测页）。
-- 和 ensure_dns 一样只动属于探测域名的 address 项，别的项原样保留。返回 changed
function M.ensure_portal_dns(c, lan_ip)
	if not lan_ip or not M.is_ipv4(lan_ip) then return false end
	local sec
	c:foreach("dhcp", "dnsmasq", function(s) sec = sec or s[".name"] end)
	if not sec then return false end
	local cur = c:get("dhcp", sec, "address")
	if type(cur) ~= "table" then cur = cur and { cur } or {} end
	local kept = {}
	for _, e in ipairs(cur) do
		if type(e) == "string" then
			local dom = e:match("^/([^/]+)/")
			if not (dom and M.PROBE_HOSTS[dom:lower()]) then kept[#kept + 1] = e end
		end
	end
	for _, d in ipairs(M.PROBE_DOMAINS) do kept[#kept + 1] = "/" .. d .. "/" .. lan_ip end
	local same = #cur == #kept
	for i = 1, #kept do if cur[i] ~= kept[i] then same = false end end
	if same then return false end
	c:set("dhcp", sec, "address", kept)
	c:commit("dhcp")
	return true
end

-- 安卓探测只截 80 端口：dnsmasq 把这些域名解析到的地址记进集合（/etc/dnsmasq.conf 里一行 nftset=），
-- 自己建一张 nftables 表把去这些地址 80 端口的请求转到上网设置页（81 端口）。
-- 表不在 fw4 里，防火墙重载不会清掉；优先级排在别的地址转换前面。返回 dnsmasq 要不要重启
function M.ensure_probe_nft(lan_ip)
	if not lan_ip or not M.is_ipv4(lan_ip) then return false end
	local t = M.PROBE_NFT_TABLE
	local want = "nftset=/" .. table.concat(M.PROBE_NFT_DOMAINS, "/") .. "/4#inet#" .. t .. "#hosts " .. M.PROBE_NFT_MARK
	local conf = M.env.read(M.DNSMASQ_CONF) or ""
	local kept, found = {}, false
	for line in (conf .. "\n"):gmatch("(.-)\n") do
		if line:find(M.PROBE_NFT_MARK, 1, true) then
			if line == want and not found then kept[#kept + 1] = line end
			found = found or line == want
		else
			kept[#kept + 1] = line
		end
	end
	local dns_changed = false
	if not found then
		while #kept > 0 and kept[#kept] == "" do kept[#kept] = nil end
		kept[#kept + 1] = want
		dns_changed = M.env.write(M.DNSMASQ_CONF, table.concat(kept, "\n") .. "\n") and true or false
	end
	local rule = "dnat ip to " .. lan_ip .. ":81"
	if not M.env.exec("nft list table inet " .. t .. " 2>/dev/null"):find(rule, 1, true) then
		M.env.run("nft -f - >/dev/null 2>&1 <<'EOF'\n"
			.. "add table inet " .. t .. "\n"
			.. "add set inet " .. t .. " hosts { type ipv4_addr; flags timeout; timeout 6h; }\n"
			.. "add chain inet " .. t .. " pre { type nat hook prerouting priority -190; policy accept; }\n"
			.. "flush chain inet " .. t .. " pre\n"
			.. "add rule inet " .. t .. " pre iifname \"br-lan\" ip daddr @hosts tcp dport 80 " .. rule .. "\n"
			.. "EOF")
	end
	return dns_changed
end

-- ------------------------------------------------------------ WiFi
-- 名字 = 前缀-设备码（屏幕上的 6 位编号）；密码 10 位，只用屏幕能显示、不容易看混的大写字母和数字。
-- 固件带了种子（/etc/fleet/wifi-seed）时密码由种子 + MAC 算出：每台固定，恢复出厂还是同一个。
M.SEED_FILE = "/etc/fleet/wifi-seed"
-- 统一的初始密码（1.4.7）：固件带了 /etc/fleet/wifi-default 就所有机器出厂用它（上网设置页的初始登录密码也是它），
-- 客户登录上网设置页后自己改。没带这个文件才按种子算每台不同的密码。
M.WIFI_DEFAULT_FILE = "/etc/fleet/wifi-default"
M.WIFI_PREFIX_FILE = "/etc/fleet/wifi-prefix" -- 这版固件的 WiFi 名字前缀（1.4.10）
M.WIFI_CHARS = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ" -- 32 个：不用 0 O 1 I

-- br-lan 的 MAC，12 位小写；读不到返回 nil
function M.lan_mac()
	local mac = (M.env.read("/sys/class/net/br-lan/address") or ""):lower():gsub("[^%x]", "")
	if #mac ~= 12 then return nil end
	return mac
end

function M.wifi_seed()
	local s = (M.env.read(M.SEED_FILE) or ""):gsub("%s", "")
	if #s < 16 then return nil end
	return s
end

-- 密码 = sha256(种子 .. ":" .. 12 位小写 MAC) 的前 10 个字节，每个字节对 32 取余查表
function M.wifi_key(seed, mac)
	local cmd
	if seed then
		cmd = "printf '%s' " .. M.shell_quote(seed .. ":" .. mac) .. " | sha256sum"
	else
		cmd = "head -c 32 /dev/urandom | sha256sum"
	end
	local hex = M.env.exec(cmd):match("^(%x+)")
	if not hex or #hex < 20 then return nil end
	local key = {}
	for i = 1, 10 do
		local b = tonumber(hex:sub(i * 2 - 1, i * 2), 16) % 32
		key[i] = M.WIFI_CHARS:sub(b + 1, b + 1)
	end
	return table.concat(key)
end

-- WiFi 密码能用的字符：8 到 63 位可见 ASCII（WPA 的规定），不要空格和引号（免得客户输不对、配置写坏）
function M.wifi_key_ok(key)
	return type(key) == "string" and #key >= 8 and #key <= 63 and key:match("^[%w%p]+$") ~= nil
		and not key:find("['\"\\`]")
end

-- 固件带的统一初始密码；没带或格式不对返回 nil
function M.wifi_default()
	local k = (M.env.read(M.WIFI_DEFAULT_FILE) or ""):gsub("^%s+", ""):gsub("%s+$", "")
	if M.wifi_key_ok(k) then return k end
	return nil
end

local function ap_ifaces(c)
	local list = {}
	c:foreach("wireless", "wifi-iface", function(s)
		if (s.mode or "ap") == "ap" then list[#list + 1] = s end
	end)
	return list
end

-- WiFi 名字的规则（1.4.10，按老板的要求）：出厂时只有 5.8G 带设备码（前缀-设备码，和屏幕上的编号对得上），
-- 5.2G 叫 前缀-5.2G，2.4G 叫 前缀-2.4G，密码都一样。只有一个 5G 的机型，那个 5G 带设备码。
-- 客户自己改过名字的：两个 5G 都用他起的名字，2.4G 是他起的名字后面加 -2.4G。
M.WIFI_24_SUFFIX = "-2.4G"

local function wifi_prefix(c)
	local prefix = c:get("fleet", "main", "wifi_prefix")
	if type(prefix) ~= "string" or not prefix:match("^[%w_%-]+$") or #prefix > 20 then prefix = "WiFi" end
	return prefix
end

-- 这个 AP 在哪个频段："2g"、"5g"、"6g"；查不出来返回 nil（按主名字处理）
local function iface_band(c, s)
	local dev = type(s.device) == "string" and s.device or nil
	if not dev then return nil end
	local band = c:get("wireless", dev, "band")
	if type(band) == "string" and band ~= "" then return band:lower() end
	local hw = c:get("wireless", dev, "hwmode") -- 老写法：11g、11a
	if type(hw) == "string" and hw ~= "" then return hw:find("a") and "5g" or "2g" end
	local ch = tonumber(c:get("wireless", dev, "channel"))
	if ch then return ch <= 14 and "2g" or "5g" end
	return nil
end

-- 5G 的这个是低段（5.2G，信道 36-64）还是高段（5.8G，信道 100 以上）："low"、"high"；看不出来返回 nil
local function five_ch(c, dev)
	local ch = tonumber(c:get("wireless", dev, "channel"))
	if not ch then -- 信道是 auto：看可用信道表的第一个
		local list = c:get("wireless", dev, "channels")
		if type(list) == "table" then list = list[1] end
		ch = tonumber(tostring(list or ""):match("^%s*(%d+)"))
	end
	return ch
end
-- 这个无线硬件上能用的 5G 频率（MHz，去掉 disabled 的）：最小、最大。读不出来返回 nil（下一分钟再读）
local five_hw_cache = {}
local function five_hw(dev)
	if five_hw_cache[dev] ~= nil then return five_hw_cache[dev] or nil end
	if not dev:match("^[%w_%-]+$") then return nil end
	local phy = (M.env.exec("iwinfo nl80211 phyname " .. dev .. " 2>/dev/null") or ""):match("(phy%d+)")
	if not phy then return nil end
	local lo, hi
	for line in (M.env.exec("iw phy " .. phy .. " info 2>/dev/null") or ""):gmatch("[^\n]+") do
		local f = tonumber(line:match("^%s*%*%s*(%d+)[%.%d]*%s*MHz"))
		if f and f >= 5000 and f < 5950 and not line:find("disabled") then
			lo = (not lo or f < lo) and f or lo
			hi = (not hi or f > hi) and f or hi
		end
	end
	five_hw_cache[dev] = lo and {lo, hi} or false
	return lo and five_hw_cache[dev] or nil
end
M._five_hw_reset = function() five_hw_cache = {} end

-- 5G 的高低：先看硬件（雅典娜的两个 5G 各管一段：只到 5.3G 左右的是 5.2G，从 5.7G 起的是 5.8G），
-- 硬件看不出来再看配置里的信道，最后看现在的名字
local function five_part(c, s)
	local dev = type(s.device) == "string" and s.device or nil
	local hw = dev and five_hw(dev)
	if hw then
		if hw[2] < 5500 then return "low" end
		if hw[1] >= 5500 then return "high" end
	end
	local ch = dev and five_ch(c, dev)
	if ch then return ch >= 100 and "high" or "low" end
	local ssid = type(s.ssid) == "string" and s.ssid or ""
	if ssid:sub(-5) == "-5.2G" then return "low" end
	if ssid:sub(-5) == "-5.8G" then return "high" end
	return nil
end

-- 出厂时这个 AP 叫什么：2.4G → 前缀-2.4G；有两个 5G 时低段 → 前缀-5.2G；其余（5.8G、只有一个的 5G、看不出来的）→ 前缀-设备码
-- low：叫“前缀-5.2G”的那个 5G 无线（radio 名），见 low_five；其余 5G 都带设备码
local function factory_ssid(c, s, prefix, code, low)
	local band = iface_band(c, s)
	if band == "2g" then return prefix .. M.WIFI_24_SUFFIX end
	if band == "5g" and low and s.device == low then return prefix .. "-5.2G" end
	return prefix .. "-" .. code
end

-- 两个 5G 的机型（雅典娜）里叫“前缀-5.2G”的那个无线（radio 名）。按无线个数算，不按 WiFi 个数算：
-- 亚瑟只有一个 5G，上面挂了两个 WiFi 也还是只有一个 5G，那个 5G 带设备码（1.4.12 修：以前按 WiFi 个数算，
-- 亚瑟的 5G 被当成了 5.2G）。两个 5G 都看着像 5.2G 的，只挑信道小的那个，保证总有一个带设备码
local function low_five(c, list)
	local devs, seen = {}, {}
	for _, s in ipairs(list) do
		local dev = s.device
		if iface_band(c, s) == "5g" and type(dev) == "string" and not seen[dev] then
			seen[dev] = true
			devs[#devs + 1] = {dev = dev, part = five_part(c, s), ch = five_ch(c, dev) or 0}
		end
	end
	if #devs < 2 then return nil end
	local pick
	for _, d in ipairs(devs) do
		if d.part == "low" and (not pick or d.ch < pick.ch) then pick = d end
	end
	local highs = 0
	for _, d in ipairs(devs) do if d.part ~= "low" then highs = highs + 1 end end
	if pick and highs == 0 then -- 都像 5.2G：信道最小的那个才是，别的带设备码
		for _, d in ipairs(devs) do if d.ch < pick.ch then pick = d end end
	end
	if not pick then -- 都像 5.8G 或者看不出来：硬件频率最低的（再不行信道最小的）叫 5.2G，别的带设备码
		for _, d in ipairs(devs) do
			local hw, phw = five_hw(d.dev), pick and five_hw(pick.dev)
			local a = hw and hw[1] or d.ch
			local b = pick and (phw and phw[1] or pick.ch)
			if not pick or a < b then pick = d end
		end
	end
	return pick and pick.dev or nil
end

-- 主名字 base 在这个频段上叫什么。2.4G 加后缀；加了超过 32 字节就把主名字截短（不把一个汉字截成两半）
function M.wifi_band_ssid(base, band)
	if band ~= "2g" then return base end
	local suffix = M.WIFI_24_SUFFIX
	if base:sub(-#suffix):upper() == suffix:upper() then return base end -- 客户起的名字自己就带 -2.4G
	local room = 32 - #suffix
	if #base > room then
		local cut = room
		while cut > 0 do
			local nb = base:byte(cut + 1)
			if nb and nb >= 0x80 and nb < 0xC0 then cut = cut - 1 else break end
		end
		base = (base:sub(1, cut):gsub("%s+$", ""))
		if base == "" then base = "WiFi" end
	end
	return base .. suffix
end

-- 编译时的默认名字（上游按频段起的）：前缀、前缀-2.4G、前缀-5.2G、前缀-5.8G、前缀-6G。
-- 一个 AP 还叫这种名字，说明给这台起名字的时候它还没出现
local BUILD_SUFFIX = { ["2.4G"] = true, ["5.2G"] = true, ["5.8G"] = true, ["6G"] = true }
local function is_build_default(ssid, prefix)
	if type(ssid) ~= "string" or ssid == "" or ssid == prefix then return true end
	return ssid:sub(1, #prefix + 1) == prefix .. "-" and BUILD_SUFFIX[ssid:sub(#prefix + 2)] == true
end

local function set_iface(c, s, ssid, key)
	local name = s[".name"]
	c:set("wireless", name, "ssid", ssid)
	c:set("wireless", name, "key", key)
	local enc = s.encryption or "none"
	if not (enc:match("^psk") or enc:match("^sae")) then c:set("wireless", name, "encryption", "psk2") end
end

-- 起过名字以后才冒出来的无线：雅典娜的三个频段不是同时准备好的，起名字那一刻只有先到的那个被改了名，
-- 后到的还叫着编译时的默认名字（OWRT-2.4G、OWRT-5.2G），用着默认密码。这里每分钟看一眼，按现在的名字和密码补上。
-- 客户自己改过名字的（custom）也补，免得家里多出一个默认名字、默认密码的 WiFi；
-- 从老固件升级上来保持原样的（kept）不动；已经起好名字的不动（老规则下 2.4G 和 5G 同名的也不改，免得客户的设备掉线）。
-- 返回 changed
function M.wifi_fix(c, mode)
	mode = mode or c:get("fleet", "main", "wifi")
	if mode ~= "default" and mode ~= "auto" and mode ~= "random" and mode ~= "custom" then return false end
	local prefix = wifi_prefix(c)
	local all = ap_ifaces(c)
	local two = low_five(c, all)
	local mac = M.lan_mac()
	local code = mac and mac:sub(7):upper() or nil
	local todo, ref = {}, nil
	for _, s in ipairs(all) do
		-- 出厂的 2.4G、5.2G 本来就叫 前缀-2.4G、前缀-5.2G，和编译时的默认名字一样：
		-- 名字对、密码也不是编译时的默认密码，就当已经起好了（不然客户在后台单独改过的密码会被改回去）
		local done = mode ~= "custom" and code ~= nil and s.ssid == factory_ssid(c, s, prefix, code, two)
			and M.wifi_key_ok(s.key) and s.key ~= "12345678"
		if is_build_default(s.ssid, prefix) and not done then
			todo[#todo + 1] = s
		elseif not ref or (iface_band(c, ref) == "2g" and iface_band(c, s) ~= "2g") then
			ref = s -- 照着它来：尽量挑一个不是 2.4G 的
		end
	end
	if #todo == 0 then return false end
	local base, key
	if mode == "custom" then
		if not ref then return false end
		base = c:get("fleet", "main", "wifi_name")
		if type(base) ~= "string" or base == "" or #base > 32 then
			base = ref.ssid
			-- 参照的是 2.4G 的：去掉后缀才是主名字
			if iface_band(c, ref) == "2g" and #base > #M.WIFI_24_SUFFIX
				and base:sub(-#M.WIFI_24_SUFFIX) == M.WIFI_24_SUFFIX then
				base = base:sub(1, #base - #M.WIFI_24_SUFFIX)
			end
		end
		key = ref.key
	else
		if not mac then return false end
		base = prefix .. "-" .. code
		-- 密码照着已经起好名字的那个来（客户在后台改过密码的话，也跟着是新的）；没有可参照的就按当初的办法算
		key = ref and ref.key
		if not M.wifi_key_ok(key) then
			local seed = M.wifi_seed()
			if mode == "auto" and seed then key = M.wifi_key(seed, mac)
			else key = M.wifi_default() or M.wifi_key(seed, mac) end
		end
	end
	if not M.wifi_key_ok(key) then return false end
	local names = {}
	for _, s in ipairs(todo) do
		local ssid = mode ~= "custom" and factory_ssid(c, s, prefix, code, two) or M.wifi_band_ssid(base, iface_band(c, s))
		-- 算出来和现在一样的不算（客户偏偏起了个和默认名字一样的名字）：不然每分钟都重启一次无线
		if ssid ~= s.ssid or key ~= s.key then
			set_iface(c, s, ssid, key)
			names[#names + 1] = ssid
		end
	end
	if #names == 0 then return false end
	c:commit("wireless")
	M.env.log("后出现的无线补上了名字和密码：" .. table.concat(names, "、"))
	M.env.wifi_reload()
	return true
end

-- fleet.main.wifi = pending 时设置 WiFi（无线配置还没生成就下一分钟再试）；
-- 已经设过的，看有没有后来才出现的无线要补（见 wifi_fix）。返回 changed
-- 5.8G 的信道（1.4.15）：雅典娜 5.8G 那个天线硬件支持 5500-5845MHz，信道“自动”时可能选到 100-144，
-- 这一段中国不允许用，国内卖的手机根本不扫，就搜不到这个 WiFi（重启一次换一个，时有时无）。
-- 所以只要是“只管高频段”的天线、信道是自动或者落在 100-144，就固定成 149（中国、美国都能用）。
-- 你手动设成 149-165 里的别的信道不动。返回 changed
M.HIGH_FIVE_CHANNEL = "149"
M.FULL_FIVE_CHANNELS = "36 40 44 48 149 153 157 161"
function M.wifi_fix_high_channel(c)
	local changed = false
	c:foreach("wireless", "wifi-device", function(d)
		local dev = d[".name"]
		local band = d.band or ""
		if band ~= "5g" and not tostring(d.hwmode or ""):match("a") then return end
		local hw = five_hw(dev)
		if not hw then return end
		local ch = tonumber(d.channel)
		if hw[1] < 5500 then
			-- 亚瑟（1.4.29）：只有一个 5G，硬件从 5180 管到 5825。信道“自动”时可能选到 52-144：
			-- 52-64 开机要先等一分钟查雷达，100-144 国内手机不扫，带设备码的那个 5G 就时有时无、搜不到。
			-- 还是让它自动挑，但只在两头不用查雷达、中国美国都能用的信道里挑。
			-- 雅典娜的 5.2G 天线（只到 5320 左右）不在这里：它没有高段可挑，保持原样。
			if hw[2] < 5745 then return end
			if ch and ((ch >= 36 and ch <= 48) or (ch >= 149 and ch <= 165)) then return end
			if not ch and d.channels == M.FULL_FIVE_CHANNELS then return end
			c:set("wireless", dev, "channel", "auto")
			c:set("wireless", dev, "channels", M.FULL_FIVE_CHANNELS)
			M.env.log(string.format("%s 的信道从 %s 改成只在 %s 里自动挑（52-144 要等雷达检测，或者国内手机搜不到）",
				dev, tostring(d.channel or "自动"), M.FULL_FIVE_CHANNELS))
			changed = true
			return
		end
		-- 下面只管“只有高频段”的天线（雅典娜的 5.8G）
		if ch and ch >= 149 and ch <= 165 then return end
		c:set("wireless", dev, "channel", M.HIGH_FIVE_CHANNEL)
		c:delete("wireless", dev, "channels")
		M.env.log(string.format("%s 的信道从 %s 改成 %s（100-144 在中国不能用，国内手机搜不到）",
			dev, tostring(d.channel or "自动"), M.HIGH_FIVE_CHANNEL))
		changed = true
	end)
	if changed then c:commit("wireless") end
	return changed
end

function M.wifi_apply(c)
	local ch = M.wifi_fix_high_channel(c)
	local named = M.wifi_apply_names(c)
	if ch and not named then M.env.wifi_reload() end -- 起名那一步改了会自己重启 WiFi
	return ch or named
end

function M.wifi_apply_names(c)
	if M.wifi_migrate_prefix(c) then return true end
	local mode = c:get("fleet", "main", "wifi")
	if mode ~= "pending" then return M.wifi_fix(c, mode) end
	local mac = M.lan_mac()
	local ifaces = ap_ifaces(c)
	if not mac or #ifaces == 0 then return false end
	local seed = M.wifi_seed()
	local default = M.wifi_default()
	local key = default or M.wifi_key(seed, mac)
	if not key then return false end
	local prefix = wifi_prefix(c)
	local ssid = prefix .. "-" .. mac:sub(7):upper()
	local two = low_five(c, ifaces)
	for _, s in ipairs(ifaces) do set_iface(c, s, factory_ssid(c, s, prefix, mac:sub(7):upper(), two), key) end
	c:commit("wireless")
	c:set("fleet", "main", "wifi", default and "default" or seed and "auto" or "random")
	c:commit("fleet")
	M.env.log("WiFi 已设置：" .. ssid .. "（另外两个是 " .. prefix .. "-5.2G、" .. prefix .. M.WIFI_24_SUFFIX .. "）"
		.. (default and "（统一的初始密码，客户在上网设置页自己改）"
		or seed and "（密码按种子生成，恢复出厂不变）" or "（固件没有种子，密码随机）"))
	M.env.wifi_reload()
	return true
end

-- 客户在上网设置页改 WiFi 名字和密码（1.4.7）。返回 true 或 nil, 原因
function M.wifi_set(c, ssid, key)
	if type(ssid) ~= "string" or #ssid < 1 or #ssid > 32 or ssid:find("%c") or ssid:find("['\"\\`]")
		or ssid:match("^%s") or ssid:match("%s$") then
		return nil, "WiFi 名字要 1 到 32 个字节，不能有引号、反斜杠，开头结尾不能是空格"
	end
	if not M.wifi_key_ok(key) then
		return nil, "WiFi 密码要 8 到 63 位，只能用英文字母、数字和常见符号，不能有空格和引号"
	end
	local ifaces = ap_ifaces(c)
	if #ifaces == 0 then return nil, "无线还没准备好，过一分钟再试" end
	-- 客户填的是主名字（5G 用）；2.4G 的自动在后面加 -2.4G
	for _, s in ipairs(ifaces) do set_iface(c, s, M.wifi_band_ssid(ssid, iface_band(c, s)), key) end
	c:commit("wireless")
	-- custom：客户自己改过，屏幕上不再显示密码，以后也不会被改回初始密码。主名字记下来，后出现的无线照着补
	c:set("fleet", "main", "wifi", "custom")
	c:set("fleet", "main", "wifi_name", ssid)
	c:commit("fleet")
	M.env.log("客户在上网设置页改了 WiFi 名字和密码：" .. ssid)
	M.env.wifi_reload()
	return true
end

-- 换前缀（1.4.11：OWRT → Orbyn）：固件里的前缀（/etc/fleet/wifi-prefix）和这台记下的“已统一到哪个前缀”（fleet.main.wifi_rebrand）
-- 不一样时，把所有 WiFi 一次性改成出厂规则的名字（前缀-设备码 / 前缀-5.2G / 前缀-2.4G），密码不变；
-- 客户以前改过名字的也改（老板要求这一批统一），之后客户再改就不动了。
-- 读不到设备码（开机太早网口没好）就不记，下一分钟（--health）再试；改成功才记下来。
function M.wifi_migrate_prefix(c)
	local want = (M.env.read(M.WIFI_PREFIX_FILE) or ""):gsub("%s", "")
	if want == "" or not want:match("^[%w_%-]+$") or #want > 20 then return false end
	if c:get("fleet", "main", "wifi_rebrand") == want then return false end
	local mode = c:get("fleet", "main", "wifi")
	if mode == nil or mode == "" or mode == "pending" then -- 还没起过名字：wifi_apply 直接按新前缀起
		if c:get("fleet", "main", "wifi_prefix") ~= want then c:set("fleet", "main", "wifi_prefix", want); c:commit("fleet") end
		return false
	end
	local all = ap_ifaces(c)
	local mac = M.lan_mac()
	if #all == 0 or not mac then return false end
	local code = mac:sub(7):upper()
	local two = low_five(c, all)
	local names = {}
	for _, s in ipairs(all) do
		local new = factory_ssid(c, s, want, code, two)
		if new and new ~= s.ssid then
			c:set("wireless", s[".name"], "ssid", new)
			names[#names + 1] = new
		end
	end
	c:set("fleet", "main", "wifi_prefix", want)
	c:set("fleet", "main", "wifi_rebrand", want)
	if mode == "custom" or mode == "kept" then c:set("fleet", "main", "wifi", "default") end
	c:delete("fleet", "main", "wifi_name")
	c:commit("fleet")
	if #names == 0 then return false end
	c:commit("wireless")
	M.env.log("WiFi 名字统一改成 " .. want .. "：" .. table.concat(names, "、") .. "（密码不变）")
	M.env.wifi_reload()
	return true
end

-- 刷机/恢复出厂后第一次开机（uci-defaults）调用：从老固件（装过 PassWall 2）升级上来的保持原来的 WiFi
function M.wifi_init(c)
	local mode = c:get("fleet", "main", "wifi")
	if mode == nil or mode == "" then
		if M.env.exists("/etc/config/passwall2") then
			c:set("fleet", "main", "wifi", "kept")
			c:commit("fleet")
			M.env.log("从老固件升级上来：WiFi 名字和密码保持不变")
			return false
		end
		c:set("fleet", "main", "wifi", "pending")
		c:commit("fleet")
	end
	return M.wifi_apply(c)
end

-- 现在的 WiFi 名字和密码：报给管理页、显示在上网设置页。主名字取 5G 的（没有 5G 的 AP 就取第一个）；
-- 第三个返回值是 2.4G 的名字（和主名字不一样时才有）
function M.wifi_info(c)
	local list = ap_ifaces(c)
	local s, s24 = nil, nil
	local low, lowdev = nil, low_five(c, list)
	for _, x in ipairs(list) do
		if iface_band(c, x) == "2g" then s24 = s24 or x
		elseif lowdev and x.device == lowdev then low = low or x
		else s = s or x end
	end
	s = s or low or list[1] -- 主名字取带设备码的那个（5.8G）
	if not s then return nil, nil end
	local function clean(v, max)
		if type(v) ~= "string" or #v > max or v:find("%c") then return nil end
		return v
	end
	local ssid, key = clean(s.ssid, 32), clean(s.key, 64)
	local ssid24 = s24 and clean(s24.ssid, 32) or nil
	if ssid24 == ssid then ssid24 = nil end
	return ssid, key, ssid24
end

-- ------------------------------------------------------------ 运行环境（测试时替换）
local function shell_quote(s)
	return "'" .. tostring(s):gsub("'", "'\\''") .. "'"
end
M.shell_quote = shell_quote

M.env = {
	exec = function(cmd)
		local p = io.popen(cmd)
		if not p then return "" end
		local out = p:read("*a") or ""
		p:close()
		return out
	end,
	run = function(cmd) return os.execute(cmd) end,
	read = function(path)
		local f = io.open(path, "r")
		if not f then return nil end
		local data = f:read("*a")
		f:close()
		return data
	end,
	write = function(path, data)
		local tmp = path .. ".tmp"
		local f = io.open(tmp, "w")
		if not f then return false end
		f:write(data)
		f:close()
		return os.rename(tmp, path)
	end,
	remove = function(path) os.remove(path) end,
	exists = function(path)
		local f = io.open(path, "r")
		if not f then return false end
		f:close()
		return true
	end,
	cursor = function() return require("uci").cursor() end,
	log = function(msg) os.execute("logger -t fleet-agent " .. shell_quote(msg)) end,
	sleep = function(n) os.execute("sleep " .. tonumber(n)) end,
	now = function() return os.time() end,
	restart_proxy = function() os.execute("/etc/init.d/fleet-proxy restart >/dev/null 2>&1") end,
	restart_dnsmasq = function() os.execute("/etc/init.d/dnsmasq restart >/dev/null 2>&1 &") end,
	wifi_reload = function() os.execute("( wifi reload ) >/dev/null 2>&1 &") end,
	restart_screen = function() os.execute("/etc/init.d/athena_led restart >/dev/null 2>&1 &") end,
	-- Tailscale 掉了登录（比如服务器重装过）：用固件里的登录密钥重新登录
	relogin = function() os.execute("/usr/bin/ts-autologin.sh --recover >/dev/null 2>&1 &") end,
	-- 保留配置升级；等几秒让日志写完
	upgrade = function(img) os.execute("( sleep 5; sysupgrade " .. shell_quote(img) .. " ) >/dev/null 2>&1 &") end,
	-- 管理页点了重启：等几秒让日志写完
	reboot = function() os.execute("( sleep 3; reboot ) >/dev/null 2>&1 &") end,
	-- 升级包在后台另起一个进程下载、校验、刷机
	spawn_ota = function() os.execute("( /usr/bin/fleet-agent --ota ) >/dev/null 2>&1 &") end,
	restart_tailscale = function() os.execute("/etc/init.d/tailscale restart >/dev/null 2>&1 &") end,
}

local function json()
	return require("luci.jsonc")
end

local function urlencode(s)
	return (tostring(s):gsub("[^%w%-%._~]", function(ch) return string.format("%%%02X", ch:byte()) end))
end

local function trim(s)
	return (tostring(s or ""):gsub("^%s+", ""):gsub("%s+$", ""))
end

-- 自己重启代理：记下时间，进程号变了不算崩溃
local function restart_proxy()
	M.env.write(M.PROXY_PLANNED, tostring(M.env.now()))
	M.env.restart_proxy()
end

-- 在 tailscale status --json 里找带 tag:fleet 标签的下发服务器，返回它的 IPv4
function M.discover(status)
	if type(status) ~= "table" or status.BackendState ~= "Running" then return nil end
	local best
	for _, peer in pairs(status.Peer or {}) do
		local is_fleet = false
		for _, t in ipairs(peer.Tags or {}) do
			if t == M.FLEET_TAG then is_fleet = true end
		end
		if is_fleet then
			for _, ip in ipairs(peer.TailscaleIPs or {}) do
				if M.is_ipv4(ip) and (not best or ip < best) then best = ip end
			end
		end
	end
	return best
end

-- 用 uclient-fetch 取回复；post 不为空就用 POST 发出去。返回 body 或 nil（任何非 200 都算失败）
function M.fetch(url, timeout, post)
	local out = M.env.exec("uclient-fetch -q -T " .. tonumber(timeout or 20)
		.. (post and (" --post-data=" .. shell_quote(post)) or "") .. " -O - " .. shell_quote(url)
		.. " 2>/dev/null; echo \"__FLEET_RC=$?\"")
	local body, rc = out:match("^(.*)__FLEET_RC=(%d+)%s*$")
	if not body or rc ~= "0" or body == "" then return nil end
	return body
end

-- 下载到文件；成功返回 true
function M.download(url, path, timeout)
	return M.env.run("uclient-fetch -q -T " .. tonumber(timeout or 60) .. " -O " .. shell_quote(path) .. " "
		.. shell_quote(url) .. " >/dev/null 2>&1") == 0
end

-- 下载大文件（升级包）：断点续传；连续 2 分钟不到 20KB/s，或者一次超过 30 分钟就停，下了一半的留着下次接着下。
-- 成功返回 true；否则返回 false 和原因（"slow" 太慢或超时，"fail" 其他）
function M.download_big(url, path)
	local function curl(resume)
		local out = M.env.exec("curl -sS -L --fail --connect-timeout 30 --speed-limit " .. M.OTA_SLOW_BPS
			.. " --speed-time " .. M.OTA_SLOW_SECS .. " --max-time " .. M.OTA_MAX_SECS
			.. (resume and " -C -" or "") .. " -w '%{http_code}' -o " .. shell_quote(path) .. " "
			.. shell_quote(url) .. " 2>/dev/null; echo \" $?\"")
		local http, rc = out:match("(%d*)%s+(%d+)%s*$")
		return tonumber(rc), tonumber(http)
	end
	local rc, http = curl(true)
	if rc == 33 or http == 416 then
		-- 对面不支持接着下，或者这一段要不到：清掉，从头下一次
		M.env.remove(path)
		rc = curl(false)
	end
	if rc == 0 then return true end
	if rc == nil or rc == 127 then
		-- 固件里没有 curl：用老办法整个下
		M.env.remove(path)
		if M.download(url, path, 900) then return true end
		return false, "fail"
	end
	return false, rc == 28 and "slow" or "fail"
end

function M.read_json(path)
	local data = M.env.read(path)
	if not data or data == "" then return nil end
	local ok, v = pcall(json().parse, data)
	if ok and type(v) == "table" then return v end
	return nil
end

function M.write_json(path, v)
	M.env.write(path, json().stringify(v))
end

local function read_conf(c)
	local conf = { enabled = "1", server = "", port = "8080", timeout = "20", temp_alert = "", ota = "1", led = "1" }
	c:foreach("fleet", "agent", function(s)
		for k in pairs(conf) do
			if s[k] ~= nil then conf[k] = s[k] end
		end
	end)
	return conf
end

-- 报给管理页“固件”一栏：优先用我们的固件版本号（/etc/fleet-firmware，如 1.1.0-26.11.23），
-- 老固件没有这个文件就用 OpenWrt 源码版本
local function safe_text(v, limit)
	v = trim(v)
	if v == "" or #v > (limit or 40) or not v:match("^[%w%._%+%-]+$") then return "" end
	return v
end

function M.firmware_version()
	for _, path in ipairs({ "/etc/fleet-firmware", "/etc/openwrt_version" }) do
		local v = safe_text(M.env.read(path))
		if v ~= "" then return v end
	end
	return ""
end

-- 编译号：批量升级认版本用；老固件没有返回 ""
function M.build_id()
	local b = trim(M.env.read(M.BUILD_FILE))
	return M.is_build_id(b) and b or ""
end

function M.board_name()
	local b = trim(M.env.read("/tmp/sysinfo/board_name"))
	if #b > 64 or not b:match("^[a-z0-9][a-z0-9,%._%-]*$") then return "" end
	return b
end

function M.tailscale_version()
	return safe_text((M.env.exec("tailscale version 2>/dev/null"):match("^[^\n]*")))
end

-- 代理内核版本（管理页原来的“PassWall”一栏，参数名 pw 不变，老服务器也能显示）
function M.proxy_version()
	return safe_text((M.env.exec("sing-box version 2>/dev/null"):match("sing%-box version (%S+)")))
end

-- 上一轮记下的错误代码（报给服务器，管理页显示、连续出错会告警）
function M.last_error()
	local e = trim(M.env.read(M.ERROR_FILE))
	if #e > 32 or not e:match("^[a-z0-9_]*$") then return "" end
	return e
end

local function save_error(code)
	code = code or ""
	if code == M.last_error() then return end
	if code == "" then M.env.remove(M.ERROR_FILE) else M.env.write(M.ERROR_FILE, code) end
end

-- ------------------------------------------------------------ 温度
-- 超温阈值（℃）：fleet.main.temp_alert，不合理的值按默认 90
function M.temp_threshold(conf)
	local v = tonumber(conf and conf.temp_alert)
	if not v or v < 40 or v > 130 then return M.TEMP_ALERT_DEFAULT end
	return math.floor(v)
end

local function read_celsius(path)
	local raw = tonumber((M.env.read(path) or ""):match("%-?%d+"))
	if not raw then return nil end
	if math.abs(raw) > 1000 then raw = raw / 1000 end -- 一般是千分之一度
	return raw
end

-- CPU 温度（℃，四舍五入）：按名字找 cpu 开头的传感器，找不到用 thermal_zone4；读不到返回 nil
function M.cpu_temp()
	local best
	for i = 0, 15 do
		local zone = "/sys/class/thermal/thermal_zone" .. i
		local t = M.env.read(zone .. "/type")
		if t and t:match("^%s*cpu") then
			local c = read_celsius(zone .. "/temp")
			if c and (not best or c > best) then best = c end
		end
	end
	best = best or read_celsius("/sys/class/thermal/thermal_zone4/temp")
	if not best or best < -40 or best > 150 then return nil end
	return math.floor(best + 0.5)
end

-- 读一次温度，按 3℃ 滞回判断是否超温（和屏幕程序的告警一致）。
-- 返回 { temp, hot, since, changed }，changed = 这次刚开始或刚解除
function M.health_check(threshold, now)
	local prev = M.read_json(M.HEALTH_FILE) or {}
	local was_hot = prev.hot == true
	local temp = M.cpu_temp()
	local hot = was_hot
	if temp then
		if temp >= threshold then
			hot = true
		elseif temp <= threshold - M.TEMP_HYSTERESIS then
			hot = false
		end
	end
	local since = nil
	if hot then since = (was_hot and tonumber(prev.since)) or now end
	local cur = { temp = temp, hot = hot, since = since, threshold = threshold }
	if prev.temp ~= temp or prev.hot ~= hot or prev.since ~= since or prev.threshold ~= threshold then
		M.write_json(M.HEALTH_FILE, cur)
	end
	cur.changed = (hot ~= was_hot)
	return cur
end

-- 最近一次成功报给下发服务的超温状态（重启后没有记录，按“没超温”算）
function M.reported_hot()
	return (M.env.read(M.REPORTED_FILE) or ""):match("^1") ~= nil
end

-- ------------------------------------------------------------ 屏幕
local SCREEN_STATUS_TEXT = { expired = "EXPIRED", limited = "LIMIT", disabled = "STOPPED",
	pending = "WAIT", no_nodes = "NO NODE" }

-- 屏幕上要插播的提示（只用屏幕字库里有的字符）和它是否紧急；一切正常返回 nil
-- 顺序：断网 > 管理通道断开 > 链路断开 > 后台留言 > 账号状态 > 没分配住宅 IP
function M.screen_message(ctx)
	-- 断网时顺带提示“上网设置”页的地址（宽带拨号在那里填）
	if ctx.wan_up == false then return "NET DOWN" .. (ctx.lan_ip and (" " .. ctx.lan_ip) or ""), true end
	if ctx.ts_up == false then return "TS DOWN", true end
	if ctx.chain == "down" and ctx.status == "active" then return "PROXY ERR", true end
	if ctx.notice then return ctx.notice, false end
	local text = SCREEN_STATUS_TEXT[ctx.status or ""]
	if text then return text, false end
	local now = ctx.now or 0
	-- 到期宽限里（原到期日过了，海外还能用几天）：催续费
	if ctx.status == "active" and type(ctx.expire_at) == "number" and type(ctx.grace_until) == "number"
		and ctx.expire_at <= now and now < ctx.grace_until then
		local days = math.ceil((ctx.grace_until - now) / 86400)
		return days <= 1 and "EXPIRED PAY TODAY" or ("EXPIRED PAY IN " .. days .. "D"), false
	end
	if ctx.status == "active" and type(ctx.expire_at) == "number" and ctx.expire_at - now <= 7 * 86400 then
		local days = math.max(0, math.ceil((ctx.expire_at - now) / 86400))
		return days == 0 and "EXP TODAY" or ("EXP " .. days .. "D"), false
	end
	-- 本月套餐流量快用完了（服务器只给 80、95 两档）
	if ctx.status == "active" and (ctx.quota_warn == 80 or ctx.quota_warn == 95) then
		return "DATA " .. ctx.quota_warn .. "%", false
	end
	if ctx.chain == "noip" and ctx.status == "active" then return "NO IP", false end
	if type(ctx.tz_at) == "number" and now - ctx.tz_at < 3 * 86400 then
		local label = type(ctx.tz_label) == "string" and ctx.tz_label:match("^[A-Z0-9+:%-]+$") and ctx.tz_label
		return "TZ " .. (label or "CHANGED") .. " SET PHONE", false
	end
	return nil
end

-- 屏幕轮播的那一屏文字：编号 + WiFi 密码（密码里有屏幕显示不了的字符就只显示编号）
-- 屏幕上只显示 6 位编号（1.4.7 起不再显示 WiFi 密码）
function M.screen_text(id)
	return id
end

-- 有没有默认路由（主路由表）：nil = 读不到，不判断
function M.wan_up()
	local routes = M.env.read("/proc/net/route")
	if not routes then return nil end
	return M.wan_iface() ~= nil
end

-- 默认路由走的网口（宽带口，比如 pppoe-wan、wan、eth0）；没有返回 nil
function M.wan_iface()
	for line in (M.env.read("/proc/net/route") or ""):gmatch("[^\n]+") do
		local iface, dest, flags, mask = line:match("^(%S+)%s+(%x+)%s+%x+%s+(%x+)%s+%S+%s+%S+%s+%S+%s+(%x+)")
		if dest == "00000000" and mask == "00000000" and (tonumber(flags, 16) or 0) % 2 == 1 then
			return iface
		end
	end
	return nil
end

-- 屏幕编号：设备名（ts-autologin 设成“型号-12 位 MAC”）的最后 6 位，大写；拿不到设备名就用 br-lan 的 MAC
function M.screen_id(ts)
	local me = type(ts) == "table" and type(ts.Self) == "table" and ts.Self or {}
	local hex
	for _, name in ipairs({ me.HostName, me.DNSName }) do
		if type(name) == "string" then
			hex = name:lower():gsub("%.$", ""):match("^([^%.]*)"):match("%-(%x%x%x%x%x%x%x%x%x%x%x%x)$")
			if hex then break end
		end
	end
	if not hex then
		local mac = (M.env.read("/sys/class/net/br-lan/address") or ""):lower():gsub("[^%x]", "")
		if #mac == 12 then hex = mac end
	end
	return hex and hex:sub(7):upper() or nil
end

-- 管理通道上的设备名该是“型号-12 位 MAC”（ts-autologin 登录时设的），管理页的 6 位设备码就是它的最后 6 位。
-- 路由器后台的 tailscale 设置页保存过、或者别的办法重新登录过，名字会变回系统主机名（owrt），管理页上设备码就成了 OWRT。
-- 这里每次同步看一眼：管理通道在线、名字不是这个样子，就按 ts-autologin 的算法改回去（只改名字，不重新登录）。
function M.ts_name_fix(ts)
	local me = type(ts) == "table" and ts.BackendState == "Running" and type(ts.Self) == "table" and ts.Self or nil
	if not me or type(me.HostName) ~= "string" then return false end
	local hn = me.HostName:lower():gsub("%-%d%d?%d?$", "") -- 重新登记过的，名字后面可能带 -2、-3
	if hn:match("%-%x%x%x%x%x%x%x%x%x%x%x%x$") then return false end
	local mac = (M.env.read("/sys/class/net/br-lan/address") or M.env.read("/sys/class/net/eth0/address") or ""):lower():gsub("[^%x]", "")
	if #mac ~= 12 then return false end
	local model = (M.board_name():match(",(.+)$") or ""):gsub("[^a-z0-9%-]", "")
	if model == "" then model = "router" end
	local want = model .. "-" .. mac
	M.env.log("管理通道上的设备名是 " .. me.HostName .. "，改回 " .. want)
	M.env.run("tailscale set --hostname=" .. shell_quote(want) .. " >/dev/null 2>&1")
	return true
end

function M.screen_command(port, secs, text)
	return string.format("printf 'show %d %%s\\n' %s | nc 127.0.0.1 %d >/dev/null 2>&1 &",
		secs, M.shell_quote(text), port)
end

-- 雅典娜屏幕：编号和超温阈值跟着 fleet 设置走（只管我们写过出厂设置的屏幕），再插播提示
function M.screen_tick(c, ctx)
	local g = {}
	c:foreach(M.SCREEN, "settings", function(sec)
		if sec[".name"] == "general" then g = sec end
	end)
	if g.enabled ~= "1" or not g.fleet_defaults then return end

	local changed = false
	local id = M.screen_id(ctx.ts)
	local want = id and M.screen_text(id)
	local text = g.custom_content
	-- 只替换占位符或我们上次填的文字（fleet_id 记着它）；在后台改成别的文字就不再动它
	if want and text ~= want and (text == M.SCREEN_PLACEHOLDER or (g.fleet_id and text == g.fleet_id)) then
		c:set(M.SCREEN, "general", "custom_content", want)
		c:set(M.SCREEN, "general", "fleet_id", want)
		-- 老版本编号后面带 WiFi 密码时把这一屏放长到了 10 秒：现在只有编号，改回 4 秒
		c:foreach(M.SCREEN, "single_module", function(sec)
			if sec.module == "banner" and sec.duration == "10" and g.fleet_id and #g.fleet_id > #want then
				c:set(M.SCREEN, sec[".name"], "duration", "4")
			end
		end)
		changed = true
	end
	local threshold = tostring(ctx.threshold)
	if ctx.threshold and g.temp_alert ~= threshold then
		c:set(M.SCREEN, "general", "temp_alert", threshold)
		changed = true
	end
	if changed then
		c:commit(M.SCREEN)
		M.env.restart_screen()
		M.env.log("屏幕设置已更新（编号 " .. (id or "-") .. "，超温阈值 " .. threshold .. "℃）")
		return -- 屏幕程序正在重启，这一分钟不插播
	end

	local msg, urgent = M.screen_message(ctx)
	local port = tonumber(g.control_port)
	if not msg or not port or port < 1 or port > 65535 then return end
	if urgent then
		M.env.run(M.screen_command(math.floor(port), M.SCREEN_URGENT_SECONDS, msg))
	elseif math.floor(M.env.now() / 60) % 2 == 0 then
		M.env.run(M.screen_command(math.floor(port), M.SCREEN_NOTE_SECONDS, msg))
	end
end

-- 按回复生成代理配置、管好 DNS 和时区。
-- 返回 { proxy = 配置变了, dns = DNS 设置变了, tz = 时区变了, code = 错误代码, mode = 代理模式, cfg = 用到的配置 }
function M.handle(c, resp, state)
	local cfg
	if resp.status == "unchanged" then
		local last = M.read_json(M.LAST_FILE)
		cfg = last and M.validate(last)
		if not cfg or cfg.status == "unchanged" then
			state.version = nil -- 上次的完整配置丢了：下一轮要完整配置（这一轮不动收款码、到期时间、时区）
			cfg = { status = "blocked", direct = {}, fallback = true }
		end
	else
		-- 每份完整回复都存下来；停用、到期的回复里没有节点和 UUID，存进去也就把它们删了
		cfg = resp
		M.write_json(M.LAST_FILE, resp)
	end
	local rules = M.rules_ok()
	local res = { mode = M.proxy_mode(cfg), cfg = cfg }
	if not rules then res.code = "no_rules" end
	local changed, code = M.apply_proxy(M.encode_json(M.proxy_config(cfg, rules)) .. "\n")
	res.proxy = changed
	res.code = code or res.code
	res.dns = M.ensure_dns(c, M.mgmt_domains(c, cfg))
	local tz_changed, dhcp_changed = M.apply_timezone(c, cfg.timezone)
	res.tz = tz_changed
	res.dns = res.dns or dhcp_changed
	res.dns = res.dns or M.ensure_portal_dns(c, M.lan_ip(c))
	return res
end

-- 时区跟住宅 IP 所在地：系统时区（屏幕时钟跟着变），再用 DHCP 选项 100（POSIX 写法）和 101（IANA 名）发给家里设备，
-- 支持的设备会自动改。返回 系统时区变了, DHCP 设置变了
function M.apply_timezone(c, tz)
	if not tz then return false, false end
	local changed, dhcp_changed = false, false
	local sec
	c:foreach("system", "system", function(s) sec = sec or s[".name"] end)
	-- 系统设置里的时区名用空格（LuCI 的写法：America/Los Angeles），开机脚本会换回下划线找时区文件
	local zonename = tz.zone:gsub("_", " ")
	if sec and (c:get("system", sec, "zonename") ~= zonename or c:get("system", sec, "timezone") ~= tz.posix) then
		c:set("system", sec, "zonename", zonename)
		c:set("system", sec, "timezone", tz.posix)
		c:commit("system")
		M.env.run("/etc/init.d/system reload >/dev/null 2>&1")
		changed = true
	end
	if c:get("dhcp", "lan") then
		local cur = c:get("dhcp", "lan", "dhcp_option")
		if type(cur) ~= "table" then cur = cur and { cur } or {} end
		local want = {}
		for _, o in ipairs(cur) do
			if not o:match("^100,") and not o:match("^101,") then want[#want + 1] = o end
		end
		want[#want + 1] = '100,"' .. tz.posix .. '"'
		want[#want + 1] = '101,"' .. tz.zone .. '"'
		local same = #cur == #want
		for i = 1, #want do
			if cur[i] ~= want[i] then same = false end
		end
		if not same then
			c:set("dhcp", "lan", "dhcp_option", want)
			c:commit("dhcp")
			dhcp_changed = true
		end
	end
	return changed, dhcp_changed
end

-- 收款码：版本变了才下载；每张图核对大小和 sha256，有一张不对就整批不换。返回 changed, 错误
-- （图片内容不进 Lua：大小、哈希、挪位置都交给命令做）
function M.sync_pay(base, pay)
	local info_path = M.PAY_DIR .. "/info.json"
	local cur = M.read_json(info_path)
	local want_version = pay and pay.version or ""
	if cur and cur.version == want_version then return false end
	M.env.run("mkdir -p " .. M.PAY_DIR .. " /tmp/fleet/pay")
	local fetched = {}
	for _, f in ipairs(pay and pay.files or {}) do
		local tmp = "/tmp/fleet/pay/" .. f.name
		M.env.remove(tmp)
		if not M.download(base .. "/v1/pay/" .. f.name .. "?v=" .. want_version, tmp, 30) then
			return false, "下载 " .. f.name .. " 失败"
		end
		local out = M.env.exec("wc -c < " .. shell_quote(tmp) .. " 2>/dev/null; sha256sum " .. shell_quote(tmp)
			.. " 2>/dev/null")
		local size, sum = out:match("^%s*(%d+)%s+(%x+)")
		if tonumber(size) ~= f.size or (sum or ""):lower() ~= f.sha256 then
			M.env.remove(tmp)
			return false, f.name .. " 校验不对"
		end
		fetched[#fetched + 1] = f.name
	end
	local keep, list = {}, array()
	for _, name in ipairs(fetched) do
		M.env.run("mv -f " .. shell_quote("/tmp/fleet/pay/" .. name) .. " " .. shell_quote(M.PAY_DIR .. "/" .. name))
		keep[name] = true
		list[#list + 1] = name
	end
	for _, old in ipairs((cur and type(cur.files) == "table") and cur.files or {}) do
		if type(old) == "string" and not keep[old] and old:match("^[%w_%-]+%.[pj][np]g$") then
			M.env.remove(M.PAY_DIR .. "/" .. old)
		end
	end
	local prices = array()
	for _, x in ipairs(pay and pay.prices or {}) do prices[#prices + 1] = x end
	M.write_json(info_path, { version = want_version, text = pay and pay.text or "", contact = pay and pay.contact or "",
		files = list, prices = prices, prefer = pay and pay.prefer or nil })
	return true
end

-- 客服二维码：地址或图片变了才下载，核对大小和 sha256。返回 changed, 错误
function M.sync_support(base, sup)
	local cur = M.read_json(M.SUPPORT_INFO)
	if not sup then
		if cur or M.env.exists(M.SUPPORT_QR) then
			M.env.remove(M.SUPPORT_QR)
			M.env.remove(M.SUPPORT_INFO)
			return true
		end
		return false
	end
	if cur and cur.url == sup.url and cur.sha256 == sup.qr.sha256 and M.env.exists(M.SUPPORT_QR) then return false end
	local tmp = "/tmp/fleet/kf.png"
	M.env.remove(tmp)
	if not M.download(base .. "/v1/support-qr.png", tmp, 30) then return false, "下载客服二维码失败" end
	local out = M.env.exec("wc -c < " .. shell_quote(tmp) .. " 2>/dev/null; sha256sum " .. shell_quote(tmp) .. " 2>/dev/null")
	local size, sum = out:match("^%s*(%d+)%s+(%x+)")
	if tonumber(size) ~= sup.qr.size or (sum or ""):lower() ~= sup.qr.sha256 then
		M.env.remove(tmp)
		return false, "客服二维码校验不对"
	end
	M.env.run("mkdir -p /www/fleet-setup && mv -f " .. shell_quote(tmp) .. " " .. shell_quote(M.SUPPORT_QR))
	M.write_json(M.SUPPORT_INFO, { url = sup.url, sha256 = sup.qr.sha256 })
	return true
end

-- curl 报的几个时间点（秒）换成两个毫秒数：
--   open = 从头到拿回内容一共多久（新开一个连接：连接、两次握手、一问一答，四五个来回）；
--   rt   = 握手做完以后，发出请求到收到回答的第一个字节：正好一个来回，就是平常说的“延迟”。
-- 传进来的是 %{time_total}、%{time_pretransfer}、%{time_starttransfer}；后两个没有就只给 open
function M.curl_times(total, pre, start)
	total, pre, start = tonumber(total), tonumber(pre), tonumber(start)
	local function ms(v) return math.floor(v * 1000 + 0.5) end
	local open = total and total > 0 and ms(total) or nil
	local rt = (pre and start and pre > 0 and start >= pre) and math.max(1, ms(start - pre)) or nil
	return open, rt
end
M.CURL_TIMES = "%{time_total} %{time_pretransfer} %{time_starttransfer}"

-- 经整条链路查出口 IP（Cloudflare 的 trace 页面）；查不到返回 nil。
-- 另外两个返回值是这一趟的海外延迟：新开一个网页共多少毫秒、其中往返一次多少毫秒（见 M.curl_times）
function M.probe()
	local out = M.env.exec("curl -s -m 20 -w '\\nfleet_secs=" .. M.CURL_TIMES .. "\\n' -x socks5h://127.0.0.1:"
		.. M.PROBE_PORT .. " https://www.cloudflare.com/cdn-cgi/trace 2>/dev/null")
	local ip = ("\n" .. out):match("\nip=([%d%.]+)")
	local total, pre, start = out:match("fleet_secs=([%d%.]+) ?([%d%.]*) ?([%d%.]*)")
	if ip and M.is_ipv4(ip) then
		local open, rt = M.curl_times(total, pre, start)
		return ip, open, rt
	end
	return nil
end

-- 代理服务启动前：没有配置就按上次的状态写一份（第一次开机是“海外断开、国内照常”），再把 DNS 指过去
function M.proxy_init()
	local c = M.env.cursor()
	local last = M.read_json(M.LAST_FILE)
	local cfg = last and M.validate(last)
	-- 升级后留下的旧配置新版 sing-box 不认：删掉重新生成，免得代理起不来、家里一直断网
	if M.env.read(M.PROXY_FILE) and M.env.run("sing-box check -c " .. M.PROXY_FILE .. " >/dev/null 2>&1") ~= 0 then
		M.env.log("现有代理配置没通过检查，重新生成")
		M.env.remove(M.PROXY_FILE)
	end
	if not M.env.read(M.PROXY_FILE) then
		local state = M.read_json(M.STATE_FILE) or {}
		if not (cfg and cfg.status == "active" and state.status == "active") then
			cfg = { status = "blocked", direct = (cfg and cfg.direct) or {} }
		end
		local _, code = M.apply_proxy(M.encode_json(M.proxy_config(cfg, M.rules_ok())) .. "\n")
		if code then M.env.log("写代理配置失败：" .. code) end
	end
	if M.ensure_dns(c, M.mgmt_domains(c, cfg)) then M.env.restart_dnsmasq() end
	return 0
end

-- 上次升级没成功（路由器还是老版本）：报一次 ota_failed
function M.check_last_upgrade(build)
	local att = M.read_json(M.OTA_FILE)
	if not att or type(att.version) ~= "string" then return nil end
	if att.version == build then
		M.env.remove(M.OTA_FILE)
		return nil
	end
	local started = tonumber(att.started) or 0
	if not att.reported and M.env.now() - started > 900 then
		att.reported = true
		M.write_json(M.OTA_FILE, att)
		M.env.log("上次升级到 " .. att.version .. " 没有成功，还在运行 " .. tostring(build))
		return "ota_failed"
	end
	return nil
end

-- 批量升级：下载、核对大小和 SHA-256、验签、sysupgrade -T 检查，都通过才升级。在后台进程里跑（M.ota_run）。
-- 返回 (错误代码 或 nil, 是否已经开始升级)
function M.ota(o, base)
	local pub = M.env.read(M.PUBKEY)
	if not pub or pub == "" or not M.env.exec("command -v usign 2>/dev/null"):match("usign") then
		return "ota_nokey", false
	end
	local att = M.read_json(M.OTA_FILE) or {}
	local tries = (att.version == o.version) and (tonumber(att.tries) or 0) or 0
	if tries >= M.OTA_MAX_TRIES then return nil, false end
	-- 刚开始升级不到 15 分钟：可能还在刷写、马上要重启，别重复下载
	if tries > 0 and M.env.now() - (tonumber(att.started) or 0) < 900 then return nil, false end
	-- 家里正在用网：这次先不升（服务器下次同步再给）
	if M.busy(o.idle) then return nil, false end

	local img, sig, mark = M.OTA_DIR .. "/fw.bin", M.OTA_DIR .. "/fw.bin.sig", M.OTA_DIR .. "/for"
	local function cleanup() M.env.run("rm -rf " .. M.OTA_DIR) end
	local function size_of()
		return tonumber((M.env.exec("wc -c < " .. shell_quote(img)):match("%d+")) or "0")
	end
	-- 上次下了一半的：是这一版的就接着下，不是就清掉
	local tag = o.version .. " " .. o.sha256
	local have = 0
	if trim(M.env.read(mark)) == tag and M.env.exists(img) then have = size_of() end
	if have == 0 or have > o.size then
		cleanup()
		have = 0
	end
	local free_kb = tonumber(M.env.exec("df -k /tmp 2>/dev/null | awk 'NR==2 {print $4}'"):match("%d+") or "0")
	if free_kb * 1024 < (o.size - have) * 1.2 + 16 * 1024 * 1024 then return "ota_space", false end

	M.env.run("mkdir -p " .. M.OTA_DIR)
	M.env.write(mark, tag)
	if have < o.size then
		local mb = math.floor(o.size / 1048576)
		if have > 0 then
			M.env.log("接着下载升级包 " .. o.version .. "（已有 " .. math.floor(have / 1048576) .. "MB，共 " .. mb .. "MB）")
		else
			M.env.log("开始下载升级包 " .. o.version .. "（" .. mb .. "MB）")
		end
		M.ota_busy("download")
		local ok, why = M.download_big(base .. o.url, img)
		if not ok then
			-- 下了一半的留着，下次接着下
			return why == "slow" and "ota_slow" or "ota_download", false
		end
	end
	if not M.download(base .. o.sig, sig, 60) then return "ota_download", false end
	if size_of() ~= o.size then
		cleanup()
		return "ota_download", false
	end
	local sum = M.env.exec("sha256sum " .. shell_quote(img)):match("^(%x+)")
	if not sum or sum:lower() ~= o.sha256 then
		cleanup()
		return "ota_sha256", false
	end
	if M.env.run("usign -V -q -m " .. shell_quote(img) .. " -p " .. shell_quote(M.PUBKEY)
		.. " -x " .. shell_quote(sig)) ~= 0 then
		cleanup()
		return "ota_sig", false
	end
	if M.env.run("sysupgrade -T " .. shell_quote(img) .. " >/dev/null 2>&1") ~= 0 then
		cleanup()
		return "ota_image", false
	end
	-- 下载要几分钟：刷机前再看一眼家里有没有人开始用网。下好、验过的包留着，等没人用了直接刷
	if M.busy(o.idle) then return nil, false end
	-- 记下升级前的状态（随升级保留），新系统开机后对照着自检
	local sok, snap = pcall(M.snapshot, M.read_json(M.STATE_FILE) or {})
	M.write_json(M.UPGRADE_FILE, { build = M.build_id(), target = o.version, before = sok and snap or nil })
	M.env.write(M.PLANNED_REBOOT, tostring(M.env.now()))
	M.write_json(M.OTA_FILE, { version = o.version, tries = tries + 1, started = M.env.now() })
	M.env.log("升级包校验通过，开始升级到 " .. o.version .. "（保留配置），路由器会自动重启")
	M.ota_busy("flash")
	M.env.upgrade(img)
	return nil, true
end

-- ------------------------------------------------------------ 健康数据（1.4.3）
function M.uptime()
	return tonumber((M.env.read("/proc/uptime") or ""):match("^(%d+)"))
end

-- 可用内存（MB）
function M.mem_mb()
	local kb = tonumber((M.env.read("/proc/meminfo") or ""):match("MemAvailable:%s*(%d+)"))
	return kb and math.floor(kb / 1024) or nil
end

-- 只留 7 天内的记录（开机记录是 {t=时间, p=是不是自己重启的}，崩溃记录是时间）
local function recent(list, now)
	local out = {}
	for _, e in ipairs(type(list) == "table" and list or {}) do
		local t = type(e) == "table" and tonumber(e.t) or tonumber(e)
		if t and t > now - M.HEALTH_DAYS * 86400 and t <= now + 86400 then out[#out + 1] = e end
	end
	while #out > 100 do table.remove(out, 1) end
	return out
end

function M.health_log(now)
	local h = M.read_json(M.HEALTH_LOG) or {}
	return { boot_id = type(h.boot_id) == "string" and h.boot_id or nil, boots = recent(h.boots, now),
		crashes = recent(h.crashes, now), saved_at = tonumber(h.saved_at) or 0 }
end

-- 写闪存：顺带把内存盘里攒着的代理崩溃并进来
function M.save_health_log(h, now)
	for _, t in ipairs(recent(M.read_json(M.CRASH_PENDING), now)) do h.crashes[#h.crashes + 1] = t end
	M.env.remove(M.CRASH_PENDING)
	M.write_json(M.HEALTH_LOG, { boot_id = h.boot_id, boots = array(recent(h.boots, now)),
		crashes = array(recent(h.crashes, now)), saved_at = now })
end

-- 代理崩了一次：先记在内存盘，最多 10 分钟写一次闪存
function M.note_crash(now)
	local p = recent(M.read_json(M.CRASH_PENDING), now)
	p[#p + 1] = now
	M.write_json(M.CRASH_PENDING, array(p))
	local h = M.health_log(now)
	if now - h.saved_at >= 600 then M.save_health_log(h, now) end
end

-- 7 天内的 (意外重启次数, 代理崩溃次数)
function M.health_counts(now)
	local h = M.health_log(now)
	local rb = 0
	for _, b in ipairs(h.boots) do
		if type(b) == "table" and not b.p then rb = rb + 1 end
	end
	return rb, #h.crashes + #recent(M.read_json(M.CRASH_PENDING), now)
end

-- 新开机就记一笔：自己重启的（升级、管理页点的重启）、第一次装这个记录的，不算意外重启
function M.track_boot(now)
	local bid = trim(M.env.read("/proc/sys/kernel/random/boot_id"))
	if bid == "" then return false end
	local first = M.read_json(M.HEALTH_LOG) == nil
	local h = M.health_log(now)
	if h.boot_id == bid then return false end
	local u = M.read_json(M.UPGRADE_FILE)
	local build = M.build_id()
	local planned = first or M.env.exists(M.PLANNED_REBOOT) or (u ~= nil and build ~= "" and u.build ~= build)
	M.env.remove(M.PLANNED_REBOOT)
	local b = { t = now - (M.uptime() or 0) }
	if planned then b.p = true end
	h.boots[#h.boots + 1] = b
	h.boot_id = bid
	M.save_health_log(h, now)
	if not planned then M.env.log("上次是意外重启（断电或死机）") end
	return true
end

-- 代理进程号变了、又不是自己重启的：算崩了一次（procd 5 秒后自动拉起）
function M.track_proxy(now)
	local pid = M.env.exec("pidof -s sing-box 2>/dev/null"):match("^%s*(%d+)")
	if not pid then return false end
	local last = trim(M.env.read(M.PROXY_PID_FILE))
	if pid == last then return false end
	M.env.write(M.PROXY_PID_FILE, pid)
	if last == "" then return false end
	local planned = tonumber(trim(M.env.read(M.PROXY_PLANNED))) or 0
	if now - planned <= 120 then return false end
	M.env.log("代理进程意外退出过（已自动拉起）")
	M.note_crash(now)
	return true
end

-- 家里设备的流量计数（字节，收发合计）：br-lan、无线接口合计、宽带口、管理通道（tailscale0）
function M.traffic_counters()
	local dev = {}
	for line in (M.env.read("/proc/net/dev") or ""):gmatch("[^\n]+") do
		local name, rest = line:match("^%s*([%w%._@%-]+):%s*(.*)$")
		if name then
			local f = {}
			for n in rest:gmatch("%d+") do f[#f + 1] = tonumber(n) end
			if #f >= 9 then dev[name] = f[1] + f[9] end
		end
	end
	local wifi, any = 0, false
	for name, b in pairs(dev) do
		if name:match("^wlan") or name:match("^phy%d+%-ap") or name:match("^ath%d") then
			wifi, any = wifi + b, true
		end
	end
	local wan = M.wan_iface()
	return { lan = dev["br-lan"], wifi = any and wifi or nil, wan = wan and dev[wan] or nil, ts = dev["tailscale0"] }
end

-- 每分钟采一次，留 15 分钟
function M.traffic_sample(now)
	local list = {}
	for _, x in ipairs(M.read_json(M.TRAFFIC_FILE) or {}) do
		if type(x) == "table" and tonumber(x.t) and tonumber(x.t) > now - 900 and tonumber(x.t) < now then
			list[#list + 1] = x
		end
	end
	local c = M.traffic_counters()
	c.t = now
	list[#list + 1] = c
	M.write_json(M.TRAFFIC_FILE, array(list))
end

-- 最近 window 秒家里的流量（kbit/s）。三个数取最大：br-lan（家里设备上网都过它）、无线接口合计、
-- 宽带口减去管理通道（路由器自己下载升级包走管理通道，不算）。硬件加速可能让某个计数不涨，所以取最大。
-- 采样不够或者停了返回 nil
function M.traffic_kbps(samples, now, window)
	local last = samples[#samples]
	if type(last) ~= "table" or not tonumber(last.t) or now - last.t > 180 then return nil end
	local first
	for _, x in ipairs(samples) do
		if type(x) == "table" and tonumber(x.t) and last.t - x.t <= window then
			first = x
			break
		end
	end
	if not first or last.t - first.t < 50 then return nil end
	local function d(k)
		local a, b = tonumber(first[k]), tonumber(last[k])
		if a and b and b >= a then return b - a end
		return nil
	end
	local wan, ts = d("wan"), d("ts")
	local best = math.max(d("lan") or 0, d("wifi") or 0, wan and math.max(0, wan - (ts or 0)) or 0)
	return math.floor(best * 8 / 1000 / (last.t - first.t) + 0.5)
end

-- 家里最近 3 分钟流量超过 idle（kbit/s）算有人在用；idle 为 0、或者没有采样，不拦
function M.busy(idle)
	if not idle or idle <= 0 then return false end
	local kbps = M.traffic_kbps(M.read_json(M.TRAFFIC_FILE) or {}, M.env.now(), 180)
	if kbps and kbps >= idle then
		M.env.log("家里正在用网（" .. kbps .. " kbit/s），这次先不升级，等没人用的时候")
		return true
	end
	return false
end

-- 每分钟（--health）：开机记录、代理崩溃、流量采样；攒着的崩溃满 10 分钟写一次闪存
-- ===== 断线记录（1.4.31）=====
-- 客户说“断线了”，事后要能看出是哪一种：设备自己离开了 WiFi、信号够不着、路由器把它断开，还是海外线路 / 家里宽带不通。
-- 以前诊断报告只带最后几行日志，系统日志又很快被别的内容冲掉，还原不出来。
-- 现在每分钟记两样，都放在内存盘（重启清空，不写闪存）：
--   1. WiFi 进出：从系统日志里挑出 hostapd 的连上、断开，带上断开的原因，留最近 150 条；
--   2. 线路：服务开通着的时候，经整条线路取一个极小的网页（不到 1KB）；不通再看家里宽带通不通，只记“从几点断到几点”。
M.EVENTS_FILE = "/tmp/fleet/net-events.json"
M.WIFI_EVENTS_KEEP = 150
M.OUTAGES_KEEP = 40
M.LINE_CHECK_URL = "http://www.gstatic.com/generate_204"
local MONTHS = { Jan = 1, Feb = 2, Mar = 3, Apr = 4, May = 5, Jun = 6, Jul = 7, Aug = 8, Sep = 9, Oct = 10, Nov = 11, Dec = 12 }
-- 断开原因。自己走的 / 够不着 / 路由器断的 比“很久没动静”说明问题，后者只在没有别的原因时用
local WHY_RANK = { self = 3, noack = 3, kick = 3, idle = 1 }

-- 系统日志里 hostapd 的行 → { {t="12-10 02:39:03", mac=, ifn="phy0-ap0", ev="in"|"out", why=} ... }，按日志顺序
function M.wifi_events_parse(text)
	local out, last_out, pending = {}, {}, {}
	for line in tostring(text or ""):gmatch("[^\n]+") do
		local mon, day, clock, ifn, rest = line:match("^%a+%s+(%a+)%s+(%d+)%s+(%d+:%d+:%d+)%s+%d+%s+%S+%s+hostapd: ([%w%._%-]+): (.*)$")
		if mon and MONTHS[mon] then
			local t = string.format("%02d-%02d %s", MONTHS[mon], tonumber(day), clock)
			local mac = rest:match("^AP%-STA%-CONNECTED (%x%x:%x%x:%x%x:%x%x:%x%x:%x%x)")
			if mac then
				mac = mac:lower()
				out[#out + 1] = { t = t, mac = mac, ifn = ifn, ev = "in" }
				last_out[mac .. ifn], pending[mac .. ifn] = nil, nil
			else
				mac = rest:match("^AP%-STA%-DISCONNECTED (%x%x:%x%x:%x%x:%x%x:%x%x:%x%x)")
				if mac then
					mac = mac:lower()
					local e = { t = t, mac = mac, ifn = ifn, ev = "out", why = pending[mac .. ifn] }
					out[#out + 1] = e
					last_out[mac .. ifn], pending[mac .. ifn] = e, nil
				else
					local smac, what = rest:match("^STA (%x%x:%x%x:%x%x:%x%x:%x%x:%x%x) IEEE 802%.11: (.*)$")
					local why = what and ((what:match("^disassociated") and "self")
						or (what:match("missing ACKs") and "noack")
						or (what:match("local deauth request") and "kick")
						or (what:match("due to inactivity") and "idle"))
					if why then
						local key = smac:lower() .. ifn
						local e = last_out[key]
						if e then
							if (WHY_RANK[why] or 0) > (WHY_RANK[e.why] or 0) then e.why = why end
						elseif (WHY_RANK[why] or 0) > (WHY_RANK[pending[key]] or 0) then
							pending[key] = why
						end
					end
				end
			end
		end
	end
	return out
end

-- MAC → DHCP 租约里的名字
function M.lease_names()
	local names = {}
	for line in (M.env.read("/tmp/dhcp.leases") or ""):gmatch("[^\n]+") do
		local mac, name = line:match("^%d+%s+(%x%x:%x%x:%x%x:%x%x:%x%x:%x%x)%s+%S+%s+(%S+)")
		if mac and name ~= "*" then names[mac:lower()] = name:gsub("[^%w%-_.]", ""):sub(1, 20) end
	end
	return names
end

-- 每分钟：把日志里新出现的 WiFi 进出并进记录（同一条再出现只更新原因），留最近的
function M.wifi_events_collect(st)
	local fresh = M.wifi_events_parse(M.env.exec("logread -e hostapd 2>/dev/null | tail -n 120"))
	if #fresh == 0 then return false end
	local list, seen = {}, {}
	for _, e in ipairs(type(st.wifi) == "table" and st.wifi or {}) do
		if type(e) == "table" and type(e.t) == "string" and type(e.mac) == "string" then
			list[#list + 1] = e
			seen[e.t .. e.mac .. tostring(e.ifn) .. tostring(e.ev)] = e
		end
	end
	local names, changed = nil, false
	for _, e in ipairs(fresh) do
		local old = seen[e.t .. e.mac .. e.ifn .. e.ev]
		if old then
			if e.why and (WHY_RANK[e.why] or 0) > (WHY_RANK[old.why] or 0) then old.why = e.why; changed = true end
		else
			names = names or M.lease_names()
			e.name = names[e.mac]
			list[#list + 1] = e
			seen[e.t .. e.mac .. e.ifn .. e.ev] = e
			changed = true
		end
	end
	while #list > M.WIFI_EVENTS_KEEP do table.remove(list, 1) end
	st.wifi = list
	return changed
end

-- 每分钟：服务开通着就经整条线路取一个极小的网页。不通 → 再看家里宽带；只在“通 ↔ 不通”变化时记一笔
function M.line_check(st, now)
	local state = M.read_json(M.STATE_FILE) or {}
	if state.status ~= "active" then
		-- 没开通 / 停了：海外本来就不通，不算断线；有没收尾的记录就收掉
		local cur = type(st.outages) == "table" and st.outages[#st.outages]
		if type(cur) == "table" and not cur.to then cur.to = now; return true end
		return false
	end
	local code = trim(M.env.exec("curl -s -o /dev/null -m 5 -w '%{http_code}' -x socks5h://127.0.0.1:" .. M.PROBE_PORT
		.. " " .. M.LINE_CHECK_URL .. " 2>/dev/null"))
	local ok = code == "204"
	st.outages = type(st.outages) == "table" and st.outages or {}
	local cur = st.outages[#st.outages]
	if type(cur) ~= "table" or cur.to then cur = nil end
	if ok then
		if not cur then return false end
		cur.to = now
		return true
	end
	-- 不通：家里宽带通不通（国内 DNS 能不能 ping 到）
	local home = M.env.run("ping -c 1 -W 2 " .. M.LOCAL_DNS[1] .. " >/dev/null 2>&1") == 0
	if cur then
		cur.n = (tonumber(cur.n) or 1) + 1
		if not home then cur.home = false end
		return true
	end
	st.outages[#st.outages + 1] = { from = now, n = 1, home = home }
	while #st.outages > M.OUTAGES_KEEP do table.remove(st.outages, 1) end
	return true
end

function M.net_events(now)
	local st = M.read_json(M.EVENTS_FILE)
	if type(st) ~= "table" then st = {} end
	local a = M.wifi_events_collect(st)
	local b = M.line_check(st, now)
	if a or b then M.write_json(M.EVENTS_FILE, st) end
end

-- 诊断报告里的两节：WiFi 进出、线路中断。bands：{ ["phy0-ap0"] = "5G" ... }（查不到就写接口名）
local WHY_TEXT = {
	self = "设备自己离开的（换了别的 WiFi、关了 WiFi、合盖休眠，或者系统自己断开）",
	noack = "路由器发的包没人回（走远了、信号够不着，或者设备休眠了）",
	kick = "路由器断开的",
	idle = "很久没动静，路由器清掉了",
}
function M.net_events_text(bands, now)
	local st = M.read_json(M.EVENTS_FILE)
	if type(st) ~= "table" then st = {} end
	bands = bands or {}
	local wifi = {}
	local count = { self = 0, noack = 0, kick = 0, idle = 0, unknown = 0 }
	local list = type(st.wifi) == "table" and st.wifi or {}
	for i = math.max(1, #list - 59), #list do
		local e = list[i]
		if type(e) == "table" then
			local who = string.format("…%s %s", tostring(e.mac):sub(-5), tostring(e.name or ""))
			local band = bands[e.ifn] or tostring(e.ifn)
			if e.ev == "in" then
				wifi[#wifi + 1] = string.format("%s %s 连上 %s", tostring(e.t), who, band)
			else
				local why = WHY_TEXT[e.why] and e.why or "unknown"
				count[why] = count[why] + 1
				wifi[#wifi + 1] = string.format("%s %s 断开 %s：%s", tostring(e.t), who, band, WHY_TEXT[e.why] or "日志里没写原因")
			end
		end
	end
	local head = string.format("时间是路由器自己的时间。断开共 %d 次：设备自己离开 %d，够不着 %d，路由器断开 %d，没动静被清掉 %d，没写原因 %d\n"
		.. "同一台苹果设备连不同名字的 WiFi 时，地址（…后面那几位）不一样，名字一样。\n",
		count.self + count.noack + count.kick + count.idle + count.unknown, count.self, count.noack, count.kick, count.idle, count.unknown)
	local wtxt = head .. (#wifi > 0 and table.concat(wifi, "\n") or "还没有记录（刚开机，或者这段时间没有设备进出）")
	local lines = {}
	for _, o in ipairs(type(st.outages) == "table" and st.outages or {}) do
		if type(o) == "table" and tonumber(o.from) then
			local to = tonumber(o.to)
			lines[#lines + 1] = string.format("%s 起海外不通，%s；当时家里宽带%s",
				os.date("!%m-%d %H:%M UTC", tonumber(o.from)),
				to and string.format("%s 恢复（约 %d 分钟）", os.date("!%H:%M UTC", to), math.max(1, math.floor((to - o.from) / 60 + 0.5)))
					or "到现在还没恢复",
				o.home == false and "也不通（多半是宽带的问题）" or "是通的（问题在海外线路）")
		end
	end
	local ltxt = "服务开通着的时候每分钟经整条线路试一次，只记不通的时段。\n"
		.. (#lines > 0 and table.concat(lines, "\n") or "这次开机以来没有记到海外不通")
	return wtxt, ltxt
end

function M.track_health(now)
	M.track_boot(now)
	M.track_proxy(now)
	M.traffic_sample(now)
	pcall(M.meter, now)
	pcall(M.net_events, now)
	local h = M.health_log(now)
	if now - h.saved_at >= 600 and #recent(M.read_json(M.CRASH_PENDING), now) > 0 then M.save_health_log(h, now) end
end

-- ===== 海外流量计量（1.4.26）=====
-- 以前“已用流量”只看面板的数：走闪盾固定出口的设备不经过面板的服务器，面板里一直是 0。
-- 现在路由器自己数：和各个节点服务器之间来回的字节（就是经 VPN 的流量），只数不拦。
-- 每分钟读一次计数器，把增量累加进 /tmp/fleet/vpn-bytes.json（重启清零）；同步时报“开机以来共多少 + 这次开机的记号”，
-- 服务器按记号算增量，重启、计数器重建都不会多算少算（最多少算重启前没报上去的那几分钟）。
M.METER_TABLE = "fleet-meter"
M.METER_FILE = "/tmp/fleet/vpn-bytes.json"

-- 代理配置里各节点服务器的 IPv4（域名的用国内 DNS 查一下），排好序
function M.meter_addrs()
	local ok, conf = pcall(json().parse, M.env.read(M.PROXY_FILE) or "")
	if not ok or type(conf) ~= "table" or type(conf.outbounds) ~= "table" then return {} end
	local seen, out = {}, {}
	local function add(ip)
		if M.is_ipv4(ip) and not seen[ip] and #out < 64 then seen[ip] = true; out[#out + 1] = ip end
	end
	for _, o in ipairs(conf.outbounds) do
		local s = type(o) == "table" and o.type == "vless" and o.server
		if type(s) == "string" then
			if M.is_ipv4(s) then add(s)
			elseif M.is_hostname(s) then
				local txt = M.env.exec("nslookup " .. shell_quote(s) .. " " .. M.LOCAL_DNS[1] .. " 2>/dev/null")
				local body = txt:match("Name:.*") or ""
				for ip in body:gmatch("Address[^:]*:%s*(%d+%.%d+%.%d+%.%d+)") do add(ip) end
			end
		end
	end
	table.sort(out)
	return out
end

local function meter_read(name)
	return tonumber(M.env.exec("nft list counter inet " .. M.METER_TABLE .. " " .. name .. " 2>/dev/null"):match("bytes (%d+)"))
end

-- 海外流量按大类分（1.4.29）：只分大类、只记总量，不记具体哪个网站，也不记是家里哪台设备。
-- 路由器每分钟看一眼 sing-box 里现在有哪些连接、各传了多少，按域名归到大类里累加；连接表只留“编号 → 已经算过多少”，放内存盘。
M.CATS = {
	{ "video", { "youtube.com", "googlevideo.com", "ytimg.com", "youtu.be", "netflix.com", "nflxvideo.net", "nflximg.net", "tiktok.com",
		"tiktokv.com", "tiktokcdn.com", "tiktokcdn-us.com", "ttwstatic.com", "twitch.tv", "ttvnw.net", "disneyplus.com", "bamgrid.com",
		"hulu.com", "primevideo.com", "aiv-cdn.net", "vimeo.com", "vimeocdn.com", "spotify.com", "scdn.co" } },
	{ "social", { "facebook.com", "fbcdn.net", "fb.com", "messenger.com", "instagram.com", "cdninstagram.com", "threads.net", "whatsapp.com",
		"whatsapp.net", "x.com", "twitter.com", "twimg.com", "t.co", "telegram.org", "t.me", "discord.com", "discordapp.com", "discord.gg",
		"discordapp.net", "reddit.com", "redd.it", "redditmedia.com", "redditstatic.com", "linkedin.com", "licdn.com", "snapchat.com",
		"pinterest.com", "pinimg.com", "line.me" } },
	{ "ai", { "openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com", "anthropic.com", "claude.ai", "claude.com",
		"gemini.google.com", "aistudio.google.com", "generativelanguage.googleapis.com", "perplexity.ai", "midjourney.com", "x.ai",
		"grok.com", "huggingface.co", "hf.co", "cursor.sh", "cursor.com", "poe.com", "copilot.microsoft.com" } },
	{ "shop", { "amazon.com", "media-amazon.com", "ssl-images-amazon.com", "ebay.com", "ebayimg.com", "shopify.com", "myshopify.com",
		"etsy.com", "etsystatic.com", "walmart.com", "walmartimages.com", "aliexpress.com", "alibaba.com", "temu.com", "shein.com",
		"paypal.com", "paypalobjects.com", "stripe.com" } },
	{ "google", { "google.com", "googleapis.com", "gstatic.com", "googleusercontent.com", "gmail.com", "ggpht.com", "google.com.hk",
		"googletagmanager.com", "google-analytics.com", "doubleclick.net", "gvt1.com", "gvt2.com" } },
	{ "work", { "apple.com", "icloud.com", "mzstatic.com", "cdn-apple.com", "microsoft.com", "live.com", "office.com", "office.net",
		"office365.com", "windows.net", "windows.com", "microsoftonline.com", "sharepoint.com", "github.com", "githubusercontent.com",
		"githubassets.com", "zoom.us", "slack.com", "slack-edge.com", "notion.so", "dropbox.com", "dropboxstatic.com", "cloudflare.com" } },
}
function M.cat_of(host)
	host = type(host) == "string" and host:lower() or ""
	if host == "" then return "other" end
	for _, c in ipairs(M.CATS) do
		for _, d in ipairs(c[2]) do
			if host == d or host:sub(-#d - 1) == "." .. d then return c[1] end
		end
	end
	return "other"
end

-- 看一眼 sing-box 的连接表，把这一分钟新传的量按大类加到 st.cats 里。接口没开、读不到就什么都不做
function M.meter_cats(st)
	local txt = M.env.exec("curl -s -m 3 http://" .. M.STATS_ADDR .. "/connections 2>/dev/null")
	if txt == "" then return end
	local ok, j = pcall(json().parse, txt)
	if not ok or type(j) ~= "table" or type(j.connections) ~= "table" then return end
	local prev = type(st.conns) == "table" and st.conns or {}
	local cats = type(st.cats) == "table" and st.cats or {}
	local cur, n = {}, 0
	for _, c in ipairs(j.connections) do
		local id = type(c) == "table" and type(c.id) == "string" and c.id or nil
		if id and n < 3000 then
			n = n + 1
			local total = (tonumber(c.upload) or 0) + (tonumber(c.download) or 0)
			local d = total - (tonumber(prev[id]) or 0)
			if d < 0 then d = total end
			cur[id] = total
			-- 走的哪条线：chains 里只有 direct 的是国内直连，不算进海外的大类
			local overseas = false
			if type(c.chains) == "table" then
				for _, tag in ipairs(c.chains) do
					if tag ~= "direct" and tag ~= "block" and tag ~= "dns-out" then overseas = true end
				end
			end
			if overseas and d > 0 then
				local cat = M.cat_of(type(c.metadata) == "table" and c.metadata.host or "")
				cats[cat] = (tonumber(cats[cat]) or 0) + d
			end
		end
	end
	st.conns, st.cats = cur, cats
end

-- 计数表的规则（nft 的写法：一条规则占一行，不能和右括号挤在同一行。1.4.26、1.4.27 就是挤在一行，
-- 表一直建不起来，数出来永远是 0）。测试里拿真的 nft 检查这段。
function M.meter_rules(addrs)
	return table.concat({
		"table inet " .. M.METER_TABLE,
		"delete table inet " .. M.METER_TABLE,
		"table inet " .. M.METER_TABLE .. " {",
		"\tset nodes {",
		"\t\ttype ipv4_addr",
		"\t\telements = { " .. table.concat(addrs, ", ") .. " }",
		"\t}",
		"\tcounter up {",
		"\t}",
		"\tcounter down {",
		"\t}",
		"\tchain out {",
		"\t\ttype filter hook output priority 0; policy accept;",
		"\t\tip daddr @nodes counter name up",
		"\t}",
		"\tchain in {",
		"\t\ttype filter hook input priority 0; policy accept;",
		"\t\tip saddr @nodes counter name down",
		"\t}",
		"}",
		"",
	}, "\n")
end

-- 每分钟：节点地址变了就重建计数表；读计数器，把增量累加起来
function M.meter(now)
	local st = M.read_json(M.METER_FILE)
	if type(st) ~= "table" then st = {} end
	local boot = now - (M.uptime() or 0)
	-- 记号差 2 分钟以上才算换了一次开机（时钟校准会让它漂一点）
	if not tonumber(st.boot) or math.abs(tonumber(st.boot) - boot) > 120 then
		st = { boot = boot, total = 0, up = 0, down = 0, addrs = "" }
	end
	-- 家里一共用了多少（国内加海外）：br-lan 上的总量，和海外那份一减就是国内的
	local lan = (M.traffic_counters() or {}).lan
	if lan then
		local last = tonumber(st.lan_last)
		if last and lan >= last then st.lan = (tonumber(st.lan) or 0) + lan - last end
		st.lan_last = lan
	end
	pcall(M.meter_cats, st)
	local addrs = M.meter_addrs()
	if #addrs == 0 then
		M.write_json(M.METER_FILE, st)
		return st
	end
	local key = table.concat(addrs, ",")
	local up, down = meter_read("up"), meter_read("down")
	if up and down and key == st.addrs then
		local d = 0
		if up >= (tonumber(st.up) or 0) then d = d + up - (tonumber(st.up) or 0) else d = d + up end
		if down >= (tonumber(st.down) or 0) then d = d + down - (tonumber(st.down) or 0) else d = d + down end
		st.total = (tonumber(st.total) or 0) + d
		st.up, st.down = up, down
	else
		-- 表不在（刚开机、防火墙重建过）或者节点地址变了：先把还读得到的数记上，再重建，计数从 0 开始
		if up and down and st.addrs ~= "" then
			if up >= (tonumber(st.up) or 0) then st.total = (tonumber(st.total) or 0) + up - (tonumber(st.up) or 0) end
			if down >= (tonumber(st.down) or 0) then st.total = (tonumber(st.total) or 0) + down - (tonumber(st.down) or 0) end
		end
		M.env.run("nft -f - >/dev/null 2>&1 <<'EOF'\n" .. M.meter_rules(addrs) .. "EOF")
		st.up, st.down, st.addrs = 0, 0, key
	end
	M.write_json(M.METER_FILE, st)
	return st
end

-- 同步时报的健康数据和升级后自检结果（拼在 /v1/config 的参数后面）
function M.health_query(build)
	local now = M.env.now()
	local q = ""
	local up = M.uptime()
	if up then q = q .. "&up=" .. up end
	local rb, sc = M.health_counts(now)
	q = q .. "&rb=" .. rb .. "&sc=" .. sc
	local mem = M.mem_mb()
	if mem then q = q .. "&mem=" .. mem end
	local kbps = M.traffic_kbps(M.read_json(M.TRAFFIC_FILE) or {}, now, 600)
	if kbps then q = q .. "&kbps=" .. kbps end
	-- 海外流量：这次开机以来经 VPN 共多少字节，和这次开机的记号
	local vm = M.read_json(M.METER_FILE)
	if type(vm) == "table" and tonumber(vm.total) and tonumber(vm.boot) and vm.addrs and vm.addrs ~= "" then
		q = q .. "&vb=" .. string.format("%.0f", tonumber(vm.total)) .. "," .. string.format("%.0f", tonumber(vm.boot))
		-- 家里一共用的量，和海外流量按大类分的量（都是这次开机以来的）
		if tonumber(vm.lan) then q = q .. "&lb=" .. string.format("%.0f", tonumber(vm.lan)) end
		if type(vm.cats) == "table" then
			local parts = {}
			for _, c in ipairs({ "video", "social", "ai", "shop", "google", "work", "other" }) do
				if tonumber(vm.cats[c]) and tonumber(vm.cats[c]) > 0 then parts[#parts + 1] = c .. ":" .. string.format("%.0f", tonumber(vm.cats[c])) end
			end
			if #parts > 0 then q = q .. "&vc=" .. table.concat(parts, ",") end
		end
	end
	-- 开机自检自愈（1.4.20）：有修过或者还不行的项才报（这次开机一直报）
	local bc = M.read_json(M.BOOT_CHECK_FILE)
	if bc and tonumber(bc.at) and (#(bc.fixed or {}) > 0 or #(bc.fail or {}) > 0) then
		local function codes(list)
			local out = {}
			for _, x in ipairs(list or {}) do
				if type(x) == "string" and x:match("^%l%l+$") and #out < 10 then out[#out + 1] = x end
			end
			return table.concat(out, ",")
		end
		q = q .. "&bc=" .. urlencode(codes(bc.fixed) .. ":" .. codes(bc.fail) .. ":" .. math.floor(tonumber(bc.at)))
	end
	-- 新系统的自检结果：报 24 小时
	local u = M.read_json(M.UPGRADE_FILE)
	if build ~= "" and u and u.build == build and type(u.chk) == "string" and u.chk:match("^[a-z,]+$")
		and now - (tonumber(u.chk_at) or 0) < 86400 then
		q = q .. "&chk=" .. urlencode(build .. ":" .. u.chk)
	end
	return q
end

-- ------------------------------------------------------------ 升级后自检（1.4.3）
-- ------------------------------------------------------------ 宽带、断网记录、家里设备（上报用）
local function iface_ok(name)
	return type(name) == "string" and name:match("^[%w%._%-]+$") ~= nil
end

local function private_ip(ip)
	local a, b = tostring(ip or ""):match("^(%d+)%.(%d+)%.%d+%.%d+$")
	a, b = tonumber(a), tonumber(b)
	if not a then return false end
	return a == 10 or (a == 172 and b >= 16 and b <= 31) or (a == 192 and b == 168) or (a == 100 and b >= 64 and b <= 127)
end

-- 宽带口：上网方式、网线有没有插、协商到多少兆、是不是接在别的路由器后面（拿到的是内网地址）
function M.wan_info(c)
	local w = {}
	local proto = c:get("network", "wan", "proto")
	if type(proto) == "string" and proto:match("^%l+$") then w.proto = proto end
	local dev = c:get("network", "wan", "device") or c:get("network", "wan", "ifname")
	if iface_ok(dev) then
		local carrier = trim(M.env.read("/sys/class/net/" .. dev .. "/carrier"))
		if carrier == "1" or carrier == "0" then w.carrier = carrier == "1" end
		local speed = tonumber(trim(M.env.read("/sys/class/net/" .. dev .. "/speed")))
		if speed and speed > 0 then w.speed = speed end
	end
	local ok, st = pcall(json().parse, M.env.exec("ubus call network.interface.wan status 2>/dev/null"))
	if ok and type(st) == "table" and type(st["ipv4-address"]) == "table" and type(st["ipv4-address"][1]) == "table" then
		w.nat = private_ip(st["ipv4-address"][1].address)
	end
	return w
end

-- 宽带通不通。返回 (通不通, 不通的原因, 国内延迟毫秒)。原因：cable 网线没插或光猫没信号，auth 拨号账号密码不对或欠费，
-- pppoe 拨号没成功，dhcp 没拿到地址，noroute 没有出口，nonet 有地址但出不去
function M.net_check(c)
	local w = M.wan_info(c)
	if w.carrier == false then return false, "cable" end
	if not M.wan_up() then
		if w.proto == "pppoe" then
			local log = M.env.exec("logread -e pppd 2>/dev/null | tail -n 30")
			return false, log:find("uthentication failed", 1, true) and "auth" or "pppoe"
		end
		return false, w.proto == "dhcp" and "dhcp" or "noroute"
	end
	local out = M.env.exec("for h in " .. table.concat(M.LOCAL_DNS, " ")
		.. "; do ping -c 2 -W 2 $h 2>/dev/null | grep 'min/avg/max' && break; done")
	local avg = tonumber(out:match("=%s*[%d%.]+/([%d%.]+)/"))
	if not avg then return false, "nonet" end
	return true, nil, math.floor(avg + 0.5)
end

-- 每分钟：断网开始时记在内存盘里；恢复时断了 2 分钟以上的写进闪存（时间、多久、原因）
function M.track_outage(ok, why, now)
	local cur = M.read_json(M.OUTAGE_NOW)
	local up = M.uptime() or 0
	if not ok then
		if not cur then
			M.write_json(M.OUTAGE_NOW, { up = up, why = why or "" })
		elseif why and why ~= cur.why then
			cur.why = why -- 原因以最后查到的为准（刚断时可能还看不出来）
			M.write_json(M.OUTAGE_NOW, cur)
		end
		return nil
	end
	if not cur then return nil end
	M.env.remove(M.OUTAGE_NOW)
	local secs = up - (tonumber(cur.up) or up)
	if secs < M.OUTAGE_MIN_SECS then return nil end
	local list = {}
	for _, e in ipairs(M.read_json(M.OUTAGE_LOG) or {}) do
		if type(e) == "table" and now - (tonumber(e.at) or 0) < M.HEALTH_DAYS * 86400 then list[#list + 1] = e end
	end
	-- 开始时间按“现在减去断了多久”算：断网时路由器的时钟可能还没对上
	local entry = { at = now - secs, secs = secs, why = type(cur.why) == "string" and cur.why:match("^%l*$") or "" }
	list[#list + 1] = entry
	while #list > M.OUTAGE_KEEP do table.remove(list, 1) end
	M.write_json(M.OUTAGE_LOG, list)
	M.env.log("宽带恢复了：断了 " .. math.floor(secs / 60) .. " 分钟" .. (entry.why ~= "" and ("（" .. entry.why .. "）") or ""))
	return entry
end

-- 最近 7 天的断网：次数:总分钟:最近一次的开始时间:它断了几分钟:原因；没有返回 nil
function M.outage_report(now)
	local n, total, last = 0, 0, nil
	for _, e in ipairs(M.read_json(M.OUTAGE_LOG) or {}) do
		local at, secs = tonumber(type(e) == "table" and e.at), tonumber(type(e) == "table" and e.secs)
		if at and secs and now - at < M.HEALTH_DAYS * 86400 then
			n, total = n + 1, total + secs
			if not last or at > last.at then last = { at = at, secs = secs, why = e.why } end
		end
	end
	if not last then return nil end
	local why = type(last.why) == "string" and last.why:match("^%l+$") or "x"
	return string.format("%d:%d:%d:%d:%s", n, math.floor(total / 60), last.at, math.floor(last.secs / 60), why)
end

-- 无线：几组在广播 / 几组开着
function M.wifi_radios()
	local ok, w = pcall(json().parse, M.env.exec("ubus call network.wireless status 2>/dev/null"))
	if not ok or type(w) ~= "table" then return nil end
	local up, enabled = 0, 0
	for _, r in pairs(w) do
		if type(r) == "table" and r.disabled ~= true then
			enabled = enabled + 1
			if r.up == true then up = up + 1 end
		end
	end
	return up, enabled
end

-- 家里有几台设备在线（只数个数）：局域网里有应答的地址数、连着无线的台数
function M.client_counts()
	local lan = 0
	for line in (M.env.read("/proc/net/arp") or ""):gmatch("[^\n]+") do
		local flags, dev = line:match("^%S+%s+%S+%s+(%S+)%s+%S+%s+%S+%s+(%S+)")
		if dev == "br-lan" and flags ~= "0x0" then lan = lan + 1 end
	end
	local wifi = tonumber(M.env.exec("for i in $(iwinfo 2>/dev/null | awk '/ESSID/ {print $1}'); do iwinfo \"$i\" assoclist; done "
		.. "2>/dev/null | grep -c dBm"):match("%d+"))
	return lan, wifi
end

-- 这些也顺带报上去：路由器的时钟、宽带口、设备数、无线、闪存剩余和寿命、断网记录、线路延迟
function M.extra_query(c, now)
	local q = "&now=" .. now
	local w = M.wan_info(c)
	if w.proto then
		q = q .. "&wan=" .. w.proto .. "," .. (w.speed or "") .. "," .. (w.nat == nil and "" or (w.nat and 1 or 0))
	end
	local lan, wifi = M.client_counts()
	q = q .. "&cl=" .. lan .. "," .. (wifi or "")
	local up, enabled = M.wifi_radios()
	if up then q = q .. "&wf=" .. up .. "," .. enabled end
	local free = tonumber(M.env.exec("df -k /overlay 2>/dev/null | awk 'NR==2 {print $4}'"):match("%d+"))
	if free then q = q .. "&ov=" .. math.floor(free / 1024) end
	-- eMMC 寿命：两个数（0x01 到 0x0b，每 1 代表用掉 10%），报大的那个
	local a, b = (M.env.read("/sys/block/mmcblk0/device/life_time") or ""):match("0x(%x+)%s+0x(%x+)")
	if a then q = q .. "&em=" .. math.max(tonumber(a, 16), tonumber(b, 16)) end
	-- eMMC 备用块（1.4.20）：0x01 正常，0x02 用掉八成（预警），0x03 快没了
	local eol = tonumber((M.env.read("/sys/block/mmcblk0/device/pre_eol_info") or ""):match("0x(%x+)") or "", 16)
	if eol and eol >= 1 and eol <= 3 then q = q .. "&eol=" .. eol end
	local out = M.outage_report(now)
	if out then q = q .. "&out=" .. out end
	local net = M.read_json(M.NET_FILE)
	if net and tonumber(net.ms) and now - (tonumber(net.at) or 0) < 300 then q = q .. "&dl=" .. math.floor(net.ms) end
	local quality = M.read_json(M.QUALITY_FILE)
	if quality and tonumber(quality.ms) and now - (tonumber(quality.at) or 0) < 1800 then
		q = q .. "&lat=" .. math.floor(quality.ms)
		-- 1.4.23：往返一次的延迟单独报（lat 是新开一个网页共多久，四五个来回，不是“延迟”）
		if tonumber(quality.rt) then q = q .. "&rt=" .. math.floor(quality.rt) end
	end
	-- 刷机或恢复出厂后第一次上线
	local u = M.read_json(M.UPGRADE_FILE)
	if u and u.fresh == true and not u.fresh_reported then q = q .. "&fb=1" end
	return q
end

local function running(name)
	return M.env.exec("pidof " .. name .. " >/dev/null 2>&1 && echo ok"):match("ok") ~= nil
end

-- 现在的状态（升级前记一份，新系统开机后对照）
function M.snapshot(state)
	local s = { wan = M.wan_up() == true, chain = type(state) == "table" and state.chain or nil }
	local up, enabled = M.wifi_radios()
	if up then s.wifi, s.wifi_enabled = up, enabled end
	s.lan = running("dnsmasq")
	s.proxy = M.env.exec("pidof sing-box >/dev/null 2>&1 && nft list table inet sing-box >/dev/null 2>&1 && echo ok")
		:match("ok") ~= nil
	-- 屏幕驱动的程序叫 athena-led（中间是横线；配置和服务名才是 athena_led）。1.4.20、1.4.21 查成了下划线的名字，
	-- 永远查不到，每台开机自检都报“屏幕不行”，还白白重启一次屏幕服务。老驱动万一叫下划线的也认
	s.screen = running("athena-led") or running("athena_led")
	s.setup = running("uhttpd")
	-- 网页终端：固件里没带就不记（nil），带了记在不在运行
	if M.env.exec("[ -x /usr/bin/ttyd ] && echo ok"):match("ok") then s.tty = running("ttyd") end
	return s
end

function M.dns_ok()
	return M.env.exec("nslookup www.baidu.com 127.0.0.1 2>/dev/null"):match("Name:") ~= nil
end

-- 自检：返回没过的项（代码列表）
function M.self_check(before, ctx)
	before = type(before) == "table" and before or {}
	local state = ctx.state or {}
	local now = M.snapshot(state)
	local fails = {}
	local function fail(code) fails[#fails + 1] = code end
	-- 升级前开着几个无线，现在也要开着几个（没有升级前的记录：配置里启用的都要开着）
	local want = tonumber(before.wifi) or now.wifi_enabled
	if want and now.wifi and now.wifi < want then fail("wifi") end
	if before.wan ~= false and not now.wan then fail("wan") end
	if not now.lan then fail("lan") end
	if M.env.read(M.PROXY_FILE) and not now.proxy then fail("proxy") end
	if not ctx.ts_up then fail("ts") end
	local screen_on = M.env.cursor():get("athena_led", "general", "enabled") == "1"
	if (before.screen == true or (before.screen == nil and screen_on)) and not now.screen then fail("screen") end
	if before.setup ~= false and not now.setup then fail("setup") end
	-- 网页终端：升级前不是坏的，现在就要在运行（2026-11 软件源的 ttyd 一启动就退出，远程进不去）
	if before.tty ~= false and now.tty == false then fail("tty") end
	-- 海外链路：升级前是通的（没有记录：开通了、上一轮查着是通的），经 VPN 查一次出口
	local chain = before.chain == "ok" or (before.chain == nil and state.status == "active" and state.chain == "ok")
	if chain and now.wan and not M.probe() then fail("chain") end
	if now.wan and not M.dns_ok() then fail("dns") end
	return fails
end

-- 刚升级上来（随升级保留的 upgrade.json 里的编译号和现在的不一样）：开机 4 分钟后自检，
-- 连续 5 分钟不过才算不过。返回刚得出的结果（"ok" 或 "wifi,chain"），没得出返回 nil
function M.post_upgrade_check(ctx)
	local build = M.build_id()
	if build == "" then return nil end
	local u = M.read_json(M.UPGRADE_FILE)
	if not u or u.build == build then return nil end
	if (M.uptime() or 0) < M.CHECK_AFTER then return nil end
	local fails = M.self_check(u.before, ctx)
	if #fails > 0 then
		local tries = (tonumber(trim(M.env.read(M.CHECK_TRIES_FILE))) or 0) + 1
		if tries < M.CHECK_TRIES then
			M.env.write(M.CHECK_TRIES_FILE, tostring(tries))
			return nil
		end
	end
	M.env.remove(M.CHECK_TRIES_FILE)
	local result = #fails == 0 and "ok" or table.concat(fails, ",")
	M.write_json(M.UPGRADE_FILE, { build = build, prev = type(u.build) == "string" and u.build or nil,
		chk = result, chk_at = M.env.now() })
	M.env.log(result == "ok" and ("升级后自检通过（" .. build .. "）")
		or ("升级后自检没过：" .. result .. "（" .. build .. "）"))
	return result
end

-- ------------------------------------------------------------ 开机自检自愈（1.4.20）
-- 每次开机 4 分钟后查一遍各项（和升级后自检同一套）。自己能修的，重启一次对应的服务再查：
-- WiFi、家里网络和 DNS（dnsmasq）、代理和海外链路（重启代理）、管理通道、屏幕、上网设置页、网页终端。
-- 宽带是外面的问题，修不了也不报（断网另有记录）；宽带还没通就等通了再查（最多等半小时）。
-- 每次开机只做一次，不重启路由器（免得反复重启）。
-- 刚升级上来的：等升级后自检出了结果再做（不然升级带来的毛病被悄悄修掉，服务器看不到）。
-- 返回有没有要报给服务器的（修过、或者还不行）
local HEAL = {
	wifi = function() M.env.run("( wifi up ) >/dev/null 2>&1") end,
	lan = function() M.env.restart_dnsmasq() end,
	dns = function() M.env.restart_dnsmasq() end,
	ts = function() M.env.restart_tailscale() end,
	screen = function() M.env.restart_screen() end,
	setup = function() M.env.run("/etc/init.d/uhttpd restart >/dev/null 2>&1") end,
	tty = function() M.env.run("/etc/init.d/ttyd restart >/dev/null 2>&1") end,
	proxy = function() restart_proxy() end,
	chain = function() restart_proxy() end,
}
local HEAL_SAME = { lan = "dnsmasq", dns = "dnsmasq", proxy = "proxy", chain = "proxy" }

function M.boot_heal(ctx)
	local up = M.uptime() or 0
	if up < M.CHECK_AFTER then return false end
	local bid = trim(M.env.read("/proc/sys/kernel/random/boot_id"))
	local done = M.read_json(M.BOOT_CHECK_FILE)
	if done and done.boot_id == bid then return false end
	local build = M.build_id()
	local u = M.read_json(M.UPGRADE_FILE)
	if build ~= "" and u and u.build ~= build then return false end -- 升级后自检还没出结果
	if M.wan_up() == false and up < 1800 then return false end -- 宽带还没通
	local function check()
		local out = {}
		for _, code in ipairs(M.self_check(nil, ctx)) do
			if code ~= "wan" then out[#out + 1] = code end
		end
		return out
	end
	local fails = check()
	local fixed, fail = array(), array()
	if #fails > 0 then
		local did = {}
		for _, code in ipairs(fails) do
			local key = HEAL_SAME[code] or code
			if HEAL[code] and not did[key] then
				did[key] = true
				M.env.log("开机自检：" .. code .. " 不正常，重启对应的服务")
				pcall(HEAL[code])
			end
		end
		M.env.sleep(M.HEAL_WAIT)
		local still = {}
		for _, code in ipairs(check()) do still[code] = true end
		for _, code in ipairs(fails) do
			if still[code] then fail[#fail + 1] = code else fixed[#fixed + 1] = code end
		end
		M.env.log("开机自检：" .. (#fixed > 0 and ("修好了 " .. table.concat(fixed, ",")) or "")
			.. (#fixed > 0 and #fail > 0 and "；" or "") .. (#fail > 0 and ("还不行 " .. table.concat(fail, ",")) or ""))
	end
	M.write_json(M.BOOT_CHECK_FILE, { boot_id = bid, at = M.env.now() - up, fixed = fixed, fail = fail })
	return #fixed > 0 or #fail > 0
end

-- ------------------------------------------------------------ 远程操作（1.4.3）
-- 只做三种：重启、重启代理、诊断。同一个编号只做一次（回执没送到时服务器会再给）。返回做成没有
function M.do_action(a, base)
	local done = M.read_json(M.ACTION_FILE)
	if done and tonumber(done.id) == a.id then return nil end
	M.env.log("管理页让我" .. M.ACTIONS[a.act] .. "（编号 " .. a.id .. "）")
	local rec = { id = a.id, act = a.act, ok = true, at = M.env.now() }
	if a.act == "reboot" then
		rec.boot_id = trim(M.env.read("/proc/sys/kernel/random/boot_id"))
		M.write_json(M.ACTION_FILE, rec) -- 开机后在 ping 里报回执
		M.env.write(M.PLANNED_REBOOT, tostring(M.env.now()))
		M.env.reboot()
		return true
	elseif a.act == "restart_proxy" then
		restart_proxy()
		M.env.sleep(5)
		rec.ok = running("sing-box")
	elseif a.act == "diagnose" then
		M.env.write(M.DIAG_FILE, M.diagnose())
		local out = M.env.exec("curl -s -m 30 -H 'Content-Type: text/plain' --data-binary @" .. M.DIAG_FILE .. " "
			.. shell_quote(base .. "/v1/diag?id=" .. a.id) .. " 2>/dev/null")
		M.env.remove(M.DIAG_FILE)
		rec.ok = out:match('"ok"%s*:%s*true') ~= nil
		if not rec.ok then M.env.log("诊断结果没传上去") end
	end
	M.write_json(M.ACTION_FILE, rec)
	return rec.ok
end

-- 去掉可能带密码、密钥、节点 UUID 的内容
function M.redact(text)
	text = text:gsub("%x%x%x%x%x%x%x%x%-%x%x%x%x%-%x%x%x%x%-%x%x%x%x%-%x%x%x%x%x%x%x%x%x%x%x%x", "[uuid]")
	text = text:gsub("tskey%-[%w%-]+", "[key]")
	local out = {}
	for line in (text .. "\n"):gmatch("([^\n]*)\n") do
		local l = line:lower()
		local secret = false
		for _, w in ipairs({ "password", "passwd", "psk", "secret", "token", "private", "authkey", "key=" }) do
			if l:find(w, 1, true) then secret = true end
		end
		out[#out + 1] = secret and "[这一行可能有密码，已去掉]" or line
	end
	return table.concat(out, "\n")
end

local function tail(text, n)
	local lines = {}
	for line in tostring(text or ""):gmatch("[^\n]+") do lines[#lines + 1] = line end
	return table.concat(lines, "\n", math.max(1, #lines - n + 1))
end

-- 一键诊断：宽带、家里网络、DNS、国内外连通、管理通道、代理、最近日志（纯文本，最多 30 KB）
function M.diagnose()
	local now = M.env.now()
	local out = {}
	local function add(title, text)
		text = trim(text)
		out[#out + 1] = "== " .. title .. " =="
		out[#out + 1] = text ~= "" and text or "（没有）"
		out[#out + 1] = ""
	end
	local function sh(cmd, n) return tail(M.env.exec(cmd .. " 2>&1"), n or 20) end
	local state = M.read_json(M.STATE_FILE) or {}
	local rb, sc = M.health_counts(now)
	local total = tonumber((M.env.read("/proc/meminfo") or ""):match("MemTotal:%s*(%d+)"))
	add("基本", string.format("时间 %s\n开机 %s 秒；负载 %s\n固件 %s（编译号 %s），脚本 %s，型号 %s\n"
		.. "可用内存 %s MB / 共 %s MB；CPU %s℃\n%s",
		os.date("!%Y-%m-%d %H:%M:%S UTC", now), tostring(M.uptime() or "?"), trim(M.env.read("/proc/loadavg")),
		M.firmware_version(), M.build_id(), M.VERSION, M.board_name(), tostring(M.mem_mb() or "?"),
		total and tostring(math.floor(total / 1024)) or "?", tostring(M.cpu_temp() or "?"), sh("df -h /overlay /tmp", 4)))
	local kbps = M.traffic_kbps(M.read_json(M.TRAFFIC_FILE) or {}, now, 600)
	-- 出事的时间也写出来：好对上是不是刷机、断电、改设置那会儿
	local function times(list)
		local t = {}
		for _, v in ipairs(list) do t[#t + 1] = os.date("!%m-%d %H:%M", v) end
		return #t > 0 and ("（" .. table.concat(t, "、") .. " UTC）") or ""
	end
	local hl = M.health_log(now)
	local rbt, sct = {}, {}
	for _, b in ipairs(hl.boots) do
		if type(b) == "table" and not b.p and tonumber(b.t) then rbt[#rbt + 1] = tonumber(b.t) end
	end
	for _, v in ipairs(hl.crashes) do if tonumber(v) then sct[#sct + 1] = tonumber(v) end end
	for _, v in ipairs(M.read_json(M.CRASH_PENDING) or {}) do
		if tonumber(v) and now - tonumber(v) < 7 * 86400 then sct[#sct + 1] = tonumber(v) end
	end
	add("健康（7 天）", string.format("意外重启 %d 次%s，代理崩溃 %d 次%s；最近 10 分钟家里流量 %s",
		rb, times(rbt), sc, times(sct), kbps and (kbps .. " kbit/s") or "不知道"))
	local wan = M.wan_iface()
	local wtxt = "默认路由走 " .. (wan or "（没有：宽带断了）")
	local ok, ws = pcall(json().parse, M.env.exec("ubus call network.interface.wan status 2>/dev/null"))
	if ok and type(ws) == "table" then
		local addr = type(ws["ipv4-address"]) == "table" and type(ws["ipv4-address"][1]) == "table"
			and ws["ipv4-address"][1].address or "-"
		wtxt = wtxt .. string.format("\n方式 %s，%s，已连 %s 秒，地址 %s，DNS %s", tostring(ws.proto),
			ws.up and "已连上" or "没连上", tostring(ws.uptime or 0), tostring(addr),
			type(ws["dns-server"]) == "table" and table.concat(ws["dns-server"], " ") or "-")
	end
	add("宽带", wtxt)
	local ltxt = string.format("dnsmasq %s，上网设置页 %s；DHCP 分出去 %s 个地址",
		running("dnsmasq") and "在运行" or "没运行", running("uhttpd") and "在运行" or "没运行",
		trim(M.env.exec("wc -l < /tmp/dhcp.leases 2>/dev/null")) ~= "" and trim(M.env.exec("wc -l < /tmp/dhcp.leases 2>/dev/null")) or "?")
	local wok, w = pcall(json().parse, M.env.exec("ubus call network.wireless status 2>/dev/null"))
	if wok and type(w) == "table" then
		local names = {}
		for name in pairs(w) do names[#names + 1] = name end
		table.sort(names)
		for _, name in ipairs(names) do
			local r = w[name]
			if type(r) == "table" then
				local line = string.format("%s：%s", name, r.disabled and "关了" or (r.up and "开着" or "没起来"))
				for _, i in ipairs(type(r.interfaces) == "table" and r.interfaces or {}) do
					if type(i) == "table" and type(i.ifname) == "string" and i.ifname:match("^[%w%._%-]+$") then
						line = line .. string.format("，%s 连着 %s 台", i.ifname,
							trim(M.env.exec("iw dev " .. i.ifname .. " station dump 2>/dev/null | grep -c '^Station'")))
					end
				end
				ltxt = ltxt .. "\n" .. line
			end
		end
	end
	add("家里网络", ltxt)
	local pc = M.read_json(M.PORTAL_CLIENTS) or {}
	local ptxt = {}
	for mac, e in pairs(pc) do
		if type(e) == "table" then
			ptxt[#ptxt + 1] = string.format("…%s %s：上次弹 %s%s", tostring(mac):sub(-5), tostring(e.name or ""),
				os.date("!%m-%d %H:%M UTC", tonumber(e.ts) or 0), e.opted_out and "，选了不再提示" or "")
		end
	end
	table.sort(ptxt)
	add("联网检测弹窗（每台设备一天一次）", string.format("拦截规则 %s，探测地址 %s 个\n",
		M.env.exec("nft list table inet " .. M.PROBE_NFT_TABLE .. " >/dev/null 2>&1 && echo ok"):match("ok") and "在" or "没了",
		trim(M.env.exec("nft list set inet " .. M.PROBE_NFT_TABLE .. " hosts 2>/dev/null | grep -o '[0-9]*\\.[0-9]*\\.[0-9]*\\.[0-9]*' | wc -l")))
		.. table.concat(ptxt, "\n"))
	do -- 断线记录（1.4.31）：谁什么时候连上、断开、为什么断；海外线路什么时候不通过
		local bands = {}
		if wok and type(w) == "table" then
			for _, r in pairs(w) do
				local band = type(r) == "table" and type(r.config) == "table" and r.config.band
				local label = ({ ["2g"] = "2.4G", ["5g"] = "5G", ["6g"] = "6G" })[band]
				for _, i in ipairs(type(r) == "table" and type(r.interfaces) == "table" and r.interfaces or {}) do
					if label and type(i) == "table" and type(i.ifname) == "string" then
						local ssid = type(i.config) == "table" and type(i.config.ssid) == "string" and i.config.ssid or nil
						bands[i.ifname] = ssid and (label .. "（" .. ssid .. "）") or label
					end
				end
			end
		end
		local wtxt, ltxt = M.net_events_text(bands)
		add("最近谁连上、谁断开", wtxt)
		add("海外线路中断记录", ltxt)
	end
	do -- WiFi：每个无线是哪个频段、硬件能用的频率、配置的信道、开没开，上面挂的 WiFi 名字（不显示密码）
		local c = M.env.cursor()
		local wtxt = {}
		local ok, w = pcall(json().parse, M.env.exec("ubus call network.wireless status 2>/dev/null"))
		w = (ok and type(w) == "table") and w or {}
		local list = ap_ifaces(c)
		local low = low_five(c, list)
		c:foreach("wireless", "wifi-device", function(d)
			local dev = d[".name"]
			local hw = five_hw(dev)
			local st = type(w[dev]) == "table" and w[dev] or {}
			local names = {}
			for _, s in ipairs(list) do
				if s.device == dev then names[#names + 1] = tostring(s.ssid) .. (s.disabled == "1" and "（关）" or "") end
			end
			wtxt[#wtxt + 1] = string.format("%s：%s，信道 %s，硬件 %s，%s%s；%s", dev, tostring(d.band or d.hwmode or "?"),
				tostring(d.channel or "?"), hw and (hw[1] .. "-" .. hw[2] .. "MHz") or "看不到",
				st.up == true and "在广播" or "没在广播", d.disabled == "1" and "（关）" or "",
				#names > 0 and table.concat(names, "、") or "没有 WiFi")
		end)
		add("WiFi", string.format("记录 %s，前缀 %s，统一 %s，5.2G 是 %s\n",
			tostring(c:get("fleet", "main", "wifi")), tostring(c:get("fleet", "main", "wifi_prefix")),
			tostring(c:get("fleet", "main", "wifi_rebrand")), tostring(low or "（没有）")) .. table.concat(wtxt, "\n"))
	end
	add("DNS", sh("nslookup www.baidu.com 127.0.0.1", 6) .. "\n" .. sh("nslookup www.google.com 127.0.0.1", 6))
	add("国内", sh("ping -c 3 -W 2 223.5.5.5", 3) .. "\n百度（家里宽带直连，新开一个网页）："
		.. sh("curl -s -o /dev/null -m 10 -w '%{http_code} %{time_total}s' https://www.baidu.com", 1))
	local ts = M.env.exec("tailscale status --json 2>/dev/null")
	local tok, t = pcall(json().parse, ts)
	local ttxt = "Tailscale " .. M.tailscale_version()
	if tok and type(t) == "table" then
		ttxt = ttxt .. string.format("：%s，%s", tostring(t.BackendState),
			type(t.Self) == "table" and (t.Self.Online == false and "离线" or "在线") or "-")
		for _, peer in pairs(t.Peer or {}) do
			for _, tag in ipairs(type(peer) == "table" and peer.Tags or {}) do
				if tag == M.FLEET_TAG then
					ttxt = ttxt .. string.format("\n管理服务器：%s，%s", peer.Online and "在线" or "离线",
						(type(peer.CurAddr) == "string" and peer.CurAddr ~= "") and ("直连 " .. peer.CurAddr)
						or ("经中转 " .. tostring(peer.Relay or "?")))
				end
			end
		end
	end
	add("管理通道", ttxt)
	-- 海外延迟：和每次同步报给管理页的是同一种测法（M.probe），所以两边的数对得上。
	-- 往返一次 = 平常说的延迟；新开网页 = 从拨号到拿回一个小网页（连接、两次握手、一问一答，四五个来回）
	local function ms_text(v) return v and (v .. " ms") or "没测出来" end
	local pip, popen, prt = M.probe()
	local lat_txt = pip
		and string.format("海外延迟（经整条线路，和管理页同一种测法）：往返一次 %s；新开一个海外网页共 %s", ms_text(prt), ms_text(popen))
		or "海外延迟：测不了（经 VPN 连不出去）"
	-- 再经 VPN 开一次谷歌的检测地址（1.4.23 起本机的检测口一律走 VPN；以前这一项其实走的国内直连，数字偏小）
	local g = M.env.exec("curl -s -o /dev/null -m 15 -x socks5h://127.0.0.1:" .. M.PROBE_PORT
		.. " -w '%{http_code} " .. M.CURL_TIMES .. "' https://www.gstatic.com/generate_204 2>/dev/null")
	local gcode, gtotal, gpre, gstart = g:match("^%s*(%d%d%d) ([%d%.]+) ([%d%.]+) ([%d%.]+)")
	local gtxt = "没连上"
	if gcode and gcode ~= "000" then
		local gopen, grt = M.curl_times(gtotal, gpre, gstart)
		gtxt = string.format("%s，往返一次 %s；共 %s", gcode, ms_text(grt), ms_text(gopen))
	end
	add("代理", string.format("状态 %s，链路 %s；sing-box %s，防火墙规则 %s\n经 VPN 的出口：%s\n%s\n经 VPN 开谷歌（gstatic）：%s",
		tostring(state.status or "-"), tostring(state.chain or "-"), running("sing-box") and "在运行" or "没运行",
		M.env.exec("nft list table inet sing-box >/dev/null 2>&1 && echo ok"):match("ok") and "在" or "没了",
		pip or "查不到", lat_txt, gtxt))
	local vm = M.read_json(M.METER_FILE)
	add("海外流量计量", (type(vm) == "table" and vm.addrs and vm.addrs ~= "")
		and string.format("这次开机以来经 VPN 共 %.1f MB；在数的节点地址 %s；计数表 %s", (tonumber(vm.total) or 0) / 1048576,
			tostring(vm.addrs), M.env.exec("nft list table inet " .. M.METER_TABLE .. " >/dev/null 2>&1 && echo ok"):match("ok") and "在" or "没了")
		or "还没开始数（没有代理配置，或者刚开机）")
	do
		local parts = {}
		if type(vm) == "table" and type(vm.cats) == "table" then
			for _, c in ipairs({ "video", "social", "ai", "shop", "google", "work", "other" }) do
				if tonumber(vm.cats[c]) then parts[#parts + 1] = string.format("%s %.1f MB", c, tonumber(vm.cats[c]) / 1048576) end
			end
		end
		add("流量去向", string.format("统计接口：%s；这次开机以来家里一共 %.1f MB；海外按大类：%s",
			M.stats_ok() and "这个 sing-box 带" or "这个 sing-box 没带（只能分国内海外，分不了大类）",
			(type(vm) == "table" and tonumber(vm.lan) or 0) / 1048576, #parts > 0 and table.concat(parts, "，") or "还没有"))
	end
	add("最近日志：fleet-agent", sh("logread -e fleet-agent | grep -v 'crond\\['", 40))
	add("最近日志：sing-box", sh("logread -e sing-box", 40))
	add("内核", sh("dmesg", 20))
	return M.redact(table.concat(out, "\n")):sub(1, 30000)
end

-- 每台路由器用自己的内网地址做随机种子，200 台同时被 cron 叫醒也会错开请求
local function seed_from(text)
	local n = os.time()
	for i = 1, #text do n = (n * 31 + text:byte(i)) % 2147483647 end
	return n
end

function M.run(opts)
	opts = opts or {}
	local c = M.env.cursor()
	local conf = read_conf(c)
	if conf.enabled ~= "1" then return 0 end

	local ok, ts = pcall(json().parse, M.env.exec("tailscale status --json 2>/dev/null"))
	if ok and type(ts) == "table" and ts.BackendState == "NeedsLogin" then
		-- 一小时最多试一次，免得服务器那边出问题时一直重试
		local last = tonumber(trim(M.env.read(M.RELOGIN_STAMP))) or 0
		if M.env.now() - last >= 3600 then
			M.env.write(M.RELOGIN_STAMP, tostring(M.env.now()))
			M.env.log("Tailscale 需要重新登录，用固件里的登录密钥重新登录")
			M.env.relogin()
			save_error("ts_relogin")
		end
		return 0
	end
	if not ok or type(ts) ~= "table" or ts.BackendState ~= "Running" then
		M.env.log("Tailscale 没登录或没在运行，跳过这一轮")
		return 0
	end
	if not opts.now then
		local self_ips = (type(ts.Self) == "table" and ts.Self.TailscaleIPs) or {}
		math.randomseed(seed_from(tostring(self_ips[1] or "")))
		M.env.sleep(math.random(0, 240))
	end
	local base = M.server_base(conf, ts)
	if not base then
		M.env.log("没找到下发服务器（带 " .. M.FLEET_TAG .. " 标签的设备），跳过这一轮")
		return 0
	end

	local build, board = M.build_id(), M.board_name()
	local ota_res = trim(M.env.read(M.OTA_RESULT)) -- 后台升级没成的原因
	local err = M.check_last_upgrade(build) or (ota_res ~= "" and ota_res) or M.last_error()
	local state = M.read_json(M.STATE_FILE) or {}
	local ver = (type(state.version) == "string" and state.version:match("^%x*$")) and state.version or ""
	local url = string.format("%s/v1/config?ver=%s&fw=%s&build=%s&agent=%s&board=%s&ts=%s&pw=%s&err=%s",
		base, ver, urlencode(M.firmware_version()), urlencode(build), urlencode(M.VERSION), urlencode(board),
		urlencode(M.tailscale_version()), urlencode(M.proxy_version()), urlencode(err))
	-- 代理状态和上一轮查到的出口 IP；WiFi 名字和密码（管理页显示；下发服务不记访问日志里的参数）
	url = url .. "&px=" .. urlencode(type(state.chain) == "string" and state.chain or "")
	if type(state.egress) == "string" and M.is_ipv4(state.egress) then url = url .. "&eg=" .. state.egress end
	local ssid, key = M.wifi_info(c)
	if ssid then url = url .. "&ws=" .. urlencode(ssid) end
	if key then url = url .. "&wk=" .. urlencode(key) end
	-- 家里时区设错的设备（上网设置页检测到的），管理页提醒；改好了提醒自动取消
	url = url .. "&tzm=" .. urlencode(M.tz_mismatch_report(state))
	-- 顺带上报 CPU 温度和是否超温（下发服务据此在管理页和面板用户备注里显示告警）
	local health = M.health_check(M.temp_threshold(conf), M.env.now())
	if health.temp then
		url = url .. string.format("&temp=%d&hot=%d", health.temp, health.hot and 1 or 0)
	end
	-- 健康数据、升级后自检结果（出错也不能影响正常同步）
	local hq_ok, hq = pcall(M.health_query, build)
	if hq_ok then url = url .. hq else M.env.log("健康数据没报：" .. tostring(hq)) end
	-- 时钟、宽带口、设备数、无线、闪存、断网记录、线路延迟（1.4.5）
	local xq_ok, xq = pcall(M.extra_query, c, M.env.now())
	if xq_ok then url = url .. xq else M.env.log("宽带和设备情况没报：" .. tostring(xq)) end
	local body = M.fetch(url, tonumber(conf.timeout) or 20)
	if not body then
		M.env.log("连不上下发服务或它暂时出错，保持现有配置")
		return 0
	end
	local pok, raw = pcall(json().parse, body)
	local resp, verr = M.validate(pok and raw or nil)
	if not resp then
		M.env.log("下发的配置不合格（" .. tostring(verr) .. "），整份丢弃，保持现有配置")
		save_error("bad_response")
		return 0
	end
	if health.temp then
		M.env.write(M.REPORTED_FILE, health.hot and "1" or "0")
	end
	-- 同步成功：记下时间（很久没成功会重启 Tailscale）；后台升级的结果报上去了就清掉
	M.env.write(M.SYNC_OK_FILE, tostring(M.uptime() or 0))
	-- “刷机或恢复出厂后第一次上线”报上去了：记下，不再报
	if xq_ok and xq:find("&fb=1", 1, true) then
		local u = M.read_json(M.UPGRADE_FILE)
		if u then
			u.fresh_reported = true
			M.write_json(M.UPGRADE_FILE, u)
		end
	end
	if ota_res ~= "" and trim(M.env.read(M.OTA_RESULT)) == ota_res then M.env.remove(M.OTA_RESULT) end

	local new_err = ""
	local hok, res = pcall(M.handle, c, resp, state)
	if not hok then
		M.env.log("生成代理配置出错：" .. tostring(res))
		new_err, res = "apply", {}
	end
	if res.code then
		new_err = res.code
		local why = { proxy_check = "sing-box 检查不通过，继续用旧配置", proxy_write = "写不进闪存，继续用旧配置",
			no_rules = "固件里没有国内名单，国内网站也会走代理" }
		M.env.log("代理配置有问题（" .. res.code .. "）：" .. (why[res.code] or ""))
	end
	if res.proxy then
		restart_proxy()
		M.env.log("代理配置已更新（" .. resp.status .. "，" .. tostring(res.mode) .. "），重启代理")
	end
	if res.dns then M.env.restart_dnsmasq() end

	-- 正常时经整条链路（VPN → 服务器 → 住宅 IP）查一次出口 IP：查不到就报 chain_down（管理页告警，屏幕显示 PROXY ERR）
	local chain, egress, lat, rt = nil, nil, nil, nil
	if res.mode == "vpn" then
		M.env.sleep(res.proxy and 5 or 0)
		egress, lat, rt = M.probe()
		if not egress then
			M.env.sleep(10)
			egress, lat, rt = M.probe()
		end
		-- 海外延迟：记在内存盘里，下次同步报（不写闪存）。ms 是新开一个网页共多久，rt 是往返一次
		if lat then M.write_json(M.QUALITY_FILE, { ms = lat, rt = rt, at = M.env.now() }) end
		chain = egress and "ok" or "down"
		if not egress then
			M.env.log("经 VPN 连不出去：海外网站现在打不开（国内正常）")
			if new_err == "" then new_err = "chain_down" end
		elseif egress ~= state.egress then
			M.env.log("出口 IP：" .. egress)
		end
	elseif res.mode == "noip" then
		chain = "noip"
	end

	if res.tz then
		M.env.log("时区改成 " .. res.cfg.timezone.zone .. "（跟住宅 IP 所在地）")
		M.env.restart_screen()
	end
	local cfg = res.cfg or {}
	-- 处理出错或上次的完整配置丢了时不动收款码；完整回复里没有收款码就删掉旧的
	local full = res.cfg ~= nil and not cfg.fallback
	if full and (cfg.pay ~= nil or M.env.exists(M.PAY_DIR .. "/info.json")) then
		local pok2, pchanged, perr = pcall(M.sync_pay, base, cfg.pay)
		if not pok2 or perr then
			M.env.log("收款码没更新：" .. tostring(pok2 and perr or pchanged))
		elseif pchanged then
			M.env.log("收款码已更新")
		end
	end

	if full then
		local sok, schanged, serr = pcall(M.sync_support, base, cfg.support)
		if not sok or serr then
			M.env.log("客服二维码没更新：" .. tostring(sok and serr or schanged))
		elseif schanged then
			M.env.log(cfg.support and "客服二维码已更新" or "客服二维码已去掉")
		end
	end

	local unchanged = resp.status == "unchanged"
	local expire_at = tonumber(state.expire_at)
	if full then expire_at = cfg.expire_at end
	local quota_warn = tonumber(state.quota_warn)
	if full then quota_warn = cfg.quota_warn end
	local grace_until = tonumber(state.grace_until)
	if full then grace_until = cfg.grace_until end
	-- 注意不能写成 unchanged and state.version or resp.version：state.version 被清空（上次的完整配置丢了）时
	-- 会落到回复里的版本号，路由器就一直拿“没变化”，再也要不到完整配置
	local version = resp.version
	if unchanged then version = state.version end
	local new_state = {
		version = version,
		status = unchanged and state.status or resp.status,
		notice = unchanged and M.clean_notice(state.notice) or resp.notice,
		chain = chain,
		egress = egress,
		expire_at = expire_at,
		quota_warn = quota_warn,
		grace_until = grace_until,
		-- 时区刚设好或变了：屏幕连续 3 天提醒客户改手机时区
		tz_at = res.tz and M.env.now() or state.tz_at,
		tz_label = cfg.timezone and cfg.timezone.label or state.tz_label,
		tz_zone = cfg.timezone and cfg.timezone.zone or state.tz_zone,
	}
	if not hok or res.code == "proxy_check" or res.code == "proxy_write" then
		new_state.version = nil -- 没写成：下次要完整配置
	end
	if new_state.version ~= state.version or new_state.status ~= state.status or new_state.chain ~= state.chain
		or new_state.egress ~= state.egress or new_state.notice ~= state.notice
		or new_state.expire_at ~= state.expire_at or new_state.tz_at ~= state.tz_at or new_state.quota_warn ~= state.quota_warn
		or new_state.grace_until ~= state.grace_until
		or new_state.tz_label ~= state.tz_label or new_state.tz_zone ~= state.tz_zone then
		M.write_json(M.STATE_FILE, new_state) -- 只在有变化时写闪存
	end

	if type(raw) == "table" and raw.ota ~= nil and conf.ota == "1" then
		local o, why = M.validate_ota(raw.ota, board)
		if build == "" then
			-- 没有编译号就认不出升级成没成功：只能手动刷
			M.env.log("这版固件没有编译号，不参加批量升级")
		elseif not o then
			M.env.log("升级信息不合格（" .. tostring(why) .. "），不升级")
			if why == "board" then new_err = "ota_board" end
		else
			-- 下载、校验、刷机在后台另起进程做，不占着同步
			M.write_json(M.OTA_OFFER, { o = o, base = base })
			M.env.spawn_ota()
		end
	elseif M.env.exists(M.OTA_DIR .. "/for") and not M.lock_held(M.OTA_LOCK_DIR) then
		-- 服务器不再发升级了：下了一半的包不留着占内存
		M.env.run("rm -rf " .. M.OTA_DIR)
	end
	save_error(new_err)
	return 0
end

-- 防止两份同时运行；锁目录里记 PID，进程已不在就当作残留锁清掉
-- 锁是个目录，里面记着占用它的进程号和开始时开机了多少秒
local function lock_owner(dir)
	local pid = (M.env.read(dir .. "/pid") or ""):match("%d+")
	local alive = pid ~= nil and M.env.read("/proc/" .. pid .. "/stat") ~= nil
	return pid, alive, tonumber(trim(M.env.read(dir .. "/at")))
end

-- 有进程正占着这把锁
function M.lock_held(dir)
	local _, alive = lock_owner(dir)
	return alive
end

-- 占着锁的进程已经不在了，或者占了太久（卡死了）：清掉。卡死的连同它起的下载一起结束，下次同步报 stuck。
-- 返回 true 表示清掉了
local function reap(dir, max_age, what)
	local pid, alive, at = lock_owner(dir)
	if not pid then return false end
	if alive then
		local up = M.uptime()
		if not (max_age and at and up and up - at > max_age) then return false end
		M.env.log((what or "任务") .. "卡住超过 " .. math.floor(max_age / 60) .. " 分钟，结束它重新来")
		M.env.run("kt() { for c in $(pgrep -P \"$1\" 2>/dev/null); do kt \"$c\"; done; kill -9 \"$1\" 2>/dev/null; }; kt "
			.. pid)
		save_error("stuck")
	end
	M.env.run("rm -rf " .. dir)
	return true
end
M.reap = reap

local function lock(dir, max_age, what)
	for _ = 1, 2 do
		if M.env.run("mkdir " .. dir .. " 2>/dev/null") == 0 then
			M.env.write(dir .. "/pid", tostring(M.env.exec("echo $PPID"):match("%d+") or ""))
			M.env.write(dir .. "/at", tostring(M.uptime() or 0))
			return true
		end
		if not reap(dir, max_age, what) then return false end
	end
	return false
end

local function unlock(dir)
	M.env.run("rm -rf " .. dir)
end

-- 同步一次（拿到锁才做）；返回 run 的结果或 nil
local function sync(opts)
	if not lock(M.LOCK_DIR, M.LOCK_MAX.sync, "同步") then return nil end
	local ok, err = pcall(M.run, opts)
	unlock(M.LOCK_DIR)
	if not ok then
		M.env.log("出错：" .. tostring(err))
		return 1
	end
	return err or 0
end

-- 后台升级（fleet-agent --ota）：照同步时存下的升级信息下载、校验、刷机；没成的原因留给下次同步报
function M.ota_run()
	if not lock(M.OTA_LOCK_DIR, M.LOCK_MAX.ota, "升级") then return 0 end
	local offer = M.read_json(M.OTA_OFFER)
	local code, started
	if offer and type(offer.o) == "table" and type(offer.base) == "string" then
		local ok
		ok, code, started = pcall(M.ota, offer.o, offer.base)
		if not ok then
			M.env.log("升级出错：" .. tostring(code))
			code, started = "ota_error", false
		end
	end
	if not started then M.ota_busy(nil) end
	unlock(M.OTA_LOCK_DIR)
	if code then
		M.env.log("这次没有升级：" .. code)
		M.env.write(M.OTA_RESULT, code)
	end
	return 0
end

-- 记下正在下载（download）还是正在写入（flash），指示灯马上跟着变；nil 表示结束了
function M.ota_busy(kind)
	if not kind then
		M.env.remove(M.OTA_BUSY)
		return
	end
	M.env.write(M.OTA_BUSY, kind .. " " .. tostring(M.uptime() or 0))
	if read_conf(M.env.cursor()).led ~= "0" then pcall(M.led_apply, kind) end
end

-- 现在是不是在升级：下载要后台进程还在才算，写入从开始起算 15 分钟
function M.ota_phase()
	local kind, at = trim(M.env.read(M.OTA_BUSY)):match("^(%a+) (%d+)$")
	if kind == "flash" and (M.uptime() or 0) - tonumber(at) < 900 then return "flash" end
	if kind == "download" and M.lock_held(M.OTA_LOCK_DIR) then return "download" end
	if kind then M.env.remove(M.OTA_BUSY) end
	return nil
end

-- 宽带是不是真的通：有默认路由，并且 ping 得到国内的公共 DNS（两个里通一个就算）
function M.net_ok()
	return (M.net_check(M.env.cursor()))
end

-- 指示灯该是哪种（M.LED_PATTERNS 的名字）。先看正在做的事，再看最要紧的问题
function M.led_state(ctx)
	if ctx.ota == "flash" or ctx.ota == "download" then return ctx.ota end
	if ctx.hot then return "hot" end
	if ctx.net == false then return "net" end
	local st = ctx.status
	if st == "expired" or st == "limited" or st == "disabled" then return "pay" end
	if st ~= "active" or ctx.chain == "noip" then return "setup" end
	if ctx.chain == "down" then return "chain" end
	return "ok"
end

local function led_path(color)
	return M.LED_DIR .. "/" .. color .. ":status"
end

-- 这个型号有没有红绿蓝三颗状态灯
function M.led_supported()
	for _, color in ipairs(M.LED_COLORS) do
		if not M.env.exists(led_path(color) .. "/brightness") then return false end
	end
	return true
end

-- 灯现在是不是已经是这个样子（别的程序改过就不是了）
function M.led_matches(name)
	local p = M.LED_PATTERNS[name]
	if not p then return false end
	for i, color in ipairs(M.LED_COLORS) do
		local blinking = (M.env.read(led_path(color) .. "/trigger") or ""):find("[timer]", 1, true) ~= nil
		local on = (tonumber(trim(M.env.read(led_path(color) .. "/brightness"))) or 0) > 0
		if p[i] == 1 and p[4] then
			if not blinking then return false end
		elseif blinking or on ~= (p[i] == 1) then
			return false
		end
	end
	return true
end

-- 把灯设成这个样子；这个型号没有这三颗灯就什么都不做
function M.led_apply(name)
	local p = M.LED_PATTERNS[name]
	if not p or not M.led_supported() then return false end
	local cmds = {}
	for i, color in ipairs(M.LED_COLORS) do
		local dir = led_path(color)
		if p[i] == 1 and p[4] then
			cmds[#cmds + 1] = string.format("echo timer > %s/trigger; echo %d > %s/delay_on; echo %d > %s/delay_off",
				dir, p[4], dir, p[4], dir)
		else
			cmds[#cmds + 1] = string.format("echo none > %s/trigger; echo %d > %s/brightness", dir, p[i], dir)
		end
	end
	M.env.run("{ " .. table.concat(cmds, "; ") .. "; } 2>/dev/null")
	return true
end

-- 每分钟：算出该是什么灯，不一样才改
function M.led_tick(ctx)
	if not M.led_supported() then return nil end
	local name = M.led_state(ctx)
	if not M.led_matches(name) then M.led_apply(name) end
	return name
end

-- 宽带是通的，却一个小时没同步成功：重启 Tailscale（3 小时最多一次）。服务器那边出问题时重启也没坏处
function M.heal_tailscale(net_ok)
	local up = M.uptime()
	if not net_ok or not up or up < 3600 then return false end
	if up - (tonumber(trim(M.env.read(M.SYNC_OK_FILE))) or 0) < 3600 then return false end
	local last = tonumber(trim(M.env.read(M.TS_RESTART_STAMP)))
	if last and up - last < 3 * 3600 then return false end
	M.env.write(M.TS_RESTART_STAMP, tostring(up))
	M.env.log("宽带是通的，但一个小时没同步成功：重启 Tailscale")
	M.env.restart_tailscale()
	return true
end

-- 每分钟一次：超温状态变了且还没报给服务器就马上同步；再管屏幕和指示灯
function M.health_run()
	local c = M.env.cursor()
	local conf = read_conf(c)
	local threshold = M.temp_threshold(conf)
	local health = M.health_check(threshold, M.env.now())
	if health.changed and health.temp then
		if health.hot then
			M.env.log("CPU 温度 " .. health.temp .. "℃，超过 " .. threshold .. "℃，告警")
		else
			M.env.log("CPU 温度降到 " .. health.temp .. "℃，超温告警解除")
		end
	end

	local fleet_on = conf.enabled == "1"
	if fleet_on and health.temp and health.hot ~= M.reported_hot() then
		sync({ now = true })
	end
	-- 健康数据：开机记录、代理崩溃、家里流量
	local hok, herr = pcall(M.track_health, M.env.now())
	if not hok then M.env.log("记录健康数据出错：" .. tostring(herr)) end

	local ok, v = pcall(json().parse, M.env.exec("tailscale status --json 2>/dev/null"))
	local ts = ok and type(v) == "table" and v or nil
	pcall(M.ts_name_fix, ts)
	local ts_up -- 停用同步时不判断管理通道
	if fleet_on then
		ts_up = ts ~= nil and ts.BackendState == "Running"
			and not (type(ts.Self) == "table" and ts.Self.Online == false)
	end
	-- WiFi 第一次开机时无线配置还没生成：这里每分钟补一次
	M.wifi_apply(c)
	M.proxy_watchdog()

	local state = M.read_json(M.STATE_FILE) or {}
	-- 刚升级上来：开机 4 分钟后自检，有结果马上同步报给服务器
	local cok, checked = pcall(M.post_upgrade_check, { state = state, ts_up = ts_up })
	if not cok then M.env.log("升级后自检出错：" .. tostring(checked)) end
	if fleet_on and cok and checked then sync({ now = true }) end
	-- 每次开机：自检，能修的自己修（结果报给服务器）
	if fleet_on then
		local bok, healed = pcall(M.boot_heal, { state = state, ts_up = ts_up })
		if not bok then M.env.log("开机自检出错：" .. tostring(healed)) end
		if bok and healed then sync({ now = true }) end
	end
	-- 管理页刚续费、改了设置：服务器说有变化就马上同步（不用等 10 分钟）；有远程操作就做
	if fleet_on and ts_up then
		local want_sync, act, base = M.ping(conf, ts, state)
		if want_sync then
			sync({ now = true })
			state = M.read_json(M.STATE_FILE) or {}
		end
		if act then
			local aok, aerr = pcall(M.do_action, act, base)
			if not aok then
				M.env.log("远程操作出错：" .. tostring(aerr))
				M.write_json(M.ACTION_FILE, { id = act.id, act = act.act, ok = false, at = M.env.now() })
			end
		end
	end
	local lan_ip = c:get("network", "lan", "ipaddr")
	if type(lan_ip) == "table" then lan_ip = lan_ip[1] end
	if type(lan_ip) == "string" then lan_ip = lan_ip:match("^([%d%.]+)") end
	M.ensure_setup_redirect(c, lan_ip)
	-- 探测域名解析改了：dnsmasq 重启一次才生效
	local dns_a = M.ensure_portal_dns(c, lan_ip)
	local pok, dns_b = pcall(M.ensure_probe_nft, lan_ip)
	if dns_a or (pok and dns_b) then M.env.restart_dnsmasq() end
	-- 底部指示灯、管理通道自愈（出错不能影响屏幕）
	if fleet_on then
		local lok, lerr = pcall(function()
			local net, why, ms = M.net_check(c)
			M.write_json(M.NET_FILE, { ok = net, why = why, ms = ms, at = M.env.now() })
			M.track_outage(net, why, M.env.now())
			if conf.led ~= "0" then
				M.led_tick({ ota = M.ota_phase(), hot = health.hot, net = net, status = state.status, chain = state.chain })
			end
			M.heal_tailscale(net)
		end)
		if not lok then M.env.log("指示灯出错：" .. tostring(lerr)) end
	end
	M.screen_tick(M.env.cursor(), {
		ts = ts, ts_up = ts_up, wan_up = M.wan_up(), threshold = threshold,
		status = state.status, notice = M.clean_notice(state.notice),
		chain = state.chain, now = M.env.now(),
		expire_at = tonumber(state.expire_at), tz_at = tonumber(state.tz_at), tz_label = state.tz_label,
		quota_warn = tonumber(state.quota_warn), grace_until = tonumber(state.grace_until),
		lan_ip = lan_ip and M.is_ipv4(lan_ip) and lan_ip or nil,
	})
	return 0
end

-- 下发服务器的地址（http://IP:端口）；找不到返回 nil
function M.server_base(conf, ts)
	local server = conf.server
	if server == "" then server = M.discover(ts) end
	if not server or not M.is_address(server) then return nil end
	local port = tonumber(conf.port) or 8080
	if port < 1 or port > 65535 then port = 8080 end
	local host = M.is_ipv6(server) and ("[" .. server .. "]") or server
	return string.format("http://%s:%d", host, port)
end

-- 家里设备打开 http://路由器地址 （80 端口）转到上网设置页（81 端口）：内网地址被改过就跟着改。返回 changed
function M.ensure_setup_redirect(c, lan_ip)
	if not lan_ip or not M.is_ipv4(lan_ip) then return false end
	if c:get("firewall", "fleet_setup_redirect") ~= "redirect" then return false end
	if c:get("firewall", "fleet_setup_redirect", "src_dip") == lan_ip then return false end
	c:set("firewall", "fleet_setup_redirect", "src_dip", lan_ip)
	c:commit("firewall")
	M.env.run("/etc/init.d/firewall reload >/dev/null 2>&1")
	M.env.log("内网地址改成了 " .. lan_ip .. "，上网设置页的转发规则跟着改")
	return true
end

-- 每分钟一次的轻量询问：服务器回 {"sync": true}（管理页刚续费、改了设置）就马上同步；
-- 回复里带 act（管理页点的远程操作）就返回给调用方去做。上次做完的操作在这里带上回执（ack=编号:ok|fail）。
-- 返回 (要不要同步, 远程操作 或 nil, 服务器地址)
function M.ping(conf, ts, state)
	local base = M.server_base(conf, ts)
	if not base then return false end
	local ver = (type(state.version) == "string" and state.version:match("^%x*$")) and state.version or ""
	local done = M.read_json(M.ACTION_FILE)
	local ack = ""
	if done and tonumber(done.id) and not done.acked then
		local ok = done.ok == true
		-- 重启：开机后才报做完；5 分钟了还是同一次开机，就是没重启成
		local waiting = false
		if done.act == "reboot" and done.boot_id and done.boot_id == trim(M.env.read("/proc/sys/kernel/random/boot_id")) then
			if M.env.now() - (tonumber(done.at) or 0) < 300 then waiting = true else ok = false end
		end
		if not waiting then ack = string.format("&ack=%d:%s", tonumber(done.id), ok and "ok" or "fail") end
	end
	local body = M.fetch(base .. "/v1/ping?ver=" .. ver .. ack, 5)
	local ok, v = pcall(json().parse, body or "")
	if not ok or type(v) ~= "table" then return false end
	if ack ~= "" then
		done.acked = true
		M.write_json(M.ACTION_FILE, done)
	end
	return v.sync == true, M.validate_action(v.act), base
end

local function tailscale_status()
	local ok, v = pcall(json().parse, M.env.exec("tailscale status --json 2>/dev/null"))
	return ok and type(v) == "table" and v or nil
end

-- 客户在登录页点了“我已付款”：告诉下发服务器（管理页出现待确认，并推送提醒）。返回 true 或 nil, 原因
-- plan：客户在页面上选的套餐编号（没选、格式不对就不带）
function M.paid(channel, plan)
	if channel ~= "wechat" and channel ~= "alipay" then channel = "" end
	if type(plan) ~= "string" or #plan > 32 or not plan:match("^[a-z0-9][a-z0-9_%-]*$") then plan = nil end
	local c = M.env.cursor()
	local conf = read_conf(c)
	if conf.enabled ~= "1" then return nil, "disabled" end
	local ts = tailscale_status()
	if not ts or ts.BackendState ~= "Running" then return nil, "no_tailscale" end
	local base = M.server_base(conf, ts)
	if not base then return nil, "no_server" end
	local body = M.fetch(base .. "/v1/paid", 10, "ch=" .. channel .. (plan and ("&plan=" .. plan) or ""))
	local ok, v = pcall(json().parse, body or "")
	if ok and type(v) == "table" and v.ok == true then return true end
	return nil, "server"
end

-- 家里设备的时区：上网设置页用浏览器读出来（路由器从网络流量里看不到），记在这里。
-- 不拦设备上网，只上报给管理页提醒；30 天没再检测的记录作废。
M.TZ_CLIENTS = "/etc/fleet/tz-clients.json"
M.TZ_CLIENT_DAYS = 30

-- 路由器现在的 UTC 偏移（分钟，东边为正）
function M.router_offset()
	local z = M.env.exec("date +%z 2>/dev/null"):match("^([+-]%d%d%d%d)")
	if not z then return nil end
	local sign = z:sub(1, 1) == "-" and -1 or 1
	return sign * (tonumber(z:sub(2, 3)) * 60 + tonumber(z:sub(4, 5)))
end

-- 这台设备的时区对不对：IANA 名字一样，或者现在的偏移一样（同一时区的别名，比如温哥华和洛杉矶）
function M.client_tz_ok(entry, zone, offset)
	if type(entry) ~= "table" then return true end
	if zone and entry.tz == zone then return true end
	return offset ~= nil and tonumber(entry.offset) == offset
end

-- 上报给服务器的字符串：数量:名字~时区,名字~时区（最多 5 个）；服务器没设时区时不判断，报 0
function M.tz_mismatch_report(state)
	local zone = type(state.tz_zone) == "string" and state.tz_zone ~= "" and state.tz_zone or nil
	if not zone then return "0" end
	local clients = M.read_json(M.TZ_CLIENTS) or {}
	local offset, now = M.router_offset(), M.env.now()
	local bad = {}
	for mac, e in pairs(clients) do
		if type(e) == "table" and type(mac) == "string" and now - (tonumber(e.ts) or 0) < M.TZ_CLIENT_DAYS * 86400
			and not M.client_tz_ok(e, zone, offset) then
			bad[#bad + 1] = { name = e.name, mac = mac, tz = e.tz, ts = tonumber(e.ts) or 0 }
		end
	end
	table.sort(bad, function(a, b) if a.ts ~= b.ts then return a.ts > b.ts end return a.mac < b.mac end)
	local parts = {}
	for i = 1, math.min(#bad, 5) do
		local b = bad[i]
		local name = type(b.name) == "string" and b.name:gsub("[^%w%-_.]", ""):sub(1, 20) or ""
		if name == "" then name = b.mac:gsub(":", ""):sub(-4):upper() end
		local tz = type(b.tz) == "string" and b.tz:match("^[%w_/+%-]+$") and b.tz:sub(1, 40) or "?"
		parts[#parts + 1] = name .. "~" .. tz
	end
	return #bad .. (#parts > 0 and (":" .. table.concat(parts, ",")) or "")
end

-- 这台设备的 MAC 和租约里的名字（查不到返回 nil）：上网设置页和检测弹窗共用
function M.client_mac_name(ip)
	if not M.is_ipv4(ip or "") then return nil end
	-- ARP 里还没解析完的（标志 0x0、MAC 全 0）不能算：手机刚连上发探测时常常就是这样，
	-- 以前会把好几台设备都记成 00:00:00:00:00:00，一台弹过别的就都不弹了（1.4.10 修）
	local mac
	for line in (M.env.read("/proc/net/arp") or ""):gmatch("[^\n]+") do
		local aip, flags, amac = line:match("^(%S+)%s+%S+%s+(%S+)%s+(%x%x:%x%x:%x%x:%x%x:%x%x:%x%x)")
		if aip == ip and flags ~= "0x0" and amac ~= "00:00:00:00:00:00" then mac = amac:lower() end
	end
	local leases = M.env.read("/tmp/dhcp.leases") or ""
	if not mac then -- ARP 还没有：看 DHCP 刚分给它的地址
		for line in leases:gmatch("[^\n]+") do
			local lmac, lip = line:match("^%d+%s+(%x%x:%x%x:%x%x:%x%x:%x%x:%x%x)%s+(%S+)")
			if lip == ip then mac = lmac:lower() end
		end
	end
	if not mac then return nil end
	local name
	for line in leases:gmatch("[^\n]+") do
		local lmac, lname = line:match("^%d+%s+(%S+)%s+%S+%s+(%S+)")
		if lmac and lmac:lower() == mac and lname ~= "*" then name = lname:gsub("[^%w%-_.]", ""):sub(1, 20) end
	end
	return mac, name
end

-- 上网设置页报来一台设备的时区。返回 { ok, zone, label } 或 nil, 原因；状态变了（对↔错）马上同步一次
function M.record_client_tz(ip, tz, offset)
	if not M.is_ipv4(ip or "") then return nil, "ip" end
	if type(tz) ~= "string" or #tz > 40 or not tz:match("^[%w_/+%-]+$") then return nil, "tz" end
	offset = tonumber(offset)
	if not offset or offset < -840 or offset > 840 then return nil, "offset" end
	local mac, name = M.client_mac_name(ip)
	if not mac then return nil, "mac" end
	local state = M.read_json(M.STATE_FILE) or {}
	local zone = type(state.tz_zone) == "string" and state.tz_zone ~= "" and state.tz_zone or nil
	local router_offset = M.router_offset()
	local clients = M.read_json(M.TZ_CLIENTS) or {}
	local now = M.env.now()
	local old = clients[mac]
	local entry = { tz = tz, offset = offset, ts = now, name = name }
	local ok = M.client_tz_ok(entry, zone, router_offset)
	local before = M.tz_mismatch_report(state)
	-- 没变化、一天内记过：不写闪存
	if not (old and old.tz == tz and tonumber(old.offset) == offset and old.name == name and now - (tonumber(old.ts) or 0) < 86400) then
		for k, e in pairs(clients) do
			if type(e) ~= "table" or now - (tonumber(e.ts) or 0) >= M.TZ_CLIENT_DAYS * 86400 then clients[k] = nil end
		end
		clients[mac] = entry
		M.write_json(M.TZ_CLIENTS, clients)
	end
	-- 要报给服务器的内容变了（有设备设错、改好了）：马上同步一次，管理页的提醒跟着变
	if zone and M.tz_mismatch_report(state) ~= before then
		M.env.log("设备 " .. (name or mac) .. " 的时区" .. (ok and "对了" or ("不对：" .. tz)))
		M.env.run("( sleep 2; /usr/bin/fleet-agent --now ) >/dev/null 2>&1 &")
	end
	return { ok = (zone == nil) or ok, zone = zone or "", label = type(state.tz_label) == "string" and state.tz_label or "" }
end

-- 检测弹窗按设备记录：{ mac = { ts = 上次弹出的时间, opted_out = 是否不再提示, name, tz, lang } }
-- 弹窗被展示（302 时）就算弹过；“完成”也记一次；“不再提示”记 opted_out。
-- 认不出是哪台设备（ARP 里没这台）：不弹，免得每次连网都弹
function M.portal_due(ip, now)
	now = now or M.env.now()
	local mac = M.client_mac_name(ip)
	if not mac then return false end
	local clients = M.read_json(M.PORTAL_CLIENTS) or {}
	local e = clients[mac]
	if type(e) ~= "table" then return true end
	if e.opted_out == true then return false end
	return now - (tonumber(e.ts) or 0) >= M.PORTAL_INTERVAL
end

-- 这台设备是不是刚弹过（secs 秒内）：系统探测被 302 以后，接着来取页面的是弹出的小窗口，要认得出它
function M.portal_recent(ip, secs, now)
	now = now or M.env.now()
	local mac = M.client_mac_name(ip)
	if not mac then return false end
	local e = (M.read_json(M.PORTAL_CLIENTS) or {})[mac]
	if type(e) ~= "table" or e.opted_out == true then return false end
	local age = now - (tonumber(e.ts) or 0)
	return age >= 0 and age < secs
end

-- 记一次弹窗：kind 是 shown（展示时）、done（点“完成”时）或 optout（点“不再提示”时）
function M.record_portal(ip, kind, tz, lang)
	local mac, name = M.client_mac_name(ip)
	if not mac then return nil, "mac" end
	local now = M.env.now()
	local clients = M.read_json(M.PORTAL_CLIENTS) or {}
	for k, e in pairs(clients) do
		if type(e) ~= "table" or now - (tonumber(e.ts) or 0) >= M.PORTAL_DAYS * 86400 then clients[k] = nil end
	end
	local e = clients[mac] or {}
	e.ts = now
	if name then e.name = name end
	if kind == "optout" then e.opted_out = true end
	if type(tz) == "string" and #tz <= 40 and tz:match("^[%w_/+%-]+$") then e.tz = tz end
	if type(lang) == "string" and #lang <= 20 and lang:match("^[%w%-]+$") then e.lang = lang end
	clients[mac] = e
	M.write_json(M.PORTAL_CLIENTS, clients)
	return true
end

-- 落地时区 → 设备设置参数（检测页和一键设置脚本共用这一份，别在别处再抄一份）
-- city 是时区对应的代表城市（只在拿不到出口城市时展示用，不代表出口真在那座城市）
M.TZ_PROFILES = {
	["America/Los_Angeles"] = { win = "Pacific Standard Time", city = "洛杉矶" },
	["America/Denver"] = { win = "Mountain Standard Time", city = "丹佛" },
	["America/Chicago"] = { win = "Central Standard Time", city = "芝加哥" },
	["America/New_York"] = { win = "Eastern Standard Time", city = "纽约" },
	["America/Phoenix"] = { win = "US Mountain Standard Time", city = "凤凰城" },
	["America/Anchorage"] = { win = "Alaskan Standard Time", city = "安克雷奇" },
	["Pacific/Honolulu"] = { win = "Hawaiian Standard Time", city = "檀香山" },
	["America/Vancouver"] = { win = "Pacific Standard Time", city = "温哥华" },
	["America/Edmonton"] = { win = "Mountain Standard Time", city = "埃德蒙顿" },
	["America/Regina"] = { win = "Canada Central Standard Time", city = "里贾纳" },
	["America/Winnipeg"] = { win = "Central Standard Time", city = "温尼伯" },
	["America/Toronto"] = { win = "Eastern Standard Time", city = "多伦多" },
	["America/Halifax"] = { win = "Atlantic Standard Time", city = "哈利法克斯" },
	["America/St_Johns"] = { win = "Newfoundland Standard Time", city = "圣约翰斯" },
	["Asia/Shanghai"] = { win = "China Standard Time", city = "上海" },
}
-- 目标语言顺序：英文第一、中文第二（保留中文输入法，不删中文）
M.TARGET_LANG = "en-US"
M.TARGET_LANGS = "en-US,zh-CN"

function M.tz_profile(zone)
	if type(zone) ~= "string" then return nil end
	return M.TZ_PROFILES[zone]
end

-- 给检测弹窗页看的路由器侧状态（不含任何密钥）；ip 是打开页面的这台设备
function M.portal_status(ip)
	local state = M.read_json(M.STATE_FILE) or {}
	local last = M.read_json(M.LAST_FILE)
	local cfg = last and M.validate(last) or nil
	local zone = type(state.tz_zone) == "string" and state.tz_zone or ""
	local profile = M.tz_profile(zone)
	local mac, name
	if ip then mac, name = M.client_mac_name(ip) end
	return {
		egress = (type(state.egress) == "string" and M.is_ipv4(state.egress)) and state.egress or "",
		chain = type(state.chain) == "string" and state.chain or "",
		status = type(state.status) == "string" and state.status or "",
		expire_at = tonumber(state.expire_at),
		udp = cfg and cfg.udp or nil,
		ipv6_blocked = true, -- 路由规则先拦全部 IPv6（隧道里的 IPv6 会从机房出口漏出去），固件只用 IPv4
		domain_block = cfg and cfg.domain_block == true,
		tz_zone = zone,
		tz_label = type(state.tz_label) == "string" and state.tz_label or "",
		-- 设备设置参数：出口城市（拿不到真城市就用时区代表城市）、IANA 时区、Windows 时区 ID、目标语言
		exit_city = profile and profile.city or "",
		tz_iana = zone,
		tz_windows = profile and profile.win or "",
		target_lang = M.TARGET_LANG,
		target_langs = M.TARGET_LANGS,
		-- 这台设备在路由器眼里是谁（让用户确认弹的是自己这台；随机 Wi-Fi 地址会变，只作辅助）
		client_mac = mac or "",
		client_name = name or "",
		firmware = M.firmware_version(),
	}
end

-- 给“上网设置”页看的状态（不含任何密钥）
function M.status_info()
	local c = M.env.cursor()
	local ts = tailscale_status()
	local state = M.read_json(M.STATE_FILE) or {}
	local ssid, _, ssid24 = M.wifi_info(c)
	local pay = M.read_json(M.PAY_DIR .. "/info.json")
	local support = M.read_json(M.SUPPORT_INFO)
	local files = array()
	for _, name in ipairs((pay and type(pay.files) == "table") and pay.files or {}) do
		if type(name) == "string" and name:match("^[%w_%-]+%.[pj][np]g$") then files[#files + 1] = name end
	end
	local prices = array()
	for _, x in ipairs((pay and type(pay.prices) == "table") and pay.prices or {}) do
		if type(x) == "table" and type(x.id) == "string" and type(x.name) == "string" and tonumber(x.fen) and tonumber(x.days) then
			prices[#prices + 1] = { id = x.id, name = x.name, fen = tonumber(x.fen), days = tonumber(x.days),
				kind = x.kind == "traffic" and "traffic" or nil, gb = x.kind == "traffic" and tonumber(x.gb) or nil }
		end
	end
	return {
		device = M.screen_id(ts) or "",
		firmware = M.firmware_version(),
		wan_up = M.wan_up(),
		ts_up = ts ~= nil and ts.BackendState == "Running"
			and not (type(ts.Self) == "table" and ts.Self.Online == false),
		status = type(state.status) == "string" and state.status or "",
		chain = type(state.chain) == "string" and state.chain or "",
		expire_at = tonumber(state.expire_at),
		quota_warn = tonumber(state.quota_warn) or 0, -- 1.4.19：本月流量用了八成（80）、九成五（95）
		grace_until = tonumber(state.grace_until), -- 1.4.20：到期宽限到哪天（原到期日过了还能用到这天）
		tz = type(state.tz_label) == "string" and state.tz_label or "",
		tz_zone = type(state.tz_zone) == "string" and state.tz_zone or "",
		ssid = ssid or "",
		ssid24 = ssid24 or "", -- 2.4G 的名字（和上面不一样时才有）
		pay_text = (pay and type(pay.text) == "string") and pay.text or "",
		contact = (pay and type(pay.contact) == "string") and pay.contact or "",
		support_url = (M.env.exists(M.SUPPORT_QR) and type(support) == "table" and type(support.url) == "string")
			and support.url or "",
		pay_files = files,
		pay_version = (pay and type(pay.version) == "string") and pay.version or "",
		prices = prices,
		pay_prefer = (pay and type(pay.prefer) == "string") and pay.prefer or "",
	}
end

-- 代理进程没了、或它的防火墙规则（nftables 的 sing-box 表）被清掉了：重启代理，5 分钟最多一次。
-- 期间家里设备上不了网（防火墙不许绕开代理直连），不会漏出真实 IP。
function M.proxy_watchdog()
	if not M.env.read(M.PROXY_FILE) then return false end
	if M.env.exec("pidof sing-box >/dev/null 2>&1 && nft list table inet sing-box >/dev/null 2>&1 && echo ok")
		:match("ok") then
		return false
	end
	local last = tonumber((M.env.read(M.PROXY_RESTART_STAMP) or ""):match("%d+")) or 0
	if M.env.now() - last < 300 then return false end
	M.env.write(M.PROXY_RESTART_STAMP, tostring(M.env.now()))
	M.env.log("代理没在运行或防火墙规则丢了，重启代理")
	-- 刚开机 3 分钟内代理还在起：照样拉一把，但不算崩溃（以前重启、刷机后会多记一次）
	if (M.uptime() or 0) >= 180 then pcall(M.note_crash, M.env.now()) end
	restart_proxy()
	return true
end

function M.main(argv)
	local opts = {}
	for _, a in ipairs(argv or {}) do
		if a == "--now" then opts.now = true end
		if a == "--health" then opts.health = true end
		if a == "--version" then print(M.VERSION) return 0 end
		if a == "--proxy-init" then opts.proxy_init = true end
		if a == "--wifi-init" then opts.wifi_init = true end
		if a == "--status" then opts.status = true end
		if a == "--ota" then opts.ota = true end
	end
	-- /etc/fleet 里有节点的 UUID：只有 root 能进
	M.env.run("mkdir -p /etc/fleet /tmp/fleet && chmod 700 /etc/fleet")
	if opts.proxy_init then return M.proxy_init() end
	if opts.status then
		print(M.encode_json(M.status_info()))
		return 0
	end
	if opts.wifi_init then
		M.wifi_init(M.env.cursor())
		return 0
	end
	if opts.ota then return M.ota_run() end
	if opts.health then
		-- 顺带看一眼：同步或后台升级卡死了就结束掉
		reap(M.LOCK_DIR, M.LOCK_MAX.sync, "同步")
		reap(M.OTA_LOCK_DIR, M.LOCK_MAX.ota, "升级")
		if not lock(M.HEALTH_LOCK_DIR, M.LOCK_MAX.health, "每分钟检查") then return 0 end
		local ok, err = pcall(M.health_run)
		unlock(M.HEALTH_LOCK_DIR)
		if not ok then
			M.env.log("温度/屏幕检查出错：" .. tostring(err))
			return 1
		end
		return err or 0
	end
	reap(M.HEALTH_LOCK_DIR, M.LOCK_MAX.health, "每分钟检查")
	return sync(opts) or 0
end

if not FLEET_AGENT_LIBRARY then
	os.exit(M.main(arg))
end
return M
