"""设备环境检测补齐 + 一键设置脚本测试。

运行：python3 -m unittest discover -s Scripts/fleet/tests -v
"""

import json
import os
import re
import shutil
import subprocess
import unittest

from harness import AgentHarness
from test_fleet_setup import SetupHarness

HERE = os.path.dirname(os.path.abspath(__file__))
FLEET = os.path.join(HERE, "..")


def read(*parts):
    with open(os.path.join(FLEET, *parts), encoding="utf-8") as f:
        return f.read()


class TzProfileTests(unittest.TestCase):
    def test_all_plan_zones_mapped(self):
        h = AgentHarness()
        expect = {
            "America/Los_Angeles": "Pacific Standard Time",
            "America/Denver": "Mountain Standard Time",
            "America/Chicago": "Central Standard Time",
            "America/New_York": "Eastern Standard Time",
            "America/Phoenix": "US Mountain Standard Time",
            "America/Anchorage": "Alaskan Standard Time",
            "Pacific/Honolulu": "Hawaiian Standard Time",
            "America/Vancouver": "Pacific Standard Time",
            "America/Edmonton": "Mountain Standard Time",
            "America/Regina": "Canada Central Standard Time",
            "America/Winnipeg": "Central Standard Time",
            "America/Toronto": "Eastern Standard Time",
            "America/Halifax": "Atlantic Standard Time",
            "America/St_Johns": "Newfoundland Standard Time",
            "Asia/Shanghai": "China Standard Time",
        }
        for zone, win in expect.items():
            p = h.to_py(h.M.tz_profile(zone))
            self.assertEqual(p["win"], win, zone)
            self.assertTrue(p["city"], zone)
        for bad in ("Europe/London", "", None, 5, 'America/Los_Angeles"; rm -rf /'):
            self.assertIsNone(h.M.tz_profile(bad), repr(bad))

    def test_portal_status_new_fields(self):
        h = AgentHarness()
        h.files["/etc/fleet/state.json"] = json.dumps({
            "status": "active", "chain": "ok", "egress": "203.0.113.50",
            "tz_zone": "America/Los_Angeles", "tz_label": "UTC-8"})
        h.files["/proc/net/arp"] = (
            "IP address       HW type     Flags       HW address            Mask     Device\n"
            "192.168.10.50    0x1         0x2         aa:bb:cc:dd:ee:01     *        br-lan\n")
        h.files["/tmp/dhcp.leases"] = "1800003600 aa:bb:cc:dd:ee:01 192.168.10.50 MyLaptop 01:aa\n"
        info = h.to_py(h.M.portal_status("192.168.10.50"))
        self.assertEqual(info["exit_city"], "洛杉矶")
        self.assertEqual(info["tz_iana"], "America/Los_Angeles")
        self.assertEqual(info["tz_windows"], "Pacific Standard Time")
        self.assertEqual(info["target_lang"], "en-US")
        self.assertEqual(info["target_langs"], "en-US,zh-CN")
        self.assertEqual(info["client_mac"], "aa:bb:cc:dd:ee:01")
        self.assertEqual(info["client_name"], "MyLaptop")
        # 认不出设备 / 没时区：空值，不报错
        info = h.to_py(h.M.portal_status("192.168.10.99"))
        self.assertEqual((info["client_mac"], info["client_name"]), ("", ""))
        h.files["/etc/fleet/state.json"] = "{}"
        info = h.to_py(h.M.portal_status())
        self.assertEqual((info["exit_city"], info["tz_windows"]), ("", ""))


class DeviceSetupTests(unittest.TestCase):
    def setUp(self):
        self.h = SetupHarness()
        # 模板装进假文件系统（真机上由 Fleet.sh 装到这个路径）
        self.h.a.files["/usr/share/fleet/device-setup/windows.cmd"] = read("device-setup", "windows.cmd")
        self.h.a.files["/usr/share/fleet/device-setup/mac.command"] = read("device-setup", "mac.command")
        self.h.a.files["/etc/fleet/state.json"] = json.dumps({"tz_zone": "America/Los_Angeles"})

    def setup(self, **query):
        out = self.h.S.device_setup(self.h.a.to_lua(query))
        code, res = out[0], out[1]
        raw = out[2] if len(out) > 2 else None
        return code, self.h.a.to_py(res), self.h.a.to_py(raw) if raw else None

    def test_windows_preset_snapshot(self):
        code, _, raw = self.setup(os="windows", tz="America/Los_Angeles", lang="en-US", mode="preset")
        self.assertEqual(code, 200)
        body = raw["body"]
        for line in ('$IanaTz   = "America/Los_Angeles"', '$WinTz    = "Pacific Standard Time"',
                     '$Mode     = "preset"', "Set-TimeZone", "Set-WinUserLanguageList",
                     "DefaultGeolocationSetting", "disable_non_proxied_udp", "DnsOverHttpsMode",
                     "device-setup-backup.json", "device-setup-undo.cmd", "由组织管理"):
            self.assertIn(line, body)
        self.assertNotIn("{{", body)
        # 浏览器策略写 HKLM 机器策略（HKCU Policies 被 ACL 锁住，普通用户写不进去），
        # 失败如实报 [失败]，不许假成功；装机地区修复也在模板里
        for line in ("HKLM:\\Software\\Policies\\Google\\Chrome",
                     "HKLM:\\Software\\Policies\\Microsoft\\Edge",
                     "ApplicationLocaleValue", "DeviceRegion", "装机地区",
                     "[失败] 浏览器策略没写成", "-EncodedCommand"):
            self.assertIn(line, body)
        self.assertNotIn('foreach ($pol in @("HKCU:', body)
        # cmd.exe 只认 CRLF：LF 的 .cmd 双击会一闪而过、什么都不显示
        self.assertIn("\r\n", body)
        self.assertNotIn("\n", body.replace("\r\n", ""))
        self.assertIn("device-setup.cmd", raw["disposition"])

    def test_windows_fix_lang_still_elevates_for_policies(self):
        # fix 只勾 lang 也要走管理员段：浏览器策略每次都写、且写 HKLM 要管理员
        code, _, raw = self.setup(os="windows", tz="America/Los_Angeles", lang="en-US",
                                  mode="fix", items="lang")
        self.assertEqual(code, 200)
        body = raw["body"]
        self.assertIn("HKLM:\\Software\\Policies\\Google\\Chrome", body)
        self.assertNotIn('if ((Want "tz") -or (Want "geo"))', body)

    def test_mac_fix_snapshot(self):
        code, _, raw = self.setup(os="mac", mode="fix", items="tz,geo")  # tz 缺省用路由器时区
        self.assertEqual(code, 200)
        body = raw["body"]
        for line in ('IANA_TZ="America/Los_Angeles"', 'MODE="fix"', 'FIX_ITEMS="tz,geo"',
                     "systemsetup -settimezone", "AppleLanguages", "com.google.Chrome",
                     "Privacy_LocationServices", "手动", "device-setup-undo.command"):
            self.assertIn(line, body)
        self.assertNotIn("{{", body)
        self.assertIn("device-setup.command", raw["disposition"])

    def test_whitelist_rejects_injection(self):
        bad = [
            {"os": "linux"},
            {"os": "windows", "tz": "Europe/London"},
            {"os": "windows", "tz": 'America/Los_Angeles"; calc; "'},
            {"os": "windows", "tz": "America/Los_Angeles", "lang": "zh-CN"},
            {"os": "windows", "tz": "America/Los_Angeles", "lang": 'en-US"; calc'},
            {"os": "windows", "tz": "America/Los_Angeles", "mode": "all"},
            {"os": "windows", "tz": "America/Los_Angeles", "mode": "fix"},  # fix 没给 items
            {"os": "windows", "tz": "America/Los_Angeles", "mode": "fix", "items": "tz,rm"},
            {"os": "mac", "tz": "America/Los_Angeles", "mode": "fix", "items": "$(reboot)"},
            {},
        ]
        for q in bad:
            code, res, raw = self.setup(**q)
            self.assertEqual(code, 400, q)
            self.assertIsNone(raw, q)

    def test_no_network_in_scripts(self):
        for name in ("windows.cmd", "mac.command"):
            body = read("device-setup", name)
            for token in ("http://", "https://", "Invoke-WebRequest", "curl ", "wget "):
                self.assertNotIn(token, body, name)

    def test_cgi_portal_status_and_device_setup(self):
        # CGI 路径：action 带连字符也要认（以前正则不认连字符，portal-status 解析不出来）
        h = self.h
        env = {"REQUEST_METHOD": "GET", "QUERY_STRING": "a=portal-status",
               "HTTP_HOST": "192.168.10.1", "REMOTE_ADDR": "192.168.10.50"}
        out = []
        h.S.env.getenv = lambda name: env.get(name)
        h.S.env.write_stdout = out.append
        h.S.cgi()
        head, body = out[0].split("\r\n\r\n", 1)
        self.assertTrue(head.startswith("Status: 200 OK"), head)
        self.assertEqual(json.loads(body)["tz_windows"], "Pacific Standard Time")
        env["QUERY_STRING"] = "a=device-setup&os=mac&tz=America%2FLos_Angeles&mode=preset"
        h.S.cgi()
        head, body = out[1].split("\r\n\r\n", 1)
        self.assertTrue(head.startswith("Status: 200 OK"), head)
        self.assertIn('Content-Disposition: attachment; filename="device-setup.command"', head)
        self.assertIn('IANA_TZ="America/Los_Angeles"', body)


class PortalPageTests(unittest.TestCase):
    def test_new_checks_present_and_old_kept(self):
        html = read("portal.html")
        ids = re.findall(r'\{ id: "([\w-]+)"', html)
        self.assertEqual(len(ids), 29)  # 原 23 项 + 新增 6 项
        for new in ("exit-geo", "device", "clock", "geo", "storage", "client-id"):
            self.assertIn(new, ids)
        for old in ("egress", "exit-svc", "dns-exit", "udp-exit", "tz", "lang", "locale",
                    "webrtc", "ipv6", "lan", "doh", "canvas", "webgl", "screen", "hw",
                    "fonts", "trace", "webdriver", "proxy-hdr", "proxy", "expire", "block", "fw"):
            self.assertIn(old, ids)
        # 定位只查状态，不请求定位；预设入口和修复按钮都在
        self.assertIn('permissions.query({ name: "geolocation" })', html)
        self.assertNotIn("getCurrentPosition", html)
        self.assertIn("一键设置这台电脑", html)
        self.assertIn("下载修复脚本", html)
        self.assertIn("SHA256", html)

    @unittest.skipUnless(shutil.which("node"), "需要 node 跑页面纯函数")
    def test_pure_js_logic(self):
        html = read("portal.html")
        pure = html.split("// __PURE_START__")[1].split("// __PURE_END__")[0]
        js = pure + r"""
const assert = require("assert");
let p = parseUA("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/130.0.0.0 Safari/537.36");
assert.deepStrictEqual(p, {device:"电脑", os:"Windows 10/11", browser:"Chrome 130"});
p = parseUA("Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605 Version/17.0 Safari/604");
assert.strictEqual(p.device, "手机"); assert.strictEqual(p.os, "iOS");
assert.strictEqual(desktopOS("Mozilla/5.0 (Windows NT 10.0)"), "windows");
assert.strictEqual(desktopOS("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)"), "mac");
assert.strictEqual(desktopOS("Mozilla/5.0 (iPhone; CPU iPhone OS 17_0)"), "");
assert.strictEqual(desktopOS("Mozilla/5.0 (Linux; Android 14; Pixel) Mobile"), "");
assert.strictEqual(langVerdict(["en-US","zh-CN"], "US").st, "ok");   // 中文第二没问题
assert.strictEqual(langVerdict(["zh-CN","en-US"], "US").st, "fail");
assert.strictEqual(langVerdict(["en"], "US").st, "ok");
assert.strictEqual(langVerdict(["en-US"], "").st, "unknown");
assert.strictEqual(clockVerdict(60000).st, "ok");
assert.strictEqual(clockVerdict(10*60000).st, "warn");
assert.strictEqual(clockVerdict(null).st, "unknown");
assert.strictEqual(geoVerdict("granted").st, "warn");
assert.strictEqual(geoVerdict("denied").st, "ok");
assert.strictEqual(geoVerdict("prompt").st, "ok");
assert.strictEqual(geoVerdict(null).st, "unknown");
console.log("PURE_OK");
"""
        r = subprocess.run(["node", "-e", js], capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("PURE_OK", r.stdout)


if __name__ == "__main__":
    unittest.main()
