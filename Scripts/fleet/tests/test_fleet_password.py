"""1.4.7：统一的初始密码、客户在上网设置页改 WiFi 和管理密码、国产安卓的联网探测（只截 80 端口）。

运行：python3 -m unittest discover -s Scripts/fleet/tests -v
"""

import hashlib
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from harness import AgentHarness  # noqa: E402
from test_fleet_setup import SetupHarness  # noqa: E402

DEFAULT = "87654321"  # 固件带的统一初始密码（故意和假 UCI 里的 WiFi 密码 12345678 不一样）
DEFAULT_FILE = "/etc/fleet/wifi-default"
PASS_FILE = "/etc/fleet/setup-pass"
VENDOR_HOSTS = ["connectivitycheck.platform.hicloud.com", "connectivitycheck.cbg-app.huawei.com",
                "connectivitycheck.platform.hihonorcloud.com", "connect.rom.miui.com",
                "conn1.oppomobile.com", "conn2.oppomobile.com", "wifi.vivo.com.cn"]


def fake_sha(cmd):
    arg = cmd.split("printf '%s' ", 1)[1].rsplit(" | sha256sum", 1)[0]
    if arg.startswith("'") and arg.endswith("'"):
        arg = arg[1:-1].replace("'\\''", "'")
    return hashlib.sha256(arg.encode()).hexdigest() + "  -\n"


class WifiDefaultTests(unittest.TestCase):
    def setUp(self):
        self.h = AgentHarness()
        self.h.exec_map["sha256sum"] = fake_sha
        self.h.files["/sys/class/net/br-lan/address"] = "dc:d8:7c:4b:53:11\n"

    def radio(self):
        """5G 的那个（主名字）；2.4G 的名字是主名字加 -2.4G，见 radio24。"""
        return [s for s in self.h.uci("wireless") if s.get(".type") == "wifi-iface" and s.get("device") == "radio1"][0]

    def radio24(self):
        return [s for s in self.h.uci("wireless") if s.get(".type") == "wifi-iface" and s.get("device") == "radio0"][0]

    def test_factory_wifi_uses_the_shared_default_password(self):
        self.h.files[DEFAULT_FILE] = DEFAULT + "\n"
        self.h.files["/etc/fleet/wifi-seed"] = "s" * 32  # 有种子也是统一密码优先
        self.h.set_uci("fleet", "main", "wifi", "pending")
        self.assertTrue(self.h.M.wifi_apply(self.h.cursor))
        self.assertEqual((self.radio()["ssid"][-7:], self.radio()["key"]), ("-4B5311", DEFAULT))
        self.assertEqual((self.radio24()["ssid"][-12:], self.radio24()["key"]), ("-4B5311-2.4G", DEFAULT))
        self.assertEqual(self.h.uci_section("fleet", "main")["wifi"], "default")

    def test_without_default_file_each_router_gets_its_own_password(self):
        self.h.files["/etc/fleet/wifi-seed"] = "s" * 32
        self.h.set_uci("fleet", "main", "wifi", "pending")
        self.assertTrue(self.h.M.wifi_apply(self.h.cursor))
        self.assertEqual(len(self.radio()["key"]), 10)
        self.assertEqual(self.h.uci_section("fleet", "main")["wifi"], "auto")

    def test_bad_default_file_is_ignored(self):
        for bad in ("1234567", "has space1", "quote'12345", "x" * 64):
            self.h.files[DEFAULT_FILE] = bad + "\n"
            self.assertIsNone(self.h.M.wifi_default(), bad)

    def test_customer_changes_wifi(self):
        c = self.h.cursor
        self.assertEqual(self.h.M.wifi_set(c, "我家的网", "My-Home#2026"), True)
        self.assertEqual((self.radio()["ssid"], self.radio()["key"]), ("我家的网", "My-Home#2026"))
        self.assertEqual((self.radio24()["ssid"], self.radio24()["key"]), ("我家的网-2.4G", "My-Home#2026"))
        self.assertEqual(self.h.uci_section("fleet", "main")["wifi"], "custom")
        # 改过以后不会被改回初始密码
        self.h.files[DEFAULT_FILE] = DEFAULT + "\n"
        self.assertFalse(self.h.M.wifi_apply(c))
        self.assertEqual(self.radio()["key"], "My-Home#2026")

    def test_customer_wifi_is_validated(self):
        c = self.h.cursor
        before = self.radio()["key"]
        for ssid, key in (("", "12345678"), ("x" * 33, "12345678"), ("ok", "1234567"), ("ok", "has space1"),
                          ("ok", "quote'1234"), ("ok", "x" * 64), ("bad'name", "12345678"), (" lead", "12345678")):
            ok, why = self.h.M.wifi_set(c, ssid, key)
            self.assertFalse(ok, (ssid, key))
            self.assertTrue(why)
        self.assertEqual(self.radio()["key"], before)


class SetupPasswordTests(unittest.TestCase):
    def setUp(self):
        self.h = SetupHarness()
        self.h.a.exec_map["sha256sum"] = fake_sha
        self.h.a.files[DEFAULT_FILE] = DEFAULT + "\n"

    def test_login_uses_the_default_password_not_the_wifi_key(self):
        code, res = self.h.call("login", body={"password": "12345678"})  # 现在的 WiFi 密码
        self.assertEqual((code, res["error"]), (401, "bad_password"))
        self.assertTrue(self.h.login(DEFAULT))
        code, res = self.h.call("status", method="GET")
        self.assertTrue(res["default_pass"])
        self.assertNotIn(DEFAULT, str(res))

    def test_without_default_file_the_wifi_key_still_logs_in(self):
        del self.h.a.files[DEFAULT_FILE]
        self.assertTrue(self.h.login("12345678"))
        code, res = self.h.call("status", method="GET")
        self.assertFalse(res["default_pass"])

    def test_change_password(self):
        tok = self.h.login(DEFAULT)
        other = self.h.login(DEFAULT)  # 另一台设备上也登录着
        code, res = self.h.call("password", body={"old": "wrong-old", "new": "NewPass#2026"}, auth=tok)
        self.assertEqual((code, res["error"]), (400, "password"))
        for bad in ("short", "has space1", "quote'1234"):
            code, res = self.h.call("password", body={"old": DEFAULT, "new": bad}, auth=tok)
            self.assertEqual(code, 400, bad)
        code, res = self.h.call("password", body={"old": DEFAULT, "new": "NewPass#2026"}, auth=tok)
        self.assertEqual(code, 200, res)
        stored = self.h.a.files[PASS_FILE]
        self.assertNotIn("NewPass#2026", stored)  # 只存加盐的哈希
        self.assertRegex(stored, r"^[0-9a-f]+:[0-9a-f]{64}\n$")
        # 现在这个登录还在，别的设备上的退出了
        self.assertEqual(self.h.call("wan", method="GET", auth=tok)[0], 200)
        self.assertEqual(self.h.call("wan", method="GET", auth=other)[0], 401)
        # 以后只认新密码
        code, res = self.h.call("login", body={"password": DEFAULT})
        self.assertEqual((code, res["error"]), (401, "bad_password"))
        self.assertTrue(self.h.login("NewPass#2026"))
        code, res = self.h.call("status", method="GET")
        self.assertFalse(res["default_pass"])

    def test_change_password_needs_login(self):
        code, res = self.h.call("password", body={"old": DEFAULT, "new": "NewPass#2026"})
        self.assertEqual(code, 401)
        self.assertNotIn(PASS_FILE, self.h.a.files)

    def test_wifi_view_and_change_need_login(self):
        self.assertEqual(self.h.call("wifi", method="GET")[0], 401)
        self.assertEqual(self.h.call("wifi", body={"ssid": "x", "key": "12345678"})[0], 401)
        tok = self.h.login(DEFAULT)
        code, res = self.h.call("wifi", method="GET", auth=tok)
        self.assertEqual(code, 200)
        self.assertEqual(sorted(res), ["ssid"])  # 密码不回显
        code, res = self.h.call("wifi", body={"ssid": "home", "key": "short"}, auth=tok)
        self.assertEqual((code, res["error"]), (400, "wifi"))
        code, res = self.h.call("wifi", body={"ssid": "home", "key": "Home-2026-ok"}, auth=tok)
        self.assertEqual(code, 200, res)
        radios = {s["device"]: (s["ssid"], s["key"]) for s in self.h.a.uci("wireless") if s.get(".type") == "wifi-iface"}
        self.assertEqual(radios, {"radio1": ("home", "Home-2026-ok"), "radio0": ("home-2.4G", "Home-2026-ok")})
        # 再打开，填好的是主名字（不带 -2.4G）
        self.assertEqual(self.h.call("wifi", method="GET", auth=tok)[1], {"ssid": "home"})
        # 改了 WiFi 密码，管理密码不跟着变
        self.assertTrue(self.h.login(DEFAULT))


class ProbeTests(unittest.TestCase):
    def setUp(self):
        self.h = AgentHarness()

    def test_chinese_android_probe_hosts_get_204(self):
        for host in VENDOR_HOSTS + ["connectivitycheck.android.com", "CONNECT.ROM.MIUI.COM:80"]:
            status, ctype, body = self.h.M.probe_response(host)
            self.assertEqual((status, body), (204, ""), host)

    def test_only_http_only_systems_are_pointed_at_the_router_by_dns(self):
        dns = self.h.to_py(self.h.M.PROBE_DOMAINS)
        nft = self.h.to_py(self.h.M.PROBE_NFT_DOMAINS)
        self.assertEqual(dns, ["captive.apple.com", "www.msftconnecttest.com", "www.msftncsi.com", "detectportal.firefox.com"])
        for host in VENDOR_HOSTS + ["www.gstatic.com", "connectivitycheck.gstatic.com", "clients3.google.com"]:
            self.assertIn(host, nft)
            self.assertNotIn(host, dns)
        self.assertEqual(set(dns) & set(nft), set())

    def test_old_dns_override_for_gstatic_is_removed_on_upgrade(self):
        c = self.h.cursor
        sec = [s for s in self.h.uci("dhcp") if s.get(".type") == "dnsmasq"][0][".name"]
        self.h.set_uci("dhcp", sec, "address", ["/www.gstatic.com/192.168.10.1", "/captive.apple.com/192.168.10.1",
                                               "/example.com/1.2.3.4"])
        self.assertTrue(self.h.M.ensure_portal_dns(c, "192.168.10.1"))
        got = [s for s in self.h.uci("dhcp") if s.get(".type") == "dnsmasq"][0]["address"]
        self.assertNotIn("/www.gstatic.com/192.168.10.1", got)
        self.assertEqual(got, ["/example.com/1.2.3.4"] + ["/%s/192.168.10.1" % d for d in self.h.to_py(self.h.M.PROBE_DOMAINS)])

    def nft_cmds(self):
        return [c for c in self.h.commands if c.startswith("nft -f")]

    def test_probe_nft_writes_dnsmasq_line_and_table_once(self):
        self.h.files["/etc/dnsmasq.conf"] = "# 自带的说明\nlog-queries\n"
        self.assertFalse(self.h.M.ensure_probe_nft(None))
        self.assertTrue(self.h.M.ensure_probe_nft("192.168.10.1"))  # dnsmasq 要重启
        conf = self.h.files["/etc/dnsmasq.conf"]
        lines = conf.splitlines()
        self.assertEqual(lines[:2], ["# 自带的说明", "log-queries"])
        self.assertEqual(len(lines), 3)
        self.assertTrue(lines[2].startswith("nftset=/connectivitycheck.gstatic.com/"))
        self.assertIn("/connect.rom.miui.com/", lines[2])
        self.assertTrue(lines[2].endswith("/4#inet#fleet_probe#hosts # fleet-probe"))
        cmds = self.nft_cmds()
        self.assertEqual(len(cmds), 1)
        self.assertIn('iifname "br-lan" ip daddr @hosts tcp dport 80 dnat ip to 192.168.10.1:81', cmds[0])
        self.assertNotIn("443", cmds[0])  # HTTPS 不碰
        # 表已经在了：不重复建，dnsmasq 也不用再重启
        self.h.exec_map["nft list table inet fleet_probe"] = "... dnat ip to 192.168.10.1:81 ..."
        self.assertFalse(self.h.M.ensure_probe_nft("192.168.10.1"))
        self.assertEqual(len(self.nft_cmds()), 1)
        self.assertEqual(self.h.files["/etc/dnsmasq.conf"], conf)

    def test_probe_nft_follows_lan_address_and_replaces_stale_line(self):
        self.h.files["/etc/dnsmasq.conf"] = "nftset=/old.example/4#inet#fleet_probe#hosts # fleet-probe\n"
        self.h.exec_map["nft list table inet fleet_probe"] = "... dnat ip to 192.168.10.1:81 ..."
        self.assertTrue(self.h.M.ensure_probe_nft("192.168.2.1"))
        lines = self.h.files["/etc/dnsmasq.conf"].splitlines()
        self.assertEqual(len(lines), 1)
        self.assertNotIn("old.example", lines[0])
        self.assertIn("dnat ip to 192.168.2.1:81", self.nft_cmds()[0])

    def test_health_sets_up_probe_and_restarts_dnsmasq_once(self):
        lan = [{".name": "lan", ".type": "interface", "proto": "static", "ipaddr": "192.168.10.1"}]
        self.h.cursor.committed["network"] = self.h.to_lua(lan)
        self.h.cursor.staged["network"] = self.h.to_lua(lan)
        self.h.exec_map["tailscale status --json"] = "{}"
        self.h.main("--health")
        self.assertIn("# fleet-probe", self.h.files.get("/etc/dnsmasq.conf", ""))
        self.assertEqual(len(self.nft_cmds()), 1)


if __name__ == "__main__":
    unittest.main()
