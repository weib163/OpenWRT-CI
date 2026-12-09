"""fleet-agent（路由器同步脚本）测试：用 Lua 5.1（和 OpenWrt 同版本）跑真实脚本，UCI 和命令执行用假的；
下发服务的回复用 fixtures/server_responses.json（由私有仓库的服务器代码生成，那边有测试保证两边一致）。

运行：python3 -m unittest discover -s Scripts/fleet/tests -v
需要：pip install lupa
"""

import base64
import copy
import hashlib
import json
import os
import re
import sys
import unittest
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from harness import AGENT, TS_STATUS, AgentHarness, load_fixtures  # noqa: E402

FX = load_fixtures()
BUILD_OLD = "26.11.20-10.00.00"
FW_OLD = "1.1.0-26.11.20"
BOARD = "jdcloud,re-cs-02"
# 脚本自己的版本号（每次发版都改，测试跟着脚本走，不再写死）
with open(AGENT, encoding="utf-8") as _f:
    AGENT_VERSION = re.search(r'^M\.VERSION = "([0-9.]+)"', _f.read(), re.M).group(1)
PUB = "untrusted comment: fleet firmware signing key public key\nRWQf6LRCGA9i5yJJmB0uO6gNhGeM6A1CLMNHnPeUX4s4lh7Qz7QzQ9wz\n"


def resp(name):
    return copy.deepcopy(FX[name])


class ValidateTests(unittest.TestCase):
    def setUp(self):
        self.h = AgentHarness()

    def test_accepts_real_server_output(self):
        cfg, err = self.h.validate(resp("active"))
        self.assertIsNotNone(cfg, err)
        py = self.h.to_py(cfg)
        self.assertEqual(len(py["nodes"]), 2)
        self.assertEqual(py["direct"], ["hs.example.com", "198.51.100.7"])
        self.assertEqual((py["udp"], py["global"], py["has_residential"], py["expire_at"]), (True, False, True, 1798761600))
        self.assertEqual(py["timezone"], {"zone": "America/Los_Angeles", "posix": "PST8PDT,M3.2.0,M11.1.0", "label": "UTC-8"})
        self.assertEqual([f["name"] for f in py["pay"]["files"]], ["wechat.png", "alipay.jpg", "service.png"])
        self.assertIn("fleet-help", py["pay"]["contact"])
        for name in ("pending", "expired", "limited", "disabled", "no_nodes", "unchanged", "active_no_udp",
                     "active_global", "noip", "active_plain", "active_half_hour_tz", "notice"):
            self.assertIsNotNone(self.h.validate(resp(name))[0], name)
        # 到期、待开通的回复也带收款码、到期时间、时区（客户最需要看到收款码）
        exp = self.h.to_py(self.h.validate(resp("expired"))[0])
        self.assertEqual((exp["expire_at"], exp["timezone"]["zone"], len(exp["pay"]["files"])),
                         (1798761600, "America/Los_Angeles", 3))
        self.assertEqual(len(self.h.to_py(self.h.validate(resp("pending"))[0])["pay"]["files"]), 3)

    def test_rejects_bad_or_malicious_fields(self):
        good = resp("active")
        mutations = [
            ("address", "1.2.3.4; rm -rf /"), ("address", "evil'host"), ("address", "2001:db8::1"), ("port", 0),
            ("port", 70000), ("port", "443x"), ("uuid", "not-a-uuid"), ("protocol", "vmess"), ("transport", "grpc"),
            ("tls", False), ("public_key", "abc'def"), ("short_id", "zz"), ("sni", "bad host"),
            ("flow", "xtls-rprx-direct"), ("id", "../etc"), ("id", "x" * 30),
        ]
        for key, value in mutations:
            r = copy.deepcopy(good)
            r["nodes"][0][key] = value
            cfg, err = self.h.validate(r)
            self.assertIsNone(cfg, "%s=%r 应该被拒绝" % (key, value))
        bad_ws = copy.deepcopy(good)
        bad_ws["nodes"][1]["ws_path"] = "/a b'"
        self.assertIsNone(self.h.validate(bad_ws)[0])
        for top in ({"status": "hacked"}, {"status": "active", "udp": "yes", "nodes": good["nodes"]},
                    {"status": "active", "nodes": []}, {"status": "active", "version": "zz!", "nodes": good["nodes"]},
                    dict(good, direct=["ok.com", "bad entry"]), dict(good, auto={"url": "file:///etc/shadow"}),
                    dict(good, has_residential=1), dict(good, **{"global": "true"}), dict(good, expire_at=-5)):
            self.assertIsNone(self.h.validate(top)[0], str(top)[:80])

    def test_timezone_and_pay_validation(self):
        good = resp("active")
        bad_tz = [("zone", "America/New York"), ("zone", "a;reboot"), ("zone", "../../etc/passwd"), ("zone", "x" * 50),
                  ("posix", "PST8PDT; reboot"), ("posix", "EST5EDT\n"), ("posix", ""), ("label", "utc-8"),
                  ("label", "UTC-8 SET"), ("zone", None)]
        for key, value in bad_tz:
            r = copy.deepcopy(good)
            if value is None:
                del r["timezone"][key]
            else:
                r["timezone"][key] = value
            self.assertIsNone(self.h.validate(r)[0], "timezone.%s=%r 应该被拒绝" % (key, value))
        bad_pay = [("version", "XYZ"), ("version", ""), ("text", "a\x01b"), ("text", "x" * 1501), ("files", "a.png"),
                   ("contact", "a\x02"), ("contact", "x" * 601), ("contact", 5),
                   ("files", [{"name": "x.png", "sha256": "0" * 64, "size": 1}] * 5)]
        for key, value in bad_pay:
            r = copy.deepcopy(good)
            r["pay"][key] = value
            self.assertIsNone(self.h.validate(r)[0], "pay.%s=%r 应该被拒绝" % (key, str(value)[:30]))
        for key, value in (("name", "../shadow.png"), ("name", "qr.gif"), ("name", "a b.png"), ("sha256", "abc"),
                           ("size", 0), ("size", 2 * 1024 * 1024), ("size", "big")):
            r = copy.deepcopy(good)
            r["pay"]["files"][0][key] = value
            self.assertIsNone(self.h.validate(r)[0], "pay.files.%s=%r 应该被拒绝" % (key, value))
        # 说明文字可以换行，中文按字节算
        r = copy.deepcopy(good)
        r["pay"]["text"] = "第一行\n第二行" * 40
        self.assertIsNotNone(self.h.validate(r)[0])
        half = self.h.to_py(self.h.validate(resp("active_half_hour_tz"))[0])["timezone"]
        self.assertEqual(half["label"], "UTC-3:30")
        # 校验后的结果再校验一次也要通过（last.json 存的就是它）
        cfg, _ = self.h.validate(good)
        self.assertEqual(self.h.to_py(self.h.M.validate(cfg)), self.h.to_py(cfg))

    def test_old_residential_field_is_ignored(self):
        old = dict(resp("active"), residential={"server": "203.0.113.9", "port": 1080, "username": "bob",
                                                 "password": "s3cret", "udp": True}, on_expire="direct")
        cfg, err = self.h.validate(old)
        self.assertIsNotNone(cfg, err)
        self.assertNotIn("residential", self.h.to_py(cfg))
        self.h.handle(old)
        text = self.h.files["/etc/fleet/proxy.json"]
        self.assertNotIn("s3cret", text)  # 住宅 IP 的账号密码绝不进路由器
        self.assertNotIn('"socks"', text)

    def test_long_interval_is_capped(self):
        r = resp("active")
        r["auto"]["interval"] = "2h"
        cfg, _ = self.h.validate(r)
        self.assertEqual(self.h.to_py(cfg)["auto"]["interval"], "30m")

    def test_remark_cleaning_keeps_utf8_valid(self):
        cleaned = self.h.M.clean_remark("菲律宾" * 40 + "'\"\x01", "fallback")
        cleaned.encode("utf-8")
        self.assertNotIn("'", cleaned)
        self.assertLessEqual(len(cleaned.encode("utf-8")), 96)

    def test_hostname_rules(self):
        M = self.h.M
        self.assertTrue(M.is_hostname("cdn.example.com"))
        self.assertFalse(M.is_hostname("1.2.3.4"))  # 是 IP 不是域名
        self.assertFalse(M.is_node_address("2001:db8::1"))
        self.assertTrue(M.is_node_address("203.0.113.10"))

    def vo(self, o, board):
        res = self.h.M.validate_ota(self.h.to_lua(o), board)
        return res if isinstance(res, tuple) else (res, None)

    def test_ota_validation(self):
        good = resp("ota")
        o, err = self.vo(good, BOARD)
        self.assertIsNotNone(o, err)
        for key, value in (("version", "latest"), ("board", "jdcloud,re-ss-01"), ("url", "/ota/../../etc/shadow"),
                           ("url", "http://evil.example/fw.bin"), ("sig", "/ota/x.sig"), ("sha256", "abc"),
                           ("size", 10), ("size", 10 ** 10)):
            bad = dict(good, **{key: value})
            o, err = self.vo(bad, BOARD)
            self.assertIsNone(o, "%s=%r 应该被拒绝" % (key, value))
        other = dict(good, url=good["url"].replace("26.11.24-01.23.45/", "26.11.25-00.00.00/"))
        self.assertIsNone(self.vo(other, BOARD)[0])  # 路径里的版本要和 version 一致
        self.assertIsNone(self.vo(good, "")[0])


def outbound(conf, tag):
    return [o for o in conf["outbounds"] if o["tag"] == tag][0]


class ProxyTests(unittest.TestCase):
    """生成的 sing-box 配置：链路、国内直连、断网保护、DNS。"""

    def setUp(self):
        self.h = AgentHarness()

    def handle(self, name, state=None):
        return self.h.to_py(self.h.handle(resp(name), state))

    def test_vpn(self):
        res = self.handle("active")
        self.assertEqual((res["mode"], res["proxy"]), ("vpn", True))
        conf = self.h.proxy()
        tun = conf["inbounds"][0]
        self.assertEqual((tun["type"], tun["auto_route"], tun["auto_redirect"], tun["include_interface"]),
                         ("tun", True, True, ["br-lan"]))
        self.assertIn("100.64.0.0/10", tun["route_exclude_address"])  # Tailscale 不进代理
        reality = outbound(conf, "node_haaaaaaaa11")
        self.assertEqual((reality["server"], reality["server_port"], reality["uuid"], reality["flow"]),
                         ("203.0.113.10", 443, FX["vless_id"], "xtls-rprx-vision"))
        self.assertEqual(reality["tls"], {"enabled": True, "server_name": "www.microsoft.com",
                                          "utls": {"enabled": True, "fingerprint": "chrome"},
                                          "reality": {"enabled": True, "public_key": FX["public_key"],
                                                      "short_id": "a1b2c3d4"}})
        ws = outbound(conf, "node_hbbbbbbbb22")
        self.assertEqual(ws["transport"], {"type": "ws", "path": "/ws-9f3k", "max_early_data": 2048,
                                           "early_data_header_name": "Sec-WebSocket-Protocol",
                                           "headers": {"Host": "cdn.example.com"}})
        self.assertEqual(ws["tls"]["alpn"], ["http/1.1"])  # WebSocket 不能协商成 h2
        vpn = outbound(conf, "vpn")
        self.assertEqual((vpn["type"], vpn["outbounds"], vpn["interval"]),
                         ("urltest", ["node_haaaaaaaa11", "node_hbbbbbbbb22"], "3m"))
        # 住宅 IP 在服务器上转：路由器里没有 SOCKS 出站、没有住宅 IP 的账号密码
        self.assertEqual([o["type"] for o in conf["outbounds"]], ["direct", "vless", "vless", "urltest"])
        route = conf["route"]
        self.assertEqual(route["final"], "vpn")  # 海外只有这一条路，没有直连
        self.assertNotIn({"action": "reject"}, route["rules"])
        self.assertIn({"ip_cidr": ["::/0"], "action": "reject"}, route["rules"])  # IPv6 一律不走
        self.assertIn({"rule_set": ["geosite-cn", "geoip-cn"], "action": "route", "outbound": "direct"}, route["rules"])
        self.assertIn({"domain_suffix": ["hs.example.com"], "action": "route", "outbound": "direct"}, route["rules"])
        self.assertIn({"ip_cidr": ["198.51.100.7"], "action": "route", "outbound": "direct"}, route["rules"])
        self.assertEqual([r["path"] for r in route["rule_set"]],
                         ["/usr/share/fleet/geosite-cn.srs", "/usr/share/fleet/geoip-cn.srs"])
        dns = conf["dns"]
        self.assertEqual((dns["final"], dns["strategy"]), ("remote", "ipv4_only"))
        remote = [x for x in dns["servers"] if x["tag"] == "remote"][0]
        # 海外域名经 VPN 用 DoH 去查：服务器把它和数据一起转到住宅 IP
        self.assertEqual((remote["type"], remote["server"], remote["detour"]), ("https", "1.1.1.1", "vpn"))
        self.assertIn({"rule_set": ["geosite-cn"], "action": "route", "server": "local"}, dns["rules"])
        self.assertTrue(any(i["tag"] == "probe-in" and i["listen"] == "127.0.0.1" for i in conf["inbounds"]))
        # 配置里有 VLESS 的 UUID：写完只给 root 读
        self.assertIn("chmod 600 /etc/fleet/proxy.json", self.h.commands)
        self.assertTrue(any(c.startswith("sing-box check -c /etc/fleet/proxy.json.new") for c in self.h.commands))

    def test_google_login_files_and_ip_check_sites_use_vpn(self):
        """1.4.24：谷歌登录页、验证码用的文件（www.gstatic.com、ssl.gstatic.com、recaptcha.net）和查出口 IP 的网站
        （ipinfo.io、ip.sb）在国内名单里，以前用家里宽带的中国 IP 去取。海外开通时走 VPN（DNS 也经 VPN 查），排在国内名单前面；
        没开通时不动：不拒绝，照国内名单直连，安卓和 Chrome 的联网检测照常。谷歌字体、联网检测不在里面。"""
        hosts = ["www.gstatic.com", "ssl.gstatic.com", "recaptcha.net", "ipinfo.io", "ip.sb"]
        self.handle("active")
        conf = self.h.proxy()
        rules = conf["route"]["rules"]
        # 走 VPN 的域名分几条规则（同出口锁定、苹果/微软/谷歌登录文件等），合并看
        vpn_rules = [r for r in rules if r.get("outbound") == "vpn" and "domain_suffix" in r]
        vpn_suffixes = [d for r in vpn_rules for d in r["domain_suffix"]]
        dns_suffixes = [d for r in conf["dns"]["rules"] if r.get("server") == "remote"
                        for d in r.get("domain_suffix", [])]
        for d in hosts:
            self.assertIn(d, vpn_suffixes)
            self.assertIn(d, dns_suffixes)
        for d in ("gstatic.com", "fonts.gstatic.com", "connectivitycheck.gstatic.com", "fonts.googleapis.com"):
            self.assertNotIn(d, vpn_suffixes)
        cn = [i for i, r in enumerate(rules) if r.get("rule_set")]
        host_rule = [r for r in vpn_rules if "www.gstatic.com" in r["domain_suffix"]][0]
        self.assertLess(rules.index(host_rule), cn[0])
        self.handle("expired")
        conf = self.h.proxy()
        for r in conf["route"]["rules"] + conf["dns"]["rules"]:
            for d in hosts:
                self.assertNotIn(d, r.get("domain_suffix", []))

    def test_no_stats_interface_without_the_feature(self):
        self.handle("active")
        self.assertNotIn("experimental", self.h.proxy())

    def test_stats_interface_only_when_sing_box_has_it(self):
        """1.4.29：按大类统计流量要开 sing-box 的统计接口（只听本机）。这个 sing-box 没带这个功能就不写，不然配置检查过不了。"""
        self.h.exec_map["sing-box version"] = "sing-box version 1.14.4\n\nEnvironment: go1.25 linux/arm64\nTags: with_gvisor,with_quic,with_clash_api,with_utls\n"
        self.handle("active")
        self.assertEqual(self.h.proxy()["experimental"], {"clash_api": {"external_controller": "127.0.0.1:7892"}})

    def test_probe_port_always_uses_vpn(self):
        """本机的检测口（查出口 IP、测海外延迟）一律走 VPN，排在所有直连规则前面。
        以前它也照国内名单分流：诊断里拿 www.gstatic.com 测“海外”，这个域名在国内名单里（谷歌在国内有服务器），
        实际走的是家里宽带直连，一百多毫秒；管理页上经整条线路测的是一秒左右，两个数对不上。"""
        want = {"inbound": ["probe-in"], "action": "route", "outbound": "vpn"}
        for name in ("active", "active_global", "active_no_udp", "active_plain"):
            self.handle(name)
            rules = self.h.proxy()["route"]["rules"]
            self.assertIn(want, rules, name)
            at = rules.index(want)
            direct = [i for i, r in enumerate(rules) if r.get("outbound") == "direct"]
            self.assertTrue(direct and at < min(direct), name)       # 在国内名单、直连名单、更新直连这些前面
            self.assertLess(rules.index({"ip_cidr": ["::/0"], "action": "reject"}), at)  # IPv6 还是先拒绝
        # 海外没开通（到期）：没有检测口，也没有这条规则（没有 vpn 这个出口，写了配置会不合法）
        self.handle("expired")
        conf = self.h.proxy()
        self.assertNotIn(want, conf["route"]["rules"])
        self.assertFalse([i for i in conf["inbounds"] if i["tag"] == "probe-in"])

    def test_udp_switch(self):
        self.handle("active")
        self.assertNotIn({"network": ["udp"], "action": "reject"}, self.h.proxy()["route"]["rules"])
        self.handle("active_no_udp")
        self.assertEqual(self.h.proxy()["route"]["rules"][-1], {"network": ["udp"], "action": "reject"})

    def test_domain_block_rule(self):
        # 平时（没说拦）：名单里的域名没有拒绝规则，照常走 VPN
        self.handle("active")
        conf = self.h.proxy()
        self.assertEqual(conf["route"]["final"], "vpn")
        self.assertFalse([r for r in conf["route"]["rules"]
                          if r.get("action") == "reject" and "domain_suffix" in r])
        # 服务器说了拦：名单里的域名在 DNS 和路由两层都拒绝，其他流量照常
        blocked = resp("active")
        blocked["domain_block"] = True
        blocked["domain_block_domains"] = ["claude.ai", "anthropic.com"]
        self.h.handle(blocked)
        conf = self.h.proxy()
        self.assertEqual(conf["route"]["final"], "vpn")
        self.assertIn({"domain_suffix": ["claude.ai", "anthropic.com"], "action": "reject"},
                      conf["route"]["rules"])
        self.assertIn({"domain_suffix": ["claude.ai", "anthropic.com"], "action": "reject"},
                      conf["dns"]["rules"])
        self.assertIn({"domain_suffix": ["hs.example.com"], "action": "route", "outbound": "direct"},
                      conf["route"]["rules"])  # 管理通道照样直连
        # 服务器只说了拦、没给名单：用固件里那份 16 个
        blocked2 = resp("active")
        blocked2["domain_block"] = True
        self.h.handle(blocked2)
        conf = self.h.proxy()
        rules = [r for r in conf["route"]["rules"]
                 if r.get("action") == "reject" and "domain_suffix" in r]
        self.assertEqual(len(rules), 1)
        self.assertEqual(len(rules[0]["domain_suffix"]), 16)
        self.assertIn("claude.ai", rules[0]["domain_suffix"])
        self.assertIn("fcmtoken.googleapis.com", rules[0]["domain_suffix"])

    def test_apple_microsoft_always_via_vpn(self):
        """1.4.13：苹果、微软一定走 VPN（国内名单里有它们的中国节点，以前会直连）；没开通时断开。"""
        self.handle("active")
        conf = self.h.proxy()
        rules = conf["route"]["rules"]
        pr = next(r for r in rules if "apple.com" in (r.get("domain_suffix") or []))
        self.assertEqual((pr["action"], pr["outbound"]), ("route", "vpn"))
        self.assertIn("microsoft.com", pr["domain_suffix"])
        self.assertNotIn("apple.com.cn", pr["domain_suffix"])
        self.assertNotIn("windowsupdate.com", pr["domain_suffix"])
        # 系统更新包照常直连（太费流量），而且在苹果微软那条前面
        up = next(r for r in rules if "windowsupdate.com" in (r.get("domain_suffix") or []))
        self.assertEqual(up["outbound"], "direct")
        self.assertIn("update.microsoft.com", up["domain_suffix"])
        self.assertIn("updates.cdn-apple.com", up["domain_suffix"])
        self.assertIn("iosapps.itunes.apple.com", up["domain_suffix"])      # App Store 下载应用
        self.assertIn("assets1.xboxlive.com", up["domain_suffix"])          # Xbox 游戏下载
        self.assertNotIn("icloud.com", up["domain_suffix"])                 # 登录、同步记录照旧走 VPN
        self.assertIn("icloud-content.com", up["domain_suffix"])            # iCloud 照片、备份的文件内容直连
        self.assertNotIn("icloud-content.com", pr["domain_suffix"])
        import re
        rx = re.compile(up["domain_regex"][0])
        self.assertTrue(rx.match("p55-content.icloud.com"))
        self.assertFalse(rx.match("p55-contacts.icloud.com"))
        self.assertFalse(rx.match("p55-content.icloud.com.evil.cn"))
        self.assertLess(rules.index(up), rules.index(pr))
        geo = next(i for i, r in enumerate(rules) if "rule_set" in r)
        self.assertLess(rules.index(pr), geo)                       # 在国内名单前面
        dr = conf["dns"]["rules"]
        dp = next(r for r in dr if "apple.com" in (r.get("domain_suffix") or []))
        self.assertEqual(dp["server"], "remote")                    # DNS 也经 VPN 查
        self.assertLess(dr.index(dp), next(i for i, r in enumerate(dr) if "rule_set" in r))
        # 联网检测照常：私有地址（captive.apple.com 解析到路由器）直连规则在它前面
        self.assertLess(next(i for i, r in enumerate(rules) if r.get("outbound") == "direct" and "ip_cidr" in r),
                        rules.index(pr))
        # 没开通（到期等）：跟海外一样断开，不直连
        self.handle("expired")
        conf = self.h.proxy()
        pr = next(r for r in conf["route"]["rules"] if "apple.com" in (r.get("domain_suffix") or []))
        self.assertEqual(pr["action"], "reject")

    def test_telegram_always_via_vpn(self):
        """1.4.14：Telegram 的域名和它自己的服务器 IP 段一定走 VPN（软件直接连 IP，不查域名）；没开通时断开。"""
        self.handle("active")
        rules = self.h.proxy()["route"]["rules"]
        d = next(r for r in rules if "t.me" in (r.get("domain_suffix") or []))
        ip = next(r for r in rules if "149.154.160.0/20" in (r.get("ip_cidr") or []))
        self.assertEqual((d["outbound"], ip["outbound"]), ("vpn", "vpn"))
        self.assertIn("telegram.org", d["domain_suffix"])
        geo = next(i for i, r in enumerate(rules) if "rule_set" in r)
        self.assertLess(rules.index(ip), geo)
        self.handle("expired")
        rules = self.h.proxy()["route"]["rules"]
        ip = next(r for r in rules if "149.154.160.0/20" in (r.get("ip_cidr") or []))
        self.assertEqual(ip["action"], "reject")

    def test_same_exit_domains_locked_to_vpn(self):
        """指定域名那组服务和关联的支付/风控/统计/验证码域名必须和主会话同一个出口：
        显式走 VPN，排在下发的直连名单和国内名单前面；没开通时断开，绝不直连。"""
        self.handle("active")
        conf = self.h.proxy()
        rules = conf["route"]["rules"]
        se = next(r for r in rules if "claude.ai" in (r.get("domain_suffix") or []))
        self.assertEqual((se["action"], se["outbound"]), ("route", "vpn"))
        for d in ("anthropic.com", "claude.com", "claudeusercontent.com", "claude.app",
                  "claudemcpcontent.com", "clau.de", "stripe.com", "stripe.network",
                  "intercom.io", "intercomcdn.com", "statsigapi.net", "sentry.io",
                  "datadoghq.com", "siftscience.com", "challenges.cloudflare.com",
                  "cloudflarechallenge.com"):
            self.assertIn(d, se["domain_suffix"])
        # 后缀匹配覆盖子域（r.stripe.com、api-iam.intercom.io、us.sentry.io 等不用单独列）
        self.assertNotIn("r.stripe.com", se["domain_suffix"])
        direct = next(r for r in rules if r.get("domain_suffix") == ["hs.example.com"])
        geo = next(i for i, r in enumerate(rules) if "rule_set" in r)
        self.assertLess(rules.index(se), rules.index(direct))   # 直连名单带不走
        self.assertLess(rules.index(se), geo)                   # 国内名单带不走
        dr = conf["dns"]["rules"]
        dse = next(r for r in dr if "claude.ai" in (r.get("domain_suffix") or []))
        self.assertEqual(dse["server"], "remote")               # DNS 也经 VPN 查
        # 没开通（到期等）：断开，不直连
        self.handle("expired")
        rules = self.h.proxy()["route"]["rules"]
        se = next(r for r in rules if "claude.ai" in (r.get("domain_suffix") or []))
        self.assertEqual(se["action"], "reject")

    def test_global_mode_sends_china_through_vpn_too(self):
        self.handle("active_global")
        conf = self.h.proxy()
        self.assertNotIn("rule_set", conf["route"])
        self.assertFalse([r for r in conf["route"]["rules"] if "rule_set" in r])
        self.assertFalse([r for r in conf["dns"]["rules"] if "rule_set" in r])
        self.assertEqual(conf["route"]["final"], "vpn")
        # 管理通道照样直连
        self.assertIn({"domain_suffix": ["hs.example.com"], "action": "route", "outbound": "direct"}, conf["route"]["rules"])

    def test_no_residential_or_not_active_blocks_overseas(self):
        for name in ("noip", "pending", "expired", "limited", "no_nodes", "disabled"):
            h = AgentHarness()
            res = h.to_py(h.handle(resp(name)))
            conf = h.proxy()
            self.assertEqual(res["mode"], "noip" if name == "noip" else "block", name)
            self.assertEqual(conf["route"]["rules"][-1], {"action": "reject"}, name)
            self.assertEqual(conf["dns"]["final"], "local", name)
            self.assertEqual([o["type"] for o in conf["outbounds"]], ["direct"], name)  # 没有节点、没有 UUID
            self.assertNotIn(FX["vless_id"], h.files["/etc/fleet/proxy.json"], name)
            self.assertIn({"rule_set": ["geosite-cn", "geoip-cn"], "action": "route", "outbound": "direct"},
                          conf["route"]["rules"])  # 国内照常
            self.assertIn({"domain_suffix": ["hs.example.com"], "action": "route", "outbound": "direct"},
                          conf["route"]["rules"])  # 管理通道照样直连

    def test_expired_or_disabled_drops_nodes_and_uuid(self):
        self.handle("active")
        for name in ("expired", "disabled"):
            self.handle(name)
            self.assertNotIn(FX["vless_id"], self.h.files["/etc/fleet/last.json"], name)
            self.assertNotIn(FX["vless_id"], self.h.files["/etc/fleet/proxy.json"], name)
            self.handle("active")
            self.assertIn(FX["vless_id"], self.h.files["/etc/fleet/proxy.json"])  # 续费后马上恢复

    def test_same_config_twice_does_not_write_flash(self):
        self.assertTrue(self.handle("active")["proxy"])
        writes = [c for c in self.h.commands if c.startswith("sing-box check")]
        res = self.handle("active")
        self.assertFalse(res["proxy"])
        self.assertFalse(res["dns"])
        self.assertEqual([c for c in self.h.commands if c.startswith("sing-box check")], writes)

    def test_check_failure_keeps_old_config(self):
        self.handle("active")
        before = self.h.files["/etc/fleet/proxy.json"]
        self.h.run_map["sing-box check"] = 1
        res = self.handle("active_no_udp")
        self.assertEqual((res["proxy"], res["code"]), (False, "proxy_check"))
        self.assertEqual(self.h.files["/etc/fleet/proxy.json"], before)
        self.assertNotIn("/etc/fleet/proxy.json.new", self.h.files)

    def test_tampered_config_is_rewritten(self):
        r = resp("active")
        self.h.handle(r)
        good = self.h.files["/etc/fleet/proxy.json"]
        self.h.files["/etc/fleet/proxy.json"] = good.replace('"reject"', '"route"')
        state = {"version": r["version"], "status": "active"}
        self.assertTrue(self.handle("unchanged", state)["proxy"])
        self.assertEqual(self.h.files["/etc/fleet/proxy.json"], good)

    def test_unchanged_without_last_config_asks_for_full(self):
        state = self.h.to_lua({"version": "abc", "status": "active"})
        res = self.h.M.handle(self.h.cursor, self.h.validate(resp("unchanged"))[0], state)
        self.assertEqual(self.h.to_py(res)["mode"], "block")
        self.assertIsNone(state["version"])

    def test_missing_rule_files(self):
        del self.h.files["/usr/share/fleet/geoip-cn.srs"]
        res = self.handle("active")
        self.assertEqual(res["code"], "no_rules")
        self.assertNotIn("rule_set", self.h.proxy()["route"])

    def test_dns_points_to_sing_box_and_management_stays_direct(self):
        res = self.handle("active")
        self.assertTrue(res["dns"])
        d = self.h.uci_section("dhcp", "cfg01411c")
        self.assertEqual(d["noresolv"], "1")
        self.assertEqual(d["server"][0], "127.0.0.1#1053")
        for domain in ("hs.example.com", "ntp.aliyun.com", "time1.cloud.tencent.com"):
            self.assertIn("/%s/223.5.5.5" % domain, d["server"])
        self.assertEqual(len(d["server"]), 1 + 3 * 2)
        # 有人改了 DNS：下一轮改回来
        self.h.set_uci("dhcp", "cfg01411c", "server", ["8.8.8.8"])
        self.assertTrue(self.handle("active")["dns"])
        self.assertEqual(self.h.uci_section("dhcp", "cfg01411c")["server"][0], "127.0.0.1#1053")

    def test_proxy_init_first_boot(self):
        self.assertEqual(self.h.main("--proxy-init"), 0)
        conf = self.h.proxy()
        self.assertEqual(conf["route"]["rules"][-1], {"action": "reject"})
        self.assertEqual(self.h.dnsmasq_restarts, 1)
        self.assertIn("chmod 700 /etc/fleet", " ".join(self.h.commands))
        # 已有配置：不动
        self.h.files["/etc/fleet/proxy.json"] = "{}"
        self.h.main("--proxy-init")
        self.assertEqual(self.h.files["/etc/fleet/proxy.json"], "{}")
        # 已有配置新版 sing-box 不认（升级后）：重新生成
        self.h.run_map["sing-box check -c /etc/fleet/proxy.json >"] = 1
        self.h.main("--proxy-init")
        self.assertNotEqual(self.h.files.get("/etc/fleet/proxy.json"), "{}")

    def test_proxy_init_after_upgrade_restores_vpn(self):
        r = resp("active")
        self.h.files["/etc/fleet/last.json"] = json.dumps(r)
        self.h.files["/etc/fleet/state.json"] = json.dumps({"status": "active", "version": r["version"]})
        self.h.main("--proxy-init")
        self.assertEqual(self.h.proxy()["route"]["final"], "vpn")

    def test_timezone_follows_residential_ip(self):
        self.h.set_uci("dhcp", "lan", "dhcp_option", ["6,192.168.10.1", '100,"CST-8"'])
        res = self.handle("active")
        self.assertTrue(res["tz"])
        sysc = self.h.uci_section("system", "cfg01e48a")
        # LuCI 的写法用空格；开机脚本找时区文件时换回下划线
        self.assertEqual((sysc["zonename"], sysc["timezone"]), ("America/Los Angeles", "PST8PDT,M3.2.0,M11.1.0"))
        self.assertIn("/etc/init.d/system reload >/dev/null 2>&1", self.h.commands)
        # DHCP 选项 100（POSIX）、101（IANA 名）发给家里设备；别的选项保留，旧的 100 换掉
        self.assertEqual(self.h.uci_section("dhcp", "lan")["dhcp_option"],
                         ["6,192.168.10.1", '100,"PST8PDT,M3.2.0,M11.1.0"', '101,"America/Los_Angeles"'])
        self.assertTrue(res["dns"])  # dnsmasq 要重启才会发新的选项
        # 第二次一样：什么都不改
        commits = self.h.cursor.commits
        res = self.handle("active")
        self.assertFalse(res["tz"])
        self.assertFalse(res["dns"])
        self.assertEqual(self.h.cursor.commits, commits)

    def test_no_timezone_in_reply_leaves_system_alone(self):
        self.handle("active_plain")
        sysc = self.h.uci_section("system", "cfg01e48a")
        self.assertNotIn("zonename", sysc)
        self.assertNotIn("dhcp_option", self.h.uci_section("dhcp", "lan"))

    def test_json_is_stable_and_escaped(self):
        M = self.h.M
        t = self.h.to_lua({"b": 1, "a": ["x\"y\n", True], "c": {"z": 1.5}})
        self.assertEqual(json.loads(M.encode_json(t)), {"a": ["x\"y\n", True], "b": 1, "c": {"z": 1.5}})
        self.assertEqual(M.encode_json(t), M.encode_json(t))
        self.assertEqual(M.encode_json(M.array()), "[]")


class WifiTests(unittest.TestCase):
    SEED = "correct-horse-battery-staple-0123456789"

    def setUp(self):
        self.h = AgentHarness()
        self.h.exec_map["sha256sum"] = self.fake_sha

    @staticmethod
    def fake_sha(cmd):
        import hashlib
        if "/dev/urandom" in cmd:
            return hashlib.sha256(os.urandom(32)).hexdigest() + "  -\n"
        arg = cmd.split("printf '%s' ", 1)[1].rsplit(" | sha256sum", 1)[0]
        assert arg.startswith("'") and arg.endswith("'")
        text = arg[1:-1].replace("'\\''", "'")
        return hashlib.sha256(text.encode()).hexdigest() + "  -\n"

    @classmethod
    def expected_key(cls, seed, mac):
        import hashlib
        digest = hashlib.sha256(("%s:%s" % (seed, mac)).encode()).digest()
        chars = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
        return "".join(chars[b % 32] for b in digest[:10])

    def ifaces(self):
        return [s for s in self.h.uci("wireless") if s[".type"] == "wifi-iface"]

    def test_fresh_flash_with_seed(self):
        self.h.files["/etc/fleet/wifi-seed"] = self.SEED + "\n"
        self.assertEqual(self.h.main("--wifi-init"), 0)
        key = self.expected_key(self.SEED, "1c2ab34d5e6f")
        # 5G 用主名字（前缀-设备码），2.4G 在后面加 -2.4G；密码一样
        self.assertEqual([(s["device"], s["ssid"], s["key"]) for s in self.ifaces()],
                         [("radio0", "OWRT-2.4G", key), ("radio1", "OWRT-4D5E6F", key)])
        self.assertEqual(self.h.uci_section("fleet", "main")["wifi"], "auto")
        self.assertEqual(self.h.wifi_reloads, 1)
        self.assertTrue(all(ch in "23456789ABCDEFGHJKLMNPQRSTUVWXYZ" for ch in key) and len(key) == 10)
        self.assertFalse(any(key in m for m in self.h.logs))  # 日志里不写密码

    def test_factory_reset_gives_same_password(self):
        self.h.files["/etc/fleet/wifi-seed"] = self.SEED
        self.h.main("--wifi-init")
        first = self.ifaces()[0]["key"]
        again = AgentHarness()
        again.exec_map["sha256sum"] = self.fake_sha
        again.files["/etc/fleet/wifi-seed"] = self.SEED
        again.main("--wifi-init")
        self.assertEqual([s for s in again.uci("wireless") if s[".type"] == "wifi-iface"][0]["key"], first)
        # 另一台（MAC 不同）密码不同
        other = AgentHarness()
        other.exec_map["sha256sum"] = self.fake_sha
        other.files["/etc/fleet/wifi-seed"] = self.SEED
        other.files["/sys/class/net/br-lan/address"] = "1c:2a:b3:4d:5e:70\n"
        other.main("--wifi-init")
        self.assertNotEqual([s for s in other.uci("wireless") if s[".type"] == "wifi-iface"][0]["key"], first)

    def test_without_seed_is_random(self):
        self.h.main("--wifi-init")
        self.assertEqual(self.h.uci_section("fleet", "main")["wifi"], "random")
        self.assertNotEqual(self.ifaces()[0]["key"], "12345678")

    def test_upgrade_from_old_firmware_keeps_wifi(self):
        self.h.files["/etc/config/passwall2"] = "config global\n"
        self.h.files["/etc/fleet/wifi-seed"] = self.SEED
        self.h.main("--wifi-init")
        self.assertEqual([(s["ssid"], s["key"]) for s in self.ifaces()], [("OWRT", "12345678")] * 2)
        self.assertEqual(self.h.uci_section("fleet", "main")["wifi"], "kept")
        self.h.main("--health")
        self.assertEqual(self.ifaces()[0]["key"], "12345678")

    def test_already_set_is_not_touched_again(self):
        self.h.files["/etc/fleet/wifi-seed"] = self.SEED
        self.h.main("--wifi-init")
        self.h.set_uci("wireless", "default_radio0", "key", "customer-own-pass")
        self.h.main("--wifi-init")
        self.h.main("--health")
        self.assertEqual(self.ifaces()[0]["key"], "customer-own-pass")

    def test_wireless_config_appears_later(self):
        c = self.h.cursor
        for name in ("default_radio0", "default_radio1"):
            c.delete(c, "wireless", name)
        c.commit(c, "wireless")
        self.h.files["/etc/fleet/wifi-seed"] = self.SEED
        self.h.main("--wifi-init")
        self.assertEqual(self.h.uci_section("fleet", "main")["wifi"], "pending")
        c.set(c, "wireless", "default_radio0", "wifi-iface")
        c.set(c, "wireless", "default_radio0", "mode", "ap")
        c.set(c, "wireless", "default_radio0", "encryption", "none")
        c.commit(c, "wireless")
        self.h.main("--health")  # 每分钟的检查补上
        s = self.h.uci_section("wireless", "default_radio0")
        self.assertEqual((s["ssid"], s["encryption"]), ("OWRT-4D5E6F", "psk2"))
        self.assertEqual(self.h.uci_section("fleet", "main")["wifi"], "auto")

    # ---- 1.4.10：雅典娜三个频段（2.4G、5.2G、5.8G）不是同时准备好的 ----
    def triband(self, present):
        """把无线配置换成雅典娜的样子：present 里的频段已经出现（名字是编译时的默认名字、默认密码）。"""
        c = self.h.cursor
        for name in ("radio0", "default_radio0", "radio1", "default_radio1"):
            c.delete(c, "wireless", name)
        c.commit(c, "wireless")
        for label in present:
            self.add_radio(label)

    RADIOS = {"5.8G": ("radio0", "5g", "149"), "2.4G": ("radio1", "2g", "auto"), "5.2G": ("radio2", "5g", "36")}

    def add_radio(self, label):
        c = self.h.cursor
        name, band, channel = self.RADIOS[label]
        c.set(c, "wireless", name, "wifi-device")
        c.set(c, "wireless", name, "band", band)
        c.set(c, "wireless", name, "channel", channel)
        iface = "default_" + name
        c.set(c, "wireless", iface, "wifi-iface")
        for k, v in (("device", name), ("network", "lan"), ("mode", "ap"), ("ssid", "OWRT-" + label),
                     ("encryption", "psk2+ccmp"), ("key", "12345678")):
            c.set(c, "wireless", iface, k, v)
        c.commit(c, "wireless")

    def names(self):
        return {s["device"]: (s["ssid"], s["key"]) for s in self.ifaces()}

    def test_triband_all_present(self):
        self.triband(["5.8G", "2.4G", "5.2G"])
        self.h.files["/etc/fleet/wifi-default"] = "87654321\n"
        self.h.main("--wifi-init")
        self.assertEqual(self.names(), {"radio0": ("OWRT-4D5E6F", "87654321"), "radio1": ("OWRT-2.4G", "87654321"),
                                        "radio2": ("OWRT-5.2G", "87654321")})
        self.assertEqual(self.h.uci_section("fleet", "main")["wifi"], "default")

    def test_radios_that_appear_later_get_named_too(self):
        """真机上出过的毛病：起名字那一刻只有 5.8G 到了，2.4G 和 5.2G 后到，一直叫 OWRT-2.4G、OWRT-5.2G。"""
        self.triband(["5.8G"])
        self.h.files["/etc/fleet/wifi-default"] = "87654321\n"
        self.h.main("--wifi-init")
        self.assertEqual(self.names(), {"radio0": ("OWRT-4D5E6F", "87654321")})
        self.assertEqual(self.h.wifi_reloads, 1)
        self.add_radio("2.4G")
        self.add_radio("5.2G")
        self.assertEqual(self.names()["radio2"], ("OWRT-5.2G", "12345678"))
        self.h.main("--health")  # 每分钟的检查补上
        self.assertEqual(self.names(), {"radio0": ("OWRT-4D5E6F", "87654321"), "radio1": ("OWRT-2.4G", "87654321"),
                                        "radio2": ("OWRT-5.2G", "87654321")})
        self.assertEqual(self.h.wifi_reloads, 2)
        self.assertTrue(any("后出现的无线" in m for m in self.h.logs))
        self.assertFalse(any("87654321" in m for m in self.h.logs))  # 日志里不写密码
        self.h.main("--health")  # 补过了就不再动
        self.assertEqual(self.h.wifi_reloads, 2)

    def test_router_like_the_customers_is_already_right(self):
        """真机现在的样子（5.8G 带设备码，5.2G、2.4G 是默认名字、统一密码）正好就是要的：升级后不动、不重启无线。"""
        self.triband(["5.8G", "2.4G", "5.2G"])
        self.h.files["/etc/fleet/wifi-default"] = "87654321\n"
        for iface in ("default_radio0", "default_radio1", "default_radio2"):
            self.h.set_uci("wireless", iface, "key", "87654321")
        self.h.set_uci("wireless", "default_radio0", "ssid", "OWRT-4D5E6F")
        self.h.set_uci("fleet", "main", "wifi", "default")
        self.h.main("--wifi-init")
        self.h.main("--health")
        self.assertEqual(self.names(), {"radio0": ("OWRT-4D5E6F", "87654321"), "radio1": ("OWRT-2.4G", "87654321"),
                                        "radio2": ("OWRT-5.2G", "87654321")})
        self.assertEqual(self.h.wifi_reloads, 0)

    def test_auto_channel_uses_channel_list(self):
        """信道是 auto 时按可用信道表分 5.2G、5.8G。"""
        self.triband(["5.8G", "2.4G", "5.2G"])
        c = self.h.cursor
        for dev, chans in (("radio0", "149 153 157 161"), ("radio2", "36 40 44 48")):
            c.set(c, "wireless", dev, "channel", "auto")
            c.set(c, "wireless", dev, "channels", chans)
        c.set(c, "wireless", "default_radio0", "ssid", "OWRT")  # 名字里也看不出来
        c.set(c, "wireless", "default_radio2", "ssid", "OWRT")
        c.commit(c, "wireless")
        self.h.files["/etc/fleet/wifi-default"] = "87654321\n"
        self.h.main("--wifi-init")
        self.assertEqual((self.names()["radio0"][0], self.names()["radio2"][0]), ("OWRT-4D5E6F", "OWRT-5.2G"))

    def test_upgrade_fixes_a_router_already_in_that_state(self):
        """已经刷了老版本、停在“只有一个频段带设备码”的机器：升级后第一次检查就补好；密码照着已经起好名字的那个。"""
        self.triband(["5.8G", "2.4G", "5.2G"])
        self.h.set_uci("wireless", "default_radio0", "ssid", "OWRT-4D5E6F")
        self.h.set_uci("wireless", "default_radio0", "key", "changed-in-luci")
        self.h.set_uci("fleet", "main", "wifi", "default")
        self.h.files["/etc/fleet/wifi-default"] = "87654321\n"
        self.h.main("--wifi-init")  # 升级后第一次开机
        self.assertEqual(self.names(), {"radio0": ("OWRT-4D5E6F", "changed-in-luci"),
                                        "radio1": ("OWRT-2.4G", "changed-in-luci"),
                                        "radio2": ("OWRT-5.2G", "changed-in-luci")})
        self.assertEqual(self.h.uci_section("fleet", "main")["wifi"], "default")

    def test_names_set_under_the_old_rule_are_left_alone(self):
        """老规则下 2.4G 和 5G 同名、已经在用的机器：升级不改名（客户的设备不掉线）。"""
        self.h.files["/etc/fleet/wifi-default"] = "87654321\n"
        self.h.set_uci("fleet", "main", "wifi", "default")
        for iface in ("default_radio0", "default_radio1"):
            self.h.set_uci("wireless", iface, "ssid", "OWRT-4D5E6F")
            self.h.set_uci("wireless", iface, "key", "87654321")
        self.h.main("--wifi-init")
        self.h.main("--health")
        self.assertEqual([s["ssid"] for s in self.ifaces()], ["OWRT-4D5E6F", "OWRT-4D5E6F"])
        self.assertEqual(self.h.wifi_reloads, 0)

    def test_late_radio_after_customer_renamed(self):
        """客户自己改过名字和密码以后才出现的无线：照客户的名字和密码补，不留一个默认名字、默认密码的 WiFi。"""
        self.triband(["5.8G", "2.4G"])
        self.assertEqual(self.h.M.wifi_set(self.h.cursor, "我家的网", "My-Home#2026"), True)
        self.assertEqual(self.names(), {"radio0": ("我家的网", "My-Home#2026"), "radio1": ("我家的网-2.4G", "My-Home#2026")})
        self.assertEqual(self.h.uci_section("fleet", "main")["wifi_name"], "我家的网")
        self.add_radio("5.2G")
        self.h.main("--health")
        self.assertEqual(self.names()["radio2"], ("我家的网", "My-Home#2026"))
        self.assertEqual(self.h.uci_section("fleet", "main")["wifi"], "custom")
        # 老版本改的名字（没记主名字）：从已有的名字推出来——只剩 2.4G 可参照时，去掉后缀
        c = self.h.cursor
        c.delete(c, "fleet", "main", "wifi_name")
        c.commit(c, "fleet")
        self.h.set_uci("wireless", "default_radio2", "ssid", "OWRT-5.2G")
        self.h.set_uci("wireless", "default_radio0", "ssid", "OWRT-5.8G")
        self.h.main("--health")
        self.assertEqual((self.names()["radio0"][0], self.names()["radio2"][0]), ("我家的网", "我家的网"))

    def test_customer_name_that_looks_like_a_default_does_not_loop(self):
        """客户偏偏把 WiFi 叫成 OWRT-5.2G（和编译时的默认名字一样）：不能每分钟都当成“没起名字”去改、去重启无线。"""
        self.triband(["5.8G", "2.4G", "5.2G"])
        self.assertEqual(self.h.M.wifi_set(self.h.cursor, "OWRT-5.2G", "My-Home#2026"), True)
        self.assertEqual(self.names(), {"radio0": ("OWRT-5.2G", "My-Home#2026"), "radio1": ("OWRT-5.2G-2.4G", "My-Home#2026"),
                                        "radio2": ("OWRT-5.2G", "My-Home#2026")})
        before = self.h.wifi_reloads
        for _ in range(3):
            self.h.main("--health")
        self.assertEqual(self.h.wifi_reloads, before)
        self.assertEqual(self.names()["radio0"], ("OWRT-5.2G", "My-Home#2026"))
        # 名字就叫前缀本身（OWRT）：5G 是 OWRT、2.4G 是 OWRT-2.4G，都像默认名字，也不动
        self.assertEqual(self.h.M.wifi_set(self.h.cursor, "OWRT", "My-Home#2026"), True)
        before = self.h.wifi_reloads
        self.h.main("--health")
        self.assertEqual((self.h.wifi_reloads, self.names()["radio1"][0]), (before, "OWRT-2.4G"))

    def test_upgrade_renames_owrt_to_new_prefix(self):
        """1.4.10：固件前缀换成 Orbyn，升级上来的老机器（老配置里还是 OWRT）开机时改名，密码不变。"""
        self.triband(["5.8G", "2.4G", "5.2G"])
        for iface, name in (("default_radio0", "OWRT-4D5E6F"), ("default_radio1", "OWRT-2.4G"), ("default_radio2", "OWRT-5.2G")):
            self.h.set_uci("wireless", iface, "ssid", name)
            self.h.set_uci("wireless", iface, "key", "87654321")
        self.h.set_uci("fleet", "main", "wifi", "default")
        self.h.files["/etc/fleet/wifi-default"] = "87654321\n"
        self.h.files["/etc/fleet/wifi-prefix"] = "Orbyn\n"
        self.h.main("--wifi-init")
        self.assertEqual(self.names(), {"radio0": ("Orbyn-4D5E6F", "87654321"), "radio1": ("Orbyn-2.4G", "87654321"),
                                        "radio2": ("Orbyn-5.2G", "87654321")})
        self.assertEqual(self.h.uci_section("fleet", "main")["wifi_prefix"], "Orbyn")
        self.assertEqual(self.h.wifi_reloads, 1)
        self.h.main("--health")  # 改完以后不再动
        self.h.main("--wifi-init")
        self.assertEqual(self.h.wifi_reloads, 1)
        self.assertEqual(self.names()["radio1"][0], "Orbyn-2.4G")

    def test_prefix_change_renames_customer_names_once(self):
        """这一批统一：客户改过的名字也改成 Orbyn，密码不变；之后客户再改就不动了。"""
        self.triband(["5.8G", "2.4G"])
        self.assertEqual(self.h.M.wifi_set(self.h.cursor, "我家的网", "My-Home#2026"), True)
        self.h.files["/etc/fleet/wifi-prefix"] = "Orbyn\n"
        self.h.main("--wifi-init")
        self.assertEqual(self.names(), {"radio0": ("Orbyn-4D5E6F", "My-Home#2026"), "radio1": ("Orbyn-2.4G", "My-Home#2026")})
        self.assertEqual(self.h.M.wifi_set(self.h.cursor, "新名字", "My-Home#2026"), True)
        self.h.main("--health")
        self.h.main("--wifi-init")
        self.assertEqual(self.names()["radio0"][0], "新名字")

    def test_rename_waits_for_lan_mac(self):
        """升级后第一次开机太早、读不到设备码：不记下来，下一分钟（--health）再改。"""
        self.triband(["5.8G", "2.4G", "5.2G"])
        for iface, name in (("default_radio0", "OWRT-4D5E6F"), ("default_radio1", "OWRT-2.4G"), ("default_radio2", "OWRT-5.2G")):
            self.h.set_uci("wireless", iface, "ssid", name)
            self.h.set_uci("wireless", iface, "key", "87654321")
        self.h.set_uci("fleet", "main", "wifi", "default")
        self.h.files["/etc/fleet/wifi-default"] = "87654321\n"
        self.h.files["/etc/fleet/wifi-prefix"] = "Orbyn\n"
        mac = self.h.files.pop("/sys/class/net/br-lan/address")
        self.h.main("--wifi-init")
        self.assertEqual(self.names()["radio0"][0], "OWRT-4D5E6F")
        self.h.files["/sys/class/net/br-lan/address"] = mac
        self.h.main("--health")
        self.assertEqual(self.names(), {"radio0": ("Orbyn-4D5E6F", "87654321"), "radio1": ("Orbyn-2.4G", "87654321"),
                                        "radio2": ("Orbyn-5.2G", "87654321")})

    def arthur(self, ifaces_on_5g=1):
        """亚瑟：一个 2.4G、一个 5G（信道 36，看着像 5.2G），5G 上可能挂不止一个 WiFi。"""
        self.triband(["2.4G", "5.2G"])
        c = self.h.cursor
        for n in range(1, ifaces_on_5g):
            iface = "wifinet%d" % n
            c.set(c, "wireless", iface, "wifi-iface")
            for k, v in (("device", "radio2"), ("network", "lan"), ("mode", "ap"), ("ssid", "OWRT-5.2G"),
                         ("encryption", "psk2+ccmp"), ("key", "12345678")):
                c.set(c, "wireless", iface, k, v)
        c.commit(c, "wireless")

    def test_arthur_single_five_gets_code(self):
        """1.4.12：亚瑟只有一个 5G，带设备码；5G 上挂两个 WiFi 也一样，不能当成 5.2G。"""
        for extra in (1, 2):
            with self.subTest(ifaces=extra):
                self.setUp()
                self.arthur(extra)
                self.h.files["/etc/fleet/wifi-prefix"] = "Orbyn\n"
                self.h.files["/etc/fleet/wifi-default"] = "87654321\n"
                self.h.main("--wifi-init")
                got = sorted(s["ssid"] for s in self.ifaces())
                self.assertEqual(got, sorted(["Orbyn-2.4G"] + ["Orbyn-4D5E6F"] * extra))
                self.assertEqual(self.h.M.wifi_info(self.h.cursor)[0], "Orbyn-4D5E6F")

    def test_arthur_wrongly_named_fixes_itself(self):
        """1.4.11 把亚瑟的 5G 起成了 Orbyn-5.2G：升级后每分钟的检查把它改回 Orbyn-设备码，密码不变。"""
        self.arthur(2)
        c = self.h.cursor
        for iface in ("default_radio1",):
            c.set(c, "wireless", iface, "ssid", "Orbyn-2.4G")
        for iface in ("default_radio2", "wifinet1"):
            c.set(c, "wireless", iface, "ssid", "Orbyn-5.2G")
        for iface in ("default_radio1", "default_radio2", "wifinet1"):
            c.set(c, "wireless", iface, "key", "87654321")
        c.commit(c, "wireless")
        for k, v in (("wifi", "default"), ("wifi_prefix", "Orbyn"), ("wifi_rebrand", "Orbyn")):
            self.h.set_uci("fleet", "main", k, v)
        self.h.files["/etc/fleet/wifi-prefix"] = "Orbyn\n"
        self.h.main("--health")
        got = sorted((s["ssid"], s["key"]) for s in self.ifaces())
        self.assertEqual(got, [("Orbyn-2.4G", "87654321"), ("Orbyn-4D5E6F", "87654321"), ("Orbyn-4D5E6F", "87654321")])

    def hw(self, radio, phy, freqs):
        self.h.exec_map["phyname %s " % radio] = phy + "\n"
        self.h.exec_map["iw phy %s info" % phy] = "Wiphy %s\n\tBand 2:\n\t\tFrequencies:\n" % phy + "".join(
            "\t\t\t* %d.0 MHz [%d] (23.0 dBm)%s\n" % (f, (f - 5000) // 5, " (disabled)" if dis else "") for f, dis in freqs)

    def test_athena_both_fives_on_36_uses_hardware(self):
        """1.4.12：雅典娜两个 5G 的配置信道都是 36（看着都像 5.2G），1.4.11 把两个都叫成 Orbyn-5.2G，
        带设备码的没了。现在看硬件能用的频率认哪个是 5.8G。"""
        self.triband(["5.8G", "2.4G", "5.2G"])
        c = self.h.cursor
        c.set(c, "wireless", "radio0", "channel", "36")
        c.commit(c, "wireless")
        self.hw("radio0", "phy0", [(5180, True), (5745, False), (5825, False)])   # 5.8G
        self.hw("radio2", "phy2", [(5180, False), (5320, False), (5745, True)])   # 5.2G
        self.h.files["/etc/fleet/wifi-prefix"] = "Orbyn\n"
        self.h.files["/etc/fleet/wifi-default"] = "87654321\n"
        self.h.main("--wifi-init")
        self.assertEqual({k: v[0] for k, v in self.names().items()},
                         {"radio0": "Orbyn-4D5E6F", "radio1": "Orbyn-2.4G", "radio2": "Orbyn-5.2G"})

    def test_athena_both_named_52_fixes_itself(self):
        """1.4.11 已经把雅典娜两个 5G 都起成 Orbyn-5.2G 的：升级后每分钟的检查把 5.8G 那个改成 Orbyn-设备码，密码不变。"""
        self.triband(["5.8G", "2.4G", "5.2G"])
        c = self.h.cursor
        c.set(c, "wireless", "radio0", "channel", "36")
        for iface, name in (("default_radio0", "Orbyn-5.2G"), ("default_radio1", "Orbyn-2.4G"), ("default_radio2", "Orbyn-5.2G")):
            c.set(c, "wireless", iface, "ssid", name)
            c.set(c, "wireless", iface, "key", "87654321")
        c.commit(c, "wireless")
        for k, v in (("wifi", "default"), ("wifi_prefix", "Orbyn"), ("wifi_rebrand", "Orbyn")):
            self.h.set_uci("fleet", "main", k, v)
        self.h.files["/etc/fleet/wifi-prefix"] = "Orbyn\n"
        self.hw("radio0", "phy0", [(5745, False), (5825, False)])
        self.hw("radio2", "phy2", [(5180, False), (5320, False)])
        self.h.main("--health")
        self.assertEqual(self.names(), {"radio0": ("Orbyn-4D5E6F", "87654321"), "radio1": ("Orbyn-2.4G", "87654321"),
                                        "radio2": ("Orbyn-5.2G", "87654321")})

    def test_high_five_channel_pinned_to_149(self):
        """1.4.15：5.8G 天线（硬件 5500 以上）信道自动或在 100-144：固定成 149，国内手机才搜得到；
        5.2G 天线、已经在 149-165 的不动。"""
        self.triband(["5.8G", "2.4G", "5.2G"])
        c = self.h.cursor
        c.set(c, "wireless", "radio0", "channel", "auto")
        c.set(c, "wireless", "radio2", "channel", "auto")
        c.commit(c, "wireless")
        self.hw("radio0", "phy0", [(5500, False), (5745, False), (5845, False)])
        self.hw("radio2", "phy2", [(5180, False), (5320, False)])
        self.h.set_uci("fleet", "main", "wifi", "default")
        self.h.main("--health")
        self.assertEqual(self.h.uci_section("wireless", "radio0")["channel"], "149")
        self.assertEqual(self.h.uci_section("wireless", "radio2")["channel"], "auto")
        n = self.h.wifi_reloads
        self.h.main("--health")
        self.assertEqual(self.h.wifi_reloads, n)   # 改好了不再动
        c.set(c, "wireless", "radio0", "channel", "157")
        c.commit(c, "wireless")
        self.h.main("--health")
        self.assertEqual(self.h.uci_section("wireless", "radio0")["channel"], "157")
        c.set(c, "wireless", "radio0", "channel", "100")
        c.commit(c, "wireless")
        self.h.main("--health")
        self.assertEqual(self.h.uci_section("wireless", "radio0")["channel"], "149")

    def test_arthur_single_five_auto_channel_stays_in_safe_channels(self):
        """1.4.29 亚瑟（RE-SS-01）：两个无线，5G 只有一个（测试里是 radio1），硬件 5180-5825，它带设备码。
        信道自动时会选到 52-144（等雷达、国内手机搜不到）：改成只在 36-48、149-161 里自动挑。名字不变。"""
        c = self.h.cursor
        c.set(c, "wireless", "radio1", "channel", "auto")
        c.commit(c, "wireless")
        self.hw("radio1", "phy1", [(5180, False), (5320, False), (5500, False), (5745, False), (5825, False)])
        self.h.files["/etc/fleet/wifi-prefix"] = "Orbyn\n"
        self.h.set_uci("fleet", "main", "wifi", "default")
        self.h.main("--health")
        r0 = self.h.uci_section("wireless", "radio1")
        self.assertEqual((r0["channel"], r0["channels"]), ("auto", "36 40 44 48 149 153 157 161"))
        self.assertEqual(sorted(s["ssid"] for s in self.ifaces()), ["Orbyn-2.4G", "Orbyn-4D5E6F"])
        n = self.h.wifi_reloads
        self.h.main("--health")
        self.assertEqual(self.h.wifi_reloads, n)   # 改好了不再动
        # 手动定在两头的信道不动；定在中间那段的改回来
        for ch, keep in (("44", True), ("157", True), ("100", False), ("60", False)):
            c.set(c, "wireless", "radio1", "channel", ch)
            c.delete(c, "wireless", "radio1", "channels")
            c.commit(c, "wireless")
            self.h.main("--health")
            self.assertEqual(self.h.uci_section("wireless", "radio1")["channel"], ch if keep else "auto", ch)

    def test_athena_channels_unchanged_by_arthur_rule(self):
        """雅典娜（RE-CS-02）：三个无线。5.8G 天线（5500-5845）固定 149、带设备码；5.2G 天线（5180-5320）信道不动、叫 前缀-5.2G；
        2.4G 叫 前缀-2.4G。给亚瑟加的规则不能碰到它。"""
        self.triband(["5.8G", "2.4G", "5.2G"])
        c = self.h.cursor
        c.set(c, "wireless", "radio0", "channel", "auto")
        c.set(c, "wireless", "radio2", "channel", "auto")
        c.commit(c, "wireless")
        self.hw("radio0", "phy0", [(5500, False), (5745, False), (5845, False)])
        self.hw("radio2", "phy2", [(5180, False), (5320, False)])
        self.h.files["/etc/fleet/wifi-prefix"] = "Orbyn\n"
        self.h.set_uci("fleet", "main", "wifi", "default")
        self.h.main("--health")
        r0, r2 = self.h.uci_section("wireless", "radio0"), self.h.uci_section("wireless", "radio2")
        self.assertEqual((r0["channel"], r0.get("channels")), ("149", None))
        self.assertEqual((r2["channel"], r2.get("channels")), ("auto", None))
        names = {k: v[0] for k, v in self.names().items()}
        self.assertEqual(names, {"radio0": "Orbyn-4D5E6F", "radio1": "Orbyn-2.4G", "radio2": "Orbyn-5.2G"})

    def test_athena_no_hardware_info_still_one_code(self):
        """读不到硬件、两个 5G 信道又都是 36：至少留一个带设备码，不能两个都叫 5.2G。"""
        self.triband(["5.8G", "2.4G", "5.2G"])
        c = self.h.cursor
        c.set(c, "wireless", "radio0", "channel", "36")
        c.commit(c, "wireless")
        self.h.files["/etc/fleet/wifi-prefix"] = "Orbyn\n"
        self.h.main("--wifi-init")
        fives = sorted(v[0] for k, v in self.names().items() if k != "radio1")
        self.assertEqual(fives, ["Orbyn-4D5E6F", "Orbyn-5.2G"])

    def test_fresh_flash_uses_new_prefix(self):
        self.h.files["/etc/fleet/wifi-prefix"] = "Orbyn\n"
        self.h.files["/etc/fleet/wifi-default"] = "87654321\n"
        self.h.main("--wifi-init")
        self.assertEqual(sorted(s["ssid"] for s in self.ifaces()), ["Orbyn-2.4G", "Orbyn-4D5E6F"])

    def test_kept_wifi_is_never_renamed(self):
        self.triband(["5.8G", "2.4G", "5.2G"])
        self.h.set_uci("fleet", "main", "wifi", "kept")
        self.h.main("--wifi-init")
        self.h.main("--health")
        self.assertEqual([s["ssid"] for s in self.ifaces()], ["OWRT-5.8G", "OWRT-2.4G", "OWRT-5.2G"])
        self.assertEqual(self.h.wifi_reloads, 0)

    def test_band_name_rule(self):
        f = self.h.M.wifi_band_ssid
        self.assertEqual((f("OWRT-4D5E6F", "5g"), f("OWRT-4D5E6F", "2g"), f("OWRT-4D5E6F", None)),
                         ("OWRT-4D5E6F", "OWRT-4D5E6F-2.4G", "OWRT-4D5E6F"))  # 客户改名时的规则
        self.assertEqual(f("Home-2.4G", "2g"), "Home-2.4G")  # 客户起的名字自己就带了
        long = "x" * 32
        self.assertEqual(f(long, "2g"), "x" * 27 + "-2.4G")
        # 汉字 3 个字节一个：截短时不能把一个字截成两半，结果不超过 32 字节
        out = f("我" * 10 + "ab", "2g")  # 32 字节，正好截在两个字中间
        self.assertEqual(out, "我" * 9 + "-2.4G")
        self.assertEqual(len(out.encode()), 32)
        out = f("a" + "我" * 10 + "b", "2g")  # 第 27 个字节落在一个字的中间：这个字整个不要
        self.assertEqual(out, "a" + "我" * 8 + "-2.4G")
        self.assertLessEqual(len(out.encode()), 32)

    def test_wifi_info_reports_the_main_name(self):
        self.triband(["2.4G", "5.8G"])
        self.h.files["/etc/fleet/wifi-default"] = "87654321\n"
        self.h.main("--wifi-init")
        # 报给管理页、显示在上网设置页的是主名字（5G 的），哪怕 2.4G 排在前面；第三个是 2.4G 的名字
        self.assertEqual(tuple(self.h.M.wifi_info(self.h.cursor)), ("OWRT-4D5E6F", "87654321", "OWRT-2.4G"))
        info = self.h.to_py(self.h.M.status_info())
        self.assertEqual((info["ssid"], info["ssid24"]), ("OWRT-4D5E6F", "OWRT-2.4G"))


class RunTests(unittest.TestCase):
    def setUp(self):
        self.h = AgentHarness()
        self.h.files["/etc/fleet/build_id"] = BUILD_OLD + "\n"
        self.h.files["/etc/fleet-firmware"] = FW_OLD + "\n"
        self.h.files["/tmp/sysinfo/board_name"] = BOARD + "\n"
        self.h.exec_map["tailscale status --json"] = json.dumps(TS_STATUS)
        self.h.exec_map["tailscale version"] = "1.90.6\n  tailscale commit: abc\n"
        self.h.exec_map["echo $PPID"] = "1234\n"
        # 收款码下载：图片内容只在 Python 这边（Lua 只看命令输出的大小和 sha256）
        self.pay_images = {k: base64.b64decode(v) for k, v in FX["pay_images"].items()}
        self.pay_downloads = []
        self.h.run_map["uclient-fetch -q -T 30 -O '/tmp/fleet/pay/"] = self._pay_download
        self.h.exec_map["wc -c < '/tmp/fleet/pay/"] = self._size_and_hash
        self.h.run_map["mv -f '/tmp/fleet/pay/"] = self._mv

    def _pay_download(self, cmd):
        path, url = re.findall(r"'([^']*)'", cmd)[:2]
        self.pay_downloads.append(url)
        name = url.split("/v1/pay/")[1].split("?")[0]
        if name not in self.pay_images:
            return 1
        self.h.files[path] = self.pay_images[name]
        return 0

    def _size_and_hash(self, cmd):
        path = re.findall(r"'([^']*)'", cmd)[0]
        data = self.h.files.get(path)
        if data is None:
            return ""
        data = data if isinstance(data, bytes) else data.encode()
        return "%d\n%s  %s\n" % (len(data), hashlib.sha256(data).hexdigest(), path)

    def _mv(self, cmd):
        src, dst = re.findall(r"'([^']*)'", cmd)[:2]
        self.h.files[dst] = self.h.files.pop(src)
        return 0

    def serve(self, body):
        def fetch(cmd):
            self.last_url = cmd.split("'")[1]
            if body is None:
                return "__FLEET_RC=4\n"
            return (body if isinstance(body, str) else json.dumps(body)) + "__FLEET_RC=0\n"
        self.h.exec_map["uclient-fetch -q -T 20 -O -"] = fetch

    def query(self):
        from urllib.parse import parse_qs, urlsplit
        return {k: v[0] for k, v in parse_qs(urlsplit(self.last_url).query, keep_blank_values=True).items()}

    def test_full_run_reports_and_saves_state(self):
        r = resp("active")
        self.serve(r)
        self.assertEqual(self.h.main(), 0)
        self.assertTrue(self.last_url.startswith("http://100.64.0.9:8080/v1/config?"))
        q = self.query()
        self.assertEqual((q["ver"], q["fw"], q["build"], q["agent"], q["board"], q["ts"], q["pw"], q["err"], q["px"]),
                         ("", FW_OLD, BUILD_OLD, AGENT_VERSION, BOARD, "1.90.6", "1.14.4", "", ""))
        self.assertEqual((q["ws"], q["wk"]), ("OWRT", "12345678"))
        self.assertEqual(self.h.restarts, 1)
        self.assertEqual(self.h.dnsmasq_restarts, 1)
        state = json.loads(self.h.files["/etc/fleet/state.json"])
        self.assertEqual((state["version"], state["status"], state["chain"], state["egress"]),
                         (r["version"], "active", "ok", "203.0.113.50"))
        # 到期时间、时区（刚设好：屏幕提醒 3 天）
        self.assertEqual((state["expire_at"], state["tz_at"], state["tz_label"]), (1798761600, self.h.now, "UTC-8"))
        self.assertEqual(self.h.screen_restarts, 1)  # 屏幕时钟跟着新时区
        # 收款码下载到上网设置页
        self.assertEqual(self.h.files["/www/fleet-setup/pay/wechat.png"], self.pay_images["wechat.png"])
        self.assertEqual(self.h.files["/www/fleet-setup/pay/alipay.jpg"], self.pay_images["alipay.jpg"])
        info = json.loads(self.h.files["/www/fleet-setup/pay/info.json"])
        self.assertEqual((info["version"], info["files"]), (r["pay"]["version"], ["wechat.png", "alipay.jpg", "service.png"]))
        self.assertIn("fleet-help", info["contact"])
        self.assertEqual(self.h.files["/www/fleet-setup/pay/service.png"], self.pay_images["service.png"])
        self.assertIn("付款时备注设备码", info["text"])
        self.assertTrue(any("出口 IP：203.0.113.50" in m for m in self.h.logs))
        r2 = copy.deepcopy(r)
        r2["status"] = "unchanged"
        self.serve(resp("unchanged") | {"version": r["version"]})
        self.h.main()
        q = self.query()
        self.assertEqual((q["ver"], q["px"], q["eg"]), (r["version"], "ok", "203.0.113.50"))
        self.assertEqual((self.h.restarts, self.h.dnsmasq_restarts, self.h.screen_restarts), (1, 1, 1))
        self.assertEqual(len(self.pay_downloads), 3)  # 收款码版本没变：不再下载
        self.assertEqual(json.loads(self.h.files["/etc/fleet/state.json"])["tz_at"], self.h.now)

    def test_pay_codes_follow_server(self):
        r = resp("active")
        self.serve(r)
        self.h.main()
        # 换了一张图：整批重下，旧的删掉
        new_png = b"\x89PNG\r\n\x1a\n" + b"new-wechat" * 3
        self.pay_images["wechat.png"] = new_png
        r2 = copy.deepcopy(r)
        r2["version"] = "1" * 16
        r2["pay"]["version"] = "2" * 16
        r2["pay"]["files"] = [{"name": "wechat.png", "sha256": hashlib.sha256(new_png).hexdigest(), "size": len(new_png)}]
        self.serve(r2)
        self.h.main()
        self.assertEqual(self.h.files["/www/fleet-setup/pay/wechat.png"], new_png)
        self.assertNotIn("/www/fleet-setup/pay/alipay.jpg", self.h.files)
        # 下载的内容和清单对不上：不换，留着旧的
        r3 = copy.deepcopy(r2)
        r3["version"], r3["pay"]["version"] = "3" * 16, "4" * 16
        r3["pay"]["files"][0]["sha256"] = "0" * 64
        self.serve(r3)
        self.h.main()
        self.assertEqual(self.h.files["/www/fleet-setup/pay/wechat.png"], new_png)
        self.assertEqual(json.loads(self.h.files["/www/fleet-setup/pay/info.json"])["version"], "2" * 16)
        self.assertTrue(any("收款码没更新" in m for m in self.h.logs))
        self.assertFalse([k for k in self.h.files if k.startswith("/tmp/fleet/pay/")])
        # 服务器上删光了：路由器也删掉
        r4 = copy.deepcopy(r)
        r4["version"] = "5" * 16
        del r4["pay"]
        self.serve(r4)
        self.h.main()
        self.assertNotIn("/www/fleet-setup/pay/wechat.png", self.h.files)
        self.assertFalse(json.loads(self.h.files["/www/fleet-setup/pay/info.json"])["files"])

    def test_prices_are_kept_for_the_setup_page(self):
        r = resp("expired_prices")  # 服务器真实发出来的样子（样例由私有仓库生成）
        prices = r["pay"]["prices"]
        self.assertEqual([p["id"] for p in prices], ["home-m", "biz-m"])
        self.serve(r)
        self.h.main()
        self.assertEqual(json.loads(self.h.files["/www/fleet-setup/pay/info.json"])["prices"], prices)
        self.assertEqual(self.h.to_py(self.h.M.status_info())["prices"], prices)
        # 服务器把价格收回去了（关了“给客户看价格”）：页面上也没有了
        # （测试里空的 Lua 表转过来是 {}；真机上是按数组标记输出成 []，页面两种都认）
        r2 = copy.deepcopy(r)
        r2["version"], r2["pay"]["version"] = "9" * 16, "a" * 16
        del r2["pay"]["prices"]
        self.serve(r2)
        self.h.main()
        self.assertFalse(json.loads(self.h.files["/www/fleet-setup/pay/info.json"])["prices"])
        self.assertFalse(self.h.to_py(self.h.M.status_info())["prices"])

    def test_traffic_packs_are_kept(self):
        """1.4.18：流量包带 kind=traffic、gb，登录页上按“一次”显示；不对的 gb 只丢掉流量标记。"""
        r = resp("expired_prices")
        r["pay"]["prices"] = [{"id": "home-m", "name": "家用", "fen": 12000, "days": 30},
                              {"id": "t30", "name": "加流量 30G", "fen": 2700, "days": 30, "kind": "traffic", "gb": 30},
                              {"id": "t10", "name": "加流量 10G", "fen": 900, "days": 30, "kind": "traffic", "gb": "x"}]
        self.serve(r)
        self.h.main()
        got = self.h.to_py(self.h.M.status_info())["prices"]
        self.assertEqual((got[1].get("kind"), got[1].get("gb")), ("traffic", 30))
        self.assertNotIn("kind", got[2])
        self.assertNotIn("kind", got[0])

    def test_quota_warning_and_preferred_pack(self):
        """1.4.19：服务器说本月流量用了八成（quota_warn=80）、九成五（95）：登录页和屏幕提醒；
        pay.prefer 是上次买的流量包，登录页默认选它。别的值不认。"""
        r = resp("active")
        r["quota_warn"] = 80
        r["pay"]["prices"] = [{"id": "t10", "name": "加流量 10G", "fen": 900, "days": 30, "kind": "traffic", "gb": 10},
                              {"id": "t30", "name": "加流量 30G", "fen": 2700, "days": 30, "kind": "traffic", "gb": 30}]
        r["pay"]["prefer"] = "t30"
        self.serve(r)
        self.h.main()
        info = self.h.to_py(self.h.M.status_info())
        self.assertEqual((info["quota_warn"], info["pay_prefer"]), (80, "t30"))
        for bad in (50, "x", 100, None):
            r2 = resp("active")
            r2["quota_warn"] = bad
            self.assertIsNone(self.h.to_py(self.h.validate(r2)[0]).get("quota_warn"), bad)
        r3 = resp("active")
        r3["pay"]["prefer"] = "t99"  # 价格表里没有：不认
        self.assertIsNone(self.h.to_py(self.h.validate(r3)[0])["pay"].get("prefer"))

    def test_bad_prices_are_dropped_without_blocking_sync(self):
        good = {"id": "home-m", "name": "家用", "fen": 12000, "days": 30}
        for bad in ("x", [good] * 13, [dict(good, id="Bad Id")], [dict(good, id="a;reboot")], [dict(good, fen=0)],
                    [dict(good, fen=1.5)], [dict(good, fen="abc")], [dict(good, days=0)], [dict(good, name="a\x01b")],
                    [dict(good, name="")], [good, "y"], [{}]):
            r = resp("active")
            r["pay"]["prices"] = bad
            out = self.h.validate(r)[0]
            self.assertIsNotNone(out, "价格表不对不能卡住整份配置：%r" % (bad,))
            self.assertEqual(self.h.to_py(out)["pay"].get("prices") or [], [], bad)
        r = resp("active")
        r["pay"]["prices"] = [good]
        self.assertEqual(self.h.to_py(self.h.validate(r)[0])["pay"]["prices"], [good])

    def test_lost_last_config_keeps_pay_codes_and_expiry(self):
        r = resp("active")
        self.serve(r)
        self.h.main()
        del self.h.files["/etc/fleet/last.json"]  # 比如闪存出过问题
        self.serve(resp("unchanged") | {"version": r["version"]})
        self.h.main()
        self.assertIn("/www/fleet-setup/pay/wechat.png", self.h.files)  # 收款码没被删
        state = json.loads(self.h.files["/etc/fleet/state.json"])
        self.assertEqual((state["expire_at"], state.get("version")), (1798761600, None))  # 下一轮要完整配置

    def test_expired_still_gets_pay_codes(self):
        self.serve(resp("expired"))
        self.h.main()
        self.assertIn("/www/fleet-setup/pay/wechat.png", self.h.files)
        state = json.loads(self.h.files["/etc/fleet/state.json"])
        self.assertEqual((state["status"], state["expire_at"]), ("expired", 1798761600))

    def test_chain_down_is_reported_and_shown(self):
        self.h.exec_map["socks5h://127.0.0.1:7891"] = ""
        self.serve(resp("active"))
        self.h.main()
        self.assertEqual(self.h.files.get("/etc/fleet/last_error"), "chain_down")
        state = json.loads(self.h.files["/etc/fleet/state.json"])
        self.assertEqual((state["chain"], state.get("egress")), ("down", None))
        self.assertEqual(len([c for c in self.h.commands if "socks5h://127.0.0.1:7891" in c]), 2)  # 重试过一次
        self.h.exec_map["socks5h://127.0.0.1:7891"] = "ip=203.0.113.50\n"
        self.h.main()
        self.assertEqual(self.query()["err"], "chain_down")
        self.assertNotIn("/etc/fleet/last_error", self.h.files)

    def test_no_residential_state(self):
        self.serve(resp("noip"))
        self.h.main()
        state = json.loads(self.h.files["/etc/fleet/state.json"])
        self.assertEqual(state["chain"], "noip")
        self.assertFalse([c for c in self.h.commands if "socks5h://" in c])  # 没有链路就不查

    def test_old_firmware_without_build_id(self):
        del self.h.files["/etc/fleet/build_id"]
        del self.h.files["/etc/fleet-firmware"]
        self.h.files["/etc/openwrt_version"] = "r28000-abcdef\n"
        self.serve(resp("active"))
        self.h.main()
        self.assertEqual((self.query()["fw"], self.query()["build"]), ("r28000-abcdef", ""))

    def test_server_unreachable_keeps_config(self):
        self.serve(resp("active"))
        self.h.main()
        before = self.h.files["/etc/fleet/proxy.json"]
        self.serve(None)
        self.h.main()
        self.assertEqual(self.h.files["/etc/fleet/proxy.json"], before)
        self.assertTrue(any("保持现有配置" in m for m in self.h.logs))

    def test_bad_response_is_reported_next_time_then_cleared(self):
        self.serve("<html>oops</html>")
        self.h.main()
        self.assertNotIn("/etc/fleet/proxy.json", self.h.files)
        self.assertEqual(self.h.files.get("/etc/fleet/last_error"), "bad_response")
        self.serve(resp("active"))
        self.h.main()
        self.assertEqual(self.query()["err"], "bad_response")
        self.assertNotIn("/etc/fleet/last_error", self.h.files)

    def test_apply_failure_is_reported(self):
        self.h.run_map["sing-box check"] = 1
        self.serve(resp("active"))
        self.h.main()
        self.assertEqual(self.h.files.get("/etc/fleet/last_error"), "proxy_check")
        self.assertEqual(self.h.restarts, 0)
        self.assertIsNone(json.loads(self.h.files["/etc/fleet/state.json"]).get("version"))

    def test_needs_login_triggers_relogin_once_an_hour(self):
        self.h.exec_map["tailscale status --json"] = json.dumps({"BackendState": "NeedsLogin"})
        self.serve(resp("active"))
        self.h.main()
        self.h.main()
        self.assertEqual(self.h.relogins, 1)
        self.assertFalse(any("uclient-fetch" in c for c in self.h.commands))
        self.h.now += 3601
        self.h.main()
        self.assertEqual(self.h.relogins, 2)
        self.h.exec_map["tailscale status --json"] = json.dumps(TS_STATUS)
        self.h.main()
        self.assertEqual(self.query()["err"], "ts_relogin")

    def test_stopped_tailscale_is_not_touched(self):
        self.h.exec_map["tailscale status --json"] = json.dumps({"BackendState": "Stopped"})
        self.h.main()
        self.assertEqual(self.h.relogins, 0)

    def test_disabled_in_uci_does_nothing(self):
        self.h.set_uci("fleet", "main", "enabled", "0")
        self.serve(resp("active"))
        self.h.main()
        self.assertFalse([c for c in self.h.commands if "uclient-fetch" in c])

    def test_url_quoting_is_safe(self):
        self.assertEqual(self.h.M.shell_quote("a'b"), "'a'\\''b'")

    def test_paid_is_forwarded_to_server(self):
        posted = []

        def fetch(cmd):
            posted.append(cmd)
            return '{"ok": true}__FLEET_RC=0\n'
        self.h.exec_map["uclient-fetch -q -T 10 --post-data="] = fetch
        ok = self.h.M.paid("wechat")
        self.assertTrue(ok)
        self.assertIn("--post-data='ch=wechat'", posted[0])
        self.assertIn("'http://100.64.0.9:8080/v1/paid'", posted[0])
        # 不认识的渠道当空的发；乱写的东西进不了命令行
        self.h.M.paid("x'; reboot")
        self.assertIn("--post-data='ch='", posted[1])
        # 客户选了套餐：一起带上；套餐编号乱写的不带
        self.h.M.paid("alipay", "home-m")
        self.assertIn("--post-data='ch=alipay&plan=home-m'", posted[2])
        for bad in ("x'; reboot", "UPPER", "a b", "x" * 40, 5, None, ""):
            self.h.M.paid("wechat", bad)
            self.assertIn("--post-data='ch=wechat'", posted[-1], bad)
        # 管理通道断了：告诉页面
        self.h.exec_map["tailscale status --json"] = json.dumps({"BackendState": "Stopped"})
        res = self.h.M.paid("alipay")
        self.assertEqual(res[1] if isinstance(res, tuple) else None, "no_tailscale")

    def test_support_qr(self):
        qr = base64.b64decode(FX["support_qr"])
        got = []

        def download(cmd):
            path, url = re.findall(r"'([^']*)'", cmd)[:2]
            got.append(url)
            self.h.files[path] = qr
            return 0
        self.h.run_map["uclient-fetch -q -T 30 -O '/tmp/fleet/kf.png'"] = download
        self.h.exec_map = dict({"wc -c < '/tmp/fleet/kf.png'": self._size_and_hash}, **self.h.exec_map)

        def mv(cmd):
            src, dst = re.findall(r"'([^']*)'", cmd)[:2]
            self.h.files[dst] = self.h.files.pop(src)
            return 0
        self.h.run_map["mkdir -p /www/fleet-setup && mv -f "] = mv
        r = resp("active")
        self.serve(r)
        self.h.main()
        self.assertEqual(got, ["http://100.64.0.9:8080/v1/support-qr.png"])
        self.assertEqual(self.h.files["/www/fleet-setup/kf.png"], qr)
        info = self.h.to_py(self.h.M.status_info())
        self.assertEqual(info["support_url"], "https://kf.example.com/?d=4D5E6F")
        self.serve(resp("unchanged") | {"version": r["version"]})
        self.h.main()
        self.assertEqual(len(got), 1)  # 没变：不再下载
        # 服务器关了客服网站：二维码去掉，页面退回直接显示收款码
        r2 = copy.deepcopy(r)
        r2["version"] = "9" * 16
        del r2["support"]
        self.serve(r2)
        self.h.main()
        self.assertNotIn("/www/fleet-setup/kf.png", self.h.files)
        self.assertEqual(self.h.to_py(self.h.M.status_info())["support_url"], "")

    def test_bad_support_block_rejected(self):
        for change in ({"url": "http://kf.example.com/?d=4D5E6F"}, {"url": "https://kf.example.com/x?d=1"},
                       {"url": "https://evil.com/?d=12;reboot"}, {"qr": {"sha256": "ab", "size": 10}},
                       {"qr": {"sha256": "0" * 64, "size": 900000}}):
            r = copy.deepcopy(resp("active"))
            r["support"].update(change)
            self.assertIsNone(self.h.validate(r)[0], change)

    def test_client_timezone_reminder(self):
        h = self.h
        h.exec_map["date +%z"] = "-0800\n"
        h.files["/proc/net/arp"] = ("IP address       HW type     Flags       HW address            Mask     Device\n"
                                    "192.168.10.50    0x1         0x2         aa:bb:cc:dd:ee:01     *        br-lan\n"
                                    "192.168.10.51    0x1         0x2         aa:bb:cc:dd:ee:02     *        br-lan\n")
        h.files["/tmp/dhcp.leases"] = "1800003600 aa:bb:cc:dd:ee:01 192.168.10.50 iPhone-Li 01:aa\n"
        # 服务器还没设时区：不判断
        res = h.to_py(h.M.record_client_tz("192.168.10.50", "Asia/Shanghai", 480))
        self.assertTrue(res["ok"])
        self.assertEqual(h.M.tz_mismatch_report(h.to_lua({})), "0")
        self.assertNotIn("( sleep 2; /usr/bin/fleet-agent --now ) >/dev/null 2>&1 &", h.commands)
        del h.files["/etc/fleet/tz-clients.json"]
        state = {"tz_zone": "America/Los_Angeles", "tz_label": "UTC-8"}
        h.files["/etc/fleet/state.json"] = json.dumps(state)
        res = h.to_py(h.M.record_client_tz("192.168.10.50", "Asia/Shanghai", 480))
        self.assertEqual((res["ok"], res["zone"], res["label"]), (False, "America/Los_Angeles", "UTC-8"))
        self.assertIn("( sleep 2; /usr/bin/fleet-agent --now ) >/dev/null 2>&1 &", h.commands)  # 马上报给服务器
        # 同一时区的别名（温哥华）算对；不在租约里的设备用 MAC 后 4 位
        self.assertTrue(h.to_py(h.M.record_client_tz("192.168.10.51", "America/Vancouver", -480))["ok"])
        h.M.record_client_tz("192.168.10.51", "UTC", 0)
        self.assertEqual(h.M.tz_mismatch_report(h.to_lua(state)), "2:iPhone-Li~Asia/Shanghai,EE02~UTC")
        # 改好了：提醒取消
        h.M.record_client_tz("192.168.10.50", "America/Los_Angeles", -480)
        h.M.record_client_tz("192.168.10.51", "America/Los_Angeles", -480)
        self.assertEqual(h.M.tz_mismatch_report(h.to_lua(state)), "0")
        # 30 天没再检测的记录作废
        h.M.record_client_tz("192.168.10.50", "Asia/Tokyo", 540)
        h.now += 31 * 86400
        self.assertEqual(h.M.tz_mismatch_report(h.to_lua(state)), "0")
        for ip, tz, off in (("192.168.10.99", "UTC", 0), ("192.168.10.50", "a b", 0), ("192.168.10.50", "UTC", 9999),
                            ("x", "UTC", 0)):
            res = h.M.record_client_tz(ip, tz, off)
            self.assertIsNone(res[0] if isinstance(res, tuple) else res, (ip, tz, off))

    def test_status_info_for_setup_page(self):
        self.serve(resp("active"))
        self.h.main()
        info = self.h.to_py(self.h.M.status_info())
        self.assertEqual((info["status"], info["chain"], info["expire_at"], info["tz"]), ("active", "ok", 1798761600, "UTC-8"))
        self.assertEqual((info["pay_files"], info["ssid"]), (["wechat.png", "alipay.jpg", "service.png"], "OWRT"))
        self.assertIn("fleet-help", info["contact"])
        self.assertEqual(info["device"], "4D5E6F")  # 拿不到设备名时用 br-lan 的 MAC
        self.assertNotIn("12345678", json.dumps(info))  # 不带 WiFi 密码


class OtaTests(RunTests):
    """继承 RunTests 的准备工作；回复里带升级信息。"""

    def setUp(self):
        super().setUp()
        self.h.files["/etc/fleet/fw-sign.pub"] = PUB
        self.ota = resp("ota")
        self.h.exec_map["command -v usign"] = "/usr/bin/usign\n"
        self.h.exec_map["df -k /tmp"] = "480000\n"
        self.h.exec_map["wc -c"] = "%d\n" % self.ota["size"]
        self.h.exec_map["sha256sum"] = "%s  /tmp/fleet-ota/fw.bin\n" % self.ota["sha256"]

    def serve_ota(self, **change):
        r = resp("active")
        r["ota"] = dict(self.ota, **change)
        self.serve(r)

    def errors(self):
        # 后台升级没成的原因（下次同步报上去）；型号不对这种在同步里就发现的记在 last_error
        return self.h.files.get("/tmp/fleet/ota-result") or self.h.files.get("/etc/fleet/last_error")

    def test_happy_path_upgrades(self):
        self.serve_ota()
        self.h.main()
        self.assertEqual(self.h.upgrades, ["/tmp/fleet-ota/fw.bin"])
        cmds = "\n".join(self.h.commands)
        self.assertIn("'http://100.64.0.9:8080%s'" % self.ota["url"], cmds)
        self.assertIn("usign -V -q -m '/tmp/fleet-ota/fw.bin' -p '/etc/fleet/fw-sign.pub' -x '/tmp/fleet-ota/fw.bin.sig'", cmds)
        self.assertIn("sysupgrade -T '/tmp/fleet-ota/fw.bin'", cmds)
        att = json.loads(self.h.files["/etc/fleet/ota.json"])
        self.assertEqual((att["version"], att["tries"]), (self.ota["version"], 1))
        self.assertIsNone(self.errors())
        # 节点配置照样写好了（先更新配置，再升级）
        self.assertIn("/etc/fleet/proxy.json", self.h.files)

    def check_refused(self, code):
        self.h.main()
        self.assertEqual(self.h.upgrades, [])
        self.assertEqual(self.errors(), code)

    def test_no_public_key(self):
        del self.h.files["/etc/fleet/fw-sign.pub"]
        self.serve_ota()
        self.check_refused("ota_nokey")

    def test_bad_checksum(self):
        self.h.exec_map["sha256sum"] = "%s  /tmp/fleet-ota/fw.bin\n" % ("0" * 64)
        self.serve_ota()
        self.check_refused("ota_sha256")

    def test_bad_signature(self):
        self.h.run_map["usign -V"] = 256
        self.serve_ota()
        self.check_refused("ota_sig")

    def test_truncated_download(self):
        self.h.exec_map["wc -c"] = "100\n"
        self.serve_ota()
        self.check_refused("ota_download")

    def test_download_failure(self):
        self.h.exec_map["curl -sS -L --fail"] = "000 7\n"  # 连不上
        self.serve_ota()
        self.check_refused("ota_download")
        self.assertEqual(self.query()["err"], "")  # 这一轮同步时还不知道
        self.h.main()
        self.assertEqual(self.query()["err"], "ota_download")  # 下一轮报上去
        # 报上去就清掉；服务器不再发升级后，下一轮不会重复报
        self.serve(resp("unchanged"))
        self.h.main()
        self.h.main()
        self.assertEqual(self.query()["err"], "")

    def test_signature_download_failure(self):
        self.h.run_map["uclient-fetch -q -T 60 -O '/tmp/fleet-ota/fw.bin.sig'"] = 1024
        self.serve_ota()
        self.check_refused("ota_download")

    def test_image_rejected_by_sysupgrade(self):
        self.h.run_map["sysupgrade -T"] = 256
        self.serve_ota()
        self.check_refused("ota_image")

    def test_not_enough_memory(self):
        self.h.exec_map["df -k /tmp"] = "1000\n"
        self.serve_ota()
        self.check_refused("ota_space")

    def test_wrong_board(self):
        self.serve_ota(board="jdcloud,re-ss-01")
        self.check_refused("ota_board")

    def test_ota_switched_off_in_uci(self):
        self.h.set_uci("fleet", "main", "ota", "0")
        self.serve_ota()
        self.h.main()
        self.assertEqual(self.h.upgrades, [])
        self.assertFalse(any("/tmp/fleet-ota" in c for c in self.h.commands))

    def test_gives_up_after_two_tries_and_reports_failure(self):
        self.serve_ota()
        self.h.main()
        self.assertEqual(len(self.h.upgrades), 1)
        # 升级没成功，还是老版本：过了 15 分钟报一次 ota_failed
        self.h.now += 600
        self.h.main()
        self.assertNotEqual(self.query()["err"], "ota_failed")
        self.h.now += 600
        self.h.main()
        self.assertEqual(self.query()["err"], "ota_failed")
        self.assertEqual(len(self.h.upgrades), 2)  # 第二次尝试
        self.h.now += 3600
        self.h.main()
        self.h.main()
        self.assertEqual(len(self.h.upgrades), 2)  # 同一版本最多试两次

    def test_success_clears_attempt_record(self):
        self.serve_ota()
        self.h.main()
        self.h.files["/etc/fleet/build_id"] = self.ota["version"] + "\n"
        self.serve(resp("unchanged"))
        self.h.main()
        self.assertNotIn("/etc/fleet/ota.json", self.h.files)
        self.assertEqual(self.query()["build"], self.ota["version"])

    def test_old_firmware_cannot_be_upgraded(self):
        # 没有编译号（比如 1.1.0 之前的固件）：型号对上也不升级，等手动刷
        del self.h.files["/etc/fleet/build_id"]
        self.serve_ota()
        self.h.main()
        self.assertEqual(self.h.upgrades, [])


# ---------------------------------------------------------------- 温度、超温上报、屏幕
THERMAL = "/sys/class/thermal/thermal_zone%d/%s"
ROUTE_HEADER = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
ROUTE_LAN = "br-lan\t000AA8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n"
ROUTE_UP = ROUTE_HEADER + "wan\t00000000\t0100A8C0\t0003\t0\t0\t0\t00000000\t0\t0\t0\n" + ROUTE_LAN
ROUTE_DOWN = ROUTE_HEADER + ROUTE_LAN
SCREEN = {".name": "general", ".type": "settings", "enabled": "1", "fleet_defaults": "1",
          "custom_content": "??????", "temp_alert": "90", "control_port": "8377"}


class HealthTests(unittest.TestCase):
    STATUS = copy.deepcopy(TS_STATUS)
    STATUS["Self"]["HostName"] = "re-cs-02-1c2ab34d5e6f"
    STATUS["Self"]["Online"] = True

    def setUp(self):
        self.h = AgentHarness()
        self.h.files["/etc/openwrt_version"] = "r28000\n"
        self.h.files["/proc/net/route"] = ROUTE_UP
        self.h.files[THERMAL % (0, "type")] = "nss-top-thermal\n"
        self.h.files[THERMAL % (0, "temp")] = "61000\n"
        self.h.files[THERMAL % (4, "type")] = "cpu-thermal\n"
        self.set_temp(72.5)
        self.h.exec_map["tailscale status --json"] = json.dumps(self.STATUS)
        self.h.exec_map["echo $PPID"] = "77\n"
        c = self.h.cursor
        data = {k: self.h.to_py(c.committed[k]) for k in ("fleet", "dhcp", "system", "wireless")}
        data["athena_led"] = [dict(SCREEN), {".name": "cfg0a", ".type": "single_module", "module": "banner",
                                             "duration": "4"}]
        self.h.cursor = self.h.new_cursor(self.h.to_lua(data))
        self.serve(resp("active"))

    def set_temp(self, celsius):
        self.h.files[THERMAL % (4, "temp")] = "%d\n" % int(celsius * 1000)

    def serve(self, body):
        self.body = body
        self.h.exec_map["uclient-fetch"] = lambda cmd: json.dumps(self.body) + "__FLEET_RC=0\n"

    def fetches(self):
        return [c for c in self.h.commands if "uclient-fetch" in c and "/v1/config" in c]

    def screen_cmds(self):
        return [c for c in self.h.commands if "nc 127.0.0.1" in c]

    def health(self):
        self.assertEqual(self.h.main("--health"), 0)

    def screen_conf(self):
        return [s for s in self.h.to_py(self.h.cursor.committed["athena_led"]) if s[".name"] == "general"][0]

    def test_cpu_temp_uses_cpu_zone_and_rounds(self):
        self.assertEqual(self.h.M.cpu_temp(), 73)
        del self.h.files[THERMAL % (4, "type")]  # 没有叫 cpu 的传感器：退回 thermal_zone4
        self.assertEqual(self.h.M.cpu_temp(), 73)
        del self.h.files[THERMAL % (4, "temp")]
        self.assertIsNone(self.h.M.cpu_temp())

    def test_hysteresis(self):
        M = self.h.M
        self.set_temp(89)
        r = M.health_check(90, 1000)
        self.assertEqual((r.temp, r.hot, r.changed), (89, False, False))
        self.set_temp(90)
        r = M.health_check(90, 1060)
        self.assertEqual((r.hot, r.since, r.changed), (True, 1060, True))
        self.set_temp(88)  # 只降了 2℃：还算超温，开始时间不变
        r = M.health_check(90, 1120)
        self.assertEqual((r.hot, r.since, r.changed), (True, 1060, False))
        self.set_temp(87)
        r = M.health_check(90, 1180)
        self.assertEqual((r.hot, r.since, r.changed), (False, None, True))

    def test_sync_reports_temperature(self):
        self.h.main("--now")
        self.assertIn("&temp=73&hot=0&", self.fetches()[-1])
        self.assertEqual(self.h.files[self.h.M.REPORTED_FILE], "0")

    def test_overheat_is_reported_at_once_and_only_once(self):
        self.h.main("--now")
        n = len(self.fetches())
        self.set_temp(95)
        self.health()
        self.assertEqual(len(self.fetches()), n + 1)
        self.assertIn("&temp=95&hot=1&", self.fetches()[-1])
        self.assertTrue(any("超过 90℃" in m for m in self.h.logs))
        self.health()  # 已经报过：不再同步
        self.assertEqual(len(self.fetches()), n + 1)
        self.set_temp(86)
        self.health()
        self.assertIn("&temp=86&hot=0&", self.fetches()[-1])
        self.assertTrue(any("解除" in m for m in self.h.logs))

    def test_unreported_alarm_retries_next_minute(self):
        self.set_temp(95)
        self.h.exec_map["uclient-fetch"] = "__FLEET_RC=4\n"  # 下发服务暂时连不上
        self.health()
        self.health()
        self.assertEqual(len(self.fetches()), 2)
        self.serve(resp("active"))
        self.health()
        self.assertEqual(self.h.files[self.h.M.REPORTED_FILE], "1")
        self.health()
        self.assertEqual(len(self.fetches()), 3)

    def test_threshold_from_fleet_config(self):
        self.h.set_uci("fleet", "main", "temp_alert", "75")
        self.set_temp(80)
        self.health()
        self.assertIn("&hot=1&", self.fetches()[-1])
        self.assertEqual(self.screen_conf()["temp_alert"], "75")  # 屏幕的闪烁告警也跟着改
        for bad in ("abc", "5", "500"):
            self.assertEqual(self.h.M.temp_threshold(self.h.lua.table_from({"temp_alert": bad})), 90)

    def test_fleet_disabled_still_runs_screen_but_never_syncs(self):
        self.h.set_uci("fleet", "main", "enabled", "0")
        self.set_temp(99)
        self.health()
        self.assertEqual(self.fetches(), [])
        self.assertEqual(self.screen_conf()["custom_content"], "4D5E6F")

    def test_screen_id_from_device_name(self):
        self.health()
        conf = self.screen_conf()
        # 只显示 6 位编号，不带 WiFi 密码（1.4.7）
        self.assertEqual((conf["custom_content"], conf["fleet_id"]), ("4D5E6F", "4D5E6F"))
        self.assertEqual(self.h.screen_restarts, 1)
        banner = [x for x in self.h.uci("athena_led") if x.get("module") == "banner"][0]
        self.assertEqual(banner["duration"], "4")
        self.health()
        self.assertEqual(self.h.screen_restarts, 1)

    def test_screen_drops_wifi_password_written_by_old_firmware(self):
        # 老版本在编号后面带了 WiFi 密码、那一屏放长到 10 秒：升级后只留编号，改回 4 秒
        self.h.set_uci("athena_led", "general", "custom_content", "4D5E6F K7MH3X9QPW")
        self.h.set_uci("athena_led", "general", "fleet_id", "4D5E6F K7MH3X9QPW")
        banner = [x for x in self.h.uci("athena_led") if x.get("module") == "banner"][0]
        self.h.set_uci("athena_led", banner[".name"], "duration", "10")
        self.h.set_uci("wireless", "default_radio0", "key", "K7MH3X9QPW")
        self.health()
        conf = self.screen_conf()
        self.assertEqual((conf["custom_content"], conf["fleet_id"]), ("4D5E6F", "4D5E6F"))
        banner = [x for x in self.h.uci("athena_led") if x.get("module") == "banner"][0]
        self.assertEqual(banner["duration"], "4")
        self.health()
        self.assertEqual(self.h.screen_restarts, 1)

    def test_screen_id_falls_back_to_lan_mac(self):
        self.h.exec_map["tailscale status --json"] = json.dumps({"BackendState": "Running", "Self": {"HostName": "OpenWrt"}})
        self.h.files["/sys/class/net/br-lan/address"] = "1C:2A:B3:00:00:0A\n"
        self.health()
        self.assertEqual(self.screen_conf()["custom_content"], "00000A")

    def test_screen_text_set_by_admin_is_kept(self):
        self.h.set_uci("athena_led", "general", "custom_content", "HELLO")
        self.health()
        self.assertEqual(self.screen_conf()["custom_content"], "HELLO")
        self.assertEqual(self.h.screen_restarts, 0)

    def test_screen_not_managed_is_left_alone(self):
        c = self.h.cursor
        c.delete(c, "athena_led", "general", "fleet_defaults")
        c.commit(c, "athena_led")
        self.set_temp(95)
        self.health()
        self.assertEqual(self.screen_conf()["custom_content"], "??????")
        self.assertEqual(self.screen_cmds(), [])

    def test_screen_messages(self):
        self.health()  # 第一次：填编号、重启屏幕程序，这一分钟不插播
        self.assertEqual(self.screen_cmds(), [])
        self.health()  # 一切正常：不插播
        self.assertEqual(self.screen_cmds(), [])

        cases = [
            ({"/proc/net/route": ROUTE_DOWN}, None, "NET DOWN"),
            ({}, {"BackendState": "NeedsLogin"}, "TS DOWN"),
            ({}, dict(self.STATUS, Self=dict(self.STATUS["Self"], Online=False)), "TS DOWN"),
        ]
        for files, ts, text in cases:
            self.h.files.update(files)
            if ts is not None:
                self.h.exec_map["tailscale status --json"] = json.dumps(ts)
            for minute in (0, 1):  # 紧急提示每分钟都插播 8 秒
                self.h.now = 1800000000 + minute * 60
                n = len(self.screen_cmds())
                self.health()
                self.assertEqual(len(self.screen_cmds()), n + 1)
                self.assertIn("'show 8 %s\\n' '" + text + "'", self.screen_cmds()[-1])
            self.h.files["/proc/net/route"] = ROUTE_UP
            self.h.exec_map["tailscale status --json"] = json.dumps(self.STATUS)

        for status, text in (("expired", "EXPIRED"), ("limited", "LIMIT"), ("disabled", "STOPPED"),
                             ("pending", "WAIT"), ("no_nodes", "NO NODE")):
            self.h.files["/etc/fleet/state.json"] = json.dumps({"status": status})
            self.h.now = 1800000000
            self.health()
            self.assertIn("'show 15 %s\\n' '" + text + "'", self.screen_cmds()[-1])
            n = len(self.screen_cmds())
            self.h.now = 1800000060  # 长期提示隔一分钟才插播一次
            self.health()
            self.assertEqual(len(self.screen_cmds()), n)
        # 1.4.19：本月流量快用完了
        self.h.files["/etc/fleet/state.json"] = json.dumps({"status": "active", "quota_warn": 95})
        self.h.now = 1800000000
        self.health()
        self.assertIn("'show 15 %s\\n' 'DATA 95%'", self.screen_cmds()[-1])
        # 后台留言比账号状态优先
        self.h.now = 1800000000
        self.h.files["/etc/fleet/state.json"] = json.dumps({"status": "expired", "notice": "PAY BY 12-01"})
        self.health()
        self.assertIn("'PAY BY 12-01'", self.screen_cmds()[-1])
        # 链路断了：紧急提示，每分钟都插播
        self.h.files["/etc/fleet/state.json"] = json.dumps({"status": "active", "chain": "down"})
        self.h.now = 1800000060
        self.health()
        self.assertIn("'show 8 %s\\n' 'PROXY ERR'", self.screen_cmds()[-1])
        # 没分配住宅 IP：长期提示
        self.h.files["/etc/fleet/state.json"] = json.dumps({"status": "active", "chain": "noip"})
        self.h.now = 1800000000
        self.health()
        self.assertIn("'show 15 %s\\n' 'NO IP'", self.screen_cmds()[-1])

    def test_expiry_and_timezone_reminders(self):
        self.health()  # 第一次：填编号、重启屏幕程序
        now = 1800000000
        cases = [
            ({"status": "active", "expire_at": now + 3 * 86400 - 100}, "EXP 3D"),
            ({"status": "active", "expire_at": now + 3600}, "EXP 1D"),
            ({"status": "active", "expire_at": now - 10}, "EXP TODAY"),  # 面板还没改成到期
            ({"status": "active", "expire_at": now + 10 * 86400, "tz_at": now - 3600, "tz_label": "UTC-8"},
             "TZ UTC-8 SET PHONE"),
            ({"status": "active", "expire_at": now + 86400, "chain": "noip", "tz_at": now, "tz_label": "UTC-8"}, "EXP 1D"),
            ({"status": "active", "chain": "noip", "tz_at": now, "tz_label": "UTC-8"}, "NO IP"),
            ({"status": "active", "tz_at": now, "tz_label": "x'; reboot"}, "TZ CHANGED SET PHONE"),
        ]
        for state, text in cases:
            self.h.files["/etc/fleet/state.json"] = json.dumps(state)
            self.h.now = now
            self.health()
            self.assertIn("'show 15 %s\\n' '" + text + "'", self.screen_cmds()[-1], state)
        # 时区提醒只显示 3 天；到期还远：不插播
        self.h.files["/etc/fleet/state.json"] = json.dumps({"status": "active", "expire_at": now + 30 * 86400,
                                                             "tz_at": now - 4 * 86400, "tz_label": "UTC-8"})
        n = len(self.screen_cmds())
        self.health()
        self.assertEqual(len(self.screen_cmds()), n)

    def test_net_down_shows_setup_page_address(self):
        self.h.cursor.committed["network"] = self.h.to_lua([{".name": "lan", ".type": "interface", "ipaddr": "192.168.10.1"}])
        self.h.cursor.staged["network"] = self.h.cursor.committed["network"]
        self.health()
        self.h.files["/proc/net/route"] = ROUTE_DOWN
        self.health()
        self.assertIn("'show 8 %s\\n' 'NET DOWN 192.168.10.1'", self.screen_cmds()[-1])

    def test_ping_triggers_immediate_sync(self):
        self.h.main("--now")
        n = len(self.fetches())
        answer = {"sync": False}
        self.h.exec_map = dict({"/v1/ping?ver=": lambda cmd: json.dumps(answer) + "__FLEET_RC=0\n"}, **self.h.exec_map)
        self.health()
        self.assertEqual(len(self.fetches()), n)
        self.assertTrue([c for c in self.h.commands if "/v1/ping?ver=" in c])
        answer["sync"] = True  # 管理页刚续费
        self.health()
        self.assertEqual(len(self.fetches()), n + 1)

    def test_setup_page_redirect_follows_lan_address(self):
        c = self.h.cursor
        for name, data in (("network", [{".name": "lan", ".type": "interface", "ipaddr": "192.168.2.1/24"}]),
                           ("firewall", [{".name": "fleet_setup_redirect", ".type": "redirect", "src_dip": "192.168.10.1",
                                          "src_dport": "80", "dest_port": "81"}])):
            c.committed[name] = self.h.to_lua(data)
            c.staged[name] = self.h.to_lua(data)
        self.health()
        fw = [x for x in self.h.uci("firewall") if x[".name"] == "fleet_setup_redirect"][0]
        self.assertEqual(fw["src_dip"], "192.168.2.1")
        self.assertIn("/etc/init.d/firewall reload >/dev/null 2>&1", self.h.commands)
        n = self.h.commands.count("/etc/init.d/firewall reload >/dev/null 2>&1")
        self.health()
        self.assertEqual(self.h.commands.count("/etc/init.d/firewall reload >/dev/null 2>&1"), n)

    def test_proxy_watchdog(self):
        self.h.files["/etc/fleet/proxy.json"] = "{}"
        self.health()
        self.assertEqual(self.h.restarts, 0)
        self.h.exec_map["pidof sing-box"] = ""  # 进程或 nft 表没了
        self.health()
        self.assertEqual(self.h.restarts, 1)
        self.h.now += 60
        self.health()
        self.assertEqual(self.h.restarts, 1)  # 5 分钟内不重复重启
        self.h.now += 300
        self.health()
        self.assertEqual(self.h.restarts, 2)
        cmd = [c for c in self.h.commands if "pidof sing-box" in c][-1]
        self.assertIn("nft list table inet sing-box", cmd)

    def test_proxy_not_up_right_after_boot_is_not_a_crash(self):
        """1.4.25：刚开机 3 分钟内代理还在启动，照样拉一把，但不记“代理崩溃”（以前重启、刷机后每台都多记一次）。"""
        self.h.files["/etc/fleet/proxy.json"] = "{}"
        self.h.exec_map["pidof sing-box"] = ""
        self.h.files["/proc/uptime"] = "100.00 1.00\n"
        self.health()
        self.assertEqual(self.h.restarts, 1)
        self.assertEqual(self.h.M.health_counts(self.h.now)[1], 0)
        self.h.now += 400
        self.h.files["/proc/uptime"] = "500.00 1.00\n"
        self.health()
        self.assertGreater(self.h.restarts, 1)
        self.assertGreaterEqual(self.h.M.health_counts(self.h.now)[1], 1)

    def test_needs_login_shows_on_screen_and_still_relogins(self):
        # 每分钟的检查只管屏幕；重新登录由每 10 分钟的同步去做（一小时最多一次）
        self.health()
        self.h.exec_map["tailscale status --json"] = json.dumps({"BackendState": "NeedsLogin"})
        self.health()
        self.assertIn("'TS DOWN'", self.screen_cmds()[-1])
        self.assertEqual(self.h.relogins, 0)
        self.h.main("--now")
        self.assertEqual(self.h.relogins, 1)

    def test_screen_command_is_quoted(self):
        cmd = self.h.M.screen_command(8377, 8, "A'B")
        self.assertEqual(cmd, "printf 'show 8 %s\\n' 'A'\\''B' | nc 127.0.0.1 8377 >/dev/null 2>&1 &")

    def test_wan_up(self):
        self.assertTrue(self.h.M.wan_up())
        self.h.files["/proc/net/route"] = ROUTE_DOWN
        self.assertFalse(self.h.M.wan_up())
        del self.h.files["/proc/net/route"]
        self.assertIsNone(self.h.M.wan_up())


class PortalTests(unittest.TestCase):
    ARP = ("IP address       HW type     Flags       HW address            Mask     Device\n"
           "192.168.10.50    0x1         0x2         aa:bb:cc:dd:ee:01     *        br-lan\n"
           "192.168.10.51    0x1         0x2         aa:bb:cc:dd:ee:02     *        br-lan\n")
    LEASES = "1800003600 aa:bb:cc:dd:ee:01 192.168.10.50 iPhone-Li 01:aa\n"

    def setUp(self):
        self.h = AgentHarness()
        self.h.files["/proc/net/arp"] = self.ARP
        self.h.files["/tmp/dhcp.leases"] = self.LEASES

    def portal_records(self):
        return json.loads(self.h.files.get("/etc/fleet/portal-clients.json", "{}"))

    def test_probe_response(self):
        M = self.h.M
        self.assertEqual(M.probe_response("captive.apple.com"), (200, "text/html", "Success\n"))
        self.assertEqual(M.probe_response("connectivitycheck.gstatic.com"), (204, None, ""))
        self.assertEqual(M.probe_response("www.gstatic.com"), (204, None, ""))
        self.assertEqual(M.probe_response("clients3.google.com"), (204, None, ""))
        self.assertEqual(M.probe_response("www.msftconnecttest.com"), (200, "text/plain", "Microsoft Connect Test\n"))
        self.assertEqual(M.probe_response("www.msftncsi.com"), (200, "text/plain", "Microsoft NCSI\n"))
        self.assertEqual(M.probe_response("detectportal.firefox.com"), (200, "text/plain", "success\n"))
        self.assertIsNone(M.probe_response("example.com"))
        self.assertIsNone(M.probe_response("captive.apple.com.evil.com"))
        self.assertEqual(M.probe_response("CAPTIVE.APPLE.COM"), (200, "text/html", "Success\n"))  # 大小写不敏感
        self.assertEqual(M.probe_response("captive.apple.com:80"), (200, "text/html", "Success\n"))  # 带端口也认

    def test_half_resolved_arp_is_not_one_shared_device(self):
        """1.4.10 修：手机刚连上发探测时 ARP 常常还没解析完（0x0、MAC 全 0），
        以前几台这样的设备被记成同一个 00:00:00:00:00:00，一台弹过别的就都不弹了。"""
        M, h = self.h.M, self.h
        h.files["/proc/net/arp"] = self.ARP + (
            "192.168.10.60    0x1         0x0         00:00:00:00:00:00     *        br-lan\n"
            "192.168.10.61    0x1         0x0         00:00:00:00:00:00     *        br-lan\n")
        h.files["/tmp/dhcp.leases"] = self.LEASES + "1800003600 aa:bb:cc:dd:ee:60 192.168.10.60 Redmi 01:aa\n"
        # .60 ARP 还没好，但 DHCP 刚给过它地址：按租约里的 MAC 认
        self.assertTrue(M.portal_due("192.168.10.60"))
        self.assertTrue(M.record_portal("192.168.10.60", "shown"))
        self.assertIn("aa:bb:cc:dd:ee:60", self.portal_records())
        self.assertNotIn("00:00:00:00:00:00", self.portal_records())
        # .61 两边都查不到：认不出，不弹也不记（下次探测 ARP 好了再弹）
        self.assertFalse(M.portal_due("192.168.10.61"))
        self.assertEqual(M.record_portal("192.168.10.61", "shown"), (None, "mac"))
        # 别的设备不受 .60 弹过的影响
        self.assertTrue(M.portal_due("192.168.10.51"))

    def test_diagnose_lists_portal_records(self):
        M, h = self.h.M, self.h
        M.record_portal("192.168.10.50", "shown")
        M.record_portal("192.168.10.51", "optout")
        text = M.diagnose()
        self.assertIn("联网检测弹窗", text)
        self.assertIn("…ee:01 iPhone-Li", text)
        self.assertIn("选了不再提示", text)
        self.assertNotIn("aa:bb:cc:dd:ee:01", text)  # MAC 只留后几位

    def test_diagnose_shows_wifi(self):
        text = self.h.M.diagnose()
        self.assertIn("== WiFi ==", text)
        self.assertIn("radio0：", text)
        self.assertNotIn("12345678", text)  # 不显示密码

    def test_portal_due_and_record(self):
        M, h = self.h.M, self.h
        # 没记过：弹；认不出是哪台设备（ARP 里没有）：不弹
        self.assertTrue(M.portal_due("192.168.10.50"))
        self.assertFalse(M.portal_due("192.168.10.99"))
        self.assertEqual(M.record_portal("192.168.10.99", "shown"), (None, "mac"))
        # 展示（302）就算弹过
        self.assertTrue(M.record_portal("192.168.10.50", "shown"))
        self.assertFalse(M.portal_due("192.168.10.50"))
        # 23 小时后：还不弹；25 小时后：弹
        h.now += 23 * 3600
        self.assertFalse(M.portal_due("192.168.10.50"))
        h.now += 2 * 3600
        self.assertTrue(M.portal_due("192.168.10.50"))
        # 完成：记时区和语言
        self.assertTrue(M.record_portal("192.168.10.50", "done", "America/Los_Angeles", "en-US"))
        rec = self.portal_records()["aa:bb:cc:dd:ee:01"]
        self.assertEqual((rec["tz"], rec["lang"], rec["name"]), ("America/Los_Angeles", "en-US", "iPhone-Li"))
        self.assertFalse(M.portal_due("192.168.10.50"))
        # 格式不对的时区/语言不记（原来的还在）
        M.record_portal("192.168.10.50", "done", "a b", "en_US!")
        rec = self.portal_records()["aa:bb:cc:dd:ee:01"]
        self.assertEqual((rec["tz"], rec["lang"]), ("America/Los_Angeles", "en-US"))
        # 不再提示：以后都不弹
        self.assertTrue(M.record_portal("192.168.10.50", "optout"))
        h.now += 30 * 86400
        self.assertFalse(M.portal_due("192.168.10.50"))
        # 30 天没再检测的记录作废（另一台设备）
        M.record_portal("192.168.10.51", "shown")
        h.now += 31 * 86400
        self.assertTrue(M.portal_due("192.168.10.51"))

    def test_ensure_portal_dns(self):
        h, c = self.h, self.h.cursor
        # 没有内网地址：不动
        self.assertFalse(h.M.ensure_portal_dns(c, None))
        # 加上 7 个探测域名
        self.assertTrue(h.M.ensure_portal_dns(c, "192.168.10.1"))
        sec = [s for s in h.uci("dhcp") if s[".name"] == "cfg01411c"][0]
        self.assertEqual(sec["address"], ["/" + d + "/192.168.10.1" for d in h.to_py(h.M.PROBE_DOMAINS)])
        # 再跑一次：没变化，不提交
        n = c.commits
        self.assertFalse(h.M.ensure_portal_dns(c, "192.168.10.1"))
        self.assertEqual(c.commits, n)
        # 内网地址改了：跟着改
        self.assertTrue(h.M.ensure_portal_dns(c, "192.168.2.1"))
        sec = [s for s in h.uci("dhcp") if s[".name"] == "cfg01411c"][0]
        self.assertEqual(sec["address"], ["/" + d + "/192.168.2.1" for d in h.to_py(h.M.PROBE_DOMAINS)])
        # 别的 address 项原样保留，旧的探测域名项去掉
        h.set_uci("dhcp", "cfg01411c", "address", ["/example.com/1.2.3.4", "/captive.apple.com/192.168.10.1"])
        self.assertTrue(h.M.ensure_portal_dns(c, "192.168.10.1"))
        sec = [s for s in h.uci("dhcp") if s[".name"] == "cfg01411c"][0]
        self.assertEqual(sec["address"],
                         ["/example.com/1.2.3.4"] + ["/" + d + "/192.168.10.1" for d in h.to_py(h.M.PROBE_DOMAINS)])

    def test_portal_status(self):
        h = self.h
        # 没状态：空值，不报错
        info = h.to_py(h.M.portal_status())
        self.assertEqual((info["egress"], info["chain"], info["status"]), ("", "", ""))
        self.assertTrue(info["ipv6_blocked"])
        # 有状态和配置
        h.files["/etc/openwrt_version"] = "1.4.2-26.11.28\n"
        h.files["/etc/fleet/state.json"] = json.dumps({
            "status": "active", "chain": "ok", "egress": "203.0.113.50",
            "expire_at": 1798761600, "tz_zone": "America/Los_Angeles", "tz_label": "UTC-8"})
        last = resp("active")
        last["domain_block"] = True
        h.files["/etc/fleet/last.json"] = json.dumps(last)
        info = h.to_py(h.M.portal_status())
        self.assertEqual((info["egress"], info["chain"], info["status"], info["expire_at"]),
                         ("203.0.113.50", "ok", "active", 1798761600))
        self.assertEqual((info["tz_zone"], info["tz_label"]), ("America/Los_Angeles", "UTC-8"))
        self.assertEqual((info["udp"], info["domain_block"]), (True, True))
        self.assertEqual(info["firmware"], "1.4.2-26.11.28")


class NoticeTests(unittest.TestCase):
    def setUp(self):
        self.h = AgentHarness()

    def test_clean_notice(self):
        M = self.h.M
        self.assertEqual(M.clean_notice("  pay   by 12-01 "), "PAY BY 12-01")
        self.assertEqual(M.clean_notice("CALL 13800000000"), "CALL 13800000000")
        for bad in ("续费", "a" * 25, "x;rm -rf /", "a'b", "", "   ", None, 5):
            self.assertIsNone(M.clean_notice(bad), repr(bad))

    def test_notice_saved_and_kept_when_unchanged(self):
        h = self.h
        h.exec_map["tailscale status --json"] = json.dumps(TS_STATUS)
        h.exec_map["echo $PPID"] = "5\n"
        r = resp("notice")
        self.assertEqual(r["notice"], "PAY BY 12-01")  # 服务器发出来的就是规范写法
        h.exec_map["uclient-fetch"] = json.dumps(r) + "__FLEET_RC=0\n"
        h.main()
        self.assertEqual(json.loads(h.files["/etc/fleet/state.json"])["notice"], "PAY BY 12-01")
        h.exec_map["uclient-fetch"] = json.dumps(resp("unchanged")) + "__FLEET_RC=0\n"
        h.main()
        self.assertEqual(json.loads(h.files["/etc/fleet/state.json"])["notice"], "PAY BY 12-01")
        # 新配置里没有留言：清掉
        h.exec_map["uclient-fetch"] = json.dumps(resp("active")) + "__FLEET_RC=0\n"
        h.main()
        self.assertNotIn("notice", json.loads(h.files["/etc/fleet/state.json"]))

    def test_bad_notice_does_not_block_config(self):
        r = resp("active")
        r["notice"] = "续费"
        cfg, err = self.h.validate(r)
        self.assertIsNotNone(cfg, err)
        self.assertIsNone(self.h.to_py(cfg).get("notice"))


if __name__ == "__main__":
    unittest.main()
