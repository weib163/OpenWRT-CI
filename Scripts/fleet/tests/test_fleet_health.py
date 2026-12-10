import subprocess
import socket
import shutil
"""1.4.3：健康数据、家里没人用才升级、升级后自检、远程操作（重启、重启代理、诊断）。

运行：python3 -m unittest discover -s Scripts/fleet/tests -v
需要：pip install lupa
"""

import copy
import json
import os
import re
import sys
import unittest
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from harness import TS_STATUS, AgentHarness, load_fixtures  # noqa: E402

FX = load_fixtures()
OLD = "26.11.20-10.00.00"
NEW = "26.11.24-01.23.45"
BOARD = "jdcloud,re-cs-02"
PUB = "untrusted comment: fleet firmware signing key public key\nRWQf6LRCGA9i5yJJmB0uO6gNhGeM6A1CLMNHnPeUX4s4lh7Qz7QzQ9wz\n"
ROUTE = ("Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
         "pppoe-wan\t00000000\t0100A8C0\t0003\t0\t0\t0\t00000000\t0\t0\t0\n"
         "br-lan\t000AA8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n")
NETDEV = """Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo:    5000      10    0    0    0     0          0         0     5000      10    0    0    0     0       0          0
br-lan: {lan} 100 0 0 0 0 0 0 0 100 0 0 0 0 0 0
phy0-ap0: {wifi} 100 0 0 0 0 0 0 0 100 0 0 0 0 0 0
phy1-ap0: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0
pppoe-wan: {wan} 100 0 0 0 0 0 0 0 100 0 0 0 0 0 0
tailscale0: {ts} 100 0 0 0 0 0 0 0 100 0 0 0 0 0 0
"""
WIRELESS_UP = {"radio0": {"up": True, "disabled": False, "interfaces": [{"ifname": "phy0-ap0"}]},
               "radio1": {"up": True, "disabled": False, "interfaces": [{"ifname": "phy1-ap0"}]}}


def resp(name):
    return copy.deepcopy(FX[name])


class Base(unittest.TestCase):
    def setUp(self):
        self.h = AgentHarness()
        f = self.h.files
        f["/etc/fleet/build_id"] = OLD + "\n"
        f["/etc/fleet-firmware"] = "1.4.3-26.11.20\n"
        f["/tmp/sysinfo/board_name"] = BOARD + "\n"
        f["/proc/net/route"] = ROUTE
        f["/proc/uptime"] = "86400.12 170000.00\n"
        f["/proc/meminfo"] = "MemTotal:  1004000 kB\nMemFree:  300000 kB\nMemAvailable:  215040 kB\n"
        f["/proc/sys/kernel/random/boot_id"] = "boot-1\n"
        self.status = copy.deepcopy(TS_STATUS)
        self.status["Self"]["HostName"] = "re-cs-02-1c2ab34d5e6f"
        self.status["Self"]["Online"] = True
        self.h.exec_map["tailscale status --json"] = json.dumps(self.status)
        self.h.exec_map["tailscale version"] = "1.90.6\n"
        self.h.exec_map["echo $PPID"] = "1234\n"
        self.h.exec_map["ubus call network.wireless status"] = json.dumps(WIRELESS_UP)
        self.h.exec_map["pidof dnsmasq"] = "ok\n"
        self.h.exec_map["pidof uhttpd"] = "ok\n"
        self.h.exec_map["nslookup www.baidu.com"] = "Server: 127.0.0.1\nName: www.baidu.com\nAddress: 1.2.3.4\n"
        self.answer = {"sync": False}
        self.pings = []
        self.h.exec_map["/v1/ping?ver="] = self._ping
        self.serve(resp("active"))

    def _ping(self, cmd):
        self.pings.append(cmd.split("'")[1])
        return json.dumps(self.answer) + "__FLEET_RC=0\n"

    def serve(self, body):
        self.body = body

        def fetch(cmd):
            self.last_url = cmd.split("'")[1]
            return json.dumps(self.body) + "__FLEET_RC=0\n"
        self.h.exec_map["uclient-fetch -q -T 20 -O - 'http://100.64.0.9:8080/v1/config"] = fetch

    def query(self):
        return {k: v[0] for k, v in urllib.parse.parse_qs(urllib.parse.urlsplit(self.last_url).query,
                                                        keep_blank_values=True).items()}

    def netdev(self, lan=0, wifi=0, wan=0, ts=0):
        self.h.files["/proc/net/dev"] = NETDEV.format(lan=lan, wifi=wifi, wan=wan, ts=ts)

    def json_file(self, path):
        return json.loads(self.h.files[path]) if path in self.h.files else None

    def health(self):
        self.assertEqual(self.h.main("--health"), 0)


class TrafficTests(Base):
    def test_counters_and_rate(self):
        M = self.h.M
        self.netdev(lan=1000, wifi=2000, wan=3000, ts=500)
        c = self.h.to_py(M.traffic_counters())
        self.assertEqual((c["lan"], c["wifi"], c["wan"], c["ts"]), (1000, 2000, 3000, 500))
        samples = [{"t": 1000, "lan": 0, "wifi": 0, "wan": 0, "ts": 0},
                   {"t": 1300, "lan": 7_500_000, "wifi": 1000, "wan": 40_000_000, "ts": 38_000_000}]
        # 宽带口 4000 万字节里 3800 万是路由器自己经管理通道下载的：家里只有 200 万；br-lan 750 万最大
        self.assertEqual(M.traffic_kbps(self.h.to_lua(samples), 1300, 600), 200)
        samples[1]["lan"] = 0  # br-lan 被硬件加速“藏”起来了：退回宽带口减管理通道
        self.assertEqual(M.traffic_kbps(self.h.to_lua(samples), 1300, 600), 53)
        samples[1]["wan"] = 10  # 计数器归零（重新拨号）：这一项不算
        self.assertEqual(M.traffic_kbps(self.h.to_lua(samples), 1300, 600), 0)
        self.assertIsNone(M.traffic_kbps(self.h.to_lua(samples), 1600, 600))  # 采样停了
        self.assertIsNone(M.traffic_kbps(self.h.to_lua(samples[1:]), 1300, 600))  # 只有一个点

    def test_sampled_every_minute_and_reported(self):
        for i in range(12):
            self.netdev(lan=i * 750_000)  # 每分钟 75 万字节 = 100 kbit/s
            self.health()
            self.h.now += 60
        samples = self.json_file("/tmp/fleet/traffic.json")
        self.assertLessEqual(len(samples), 15)
        self.h.now -= 60
        self.h.main("--now")
        q = self.query()
        self.assertEqual(q["kbps"], "100")
        self.assertEqual((q["up"], q["mem"], q["rb"], q["sc"]), ("86400", "210", "0", "0"))


class NetEventsTests(Base):
    """1.4.31 断线记录：客户说断线，诊断报告要能看出是设备自己离开 WiFi、信号够不着、路由器断开，还是海外线路 / 宽带不通。"""

    # 2026-12-10 一台 Mac 的真实经过（系统日志原样的格式）：5G 上自己断开两次 → 改连 2.4G（地址不一样）→ 12 秒后又走 → 回 5G
    LOG = """Thu Dec 10 01:44:42 2026 daemon.notice hostapd: phy0-ap0: AP-STA-CONNECTED 2a:5b:d5:55:82:8e auth_alg=open
Thu Dec 10 01:45:05 2026 daemon.info hostapd: phy0-ap0: STA 2a:5b:d5:55:82:8e IEEE 802.11: disconnected due to excessive missing ACKs
Thu Dec 10 01:45:05 2026 daemon.notice hostapd: phy0-ap0: AP-STA-DISCONNECTED 2a:5b:d5:55:82:8e
Thu Dec 10 01:45:35 2026 daemon.info hostapd: phy0-ap0: STA 2a:5b:d5:55:82:8e IEEE 802.11: deauthenticated due to inactivity (timer DEAUTH/REMOVE)
Thu Dec 10 02:39:03 2026 daemon.notice hostapd: phy0-ap0: AP-STA-DISCONNECTED 2a:d8:21:01:c9:fd
Thu Dec 10 02:39:03 2026 daemon.info hostapd: phy0-ap0: STA 2a:d8:21:01:c9:fd IEEE 802.11: disassociated
Thu Dec 10 02:39:04 2026 daemon.info hostapd: phy0-ap0: STA 2a:d8:21:01:c9:fd IEEE 802.11: deauthenticated due to inactivity (timer DEAUTH/REMOVE)
Thu Dec 10 02:39:06 2026 daemon.info hostapd: phy0-ap0: STA 2a:d8:21:01:c9:fd IEEE 802.11: authenticated
Thu Dec 10 02:39:06 2026 daemon.notice hostapd: phy0-ap0: AP-STA-CONNECTED 2a:d8:21:01:c9:fd auth_alg=open
Thu Dec 10 02:39:08 2026 daemon.notice hostapd: phy0-ap0: AP-STA-DISCONNECTED 2a:d8:21:01:c9:fd
Thu Dec 10 02:39:08 2026 daemon.info hostapd: phy0-ap0: STA 2a:d8:21:01:c9:fd IEEE 802.11: disassociated
Thu Dec 10 02:39:14 2026 daemon.notice hostapd: phy1-ap0: AP-STA-CONNECTED 36:f6:30:58:3e:d6 auth_alg=open
Thu Dec 10 02:39:26 2026 daemon.notice hostapd: phy1-ap0: AP-STA-DISCONNECTED 36:f6:30:58:3e:d6
Thu Dec 10 02:39:27 2026 daemon.info hostapd: phy1-ap0: STA 36:f6:30:58:3e:d6 IEEE 802.11: disassociated
Thu Dec 10 02:39:27 2026 daemon.err sing-box[5181]: connection: open connection to 117.185.24.225:80: i/o timeout
Thu Dec 10 02:40:30 2026 daemon.notice hostapd: phy0-ap0: AP-STA-CONNECTED 2a:d8:21:01:c9:fd auth_alg=open
Sat Dec 12 09:00:00 2026 daemon.notice hostapd: phy1-ap0: AP-STA-DISCONNECTED aa:bb:cc:dd:ee:01
Sat Dec 12 09:00:00 2026 daemon.info hostapd: phy1-ap0: STA aa:bb:cc:dd:ee:01 IEEE 802.11: deauthenticated due to local deauth request
"""

    def setUp(self):
        super().setUp()
        self.log = self.LOG
        self.h.exec_map["logread -e hostapd"] = lambda c: self.log
        self.h.files["/tmp/dhcp.leases"] = ("1 2a:d8:21:01:c9:fd 192.168.10.164 Mac *\n1 36:f6:30:58:3e:d6 192.168.10.124 Mac *\n"
                                            "1 2a:5b:d5:55:82:8e 192.168.10.189 iPhone *\n")
        self.code = "204"
        self.home = 0
        old = list(self.h.exec_map.items())
        self.h.exec_map.clear()
        self.h.exec_map.update([("http://www.gstatic.com/generate_204", lambda c: self.code)] + old)
        self.h.run_map["ping -c 1 -W 2 223.5.5.5"] = lambda c: self.home
        self.h.files["/etc/fleet/state.json"] = json.dumps({"status": "active", "chain": "ok"})

    def events(self):
        return self.json_file("/tmp/fleet/net-events.json")

    def test_wifi_joins_and_leaves_with_reasons(self):
        ev = self.h.to_py(self.h.M.wifi_events_parse(self.LOG))
        got = [(e["t"], e["mac"][-5:], e["ifn"], e["ev"], e.get("why")) for e in ev]
        self.assertEqual(got, [
            ("12-10 01:44:42", "82:8e", "phy0-ap0", "in", None),
            ("12-10 01:45:05", "82:8e", "phy0-ap0", "out", "noack"),     # 原因在断开那一行前面；后面的“没动静”不盖过它
            ("12-10 02:39:03", "c9:fd", "phy0-ap0", "out", "self"),
            ("12-10 02:39:06", "c9:fd", "phy0-ap0", "in", None),
            ("12-10 02:39:08", "c9:fd", "phy0-ap0", "out", "self"),
            ("12-10 02:39:14", "3e:d6", "phy1-ap0", "in", None),
            ("12-10 02:39:26", "3e:d6", "phy1-ap0", "out", "self"),
            ("12-10 02:40:30", "c9:fd", "phy0-ap0", "in", None),
            ("12-12 09:00:00", "ee:01", "phy1-ap0", "out", "kick"),
        ])

    def test_collected_every_minute_without_duplicates(self):
        """日志很快被冲掉：每分钟并进记录。同一条再读到不重复记；断开原因晚一步才出来的补上；最多留 150 条。"""
        self.log = "".join(self.LOG.splitlines(True)[:13])      # 2.4G 那次断开的原因还没写出来
        self.health()
        ev = self.events()["wifi"]
        self.assertEqual((len(ev), ev[-1]["ev"], ev[-1].get("why"), ev[-1]["name"]), (7, "out", None, "Mac"))
        self.log = self.LOG
        self.h.now += 60
        self.health()
        ev = self.events()["wifi"]
        self.assertEqual((len(ev), ev[6].get("why"), ev[-1].get("why")), (9, "self", "kick"))
        self.h.now += 60
        self.health()
        self.assertEqual(len(self.events()["wifi"]), 9)
        self.log = "".join("Sun Dec 13 10:%02d:%02d 2026 daemon.notice hostapd: phy0-ap0: AP-STA-CONNECTED aa:bb:cc:dd:ee:%02x auth_alg=open\n"
                           % (i // 60, i % 60, i % 250) for i in range(200))
        self.h.now += 60
        self.health()
        self.assertEqual(len(self.events()["wifi"]), 150)

    def test_line_outage_recorded_as_a_span(self):
        """海外不通只记“从几点到几点”；家里宽带当时通不通也记上（分清是线路还是宽带）。"""
        t0 = self.h.now
        self.health()
        self.assertFalse(self.events().get("outages"))
        self.code = "000"
        for _ in range(3):
            self.h.now += 60
            self.health()
        o = self.events()["outages"]
        self.assertEqual((len(o), o[0]["from"], o[0]["n"], o[0]["home"], o[0].get("to")), (1, t0 + 60, 3, True, None))
        self.code = "204"
        self.h.now += 60
        self.health()
        o = self.events()["outages"]
        self.assertEqual((len(o), o[0]["to"]), (1, t0 + 240))
        # 宽带也断了
        self.code, self.home = "000", 1
        self.h.now += 600
        self.health()
        self.assertEqual(self.events()["outages"][1]["home"], False)
        # 服务停了：海外本来就不通，不算断线，没收尾的那条收掉
        self.h.files["/etc/fleet/state.json"] = json.dumps({"status": "expired"})
        self.h.now += 60
        self.health()
        o = self.events()["outages"]
        self.assertEqual((len(o), o[1]["to"]), (2, self.h.now))
        self.h.now += 60
        self.health()
        self.assertEqual(len(self.events()["outages"]), 2)

    def test_diagnosis_says_who_left_and_why_in_plain_words(self):
        self.health()
        self.code = "000"
        self.h.now += 60
        self.health()
        self.code = "204"
        self.h.now += 120
        self.health()
        self.h.exec_map["ubus call network.wireless status"] = json.dumps({
            "radio0": {"up": True, "config": {"band": "5g"}, "interfaces": [{"ifname": "phy0-ap0", "config": {"ssid": "Orbyn-21F774"}}]},
            "radio1": {"up": True, "config": {"band": "2g"}, "interfaces": [{"ifname": "phy1-ap0", "config": {"ssid": "Orbyn-2.4G"}}]}})
        text = self.h.M.diagnose()
        self.assertIn("== 最近谁连上、谁断开 ==", text)
        self.assertIn("断开共 5 次：设备自己离开 3，够不着 1，路由器断开 1", text)
        self.assertIn("12-10 02:39:03 …c9:fd Mac 断开 5G（Orbyn-21F774）：设备自己离开的", text)
        self.assertIn("12-10 02:39:14 …3e:d6 Mac 连上 2.4G（Orbyn-2.4G）", text)
        self.assertIn("12-10 01:45:05 …82:8e iPhone 断开 5G（Orbyn-21F774）：路由器发的包没人回", text)
        self.assertIn("== 海外线路中断记录 ==", text)
        self.assertIn("恢复（约 2 分钟）；当时家里宽带是通的（问题在海外线路）", text)
        self.assertNotIn("2a:d8:21:01", text)   # 报告里不带完整的设备地址

    def test_fresh_router_has_empty_sections_not_errors(self):
        self.log = ""
        self.health()
        text = self.h.M.diagnose()
        self.assertIn("还没有记录", text)
        self.assertIn("这次开机以来没有记到海外不通", text)


class VpnMeterTests(Base):
    """1.4.26：路由器自己数经 VPN 的流量（和节点服务器之间来回的字节），报给服务器算“已用流量”。"""

    PROXY = {"outbounds": [{"type": "direct", "tag": "direct"},
                           {"type": "vless", "tag": "node_1", "server": "216.36.85.10", "server_port": 443},
                           {"type": "vless", "tag": "node_2", "server": "n2.example.com", "server_port": 443},
                           {"type": "selector", "tag": "vpn", "outbounds": ["node_1", "node_2"]}]}

    def setUp(self):
        super().setUp()
        self.h.files["/etc/fleet/proxy.json"] = json.dumps(self.PROXY)
        self.h.exec_map["nslookup 'n2.example.com'"] = "Server: 223.5.5.5\nAddress: 223.5.5.5:53\n\nName: n2.example.com\nAddress: 198.51.100.7\n"
        self.up = self.down = None
        self.h.exec_map["nft list counter inet fleet-meter up"] = lambda c: "" if self.up is None else "counter up { packets 9 bytes %d }" % self.up
        self.h.exec_map["nft list counter inet fleet-meter down"] = lambda c: "" if self.down is None else "counter down { packets 9 bytes %d }" % self.down
        self.t0 = self.h.now

    def tick(self, up=None, down=None, secs=60):
        self.h.now += secs
        self.h.files["/proc/uptime"] = "%d.00 1.00\n" % (86400 + self.h.now - self.t0)
        self.up, self.down = up, down
        self.health()
        return self.json_file("/tmp/fleet/vpn-bytes.json")

    def test_counts_bytes_to_and_from_the_node_servers(self):
        st = self.tick()  # 第一次：表还没有，建表
        rules = [c for c in self.h.commands if "table inet fleet-meter {" in c]
        self.assertEqual(len(rules), 1)
        self.assertIn("elements = { 198.51.100.7, 216.36.85.10 }", rules[0])  # 域名的节点查成地址
        self.assertIn("hook output priority 0; policy accept;\n\t\tip daddr @nodes counter name up\n", rules[0])
        self.assertIn("hook input priority 0; policy accept;\n\t\tip saddr @nodes counter name down\n", rules[0])
        self.assertNotIn("drop", rules[0])  # 只数不拦
        self.assertEqual(st["total"], 0)
        st = self.tick(up=1000, down=50_000)
        self.assertEqual(st["total"], 51_000)
        st = self.tick(up=3000, down=6_000_000_000)  # 几个 G 也不走样
        self.assertEqual(st["total"], 6_000_003_000)
        self.assertEqual(len([c for c in self.h.commands if "table inet fleet-meter {" in c]), 1)  # 地址没变不重建
        self.h.main("--now")
        total, boot = self.query()["vb"].split(",")
        self.assertEqual(int(total), 6_000_003_000)
        self.assertAlmostEqual(int(boot), self.t0 - 86400, delta=5)

    def test_table_rebuilt_or_counter_reset_does_not_lose_or_double_count(self):
        self.tick()
        self.tick(up=100, down=900)
        st = self.tick()  # 防火墙重建过，表没了：重建，以前数到的留着
        self.assertEqual(st["total"], 1000)
        self.assertEqual(len([c for c in self.h.commands if "table inet fleet-meter {" in c]), 2)
        st = self.tick(up=10, down=20)
        self.assertEqual(st["total"], 1030)
        # 换了节点：把还读得到的记上，再按新地址重建
        self.h.files["/etc/fleet/proxy.json"] = json.dumps({"outbounds": [{"type": "vless", "server": "203.0.113.9"}]})
        st = self.tick(up=15, down=40)
        self.assertEqual(st["total"], 1055)
        self.assertIn("elements = { 203.0.113.9 }", [c for c in self.h.commands if "table inet fleet-meter {" in c][-1])
        st = self.tick(up=5, down=5)
        self.assertEqual(st["total"], 1065)

    def test_reboot_starts_a_new_count_with_a_new_mark(self):
        self.tick()
        self.tick(up=500, down=500)
        self.h.now += 600
        self.h.files["/proc/uptime"] = "30.00 1.00\n"  # 重启了：/tmp 也清了
        del self.h.files["/tmp/fleet/vpn-bytes.json"]
        self.up = self.down = None
        self.health()
        st = self.json_file("/tmp/fleet/vpn-bytes.json")
        self.assertEqual(st["total"], 0)
        self.assertAlmostEqual(st["boot"], self.h.now - 30, delta=2)

    def conns(self, *rows):
        """sing-box 统计接口回的连接表：(编号, 域名, 走的线, 上传, 下载)"""
        body = json.dumps({"downloadTotal": 1, "uploadTotal": 1, "connections": [
            {"id": i, "metadata": {"host": host, "destinationIP": "1.2.3.4"}, "chains": chains, "upload": up, "download": down, "rule": "x"}
            for i, host, chains, up, down in rows]})
        old = [(k, v) for k, v in self.h.exec_map.items() if "7892/connections" not in k]
        self.h.exec_map.clear()
        self.h.exec_map.update([("http://127.0.0.1:7892/connections", body)] + old)

    def test_overseas_traffic_by_category_and_lan_total(self):
        """1.4.29：海外流量按大类汇总（只记大类的总量），家里一共用了多少也报上去（和海外一减就是国内）。"""
        self.h.files["/proc/net/dev"] = "Inter-|   Receive\n face |bytes\n br-lan: 1000 1 0 0 0 0 0 0 2000 1 0 0 0 0 0 0\n"
        self.conns(("a", "rr3.googlevideo.com", ["node_1", "vpn"], 100, 9000),
                   ("b", "www.baidu.com", ["direct"], 50, 500),          # 国内直连：不进海外的大类
                   ("c", "chatgpt.com", ["node_1", "vpn"], 10, 90),
                   ("d", "", ["node_1", "vpn"], 5, 5))                    # 没域名的（比如 Telegram 直接连地址）：其他
        st = self.tick(up=10, down=20)
        self.assertEqual(st["cats"], {"video": 9100, "ai": 100, "other": 10})
        self.assertNotIn("googlevideo", json.dumps(st))  # 域名不落盘
        self.h.files["/proc/net/dev"] = "Inter-|   Receive\n face |bytes\n br-lan: 4000 1 0 0 0 0 0 0 9000 1 0 0 0 0 0 0\n"
        self.conns(("a", "rr3.googlevideo.com", ["node_1", "vpn"], 150, 19000),   # 接着传：只加新增的
                   ("e", "scontent.cdninstagram.com", ["node_2", "vpn"], 1, 999))
        st = self.tick(up=30, down=40)
        self.assertEqual(st["cats"], {"video": 19150, "ai": 100, "other": 10, "social": 1000})
        self.assertEqual(st["lan"], 10000)   # 第一次只记起点
        self.h.main("--now")
        q = self.query()
        self.assertEqual(q["lb"], "10000")
        self.assertEqual(q["vc"], "video:19150,social:1000,ai:100,other:10")
        # 接口没开、回的不是连接表：不出错，也不乱加
        self.conns()
        self.h.exec_map["http://127.0.0.1:7892/connections"] = "not json"
        st2 = self.tick(up=30, down=40)
        self.assertEqual(st2["cats"], st["cats"])

    def test_category_of_host(self):
        cat = self.h.M.cat_of
        for host, want in (("www.youtube.com", "video"), ("YouTube.com", "video"), ("notyoutube.com", "other"), ("api.openai.com", "ai"),
                           ("gemini.google.com", "ai"), ("www.google.com", "google"), ("x.com", "social"), ("wx.com", "other"),
                           ("www.amazon.com", "shop"), ("github.com", "work"), ("", "other"), (None, "other")):
            self.assertEqual(cat(host), want, host)

    @unittest.skipUnless(shutil.which("nft"), "这台机器没有 nft")
    def test_rules_are_accepted_by_real_nft(self):
        """1.4.26、1.4.27 的计数规则写法不对，nft 不认，表一直建不起来，流量永远是 0，可假的 nft 测不出来。
        这里拿真的 nft 检查；有权限的话真建一张表、发点流量，看两个计数器会不会涨、读数的写法对不对。"""
        self.h.M.METER_TABLE = "fleet-meter-test"
        rules = str(self.h.M.meter_rules(self.h.lua.table("127.0.0.1", "198.51.100.7")))
        chk = subprocess.run(["nft", "-c", "-f", "-"], input=rules, capture_output=True, text=True)
        if "Operation not permitted" in chk.stderr or "not permitted" in chk.stderr:
            self.skipTest("没有权限跑 nft")
        self.assertEqual((chk.returncode, chk.stderr), (0, ""), chk.stderr)
        if os.geteuid() != 0 or subprocess.run(["nft", "-f", "-"], input=rules, capture_output=True, text=True).returncode != 0:
            return
        try:
            srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(1)
            c = socket.create_connection(srv.getsockname()); a, _ = srv.accept()
            c.sendall(b"x" * 20000); got = 0
            while got < 20000:
                got += len(a.recv(65536))
            c.close(); a.close(); srv.close()
            read = lambda n: int(re.search(r"bytes (\d+)", subprocess.run(
                ["nft", "list", "counter", "inet", "fleet-meter-test", n], capture_output=True, text=True).stdout).group(1))
            self.assertGreater(read("up"), 20000)
            self.assertGreater(read("down"), 20000)
        finally:
            subprocess.run(["nft", "delete", "table", "inet", "fleet-meter-test"], capture_output=True)

    def test_no_proxy_config_reports_nothing(self):
        del self.h.files["/etc/fleet/proxy.json"]
        self.tick()
        self.h.main("--now")
        self.assertNotIn("vb", self.query())
        self.assertFalse([c for c in self.h.commands if "table inet fleet-meter {" in c])


class TsNameTests(Base):
    """1.4.27：管理通道上的设备名被改回系统主机名（owrt）时，自己改回“型号-MAC”。"""

    def ts_json(self, host):
        return json.dumps({"BackendState": "Running", "Self": {"HostName": host, "DNSName": host + ".fleet.internal.", "Online": True}})

    def use(self, host):
        old = [(k, v) for k, v in self.h.exec_map.items() if k != "tailscale status --json"]
        self.h.exec_map.clear()
        self.h.exec_map.update([("tailscale status --json", self.ts_json(host))] + old)

    def sets(self):
        return [c for c in self.h.commands if c.startswith("tailscale set --hostname")]

    def test_hostname_like_name_is_set_back_to_model_mac(self):
        self.h.files["/tmp/sysinfo/board_name"] = "jdcloud,re-ss-01\n"
        self.h.files["/sys/class/net/br-lan/address"] = "dc:d8:7c:21:f7:74\n"
        self.use("owrt")
        self.health()
        self.assertEqual(self.sets(), ["tailscale set --hostname='re-ss-01-dcd87c21f774' >/dev/null 2>&1"])

    def test_good_name_and_offline_are_left_alone(self):
        self.h.files["/tmp/sysinfo/board_name"] = "jdcloud,re-ss-01\n"
        self.h.files["/sys/class/net/br-lan/address"] = "dc:d8:7c:21:f7:74\n"
        self.use("re-ss-01-dcd87c21f774")
        self.health()
        self.use("re-ss-01-dcd87c21f774-2")
        self.health()
        self.assertEqual(self.sets(), [])
        self.assertFalse(self.h.M.ts_name_fix(self.h.lua.eval('{BackendState="NeedsLogin", Self={HostName="owrt"}}')))
        self.assertEqual(self.sets(), [])


class BootAndCrashTests(Base):
    def boot(self, bid, uptime=60):
        self.h.files["/proc/sys/kernel/random/boot_id"] = bid + "\n"
        self.h.files["/proc/uptime"] = "%d.00 1.00\n" % uptime
        self.h.files.pop("/tmp/fleet/proxy-pid", None)  # 内存盘清空了
        self.h.files.pop("/tmp/fleet/proxy-crash.json", None)
        self.h.files.pop("/tmp/fleet/traffic.json", None)

    def counts(self):
        rb, sc = self.h.M.health_counts(self.h.now)
        return rb, sc

    def test_reboots(self):
        self.health()  # 第一次有这个记录：不算意外重启
        self.assertEqual(self.counts(), (0, 0))
        self.health()  # 同一次开机：不重复记
        self.h.now += 3600
        self.boot("boot-2")
        self.health()
        self.assertEqual(self.counts(), (1, 0))
        self.assertIn("上次是意外重启（断电或死机）", self.h.logs)
        # 自己重启的（管理页点的重启、升级）不算
        self.h.files["/etc/fleet/planned-reboot"] = "1"
        self.h.now += 3600
        self.boot("boot-3")
        self.health()
        self.assertEqual(self.counts(), (1, 0))
        self.assertNotIn("/etc/fleet/planned-reboot", self.h.files)
        self.h.files["/etc/fleet/upgrade.json"] = json.dumps({"build": "old"})
        self.h.now += 3600
        self.boot("boot-4")
        self.health()
        self.assertEqual(self.counts(), (1, 0))
        # 7 天前的不算了
        self.h.now += 8 * 86400
        self.assertEqual(self.counts(), (0, 0))

    def test_proxy_crashes(self):
        self.h.exec_map["pidof -s sing-box"] = "100\n"
        self.health()
        self.h.exec_map["pidof -s sing-box"] = "200\n"  # 进程号变了，不是自己重启的：崩了一次
        self.h.now += 60
        self.health()
        self.assertEqual(self.counts(), (0, 1))
        self.assertIn("代理进程意外退出过（已自动拉起）", self.h.logs)
        self.h.exec_map["pidof -s sing-box"] = "300\n"
        self.h.now += 60
        self.health()
        self.assertEqual(self.counts(), (0, 2))
        # 刚写过闪存（开机记录）：10 分钟内只攒在内存盘
        self.assertEqual(len(self.json_file("/etc/fleet/health-log.json")["crashes"]), 0)
        self.h.now += 600
        self.health()
        self.assertEqual(len(self.json_file("/etc/fleet/health-log.json")["crashes"]), 2)
        self.assertNotIn("/tmp/fleet/proxy-crash.json", self.h.files)
        # 自己重启的（配置变了、管理页点的）不算
        self.h.files["/tmp/fleet/proxy-planned"] = str(self.h.now)
        self.h.exec_map["pidof -s sing-box"] = "400\n"
        self.h.now += 60
        self.health()
        self.assertEqual(self.counts(), (0, 2))
        # 看门狗发现代理没了、拉起来：算一次
        self.h.files["/etc/fleet/proxy.json"] = "{}"
        self.h.exec_map["pidof sing-box"] = ""  # 进程或防火墙规则没了
        self.h.now += 600
        self.health()
        self.assertEqual(self.h.restarts, 1)
        self.assertEqual(self.counts(), (0, 3))
        self.h.main("--now")
        self.assertEqual((self.query()["rb"], self.query()["sc"]), ("0", "3"))


class IdleUpgradeTests(Base):
    def setUp(self):
        super().setUp()
        self.h.files["/etc/fleet/fw-sign.pub"] = PUB
        self.ota = resp("ota")
        self.h.exec_map["command -v usign"] = "/usr/bin/usign\n"
        self.h.exec_map["df -k /tmp"] = "480000\n"
        self.h.exec_map["wc -c"] = "%d\n" % self.ota["size"]
        self.h.exec_map["sha256sum"] = "%s  /tmp/fleet-ota/fw.bin\n" % self.ota["sha256"]
        self.h.files["/etc/fleet/state.json"] = json.dumps({"status": "active", "chain": "ok", "version": "x"})

    def traffic(self, kbps):
        step = kbps * 1000 // 8 * 60
        samples = [{"t": self.h.now - 60 * (3 - i), "lan": step * i, "wifi": 0, "wan": 0, "ts": 0} for i in range(4)]
        self.h.files["/tmp/fleet/traffic.json"] = json.dumps(samples)

    def serve_ota(self, **change):
        r = resp("active")
        r["ota"] = dict(self.ota, **change)
        self.serve(r)

    def test_fixture_carries_idle(self):
        self.assertEqual(self.ota["idle"], 1000)

    def test_busy_house_waits(self):
        self.traffic(5000)
        self.serve_ota()
        self.h.main("--now")
        self.assertEqual(self.h.upgrades, [])
        self.assertFalse(any("/tmp/fleet-ota" in c for c in self.h.commands))  # 没白下载
        self.assertIsNone(self.h.files.get("/etc/fleet/last_error"))  # 不算出错
        self.assertTrue([l for l in self.h.logs if "家里正在用网（5000 kbit/s）" in l])

    def test_quiet_house_upgrades_and_remembers_state(self):
        self.traffic(20)
        self.serve_ota()
        self.h.main("--now")
        self.assertEqual(self.h.upgrades, ["/tmp/fleet-ota/fw.bin"])
        u = self.json_file("/etc/fleet/upgrade.json")
        self.assertEqual((u["build"], u["target"]), (OLD, self.ota["version"]))
        self.assertEqual((u["before"]["wifi"], u["before"]["chain"], u["before"]["setup"]), (2, "ok", True))
        self.assertIn("/etc/fleet/planned-reboot", self.h.files)

    def test_test_machine_ignores_traffic(self):
        self.traffic(50000)
        self.serve_ota(idle=0)
        self.h.main("--now")
        self.assertEqual(len(self.h.upgrades), 1)

    def test_started_using_during_download(self):
        self.traffic(20)
        self.serve_ota()
        self.h.run_map["sysupgrade -T"] = lambda cmd: self.traffic(8000) or 0  # 下载、校验的几分钟里有人开始用
        self.h.main("--now")
        self.assertEqual(self.h.upgrades, [])
        self.assertNotIn("/etc/fleet/upgrade.json", self.h.files)

    def test_validate_idle(self):
        M = self.h.M
        for bad in (-1, 1.5, 10 ** 8, "x"):
            o = dict(self.ota, idle=bad)
            res = M.validate_ota(self.h.to_lua(o), BOARD)
            self.assertEqual(res[1] if isinstance(res, tuple) else None, "idle", bad)
        o = dict(self.ota)
        del o["idle"]  # 老服务器不给：不看
        self.assertEqual(self.h.to_py(M.validate_ota(self.h.to_lua(o), BOARD))["idle"], 0)


class SelfCheckTests(Base):
    def setUp(self):
        super().setUp()
        self.h.files["/etc/fleet/build_id"] = NEW + "\n"
        self.h.files["/proc/uptime"] = "100.00 1.00\n"
        self.h.files["/etc/fleet/proxy.json"] = "{}"
        self.h.files["/etc/fleet/state.json"] = json.dumps({"status": "active", "chain": "ok", "version": "x"})
        self.before = {"wifi": 2, "wan": True, "chain": "ok", "screen": False, "setup": True, "lan": True, "proxy": True}

    def upgraded(self, before=None, build=OLD):
        u = {"build": build, "target": NEW}
        if before is not None:
            u["before"] = before
        self.h.files["/etc/fleet/upgrade.json"] = json.dumps(u)

    def test_passes_and_reports(self):
        self.upgraded(self.before)
        self.health()
        self.assertNotIn("chk", self.json_file("/etc/fleet/upgrade.json"))  # 开机不到 4 分钟
        self.h.files["/proc/uptime"] = "250.00 1.00\n"
        self.health()
        u = self.json_file("/etc/fleet/upgrade.json")
        self.assertEqual((u["build"], u["prev"], u["chk"]), (NEW, OLD, "ok"))
        self.assertEqual(self.query()["chk"], NEW + ":ok")  # 马上同步报给服务器
        self.assertIn("升级后自检通过（%s）" % NEW, self.h.logs)
        n = len([c for c in self.h.commands if "/v1/config" in c])
        self.health()  # 已经检过了：不再检、不再同步
        self.assertEqual(len([c for c in self.h.commands if "/v1/config" in c]), n)
        self.h.now += 86400
        self.h.main("--now")
        self.assertNotIn("chk", self.query())  # 只报 24 小时

    def test_failure_needs_five_minutes(self):
        self.upgraded(self.before)
        self.h.files["/proc/uptime"] = "250.00 1.00\n"
        broken = copy.deepcopy(WIRELESS_UP)
        broken["radio1"]["up"] = False
        self.h.exec_map["ubus call network.wireless status"] = json.dumps(broken)
        self.h.exec_map["socks5h://127.0.0.1:7891"] = ""  # 海外链路不通
        for _ in range(4):
            self.health()
            self.assertNotIn("chk", self.json_file("/etc/fleet/upgrade.json"))
        self.health()
        self.assertEqual(self.json_file("/etc/fleet/upgrade.json")["chk"], "wifi,chain")
        self.assertEqual(self.query()["chk"], NEW + ":wifi,chain")

    def test_recovers_within_five_minutes(self):
        self.upgraded(self.before)
        self.h.files["/proc/uptime"] = "250.00 1.00\n"
        self.h.exec_map["nslookup www.baidu.com"] = ""
        self.health()
        self.health()
        self.h.exec_map["nslookup www.baidu.com"] = "Name: www.baidu.com\n"  # DNS 好了
        self.health()
        self.assertEqual(self.json_file("/etc/fleet/upgrade.json")["chk"], "ok")

    def test_from_old_firmware_without_before(self):
        # 1.4.2 升上来：没有升级前的记录，按现在的配置判断
        self.upgraded(build="old")
        self.h.files["/proc/uptime"] = "250.00 1.00\n"
        self.h.set_uci("fleet", "main", "enabled", "1")
        self.h.cursor.committed["athena_led"] = self.h.to_lua([{".name": "general", ".type": "settings", "enabled": "1"}])
        self.h.cursor.staged["athena_led"] = self.h.cursor.committed["athena_led"]
        for _ in range(5):
            self.health()
        u = self.json_file("/etc/fleet/upgrade.json")
        self.assertEqual((u["chk"], u["prev"]), ("screen", "old"))  # 屏幕开着却没在运行

    def test_terminal_must_be_running_after_upgrade(self):
        # 固件带了网页终端却没在运行（2026-11 软件源的 ttyd 一启动就退出）：算自检不过
        self.upgraded(self.before)  # 老固件记的状态里没有 tty
        self.h.files["/proc/uptime"] = "250.00 1.00\n"
        self.h.exec_map["[ -x /usr/bin/ttyd ]"] = "ok\n"
        for _ in range(5):
            self.health()
        self.assertEqual(self.json_file("/etc/fleet/upgrade.json")["chk"], "tty")

    def test_terminal_running_or_already_broken_passes(self):
        self.h.files["/proc/uptime"] = "250.00 1.00\n"
        self.h.exec_map["[ -x /usr/bin/ttyd ]"] = "ok\n"
        self.upgraded(dict(self.before, tty=False))  # 升级前就是坏的：不算这次升级的问题
        self.health()
        self.assertEqual(self.json_file("/etc/fleet/upgrade.json")["chk"], "ok")
        self.h.exec_map["pidof ttyd"] = "ok\n"
        self.upgraded(dict(self.before, tty=True))
        self.health()
        self.assertEqual(self.json_file("/etc/fleet/upgrade.json")["chk"], "ok")
        self.assertIs(self.h.to_py(self.h.M.snapshot(self.h.to_lua({})))["tty"], True)  # 下次升级前会记下来

    def test_fresh_flash_and_same_build_are_skipped(self):
        self.h.files["/proc/uptime"] = "250.00 1.00\n"
        self.h.files["/etc/fleet/upgrade.json"] = json.dumps({"build": NEW, "fresh": True})
        self.health()
        self.assertNotIn("chk", self.json_file("/etc/fleet/upgrade.json"))
        del self.h.files["/etc/fleet/upgrade.json"]
        self.health()
        self.assertNotIn("/etc/fleet/upgrade.json", self.h.files)


class ActionTests(Base):
    def act(self, aid, do):
        self.answer = {"sync": False, "act": {"id": aid, "do": do}}

    def test_reboot_and_ack_after_boot(self):
        self.act(7, "reboot")
        self.health()
        self.assertEqual(self.h.reboots, 1)
        self.assertIn("管理页让我重启（编号 7）", self.h.logs)
        self.assertIn("/etc/fleet/planned-reboot", self.h.files)
        self.health()  # 服务器还没收到回执，又给一次：同一个编号不再做
        self.assertEqual(self.h.reboots, 1)
        self.assertNotIn("ack=", self.pings[-1])  # 还是同一次开机：先不报
        self.answer = {"sync": False}
        self.h.files["/proc/sys/kernel/random/boot_id"] = "boot-2\n"
        self.health()
        self.assertIn("&ack=7:ok", self.pings[-1])
        self.health()
        self.assertNotIn("ack=", self.pings[-1])  # 回执送到了就不再带
        self.assertEqual(self.h.M.health_counts(self.h.now)[0], 0)  # 自己重启的，不算意外重启

    def test_reboot_that_did_not_happen(self):
        self.act(8, "reboot")
        self.health()
        self.answer = {"sync": False}
        self.h.now += 400
        self.health()
        self.assertIn("&ack=8:fail", self.pings[-1])

    def test_restart_proxy(self):
        self.act(9, "restart_proxy")
        self.health()
        self.assertEqual(self.h.restarts, 1)
        self.answer = {"sync": False}
        self.health()
        self.assertIn("&ack=9:ok", self.pings[-1])

    def test_unknown_actions_are_ignored(self):
        for bad in ({"id": 1, "do": "rm -rf /"}, {"id": "x", "do": "reboot"}, {"id": 0, "do": "reboot"},
                    {"id": 1.5, "do": "reboot"}, "reboot"):
            self.answer = {"sync": False, "act": bad}
            self.health()
        self.assertEqual((self.h.reboots, self.h.restarts), (0, 0))
        self.assertNotIn("/etc/fleet/action.json", self.h.files)

    def test_diagnose_uploads_redacted_report(self):
        uploads = []

        def curl(cmd):
            path = re.search(r"--data-binary @(\S+)", cmd).group(1)
            uploads.append((cmd, self.h.files[path]))
            return '{"ok": true}'
        self.h.exec_map["curl -s -m 30 -H 'Content-Type: text/plain' --data-binary"] = curl
        self.h.exec_map["logread -e sing-box"] = (
            "sing-box: outbound vless uuid aaaaaaaa-1111-4111-8111-111111111111\n"
            "sing-box: password=hunter2 in config\nsing-box: started\n")
        self.h.exec_map["logread -e fleet-agent"] = "fleet-agent: login tskey-auth-abc123 used\n"
        self.h.exec_map["ubus call network.interface.wan status"] = json.dumps(
            {"proto": "pppoe", "up": True, "uptime": 3600, "ipv4-address": [{"address": "100.70.1.2"}],
             "dns-server": ["223.5.5.5"]})
        self.act(11, "diagnose")
        self.health()
        cmd, text = uploads[0]
        self.assertIn("'http://100.64.0.9:8080/v1/diag?id=11'", cmd)
        for want in ("== 基本 ==", "== 宽带 ==", "方式 pppoe，已连上", "默认路由走 pppoe-wan", "== 家里网络 ==",
                     "radio0：开着", "== DNS ==", "== 管理通道 ==", "管理服务器", "== 代理 ==", "203.0.113.50",
                     "sing-box: started"):
            self.assertIn(want, text)
        for secret in ("aaaaaaaa-1111", "hunter2", "tskey-auth"):
            self.assertNotIn(secret, text)
        self.assertNotIn("/tmp/fleet/diag.txt", self.h.files)
        self.answer = {"sync": False}
        self.health()
        self.assertIn("&ack=11:ok", self.pings[-1])

    def first(self, answers):
        """这几条命令的假回答排到最前面（命令按顺序对上第一条就用）。"""
        rest = {k: v for k, v in self.h.exec_map.items() if k not in answers}
        self.h.exec_map = dict(list(answers.items()) + list(rest.items()))

    def test_diagnose_reports_overseas_latency_the_same_way_as_the_admin_page(self):
        """诊断里的海外延迟和每次同步报给管理页的是同一种测法（经整条线路开 Cloudflare 的检测页），两边对得上；
        谷歌那一项也从检测口走 VPN，写明往返一次和一共多久。"""
        uploads = []

        def upload(cmd):
            uploads.append(self.h.files[re.search(r"--data-binary @(\S+)", cmd).group(1)])
            return '{"ok": true}'

        def probe(cmd):
            if "generate_204" in cmd:
                self.assertIn("-x socks5h://127.0.0.1:7891", cmd)
                return "204 0.953100 0.731000 0.951900"
            return "fl=1\nip=203.0.113.50\nts=1\n\nfleet_secs=1.131400 0.893211 1.129803\n"
        self.first({"curl -s -m 30 -H 'Content-Type: text/plain' --data-binary": upload, "socks5h://127.0.0.1:7891": probe})
        self.act(21, "diagnose")
        self.health()
        text = uploads[0]
        self.assertIn("经 VPN 的出口：203.0.113.50", text)
        self.assertIn("海外延迟（经整条线路，和管理页同一种测法）：往返一次 237 ms；新开一个海外网页共 1131 ms", text)
        self.assertIn("经 VPN 开谷歌（gstatic）：204，往返一次 221 ms；共 953 ms", text)
        self.assertIn("百度（家里宽带直连，新开一个网页）：", text)

    def test_diagnose_when_overseas_is_down(self):
        uploads = []

        def upload(cmd):
            uploads.append(self.h.files[re.search(r"--data-binary @(\S+)", cmd).group(1)])
            return '{"ok": true}'
        self.first({"curl -s -m 30 -H 'Content-Type: text/plain' --data-binary": upload,
                    "socks5h://127.0.0.1:7891": lambda cmd: "000 0.000000 0.000000 0.000000" if "generate_204" in cmd else ""})
        self.act(22, "diagnose")
        self.health()
        text = uploads[0]
        self.assertIn("经 VPN 的出口：查不到", text)
        self.assertIn("海外延迟：测不了（经 VPN 连不出去）", text)
        self.assertIn("经 VPN 开谷歌（gstatic）：没连上", text)

    def test_diagnose_upload_failed(self):
        self.h.exec_map["curl -s -m 30 -H 'Content-Type: text/plain' --data-binary"] = ""
        self.act(12, "diagnose")
        self.health()
        self.answer = {"sync": False}
        self.health()
        self.assertIn("&ack=12:fail", self.pings[-1])


if __name__ == "__main__":
    unittest.main()
