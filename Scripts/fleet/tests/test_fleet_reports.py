"""1.4.5 多报的东西：断网记录、线路延迟、时钟、宽带口、设备数、无线、闪存、刷机后第一次上线。"""
import copy
import json
import unittest

from harness import DEFAULT_UCI
from test_fleet_health import Base as HealthBase, resp, WIRELESS_UP

PING_OK = "round-trip min/avg/max = 5.1/6.4/7.9 ms\n"
WAN_STATUS = {"up": True, "ipv4-address": [{"address": "100.70.3.9", "mask": 32}]}


class Base(HealthBase):
    def setUp(self):
        super().setUp()
        conf = copy.deepcopy(DEFAULT_UCI)
        conf["network"] = [{".name": "lan", ".type": "interface", "ipaddr": "192.168.10.1"},
                           {".name": "wan", ".type": "interface", "proto": "pppoe", "device": "eth4"}]
        self.h.cursor = self.h.new_cursor(self.h.to_lua(conf))
        f = self.h.files
        f["/sys/class/net/eth4/carrier"] = "1\n"
        f["/sys/class/net/eth4/speed"] = "1000\n"
        f["/proc/uptime"] = "5000.00 1.00\n"

    def uptime(self, secs):
        self.h.files["/proc/uptime"] = "%d.00 1.00\n" % secs

    def check(self):
        res = self.h.M.net_check(self.h.cursor)
        res = tuple(res) if isinstance(res, tuple) else (res,)
        return res + (None,) * (3 - len(res))


class NetCheckTests(Base):
    def test_ok_with_domestic_latency(self):
        self.h.exec_map["ping -c 2"] = PING_OK
        self.assertEqual(self.check(), (True, None, 6))

    def test_reasons(self):
        self.assertEqual(self.check(), (False, "nonet", None))  # 有出口、有网线，但 ping 不通
        self.h.files["/proc/net/route"] = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n"
        self.assertEqual(self.check(), (False, "pppoe", None))
        self.h.exec_map["logread -e pppd"] = "pppd[1]: PAP authentication failed\n"
        self.assertEqual(self.check(), (False, "auth", None))
        self.h.set_uci("network", "wan", "proto", "dhcp")
        self.assertEqual(self.check(), (False, "dhcp", None))
        self.h.files["/sys/class/net/eth4/carrier"] = "0\n"
        self.assertEqual(self.check(), (False, "cable", None))


class OutageTests(Base):
    def test_outage_is_logged_when_broadband_comes_back(self):
        f = self.h.files
        self.health()  # ping 不通：开始断
        self.assertEqual(json.loads(f["/tmp/fleet/outage.json"]), {"up": 5000, "why": "nonet"})
        self.assertNotIn("/etc/fleet/outages.json", f)  # 断着的时候不写闪存
        f["/sys/class/net/eth4/carrier"] = "0\n"
        self.uptime(5600)
        self.health()
        self.assertEqual(json.loads(f["/tmp/fleet/outage.json"])["why"], "cable")  # 原因以后来查到的为准
        f["/sys/class/net/eth4/carrier"] = "1\n"
        self.h.exec_map["ping -c 2"] = PING_OK
        self.uptime(7220)
        self.health()
        self.assertNotIn("/tmp/fleet/outage.json", f)
        (e,) = json.loads(f["/etc/fleet/outages.json"])
        self.assertEqual(e, {"at": self.h.now - 2220, "secs": 2220, "why": "cable"})
        self.assertEqual(self.h.M.outage_report(self.h.now), "1:37:%d:37:cable" % (self.h.now - 2220))
        self.assertEqual(json.loads(f["/tmp/fleet/net.json"]), {"ok": True, "ms": 6, "at": self.h.now})

    def test_short_blips_are_not_logged(self):
        self.health()
        self.h.exec_map["ping -c 2"] = PING_OK
        self.uptime(5060)
        self.health()
        self.assertNotIn("/etc/fleet/outages.json", self.h.files)
        self.assertIsNone(self.h.M.outage_report(self.h.now))

    def test_report_covers_seven_days_and_log_is_capped(self):
        now = self.h.now
        old = [{"at": now - 8 * 86400, "secs": 600, "why": "auth"}]
        recent = [{"at": now - 3600 * (i + 1), "secs": 300, "why": "pppoe"} for i in range(25)]
        self.h.files["/etc/fleet/outages.json"] = json.dumps(old + recent)
        self.assertEqual(self.h.M.outage_report(now), "25:125:%d:5:pppoe" % (now - 3600))
        self.h.files["/tmp/fleet/outage.json"] = json.dumps({"up": 1000, "why": "nonet"})
        self.h.M.track_outage(True, None, now)
        log = json.loads(self.h.files["/etc/fleet/outages.json"])
        self.assertEqual(len(log), 20)
        self.assertEqual(log[-1]["secs"], 4000)
        self.assertNotIn(old[0], log)


class ReportTests(Base):
    def setUp(self):
        super().setUp()
        self.h.exec_map["ubus call network.interface.wan status"] = json.dumps(WAN_STATUS)
        self.h.exec_map["ubus call network.wireless status"] = json.dumps(WIRELESS_UP)
        self.h.exec_map["iwinfo"] = "7\n"
        self.h.exec_map["df -k /overlay"] = "51200\n"
        f = self.h.files
        f["/proc/net/arp"] = ("IP address       HW type     Flags       HW address            Mask     Device\n"
                              "192.168.10.20    0x1         0x2         aa:bb:cc:00:00:01     *        br-lan\n"
                              "192.168.10.21    0x1         0x2         aa:bb:cc:00:00:02     *        br-lan\n"
                              "192.168.10.22    0x1         0x0         00:00:00:00:00:00     *        br-lan\n"
                              "10.0.0.1         0x1         0x2         aa:bb:cc:00:00:09     *        pppoe-wan\n")
        f["/sys/block/mmcblk0/device/life_time"] = "0x02 0x01\n"

    def sync(self):
        self.serve(resp("active"))
        self.h.main()
        return self.query()

    def test_everything_is_reported(self):
        f = self.h.files
        now = self.h.now
        f["/tmp/fleet/net.json"] = json.dumps({"ok": True, "ms": 6, "at": now - 30})
        f["/tmp/fleet/quality.json"] = json.dumps({"ms": 412, "at": now - 600})
        f["/etc/fleet/outages.json"] = json.dumps([{"at": now - 7200, "secs": 1800, "why": "auth"}])
        q = self.sync()
        self.assertEqual(q["now"], str(now))
        self.assertEqual(q["wan"], "pppoe,1000,1")  # 拨号、千兆、拿到的是运营商内网地址
        self.assertEqual(q["cl"], "2,7")
        self.assertEqual(q["wf"], "2,2")
        self.assertEqual(q["ov"], "50")
        self.assertEqual(q["em"], "2")
        self.assertEqual(q["out"], "1:30:%d:30:auth" % (now - 7200))
        self.assertEqual((q["dl"], q["lat"]), ("6", "412"))
        self.assertNotIn("fb", q)

    def test_stale_or_missing_values_are_left_out(self):
        f = self.h.files
        f["/tmp/fleet/net.json"] = json.dumps({"ok": True, "ms": 6, "at": self.h.now - 900})
        del f["/sys/block/mmcblk0/device/life_time"]
        self.h.exec_map["df -k /overlay"] = ""
        self.h.exec_map["iwinfo"] = ""
        q = self.sync()
        for key in ("dl", "lat", "em", "ov", "out"):
            self.assertNotIn(key, q)
        self.assertEqual(q["cl"], "2,")

    def test_public_address_and_unknown_speed(self):
        self.h.exec_map["ubus call network.interface.wan status"] = json.dumps(
            {"ipv4-address": [{"address": "203.0.113.8"}]})
        del self.h.files["/sys/class/net/eth4/speed"]
        self.assertEqual(self.sync()["wan"], "pppoe,,0")

    def test_overseas_latency_is_measured_by_the_probe(self):
        self.h.exec_map["socks5h://127.0.0.1:7891"] = "fl=1\nip=203.0.113.50\nts=1\n\nfleet_secs=0.437212\n"
        self.sync()
        self.assertEqual(json.loads(self.h.files["/tmp/fleet/quality.json"]), {"ms": 437, "at": self.h.now})
        self.assertNotIn("lat", json.loads(self.h.files["/etc/fleet/state.json"]))  # 不写进闪存
        self.assertEqual(self.sync()["lat"], "437")

    def test_round_trip_is_reported_apart_from_page_open_time(self):
        """1.4.23：一趟探测里分出两个数。lat = 新开一个海外网页共多久（连接、握手、一问一答，四五个来回）；
        rt = 握手完以后一问一答的那一个来回（平常说的“延迟”）。"""
        self.h.exec_map["socks5h://127.0.0.1:7891"] = (
            "fl=1\nip=203.0.113.50\nts=1\n\nfleet_secs=1.131400 0.893211 1.129803\n")
        self.sync()
        cmd = [c for c in self.h.commands if "socks5h://127.0.0.1:7891" in c][-1]
        self.assertIn("fleet_secs=%{time_total} %{time_pretransfer} %{time_starttransfer}", cmd)
        self.assertEqual(json.loads(self.h.files["/tmp/fleet/quality.json"]), {"ms": 1131, "rt": 237, "at": self.h.now})
        q = self.sync()
        self.assertEqual((q["lat"], q["rt"]), ("1131", "237"))

    def test_curl_times(self):
        t = self.h.M.curl_times
        self.assertEqual(tuple(t("1.131400", "0.893211", "1.129803")), (1131, 237))
        self.assertEqual(tuple(t("0.437212", "", "")), (437, None))           # 老写法只有总时间
        self.assertEqual(tuple(t("0.5", "0.4", "0.3")), (500, None))          # 时间点对不上：不给往返
        self.assertEqual(tuple(t("0.5", "0.000000", "0.4")), (500, None))     # 没握上手
        self.assertEqual(tuple(t("0.2", "0.1999", "0.2")), (200, 1))          # 再小也算 1 毫秒
        self.assertEqual(tuple(t("", "", "")), (None, None))
        self.assertEqual(tuple(t("0.000000", "0", "0")), (None, None))

    def test_first_sync_after_flash_or_reset_is_reported_once(self):
        self.h.files["/etc/fleet/upgrade.json"] = json.dumps({"build": "26.11.20-10.00.00", "fresh": True})
        self.assertEqual(self.sync()["fb"], "1")
        self.assertTrue(json.loads(self.h.files["/etc/fleet/upgrade.json"])["fresh_reported"])
        self.assertNotIn("fb", self.sync())

    def test_a_broken_report_does_not_stop_the_sync(self):
        self.h.exec_map["ubus call network.interface.wan status"] = "{broken"
        self.h.files["/etc/fleet/outages.json"] = "[1, 2, \"x\"]"
        q = self.sync()
        self.assertEqual(q["wan"], "pppoe,1000,")
        self.assertNotIn("out", q)
        self.assertIn("/etc/fleet/proxy.json", self.h.files)


if __name__ == "__main__":
    unittest.main()
