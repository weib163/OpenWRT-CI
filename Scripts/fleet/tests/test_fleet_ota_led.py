"""1.4.3：升级包后台下载（断点续传、太慢就停）、卡死自动恢复、底部指示灯、管理通道自愈。"""
import json
import unittest

from test_fleet_health import Base as HealthBase, resp

LED = "/sys/class/leds/%s:status/%s"
IMG = "/tmp/fleet-ota/fw.bin"


class Base(HealthBase):
    def setUp(self):
        super().setUp()
        self.h.files["/etc/fleet/fw-sign.pub"] = "untrusted comment: k\nRWQf6LRCGA9i5yJJmB0uO6gNhGeM6A1CLMNHnPeUX4s4lh7Qz7QzQ9wz\n"
        self.ota = resp("ota")
        self.h.exec_map["command -v usign"] = "/usr/bin/usign\n"
        self.h.exec_map["df -k /tmp"] = "480000\n"
        self.h.exec_map["wc -c"] = "%d\n" % self.ota["size"]
        self.h.exec_map["sha256sum"] = "%s  %s\n" % (self.ota["sha256"], IMG)
        self.offer = self.h.to_lua(dict(self.ota))
        self.base = "http://100.64.0.9:8080"

    def traffic(self, kbps):
        step = kbps * 1000 // 8 * 60
        samples = [{"t": self.h.now - 60 * (3 - i), "lan": step * i, "wifi": 0, "wan": 0, "ts": 0} for i in range(4)]
        self.h.files["/tmp/fleet/traffic.json"] = json.dumps(samples)

    def run_ota(self):
        code, started = self.h.M.ota(self.offer, self.base)
        return code, started

    def curls(self):
        return [c for c in self.h.commands if c.startswith("curl -sS -L --fail")]

    def leds(self):
        for color in ("red", "green", "blue"):
            self.h.files[LED % (color, "brightness")] = "0\n"
            self.h.files[LED % (color, "trigger")] = "[none] timer heartbeat\n"

    def led_cmds(self):
        return [c for c in self.h.commands if "/sys/class/leds/" in c]


class DownloadTests(Base):
    def test_download_uses_resume_and_speed_limits(self):
        self.assertEqual(self.run_ota(), (None, True))
        (cmd,) = self.curls()
        for part in (" -C - ", "--speed-limit 20000", "--speed-time 120", "--max-time 1800", "--connect-timeout 30",
                     "-o '%s'" % IMG, "'%s%s'" % (self.base, self.ota["url"])):
            self.assertIn(part, cmd)
        self.assertEqual(self.h.upgrades, [IMG])

    def test_too_slow_keeps_the_partial_file(self):
        self.h.exec_map["curl -sS -L --fail"] = "206 28\n"  # curl 28：太慢或超时
        self.assertEqual(self.run_ota(), ("ota_slow", False))
        self.assertFalse(any("rm -rf /tmp/fleet-ota" in c for c in self.h.commands[-3:]))
        # 下次：标记对得上、文件还在，就接着下（不清掉）
        self.h.files[IMG] = "partial"
        sizes = iter(["1000\n"])
        self.h.exec_map["wc -c"] = lambda cmd: next(sizes, "%d\n" % self.ota["size"])
        self.h.exec_map["curl -sS -L --fail"] = "206 0\n"
        self.h.commands.clear()
        self.assertEqual(self.run_ota(), (None, True))
        self.assertFalse(any("rm -rf /tmp/fleet-ota" in c for c in self.h.commands))
        self.assertTrue(any("接着下载升级包" in m for m in self.h.logs))

    def test_partial_of_another_version_is_discarded(self):
        self.h.files[IMG] = "partial"
        self.h.files["/tmp/fleet-ota/for"] = "26.01.01-00.00.00 " + "0" * 64
        self.assertEqual(self.run_ota(), (None, True))
        self.assertIn("rm -rf /tmp/fleet-ota", self.h.commands)
        self.assertEqual(self.h.files["/tmp/fleet-ota/for"], "%s %s" % (self.ota["version"], self.ota["sha256"]))

    def test_complete_file_is_not_downloaded_again(self):
        self.h.files[IMG] = "full"
        self.h.files["/tmp/fleet-ota/for"] = "%s %s" % (self.ota["version"], self.ota["sha256"])
        self.assertEqual(self.run_ota(), (None, True))
        self.assertEqual(self.curls(), [])

    def test_server_without_resume_restarts_from_scratch(self):
        answers = iter(["200 33\n", "200 0\n"])  # 33：对面不支持接着下
        self.h.exec_map["curl -sS -L --fail"] = lambda cmd: next(answers)
        self.assertEqual(self.run_ota(), (None, True))
        first, second = self.curls()
        self.assertIn(" -C - ", first)
        self.assertNotIn(" -C - ", second)

    def test_without_curl_falls_back_to_plain_download(self):
        self.h.exec_map["curl -sS -L --fail"] = " 127\n"
        self.assertEqual(self.run_ota(), (None, True))
        self.assertTrue(any(c.startswith("uclient-fetch -q -T 900 -O '%s'" % IMG) for c in self.h.commands))

    def test_verified_image_is_kept_while_the_house_is_busy(self):
        self.offer = self.h.to_lua(dict(self.ota, idle=1000))
        self.h.run_map["sysupgrade -T"] = lambda cmd: self.traffic(8000) or 0  # 校验时家里开始用网
        self.assertEqual(self.run_ota(), (None, False))
        self.assertEqual(self.h.upgrades, [])
        self.assertEqual(self.h.commands.count("rm -rf /tmp/fleet-ota"), 1)  # 只有开头清旧包那一次，验过的包留着

    def test_sync_is_not_blocked_and_result_is_reported_next_time(self):
        self.h.exec_map["curl -sS -L --fail"] = "206 28\n"
        r = resp("active")
        r["ota"] = dict(self.ota)
        self.serve(r)
        self.h.main()
        self.assertEqual(self.h.ota_spawns, 1)
        self.assertEqual(json.loads(self.h.files["/tmp/fleet/ota-offer.json"])["base"], self.base)
        self.assertEqual(self.h.files["/tmp/fleet/ota-result"], "ota_slow")
        self.h.main()
        self.assertEqual(self.query()["err"], "ota_slow")

    def test_leftovers_removed_when_server_stops_offering(self):
        self.h.files["/tmp/fleet-ota/for"] = "x"
        self.serve(resp("active"))
        self.h.main()
        self.assertIn("rm -rf /tmp/fleet-ota", self.h.commands)


class StuckTests(Base):
    def test_stuck_sync_is_killed_and_reported(self):
        f = self.h.files
        f["/proc/uptime"] = "5000.00 1.00\n"
        f["/var/lock/fleet-agent.lock/pid"] = "777"
        f["/var/lock/fleet-agent.lock/at"] = "3100"  # 占了 1900 秒 > 30 分钟
        f["/proc/777/stat"] = "777 (lua) S"
        self.h.run_map["mkdir /var/lock/fleet-agent.lock"] = lambda cmd: 0 if "/var/lock/fleet-agent.lock/pid" not in f else 256
        self.h.run_map["rm -rf /var/lock/fleet-agent.lock"] = lambda cmd: [f.pop(k) for k in list(f) if k.startswith("/var/lock/fleet-agent.lock/")] and 0
        self.serve(resp("active"))
        self.h.main()
        self.assertTrue(any("kill -9" in c and c.rstrip().endswith("kt 777") for c in self.h.commands))
        self.assertTrue(any("同步卡住超过 30 分钟" in m for m in self.h.logs))
        self.assertEqual(self.query()["err"], "stuck")  # 接着就同步，并把这件事报上去

    def test_running_sync_is_left_alone(self):
        f = self.h.files
        f["/proc/uptime"] = "5000.00 1.00\n"
        f["/var/lock/fleet-agent.lock/pid"] = "777"
        f["/var/lock/fleet-agent.lock/at"] = "4000"  # 才 1000 秒
        f["/proc/777/stat"] = "777 (lua) S"
        self.h.run_map["mkdir /var/lock/fleet-agent.lock"] = 256
        self.serve(resp("active"))
        self.h.main()
        self.assertFalse(any("kill -9" in c for c in self.h.commands))
        self.assertFalse(hasattr(self, "last_url"))  # 这一轮没同步（让正在跑的那个继续）

    def test_health_run_reaps_a_stuck_download(self):
        f = self.h.files
        f["/proc/uptime"] = "10000.00 1.00\n"
        f["/var/lock/fleet-ota.lock/pid"] = "888"
        f["/var/lock/fleet-ota.lock/at"] = "5000"  # 5000 秒 > 75 分钟
        f["/proc/888/stat"] = "888 (lua) S"
        self.health()
        self.assertTrue(any(c.rstrip().endswith("kt 888") for c in self.h.commands))
        self.assertIn("rm -rf /var/lock/fleet-ota.lock", self.h.commands)


class LedTests(Base):
    def state(self, **ctx):
        return self.h.M.led_state(self.h.to_lua(ctx))

    def test_which_light_for_which_state(self):
        ok = dict(net=True, status="active", chain="ok", hot=False)
        self.assertEqual(self.state(**ok), "ok")
        self.assertEqual(self.state(**dict(ok, net=False)), "net")
        for st in ("expired", "limited", "disabled"):
            self.assertEqual(self.state(**dict(ok, status=st)), "pay")
        self.assertEqual(self.state(**dict(ok, chain="down")), "chain")
        self.assertEqual(self.state(**dict(ok, chain="noip")), "setup")
        self.assertEqual(self.state(**dict(ok, status="pending")), "setup")
        self.assertEqual(self.state(net=True), "setup")  # 还没同步过
        self.assertEqual(self.state(**dict(ok, hot=True)), "hot")
        # 先后：升级 > 超温 > 断网 > 到期 > 没开通好 > 海外不通
        self.assertEqual(self.state(**dict(ok, net=False, hot=True, ota="download")), "download")
        self.assertEqual(self.state(**dict(ok, net=False, hot=True, ota="flash")), "flash")
        self.assertEqual(self.state(**dict(ok, net=False, hot=True)), "hot")
        self.assertEqual(self.state(**dict(ok, net=False, status="expired")), "net")
        self.assertEqual(self.state(**dict(ok, status="expired", chain="down")), "pay")

    def test_colors(self):
        p = self.h.to_py(self.h.M.LED_PATTERNS)
        self.assertEqual((p["ok"], p["net"], p["pay"], p["chain"], p["setup"]),
                         ([0, 1, 0], [1, 0, 0], [1, 1, 0], [1, 0, 1], [0, 0, 1]))
        self.assertEqual((p["hot"], p["download"], p["flash"]), ([1, 0, 0, 1000], [0, 0, 1, 1000], [0, 0, 1, 150]))

    def test_models_without_the_lights_are_left_alone(self):
        self.h.exec_map["ping -c 2"] = "round-trip min/avg/max = 5.1/6.4/7.9 ms\n"
        self.health()
        self.assertEqual(self.led_cmds(), [])

    def test_green_when_all_is_well_and_only_written_on_change(self):
        self.leds()
        self.h.exec_map["ping -c 2"] = "round-trip min/avg/max = 5.1/6.4/7.9 ms\n"
        self.h.files["/etc/fleet/state.json"] = json.dumps({"status": "active", "chain": "ok"})
        self.health()
        (cmd,) = self.led_cmds()
        self.assertIn("echo none > /sys/class/leds/red:status/trigger; echo 0 > /sys/class/leds/red:status/brightness", cmd)
        self.assertIn("echo 1 > /sys/class/leds/green:status/brightness", cmd)
        self.assertIn("echo 0 > /sys/class/leds/blue:status/brightness", cmd)
        self.h.files[LED % ("green", "brightness")] = "1\n"  # 灯已经是绿的
        self.h.commands.clear()
        self.health()
        self.assertEqual(self.led_cmds(), [])
        # 别的程序把蓝灯点亮了：改回来
        self.h.files[LED % ("blue", "brightness")] = "1\n"
        self.health()
        self.assertEqual(len(self.led_cmds()), 1)

    def test_red_when_broadband_is_down(self):
        self.leds()
        self.h.files["/etc/fleet/state.json"] = json.dumps({"status": "active", "chain": "ok"})
        self.health()  # ping 不通
        self.assertIn("echo 1 > /sys/class/leds/red:status/brightness", self.led_cmds()[0])
        self.assertIn("echo 0 > /sys/class/leds/green:status/brightness", self.led_cmds()[0])

    def test_blue_blinks_while_downloading_and_fast_while_flashing(self):
        self.leds()
        self.h.files["/proc/uptime"] = "5000.00 1.00\n"
        seen = []
        self.h.exec_map["curl -sS -L --fail"] = lambda cmd: seen.extend(self.led_cmds()) or "200 0\n"
        self.assertEqual(self.run_ota(), (None, True))
        self.assertIn("echo timer > /sys/class/leds/blue:status/trigger; echo 1000 > /sys/class/leds/blue:status/delay_on; "
                      "echo 1000 > /sys/class/leds/blue:status/delay_off", seen[0])  # 开始下载灯就变了
        self.assertIn("echo 150 > /sys/class/leds/blue:status/delay_on", self.led_cmds()[-1])
        self.assertEqual(self.h.files["/tmp/fleet/ota-busy"], "flash 5000")
        # 写入期间每分钟的检查不会把灯改回去
        self.h.files[LED % ("blue", "trigger")] = "none [timer]\n"
        self.h.commands.clear()
        self.health()
        self.assertEqual(self.led_cmds(), [])
        self.assertEqual(self.h.M.ota_phase(), "flash")
        self.h.files["/proc/uptime"] = "6000.00 1.00\n"  # 过了 15 分钟还在老系统：不算了
        self.assertIsNone(self.h.M.ota_phase())

    def test_download_light_ends_with_the_download(self):
        self.leds()
        self.h.exec_map["curl -sS -L --fail"] = "000 7\n"
        self.h.files["/tmp/fleet/ota-offer.json"] = json.dumps({"o": dict(self.ota), "base": self.base})
        self.h.M.ota_run()
        self.assertNotIn("/tmp/fleet/ota-busy", self.h.files)
        self.assertEqual(self.h.files["/tmp/fleet/ota-result"], "ota_download")
        # 标记留下了但后台进程已经不在：不算在下载
        self.h.files["/tmp/fleet/ota-busy"] = "download 100"
        self.assertIsNone(self.h.M.ota_phase())

    def test_can_be_switched_off(self):
        self.leds()
        self.h.set_uci("fleet", "main", "led", "0")
        self.health()
        self.assertEqual(self.led_cmds(), [])


class TailscaleHealTests(Base):
    def test_restart_after_an_hour_without_sync(self):
        f = self.h.files
        self.h.exec_map["ping -c 2"] = "round-trip min/avg/max = 5.1/6.4/7.9 ms\n"
        f["/proc/uptime"] = "3000.00 1.00\n"
        self.health()
        self.assertEqual(self.h.ts_restarts, 0)  # 开机不到一小时
        f["/proc/uptime"] = "8000.00 1.00\n"
        f["/tmp/fleet/sync-ok"] = "5000"
        self.health()
        self.assertEqual(self.h.ts_restarts, 0)  # 50 分钟前还同步成功过
        f["/proc/uptime"] = "9000.00 1.00\n"
        self.health()
        self.assertEqual(self.h.ts_restarts, 1)
        f["/proc/uptime"] = "12000.00 1.00\n"
        self.health()
        self.assertEqual(self.h.ts_restarts, 1)  # 3 小时最多一次
        f["/proc/uptime"] = "20000.00 1.00\n"
        self.health()
        self.assertEqual(self.h.ts_restarts, 2)

    def test_not_when_broadband_is_down(self):
        self.h.files["/proc/uptime"] = "9000.00 1.00\n"
        self.health()
        self.assertEqual(self.h.ts_restarts, 0)

    def test_sync_records_success(self):
        self.h.files["/proc/uptime"] = "4321.00 1.00\n"
        self.serve(resp("active"))
        self.h.main()
        self.assertEqual(self.h.files["/tmp/fleet/sync-ok"], "4321")


if __name__ == "__main__":
    unittest.main()
