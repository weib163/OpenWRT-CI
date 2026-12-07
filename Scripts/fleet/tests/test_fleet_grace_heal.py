"""1.4.20：到期宽限（登录页、屏幕催续费）、闪存备用块上报、开机自检自愈。

运行：python3 -m unittest discover -s Scripts/fleet/tests -v
需要：pip install lupa
"""

import copy
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_fleet_health import NEW, OLD, WIRELESS_UP, Base, resp  # noqa: E402

DAY = 86400


class GraceTests(Base):
    def test_validate(self):
        r = resp("active")
        r["expire_at"] = 1800000000
        r["grace_until"] = 1800000000 + 3 * DAY
        out, err = self.h.validate(r)
        self.assertIsNone(err)
        self.assertEqual(out["grace_until"], 1800000000 + 3 * DAY)
        for bad in (1700000000, 1800000000, "x", -1, 9999999999):  # 不比原到期晚、不是数：不认，别的照常
            r["grace_until"] = bad
            out, err = self.h.validate(r)
            self.assertIsNone(err, bad)
            self.assertNotIn("grace_until", out, bad)

    def test_state_status_and_screen(self):
        now = self.h.now
        body = resp("active")
        body["expire_at"] = now - 3600
        body["grace_until"] = now + 2 * DAY - 60
        self.serve(body)
        self.h.main("--now")
        state = self.json_file("/etc/fleet/state.json")
        self.assertEqual((state["expire_at"], state["grace_until"]), (now - 3600, now + 2 * DAY - 60))
        info = self.h.to_py(self.h.M.status_info(self.h.to_lua({}), self.h.to_lua(state)))
        self.assertEqual(info["grace_until"], now + 2 * DAY - 60)
        msg = self.h.M.screen_message(self.h.to_lua({"status": "active", "expire_at": now - 3600,
                                                     "grace_until": now + 2 * DAY - 60, "now": now}))
        self.assertEqual(msg[0], "EXPIRED PAY IN 2D")
        msg = self.h.M.screen_message(self.h.to_lua({"status": "active", "expire_at": now - 3600,
                                                     "grace_until": now + 3600, "now": now}))
        self.assertEqual(msg[0], "EXPIRED PAY TODAY")
        # 没宽限：还是老样子
        msg = self.h.M.screen_message(self.h.to_lua({"status": "active", "expire_at": now + 2 * DAY, "now": now}))
        self.assertEqual(msg[0], "EXP 2D")


class FlashReserveTests(Base):
    def test_eol_reported(self):
        self.h.files["/sys/block/mmcblk0/device/life_time"] = "0x02 0x03\n"
        self.h.files["/sys/block/mmcblk0/device/pre_eol_info"] = "0x02\n"
        self.h.main("--now")
        q = self.query()
        self.assertEqual((q["em"], q["eol"]), ("3", "2"))
        self.h.files["/sys/block/mmcblk0/device/pre_eol_info"] = "0x09\n"  # 不认识的值：不报
        self.h.main("--now")
        self.assertNotIn("eol", self.query())


class BootHealTests(Base):
    def setUp(self):
        super().setUp()
        self.h.files["/etc/fleet/build_id"] = NEW + "\n"
        self.h.files["/etc/fleet/upgrade.json"] = json.dumps({"build": NEW, "chk": "ok"})
        self.h.files["/proc/uptime"] = "250.00 1.00\n"
        self.h.set_uci("fleet", "main", "enabled", "1")

    def test_fix_wifi_and_dns_then_report(self):
        broken = copy.deepcopy(WIRELESS_UP)
        broken["radio1"]["up"] = False
        self.h.exec_map["ubus call network.wireless status"] = json.dumps(broken)
        self.h.exec_map["nslookup www.baidu.com"] = ""
        restarts = []

        def heal(cmd):  # 重启服务以后就好了
            restarts.append(cmd)
            self.h.exec_map["ubus call network.wireless status"] = json.dumps(WIRELESS_UP)
            self.h.exec_map["nslookup www.baidu.com"] = "Name: www.baidu.com\n"
            return ""
        self.h.run_map["( wifi up )"] = heal
        self.health()
        bc = self.json_file("/tmp/fleet/bootcheck.json")
        self.assertEqual((bc["fixed"], bc["at"]), (["wifi", "dns"], self.h.now - 250))
        self.assertFalse(bc["fail"])
        self.assertTrue(any("开机自检：修好了 wifi,dns" in m for m in self.h.logs), self.h.logs)
        self.assertEqual(self.query()["bc"], "wifi,dns::%d" % (self.h.now - 250))  # 马上同步报给服务器
        n = len([c for c in self.h.commands if "/v1/config" in c])
        self.health()  # 这次开机已经做过：不再做
        self.assertEqual(len([c for c in self.h.commands if "/v1/config" in c]), n)
        # 下次开机：重新做
        self.h.files["/proc/sys/kernel/random/boot_id"] = "boot-2\n"
        self.health()
        self.assertEqual(self.json_file("/tmp/fleet/bootcheck.json")["boot_id"], "boot-2")

    def screen_on(self):
        self.h.cursor.committed["athena_led"] = self.h.to_lua([{".name": "general", ".type": "settings", "enabled": "1"}])
        self.h.cursor.staged["athena_led"] = self.h.cursor.committed["athena_led"]

    def test_screen_running_is_not_reported(self):
        """屏幕开着、驱动程序（athena-led，中间是横线）在跑：自检通过，不报、也不去重启屏幕。
        1.4.20、1.4.21 查的是 athena_led（下划线），永远查不到，每台都报“屏幕不行”。"""
        self.screen_on()
        self.h.exec_map["pidof athena-led"] = "ok\n"
        self.health()
        bc = self.json_file("/tmp/fleet/bootcheck.json")
        self.assertFalse(bc["fixed"] or bc["fail"], bc)
        self.assertFalse([c for c in self.h.commands if "/v1/config" in c and "bc=" in c])
        self.assertEqual(self.h.screen_restarts, 0)
        self.assertFalse([m for m in self.h.logs if "开机自检" in m], self.h.logs)

    def test_screen_really_down_is_restarted(self):
        self.screen_on()  # 屏幕开着，驱动却没在跑
        count = []

        def restart():
            count.append(1)
            self.h.exec_map["pidof athena-led"] = "ok\n"  # 重启服务以后起来了
        self.h.M.env.restart_screen = restart
        self.health()
        bc = self.json_file("/tmp/fleet/bootcheck.json")
        self.assertEqual(list(bc["fixed"]), ["screen"])
        self.assertFalse(bc["fail"])
        self.assertTrue(count)
        self.assertTrue(any("开机自检：screen 不正常" in m for m in self.h.logs), self.h.logs)

    def test_screen_still_down_is_reported(self):
        self.screen_on()
        self.health()
        bc = self.json_file("/tmp/fleet/bootcheck.json")
        self.assertEqual(list(bc["fail"]), ["screen"])
        self.assertGreaterEqual(self.h.screen_restarts, 1)
        self.assertEqual(self.query()["bc"], ":screen:%d" % (self.h.now - 250))

    def test_waits_for_broadband(self):
        """宽带没通：先不查（DNS、海外链路都查不了），最多等半小时；宽带本身不报（断网另有记录）。"""
        self.h.files["/proc/net/route"] = "Iface\tDestination\tGateway \tFlags\n"
        self.health()
        self.assertNotIn("/tmp/fleet/bootcheck.json", self.h.files)
        self.h.files["/proc/uptime"] = "1900.00 1.00\n"
        self.health()
        bc = self.json_file("/tmp/fleet/bootcheck.json")
        self.assertNotIn("wan", (bc["fail"] or []) + (bc["fixed"] or []))

    def test_waits_for_upgrade_check_and_early_boot(self):
        self.h.files["/proc/uptime"] = "100.00 1.00\n"
        self.health()
        self.assertNotIn("/tmp/fleet/bootcheck.json", self.h.files)  # 开机不到 4 分钟
        self.h.files["/proc/uptime"] = "250.00 1.00\n"
        self.h.files["/etc/fleet/upgrade.json"] = json.dumps({"build": OLD, "target": NEW})  # 升级后自检还没结果
        self.h.M.boot_heal(self.h.to_lua({"state": {}, "ts_up": True}))
        self.assertNotIn("/tmp/fleet/bootcheck.json", self.h.files)

    def test_all_good_reports_nothing(self):
        self.health()
        bc = self.json_file("/tmp/fleet/bootcheck.json")
        self.assertFalse(bc["fixed"] or bc["fail"])
        self.h.main("--now")
        self.assertNotIn("bc", self.query())


if __name__ == "__main__":
    unittest.main()
