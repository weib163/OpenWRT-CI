"""1.4.8：管理通道连不上时的两条路：登记码、远程协助（tailcat 临时通道）。

运行：python3 -m unittest discover -s Scripts/fleet/tests -v
"""

import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from harness import TS_STATUS  # noqa: E402
from test_fleet_setup import SetupHarness  # noqa: E402

ROUTE_UP = ("Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n"
            "wan\t00000000\t0101A8C0\t0003\t0\t0\t0\t00000000\t0\t0\t0\n")

CODE = "hskey-auth-AbCdEf123456_7890-xyzXYZ"
ADDR = "tcomFwWCCcjS5nKNqAod034nWoJZW0LZqDhhC8U_dKdnDRYQ8uNGFpGQEu"
D = "/tmp/fleet/assist"


class EnrollTests(unittest.TestCase):
    def setUp(self):
        self.h = SetupHarness()
        self.tok = self.h.login()
        self.down()

    def down(self):
        self.h.a.exec_map["tailscale status --json"] = json.dumps({"BackendState": "NeedsLogin"})  # 管理通道没连上
        self.h.a.files["/proc/net/route"] = ROUTE_UP  # 宽带是通的

    def enroll_cmds(self):
        return [c for c in self.h.a.commands if "ts-autologin.sh --enroll" in c]

    def test_needs_login(self):
        code, res = self.h.call("enroll", body={"code": CODE})
        self.assertEqual(code, 401)
        self.assertEqual(self.enroll_cmds(), [])

    def test_bad_codes_are_rejected(self):
        for bad in ("", "short", "含中文的登记码一二三四五六七八九十", "bad;rm -rf /12345678", "x" * 201, "$(reboot)1234567890"):
            code, res = self.h.call("enroll", body={"code": bad}, auth=self.tok)
            self.assertEqual((code, res.get("error")), (400, "enroll"), bad)
        self.assertNotIn("/etc/ts-authkey", self.h.a.files)
        self.assertEqual(self.enroll_cmds(), [])

    def test_enroll_writes_code_and_starts_login(self):
        code, res = self.h.call("enroll", body={"code": "  " + CODE + "\n"}, auth=self.tok)
        self.assertEqual(code, 200, res)
        self.assertEqual(self.h.a.files["/etc/ts-authkey"], CODE)
        self.assertEqual(len(self.enroll_cmds()), 1)
        self.assertNotIn(CODE, " ".join(self.h.a.commands))  # 登记码不出现在命令行里
        self.assertNotIn(CODE, " ".join(self.h.a.logs))

    def test_refused_when_management_channel_is_fine(self):
        self.h.a.exec_map["tailscale status --json"] = json.dumps(TS_STATUS)
        code, res = self.h.call("enroll", body={"code": CODE}, auth=self.tok)
        self.assertEqual((code, res["error"]), (400, "enroll"))
        self.assertIn("不需要", res["message"])
        self.assertEqual(self.enroll_cmds(), [])

    def test_refused_while_broadband_is_down(self):
        self.h.a.files["/proc/net/route"] = "Iface\tDestination\n"
        code, res = self.h.call("enroll", body={"code": CODE}, auth=self.tok)
        self.assertEqual((code, res["error"]), (400, "enroll"))
        self.assertIn("宽带", res["message"])
        self.assertNotIn("/etc/ts-authkey", self.h.a.files)


class AssistTests(unittest.TestCase):
    def setUp(self):
        self.h = SetupHarness()
        self.tok = self.h.login()
        self.h.a.files["/usr/bin/tailcat"] = "ELF"
        self.h.a.files["/proc/uptime"] = "1000.00 900.00\n"

    def start_cmds(self):
        return [c for c in self.h.a.commands if "tailcat --key=new serve" in c]

    def running(self, with_addr=True, started=1000):
        self.h.a.files[D + "/pid"] = "4321\n"
        self.h.a.files["/proc/4321/cmdline"] = "/usr/bin/tailcat\0--key=new\0serve\0"
        self.h.a.files[D + "/started"] = "%d\n" % started
        self.h.a.files[D + "/log"] = ("# Selected bootstrap relay region 302, San Francisco\n"
                                      + ("# 🐈 Server listening with new address: %s\n" % ADDR if with_addr else ""))

    def test_needs_login(self):
        self.assertEqual(self.h.call("assist", method="GET")[0], 401)
        self.assertEqual(self.h.call("assist", body={})[0], 401)
        self.assertEqual(self.start_cmds(), [])

    def test_unavailable_without_binary(self):
        del self.h.a.files["/usr/bin/tailcat"]
        code, res = self.h.call("assist", method="GET", auth=self.tok)
        self.assertEqual((code, res["available"], res["running"]), (200, False, False))
        code, res = self.h.call("assist", body={}, auth=self.tok)
        self.assertEqual((code, res["error"]), (400, "assist"))
        self.assertEqual(self.start_cmds(), [])

    def test_start_runs_tailcat_with_fresh_key_and_a_30_minute_limit(self):
        code, res = self.h.call("assist", body={}, auth=self.tok)
        self.assertEqual(code, 200, res)
        cmd = self.start_cmds()
        self.assertEqual(len(cmd), 1)
        self.assertIn("HOME=/tmp/fleet/assist /usr/bin/tailcat --key=new serve 80,7681,22 ", cmd[0])
        self.assertIn("sleep 1800", cmd[0])
        self.assertIn("kill $P", cmd[0])
        self.assertNotIn("no-auth-ssh", cmd[0])   # 进去照样要 root 密码
        self.assertNotIn("exit-node", cmd[0])     # 不把家里的网络交出去
        self.assertNotIn("TAILCAT_DERPMAP_URL", cmd[0])

    def test_custom_derp_map(self):
        self.h.a.set_uci("fleet", "main", "assist_derpmap", "https://derp.example.net/derpmap.json")
        self.h.call("assist", body={}, auth=self.tok)
        self.assertIn("TAILCAT_DERPMAP_URL='https://derp.example.net/derpmap.json'", self.start_cmds()[0])
        # 写得不像网址的不用（防止往命令里塞东西）
        self.h.a.commands.clear()
        self.h.a.set_uci("fleet", "main", "assist_derpmap", "https://x/;reboot")
        self.h.call("assist", body={}, auth=self.tok)
        self.assertNotIn("reboot", self.start_cmds()[0])

    def test_view_shows_address_and_time_left_only_when_logged_in(self):
        self.running(started=400)
        code, res = self.h.call("assist", method="GET", auth=self.tok)
        self.assertEqual((res["running"], res["address"], res["left"]), (True, ADDR, 1200))
        # 没登录的状态接口里不能有地址
        code, st = self.h.call("status", method="GET")
        self.assertNotIn(ADDR, str(st))
        # 已经开着：再点开始不会再起一个
        self.h.call("assist", body={}, auth=self.tok)
        self.assertEqual(self.start_cmds(), [])

    def test_view_while_address_not_ready(self):
        self.running(with_addr=False)
        code, res = self.h.call("assist", method="GET", auth=self.tok)
        self.assertTrue(res["running"])
        self.assertNotIn("address", res)

    def test_stale_pid_of_another_program_is_not_ours(self):
        self.running()
        self.h.a.files["/proc/4321/cmdline"] = "/usr/sbin/dnsmasq\0"
        code, res = self.h.call("assist", method="GET", auth=self.tok)
        self.assertFalse(res["running"])
        self.h.call("assist", body={"stop": True}, auth=self.tok)
        self.assertEqual([c for c in self.h.a.commands if c.startswith("kill ")], [])

    def test_failed_start_reports_last_log_line_without_address(self):
        self.h.a.files[D + "/log"] = "tailcat: fetching DERP map: dial tcp: i/o timeout\n"
        code, res = self.h.call("assist", method="GET", auth=self.tok)
        self.assertEqual((res["running"], res["note"]), (False, "tailcat: fetching DERP map: dial tcp: i/o timeout"))

    def test_stop_kills_and_cleans_up(self):
        self.running()
        code, res = self.h.call("assist", body={"stop": True}, auth=self.tok)
        self.assertEqual(code, 200)
        self.assertIn("kill 4321 2>/dev/null", self.h.a.commands)
        self.assertTrue(any(c.startswith("rm -f " + D + "/pid") for c in self.h.a.commands))


class UnknownPathTests(unittest.TestCase):
    def test_own_address_unknown_page_goes_back_to_setup_page(self):
        h = SetupHarness()
        req = {"method": "GET", "action": "probe", "host": "192.168.10.1", "remote": "192.168.10.50"}
        code, _, raw = h.S.handle(h.a.to_lua(req), None)
        self.assertEqual((code, raw["location"]), (302, "http://192.168.10.1/"))
        req["host"] = "example.com"
        self.assertEqual(h.S.handle(h.a.to_lua(req), None)[0], 404)


if __name__ == "__main__":
    unittest.main()
