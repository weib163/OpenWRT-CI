"""Scripts/Ttyd.sh：给软件源的 ttyd 加“启动就退出”的修复补丁，软件源变了要停下来提醒。"""
import os
import subprocess
import tempfile
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
SCRIPT = os.path.join(ROOT, "Scripts", "Ttyd.sh")
PATCH = "900-run-uv-loop-directly-for-libwebsockets-5.1.patch"


class TtydPatchTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = os.path.join(self.tmp.name, "feeds", "packages", "utils", "ttyd")

    def feed(self, version="1.7.7", patches=None):
        os.makedirs(os.path.join(self.dir, "patches"))
        with open(os.path.join(self.dir, "Makefile"), "w") as f:
            f.write("PKG_NAME:=ttyd\nPKG_VERSION:=%s\nPKG_RELEASE:=1\n" % version)
        for name, text in (patches or {}).items():
            with open(os.path.join(self.dir, "patches", name), "w") as f:
                f.write(text)

    def run_script(self):
        env = dict(os.environ, GITHUB_WORKSPACE=ROOT)
        return subprocess.run(["bash", SCRIPT], cwd=self.tmp.name, env=env, capture_output=True, text=True)

    def installed(self):
        return os.path.exists(os.path.join(self.dir, "patches", PATCH))

    def test_patch_is_added_next_to_the_feed_patches(self):
        self.feed(patches={"100-log-to-syslog.patch": "--- a/src/server.c\n+++ b/src/server.c\n"})
        r = self.run_script()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertTrue(self.installed())
        with open(os.path.join(self.dir, "patches", PATCH)) as f:
            text = f.read()
        self.assertIn("-  lws_service(context, 0);", text)
        self.assertIn("+  uv_run(server->loop, UV_RUN_DEFAULT);", text)
        self.assertEqual(self.run_script().returncode, 0)  # 再跑一遍也没事（已经有了就跳过）

    def test_skipped_when_the_feed_has_the_fix(self):
        self.feed(patches={"200-lws-5.1.patch": "+  uv_run(server->loop, UV_RUN_DEFAULT);\n"})
        r = self.run_script()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertFalse(self.installed())

    def test_stops_when_ttyd_version_changes(self):
        self.feed(version="1.7.8")
        r = self.run_script()
        self.assertEqual(r.returncode, 1)
        self.assertIn("1.7.8", r.stdout)
        self.assertFalse(self.installed())

    def test_stops_when_ttyd_is_missing(self):
        r = self.run_script()
        self.assertEqual(r.returncode, 1)
        self.assertIn("没找到 ttyd", r.stdout)

    def test_packages_script_calls_it(self):
        with open(os.path.join(ROOT, "Scripts", "Packages.sh")) as f:
            self.assertIn('bash "$GITHUB_WORKSPACE/Scripts/Ttyd.sh" || exit 1', f.read())


if __name__ == "__main__":
    unittest.main()
