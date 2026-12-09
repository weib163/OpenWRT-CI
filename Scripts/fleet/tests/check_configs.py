"""用真的 sing-box 检查路由器脚本生成的配置（CI 里跑：Fleet-Tests 工作流先编译锁定版本的 sing-box）。

用法：python3 check_configs.py <sing-box 程序> [国内名单目录]
不给名单目录就从 SagerNet 下载 geosite-cn.srs / geoip-cn.srs（和固件编译时一样）。
每种情况（正常、关 UDP、全部走 VPN、没分配住宅 IP、到期、停用、第一次开机）都生成一份配置，
逐个执行 sing-box check，有一份不通过就失败。

最后按“正常”那份配置和真的国内名单，算一遍家里设备访问一批常用域名各走哪边（直连还是 VPN），打印出来；
登录、搜索、AI 这些一定要走 VPN 的，和百度这些一定要直连的，走错了就失败
（国内名单是别人维护的，每次编译固件现下载：里面混进不该直连的域名，要在出固件之前知道）。
"""

import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from harness import AgentHarness, load_fixtures  # noqa: E402

RULES = {
    "geosite-cn": "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs",
    "geoip-cn": "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs",
}
CASES = ("active", "active_no_udp", "active_global", "noip", "active_plain", "pending", "expired", "limited",
         "no_nodes", "disabled", "notice")
# 域名、是什么、要求走哪边（None = 只打印，不判对错）
WATCH = (
    ("www.baidu.com", "百度", "direct"),
    ("www.qq.com", "腾讯", "direct"),
    ("www.taobao.com", "淘宝", "direct"),
    ("www.google.com", "谷歌搜索", "vpn"),
    ("accounts.google.com", "谷歌登录", "vpn"),
    ("mail.google.com", "Gmail", "vpn"),
    ("www.youtube.com", "YouTube", "vpn"),
    ("chatgpt.com", "ChatGPT", "vpn"),
    ("claude.ai", "Claude", "vpn"),
    ("www.facebook.com", "Facebook", "vpn"),
    ("www.tiktok.com", "TikTok", "vpn"),
    ("www.amazon.com", "亚马逊", "vpn"),
    ("www.cloudflare.com", "路由器测海外延迟用的地址", "vpn"),
    ("appleid.apple.com", "苹果登录", "vpn"),
    ("login.live.com", "微软登录", "vpn"),
    ("swcdn.apple.com", "苹果系统更新（大文件，直连省流量）", "direct"),
    # 谷歌在国内有服务器的那些域名：国内名单把它们算“国内”。只打印，看清楚现在走哪边
    ("www.gstatic.com", "谷歌静态文件（登录页、验证码用）", "vpn"),
    ("ssl.gstatic.com", "谷歌静态文件", "vpn"),
    ("fonts.gstatic.com", "谷歌字体", "direct"),
    ("fonts.googleapis.com", "谷歌字体", None),
    ("www.google-analytics.com", "谷歌统计", None),
    ("google-analytics.com", "谷歌统计", None),
    ("www.googletagmanager.com", "谷歌代码管理", None),
    ("www.recaptcha.net", "谷歌验证码（备用域名）", "vpn"),
    ("ipinfo.io", "查出口 IP 的网站（检测页用）", "vpn"),
    ("api.ip.sb", "查出口 IP 的网站（检测页用）", "vpn"),
    ("googleads.g.doubleclick.net", "谷歌广告", None),
    ("doubleclick.net", "谷歌广告", None),
    ("www.googleadservices.com", "谷歌广告", None),
    ("connectivitycheck.gstatic.com", "安卓联网检测", "direct"),
    ("dl.google.com", "谷歌下载（Chrome、安卓更新）", None),
    ("update.googleapis.com", "Chrome 更新检查", None),
    ("clientservices.googleapis.com", "Chrome 后台服务", None),
    ("safebrowsing.googleapis.com", "Chrome 安全浏览", None),
)
ROUTE_NAME = {"direct": "直连", "vpn": "走 VPN", "reject": "拒绝"}


def in_rule_set(sing_box, path, host):
    """host 在不在这份名单里（用 sing-box 自己来对）。"""
    res = subprocess.run([sing_box, "rule-set", "match", "-f", "binary", path, host], capture_output=True, text=True)
    if res.returncode != 0:
        raise SystemExit("sing-box rule-set match 跑不了：" + (res.stdout + res.stderr).strip()[:300])
    return "match" in (res.stdout + res.stderr)


def route_of(conf, host, sing_box, rule_dir):
    """家里设备访问 host（TCP、认出了域名）按这份配置走哪边：direct / vpn / reject。只看认域名的规则，和 sing-box 一样从上往下。"""
    def suffix(names):
        return any(host == n or host.endswith("." + n) for n in names)
    for r in conf["route"]["rules"]:
        if "inbound" in r or "protocol" in r or "network" in r or "ip_cidr" in r or r.get("action") == "sniff":
            continue  # 不是家里设备的口、不是按域名分的
        hit = False
        if "domain_suffix" in r or "domain_regex" in r:
            hit = suffix(r.get("domain_suffix") or []) or any(re.search(x, host) for x in r.get("domain_regex") or [])
        elif "rule_set" in r:
            hit = "geosite-cn" in r["rule_set"] and in_rule_set(sing_box, os.path.join(rule_dir, "geosite-cn.srs"), host)
        else:
            raise SystemExit("不认识的规则写法（check_configs.py 要跟着改）：%s" % json.dumps(r, ensure_ascii=False)[:200])
        if hit:
            return "reject" if r["action"] == "reject" else r["outbound"]
    return conf["route"]["final"]


def check_routes(conf, sing_box, rule_dir):
    wrong = []
    print("\n家里设备访问这些域名走哪边（“正常”那份配置 + 现在的国内名单）：")
    for host, what, want in WATCH:
        got = route_of(conf, host, sing_box, rule_dir)
        bad = want is not None and got != want
        print("  %-32s %-6s %s%s" % (host, ROUTE_NAME.get(got, got), what, "  ← 应该" + ROUTE_NAME[want] if bad else ""))
        if bad:
            wrong.append(host)
    if wrong:
        raise SystemExit("这些域名走错了边：" + "、".join(wrong))


def main():
    if len(sys.argv) < 2:
        raise SystemExit(__doc__)
    sing_box = sys.argv[1]
    work = tempfile.mkdtemp(prefix="fleet-check-")
    rule_dir = sys.argv[2] if len(sys.argv) > 2 else work
    for name, url in RULES.items():
        path = os.path.join(rule_dir, name + ".srs")
        if not os.path.exists(path):
            urllib.request.urlretrieve(url, path)

    fixtures = load_fixtures()
    configs = {}
    for case in CASES:
        h = AgentHarness()
        h.handle(fixtures[case])
        configs[case] = h.files["/etc/fleet/proxy.json"]
    h = AgentHarness()
    h.main("--proxy-init")
    configs["first_boot"] = h.files["/etc/fleet/proxy.json"]
    # 1.4.29：带统计接口的那份（按大类统计流量要用）。CI 里编的 sing-box 带 with_clash_api，这份必须过
    h = AgentHarness()
    h.exec_map["sing-box version"] = "sing-box version 1.14.4\n\nTags: with_gvisor,with_clash_api,with_utls\n"
    h.handle(fixtures["active"])
    configs["active_stats"] = h.files["/etc/fleet/proxy.json"]
    if "clash_api" not in configs["active_stats"]:
        raise SystemExit("带统计接口的那份配置里没有 clash_api")

    failed = []
    for case, text in configs.items():
        conf = json.loads(text)
        for rs in (conf.get("route") or {}).get("rule_set") or []:
            rs["path"] = os.path.join(rule_dir, os.path.basename(rs["path"]))
        path = os.path.join(work, case + ".json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(conf, f, ensure_ascii=False, indent=2)
        res = subprocess.run([sing_box, "check", "-c", path], capture_output=True, text=True)
        ok = res.returncode == 0
        print("%-14s %s %s" % (case, "通过" if ok else "不通过", (res.stdout + res.stderr).strip()))
        if not ok:
            failed.append(case)
    if failed:
        raise SystemExit("sing-box 不认这些配置：" + "、".join(failed))
    print("全部通过（%d 份）" % len(configs))
    check_routes(json.loads(configs["active"]), sing_box, rule_dir)


if __name__ == "__main__":
    main()
