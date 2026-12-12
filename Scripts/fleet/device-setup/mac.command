#!/bin/bash
# 设备设置脚本（Mac）：把这台电脑的时区、语言、区域和浏览器设置调成和路由器出口一致。
# 明文脚本，不联网、不上传任何数据。只从自己路由器的检测页下载，别用别人转发的。
# 首次运行可能被系统拦：右键点这个文件 → 打开 → 再点「打开」。

IANA_TZ="{{IANA_TZ}}"
CITY="{{CITY}}"
MODE="{{MODE}}"            # preset=全部设置 fix=只改失败项
FIX_ITEMS="{{FIX_ITEMS}}"  # fix 时要改的项，逗号分隔：tz,lang,locale,geo

# 出错时停住窗口把错误打出来，不闪退
trap 'echo ""; echo "[出错] 第 $LINENO 行没跑成，截图发给管理员。"; read -r -p "按回车退出"' ERR

want() {
  [ "$MODE" = "preset" ] && return 0
  case ",$FIX_ITEMS," in *",$1,"*) return 0 ;; *) return 1 ;; esac
}

echo ""
echo "设备设置：把这台电脑调成和路由器出口（$CITY，$IANA_TZ）一致"
echo "脚本不联网、不上传。改之前先备份原设置，并生成撤销脚本。"
echo "注意：会给 Chrome 写三条浏览器策略（定位拒绝、WebRTC 只走代理、安全 DNS 关），"
echo "写完 Chrome 设置页会显示「由组织管理」——只是本机设置，没有远程控制，撤销脚本能删掉。"
echo "定位服务开关受系统保护，脚本改不了：最后会打开设置页，请你自己关（这一步要手动）。"
echo ""

CUR_TZ="$(readlink /etc/localtime 2>/dev/null | sed 's|.*/zoneinfo/||')"
CUR_LANGS="$(defaults read NSGlobalDomain AppleLanguages 2>/dev/null | tr -d ' \n' | tr ',' ' ')"
CUR_LOCALE="$(defaults read NSGlobalDomain AppleLocale 2>/dev/null)"

echo "将要改的："
want tz     && echo "  - 时区：${CUR_TZ:-未知} → $IANA_TZ（$CITY）；关自动时区，网络校时开"
want lang   && echo "  - 语言顺序：→ English (US) 第一、简体中文第二（保留中文输入法）"
want locale && echo "  - 区域格式：${CUR_LOCALE:-未知} → en_US（美国）"
want geo    && echo "  - 定位：打开设置页，请手动关掉定位服务；浏览器定位默认拒绝"
echo "  - Chrome 策略：定位拒绝 / WebRTC 只走代理 UDP / 安全 DNS 关"
echo ""
printf "输入 Y 开始设置，输入 C 只检测不改，直接回车取消："
read -r ANS
case "$ANS" in
  C|c) echo "只检测模式：上面就是当前值和目标值的对照，没有改任何设置。"; exit 0 ;;
  Y|y) ;;
  *) echo "已取消，没有改任何设置。"; exit 0 ;;
esac

# ===== 备份 + 撤销脚本 =====
BACKUP="$HOME/device-setup-backup.txt"
UNDO="$HOME/device-setup-undo.command"
if [ -f "$BACKUP" ] && [ -f "$UNDO" ]; then
  # 已经跑过一次：保留第一次的备份和撤销脚本，不然会把「已改过的值」当成原值
  echo "[跳过] 已有备份（$BACKUP），保留最早的原设置，不覆盖"
else
LANG_ARGS=""
for l in $CUR_LANGS; do LANG_ARGS="$LANG_ARGS \"$(echo "$l" | tr -d '()"')\""; done
{
  echo "tz=$CUR_TZ"
  echo "locale=$CUR_LOCALE"
  echo "langs=$CUR_LANGS"
  echo "time=$(date '+%Y-%m-%d %H:%M:%S')"
} > "$BACKUP"
cat > "$UNDO" <<UNDOEOF
#!/bin/bash
# 撤销设备设置：恢复时区、语言顺序和区域，删掉 Chrome 策略。
[ -n "$CUR_TZ" ] && sudo systemsetup -settimezone "$CUR_TZ"
[ -n "$CUR_LOCALE" ] && defaults write NSGlobalDomain AppleLocale "$CUR_LOCALE"
[ -n '$LANG_ARGS' ] && defaults write NSGlobalDomain AppleLanguages -array $LANG_ARGS
defaults delete com.google.Chrome DefaultGeolocationSetting 2>/dev/null
defaults delete com.google.Chrome WebRtcIPHandling 2>/dev/null
defaults delete com.google.Chrome DnsOverHttpsMode 2>/dev/null
defaults delete com.google.Chrome ApplicationLocaleValue 2>/dev/null
for PREF in "$HOME/Library/Application Support/Google/Chrome/Default/Preferences" "$HOME/Library/Application Support/Google/Chrome"/Profile*/Preferences; do
  [ -f "\$PREF.bak-device-setup" ] && mv -f "\$PREF.bak-device-setup" "\$PREF"
done
sudo defaults write /Library/Preferences/com.apple.timezone.auto Active -bool true 2>/dev/null
mv -f "$BACKUP" "$BACKUP.used" 2>/dev/null
mv -f "\$0" "\$0.used" 2>/dev/null
echo "已恢复时区、语言顺序、区域格式，删掉了 Chrome 策略（注销重登、重启 Chrome 后完全生效）。"
read -r -p "按回车退出"
UNDOEOF
chmod +x "$UNDO"
echo "[好] 原设置已备份到 $BACKUP，撤销脚本在 $UNDO"
fi

# ===== 时区（要管理员密码）=====
if want tz; then
  if [ "$CUR_TZ" = "$IANA_TZ" ]; then
    echo "[跳过] 时区已是目标值"
  else
    echo "改时区要输一次这台电脑的开机密码…"
    sudo systemsetup -settimezone "$IANA_TZ" >/dev/null && echo "[好] 时区已设为 $IANA_TZ（$CITY）" || echo "[失败] 时区没改成"
  fi
  if sudo systemsetup -setusingnetworktime on >/dev/null 2>&1; then
    echo "[好] 网络校时已开"
  else
    echo "[要手动] 网络校时没开成：系统设置 → 通用 → 日期与时间 → 打开「自动设置时间」"
  fi
  # 关自动时区（免得定位把时区改回去）；新系统上可能要手动，失败不算错
  if sudo defaults write /Library/Preferences/com.apple.timezone.auto Active -bool false 2>/dev/null; then
    echo "[好] 已关自动时区；若系统设置里「自动设置时区」还开着，请手动关掉"
  else
    echo "[要手动] 自动时区没关成：系统设置 → 通用 → 日期与时间 → 关掉「自动设置时区」"
  fi
fi

# ===== 语言与区域 =====
if want lang; then
  # 目标两项放前面，原有其他语言跟在后面，不删（中文输入法不受影响）
  REST="$(defaults read NSGlobalDomain AppleLanguages 2>/dev/null | tr -d '()",' | awk '{$1=$1};1' | tr ' ' '\n' | grep -v -e '^en' -e '^zh-Hans' -e '^$' || true)"
  # shellcheck disable=SC2086
  defaults write NSGlobalDomain AppleLanguages -array "en-US" "zh-Hans" $REST
  echo "[好] 语言顺序已设为 English (US) 第一、简体中文第二（注销重登后完全生效）"
fi
if want locale; then
  defaults write NSGlobalDomain AppleLocale "en_US"
  echo "[好] 区域格式已设为 en_US（美国）"
fi

# ===== Chrome 策略 =====
defaults write com.google.Chrome DefaultGeolocationSetting -int 2
defaults write com.google.Chrome WebRtcIPHandling -string "disable_non_proxied_udp"
defaults write com.google.Chrome DnsOverHttpsMode -string "off"
echo "[好] Chrome 策略已写（设置页会显示「由组织管理」，属正常；重启 Chrome 后生效）"
echo "      重启 Chrome 后打开 chrome://policy 看这三条是否列出；网页语言下面自动设置，不用手动拖"

# ===== Chrome 网页语言（Accept-Language）=====
# 只改系统语言顺序不够，Chrome 自己的网页语言要单独设。
# Chrome 关闭时改 Preferences 的 intl.accept_languages 并回读验证；运行中改会被覆盖。
CHROME_BASE="$HOME/Library/Application Support/Google/Chrome"
if pgrep -x "Google Chrome" >/dev/null 2>&1; then
  echo "[要手动] Chrome 正在运行，网页语言没自动设：请完全退出 Chrome 后重跑脚本，或手动在 chrome://settings/languages 把 English 置顶"
else
  CHROME_DONE=0; CHROME_OK=0
  for PREF in "$CHROME_BASE/Default/Preferences" "$CHROME_BASE"/Profile*/Preferences; do
    [ -f "$PREF" ] || continue
    # 只保留第一次的备份，撤销时恢复最早的原值
    [ -f "$PREF.bak-device-setup" ] || cp "$PREF" "$PREF.bak-device-setup"
    if /usr/bin/python3 - "$PREF" <<'PYEOF'
import json,sys
p=sys.argv[1]
d=json.load(open(p))
d.setdefault('intl',{})['accept_languages']='en-US,en,zh-CN,zh'
json.dump(d,open(p,'w'))
# 回读验证
d2=json.load(open(p))
sys.exit(0 if d2.get('intl',{}).get('accept_languages')=='en-US,en,zh-CN,zh' else 1)
PYEOF
    then CHROME_OK=$((CHROME_OK+1)); else echo "[失败] Chrome 网页语言没写成：$PREF"; fi
    CHROME_DONE=$((CHROME_DONE+1))
  done
  if [ "$CHROME_DONE" = "0" ]; then echo "[跳过] 没找到 Chrome 配置文件"
  elif [ "$CHROME_OK" = "$CHROME_DONE" ]; then echo "[好] Chrome 网页语言已设为 English 第一（回读验证通过，原 Preferences 已备份 .bak-device-setup）"
  else echo "[失败] Chrome 网页语言只写成 $CHROME_OK/$CHROME_DONE 个配置文件"; fi
fi
defaults write com.google.Chrome ApplicationLocaleValue -string "en-US" 2>/dev/null

# ===== 桌面应用配置里的写死时区 =====
CFG_FOUND=0
for CFG in "$HOME/Library/Application Support/Claude/claude_desktop_config.json" "$HOME/Library/Containers/com.anthropic.claude/Data/Library/Application Support/Claude/claude_desktop_config.json" "$HOME/.claude.json" "$HOME/.claude/settings.json" "$HOME/.claude/settings.local.json"; do
  [ -f "$CFG" ] || continue
  CFG_FOUND=1
  WRONG="$(grep -oE '(Africa|America|Antarctica|Arctic|Asia|Atlantic|Australia|Europe|Indian|Pacific)/[A-Za-z_]+(/[A-Za-z_]+)?' "$CFG" | sort -u | grep -v "^$IANA_TZ$" || true)"
  if [ -n "$WRONG" ]; then
    cp "$CFG" "$CFG.bak"
    for z in $WRONG; do
      perl -pi -e "s|\Q$z\E|$IANA_TZ|g" "$CFG"
    done
    echo "[好] 桌面应用配置里写死的时区（$(echo $WRONG | tr '\n' ' ')）已改成 $IANA_TZ（原文件备份为 .bak，重启该应用后生效）"
  else
    echo "[跳过] 桌面应用配置里没有与出口不一致的写死时区"
  fi
done
[ "$CFG_FOUND" = "0" ] && echo "[跳过] 没找到桌面应用配置文件（没装或装在别处）"

# ===== 只报告、不自动改的 =====
VPN="$(pgrep -fl 'clash|v2ray|xray|sing-box|wireguard|openvpn|tailscale|warp' 2>/dev/null | head -3)"
[ -n "$VPN" ] && echo "[提醒] 这台电脑上还有代理/VPN 软件在跑，请自己关掉，脚本不会杀进程。"

# ===== 定位：只能手动 =====
if want geo; then
  echo ""
  echo "[要手动] 定位服务开关脚本改不了，现在打开设置页："
  echo "  隐私与安全性 → 定位服务 → 关掉（或至少关掉浏览器的定位）。"
  echo "  Safari 的定位在 Safari 设置 → 网站 → 位置 里选「拒绝」。"
  open "x-apple.systempreferences:com.apple.preference.security?Privacy_LocationServices" 2>/dev/null \
    || open "/System/Library/PreferencePanes/Security.prefPane" 2>/dev/null
fi

echo ""
echo "设置完成（定位那一步请确认已手动关掉）。回到路由器的检测页点「重新检测」，确认全绿。"
echo "想恢复原样：双击 $UNDO"
read -r -p "按回车退出"
