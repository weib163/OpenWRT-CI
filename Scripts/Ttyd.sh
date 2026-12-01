#!/bin/bash
# 网页终端 ttyd 的补丁。在源码目录（wrt/）里运行，Packages.sh 会调用它。
#
# 2026-11-22 软件源把 libwebsockets 升到 5.1.0，ttyd 还是 1.7.7：5.1 的 lws_service() 在 libuv 上
# 只跑一轮就返回，ttyd 一启动就退出，后台“终端”页面和管理页的“网页终端”都是“拒绝连接”
# （11 月 23 日以后编译的固件都中招，和 ttyd 的配置无关）。
# 这里加上游的修复（tsl0922/ttyd#1589，一行）。软件源自己修好以后这个脚本会停下来提醒，届时删掉即可。
set -u

TTYD_DIR="./feeds/packages/utils/ttyd"
TTYD_PATCH="900-run-uv-loop-directly-for-libwebsockets-5.1.patch"
TTYD_PATCH_SRC="${GITHUB_WORKSPACE:-.}/Scripts/ttyd-patches/$TTYD_PATCH"
TTYD_KNOWN_VERSION="1.7.7"

if [ ! -f "$TTYD_DIR/Makefile" ]; then
	echo "没找到 ttyd（$TTYD_DIR）：软件源的目录变了，网页终端的补丁没法加"
	exit 1
fi
if [ ! -f "$TTYD_PATCH_SRC" ]; then
	echo "没找到 ttyd 补丁（$TTYD_PATCH_SRC）"
	exit 1
fi

# 软件源已经带了同样的修复：不再加我们的（重复打补丁会让编译断掉）
if grep -rls "uv_run" "$TTYD_DIR/patches" 2>/dev/null | grep -qv "/$TTYD_PATCH\$"; then
	echo "ttyd：软件源已经自带 libwebsockets 5.1 的修复，不加补丁（可以把 Scripts/Ttyd.sh 删掉了）"
	exit 0
fi

TTYD_VERSION=$(sed -n 's/^PKG_VERSION:=//p' "$TTYD_DIR/Makefile" | head -n 1)
if [ "$TTYD_VERSION" != "$TTYD_KNOWN_VERSION" ]; then
	echo "ttyd 版本从 $TTYD_KNOWN_VERSION 变成了 ${TTYD_VERSION:-？}：先确认新版本自己修好了“启动就退出”"
	echo "（看 src/server.c 里是不是 uv_run(server->loop, UV_RUN_DEFAULT)），再改 Scripts/Ttyd.sh 里的版本号或删掉补丁"
	exit 1
fi

mkdir -p "$TTYD_DIR/patches"
cp -f "$TTYD_PATCH_SRC" "$TTYD_DIR/patches/$TTYD_PATCH" || exit 1
echo "ttyd $TTYD_VERSION：已加 libwebsockets 5.1 的修复补丁"
