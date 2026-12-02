#!/bin/bash
# 远程协助用的 tailcat（Tailscale 官方开源：https://github.com/tailscale/tailcat，BSD-3-Clause）。
#
# 管理通道连不上、客服又要进路由器查问题时，客户在上网设置页点“开始远程协助”，路由器用它临时开一条
# 加密通道（见 Scripts/fleet/fleet-setup.lua 的 M.assist_start）。
#
# 从源码编译，不下载现成的程序：固定到一个版本，并核对这个版本对应的提交号，对不上就停。
# 编出来是静态的 arm64 程序，约 18 MB（压进固件后约 5 MB）。
#
# 用法（在 OpenWrt 源码目录 wrt/ 里，Fleet.sh 之后）：
#   $GITHUB_WORKSPACE/Scripts/Tailcat.sh
# 要升级版本：改下面两行（提交号用 git ls-remote 查标签指向的提交）。

TAILCAT_TAG="v0.8.0"
TAILCAT_COMMIT="b9491c13c63925af4119aca70bd21b1691ff3d5b"

FILES_DIR="${FILES_DIR:-./files}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

command -v go >/dev/null 2>&1 || { echo "::error::编译机上没有 Go，编不了 tailcat"; exit 1; }

git clone -q --depth 1 --branch "$TAILCAT_TAG" https://github.com/tailscale/tailcat "$WORK/src" \
	|| { echo "::error::tailcat 源码下载失败"; exit 1; }
GOT="$(git -C "$WORK/src" rev-parse HEAD)"
if [ "$GOT" != "$TAILCAT_COMMIT" ]; then
	echo "::error::tailcat $TAILCAT_TAG 的提交号是 $GOT，和记下的 $TAILCAT_COMMIT 不一样：标签被改过，先核实再改 Scripts/Tailcat.sh"
	exit 1
fi

# 官方推荐的编译参数（INSTALL.md“Packaging from source”）：去掉用不到的功能，体积小一截
(
	cd "$WORK/src" || exit 1
	export CGO_ENABLED=0 GOOS=linux GOARCH=arm64 GOTOOLCHAIN=auto GOFLAGS=-mod=mod
	go build -trimpath -tags "$(cat build-tags.txt)" -ldflags "-s -w" -o "$WORK/tailcat" ./cmd/tailcat
) || { echo "::error::tailcat 编译失败"; exit 1; }

# 确认编出来的确实是路由器能跑的：64 位 ARM、静态链接
INFO="$(file -b "$WORK/tailcat")"
case "$INFO" in
	*"ARM aarch64"*"statically linked"*) ;;
	*) echo "::error::tailcat 编出来的不是静态的 arm64 程序：$INFO"; exit 1 ;;
esac
SIZE="$(stat -c %s "$WORK/tailcat")"
if [ "$SIZE" -lt 5000000 ] || [ "$SIZE" -gt 40000000 ]; then
	echo "::error::tailcat 大小不对劲：$SIZE 字节"
	exit 1
fi

mkdir -p "$FILES_DIR/usr/bin"
install -m 755 "$WORK/tailcat" "$FILES_DIR/usr/bin/tailcat"
echo "tailcat $TAILCAT_TAG 已编进固件（$((SIZE / 1024 / 1024)) MB，远程协助用）。"
