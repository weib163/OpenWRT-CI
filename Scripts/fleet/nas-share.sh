#!/bin/sh
# NAS 分支：USB 备份盘的 SMB 共享出厂设置。固件里装成 /etc/uci-defaults/95-nas-share，刷机后第一次开机运行。
#   共享名 backup，指向 /mnt（automount 会把 U 盘/移动硬盘挂到 /mnt/sda1 这类路径下，共享整个 /mnt 就不用管盘符）。
#   默认不许匿名访问（guest_ok=no）。第一次用要在 LuCI（服务 → 网络共享）里给 Samba 加用户、设密码，
#   或者 SSH 进去跑 smbpasswd -a <用户名>，手机端 FolderSync 再用这个账号连 SMB 做单向上传备份。
#   只写一次：写过以后（samba.@sambashare[0].fleet_nas 有值），在后台改的共享设置都会保留。
#   共享只监听 LAN 和 Tailscale 接口，不暴露到 WAN 口（fleet 的防火墙本来就不许外网直接连路由器）。

[ -x /etc/init.d/samba4 ] || exit 0
[ "$(uci -q get samba.@sambashare[0].fleet_nas)" = "1" ] && exit 0

uci add samba sambashare >/dev/null
uci set samba.@sambashare[-1].name='backup'
uci set samba.@sambashare[-1].path='/mnt'
uci set samba.@sambashare[-1].read_only='no'
uci set samba.@sambashare[-1].guest_ok='no'
uci set samba.@sambashare[-1].create_mask='0666'
uci set samba.@sambashare[-1].dir_mask='0777'
uci set samba.@sambashare[-1].fleet_nas='1'
uci commit samba

/etc/init.d/samba4 enable
/etc/init.d/samba4 restart
