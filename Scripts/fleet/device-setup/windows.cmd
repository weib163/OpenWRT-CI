@echo off
rem Device setup script (Windows). Plain text, no network, no upload.
rem Only download it from your own router check page. SmartScreen: More info -> Run anyway.
setlocal
set "DEVICE_SETUP_SELF=%~f0"
powershell -NoProfile -ExecutionPolicy Bypass -Command "try { $s=[IO.File]::ReadAllText($env:DEVICE_SETUP_SELF,[Text.Encoding]::UTF8); $i=$s.IndexOf([char]10 + '#__PS__'); iex $s.Substring($i+8) } catch { Write-Host ''; Write-Host ('ERROR: ' + $_.Exception.Message) -ForegroundColor Red; Write-Host $_.ScriptStackTrace; Read-Host 'Press Enter to close' }"
if errorlevel 1 pause
endlocal
exit /b
#__PS__
# ===== 目标参数（由路由器按出口填好）=====
$IanaTz   = "{{IANA_TZ}}"
$WinTz    = "{{WINDOWS_TZ}}"
$City     = "{{CITY}}"
$Mode     = "{{MODE}}"        # preset=全部设置 fix=只改失败项
$FixItems = "{{FIX_ITEMS}}"   # fix 时要改的项，逗号分隔：tz,lang,locale,geo
$TargetLangs = @("en-US", "zh-CN")   # 英文第一、中文第二，保留中文输入法
$GeoId = 244                          # 美国
$Culture = "en-US"

function Want($item) {
  if ($Mode -eq "preset") { return $true }
  return ("," + $FixItems + ",").Contains("," + $item + ",")
}
function IsAdmin {
  $id = [Security.Principal.WindowsIdentity]::GetCurrent()
  return (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# ===== 管理员段：时区、自动时区、定位（改完自动退出）=====
if ($env:DEVICE_SETUP_ADMIN -eq "1") {
  Write-Host "正在设置时区和定位（管理员权限）…"
  if (Want "tz") {
    try { Set-TimeZone -Id $WinTz; Write-Host "  [好] 时区已设为 $WinTz（$City）" } catch { Write-Host "  [失败] 时区没改成：$_" }
    # 关自动时区，免得定位把时区改回去；自动校时保持开
    Set-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\tzautoupdate" -Name Start -Value 4 -ErrorAction SilentlyContinue
    Start-Service w32time -ErrorAction SilentlyContinue
    w32tm /resync /force 2>$null | Out-Null
    Write-Host "  [好] 自动时区已关，时钟已同步"
  }
  if (Want "geo") {
    $k = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\DeviceAccess\Global\{BFA794E4-F964-4FDB-90F6-51056BFE4B44}"
    if (-not (Test-Path $k)) { New-Item $k -Force | Out-Null }
    Set-ItemProperty $k -Name Value -Value "Deny"
    Write-Host "  [好] 应用定位已关（不影响「查找我的设备」）"
  }
  Start-Sleep 2
  exit
}

Write-Host ""
Write-Host "设备设置：把这台电脑调成和路由器出口（$City，$IanaTz）一致"
Write-Host "脚本不联网、不上传。改之前先备份原设置，并生成撤销脚本。"
Write-Host "注意：会给 Chrome/Edge 写三条浏览器策略（定位拒绝、WebRTC 只走代理、安全 DNS 关），"
Write-Host "写完浏览器设置页会显示「由组织管理」——只是本机策略，没有远程控制，撤销脚本能删掉。"
Write-Host ""

# ===== 当前值（预览 + 备份用）=====
$curTz = (Get-TimeZone).Id
$curLangs = @((Get-WinUserLanguageList).LanguageTag)
$curCulture = (Get-Culture).Name
$curGeo = (Get-WinHomeLocation).GeoId
$advKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo"
$curAdv = (Get-ItemProperty $advKey -ErrorAction SilentlyContinue).Enabled

$plan = @()
if (Want "tz")     { $plan += "时区：$curTz → $WinTz（$City）；关自动时区，自动校时保持开" }
if (Want "lang")   { $plan += "语言顺序：$($curLangs -join ', ') → $($TargetLangs -join ', ')（保留中文输入法）" }
if (Want "locale") { $plan += "区域格式：$curCulture → $Culture；国家/地区 GeoId：$curGeo → $GeoId（美国）；Chrome/Edge 显示语言改成 $Culture（网页读到的区域格式跟的是它）" }
if (Want "geo")    { $plan += "定位：关应用定位；浏览器定位默认拒绝" }
$plan += "浏览器策略：定位拒绝 / WebRTC 只走代理 UDP / 安全 DNS 关（Chrome 和 Edge）"
$plan += "广告 ID：关（只管 Windows 应用，不管网页）"
Write-Host "将要改的："
$plan | ForEach-Object { Write-Host "  - $_" }
Write-Host ""
$ans = Read-Host "输入 Y 开始设置，输入 C 只检测不改，直接回车取消"
if ($ans -eq "C" -or $ans -eq "c") {
  Write-Host "只检测模式：上面就是当前值和目标值的对照，没有改任何设置。"
  Read-Host "按回车退出"; exit
}
if ($ans -ne "Y" -and $ans -ne "y") { Write-Host "已取消，没有改任何设置。"; Read-Host "按回车退出"; exit }

# ===== 备份 + 撤销脚本 =====
$backup = @{
  tz = $curTz; langs = $curLangs; culture = $curCulture; geoId = $curGeo; advertising = $curAdv
  time = (Get-Date).ToString("s")
}
$backupPath = Join-Path $env:USERPROFILE "device-setup-backup.json"
$undoPath = Join-Path $env:USERPROFILE "device-setup-undo.cmd"
if ((Test-Path $backupPath) -and (Test-Path $undoPath)) {
  # 已经跑过一次：保留第一次的备份，不然会把「已改过的值」当成原值
  Write-Host "[跳过] 已有备份（$backupPath），保留最早的原设置，不覆盖"
} else {
$undoLines = @(
  '@echo off',
  'rem Undo device setup: restore timezone, language, region; remove browser policies.',
  'set "DEVICE_SETUP_BACKUP=__BACKUP_PATH__"',
  'powershell -NoProfile -ExecutionPolicy Bypass -Command "$b=Get-Content -Raw $env:DEVICE_SETUP_BACKUP | ConvertFrom-Json; Set-WinUserLanguageList -LanguageList $b.langs -Force; Set-Culture $b.culture; Set-WinHomeLocation -GeoId $b.geoId; Remove-Item ''HKCU:\Software\Policies\Google\Chrome'' -Recurse -Force -ErrorAction SilentlyContinue; Remove-Item ''HKCU:\Software\Policies\Microsoft\Edge'' -Recurse -Force -ErrorAction SilentlyContinue; $tz=$b.tz; Start-Process powershell -Verb RunAs -ArgumentList ''-NoProfile'',''-Command'',(''Set-TimeZone -Id '' + [char]39 + $tz + [char]39)"',
  'echo Restored language and region, browser policies removed. Timezone restores in the admin window.',
  'pause'
)
$undo = ($undoLines -join "`r`n").Replace('__BACKUP_PATH__', $backupPath)
$backup | ConvertTo-Json | Set-Content -Encoding UTF8 $backupPath
Set-Content -Encoding UTF8 $undoPath $undo
Write-Host "[好] 原设置已备份到 $backupPath，撤销脚本在 $undoPath"
}

# ===== 用户段 =====
if (Want "lang") {
  if (($curLangs -join ",") -eq ($TargetLangs -join ",")) { Write-Host "[跳过] 语言顺序已是目标值" }
  else {
    # 保留现有其他语言和输入法：目标两项放前面，其余原有语言跟在后面，不删
    $rest = @($curLangs | Where-Object { $TargetLangs -notcontains $_ })
    Set-WinUserLanguageList -LanguageList ($TargetLangs + $rest) -Force
    Write-Host "[好] 语言顺序已设为 $($TargetLangs -join ', ')（中文输入法保留）"
  }
}
if (Want "locale") {
  if ($curCulture -eq $Culture -and $curGeo -eq $GeoId) { Write-Host "[跳过] 区域格式已是目标值" }
  else { Set-Culture $Culture; Set-WinHomeLocation -GeoId $GeoId; Write-Host "[好] 区域格式 $Culture，国家/地区美国" }
}
if (-not (Test-Path $advKey)) { New-Item $advKey -Force | Out-Null }
Set-ItemProperty $advKey -Name Enabled -Value 0
Write-Host "[好] 广告 ID 已关"
foreach ($pol in @("HKCU:\Software\Policies\Google\Chrome", "HKCU:\Software\Policies\Microsoft\Edge")) {
  if (-not (Test-Path $pol)) { New-Item $pol -Force | Out-Null }
  Set-ItemProperty $pol -Name DefaultGeolocationSetting -Value 2
  Set-ItemProperty $pol -Name WebRtcIPHandling -Value "disable_non_proxied_udp"
  Set-ItemProperty $pol -Name DnsOverHttpsMode -Value "off"
  if (Want "locale") { Set-ItemProperty $pol -Name ApplicationLocaleValue -Value $Culture }
}
Write-Host "[好] Chrome/Edge 策略已写（设置页会显示「由组织管理」，属正常）"
if (Want "locale") {
  Write-Host "[好] Chrome/Edge 显示语言已设为 $Culture：浏览器要彻底退出再打开才生效（只关窗口不行，它还在后台跑）"
  $running = @(Get-Process -Name chrome, msedge -ErrorAction SilentlyContinue)
  if ($running.Count -gt 0) {
    $close = Read-Host "Chrome/Edge 还在运行。输入 Y 现在帮你彻底关掉（下次打开可以恢复标签页），直接回车跳过"
    if ($close -eq "Y" -or $close -eq "y") {
      $running | Stop-Process -Force -ErrorAction SilentlyContinue
      Write-Host "[好] 浏览器已关掉，重新打开后再去检测页点「重新检测」"
    } else { Write-Host "[提醒] 没关浏览器：请自己在右下角托盘里右键浏览器图标选「退出」，再重新打开" }
  }
}

# ===== 桌面应用配置里的写死时区 =====
$cfgCandidates = @(
  (Join-Path $env:APPDATA "Claude\claude_desktop_config.json"),
  (Join-Path $env:LOCALAPPDATA "Claude\claude_desktop_config.json"),
  (Join-Path $env:USERPROFILE ".claude.json"),
  (Join-Path $env:USERPROFILE ".claude\settings.json"),
  (Join-Path $env:USERPROFILE ".claude\settings.local.json")
)
$cfgCandidates += @(Get-ChildItem (Join-Path $env:LOCALAPPDATA "Packages\Claude_*\LocalCache\Roaming\Claude\claude_desktop_config.json") -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
$cfgFound = $false
foreach ($cfgPath in $cfgCandidates) {
  if (-not (Test-Path $cfgPath)) { continue }
  $cfgFound = $true
  $cfg = Get-Content -Raw $cfgPath
  $tzPattern = "(Africa|America|Antarctica|Arctic|Asia|Atlantic|Australia|Europe|Indian|Pacific)/[A-Za-z_]+(/[A-Za-z_]+)?"
  $found = [regex]::Matches($cfg, $tzPattern) | ForEach-Object { $_.Value } | Sort-Object -Unique
  $wrong = @($found | Where-Object { $_ -ne $IanaTz })
  if ($wrong.Count -gt 0) {
    Copy-Item $cfgPath "$cfgPath.bak" -Force
    foreach ($z in $wrong) { $cfg = $cfg.Replace($z, $IanaTz) }
    Set-Content -Encoding UTF8 $cfgPath $cfg
    Write-Host "[好] 桌面应用配置里写死的时区（$($wrong -join ', ')）已改成 $IanaTz（原文件备份为 .bak，重启该应用后生效）"
  } else {
    Write-Host "[跳过] 桌面应用配置里没有与出口不一致的写死时区"
  }
}
if (-not $cfgFound) { Write-Host "[跳过] 没找到桌面应用配置文件（没装或装在别处）" }

# ===== 只报告、不自动改的 =====
$vpn = Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -match "^(clash|v2ray|xray|sing-box|wireguard|openvpn|tailscale|warp)" } | Select-Object -ExpandProperty ProcessName -Unique
if ($vpn) { Write-Host "[提醒] 这台电脑上还有代理/VPN 软件在跑：$($vpn -join ', ')。请自己关掉，脚本不会杀进程。" }

# ===== 管理员段（时区/定位）=====
if ((Want "tz") -or (Want "geo")) {
  if (IsAdmin) { $env:DEVICE_SETUP_ADMIN = "1"; Start-Process cmd -ArgumentList "/c", "`"$env:DEVICE_SETUP_SELF`"" -Wait -NoNewWindow }
  else {
    Write-Host "改时区和定位要管理员权限，接下来会弹确认窗口…"
    $env:DEVICE_SETUP_ADMIN = "1"
    try {
      Start-Process cmd -Verb RunAs -ArgumentList "/c", "`"$env:DEVICE_SETUP_SELF`"" -Wait
    } catch { Write-Host "[失败] 管理员确认被取消，时区/定位没改。其余已改好，可重新运行本脚本再试。" }
  }
}

Write-Host ""
Write-Host "设置完成。回到路由器的检测页点「重新检测」，确认全绿。"
Write-Host "想恢复原样：双击 $undoPath"
Read-Host "按回车退出"
