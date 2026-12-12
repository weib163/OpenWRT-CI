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

# ===== 管理员段：时区、自动时区、定位、装机地区、浏览器策略（改完自动退出）=====
# 浏览器策略写 HKLM（机器策略）：HKCU:\Software\Policies 在很多机器上被 ACL 锁住，
# 普通用户建不了键，写了也白写；HKLM 要管理员，Chrome/Edge 照样读。
if ($env:DEVICE_SETUP_ADMIN -eq "1") {
  Write-Host "正在设置时区、定位、装机地区和浏览器策略（管理员权限）…"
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
    try {
      if (-not (Test-Path $k)) { New-Item $k -Force -ErrorAction Stop | Out-Null }
      Set-ItemProperty $k -Name Value -Value "Deny" -ErrorAction Stop
      Write-Host "  [好] 应用定位已关（不影响「查找我的设备」）"
    } catch { Write-Host "  [失败] 应用定位没关成：$_" }
  }
  if (Want "locale") {
    # 装机地区（设置里灰的「Device setup region」）：注册表 DeviceRegion 值，重启后显示
    $drKey = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Control Panel\DeviceRegion"
    $curDr = (Get-ItemProperty $drKey -Name DeviceRegion -ErrorAction SilentlyContinue).DeviceRegion
    if ($curDr -eq $GeoId) { Write-Host "  [跳过] 装机地区已是目标值" }
    else {
      try {
        if (-not (Test-Path $drKey)) { New-Item $drKey -Force -ErrorAction Stop | Out-Null }
        Set-ItemProperty $drKey -Name DeviceRegion -Value $GeoId -ErrorAction Stop
        Write-Host "  [好] 装机地区已改，重启后在「语言和区域」里显示为美国"
      } catch {
        # 该值常被系统保护、直接改不了：删掉旧值，重启后 Windows 按国家/地区（已设美国）重建
        try {
          Remove-ItemProperty $drKey -Name DeviceRegion -ErrorAction Stop
          Write-Host "  [好] 装机地区旧值已删，重启后 Windows 会按国家/地区（美国）重建"
        } catch { Write-Host "  [失败] 装机地区没改成：$_" }
      }
    }
  }
  # 浏览器策略：无条件写（preset 和 fix 都写，和以前覆盖范围一样），失败如实报
  $polOk = 0
  foreach ($pol in @("HKLM:\Software\Policies\Google\Chrome", "HKLM:\Software\Policies\Microsoft\Edge")) {
    try {
      if (-not (Test-Path $pol)) { New-Item $pol -Force -ErrorAction Stop | Out-Null }
      Set-ItemProperty $pol -Name DefaultGeolocationSetting -Value 2 -ErrorAction Stop
      Set-ItemProperty $pol -Name WebRtcIPHandling -Value "disable_non_proxied_udp" -ErrorAction Stop
      Set-ItemProperty $pol -Name DnsOverHttpsMode -Value "off" -ErrorAction Stop
      if (Want "locale") { Set-ItemProperty $pol -Name ApplicationLocaleValue -Value $Culture -ErrorAction Stop }
      $polOk++
    } catch { Write-Host "  [失败] 浏览器策略没写成（$pol）：$_" }
  }
  if ($polOk -eq 2) {
    Write-Host "  [好] Chrome/Edge 策略已写（设置页会显示「由组织管理」，属正常）"
    if (Want "locale") { Write-Host "  [好] Chrome/Edge 显示语言已设为 $Culture：浏览器要彻底退出再打开才生效（只关窗口不行，它还在后台跑）" }
  } elseif ($polOk -eq 1) {
    Write-Host "  [失败] Chrome/Edge 策略只写成了一个，另一个见上面的失败原因"
  } else {
    Write-Host "  [失败] Chrome/Edge 策略一个都没写成，定位/WebRTC/安全 DNS 策略不生效"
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
$curDeviceRegion = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Control Panel\DeviceRegion" -Name DeviceRegion -ErrorAction SilentlyContinue).DeviceRegion
$curDeviceRegionName = switch ($curDeviceRegion) { 244 { "美国" } 45 { "中国" } $null { "未生成" } default { "代码 $curDeviceRegion" } }
$advKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo"
$curAdv = (Get-ItemProperty $advKey -ErrorAction SilentlyContinue).Enabled

$plan = @()
if (Want "tz")     { $plan += "时区：$curTz → $WinTz（$City）；关自动时区，自动校时保持开" }
if (Want "lang")   { $plan += "语言顺序：$($curLangs -join ', ') → $($TargetLangs -join ', ')（保留中文输入法）" }
if (Want "locale") { $plan += "区域格式：$curCulture → $Culture；国家/地区 GeoId：$curGeo → $GeoId（美国）；装机地区：$curDeviceRegionName → 美国（重启后显示）；Chrome/Edge 显示语言改成 $Culture（网页读到的区域格式跟的是它）" }
if (Want "geo")    { $plan += "定位：关应用定位；浏览器定位默认拒绝" }
$plan += "浏览器策略：定位拒绝 / WebRTC 只走代理 UDP / 安全 DNS 关（Chrome 和 Edge，管理员权限写机器策略）"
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
  tz = $curTz; langs = $curLangs; culture = $curCulture; geoId = $curGeo; deviceRegion = $curDeviceRegion; advertising = $curAdv
  time = (Get-Date).ToString("s")
}
$backupPath = Join-Path $env:USERPROFILE "device-setup-backup.json"
$undoPath = Join-Path $env:USERPROFILE "device-setup-undo.cmd"
# 撤销的管理员部分（恢复时区/装机地区、删 HKLM 浏览器策略）单独编码，
# 免得嵌套引号把命令拼坏；备份路径直接写死进去，提权后不靠环境变量。
$undoAdmin = '$b=Get-Content -Raw ''__BACKUP_PATH__'' | ConvertFrom-Json; Set-TimeZone -Id $b.tz; Remove-Item ''HKLM:\Software\Policies\Google\Chrome'' -Recurse -Force -ErrorAction SilentlyContinue; Remove-Item ''HKLM:\Software\Policies\Microsoft\Edge'' -Recurse -Force -ErrorAction SilentlyContinue; if ($b.PSObject.Properties.Name -contains ''deviceRegion'') { if ($null -eq $b.deviceRegion) { Remove-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Control Panel\DeviceRegion'' -Name DeviceRegion -ErrorAction SilentlyContinue } else { Set-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Control Panel\DeviceRegion'' -Name DeviceRegion -Value $b.deviceRegion -ErrorAction SilentlyContinue } }'
$undoAdminEnc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($undoAdmin.Replace('__BACKUP_PATH__', $backupPath.Replace("'", "''"))))
$undoLines = @(
  '@echo off',
  'rem Undo device setup: restore timezone, language, region; remove browser policies.',
  'set "DEVICE_SETUP_BACKUP=__BACKUP_PATH__"',
  'powershell -NoProfile -ExecutionPolicy Bypass -Command "$b=Get-Content -Raw $env:DEVICE_SETUP_BACKUP | ConvertFrom-Json; Set-WinUserLanguageList -LanguageList $b.langs -Force; Set-Culture $b.culture; Set-WinHomeLocation -GeoId $b.geoId; Remove-Item ''HKCU:\Software\Policies\Google\Chrome'' -Recurse -Force -ErrorAction SilentlyContinue; Remove-Item ''HKCU:\Software\Policies\Microsoft\Edge'' -Recurse -Force -ErrorAction SilentlyContinue; foreach ($base in @((Join-Path $env:LOCALAPPDATA ''Google\Chrome\User Data''),(Join-Path $env:LOCALAPPDATA ''Microsoft\Edge\User Data''))) { Get-ChildItem (Join-Path $base ''*\Preferences.bak-device-setup'') -ErrorAction SilentlyContinue | ForEach-Object { Move-Item $_.FullName ($_.FullName -replace ''\.bak-device-setup$'','''') -Force } }; Start-Process powershell -Verb RunAs -ArgumentList ''-NoProfile'',''-EncodedCommand'',''__UNDO_ADMIN_ENC__''"',
  'echo Restored language and region, browser policies removed. Timezone and device region restore in the admin window.',
  'pause'
)
$undo = ($undoLines -join "`r`n").Replace('__BACKUP_PATH__', $backupPath).Replace('__UNDO_ADMIN_ENC__', $undoAdminEnc)
Set-Content -Encoding UTF8 $undoPath $undo
if (Test-Path $backupPath) {
  # 已经跑过一次：保留第一次的备份，不然会把「已改过的值」当成原值；撤销脚本上面已刷新
  Write-Host "[跳过] 已有备份（$backupPath），保留最早的原设置，不覆盖；撤销脚本已更新到 $undoPath"
} else {
  $backup | ConvertTo-Json | Set-Content -Encoding UTF8 $backupPath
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
# 浏览器策略在下面的管理员段写 HKLM，这里不写 HKCU（很多机器上被 ACL 锁住，写不进去）
if (Want "locale") {
  Write-Host "[提醒] Chrome/Edge 显示语言策略在管理员段写入；写成功后浏览器要彻底退出再打开才生效（只关窗口不行，它还在后台跑）"
  $running = @(Get-Process -Name chrome, msedge -ErrorAction SilentlyContinue)
  if ($running.Count -gt 0) {
    $close = Read-Host "Chrome/Edge 还在运行。输入 Y 现在帮你彻底关掉（下次打开可以恢复标签页），直接回车跳过"
    if ($close -eq "Y" -or $close -eq "y") {
      $running | Stop-Process -Force -ErrorAction SilentlyContinue
      Write-Host "[好] 浏览器已关掉，重新打开后再去检测页点「重新检测」"
    } else { Write-Host "[提醒] 没关浏览器：请自己在右下角托盘里右键浏览器图标选「退出」，再重新打开" }
  }
}

# ===== Chrome/Edge 网页语言（Accept-Language）=====
# 显示语言策略（ApplicationLocaleValue）不管网页语言，Accept-Language 要单独设：
# 浏览器关闭时改 Preferences 的 intl.accept_languages 并回读验证；运行中改会被覆盖。
foreach ($browser in @(@{Name="Chrome"; Proc="chrome"; Base=(Join-Path $env:LOCALAPPDATA "Google\Chrome\User Data")},
                       @{Name="Edge";   Proc="msedge"; Base=(Join-Path $env:LOCALAPPDATA "Microsoft\Edge\User Data")})) {
  if (Get-Process -Name $browser.Proc -ErrorAction SilentlyContinue) {
    Write-Host "[要手动] $($browser.Name) 还在运行，网页语言没自动设：请完全退出 $($browser.Name) 后重跑脚本，或手动在设置里把 English 置顶"
    continue
  }
  $prefs = @()
  $def = Join-Path $browser.Base "Default\Preferences"
  if (Test-Path $def) { $prefs += $def }
  $prefs += @(Get-ChildItem (Join-Path $browser.Base "Profile*\Preferences") -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
  if ($prefs.Count -eq 0) { Write-Host "[跳过] 没找到 $($browser.Name) 配置文件"; continue }
  $okCount = 0
  foreach ($pref in $prefs) {
    try {
      if (-not (Test-Path "$pref.bak-device-setup")) { Copy-Item $pref "$pref.bak-device-setup" -Force }
      $json = Get-Content -Raw $pref | ConvertFrom-Json
      if (-not $json.PSObject.Properties.Name.Contains("intl")) { $json | Add-Member -NotePropertyName intl -NotePropertyValue (New-Object PSObject) }
      if ($json.intl.PSObject.Properties.Name.Contains("accept_languages")) { $json.intl.accept_languages = "en-US,en,zh-CN,zh" }
      else { $json.intl | Add-Member -NotePropertyName accept_languages -NotePropertyValue "en-US,en,zh-CN,zh" }
      $json | ConvertTo-Json -Depth 100 -Compress | Set-Content -Encoding UTF8 $pref
      $check = Get-Content -Raw $pref | ConvertFrom-Json
      if ($check.intl.accept_languages -eq "en-US,en,zh-CN,zh") { $okCount++ }
      else { Write-Host "[失败] $($browser.Name) 网页语言回读不一致：$pref" }
    } catch { Write-Host "[失败] $($browser.Name) 网页语言没写成（$pref）：$_" }
  }
  if ($okCount -eq $prefs.Count) { Write-Host "[好] $($browser.Name) 网页语言已设为 English 第一（回读验证通过，原 Preferences 已备份 .bak-device-setup）" }
  else { Write-Host "[失败] $($browser.Name) 网页语言只写成 $okCount/$($prefs.Count) 个配置文件" }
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

# ===== 管理员段（时区/定位/装机地区/浏览器策略）=====
# 浏览器策略每次都写、且要管理员，所以不管 fix 只勾了哪项，都要走管理员段
if (IsAdmin) { $env:DEVICE_SETUP_ADMIN = "1"; Start-Process cmd -ArgumentList "/c", "`"$env:DEVICE_SETUP_SELF`"" -Wait -NoNewWindow }
else {
  Write-Host "改时区、定位、装机地区和浏览器策略要管理员权限，接下来会弹确认窗口…"
  $env:DEVICE_SETUP_ADMIN = "1"
  try {
    Start-Process cmd -Verb RunAs -ArgumentList "/c", "`"$env:DEVICE_SETUP_SELF`"" -Wait
  } catch { Write-Host "[失败] 管理员确认被取消，时区/定位/装机地区/浏览器策略没改。其余已改好，可重新运行本脚本再试。" }
}

Write-Host ""
Write-Host "设置完成。回到路由器的检测页点「重新检测」，确认全绿。"
if (Want "locale") { Write-Host "装机地区要重启一次后，设置里才会显示为美国。" }
Write-Host "想恢复原样：双击 $undoPath"
Read-Host "按回车退出"
