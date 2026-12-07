# Opens Revenant on the USB-connected phone, visits every tab and saves a
# screenshot of each into ..\shots, so the screens can be reviewed.
$ErrorActionPreference = "Continue"
$adb = (Get-Command adb -ErrorAction SilentlyContinue).Source
if (-not $adb) { $adb = "$env:LOCALAPPDATA\Android\Sdk\platform-tools\adb.exe" }
if (-not (Test-Path $adb)) { Write-Host "adb not found. Is Android Studio's SDK installed?"; exit 1 }
$out = Join-Path (Split-Path $PSScriptRoot) "shots"
New-Item -ItemType Directory -Force $out | Out-Null
Remove-Item "$out\*" -Force -ErrorAction SilentlyContinue

function Shot($name) {
    & $adb shell screencap -p /sdcard/rv_shot.png | Out-Null
    & $adb pull /sdcard/rv_shot.png "$out\$name.png" | Out-Null
    Write-Host "  saved $name.png"
}
function Dump() {
    & $adb shell uiautomator dump /sdcard/rv_ui.xml 2>&1 | Out-Null
    & $adb pull /sdcard/rv_ui.xml "$out\ui.xml" 2>&1 | Out-Null
    if (-not (Test-Path "$out\ui.xml")) { return $null }
    try { [xml](Get-Content "$out\ui.xml" -Raw -Encoding UTF8) } catch { $null } finally { Remove-Item "$out\ui.xml" -ErrorAction SilentlyContinue }
}
function Center($node) {
    if ($node.bounds -match '\[(\d+),(\d+)\]\[(\d+),(\d+)\]') {
        return @([int](([int]$matches[1] + [int]$matches[3]) / 2), [int](([int]$matches[2] + [int]$matches[4]) / 2))
    }
}
function Tap($xy) { & $adb shell input tap $xy[0] $xy[1] | Out-Null }

Write-Host "Opening Revenant on the phone"
& $adb shell input keyevent KEYCODE_WAKEUP | Out-Null
& $adb shell am force-stop site.vishwaksai.revenant | Out-Null
& $adb shell monkey -p site.vishwaksai.revenant -c android.intent.category.LAUNCHER 1 2>&1 | Out-Null
Start-Sleep 6
Shot "1-pulse-top"
& $adb shell input swipe 540 1800 540 600 400 | Out-Null; Start-Sleep 1; Shot "2-pulse-middle"
& $adb shell input swipe 540 1800 540 600 400 | Out-Null; Start-Sleep 1; Shot "3-pulse-bottom"

# The pulse trace never stops moving, which can stop uiautomator reading the
# screen. Find the tab bar from another tab if needed.
$tabs = @{}
$size = (& $adb shell wm size) -replace '.*?(\d+)x(\d+).*', '$1 $2'
$w, $h = $size.Split(' ') | ForEach-Object { [int]$_ }
for ($try = 0; $try -lt 2 -and $tabs.Count -lt 6; $try++) {
    $ui = Dump
    if ($ui) {
        foreach ($t in "Pulse", "Shell", "Files", "Screen", "Record", "Link") {
            $n = $ui.SelectNodes("//node[@text='$t']") | Select-Object -Last 1
            if ($n) { $tabs[$t] = Center $n }
        }
    }
    if ($tabs.Count -lt 6) {
        Write-Host "  reading the screen failed, guessing the Shell tab position"
        Tap @([int]($w * 1.5 / 6), [int]($h * 0.955)); Start-Sleep 2
    }
}
if ($tabs.Count -lt 6) { Write-Host "Could not find the tab bar. Take the screenshots by hand instead."; exit 1 }

$order = "Shell", "Files", "Screen", "Record", "Link"
$i = 4
foreach ($t in $order) {
    Tap $tabs[$t]
    Start-Sleep ($(if ($t -eq "Screen") { 10 } elseif ($t -eq "Files" -or $t -eq "Record") { 6 } else { 3 }))
    Shot "$i-$($t.ToLower())"; $i++
    if ($t -eq "Shell") {
        $ui = Dump
        $field = if ($ui) { $ui.SelectNodes("//node[@class='android.widget.EditText']") | Select-Object -Last 1 }
        if ($field) { Tap (Center $field); Start-Sleep 2; Shot "$i-shell-keyboard"; $i++; & $adb shell input keyevent 4 | Out-Null; Start-Sleep 1 }
    }
    if ($t -eq "Screen") {
        & $adb shell input swipe 540 1800 540 600 400 | Out-Null; Start-Sleep 1; Shot "$i-screen-lower"; $i++
    }
}
Tap $tabs["Pulse"]
& $adb shell rm /sdcard/rv_shot.png /sdcard/rv_ui.xml 2>&1 | Out-Null
Write-Host "Done. Screenshots are in $out"
