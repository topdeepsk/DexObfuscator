<#
.SYNOPSIS
    DexObfuscator Windows 外部 Android 工具辅助验证脚本（dexdump / d8 / apksigner / adb dex2oat）。
.DESCRIPTION
    自动探测本机 Android SDK 工具链并对目标 DEX 文件或目录执行外部校验；
    若环境缺少对应工具或未连接 Android 设备/模拟器，则输出清晰的简体中文环境提示与手动校验命令，
    绝不伪造 Android ART 真机校验结果。
#>
param(
    [Parameter(Mandatory = $true)]
    [string]$DexPath
)

$ErrorActionPreference = "Continue"

Write-Host "============================================================"
Write-Host " DexObfuscator 外部 Android 工具验证脚本"
Write-Host " 目标路径: $DexPath"
Write-Host "============================================================"

if (-not (Test-Path $DexPath)) {
    Write-Host "[错误] 目标路径不存在：$DexPath" -ForegroundColor Red
    exit 1
}

# 收集待校验的 .dex 文件列表
$dexFiles = @()
if (Test-Path $DexPath -PathType Container) {
    $dexFiles = Get-ChildItem -Path $DexPath -Filter "*.dex" | Select-Object -ExpandProperty FullName
} else {
    $dexFiles = @((Resolve-Path $DexPath).Path)
}

if ($dexFiles.Count -eq 0) {
    Write-Host "[错误] 未找到任何 .dex 文件：$DexPath" -ForegroundColor Red
    exit 1
}

# 探测本机 Android SDK 根目录
$sdkCandidates = @(
    $env:ANDROID_HOME,
    $env:ANDROID_SDK_ROOT,
    "D:\Android\Sdk",
    (Join-Path $env:LOCALAPPDATA "Android\Sdk")
) | Where-Object { $_ -and (Test-Path $_) }

$sdkRoot = $sdkCandidates | Select-Object -First 1

function Find-AndroidTool {
    param([string]$ToolName, [string[]]$SubDirs)
    $cmd = Get-Command $ToolName -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    if ($sdkRoot) {
        foreach ($sub in $SubDirs) {
            $dir = Join-Path $sdkRoot $sub
            if (Test-Path $dir) {
                $found = Get-ChildItem -Path $dir -Recurse -Filter $ToolName -ErrorAction SilentlyContinue |
                    Sort-Object FullName -Descending | Select-Object -First 1
                if ($found) { return $found.FullName }
            }
        }
    }
    return $null
}

$dexdump = Find-AndroidTool -ToolName "dexdump.exe" -SubDirs @("build-tools")
$d8 = Find-AndroidTool -ToolName "d8.bat" -SubDirs @("build-tools")
$apksigner = Find-AndroidTool -ToolName "apksigner.bat" -SubDirs @("build-tools")
$adb = Find-AndroidTool -ToolName "adb.exe" -SubDirs @("platform-tools")

Write-Host ""
Write-Host "【工具链探测结果】"
Write-Host ("  dexdump  : " + $(if ($dexdump) { $dexdump } else { "未安装" }))
Write-Host ("  d8       : " + $(if ($d8) { $d8 } else { "未安装" }))
Write-Host ("  apksigner: " + $(if ($apksigner) { $apksigner } else { "未安装" }))
Write-Host ("  adb      : " + $(if ($adb) { $adb } else { "未安装" }))

$overallFailed = $false

# 1. 使用 dexdump 验证 DEX 头部与字节码反汇编结构
Write-Host ""
Write-Host "【1/2 dexdump 结构与字节码校验】"
if ($dexdump) {
    foreach ($f in $dexFiles) {
        Write-Host "正在校验: $f"
        & $dexdump -f -h $f > $null 2>&1
        if ($LASTEXITCODE -eq 0) {
            Write-Host "  [通过] dexdump 解析成功：$f" -ForegroundColor Green
        } else {
            Write-Host "  [失败] dexdump 报告错误（退出码=$LASTEXITCODE）：$f" -ForegroundColor Red
            $overallFailed = $true
        }
    }
} else {
    Write-Host "  [跳过] 本机未检测到 dexdump.exe。请安装 Android SDK Build-Tools 后执行：" -ForegroundColor Yellow
    Write-Host "         dexdump -f -d `"$($dexFiles[0])`""
}

# 2. 探测在线 Android 设备/模拟器并提示或执行 adb + dex2oat 校验
Write-Host ""
Write-Host "【2/2 Android ART (dex2oat) 真机/模拟器校验】"
if ($adb) {
    $devices = & $adb devices 2>$null | Select-String -Pattern "\tdevice$"
    if ($devices) {
        Write-Host "  检测到已连接的 Android 设备，开始执行设备端 ART dex2oat 验证..."
        foreach ($f in $dexFiles) {
            $remoteDex = "/data/local/tmp/verify_$(Split-Path $f -Leaf)"
            $remoteOat = "/data/local/tmp/verify_$(Split-Path $f -Leaf).odex"
            & $adb push $f $remoteDex > $null 2>&1
            $oatOut = & $adb shell "dex2oat --dex-file=$remoteDex --oat-file=$remoteOat --compiler-filter=verify" 2>&1
            $code = $LASTEXITCODE
            & $adb shell "rm -f $remoteDex $remoteOat" > $null 2>&1
            if ($code -eq 0) {
                Write-Host "  [通过] ART dex2oat 验证通过：$f" -ForegroundColor Green
            } else {
                Write-Host "  [失败] ART dex2oat 验证失败：$f" -ForegroundColor Red
                Write-Host "  输出：$oatOut"
                $overallFailed = $true
            }
        }
    } else {
        Write-Host "  [未执行] 已检测到 adb，但当前无在线 Android 真机或模拟器。" -ForegroundColor Yellow
        Write-Host "  如需进行 ART 真机验证，请连接设备或启动模拟器后重新运行本脚本，或手动执行："
        Write-Host "    adb push `"$($dexFiles[0])`" /data/local/tmp/test.dex"
        Write-Host "    adb shell dex2oat --dex-file=/data/local/tmp/test.dex --oat-file=/data/local/tmp/test.odex --compiler-filter=verify"
    }
} else {
    Write-Host "  [未执行] 本机未检测到 adb.exe。请安装 Android Platform-Tools 并连接真机/模拟器后再执行 ART 校验。" -ForegroundColor Yellow
}

Write-Host ""
if ($overallFailed) {
    Write-Host "最终外部工具验证结论：存在失败项。" -ForegroundColor Red
    exit 1
} else {
    Write-Host "最终外部工具验证结论：已执行的外部检查全部通过。" -ForegroundColor Green
    exit 0
}
