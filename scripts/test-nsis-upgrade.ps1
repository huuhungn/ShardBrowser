[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
$configPath = Join-Path $repoRoot "src-tauri\tauri.conf.json"
$config = Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json
$configuredHook = $config.bundle.windows.nsis.installerHooks
if ([string]::IsNullOrWhiteSpace($configuredHook)) {
    throw "tauri.conf.json does not configure bundle.windows.nsis.installerHooks."
}

# Same compiler search as the bundler: NSIS_PATH, then PATH, then its own download.
$makeNsis = if ($env:NSIS_PATH) {
    Join-Path $env:NSIS_PATH "makensis.exe"
}
elseif ($onPath = Get-Command makensis.exe -ErrorAction SilentlyContinue) {
    $onPath.Source
}
else {
    Join-Path $env:LOCALAPPDATA "tauri\NSIS-3.13\makensis.exe"
}

# The bundler leaves the script it compiled, its plugin folders and its macros under target.
$generated = Get-Item -Path @(
    (Join-Path $repoRoot "src-tauri\target\release\nsis\*\installer.nsi"),
    (Join-Path $repoRoot "src-tauri\target\*\release\nsis\*\installer.nsi")
) -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
if (-not $generated) {
    throw "Run 'tauri build' first: there is no generated installer.nsi under src-tauri\target."
}
$pluginDirs = @(Select-String -LiteralPath $generated.FullName -Pattern '^\s*!addplugindir "([^"$]+)"' |
    ForEach-Object { $_.Matches[0].Groups[1].Value })
if ($pluginDirs.Count -eq 0) {
    throw "No plugin folder in $($generated.FullName)."
}
$consoleMacros = Join-Path $generated.DirectoryName "console.nsh"
$processMacros = Join-Path $generated.DirectoryName "process.nsh"
$hookPath = [IO.Path]::GetFullPath((Join-Path (Split-Path -Parent $configPath) $configuredHook))

foreach ($required in @($makeNsis, $consoleMacros, $processMacros, $hookPath) + $pluginDirs) {
    if (-not (Test-Path -LiteralPath $required)) {
        throw "Required NSIS test input is missing: $required"
    }
}
Write-Output "NSIS compiler: $makeNsis"
Write-Output "Bundler output: $($generated.DirectoryName)"

$fixtureRoot = Join-Path $env:TEMP ("shardx-nsis-upgrade-" + [guid]::NewGuid().ToString("N"))
$installDir = Join-Path $fixtureRoot "installed"
$scriptPath = Join-Path $fixtureRoot "fixture.nsi"
$installerPath = Join-Path $fixtureRoot "fixture-setup.exe"
$mismatchScriptPath = Join-Path $fixtureRoot "fixture-mismatch.nsi"
$mismatchInstallerPath = Join-Path $fixtureRoot "fixture-mismatch-setup.exe"
$installedExe = Join-Path $installDir "shardx-nsis-fixture.exe"
$payloadSource = Join-Path $env:WINDIR "System32\where.exe"
$payloadExe = Join-Path $fixtureRoot "payload.exe"
$oldExe = $env:ComSpec
$otherExe = Join-Path $fixtureRoot "other\shardx-nsis-fixture.exe"
$idle = @("/d", "/c", "ping 127.0.0.1 -n 120 >nul")
$everyone = "*S-1-1-0"
$fixtureProcess = $null
$otherProcess = $null

try {
    New-Item -ItemType Directory -Path $installDir -Force | Out-Null
    Copy-Item -LiteralPath $oldExe -Destination $installedExe -Force
    Copy-Item -LiteralPath $payloadSource -Destination $payloadExe -Force

    $payloadVersion = [Diagnostics.FileVersionInfo]::GetVersionInfo($payloadExe)
    $expectedVersion = "{0}.{1}.{2}.{3}" -f $payloadVersion.FileMajorPart,
        $payloadVersion.FileMinorPart,
        $payloadVersion.FileBuildPart,
        $payloadVersion.FilePrivatePart

    $escaped = {
        param([string]$Value)
        return $Value.Replace("$", "$$").Replace('"', '$\"')
    }

    $addPluginDirs = ($pluginDirs | ForEach-Object { "!addplugindir `"$(& $escaped $_)`"" }) -join "`n"

    $nsi = @"
Unicode true
SilentInstall silent
RequestExecutionLevel user

!include "LogicLib.nsh"
!include "FileFunc.nsh"
!include "Win\RestartManager.nsh"

!define INSTALLMODE "currentUser"
!define MAINBINARYNAME "shardx-nsis-fixture"
!define PRODUCTNAME "ShardX NSIS Upgrade Fixture"
!define VERSIONWITHBUILD "$expectedVersion"
!define SHARDX_REPLACE_RETRY_LIMIT 20
!define SHARDX_REPLACE_RETRY_DELAY_MS 50

$addPluginDirs
LoadLanguageFile "`${NSISDIR}\Contrib\Language files\English.nlf"

; The bundler's own running-app check, as installer.nsi includes it.
Var PassiveMode
!include "$(& $escaped $consoleMacros)"
!include "$(& $escaped $processMacros)"
LangString appRunning 1033 "{{product_name}} is running."
LangString appRunningOkKill 1033 "{{product_name}} is running. Close it?"
LangString failedToKillApp 1033 "Could not close {{product_name}}."
LangString noPermissionToCloseApp 1033 "No permission to close {{product_name}}."

!include "$(& $escaped $hookPath)"

OutFile "$(& $escaped $installerPath)"
InstallDir "$(& $escaped $installDir)"

Section
  StrCpy `$PassiveMode 0
  SetOutPath `$INSTDIR
  !insertmacro NSIS_HOOK_PREINSTALL
  !insertmacro CheckIfAppIsRunning "`$INSTDIR\`$`{MAINBINARYNAME}.exe" "`$`{PRODUCTNAME}"
  File "/oname=`$`{MAINBINARYNAME}.exe" "$(& $escaped $payloadExe)"
  !insertmacro NSIS_HOOK_POSTINSTALL
SectionEnd
"@
    Set-Content -LiteralPath $scriptPath -Value $nsi -Encoding utf8

    & $makeNsis "/INPUTCHARSET" "UTF8" "/WX" "/V2" "/XSetCompressor /FINAL lzma" $scriptPath
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $installerPath)) {
        throw "makensis failed to build the upgrade fixture."
    }

    # A launcher of the same name running from another folder must not block the upgrade.
    New-Item -ItemType Directory -Path (Split-Path -Parent $otherExe) -Force | Out-Null
    Copy-Item -LiteralPath $oldExe -Destination $otherExe -Force
    $otherProcess = Start-Process -FilePath $otherExe -ArgumentList $idle -WindowStyle Hidden -PassThru
    $fixtureProcess = Start-Process -FilePath $installedExe -ArgumentList $idle -WindowStyle Hidden -PassThru
    Start-Sleep -Milliseconds 250
    if ($fixtureProcess.HasExited) {
        throw "The locked executable fixture exited before the installer test."
    }

    $install = Start-Process -FilePath $installerPath -ArgumentList "/S" -WindowStyle Hidden -Wait -PassThru
    if ($install.ExitCode -ne 0) {
        throw "The replacement fixture failed with exit code $($install.ExitCode)."
    }

    $fixtureProcess.Refresh()
    if (-not $fixtureProcess.HasExited) {
        throw "The installer did not stop the old executable."
    }
    $otherProcess.Refresh()
    if ($otherProcess.HasExited) {
        throw "The installer stopped a same-named executable in another folder."
    }

    $expectedHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $payloadExe).Hash
    $installedHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $installedExe).Hash
    if ($installedHash -ne $expectedHash) {
        throw "The installer did not replace the old executable with its payload."
    }

    $installedVersionInfo = [Diagnostics.FileVersionInfo]::GetVersionInfo($installedExe)
    $installedVersion = "{0}.{1}.{2}.{3}" -f $installedVersionInfo.FileMajorPart,
        $installedVersionInfo.FileMinorPart,
        $installedVersionInfo.FileBuildPart,
        $installedVersionInfo.FilePrivatePart
    if ($installedVersion -ne $expectedVersion) {
        throw "Installed fixture version $installedVersion does not match $expectedVersion."
    }

    $mismatchNsi = $nsi.Replace(
        "!define VERSIONWITHBUILD `"$expectedVersion`"",
        "!define VERSIONWITHBUILD `"99.99.99.99`""
    ).Replace(
        "OutFile `"$(& $escaped $installerPath)`"",
        "OutFile `"$(& $escaped $mismatchInstallerPath)`""
    )
    Set-Content -LiteralPath $mismatchScriptPath -Value $mismatchNsi -Encoding utf8
    & $makeNsis "/INPUTCHARSET" "UTF8" "/WX" "/V2" "/XSetCompressor /FINAL lzma" $mismatchScriptPath
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $mismatchInstallerPath)) {
        throw "makensis failed to build the version-mismatch fixture."
    }
    $mismatchInstall = Start-Process -FilePath $mismatchInstallerPath -ArgumentList "/S" -WindowStyle Hidden -Wait -PassThru
    if ($mismatchInstall.ExitCode -eq 0) {
        throw "The installer reported success after installing an unexpected executable version."
    }

    Copy-Item -LiteralPath $oldExe -Destination $installedExe -Force
    $oldHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $installedExe).Hash
    # No process holds the file, so only the hook's delete loop can notice it cannot be replaced.
    icacls $installedExe /deny "$($everyone):(DE)" | Out-Null
    icacls $installDir /deny "$($everyone):(DC)" | Out-Null
    $blockedInstall = Start-Process -FilePath $installerPath -ArgumentList "/S" -WindowStyle Hidden -Wait -PassThru
    if ($blockedInstall.ExitCode -eq 0) {
        throw "The installer reported success while the target executable could not be deleted."
    }

    $blockedHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $installedExe).Hash
    if ($blockedHash -ne $oldHash) {
        throw "The fail-closed fixture unexpectedly changed the protected executable."
    }

    Write-Output "[OK] NSIS upgrade replaces the target payload and fails closed on a delete failure or version mismatch."
}
finally {
    foreach ($process in @($fixtureProcess, $otherProcess)) {
        if ($process -and -not $process.HasExited) {
            taskkill /T /F /PID $process.Id | Out-Null
        }
    }
    if (Test-Path -LiteralPath $installedExe) {
        icacls $installedExe /remove:d $everyone | Out-Null
        icacls $installDir /remove:d $everyone | Out-Null
    }
    if (Test-Path -LiteralPath $fixtureRoot) {
        $resolvedFixture = [IO.Path]::GetFullPath($fixtureRoot)
        $resolvedTemp = [IO.Path]::GetFullPath($env:TEMP).TrimEnd("\") + "\"
        if (-not $resolvedFixture.StartsWith($resolvedTemp, [StringComparison]::OrdinalIgnoreCase)) {
            throw "Refusing to remove fixture outside the temp directory: $resolvedFixture"
        }
        Remove-Item -LiteralPath $resolvedFixture -Recurse -Force
    }
}
