[CmdletBinding(DefaultParameterSetName = 'Check')]
param(
    [Parameter(Mandatory = $true, ParameterSetName = 'Register')]
    [switch]$Register,
    [Parameter(Mandatory = $true, ParameterSetName = 'Apply')]
    [switch]$Apply,
    [ValidatePattern('^\d+\.\d+\.\d+$')]
    [string]$CurrentVersion,
    [string]$MasterPath = (Join-Path $PSScriptRoot 'eazyconnect-server.exe')
)

$ErrorActionPreference = 'Stop'
$MasterPath = [IO.Path]::GetFullPath($MasterPath)
$assetName = 'eazyconnect-server.exe'
$packageRoot = Join-Path $env:LOCALAPPDATA 'EazyConnect\updates'
$api = 'https://api.github.com/repos/hami9/eazyconnect/releases/latest'

if ($Register) {
    $flags = "-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File `"$PSCommandPath`" -MasterPath `"$MasterPath`""
    if ($CurrentVersion) { $flags += " -CurrentVersion $CurrentVersion" }
    $powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $action = New-ScheduledTaskAction -Execute $powershell -Argument $flags
    # Run under the same account as the master, without elevation.
    $account = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    $principal = New-ScheduledTaskPrincipal -UserId $account -LogonType Interactive -RunLevel Limited
    $trigger = New-ScheduledTaskTrigger -Daily -At '03:00'
    $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -MultipleInstances IgnoreNew
    Register-ScheduledTask -TaskName 'EazyConnect Master Updates' -Action $action -Principal $principal `
        -Trigger $trigger -Settings $settings -Force | Out-Null
    Write-Output "Daily update staging enabled for $account."
    return
}

if ($env:PROCESSOR_ARCHITECTURE -ne 'AMD64' -and $env:PROCESSOR_ARCHITEW6432 -ne 'AMD64') {
    throw 'The master updater currently supports Windows x86-64.'
}

if (Test-Path -LiteralPath $MasterPath -PathType Leaf) {
    $versionLine = try { & $MasterPath --version 2>$null } catch {
        if (!$CurrentVersion) { throw }
    }
    if ("$versionLine" -cmatch '^eazyconnect-server (\d+\.\d+\.\d+)$') {
        $CurrentVersion = $Matches[1]
    }
}
if (!$CurrentVersion) {
    throw 'Provide -CurrentVersion for an installation without --version support.'
}

$curl = Join-Path $env:SystemRoot 'System32\curl.exe'
$metadata = & $curl -q --fail --silent --show-error --proto '=https' --max-time 30 --max-filesize 1048576 `
    --header 'Accept: application/vnd.github+json' -- $api
if ($LASTEXITCODE -ne 0) { throw 'Unable to check for master releases.' }
$release = $metadata | Out-String | ConvertFrom-Json
if ($release.draft -or $release.prerelease -or $release.tag_name -cnotmatch '^v(\d+\.\d+\.\d+)$') {
    throw 'The release feed did not return a stable EazyConnect version.'
}
$releaseVersion = $Matches[1]
if ([version]$releaseVersion -le [version]$CurrentVersion) {
    Write-Output "EazyConnect master $CurrentVersion is up to date."
    return
}

$assets = @($release.assets | Where-Object { $_.name -ceq $assetName -and $_.state -ceq 'uploaded' })
$expectedUrl = "https://github.com/hami9/eazyconnect/releases/download/$($release.tag_name)/$assetName"
if ($assets.Count -ne 1 -or $assets[0].browser_download_url -cne $expectedUrl -or
    $assets[0].digest -cnotmatch '^sha256:([a-fA-F0-9]{64})$' -or
    $assets[0].size -le 0 -or $assets[0].size -gt 104857600) {
    throw 'The official release is missing a valid Windows master binary and SHA-256 digest.'
}
$digest = $Matches[1]
$stageDir = Join-Path $packageRoot $release.tag_name
$null = [IO.Directory]::CreateDirectory($stageDir)
$destination = Join-Path $stageDir $assetName
if (!(Test-Path -LiteralPath $destination -PathType Leaf) -or
    (Get-FileHash -LiteralPath $destination -Algorithm SHA256).Hash -ne $digest) {
    $temp = Join-Path $stageDir ([Guid]::NewGuid().ToString('N') + '.download')
    try {
        & $curl -q --fail --silent --show-error --location --max-redirs 5 --proto '=https' --proto-redir '=https' `
            --max-time 180 --max-filesize $assets[0].size --output $temp -- $expectedUrl
        if ($LASTEXITCODE -ne 0) { throw 'Unable to download the master update.' }
        if ((Get-Item -LiteralPath $temp).Length -ne $assets[0].size -or
            (Get-FileHash -LiteralPath $temp -Algorithm SHA256).Hash -ne $digest) {
            throw 'Master update failed size or SHA-256 verification.'
        }
        if ([IO.File]::Exists($destination)) {
            [IO.File]::Replace($temp, $destination, [NullString]::Value)
        } else {
            [IO.File]::Move($temp, $destination)
        }
    } finally {
        if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) }
    }
}
if (!$Apply) {
    Write-Output "Verified master update is staged at $destination"
    return
}

if ([IO.Path]::GetFileName($MasterPath) -ine $assetName -or ![IO.File]::Exists($MasterPath)) {
    throw 'Installation requires the path to the existing eazyconnect-server.exe.'
}
if (Get-Process -Name 'eazyconnect-server' -ErrorAction SilentlyContinue |
    Where-Object { !$_.Path -or $_.Path -ieq $MasterPath }) {
    throw 'Stop the master and any task that restarts it before applying the update.'
}
$replacement = "$MasterPath.$([Guid]::NewGuid().ToString('N')).update"
$backup = "$MasterPath.$CurrentVersion.backup"
try {
    [IO.File]::Copy($destination, $replacement)
    if ((Get-FileHash -LiteralPath $replacement -Algorithm SHA256).Hash -ne $digest) {
        throw 'The staged master update failed SHA-256 verification.'
    }
    if ([IO.File]::Exists($backup)) { throw "A rollback backup already exists at $backup." }
    [IO.File]::Replace($replacement, $MasterPath, $backup)
    Write-Output "Installed master $releaseVersion. Previous executable saved at $backup."
} finally {
    if ([IO.File]::Exists($replacement)) { [IO.File]::Delete($replacement) }
}
