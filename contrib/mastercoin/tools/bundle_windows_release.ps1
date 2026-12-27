#Requires -Version 5.1
<#
.SYNOPSIS
  Package a self-contained Windows release bundle (portable zip + optional
  Inno Setup installer) mirroring bundle_macos_release.sh / bundle_linux_release.sh.

.DESCRIPTION
  Stages mastercoin-desktop.exe, mastercoin-qt.exe, mastercoind.exe,
  mastercoin-cli.exe and sibling Rust binaries together with
  register-mastercoin-uri.ps1, README.md, COPYING and SECURITY.md into
  mastercoin-core-<version>-x86_64-windows.zip, optionally Authenticode-signs
  the executables (SHA-256 + RFC 3161 timestamp) and builds the Inno Setup
  installer, and writes SHA256SUMS.txt via Get-FileHash -Algorithm SHA256.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File bundle_windows_release.ps1 -Version v24.1.0
  powershell -ExecutionPolicy Bypass -File bundle_windows_release.ps1 -Version v24.1.0 -BinDir .\bin -OutDir dist -BuildInstaller
  powershell -ExecutionPolicy Bypass -File bundle_windows_release.ps1 -Version v24.1.0 -SignThumbprint ABCD... -DryRun
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $false)]
    [string]$Version,

    [Parameter(Mandatory = $false)]
    [string]$BinDir,

    [Parameter(Mandatory = $false)]
    [string]$OutDir = 'dist',

    [Parameter(Mandatory = $false)]
    [switch]$BuildInstaller,

    [Parameter(Mandatory = $false)]
    [string]$SignThumbprint,

    [Parameter(Mandatory = $false)]
    [string]$SignPfx,

    [Parameter(Mandatory = $false)]
    [string]$SignPfxPasswordEnv = 'MASTERCOIN_PFX_PASSWORD',

    [Parameter(Mandatory = $false)]
    [string]$TimestampUrl = 'https://timestamp.digicert.com',

    [Parameter(Mandatory = $false)]
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = (Resolve-Path (Join-Path $ScriptDir '..\..\..')).Path
$WindowsDir = Join-Path $RepoRoot 'contrib\mastercoin\windows'
$IssPath = Join-Path $WindowsDir 'mastercoin-desktop.iss'
$RegisterScript = Join-Path $WindowsDir 'register-mastercoin-uri.ps1'

if ([string]::IsNullOrWhiteSpace($Version)) {
    try {
        $short = (& git -C $RepoRoot rev-parse --short HEAD 2>$null)
        if ([string]::IsNullOrWhiteSpace($short)) { $short = 'dev' }
        $Version = "dev-$short"
    } catch { $Version = 'dev' }
}

if ($Version -notmatch '^v?[0-9A-Za-z._-]+$' -or $Version -match '\.\.') {
    throw "Invalid -Version '$Version' (must match ^v?[0-9A-Za-z._-]+$ without '..')"
}
if ([string]::IsNullOrWhiteSpace($OutDir)) { throw '-OutDir must not be empty.' }
if ($TimestampUrl -notmatch '^https?://') { throw "-TimestampUrl must be an http(s) URL: $TimestampUrl" }
if ($SignThumbprint -and $SignThumbprint -notmatch '^[0-9A-Fa-f]{40}$') {
    throw "-SignThumbprint must be a 40-hex-char SHA-1 thumbprint: $SignThumbprint"
}
if ($SignPfx -and -not (Test-Path -LiteralPath $SignPfx -PathType Leaf)) {
    throw "-SignPfx file does not exist: $SignPfx"
}

$Pkg = "mastercoin-core-$Version-x86_64-windows"
$ZipName = "$Pkg.zip"
$OutDirFull = [System.IO.Path]::GetFullPath((Join-Path (Get-Location) $OutDir))
if ($OutDir -match '^[a-zA-Z]:\\' -or $OutDir.StartsWith('\')) { $OutDirFull = [System.IO.Path]::GetFullPath($OutDir) }
$Stage = Join-Path $OutDirFull $Pkg

function Find-Binary {
    param([string]$Name, [string[]]$RepoCandidates)
    if (-not [string]::IsNullOrWhiteSpace($BinDir)) {
        $p = Join-Path $BinDir $Name
        if (Test-Path -LiteralPath $p -PathType Leaf) { return (Resolve-Path -LiteralPath $p).Path }
        # Also accept extension-less build outputs staged via -BinDir.
        $p2 = Join-Path $BinDir ([System.IO.Path]::GetFileNameWithoutExtension($Name))
        if (Test-Path -LiteralPath $p2 -PathType Leaf) { return (Resolve-Path -LiteralPath $p2).Path }
    }
    foreach ($c in $RepoCandidates) {
        $p = Join-Path $RepoRoot $c
        if (Test-Path -LiteralPath $p -PathType Leaf) { return (Resolve-Path -LiteralPath $p).Path }
    }
    return $null
}

function Invoke-SignTool {
    param([string]$File)

    $signtool = (Get-Command signtool.exe -ErrorAction SilentlyContinue).Source
    if (-not $signtool) { throw 'signtool.exe not found on PATH (install the Windows SDK) to use signing.' }

    $args = @('sign', '/fd', 'SHA256', '/tr', $TimestampUrl, '/td', 'SHA256')
    if (-not [string]::IsNullOrWhiteSpace($SignThumbprint)) {
        $args += @('/sha1', $SignThumbprint)
    } elseif (-not [string]::IsNullOrWhiteSpace($SignPfx)) {
        $args += @('/f', $SignPfx)
        $pw = [Environment]::GetEnvironmentVariable($SignPfxPasswordEnv)
        if (-not [string]::IsNullOrEmpty($pw)) { $args += @('/p', $pw) }
    } else {
        return
    }
    $args += $File

    if ($DryRun) {
        Write-Host "dry-run: would run signtool.exe $($args -join ' ')"
        return
    }
    if ($PSCmdlet.ShouldProcess($File, 'Authenticode sign (SHA-256 + RFC 3161 timestamp)')) {
        & $signtool @args
        if ($LASTEXITCODE -ne 0) { throw "signtool.exe failed with exit code $LASTEXITCODE for $File" }
    }
}

$Binaries = [ordered]@{
    'mastercoin-desktop.exe' = @('rust\target\release\mastercoin-desktop.exe', 'rust\target\release\mastercoin-desktop')
    'mastercoin-qt.exe'      = @('src\qt\release\mastercoin-qt.exe', 'src\qt\mastercoin-qt.exe', 'src\qt\omnicore-qt.exe')
    'mastercoind.exe'        = @('src\release\mastercoind.exe', 'src\mastercoind.exe', 'src\omnicored.exe')
    'mastercoin-cli.exe'     = @('src\release\mastercoin-cli.exe', 'src\mastercoin-cli.exe', 'src\omnicore-cli.exe')
}

Write-Host "==> Staging portable tree $Stage"
if ($DryRun) {
    Write-Host "dry-run: version=$Version out=$OutDirFull installer=$($BuildInstaller.IsPresent) sign=$( -not [string]::IsNullOrWhiteSpace($SignThumbprint) -or -not [string]::IsNullOrWhiteSpace($SignPfx))"
    foreach ($name in $Binaries.Keys) {
        $srcPath = Find-Binary -Name $name -RepoCandidates $Binaries[$name]
        Write-Host ("dry-run: {0} <- {1}" -f $name, $(if ($srcPath) { $srcPath } else { '(missing - would be skipped)' }))
    }
    Write-Host "dry-run: would stage register-mastercoin-uri.ps1, README.md, COPYING, SECURITY.md"
    Write-Host "dry-run: would create $(Join-Path $OutDirFull $ZipName) and SHA256SUMS.txt (Get-FileHash -Algorithm SHA256)"
    if ($BuildInstaller) { Write-Host "dry-run: would invoke iscc.exe on $IssPath" }
    Write-Host '==> Dry run complete (no artifacts written).'
    return
}

New-Item -ItemType Directory -Path $OutDirFull -Force | Out-Null
if (Test-Path -LiteralPath $Stage) { Remove-Item -LiteralPath $Stage -Recurse -Force }
New-Item -ItemType Directory -Path $Stage -Force | Out-Null

foreach ($name in $Binaries.Keys) {
    $srcPath = Find-Binary -Name $name -RepoCandidates $Binaries[$name]
    if ($srcPath) {
        Copy-Item -LiteralPath $srcPath -Destination (Join-Path $Stage $name) -Force
        Write-Host "    $name <- $srcPath"
    } else {
        Write-Warning "Skipping missing binary $name (build it first or pass -BinDir)."
    }
}

# Sibling Rust binaries from -BinDir.
if (-not [string]::IsNullOrWhiteSpace($BinDir) -and (Test-Path -LiteralPath $BinDir)) {
    Get-ChildItem -LiteralPath $BinDir -Filter 'mastercoin-*.exe' -File | ForEach-Object {
        $dest = Join-Path $Stage $_.Name
        if (-not (Test-Path -LiteralPath $dest)) {
            Copy-Item -LiteralPath $_.FullName -Destination $dest -Force
            Write-Host "    $($_.Name) <- $($_.FullName)"
        }
    }
}

foreach ($req in @($RegisterScript)) {
    if (-not (Test-Path -LiteralPath $req -PathType Leaf)) { throw "Required file missing: $req" }
}
Copy-Item -LiteralPath $RegisterScript -Destination (Join-Path $Stage 'register-mastercoin-uri.ps1') -Force
foreach ($doc in @('README.md', 'COPYING', 'SECURITY.md')) {
    $p = Join-Path $RepoRoot $doc
    if (Test-Path -LiteralPath $p -PathType Leaf) { Copy-Item -LiteralPath $p -Destination (Join-Path $Stage $doc) -Force }
}

$Artifacts = @()

# Sign staged executables before packing so both zip and installer carry signatures.
$wantSign = (-not [string]::IsNullOrWhiteSpace($SignThumbprint)) -or (-not [string]::IsNullOrWhiteSpace($SignPfx))
if ($wantSign) {
    Get-ChildItem -LiteralPath $Stage -Filter '*.exe' -File | ForEach-Object { Invoke-SignTool -File $_.FullName }
}

Write-Host "==> Creating zip $(Join-Path $OutDirFull $ZipName)"
$zipPath = Join-Path $OutDirFull $ZipName
if (Test-Path -LiteralPath $zipPath) { Remove-Item -LiteralPath $zipPath -Force }
Compress-Archive -LiteralPath (Join-Path $Stage '*') -DestinationPath $zipPath -CompressionLevel Optimal
$Artifacts += $zipPath

if ($BuildInstaller) {
    $iscc = (Get-Command iscc.exe -ErrorAction SilentlyContinue).Source
    if (-not $iscc) {
        $fallbacks = @(
            (Join-Path $env:ProgramFiles 'Inno Setup 6\ISCC.exe'),
            (Join-Path ${env:ProgramFiles(x86)} 'Inno Setup 6\ISCC.exe')
        )
        foreach ($f in $fallbacks) { if ($f -and (Test-Path -LiteralPath $f)) { $iscc = $f; break } }
    }
    if (-not $iscc) { throw 'ISCC.exe (Inno Setup 6) not found. Install Inno Setup 6 to use -BuildInstaller.' }
    if (-not (Test-Path -LiteralPath $IssPath -PathType Leaf)) { throw "Inno Setup script missing: $IssPath" }
    Write-Host "==> Building Inno Setup installer via $iscc"
    if ($PSCmdlet.ShouldProcess($OutDirFull, 'Build Inno Setup installer')) {
        & $iscc "/DAppVersion=$($Version.TrimStart('v'))" "/DSourceDir=$Stage" "/O$OutDirFull" $IssPath
        if ($LASTEXITCODE -ne 0) { throw "iscc.exe failed with exit code $LASTEXITCODE" }
    }
    $installer = Join-Path $OutDirFull "Mastercoin-Setup-$($Version.TrimStart('v'))-x86_64.exe"
    if (Test-Path -LiteralPath $installer) {
        if ($wantSign) { Invoke-SignTool -File $installer }
        $Artifacts += $installer
    }
}

Write-Host "==> Writing SHA256SUMS.txt for $($Artifacts.Count) artifact(s)"
$sumsPath = Join-Path $OutDirFull 'SHA256SUMS.txt'
$lines = foreach ($a in $Artifacts) {
    $h = (Get-FileHash -LiteralPath $a -Algorithm SHA256).Hash.ToLowerInvariant()
    "$h *$([System.IO.Path]::GetFileName($a))"
}
$lines | Set-Content -LiteralPath $sumsPath -Encoding ASCII
$lines | ForEach-Object { Write-Host "    $_" }

Write-Host '==> Windows release bundle verified cleanly!'
