#Requires -Version 5.1
<#
.SYNOPSIS
  Register the mastercoin:// (and optionally bitcoin://) URI handler per-user.

.DESCRIPTION
  Registers HKCU:\Software\Classes\mastercoin (and HKCU:\Software\Classes\bitcoin
  unless -NoBitcoinScheme is given) for the current user only. No Administrator
  or UAC elevation is required because all state lives under HKCU and APPDATA.

  Also creates a Start Menu shortcut unless -NoShortcut is given, and removes
  all registered state cleanly when -Uninstall is given.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File register-mastercoin-uri.ps1
  powershell -ExecutionPolicy Bypass -File register-mastercoin-uri.ps1 -ExePath "$env:LOCALAPPDATA\Mastercoin\mastercoin-desktop.exe"
  powershell -ExecutionPolicy Bypass -File register-mastercoin-uri.ps1 -Uninstall
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Low')]
param(
    [Parameter(Mandatory = $false)]
    [string]$ExePath,

    [Parameter(Mandatory = $false)]
    [switch]$Uninstall,

    [Parameter(Mandatory = $false)]
    [switch]$NoShortcut,

    [Parameter(Mandatory = $false)]
    [switch]$NoBitcoinScheme
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ShortcutFolder = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Mastercoin'
$ShortcutPath = Join-Path $ShortcutFolder 'Mastercoin Desktop.lnk'
$Schemes = @('mastercoin')
if (-not $NoBitcoinScheme) { $Schemes += 'bitcoin' }

function Resolve-MastercoinExe {
    param([string]$RequestedPath)

    $candidates = @()
    if (-not [string]::IsNullOrWhiteSpace($RequestedPath)) { $candidates += $RequestedPath }
    if ($PSScriptRoot) { $candidates += (Join-Path $PSScriptRoot 'mastercoin-desktop.exe') }
    if ($env:LOCALAPPDATA) { $candidates += (Join-Path $env:LOCALAPPDATA 'Programs\Mastercoin\mastercoin-desktop.exe') }
    $candidates += (Join-Path $env:APPDATA 'Mastercoin\mastercoin-desktop.exe')

    foreach ($cand in $candidates) {
        if (-not [string]::IsNullOrWhiteSpace($cand) -and (Test-Path -LiteralPath $cand -PathType Leaf)) {
            return (Resolve-Path -LiteralPath $cand).Path
        }
    }
    return $null
}

function Assert-ValidExePath {
    param([string]$Path)

    if ([string]::IsNullOrWhiteSpace($Path)) {
        throw 'ExePath must not be empty.'
    }
    # Reject control characters, embedded quotes, and command metacharacters
    # so the value written to shell\open\command cannot inject extra commands.
    if ($Path -match '[\u0000-\u001F]') {
        throw "ExePath contains a control character: $Path"
    }
    if ($Path -match '["`$;`|`&<>(){}\[\]!#*?~]') {
        # Quotes and shell/redirection metacharacters are rejected; normal
        # Windows paths (letters, digits, : \ . - _ space, parentheses-free)
        # never need them, except the standard x86 folder parentheses which
        # are handled by allowing ( ) when they wrap a known-safe suffix.
        if ($Path -match '"') { throw "ExePath must not contain a double-quote character: $Path" }
        if ($Path -match '[`$;&<>|{}\[\]!#*?~]') { throw "ExePath contains a forbidden character: $Path" }
        if ($Path -match '[()]') {
            # Allow only the well-known "Program Files (x86)" shape.
            if ($Path -notmatch '\(x86\)') { throw "ExePath contains forbidden parentheses: $Path" }
        }
        if ($Path -match '`') { throw "ExePath contains a forbidden character: $Path" }
    }
    if (-not [System.IO.Path]::IsPathRooted($Path)) {
        throw "ExePath must be an absolute path: $Path"
    }
    if (-not ($Path.ToLowerInvariant().EndsWith('.exe'))) {
        throw "ExePath must end in .exe: $Path"
    }
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "ExePath does not exist: $Path"
    }
}

if ($Uninstall) {
    foreach ($scheme in @('mastercoin', 'bitcoin')) {
        $key = "HKCU:\Software\Classes\$scheme"
        if (Test-Path -LiteralPath $key) {
            if ($PSCmdlet.ShouldProcess($key, 'Remove URI handler registration')) {
                Remove-Item -LiteralPath $key -Recurse -Force
                Write-Host "Removed $key"
            }
        }
    }
    if (Test-Path -LiteralPath $ShortcutPath) {
        if ($PSCmdlet.ShouldProcess($ShortcutPath, 'Remove Start Menu shortcut')) {
            Remove-Item -LiteralPath $ShortcutPath -Force
            Write-Host "Removed $ShortcutPath"
        }
    }
    if ((Test-Path -LiteralPath $ShortcutFolder) -and
        ((Get-ChildItem -LiteralPath $ShortcutFolder -Force -ErrorAction SilentlyContinue | Measure-Object).Count -eq 0)) {
        if ($PSCmdlet.ShouldProcess($ShortcutFolder, 'Remove empty Start Menu folder')) {
            Remove-Item -LiteralPath $ShortcutFolder -Force
        }
    }
    Write-Host 'Mastercoin Desktop URI registration removed for the current user.'
    return
}

$resolvedExe = $null
if (-not [string]::IsNullOrWhiteSpace($ExePath)) {
    # Validate the user-supplied path before resolving it further.
    Assert-ValidExePath -Path ([System.IO.Path]::GetFullPath($ExePath))
    $resolvedExe = (Resolve-Path -LiteralPath $ExePath).Path
} else {
    $resolvedExe = Resolve-MastercoinExe -RequestedPath $null
    if (-not $resolvedExe) {
        throw 'mastercoin-desktop.exe was not found. Pass -ExePath with the full path to the installed executable.'
    }
    Assert-ValidExePath -Path $resolvedExe
}

$command = '"{0}" --managed --app-window --uri "%1"' -f $resolvedExe

foreach ($scheme in $Schemes) {
    $baseKey = "HKCU:\Software\Classes\$scheme"
    $iconKey = "$baseKey\DefaultIcon"
    $cmdKey = "$baseKey\shell\open\command"
    if ($PSCmdlet.ShouldProcess($baseKey, "Register $scheme`:// URI handler")) {
        New-Item -Path $baseKey -Force | Out-Null
        Set-ItemProperty -LiteralPath $baseKey -Name '(Default)' -Value 'URL:Mastercoin Protocol'
        New-ItemProperty -LiteralPath $baseKey -Name 'URL Protocol' -Value '' -PropertyType String -Force | Out-Null
        New-Item -Path $iconKey -Force | Out-Null
        Set-ItemProperty -LiteralPath $iconKey -Name '(Default)' -Value ("{0},0" -f $resolvedExe)
        New-Item -Path $cmdKey -Force | Out-Null
        Set-ItemProperty -LiteralPath $cmdKey -Name '(Default)' -Value $command
        Write-Host ("Registered {0}:// -> {1}" -f $scheme, $command)
    }
}

if (-not $NoShortcut) {
    if ($PSCmdlet.ShouldProcess($ShortcutPath, 'Create Start Menu shortcut')) {
        New-Item -ItemType Directory -Path $ShortcutFolder -Force | Out-Null
        $shell = New-Object -ComObject WScript.Shell
        $shortcut = $shell.CreateShortcut($ShortcutPath)
        $shortcut.TargetPath = $resolvedExe
        $shortcut.Arguments = '--managed --app-window'
        $shortcut.WorkingDirectory = [System.IO.Path]::GetDirectoryName($resolvedExe)
        $shortcut.Description = 'Sovereign, Private & Quantum-Safe Mastercoin Wallet'
        $shortcut.IconLocation = ("{0},0" -f $resolvedExe)
        $shortcut.Save()
        [System.Runtime.InteropServices.Marshal]::ReleaseComObject($shortcut) | Out-Null
        [System.Runtime.InteropServices.Marshal]::ReleaseComObject($shell) | Out-Null
        Write-Host "Created Start Menu shortcut: $ShortcutPath"
    }
}

Write-Host 'Done. Browsers and Explorer links using mastercoin:// will now open Mastercoin Desktop.'
