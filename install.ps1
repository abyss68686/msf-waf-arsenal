<#
.SYNOPSIS
    msf-waf-arsenal - Windows PowerShell convenience wrapper (no WSL required).

.DESCRIPTION
    Locates a Python 3 interpreter and forwards all arguments to the
    cross-platform installer waf_arsenal.py.

.EXAMPLE
    .\install.ps1
    Install with the auto-detected target.

.EXAMPLE
    .\install.ps1 --target user
    Per-user install into %USERPROFILE%\.msf4.

.EXAMPLE
    .\install.ps1 detect
    Show detected Metasploit installations.

.NOTES
    For a system / Metasploit Pro install, start PowerShell "as Administrator".
    If you get an execution-policy error, run:
      powershell -ExecutionPolicy Bypass -File .\install.ps1
#>

$ErrorActionPreference = 'Stop'
$Here = Split-Path -Parent $MyInvocation.MyCommand.Path
$Script = Join-Path $Here 'waf_arsenal.py'

function Find-Python {
    # Prefer the 'py' launcher (ships with python.org installers), then python/python3.
    foreach ($c in @('py', 'python', 'python3')) {
        $cmd = Get-Command $c -ErrorAction SilentlyContinue
        if ($null -ne $cmd) {
            try {
                $args = @()
                if ($c -eq 'py') { $args += '-3' }
                $v = & $cmd.Source @args -c 'import sys;print(sys.version_info[0])' 2>$null
                if ($v -eq '3') {
                    return ,@($cmd.Source, $args)
                }
            } catch { }
        }
    }
    return $null
}

$found = Find-Python
if ($null -eq $found) {
    Write-Error "Python 3 is required but was not found. Install it from https://www.python.org/downloads/ (tick 'Add python.exe to PATH') and re-run."
    exit 1
}

$exe = $found[0]
$pyargs = $found[1]

# Default to the 'install' subcommand unless the user named one explicitly.
$known = @('install', 'uninstall', 'status', 'detect', 'list', 'doctor', 'sync', '-h', '--help')
$forward = @($args)
if ($forward.Count -eq 0 -or -not ($known -contains $forward[0])) {
    $forward = @('install') + $forward
}

& $exe @pyargs $Script @forward
exit $LASTEXITCODE
