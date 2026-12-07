param(
    [string]$InstallRoot = (Join-Path $HOME 'Downloads\Local Model'),
    [switch]$CheckOnly
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$env:PYTHONUTF8 = '1'
$env:PYTHONDONTWRITEBYTECODE = '1'
$pythonExe = Join-Path $HOME 'Downloads\LocalCVEKnowledge\.venv\Scripts\python.exe'
$prefix = @()
if (-not (Test-Path -LiteralPath $pythonExe -PathType Leaf)) {
    $cmd = Get-Command py.exe -ErrorAction SilentlyContinue
    if ($null -ne $cmd) { $pythonExe = $cmd.Source; $prefix = @('-3') }
    else {
        $cmd = Get-Command python.exe -ErrorAction SilentlyContinue
        if ($null -eq $cmd) { throw 'Python 3.10+ was not found.' }
        $pythonExe = $cmd.Source
    }
}
& $pythonExe @prefix -c 'import sys; assert sys.version_info >= (3,10)'
if ($LASTEXITCODE -ne 0) { throw 'Python 3.10+ required.' }
$argsList = @('--install-root', $InstallRoot)
if ($CheckOnly) { $argsList += '--check-only' }
& $pythonExe @prefix -B (Join-Path $PSScriptRoot 'install.py') @argsList
if ($LASTEXITCODE -ne 0) { throw 'V5.3 installation failed. See [ERROR].' }
