param(
    [string]$InstallRoot = (Join-Path $HOME 'Downloads\Local Model'),
    [string]$PythonExe = '',
    [switch]$CheckOnly,
    [switch]$Upgrade
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$env:PYTHONUTF8 = '1'
$env:PYTHONDONTWRITEBYTECODE = '1'
$prefix = @()
if (-not $PythonExe) {
    $preferred = Join-Path $HOME 'Downloads\LocalCVEKnowledge\.venv\Scripts\python.exe'
    if (Test-Path -LiteralPath $preferred -PathType Leaf) { $PythonExe = $preferred }
    else {
        $found = Get-Command py.exe -ErrorAction SilentlyContinue
        if ($null -ne $found) { $PythonExe = $found.Source; $prefix = @('-3') }
        else {
            $found = Get-Command python.exe -ErrorAction SilentlyContinue
            if ($null -eq $found) { throw 'Python 3.10+ was not found. Pass -PythonExe with its full path.' }
            $PythonExe = $found.Source
        }
    }
}
if (-not (Test-Path -LiteralPath $PythonExe -PathType Leaf)) { throw "Python executable does not exist: $PythonExe" }
& $PythonExe @prefix -c 'import sys; assert sys.version_info >= (3,10)'
if ($LASTEXITCODE -ne 0) { throw 'Python 3.10+ is required.' }
$installer = Join-Path $PSScriptRoot 'install.py'
if (-not (Test-Path -LiteralPath $installer -PathType Leaf)) { throw 'Extract the complete ZIP before running Install.ps1.' }
$arguments = @('--install-root', $InstallRoot)
if ($CheckOnly) { $arguments += '--check-only' }
if ($Upgrade) { $arguments += '--upgrade' }
& $PythonExe @prefix -B $installer @arguments
if ($LASTEXITCODE -ne 0) { throw 'V5.4.3 installation failed. Read the [ERROR] line above.' }
Write-Host '[PASS] V5.4.3 installer completed.' -ForegroundColor Green
