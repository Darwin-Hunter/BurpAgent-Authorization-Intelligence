param(
    [ValidateSet('gui','doctor','demo','benchmark','analyze','feedback','model-compare','legacy')]
    [string]$Action = 'gui',
    [string]$Case = '',
    [string]$Result = '',
    [string]$Observation = '',
    [string]$Check = '',
    [ValidateSet('useful','not-useful')][string]$Rating = 'useful',
    [switch]$UseModel,
    [switch]$Baseline,
    [switch]$CheckModel,
    [ValidateRange(256,8192)][int]$Tokens = 1024,
    [ValidateRange(1,300)][int]$Timeout = 180,
    [string]$Model = 'qwen3.5-9b',
    [ValidateSet('auto','structured','native')][string]$Transport = 'native',
    [string]$PythonExe = ''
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
$root = $PSScriptRoot
$arguments = @('--root', $root, $Action)
if ($Action -eq 'analyze' -or $Action -eq 'model-compare') {
    if (-not $Case) { throw 'Pass -Case with the full path to an authorization case.json file.' }
    if (-not (Test-Path -LiteralPath $Case -PathType Leaf)) { throw "Case file does not exist: $Case" }
    $arguments += @('--case', $Case, '--model', $Model, '--tokens', "$Tokens", '--timeout', "$Timeout", '--transport', $Transport)
}
if ($Action -eq 'analyze') {
    if ($UseModel) { $arguments += '--use-model' }
    if ($Baseline) { $arguments += '--baseline' }
}
if ($Action -eq 'doctor' -and $CheckModel) { $arguments += '--check-model' }
if ($Action -eq 'feedback') {
    if (-not $Result -or -not $Observation -or -not $Check) { throw 'Feedback needs -Result, -Observation, and -Check.' }
    if (-not (Test-Path -LiteralPath $Result -PathType Leaf)) { throw "Result file does not exist: $Result" }
    $arguments += @('--result', $Result, '--observation', $Observation, '--check', $Check, '--rating', $Rating)
}
$entry = Join-Path $PSScriptRoot 'authz54.py'
if (-not (Test-Path -LiteralPath $entry -PathType Leaf)) { throw 'authz54.py is missing. Run the installer from the extracted release ZIP.' }
& $PythonExe @prefix -B $entry @arguments
exit $LASTEXITCODE
