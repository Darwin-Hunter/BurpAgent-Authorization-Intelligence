param(
    [ValidateSet('gui','doctor','demo','review','feedback')][string]$Action = 'gui',
    [string]$Report = '',
    [switch]$ConfirmLocalModel,
    [switch]$Baseline,
    [int]$Tokens = 512,
    [int]$Timeout = 180,
    [ValidateSet('vi','en')][string]$Language = 'vi',
    [string]$Topic = '',
    [ValidateSet('useful','not-useful')][string]$Rating = 'useful'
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
$root = Split-Path -Parent $PSScriptRoot
$forward = @('--root', $root, $Action)
if ($Action -eq 'review' -or $Action -eq 'feedback') {
    if (-not $Report) { throw 'Pass -Report with a V5.2/V5.2.1 JSON file.' }
    $forward += @('--report', $Report)
}
if ($Action -eq 'review') {
    $forward += @('--tokens', "$Tokens", '--timeout', "$Timeout", '--language', $Language)
    if ($ConfirmLocalModel) { $forward += '--confirm-local-model' }
    if ($Baseline) { $forward += '--baseline' }
}
if ($Action -eq 'feedback') {
    if (-not $Topic) { throw 'Pass -Topic (e.g. LIMITS or BENCH).' }
    $forward += @('--topic', $Topic, '--rating', $Rating)
}
& $pythonExe @prefix -B (Join-Path $PSScriptRoot 'adaptive53.py') @forward
exit $LASTEXITCODE
