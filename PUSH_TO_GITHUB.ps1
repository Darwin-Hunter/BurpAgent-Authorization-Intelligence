param(
    [string]$Repo = 'Darwin-Hunter/BurpAgent-Authorization-Intelligence'
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not (Get-Command git -ErrorAction SilentlyContinue)) { throw 'Git is required. Install Git for Windows first.' }
if ($Repo -notmatch '^[A-Za-z0-9-]+/[A-Za-z0-9._-]+$') { throw 'Invalid GitHub owner/repo.' }
Set-Location -LiteralPath $PSScriptRoot
if (Test-Path -LiteralPath '.git') { throw 'This directory already has a Git repository; inspect it manually before publishing.' }
# Only user-run data in this checked-in source directory is considered; leave local model/data outside this folder.
$unexpected = @('authz_v54', 'reports', 'results', '.env', '.venv', 'BurpAgentBackups') | Where-Object { Test-Path -LiteralPath $_ }
if ($unexpected) { throw "Private or generated paths found: $($unexpected -join ', '). Remove before publishing." }
& git init -b main
if ($LASTEXITCODE -ne 0) { throw 'git init failed' }
& git add .
if ($LASTEXITCODE -ne 0) { throw 'git add failed' }
Write-Host "Review staged files before confirming push:" -ForegroundColor Yellow
& git status --short
& git diff --cached --check
if ($LASTEXITCODE -ne 0) { throw 'git diff check failed' }
$answer = Read-Host "Publish these files to https://github.com/$Repo (type PUBLISH to confirm)"
if ($answer -cne 'PUBLISH') { Write-Host 'Cancelled: no push made.'; exit 1 }
& git commit -m 'Initial public source release: authorization research prototype v5.4.3'
if ($LASTEXITCODE -ne 0) { throw 'Commit failed; configure git user.name/user.email then retry manually.' }
& git remote add origin "https://github.com/$Repo.git"
if ($LASTEXITCODE -ne 0) { throw 'Unable to set origin remote' }
& git push -u origin main
if ($LASTEXITCODE -ne 0) { throw 'Push failed. Check that the empty GitHub repository exists and Git credentials are configured.' }
Write-Host "Published: https://github.com/$Repo" -ForegroundColor Green
