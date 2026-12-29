$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $RepoRoot
& uv run --quiet python -m app.smoke @args
exit $LASTEXITCODE
