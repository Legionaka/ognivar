$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $RepoRoot
& uv run --quiet python -m app.release_tooling verify-runtime @args
exit $LASTEXITCODE
