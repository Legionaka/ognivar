$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $RepoRoot
& uv run --quiet python -m app.release_tooling build-image @args
exit $LASTEXITCODE
