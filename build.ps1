# SPDX-License-Identifier: GPL-3.0-or-later
param([string]$GoExecutable = "go", [string]$PythonExecutable = "python", [string]$NodeExecutable = "node")
$ErrorActionPreference = "Stop"
Push-Location $PSScriptRoot
$previous = @{}
foreach ($key in "GOOS","GOARCH","CGO_ENABLED") { $previous[$key] = [Environment]::GetEnvironmentVariable($key, "Process") }
try {
    if (-not (Test-Path -LiteralPath ".\vendor\modules.txt")) {
        & $GoExecutable mod vendor
        if ($LASTEXITCODE) { throw "go mod vendor failed" }
    }
    $env:GOOS = (& $GoExecutable env GOHOSTOS)
    $env:GOARCH = (& $GoExecutable env GOHOSTARCH)
    $env:CGO_ENABLED = "0"
    & $GoExecutable test -mod=vendor ./...
    if ($LASTEXITCODE) { throw "Go tests failed" }
    & $NodeExecutable --test import-config.test.cjs
    if ($LASTEXITCODE) { throw "HTML tests failed" }
    $env:GOOS = "linux"
    $env:GOARCH = "arm64"
    & $GoExecutable build -mod=vendor -buildvcs=false -trimpath -ldflags "-s -w -buildid=" -o amnezia-bridge .
    if ($LASTEXITCODE) { throw "ARM64 build failed" }
    & $PythonExecutable package.py
    if ($LASTEXITCODE) { throw "Packaging failed" }
} finally {
    foreach ($key in $previous.Keys) { [Environment]::SetEnvironmentVariable($key,$previous[$key],"Process") }
    Pop-Location
}

