# Builds AnyVPNKillSwitch.exe on Windows.
# Needs Go 1.24+ and a MinGW-w64 gcc with windres on PATH (for example w64devkit).
param(
    [string]$Version = "1.1.0",
    [string]$Out = "AnyVPNKillSwitch.exe",
    [switch]$SkipTests
)
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

function Invoke-Checked([scriptblock]$Command) {
    & $Command
    if ($LASTEXITCODE -ne 0) { throw "failed: $Command" }
}

if ($Version -notmatch '^\d+\.\d+\.\d+$') { throw "version must look like 1.2.0" }
if (-not $SkipTests) { Invoke-Checked { go test ./internal/... } }

$env:CGO_ENABLED = "1"; $env:GOOS = "windows"; $env:GOARCH = "amd64"
if (-not $env:CC) { $env:CC = "gcc" }
$syso = "cmd\anyvpn\rsrc_windows_amd64.syso"
$rc = "cmd\anyvpn\anyvpn.gen.rc"
try {
    $comma = $Version.Replace('.', ',') + ",0"
    (Get-Content cmd\anyvpn\anyvpn.rc.in -Raw).Replace('@VER_COMMA@', $comma).Replace('@VER@', $Version) |
        Set-Content -Encoding ascii $rc
    Push-Location cmd\anyvpn
    try { Invoke-Checked { windres anyvpn.gen.rc -O coff -o rsrc_windows_amd64.syso } } finally { Pop-Location }
    Invoke-Checked { go vet ./cmd/anyvpn }
    Invoke-Checked { go build -trimpath -ldflags "-s -w -H windowsgui -X main.version=$Version" -o $Out ./cmd/anyvpn }
} finally {
    Remove-Item $syso, $rc -ErrorAction SilentlyContinue
}
$hash = (Get-FileHash $Out -Algorithm SHA256).Hash.ToLower()
Write-Host "built $Out $Version  sha256 $hash"
