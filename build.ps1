# Builds AnyVPNKillSwitch.exe on Windows. (Linux and macOS: packaging/.)
# Needs Go 1.24+ and a MinGW-w64 gcc with windres on PATH (for example w64devkit).
# With -Installer also AnyVPNKillSwitch-Setup.exe, which needs Inno Setup 6.3+.
param(
    [string]$Version = "",  # default: the file VERSION
    [string]$Out = "AnyVPNKillSwitch.exe",
    [switch]$Installer,
    [switch]$SkipTests
)
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
if (-not $Version) { $Version = (Get-Content VERSION -Raw).Trim() }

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

if ($Installer) {
    $iscc = @(
        $env:ISCC,
        "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
        "$env:ProgramFiles\Inno Setup 6\ISCC.exe",
        "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe"
    ) | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1
    if (-not $iscc) { throw "Inno Setup 6 was not found; set the ISCC variable to ISCC.exe" }
    $source = (Resolve-Path $Out).Path
    $folder = Split-Path $source
    Invoke-Checked { & $iscc /Qp "/DAppVersion=$Version" "/DSourceExe=$source" "/DOutputDir=$folder" installer\AnyVPNKillSwitch.iss }
    $setup = Join-Path $folder "AnyVPNKillSwitch-Setup.exe"
    $hash = (Get-FileHash $setup -Algorithm SHA256).Hash.ToLower()
    Write-Host "built $setup $Version  sha256 $hash"
}
