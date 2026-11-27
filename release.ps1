# Publishes a new version. Users of earlier versions are told about it and can
# install it from inside the program, because the release is signed.
#
#   .\release.ps1 -Version 1.2.0 -Notes "What changed"
#
# Needs: the build tools (see build.ps1), the GitHub CLI signed in, and the
# signing key. Back the key up: without it, installed copies cannot be updated
# from inside the program.
param(
    [Parameter(Mandatory = $true)][string]$Version,
    [string]$Notes = "",
    [string]$Key = "$env:USERPROFILE\.anyvpn-killswitch\signing.key",
    [switch]$PreRelease  # pre-releases are NOT offered to users as updates
)
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

function Invoke-Checked([scriptblock]$Command) {
    & $Command
    if ($LASTEXITCODE -ne 0) { throw "failed: $Command" }
}

if (-not (Test-Path $Key)) { throw "signing key not found: $Key" }
if (git status --porcelain) { throw "commit your changes first" }
Invoke-Checked { git push }

New-Item -ItemType Directory -Force dist | Out-Null
# built straight into dist: a copy running from this folder is not touched
& .\build.ps1 -Version $Version -Out dist\AnyVPNKillSwitch.exe
Invoke-Checked { go run ./tools/release sign -key $Key -version $Version -file dist\AnyVPNKillSwitch.exe -out dist\update.json }
$hash = (Get-FileHash dist\AnyVPNKillSwitch.exe -Algorithm SHA256).Hash.ToLower()
"$hash  AnyVPNKillSwitch.exe" | Set-Content -Encoding ascii dist\SHA256SUMS.txt

$offered = if ($PreRelease) { "" } else { " Installed copies offer this update by themselves." }
$download = "https://github.com/farshad-zamani/anyvpn-kill-switch/releases/download/v$Version/AnyVPNKillSwitch.exe"
$body = @"
**[Download AnyVPNKillSwitch.exe]($download)** and run it as Administrator.$offered

$Notes

SHA-256: ``$hash``

---
Made by [CloudTart](https://cloudtart.com): web design, SEO and digital marketing.
"@
# without a byte order mark, which would show up on the release page
[IO.File]::WriteAllText("$PSScriptRoot\dist\notes.md", $body, (New-Object Text.UTF8Encoding($false)))

$extra = @()
if ($PreRelease) { $extra += "--prerelease" }
$head = git rev-parse HEAD
Invoke-Checked {
    gh release create "v$Version" dist\AnyVPNKillSwitch.exe dist\update.json dist\SHA256SUMS.txt `
        --title "AnyVPN Kill Switch $Version" --notes-file dist\notes.md --target $head @extra
}
