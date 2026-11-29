# Publishes a new version for Windows, Linux and macOS. Users of earlier Windows
# versions are told about it and can install it from inside the program, because
# the release is signed. The Linux and macOS packages are the ones GitHub built
# and tested for the same commit.
#
#   .\release.ps1 -Notes "What changed"      (the version is in the file VERSION)
#
# Needs: the build tools (see build.ps1), the GitHub CLI signed in, and the
# signing key. Back the key up: without it, installed copies cannot be updated
# from inside the program.
param(
    [string]$Version = "",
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

if (-not $Version) { $Version = (Get-Content VERSION -Raw).Trim() }
if ($Version -ne (Get-Content VERSION -Raw).Trim()) { throw "put the version into the file VERSION first" }
if (-not (Test-Path $Key)) { throw "signing key not found: $Key" }
if (git status --porcelain) { throw "commit your changes first" }
Invoke-Checked { git push }

# the packages GitHub built for this very commit, after all its tests passed
$head = git rev-parse HEAD
Write-Host "waiting for the build of $head on GitHub ..."
$run = $null
for ($try = 0; $try -lt 20 -and -not $run; $try++) {
    $run = (gh run list --commit $head --workflow build.yml --json databaseId --jq ".[0].databaseId")
    if (-not $run) { Start-Sleep -Seconds 6 }
}
if (-not $run) { throw "GitHub has not built this commit" }
Invoke-Checked { gh run watch $run --exit-status --interval 20 | Out-Null }

if (Test-Path dist\packages) { Remove-Item -Recurse -Force dist\packages }
New-Item -ItemType Directory -Force dist\packages | Out-Null
Invoke-Checked { gh run download $run --name anyvpn-linux --dir dist\packages }
Invoke-Checked { gh run download $run --name anyvpn-macos --dir dist\packages }
$packages = @(
    "anyvpn-kill-switch_amd64.deb", "anyvpn-kill-switch_arm64.deb",
    "anyvpn-kill-switch.x86_64.rpm", "anyvpn-kill-switch.aarch64.rpm",
    "anyvpn-kill-switch-linux-amd64.tar.gz", "anyvpn-kill-switch-linux-arm64.tar.gz",
    "AnyVPNKillSwitch-macos.pkg")
foreach ($name in $packages) {
    if (-not (Test-Path "dist\packages\$name")) { throw "GitHub did not build $name" }
}

New-Item -ItemType Directory -Force dist | Out-Null
# built straight into dist: a copy running from this folder is not touched
& .\build.ps1 -Version $Version -Out dist\AnyVPNKillSwitch.exe -Installer
# the signature covers the program itself: it is what the in-program update installs
Invoke-Checked { go run ./tools/release sign -key $Key -version $Version -file dist\AnyVPNKillSwitch.exe -out dist\update.json }
$files = @("dist\AnyVPNKillSwitch-Setup.exe", "dist\AnyVPNKillSwitch.exe") + ($packages | ForEach-Object { "dist\packages\$_" })
$sums = foreach ($file in $files) {
    "{0}  {1}" -f (Get-FileHash $file -Algorithm SHA256).Hash.ToLower(), (Split-Path $file -Leaf)
}
# with Unix line ends, so that "sha256sum -c" accepts the file
[IO.File]::WriteAllText("$PSScriptRoot\dist\SHA256SUMS.txt", (($sums -join "`n") + "`n"), (New-Object Text.UTF8Encoding($false)))

$offered = if ($PreRelease) { "" } else { " Installed Windows copies offer this update by themselves." }
$base = "https://github.com/farshad-zamani/anyvpn-kill-switch/releases/download/v$Version"
$body = @"
## Downloads

| System | File |
| --- | --- |
| Windows 10 and 11 (64 bit) | **[AnyVPNKillSwitch-Setup.exe]($base/AnyVPNKillSwitch-Setup.exe)**, or the portable [AnyVPNKillSwitch.exe]($base/AnyVPNKillSwitch.exe) |
| Debian, Ubuntu, Mint (PC / ARM) | [amd64 .deb]($base/anyvpn-kill-switch_amd64.deb) / [arm64 .deb]($base/anyvpn-kill-switch_arm64.deb) |
| Fedora, RHEL, openSUSE (PC / ARM) | [x86_64 .rpm]($base/anyvpn-kill-switch.x86_64.rpm) / [aarch64 .rpm]($base/anyvpn-kill-switch.aarch64.rpm) |
| Other Linux with systemd | [amd64 .tar.gz]($base/anyvpn-kill-switch-linux-amd64.tar.gz) / [arm64 .tar.gz]($base/anyvpn-kill-switch-linux-arm64.tar.gz), then ``sudo ./install.sh`` |
| macOS 13 or later (Apple silicon and Intel) | [AnyVPNKillSwitch-macos.pkg]($base/AnyVPNKillSwitch-macos.pkg) |

Installing over an earlier version updates it and keeps your settings.$offered
How to install on each system: [README](https://github.com/farshad-zamani/anyvpn-kill-switch#install).

$Notes

Checksums of every file: [SHA256SUMS.txt]($base/SHA256SUMS.txt)

---
Made by [CloudTart](https://cloudtart.com): web design, SEO and digital marketing.
"@
# without a byte order mark, which would show up on the release page
[IO.File]::WriteAllText("$PSScriptRoot\dist\notes.md", $body, (New-Object Text.UTF8Encoding($false)))

$extra = @()
if ($PreRelease) { $extra += "--prerelease" }
$assets = $files + @("dist\update.json", "dist\SHA256SUMS.txt")
Invoke-Checked {
    gh release create "v$Version" @assets --title "AnyVPN Kill Switch $Version" --notes-file dist\notes.md --target $head @extra
}
