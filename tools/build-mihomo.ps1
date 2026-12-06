# Builds a minimal mihomo.exe for DPI Switch into .\dist
#
# The source is the public fork of mihomo (see DPISWITCH.md there): the
# upstream commit the program was tested with, the cut below already made,
# every dependency in vendor/, and mipstack ahead of upstream's -- the one
# where a peer's ICMP error no longer ends a UDP session through a WireGuard
# outbound, which left BitTorrent's uTP and DHT through the tunnel with
# nothing.
#
# Only what DPI Switch uses is kept:
#  - outbounds: wireguard (AmneziaWG), and direct for direct-split, the one
#    that cuts the ClientHello (tls-split, the fork's own); DIRECT and REJECT
#    are built into the core and do not go through the parser;
#  - inbounds: tun and socks (the prober's listeners);
#  - no gVisor: the TUN inbound runs on the Windows stack ("system") and the
#    WireGuard outbounds on mihomo's own "mips" stack (see awgconf).
#
# mihomo has no per-protocol build tags, so the unused protocols are cut out
# of the two type switches before the build (see Limit-Switch); the linker
# then drops their code. Build tags drop the embedded Tailscale, ZeroTier and
# EasyTier stacks and Hysteria's fake-TCP; -s -w strips debug symbols.
param(
    # pinned commit of the fork: upstream v1.19.33 (Alpha 3f27ef39; its
    # mipstack 9a80a07e has the ICMP fix and 18 TCP fixes since the last
    # pin), the cut, vendor/, the WireGuard outbound reading the
    # stack one packet at a time (the first DNS queries after a start went
    # unanswered on half the starts), the API narrowed to what DPI Switch
    # calls, and UDP on a SOCKS listener with users only through an
    # association, and a direct outbound that cuts the ClientHello
    # (tls-split), cutting the name inside the registered domain's label,
    # and a decoy QUIC Initial ahead of the first one (quic-fake);
    # see DPISWITCH.md there
    [string]$Commit = "a5c0afe66703b24bea6f129b2ca5b9ae599c978e",
    [string]$Repo = "https://github.com/chesnokovap10/mihomo-dpiswitch.git",
    # Existing clean checkout at Commit; never reset it.
    [string]$SourcePath = ""
)

$ErrorActionPreference = "Stop"
$root = $PSScriptRoot | Split-Path
$recoveryPatch = Join-Path $PSScriptRoot "awg-recovery.patch"
$recoveryHash = (Get-FileHash $recoveryPatch -Algorithm SHA256).Hash.ToLower()
$sourceID = $Commit
$src = if ($SourcePath) { (Resolve-Path -LiteralPath $SourcePath).Path } else {
    Join-Path $env:TEMP "mihomo-src-$($Commit.Substring(0, 12))"
}
# what dist\mihomo.exe was built from: the commit and file's SHA-256,
# written once the core has passed the routing tests below. build.ps1 builds
# the core again when it says another commit, or another file, or nothing.
$stamp = Join-Path $root "dist\mihomo.commit"

if (-not (Test-Path $src)) {
    git clone --filter=blob:none $Repo $src
    if ($LASTEXITCODE) { throw "could not clone the core" }
    git -C $src fetch --quiet $Repo $Commit
    if ($LASTEXITCODE) { throw "could not fetch the pinned core" }
    git -C $src checkout --quiet --detach $Commit
    if ($LASTEXITCODE) { throw "could not check out the pinned core" }
}
# Existing copies must match exactly; never discard somebody's edits.
if ((git -C $src rev-parse HEAD) -ne $Commit) { throw "the core's source is not at $Commit" }
New-Item -ItemType Directory -Force (Join-Path $root dist) | Out-Null
$dirty = git -C $src status --porcelain
if ($LASTEXITCODE -or $dirty) { throw "the core checkout must be clean" }

# Keeps only the listed cases of the "switch proxyType" in a file. A case runs
# from its "case" line to the next case/default at the same indent.
function Limit-Switch([string]$File, [string[]]$Keep) {
    $path = Join-Path $src $File
    $out = [Collections.Generic.List[string]]::new()
    $in = $false; $skip = $false; $seen = @()
    foreach ($line in [IO.File]::ReadAllLines($path)) {
        if ($line -eq "`tswitch proxyType {") { $in = $true }
        elseif ($in -and $line -match "^`t(case|default)") {
            $skip = $false
            if ($line -match "^`tcase `"([^`"]+)`":") {
                $skip = $Keep -notcontains $Matches[1]
                if (-not $skip) { $seen += $Matches[1] }
            }
        }
        elseif ($in -and $line -eq "`t}") { $in = $false; $skip = $false }
        if (-not $skip) { $out.Add($line) }
    }
    # the layout changed upstream: fail rather than build a core without them
    $missing = $Keep | Where-Object { $seen -notcontains $_ }
    if ($missing) { throw "$File`: no case for $($missing -join ', ')" }
    [IO.File]::WriteAllLines($path, $out)
}
git -C $src apply --check $recoveryPatch
if ($LASTEXITCODE) { throw "AWG recovery patch does not apply" }
git -C $src apply $recoveryPatch
if ($LASTEXITCODE) { throw "AWG recovery patch failed" }
# Record the expected changes before building.
Limit-Switch "adapter\parser.go" @("wireguard", "direct")
Limit-Switch "listener\parse.go" @("socks", "tun")
$patchedDiff = git -C $src diff
$patchedStatus = git -C $src status --porcelain

$tags = "no_tailscale,no_zerotier,no_easytier,no_fake_tcp"
New-Item -ItemType Directory -Force (Join-Path $root dist) | Out-Null
$out = Join-Path $root "dist\mihomo.exe"
# the old stamp goes first: a build that stops halfway leaves none
Remove-Item $stamp -ErrorAction SilentlyContinue
Push-Location $src
# the caller's setting comes back after: build.ps1 -Race needs cgo for its
# own build, and a first run builds the core in between
$cgo = $env:CGO_ENABLED
try {
    $env:CGO_ENABLED = "0"
    go test -mod=vendor -tags $tags github.com/metacubex/sing-wireguard
    if ($LASTEXITCODE) { throw "UDP transport recovery tests failed" }
    go test -mod=vendor -tags $tags ./component/resolver/... ./component/hostpolicy ./adapter/outbound ./component/sniffer ./dns ./tunnel ./tunnel/statistic ./hub/route
    if ($LASTEXITCODE) { throw "the core hosts policy tests failed" }
    go test -mod=vendor -tags $tags -run TestSystemHostsDirectOnlyConfig ./config
    if ($LASTEXITCODE) { throw "the core hosts policy config test failed" }
    go build -trimpath -tags $tags -ldflags "-s -w" -o $out .
    if ($LASTEXITCODE) { throw "the core did not build" }
} finally {
    $env:CGO_ENABLED = $cgo
    Pop-Location
}
Write-Host ("done: {0} ({1:N1} MB, tags: {2})" -f $out, ((Get-Item $out).Length / 1MB), $tags)

# the new core on tunnel only's config with the tunnels dead: nothing may go
# direct. Fallback groups keeping a dead first member, and a member alive
# until checked, are the core's behaviour, not a promise of it -- an update
# can change them (see internal\awgconf\core_routing_test.go)
# Then the help's routing tables, cell by cell, on the new core with the
# tunnels alive or dead for real (TestCoreTables). And what the fork locks
# down: the prober's listener takes its user alone and UDP only through an
# association, the API no config from outside and no upgrade
# (TestCoreLockedDown). And what it answers to AAAA: a stand-in address with
# IPv6 on, none with it off -- the adapter has no IPv6 then, and a real
# address would be dialled past the core (TestCoreAAAA).
Write-Host "checking the core: tunnel only never goes direct, the tables of the help, the lock-down, AAAA (~2 min)"
$prev = $env:DPISWITCH_CORE
Push-Location $root
try {
    $env:DPISWITCH_CORE = $out
    go test -tags routing -timeout 20m -run 'TestCoreFailClosed|TestCoreTables|TestCoreLockedDown|TestCoreAAAA|TestCoreTransportRecovery' -count=1 ./internal/awgconf
    if ($LASTEXITCODE) { throw "the new core does not route as the help's tables say, is not locked down, or answers AAAA otherwise: do not ship it" }
} finally {
    $env:DPISWITCH_CORE = $prev
    Pop-Location
}
$hash = (Get-FileHash $out -Algorithm SHA256).Hash.ToLower()
# Refuse to stamp a binary if its source changed during a long test run.
$dirty = git -C $src status --porcelain
if ($LASTEXITCODE -or ($dirty -join "`n") -ne ($patchedStatus -join "`n") -or ((git -C $src diff) -join "`n") -ne ($patchedDiff -join "`n") -or (git -C $src rev-parse HEAD) -ne $Commit) {
    throw "the core source changed while building"
}
# Leave the pinned checkout reusable after a successful build.
git -C $src apply -R $recoveryPatch
if ($LASTEXITCODE) { throw "could not restore the pinned core checkout" }
Set-Content -NoNewline -Encoding ascii $stamp "$sourceID $hash $recoveryHash"
Write-Host "stamped: $stamp"
