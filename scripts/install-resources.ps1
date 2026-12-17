<#
.SYNOPSIS
Install the Fission resources that are not compiled into fission_cli into the
per-user bundle, as pinned in resources.lock. ADR 0022. Windows counterpart of
scripts/install-resources.sh.

.PARAMETER Dest
Bundle root to install into. Default: %LOCALAPPDATA%\fission\resources, the
per-user bundle fission_cli searches.

.PARAMETER Archive
An already downloaded archive (still hash-checked); only with a single name.

.PARAMETER Force
Reinstall even if the pinned version is already there.

.PARAMETER Names
Resources to install (default: every lock line not marked optional; name an
optional resource, e.g. fid, to install it).
#>
# Options bind by name only, so bare words are resource names (Names), never a
# positional -Dest or -Archive.
[CmdletBinding(PositionalBinding = $false)]
param(
    [string]$Dest,
    [string]$Archive,
    [switch]$Force,
    [Parameter(ValueFromRemainingArguments = $true)][string[]]$Names
)
$ErrorActionPreference = 'Stop'

function Fail([string]$Message) { throw "install-resources: $Message" }

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$lock = $env:FISSION_RESOURCES_LOCK
if (-not $lock) {
    foreach ($candidate in @((Join-Path $here '..\resources.lock'), (Join-Path $here '..\share\fission\resources.lock'))) {
        if (Test-Path -LiteralPath $candidate -PathType Leaf) { $lock = $candidate; break }
    }
}
if (-not $lock -or -not (Test-Path -LiteralPath $lock -PathType Leaf)) { Fail 'resources.lock not found (set FISSION_RESOURCES_LOCK)' }
if (-not $Dest) { $Dest = Join-Path $env:LOCALAPPDATA 'fission\resources' }

# A fifth field "optional" keeps a resource out of the default install.
$entries = @(Get-Content -LiteralPath $lock | Where-Object { $_ -notmatch '^\s*(#|$)' } | ForEach-Object {
    $f = -split $_
    if ($f.Count -ne 4 -and $f.Count -ne 5) { Fail "malformed line in ${lock}: $_" }
    $policy = if ($f.Count -eq 5) { $f[4] } else { '' }
    if ($policy -ne '' -and $policy -ne 'optional') { Fail "$($f[0]): unknown policy '$policy' in $lock (expected optional or nothing)" }
    [pscustomobject]@{ Name = $f[0]; Version = $f[1]; Sha = $f[2].ToLowerInvariant(); Url = $f[3]; Optional = ($policy -eq 'optional') }
})
if (-not $entries) { Fail "$lock lists nothing" }
$optionalNames = @($entries | Where-Object { $_.Optional } | ForEach-Object { $_.Name })
if ($Names) {
    foreach ($n in $Names) { if (-not ($entries.Name -contains $n)) { Fail "$n is not listed in $lock" } }
    $entries = @($entries | Where-Object { $Names -contains $_.Name })
}
else {
    $entries = @($entries | Where-Object { -not $_.Optional })
}
if ($Archive -and @($entries).Count -ne 1) { Fail '-Archive installs exactly one name' }

$work = Join-Path ([IO.Path]::GetTempPath()) ("fission-resources-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $work | Out-Null
try {
    foreach ($e in $entries) {
        if ($e.Sha -notmatch '^[0-9a-f]{64}$') { Fail "$($e.Name): bad sha256 in $lock" }
        $marker = Join-Path $Dest ".installed-$($e.Name)"
        if (-not $Force -and (Test-Path -LiteralPath $marker) -and ((Get-Content -LiteralPath $marker -Raw).Trim() -eq "$($e.Version) $($e.Sha)")) {
            Write-Host "$($e.Name) $($e.Version) already installed in $Dest"
            continue
        }
        $file = Join-Path $work "$($e.Name).tar.gz"
        # FISSION_RESOURCES_CACHE keeps downloaded archives and reuses one whose
        # hash still matches the lock (CI caches that directory).
        $cached = if ($env:FISSION_RESOURCES_CACHE) { Join-Path $env:FISSION_RESOURCES_CACHE "$($e.Name)-$($e.Version).tar.gz" } else { $null }
        if ($Archive) { Copy-Item -LiteralPath $Archive -Destination $file }
        elseif ($cached -and (Test-Path -LiteralPath $cached) -and ((Get-FileHash -Algorithm SHA256 -LiteralPath $cached).Hash.ToLowerInvariant() -eq $e.Sha)) {
            Write-Host "using cached $($e.Name) $($e.Version)"
            Copy-Item -LiteralPath $cached -Destination $file
        }
        else {
            Write-Host "downloading $($e.Name) $($e.Version)"
            Invoke-WebRequest -Uri $e.Url -OutFile $file -UseBasicParsing
        }
        $got = (Get-FileHash -Algorithm SHA256 -LiteralPath $file).Hash.ToLowerInvariant()
        if ($got -ne $e.Sha) { Fail "$($e.Name): archive sha256 $got, lock pins $($e.Sha); not installing" }
        if ($cached -and -not (Test-Path -LiteralPath $cached)) {
            New-Item -ItemType Directory -Force -Path $env:FISSION_RESOURCES_CACHE | Out-Null
            Copy-Item -LiteralPath $file -Destination $cached
        }

        # tar.exe ships with Windows 10 1803 and later.
        $members = & tar.exe -tzf $file
        if ($LASTEXITCODE -ne 0) { Fail "$($e.Name): cannot list archive" }
        foreach ($m in $members) {
            if ($m -notmatch '^(signatures/|SHA256SUMS\.|NOTICE$)' -or $m -match '\.\.') { Fail "$($e.Name): unexpected member $m in archive" }
        }
        $unpack = Join-Path $work $e.Name
        New-Item -ItemType Directory -Path $unpack | Out-Null
        & tar.exe -xzf $file -C $unpack
        if ($LASTEXITCODE -ne 0) { Fail "$($e.Name): cannot unpack archive" }
        foreach ($sums in Get-ChildItem -LiteralPath $unpack -Filter 'SHA256SUMS.*') {
            $kind = $sums.Extension.TrimStart('.')
            foreach ($line in Get-Content -LiteralPath $sums.FullName) {
                $want, $pack = -split $line
                $path = Join-Path (Join-Path $unpack "signatures\$kind") $pack
                if ((Get-FileHash -Algorithm SHA256 -LiteralPath $path).Hash.ToLowerInvariant() -ne $want) {
                    Fail "$($e.Name): $pack does not match SHA256SUMS.$kind"
                }
            }
        }
        $sigDest = Join-Path $Dest 'signatures'
        New-Item -ItemType Directory -Force -Path $sigDest | Out-Null
        foreach ($kindDir in Get-ChildItem -LiteralPath (Join-Path $unpack 'signatures') -Directory) {
            $target = Join-Path $sigDest $kindDir.Name
            if (Test-Path -LiteralPath "$target.old") { Remove-Item -Recurse -Force -LiteralPath "$target.old" }
            if (Test-Path -LiteralPath $target) { Move-Item -LiteralPath $target -Destination "$target.old" }
            Move-Item -LiteralPath $kindDir.FullName -Destination $target
            if (Test-Path -LiteralPath "$target.old") { Remove-Item -Recurse -Force -LiteralPath "$target.old" }
        }
        $notice = Join-Path $unpack 'NOTICE'
        if (Test-Path -LiteralPath $notice) { Copy-Item -LiteralPath $notice -Destination (Join-Path $Dest "NOTICE.$($e.Name)") -Force }
        Set-Content -LiteralPath $marker -Value "$($e.Version) $($e.Sha)" -NoNewline
        Write-Host "installed $($e.Name) $($e.Version) into $Dest"
    }
}
finally {
    Remove-Item -Recurse -Force -LiteralPath $work -ErrorAction SilentlyContinue
}
if (-not $Names) {
    foreach ($n in $optionalNames) {
        Write-Host "optional: $n is not installed by default; install it with: $(Split-Path -Leaf $MyInvocation.MyCommand.Path) $n"
    }
}
