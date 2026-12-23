<#
.SYNOPSIS
Builds ocpanel.app, or with -Docs ocpanel's wiki for docs.ocpanel.app, and
copies it to the folder the web server serves it from.

.DESCRIPTION
Builds the site, or with -Docs the wiki, with Hugo for production from the
repository's HEAD commit, which build.json records, after checking that the
folders the build reads have no uncommitted changes: site/ and the panel's
assets/, or wiki/. Mirrors the build into the target folder with robocopy
and checks every copied file against the build by SHA-256. Last, unless
-SkipLiveCheck is given, fetches build.json from the live address and checks
that it names the same commit, and that the home page returns 200, with its
Content-Security-Policy meta tag for ocpanel.app.

.PARAMETER Target
The folder the web server serves the build from. Left out, it is read from
deploy-target.txt, or docs-target.txt with -Docs, in the folder
OCPANEL_SITE_PRIVATE names, or else ocpanel-site in APPDATA. The repository
never contains it.

.PARAMETER SiteUrl
The address the live check fetches: https://ocpanel.app when left out, or
https://docs.ocpanel.app with -Docs.

.PARAMETER Docs
Builds and deploys ocpanel's wiki, from wiki/, for docs.ocpanel.app in place
of the site.

.PARAMETER SkipLiveCheck
Copies and checks the files without the live check, for a target that is
not served yet.

.EXAMPLE
./site/deploy.ps1 -WhatIf
Builds and checks the site and shows what the copy would do.

.EXAMPLE
./site/deploy.ps1 -Docs -SkipLiveCheck
Builds the wiki and copies it to docs.ocpanel.app's folder before that name
is served.
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [string]$Target,
    [string]$SiteUrl,
    [switch]$Docs,
    [switch]$SkipLiveCheck
)

$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
if ($Docs) {
    $source = Join-Path $repo 'wiki'
    $name = 'docs.ocpanel.app'
    $targetName = 'docs-target.txt'
    $inputs = @('wiki')
} else {
    $source = $PSScriptRoot
    $name = 'ocpanel.app'
    $targetName = 'deploy-target.txt'
    $inputs = @('site', 'assets')
}
if (-not $SiteUrl) { $SiteUrl = "https://$name" }
$public = Join-Path $source 'public'

if (-not $Target) {
    $private = if ($env:OCPANEL_SITE_PRIVATE) { $env:OCPANEL_SITE_PRIVATE } else { Join-Path $env:APPDATA 'ocpanel-site' }
    $targetFile = Join-Path $private $targetName
    if (-not (Test-Path -LiteralPath $targetFile)) {
        throw "No -Target was given and $targetFile does not exist. Write the folder the web server serves $name from into it, on one line."
    }
    $Target = (Get-Content -Raw -LiteralPath $targetFile).Trim()
    if (-not $Target) {
        throw "$targetFile is empty. Write the folder the web server serves $name from into it, on one line."
    }
}

$changes = @(git -C $repo status --porcelain -- $inputs)
if ($LASTEXITCODE -ne 0) { throw "git status failed with exit code $LASTEXITCODE" }
if ($changes.Count -gt 0) {
    $folders = ($inputs | ForEach-Object { "$_/" }) -join ' or '
    throw "$folders has uncommitted changes, so build.json would not name what is deployed:`n$($changes -join "`n")"
}
$commit = (git -C $repo rev-parse HEAD).Trim()
if ($LASTEXITCODE -ne 0) { throw "git rev-parse failed with exit code $LASTEXITCODE" }

Write-Host "Building $name from $commit" -ForegroundColor Cyan
$env:HUGO_PARAMS_COMMIT = $commit
try {
    hugo build --source $source --environment production --cleanDestinationDir --destination $public --panicOnWarning
    if ($LASTEXITCODE -ne 0) { throw "hugo failed with exit code $LASTEXITCODE" }
} finally {
    Remove-Item Env:HUGO_PARAMS_COMMIT -WhatIf:$false -Confirm:$false
}

$hashes = @{}
foreach ($file in Get-ChildItem -LiteralPath $public -Recurse -File) {
    $relative = [IO.Path]::GetRelativePath($public, $file.FullName)
    $hashes[$relative] = (Get-FileHash -Algorithm SHA256 -LiteralPath $file.FullName).Hash
}
Write-Host "Built $($hashes.Count) files" -ForegroundColor Cyan

if (-not $PSCmdlet.ShouldProcess($Target, "Mirror the $($hashes.Count) files of the build into")) {
    return
}
robocopy $public $Target /MIR /R:2 /W:2 /NP /NFL /NDL /NJH /NJS
if ($LASTEXITCODE -ge 8) { throw "robocopy failed with exit code $LASTEXITCODE" }

$wrong = @()
foreach ($relative in $hashes.Keys) {
    $copy = Join-Path $Target $relative
    $actual = if (Test-Path -LiteralPath $copy) { (Get-FileHash -Algorithm SHA256 -LiteralPath $copy).Hash } else { 'no file' }
    if ($actual -ne $hashes[$relative]) {
        $wrong += "${relative}: expected $($hashes[$relative]), found $actual"
    }
}
if ($wrong.Count -gt 0) {
    $wrong | ForEach-Object { Write-Host $_ -ForegroundColor Red }
    throw "$($wrong.Count) of $($hashes.Count) copied files do not match the build"
}
Write-Host "All $($hashes.Count) copied files match the build" -ForegroundColor Green

if ($SkipLiveCheck) {
    Write-Host 'Skipped the live check: -SkipLiveCheck was given' -ForegroundColor Yellow
    return
}
$live = Invoke-RestMethod -Uri "$SiteUrl/build.json" -Headers @{ 'Cache-Control' = 'no-cache' }
if ($live.commit -ne $commit) { throw "$SiteUrl/build.json names $($live.commit), not $commit" }
$page = Invoke-WebRequest -Uri "$SiteUrl/"
if ($page.StatusCode -ne 200) { throw "$SiteUrl/ returned $($page.StatusCode)" }
if (-not $Docs -and $page.Content -notmatch 'http-equiv="Content-Security-Policy"') { throw "$SiteUrl/ has no Content-Security-Policy meta tag" }
Write-Host "$SiteUrl serves $commit" -ForegroundColor Green
