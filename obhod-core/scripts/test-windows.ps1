# SPDX-License-Identifier: Apache-2.0
# Use with the binaries produced by test-build.sh, in an isolated test directory.
param(
    [Parameter(Mandatory)][string]$Directory,
    [ValidateRange(1,10)][int]$Repeat = 1
)
$ErrorActionPreference = 'Stop'
if ([Environment]::OSVersion.Platform -ne 'Win32NT') { throw 'Run on Windows' }
$dir = (Resolve-Path -LiteralPath $Directory).Path
$lines = Get-Content -LiteralPath (Join-Path $dir 'SHA256SUMS') -Encoding ascii
if (-not $lines) { throw 'No test binaries' }
$tests = [ordered]@{}
foreach ($line in $lines) {
    if ($line -notmatch '^([a-f0-9]{64})  \./([a-z0-9_]+)\.test\.exe$') { throw "Bad SHA256SUMS entry" }
    $hash = $Matches[1]
    $name = $Matches[2]
    $file = Join-Path $dir "$name.test.exe"
    if ((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -ne $hash) { throw "Binary mismatch for $name" }
    $tests.Add($name,$file)
}
foreach ($required in 'config','control','core','owner','persist','proxy','resolver','systemproxy','transport','vision') {
    if (-not $tests.Contains($required)) { throw "Missing Windows test suite $required" }
}
foreach ($name in $tests.Keys) {
    $log = Join-Path $dir "$name.log"
    $binary = $tests[$name]
    Push-Location -LiteralPath (Join-Path $PSScriptRoot "../internal/$name")
    try { & $binary '-test.v' "-test.count=$Repeat" '-test.timeout=6m' *> $log }
    finally { Pop-Location }
    if ($LASTEXITCODE -ne 0 -or !(Select-String -LiteralPath $log -Pattern '^PASS$' -Quiet)) {
        Get-Content -LiteralPath $log -Tail 36
        throw "Failed suite $name"
    }
    $count = @(Select-String -LiteralPath $log -Pattern '^--- PASS:').Count
    Write-Output "$name PASS $count"
}
