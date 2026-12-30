param(
    [string]$ScriptPath = (
        Join-Path $PSScriptRoot "../Windows-Script.ps1"
    )
)

$ErrorActionPreference = "Stop"
$tokens = $null
$errors = $null

$ast = [System.Management.Automation.Language.Parser]::ParseFile(
    (Resolve-Path -LiteralPath $ScriptPath).Path,
    [ref]$tokens,
    [ref]$errors
)

if ($errors.Count -gt 0) {
    throw "Production script contains syntax errors"
}

$checks = @($ast.EndBlock.Statements | Where-Object {
    $_ -is [System.Management.Automation.Language.TryStatementAst] -and
    $_.Extent.Text -match '\.AntivirusSignatureAge\b'
})

if ($checks.Count -ne 1) {
    throw "Could not uniquely identify signature age check"
}

$check = [scriptblock]::Create($checks[0].Extent.Text)

# Mock Defender without changing Windows settings.
function Get-MpComputerStatus {
    if ($script:mockFailure) {
        throw "Simulated Defender query failure"
    }

    [PSCustomObject]@{
        AntivirusSignatureAge = $script:mockAge
    }
}

# Capture the production check's output.
function Write-Host {
    param(
        [string]$Object,
        [string]$ForegroundColor
    )

    $Object
}

$ok = "[OK] Defender virus definitions are up to date"
$warning = "[WARNING] Your Windows-Defender needs to update"
$errorMessage = "[ERROR] Could not check Signature Age status"

$cases = @(
    @{ Name = "Missing age"; Age = $null; Fail = $false; Expected = $errorMessage }
    @{ Name = "Age 0"; Age = 0; Fail = $false; Expected = $ok }
    @{ Name = "Age 1"; Age = 1; Fail = $false; Expected = $ok }
    @{ Name = "Age 3"; Age = 3; Fail = $false; Expected = $ok }
    @{ Name = "Age 4"; Age = 4; Fail = $false; Expected = $warning }
    @{ Name = "Query failure"; Age = $null; Fail = $true; Expected = $errorMessage }
)

$failed = 0

foreach ($case in $cases) {
    $script:mockAge = $case.Age
    $script:mockFailure = $case.Fail

    $actual = @(& $check)

    if ($actual.Count -eq 1 -and $actual[0] -eq $case.Expected) {
        Write-Output "PASS: $($case.Name)"
    }
    else {
        Write-Output "FAIL: $($case.Name)"
        $failed++
    }
}

Write-Output "$($cases.Count - $failed)/$($cases.Count) tests passed"

if ($failed -gt 0) {
    exit 1
}

exit 0