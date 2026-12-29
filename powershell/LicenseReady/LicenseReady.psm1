# LicenseReady Windows PowerShell 5.1 Module

function Invoke-LicenseReadyScan {
    [CmdletBinding()]
    param(
        [string]$Path = ".",
        [string]$SaasManifest = "",
        [int]$EmployeeCount = 500,
        [string]$Exceptions = "",
        [string]$OutputDir = "reports",
        [ValidateSet("", "CRITICAL", "HIGH", "MEDIUM", "LOW")]
        [string]$FailOn = ""
    )

    $argsList = @("-m", "licenseready", "scan", "--path", $Path, "--employee-count", $EmployeeCount, "--output-dir", $OutputDir)
    if ($SaasManifest) { $argsList += @("--saas-manifest", $SaasManifest) }
    if ($Exceptions)   { $argsList += @("--exceptions", $Exceptions) }
    if ($FailOn)       { $argsList += @("--fail-on", $FailOn) }

    & python @argsList
    if ($LASTEXITCODE -ne 0) {
        Write-Warning "LicenseReady scan exited with code $LASTEXITCODE"
    }
}

function Invoke-LicenseReadyDemo {
    [CmdletBinding()]
    param(
        [int]$EmployeeCount = 1200,
        [string]$OutputDir = "reports"
    )
    & python -m licenseready demo --employee-count $EmployeeCount --output-dir $OutputDir
}

function Compare-LicenseReadyScans {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][string]$Baseline,
        [Parameter(Mandatory=$true)][string]$Current,
        [string]$Output = ""
    )
    $argsList = @("-m", "licenseready", "diff", "--baseline", $Baseline, "--current", $Current)
    if ($Output) { $argsList += @("--output", $Output) }
    & python @argsList
}

function Test-LicenseReadyHealth {
    [CmdletBinding()]
    param()
    & python -m licenseready doctor
}

function Invoke-LicenseReadyRemediation {
    [CmdletBinding()]
    param(
        [string]$Path = ".",
        [switch]$Apply,
        [string]$Approver = "",
        [string]$Ticket = "",
        [string]$RollbackManifest = ""
    )
    if ($RollbackManifest) {
        & python -m licenseready remediate --rollback $RollbackManifest
        return
    }
    $argsList = @("-m", "licenseready", "remediate", "--path", $Path)
    if ($Apply) {
        $argsList += @("--apply", "--approver", $Approver, "--ticket", $Ticket)
    }
    & python @argsList
}

Export-ModuleMember -Function Invoke-LicenseReadyScan, Invoke-LicenseReadyDemo, Compare-LicenseReadyScans, Test-LicenseReadyHealth, Invoke-LicenseReadyRemediation
