@{
    RootModule = 'LicenseReady.psm1'
    ModuleVersion = '1.0.0'
    GUID = '9b4e3a21-6c84-4e51-9a12-7e31c20b4f88'
    Author = 'LicenseReady Contributors'
    CompanyName = 'LicenseReady'
    Copyright = '(c) 2026 LicenseReady Contributors. Licensed under Apache-2.0.'
    Description = 'Windows PowerShell 5.1 wrapper module for the LicenseReady Software License and Vendor Audit Defense CLI.'
    PowerShellVersion = '5.1'
    FunctionsToExport = @(
        'Invoke-LicenseReadyScan',
        'Invoke-LicenseReadyDemo',
        'Compare-LicenseReadyScans',
        'Test-LicenseReadyHealth',
        'Invoke-LicenseReadyRemediation'
    )
}
