<#
.SYNOPSIS
    Intune Remediation DETECTION script — reports the installed MDE WSL plug-in version.

.DESCRIPTION
    Report-only inventory script for the Microsoft Defender for Endpoint plug-in for WSL.
    Writes one compact JSON object to STDOUT and always exits 0 so the remediation
    package stays in inventory-only mode (never triggers the remediation script).

    Version resolution priority:
      1. Standard uninstall registry DisplayVersion  (most reliable)
      2. DefenderforEndpointPlug-in.dll ProductVersion
      3. DefenderforEndpointPlug-in.dll FileVersion
      4. "NotFound" if none of the above yield a value

    JSON output fields:
      AppName                 Display name used to locate the uninstall entry
      Installed               bool — true if registry entry OR DLL exists
      Version                 Best resolved version string
      VersionSource           Which resolution path was used
      RegistryDisplayName     Exact DisplayName from uninstall registry
      RegistryDisplayVersion  DisplayVersion from uninstall registry
      RegistryPublisher       Publisher from uninstall registry
      ProductCode             MSI product code GUID (PSChildName)
      DllPath                 Expected DLL path checked
      DllExists               bool — whether the DLL file is present on disk
      DllProductVersion       ProductVersion from DLL file metadata
      DllFileVersion          FileVersion from DLL file metadata
      TimestampUtc            ISO-8601 UTC timestamp of script execution

.INTUNE REMEDIATION CONFIGURATION
    Detection script  : Inventory-MDEWSLPluginVersion.ps1
    Remediation script: Remediate-MDEWSLPluginVersion-NoOp.ps1
    Run as SYSTEM     : Yes
    64-bit PowerShell : Yes
    Signature check   : No

.NOTES
    Maintainer  : Black Forge Security — SOS Group Limited
    Version     : 1.1.0
    Last Updated: 2026-06-15
    Upstream    : dcodev1702/mde-wsl2-intune-setup (Inventory-MDEWSLPluginVersion.ps1)
#>

$ErrorActionPreference  = 'SilentlyContinue'
$ProgressPreference     = 'SilentlyContinue'

$appDisplayName = 'Microsoft Defender for Endpoint plug-in for WSL'
$pluginDllPath  = Join-Path $env:ProgramFiles `
                    'Microsoft Defender for Endpoint plug-in for WSL\plug-in\DefenderforEndpointPlug-in.dll'
$timestampUtc   = (Get-Date).ToUniversalTime().ToString('o')

# ─────────────────────────────────────────────────────────────────────────────
# Helper: normalise registry/file values to clean strings or $null
# ─────────────────────────────────────────────────────────────────────────────
function Get-CleanString {
    param([object]$Value)
    if ($null -eq $Value) { return $null }
    $s = ([string]$Value).Trim()
    if ([string]::IsNullOrWhiteSpace($s)) { return $null }
    return $s
}

# ─────────────────────────────────────────────────────────────────────────────
# Locate the MDE WSL plug-in uninstall registry entry
# Checks both native and WOW6432Node paths to handle edge cases
# ─────────────────────────────────────────────────────────────────────────────
function Get-MDEWSLPluginUninstallEntry {
    $roots = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )

    $entries = foreach ($root in $roots) {
        Get-ItemProperty -Path $root -ErrorAction SilentlyContinue |
            Where-Object {
                $_.DisplayName -eq $appDisplayName -or
                $_.DisplayName -like '*Defender*Endpoint*plug-in*WSL*'
            }
    }

    # Prefer exact name match
    $exact = $entries | Where-Object { $_.DisplayName -eq $appDisplayName } | Select-Object -First 1
    if ($exact) { return $exact }
    return ($entries | Select-Object -First 1)
}

# ─────────────────────────────────────────────────────────────────────────────
# Collect data
# ─────────────────────────────────────────────────────────────────────────────
$uninstallEntry         = Get-MDEWSLPluginUninstallEntry
$registryDisplayVersion = Get-CleanString $uninstallEntry.DisplayVersion
$registryDisplayName    = Get-CleanString $uninstallEntry.DisplayName
$registryPublisher      = Get-CleanString $uninstallEntry.Publisher
$productCode            = Get-CleanString $uninstallEntry.PSChildName

$dllExists         = Test-Path -LiteralPath $pluginDllPath -PathType Leaf
$dllFileVersion    = $null
$dllProductVersion = $null

if ($dllExists) {
    $vi                = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($pluginDllPath)
    $dllFileVersion    = Get-CleanString $vi.FileVersion
    $dllProductVersion = Get-CleanString $vi.ProductVersion
}

# ─────────────────────────────────────────────────────────────────────────────
# Resolve best version with fallback chain
# ─────────────────────────────────────────────────────────────────────────────
$reportedVersion = $registryDisplayVersion
$versionSource   = 'UninstallRegistry'

if ([string]::IsNullOrWhiteSpace($reportedVersion)) {
    $reportedVersion = $dllProductVersion
    $versionSource   = 'DllProductVersion'
}

if ([string]::IsNullOrWhiteSpace($reportedVersion)) {
    $reportedVersion = $dllFileVersion
    $versionSource   = 'DllFileVersion'
}

if ([string]::IsNullOrWhiteSpace($reportedVersion)) {
    $versionSource = 'NotFound'
}

# ─────────────────────────────────────────────────────────────────────────────
# Emit compact JSON for Intune remediation inventory
# ─────────────────────────────────────────────────────────────────────────────
$result = [ordered]@{
    AppName                 = $appDisplayName
    Installed               = [bool]($uninstallEntry -or $dllExists)
    Version                 = $reportedVersion
    VersionSource           = $versionSource
    RegistryDisplayName     = $registryDisplayName
    RegistryDisplayVersion  = $registryDisplayVersion
    RegistryPublisher       = $registryPublisher
    ProductCode             = $productCode
    DllPath                 = $pluginDllPath
    DllExists               = $dllExists
    DllProductVersion       = $dllProductVersion
    DllFileVersion          = $dllFileVersion
    TimestampUtc            = $timestampUtc
}

$result | ConvertTo-Json -Compress -Depth 4

exit 0
