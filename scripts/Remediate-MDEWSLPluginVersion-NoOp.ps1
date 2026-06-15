<#
.SYNOPSIS
    Intune Remediation REMEDIATION script — no-op placeholder.

.DESCRIPTION
    This script intentionally does nothing.

    Intune Remediations require a paired remediation script when a detection script
    is deployed. Because Inventory-MDEWSLPluginVersion.ps1 always exits 0 (compliant),
    the remediation script is never executed — but Intune requires it to exist.

    Installation of the MDE WSL2 plug-in is handled exclusively by the Win32 app
    (DefenderPlugin-x64-<version>.intunewin). Do not use this remediation pair
    for deployment.

.NOTES
    Maintainer  : Black Forge Security — SOS Group Limited
    Version     : 1.0.0
    Last Updated: 2026-06-15
    Upstream    : dcodev1702/mde-wsl2-intune-setup (Remediate-MDEWSLPluginVersion-NoOp.ps1)
#>

exit 0
