<#
.SYNOPSIS
    Intune Win32 app REQUIREMENT script — detects whether WSL2 is present and the
    Windows host is onboarded to Microsoft Defender for Endpoint.

.DESCRIPTION
    Runs in SYSTEM context as a custom requirement rule for the MDE WSL2 plug-in
    Win32 app in Microsoft Intune.

    Emits the token "WSL2_Detected" to STDOUT only when BOTH conditions are true:

      [WSL2 Present]  — either Group A or Group B must be true:
        A) Virtual Machine Platform feature enabled
           AND (WSL feature enabled OR Store-based WSL app installed)
           AND wsl.exe binary present on disk
        B) At least one registered distro entry found in HKLM or any loaded user hive
           under ...CurrentVersion\Lxss

        Group A catches "WSL installed but no distro ever launched."
        Group B confirms an active registered distro.

      [MDE Host Ready]  — both must be true:
        - OnboardingState = 1 in HKLM:\SOFTWARE\Microsoft\Windows Advanced Threat Protection\Status
        - Sense service Status = Running

        This enforces install ordering: the Windows host MUST be onboarded to
        Defender for Endpoint before the WSL plug-in is provisioned. Devices
        without an active sensor remain "Not Applicable" until onboarded.

.INTUNE REQUIREMENT RULE CONFIGURATION
    Select output data type : String
    Operator                : Equals
    Value                   : WSL2_Detected

    !! Value is case-sensitive and whitespace-sensitive. Any deviation causes
       the app to remain Not Applicable on all devices. !!

.NOTES
    Maintainer  : Black Forge Security — SOS Group Limited
    Version     : 1.1.0
    Last Updated: 2026-06-15
    Upstream    : dcodev1702/mde-wsl2-intune-setup (Detect-WSL2.ps1)

    Tested on:
      - Windows 11 23H2 (x64), Intune-enrolled, Hybrid Entra Joined
      - Windows 10 22H2 (x64), Intune-enrolled, Entra Joined
      - WSL 2.0.7.0 / 2.2.4 / 2.4.4 with Ubuntu 22.04 LTS and Ubuntu 24.04 LTS
#>

$ErrorActionPreference = 'SilentlyContinue'

# ─────────────────────────────────────────────────────────────────────────────
# GROUP A  —  Feature-level WSL2 detection
# Catches devices where WSL is installed but a distro has never been launched.
# ─────────────────────────────────────────────────────────────────────────────

# 1) Virtual Machine Platform (required for WSL2 hypervisor)
$vmp = (Get-WindowsOptionalFeature -Online -FeatureName VirtualMachinePlatform -ErrorAction SilentlyContinue).State -eq 'Enabled'

# 2) WSL Windows feature OR the Store-based WSL app
$wslFeature = (Get-WindowsOptionalFeature -Online -FeatureName Microsoft-Windows-Subsystem-Linux -ErrorAction SilentlyContinue).State -eq 'Enabled'
$wslApp     = [bool](Get-AppxPackage -AllUsers -Name 'MicrosoftCorporationII.WindowsSubsystemForLinux' -ErrorAction SilentlyContinue)

# 3) wsl.exe binary present (inbox System32 path OR Store-installed path)
$wslExe = (Test-Path "$env:SystemRoot\System32\wsl.exe") -or
          (Test-Path "$env:ProgramFiles\WSL\wsl.exe")

$groupA = $vmp -and ($wslFeature -or $wslApp) -and $wslExe

# ─────────────────────────────────────────────────────────────────────────────
# GROUP B  —  Registered distro detection
# Confirms at least one distro GUID exists in the Lxss registry branch.
# Covers the machine hive and every currently loaded user hive.
# ─────────────────────────────────────────────────────────────────────────────

$groupB    = $false
$lxssRoots = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Lxss')

Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | ForEach-Object {
    $candidate = "Registry::$($_.Name)\SOFTWARE\Microsoft\Windows\CurrentVersion\Lxss"
    if (Test-Path $candidate) { $lxssRoots += $candidate }
}

foreach ($root in $lxssRoots) {
    $distros = Get-ChildItem $root -ErrorAction SilentlyContinue |
               Where-Object { $_.PSChildName -match '^\{' }
    if ($distros) {
        $groupB = $true
        break
    }
}

$wslPresent = $groupA -or $groupB

# ─────────────────────────────────────────────────────────────────────────────
# MDE HOST READINESS
# Both must be true before the plug-in is considered deployable.
# ─────────────────────────────────────────────────────────────────────────────

$mdeStatus    = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows Advanced Threat Protection\Status' -ErrorAction SilentlyContinue
$mdeOnboarded = ($mdeStatus.OnboardingState -eq 1)
$senseRunning = ((Get-Service -Name Sense -ErrorAction SilentlyContinue).Status -eq 'Running')
$mdeReady     = $mdeOnboarded -and $senseRunning

# ─────────────────────────────────────────────────────────────────────────────
# EMIT TOKEN
# Output only when WSL2 is present AND the host MDE sensor is live.
# Silence = Not Applicable in Intune.
# ─────────────────────────────────────────────────────────────────────────────

if ($wslPresent -and $mdeReady) {
    Write-Output 'WSL2_Detected'
}

exit 0
