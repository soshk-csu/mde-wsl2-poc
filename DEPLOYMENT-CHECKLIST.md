# Deployment Checklist — MDE WSL2 Plug-in via Intune

**Black Forge Security · SOS Group Limited**

Use this checklist for every new tenant deployment or POC engagement. Tick off each item in order.

---

## Phase 1 — Prerequisites

- [ ] Confirm Windows host is enrolled in Microsoft Intune
- [ ] Confirm Windows host is onboarded to Microsoft Defender for Endpoint (Plan 2)
- [ ] Verify `Sense` service is running: `sc.exe query Sense`
- [ ] Confirm WSL2 is installed: `wsl --version` (must be ≥ 2.0.7.0)
- [ ] Confirm at least one WSL2 distro is registered: `wsl --list --verbose` (VERSION must show 2)
- [ ] Confirm target device is x64 architecture
- [ ] Confirm a Microsoft Entra device group exists for the assignment target
- [ ] For VMs: confirm nested virtualisation is enabled before proceeding

---

## Phase 2 — Package the MSI

- [ ] Download `DefenderPlugin-x64-<version>.msi` from Defender portal → Settings → Endpoints → Onboarding → WSL2 (plug-in)
- [ ] Confirm the downloaded file is `DefenderPlugin-x64-*.msi` **NOT** `IntuneWSLPluginInstaller.msi`
- [ ] Create clean source folder — one MSI file only (e.g. `C:\IntuneSource\MDE-WSL-Plugin\`)
- [ ] Download `IntuneWinAppUtil.exe` from https://github.com/microsoft/Microsoft-Win32-Content-Prep-Tool/releases
- [ ] Run packaging command:
  ```powershell
  .\IntuneWinAppUtil.exe -c C:\IntuneSource\MDE-WSL-Plugin -s DefenderPlugin-x64-<version>.msi -o C:\IntuneOutput
  ```
- [ ] Confirm `.intunewin` file was created in `C:\IntuneOutput\`

---

## Phase 3 — Create Win32 App in Intune

- [ ] Open Intune admin centre → Apps → Windows → Add → Windows app (Win32)
- [ ] Upload `.intunewin` file
- [ ] Set **Name**: `Microsoft Defender for Endpoint plug-in for WSL`
- [ ] Set **Publisher**: `Microsoft Defender`
- [ ] Set **Category**: Security
- [ ] Set **Install command**: `msiexec /i "DefenderPlugin-x64-<version>.msi" /qn /norestart`
- [ ] Set **Uninstall command**: `msiexec /x "DefenderPlugin-x64-<version>.msi" /qn /norestart`
- [ ] Set **Install behavior**: System
- [ ] Set **Restart behavior**: No specific action
- [ ] Set built-in requirement: OS architecture = **x64**
- [ ] Set built-in requirement: Minimum OS = **Windows 10 2004**
- [ ] Add custom script requirement: upload `scripts/Detect-WSL2.ps1`
  - Run as 32-bit: **No**
  - Signature check: **No**
  - Output data type: **String**
  - Operator: **Equals**
  - Value: **`WSL2_Detected`** ← exact, case-sensitive, no spaces
- [ ] Add file detection rule:
  - Rule type: **File**
  - Path: `%ProgramFiles%\Microsoft Defender for Endpoint plug-in for WSL\plug-in`
  - File: `DefenderforEndpointPlug-in.dll`
  - Detection method: **File or folder exists**
- [ ] Assign as **Required** to target Entra device group
- [ ] Save and review complete policy definition before publishing

---

## Phase 4 — Validate Installation

- [ ] Wait for IME check-in (up to 8 hours) or trigger sync from Company Portal
- [ ] Confirm Intune app report shows ≥1 installed device
- [ ] On endpoint: confirm DLL exists
  ```powershell
  Test-Path "$env:ProgramFiles\Microsoft Defender for Endpoint plug-in for WSL\plug-in\DefenderforEndpointPlug-in.dll"
  ```
- [ ] On endpoint: run health check
  ```powershell
  Set-Location "$env:ProgramFiles\Microsoft Defender for Endpoint plug-in for WSL\tools"
  .\healthcheck.exe
  ```
- [ ] Launch WSL distro at least once if health check shows `Waiting for telemetry`, then re-run
- [ ] Test requirement script in SYSTEM context; confirm output is `WSL2_Detected`

---

## Phase 5 — Validate Defender XDR Visibility

- [ ] Open https://security.microsoft.com → Assets → Devices
- [ ] Filter by host name — confirm Windows host shows as onboarded
- [ ] Filter by `WSL2` tag — confirm WSL2 logical device appears (allow up to 30 min)
- [ ] Confirm WSL2 logical device links back to Windows host via `HostDeviceId`
- [ ] Run Advanced Hunting coverage gap query — confirm test endpoint returns zero results:
  ```kql
  let WSLDevices =
      DeviceProcessEvents
      | where ActionType == "ProcessCreated"
      | where ProcessVersionInfoOriginalFileName == "wsl.exe"
          and ProcessVersionInfoFileDescription has "Windows Subsystem for Linux"
      | summarize by DeviceName;
  WSLDevices
  | join kind=leftanti (
      DeviceTvmSoftwareInventory
      | where SoftwareName has "microsoft_defender_for_endpoint_plug-in_for_wsl"
      | summarize by DeviceName
  ) on DeviceName
  ```

---

## Phase 6 — Optional: Inventory Reporting

- [ ] Create Intune Remediation: Devices → Scripts and remediations → Remediations → Create
- [ ] Upload detection script: `scripts/Inventory-MDEWSLPluginVersion.ps1`
- [ ] Upload remediation script: `scripts/Remediate-MDEWSLPluginVersion-NoOp.ps1`
- [ ] Set: Run as SYSTEM, 64-bit PowerShell, no signature check
- [ ] Assign to same device group as Win32 app
- [ ] After next check-in: review Devices → Monitor → Remediation report → confirm JSON version output

---

## POC Sign-off

| # | Criteria | Result |
|---|---|---|
| 1 | `Detect-WSL2.ps1` returns `WSL2_Detected` on WSL2-enabled, MDE-onboarded endpoint | Pass / Fail |
| 2 | `Detect-WSL2.ps1` returns nothing (Not Applicable) on endpoint without WSL2 | Pass / Fail |
| 3 | Intune Win32 app shows Installed for ≥1 WSL2-enabled device | Pass / Fail |
| 4 | `DefenderforEndpointPlug-in.dll` exists at expected path on test endpoint | Pass / Fail |
| 5 | `healthcheck.exe` reports healthy after WSL distro launched | Pass / Fail |
| 6 | WSL2 logical device appears in Defender XDR tagged `WSL2` | Pass / Fail |
| 7 | Advanced Hunting coverage gap query returns zero results for test endpoint | Pass / Fail |
| 8 | (Optional) Intune Remediation inventory shows installed version in JSON | Pass / Fail |

**Signed off by:** ___________________________  **Date:** _______________
