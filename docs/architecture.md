# Architecture — MDE WSL2 Plug-in Deployment

**Black Forge Security · SOS Group Limited**

---

## Overview

The deployment uses Microsoft Intune's Win32 app model to deliver the Microsoft Defender for Endpoint (MDE) WSL2 plug-in exclusively to Windows endpoints where WSL2 is present and the MDE Windows sensor is already active. Every component is Windows-side — nothing is installed inside the Linux distribution itself.

---

## Component map

```
┌─────────────────────────────────────────────────────────────────────────────┐
│  Microsoft Intune (Cloud)                                                   │
│                                                                             │
│  ┌──────────────────────────────────────────────────────┐                  │
│  │  Win32 App: MDE plug-in for WSL                      │                  │
│  │                                                      │                  │
│  │  App payload:    DefenderPlugin-x64-<ver>.intunewin  │                  │
│  │  Install cmd:    msiexec /i ... /qn /norestart       │                  │
│  │  Requirement:    Detect-WSL2.ps1 → "WSL2_Detected"  │                  │
│  │  Detection:      DLL file exists at known path       │                  │
│  │  Assignment:     Required → Entra Device Group       │                  │
│  └──────────────────────────────────────────────────────┘                  │
│                                                                             │
│  ┌──────────────────────────────────────────────────────┐                  │
│  │  Remediation (optional): Inventory plug-in version   │                  │
│  │  Detection:  Inventory-MDEWSLPluginVersion.ps1       │                  │
│  │  Remediation: Remediate-MDEWSLPluginVersion-NoOp.ps1 │                 │
│  └──────────────────────────────────────────────────────┘                  │
└─────────────────────────────────────────────────────────────────────────────┘
                         │
                         │  Intune Management Extension (IME)
                         ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│  Windows Endpoint (x64)                                                     │
│                                                                             │
│  ┌─────────────────────┐    ┌────────────────────────────────────────────┐ │
│  │  Windows Host       │    │  MDE Windows Sensor                        │ │
│  │                     │    │                                            │ │
│  │  Intune Management  │    │  Service: Sense (must be Running)          │ │
│  │  Extension (IME)    │    │  OnboardingState: 1 (must be onboarded)    │ │
│  │                     │    │  Sends Windows telemetry to Defender XDR   │ │
│  └──────────┬──────────┘    └──────────────────┬─────────────────────────┘ │
│             │                                  │                            │
│             │  1. Runs Detect-WSL2.ps1         │                            │
│             │     as SYSTEM                    │                            │
│             │                                  │                            │
│             │  2. Script checks:               │                            │
│             │     - WSL2 features/distro       │                            │
│             │     - OnboardingState = 1        │                            │
│             │     - Sense = Running            │                            │
│             │                                  │                            │
│             │  3. If both true → emit          │                            │
│             │     "WSL2_Detected"              │                            │
│             │                                  │                            │
│             │  4. Intune delivers MSI          │                            │
│             │     msiexec /i ... /qn           │                            │
│             │                                  │                            │
│  ┌──────────▼──────────────────────────────────▼─────────────────────────┐ │
│  │  MDE WSL2 Plug-in (installed by MSI)                                  │ │
│  │                                                                       │ │
│  │  %ProgramFiles%\Microsoft Defender for Endpoint plug-in for WSL\      │ │
│  │  ├── plug-in\DefenderforEndpointPlug-in.dll   ← detection target      │ │
│  │  └── tools\healthcheck.exe                    ← validation utility    │ │
│  │                                                                       │ │
│  │  Bridges the WSL2 hypervisor boundary                                 │ │
│  │  Intercepts Linux kernel events from WSL2 VM                          │ │
│  │  Forwards process / file / network telemetry to Windows MDE sensor    │ │
│  └──────────────────────────────────────────────────────┬────────────────┘ │
│                                                         │                   │
│  ┌──────────────────────────────────────────────────────▼────────────────┐ │
│  │  WSL2 (Hyper-V Lightweight VM)                                        │ │
│  │                                                                       │ │
│  │  Distro: Ubuntu / Debian / etc.                                       │ │
│  │  Linux kernel — events intercepted by plug-in at hypervisor boundary  │ │
│  │                                                                       │ │
│  │  ⚠ No agent installed inside the distro — Windows-side only          │ │
│  └───────────────────────────────────────────────────────────────────────┘ │
└─────────────────────────────────────────────────────────────────────────────┘
                         │
                         │  Unified telemetry (Windows + WSL2)
                         ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│  Microsoft Defender XDR                                                     │
│                                                                             │
│  Assets → Devices                                                           │
│  ├── <hostname> (Windows)          ← existing onboarded host               │
│  └── <hostname>_wsl (WSL2)         ← new logical device, tag: WSL2         │
│       └── HostDeviceId → <hostname>                                         │
│                                                                             │
│  Advanced Hunting tables populated:                                         │
│  ├── DeviceProcessEvents    (Linux process telemetry)                       │
│  ├── DeviceFileEvents       (Linux file telemetry)                          │
│  ├── DeviceNetworkEvents    (Linux network telemetry)                       │
│  └── DeviceTvmSoftwareInventory (plug-in version)                           │
└─────────────────────────────────────────────────────────────────────────────┘
```

---

## Requirement script logic — Detect-WSL2.ps1

The script must return `WSL2_Detected` for Intune to deliver the MSI. It evaluates two independent detection groups plus an MDE readiness gate. All conditions are evaluated in SYSTEM context.

### WSL2 detection: Group A — Feature-level

All three sub-conditions must be true:

```
Virtual Machine Platform feature = Enabled
AND
(WSL Windows feature = Enabled OR Store WSL app installed)
AND
wsl.exe binary present (System32 or %ProgramFiles%\WSL)
```

**Why this matters:** Catches devices where WSL is installed but no distro has ever been launched. Without Group A, a freshly configured developer device would be missed until a user manually runs `wsl` for the first time.

### WSL2 detection: Group B — Registered distro

```
At least one GUID subkey found under:
  HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Lxss
  OR any loaded user hive ...\CurrentVersion\Lxss
```

**Why this matters:** Confirms an actual distro is registered. The script searches both the machine hive (system-installed distros) and any currently loaded user hives (user-installed distros). `Group A OR Group B` = WSL2 present.

### MDE readiness gate

Both must be true:

```
HKLM:\SOFTWARE\Microsoft\Windows Advanced Threat Protection\Status
  → OnboardingState = 1
AND
Get-Service Sense → Status = Running
```

**Why this gate exists:** The WSL2 plug-in relies on the Windows MDE sensor to forward its telemetry. Deploying the plug-in before the host sensor is active results in silent telemetry failure. The gate enforces correct install ordering: MDE host sensor first, WSL2 plug-in second.

### Output

```
if (WSL2Present AND MDEReady) → Write-Output "WSL2_Detected"
else                          → (silence) → Intune: Not Applicable
```

---

## Detection rule — why file over MSI product code

Intune Win32 app detection supports two common methods:

| Method | Risk |
|---|---|
| MSI product code (GUID) | Windows Update can service the MDE WSL plug-in in-place, changing the product code GUID while leaving the plug-in fully healthy on disk. After an update, Intune would see the old GUID gone and attempt to reinstall — creating unnecessary churn. |
| File exists (DLL path) | The DLL path is stable across MSI servicing events. If the DLL exists, the plug-in is installed regardless of which MSI version put it there. |

**Detection target:**
```
%ProgramFiles%\Microsoft Defender for Endpoint plug-in for WSL\plug-in\DefenderforEndpointPlug-in.dll
```

---

## Why no dynamic Entra group for WSL2 devices

An alternative design would use a dynamic Entra device group filtered on a WSL2 attribute, assigning the app as Required to that group with no custom requirement script. This approach is not used here for two reasons:

1. **No native Entra attribute for WSL2 presence.** There is no `extension_WSL2Enabled` or equivalent attribute populated by Intune or Entra for WSL2 state. A dynamic group would require a custom device attribute populated by a separate Intune script — adding complexity with no benefit.

2. **The requirement script is already the authoritative gate.** Keeping eligibility logic in a versioned PowerShell script (in this repo) is more auditable, easier to test in SYSTEM context locally, and more portable across tenants than a custom dynamic group rule.

The recommended pattern is a broad assignment target (e.g. All Windows Devices, or a general Windows workstation group) with the requirement script handling all eligibility decisions.

---

## Telemetry flow — what the plug-in captures

Once installed and initialised, the MDE WSL2 plug-in intercepts Linux kernel events at the hypervisor boundary and forwards them through the Windows MDE sensor:

| Telemetry type | Defender XDR table | Notes |
|---|---|---|
| Linux process creation / termination | `DeviceProcessEvents` | ELF binary execution, bash commands, scripts |
| Linux file create / modify / delete | `DeviceFileEvents` | Filesystem activity inside the distro |
| Linux network connections | `DeviceNetworkEvents` | Outbound and inbound connections from distro |
| Software inventory | `DeviceTvmSoftwareInventory` | Packages installed inside the distro (apt, dpkg, etc.) |

The WSL2 distro appears as a separate logical device in Defender XDR (`DeviceName` typically `<hostname>_wsl`) tagged `WSL2`, linked to the Windows host via the `HostDeviceId` field.

---

## Supported distros

As of the MDE WSL2 plug-in documentation (Microsoft Learn, 2025):

| Distribution | Versions |
|---|---|
| Ubuntu | 20.04 LTS, 22.04 LTS, 24.04 LTS |
| Debian | 11 (Bullseye), 12 (Bookworm) |

Custom kernels and unsupported distro versions are explicitly not supported by Microsoft.
