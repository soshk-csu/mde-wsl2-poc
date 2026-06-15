# 🛡️ MDE WSL2 Plug-in Deployment via Microsoft Intune

**Cyber Security Unit · SOS Group Limited**

> Deploy the Microsoft Defender for Endpoint plug-in for Windows Subsystem for Linux 2 (WSL2) automatically — only to devices that actually need it — using a single Intune Win32 app with a WSL-aware requirement script.

---

## The problem this solves

WSL2 runs full Linux distributions inside an isolated hypervisor-backed VM on Windows. A Windows endpoint can be fully onboarded to Microsoft Defender for Endpoint (MDE) while the Linux environment inside WSL2 remains completely invisible — no process telemetry, no file events, no network visibility — until the MDE WSL2 plug-in is installed.

Attackers increasingly abuse this gap by dropping Linux-native ELF binaries inside WSL2 to execute payloads that bypass Windows AV and EDR telemetry entirely.

This repo closes that gap using Intune's Win32 app model. Non-WSL2 devices stay untouched (`Not Applicable`). WSL2 devices with a live MDE sensor receive the plug-in silently and automatically.

---

## 📁 Repository layout

```
.
├── README.md                          ← You are here
├── DEPLOYMENT-CHECKLIST.md            ← Step-by-step build checklist
├── TROUBLESHOOTING.md                 ← Common failure modes and fixes
├── CHANGELOG.md                       ← Version history
├── scripts/
│   ├── Detect-WSL2.ps1                ← Intune Win32 requirement script (WSL2 + MDE gating)
│   ├── Inventory-MDEWSLPluginVersion.ps1  ← Intune remediation detection (version reporting)
│   └── Remediate-MDEWSLPluginVersion-NoOp.ps1  ← No-op paired remediation script
└── docs/
    ├── architecture.md                ← How the components fit together
    ├── advanced-hunting-queries.md    ← KQL queries for Defender XDR
    └── poc-validation-checklist.md    ← POC sign-off criteria
```

> **Not included in this repo:** the downloaded MSI, `IntuneWinAppUtil.exe`, generated `.intunewin` files, tenant-specific evidence, or any secrets.

---

## ✅ Prerequisites

| Requirement | Detail |
|---|---|
| Microsoft Intune | Administrator access or App Manager role |
| MDE Plan 2 | Host must be onboarded before plug-in deploys (enforced by requirement script) |
| Windows Version | Windows 10 2004 (Build 19041)+ or Windows 11, x64 only |
| WSL Version | `2.0.7.0` or later with at least one active WSL2 distribution |
| Entra Device Group | Target group for the Win32 app Required assignment |
| Nested Virtualisation | Must be enabled on VMs before WSL2 can function |

**Quick endpoint checks before you start:**

```powershell
# Confirm WSL version
wsl --version

# List distros and their WSL version (must show VERSION 2)
wsl --list --verbose

# Confirm MDE Sense service is running
sc.exe query Sense

# Inside WSL — confirm distro identity
lsb_release -a
```

---

## 🧭 How it works

```
Intune Win32 App
        │
        ▼
  Requirement script runs in SYSTEM context
  [Detect-WSL2.ps1]
        │
        ├─ WSL2 present?  ─── No ──▶  Not Applicable (skip device)
        │   (Group A or B)
        │
        └─ MDE host onboarded + Sense running?  ─── No ──▶  Not Applicable
                │
                Yes
                │
                ▼
        Output: "WSL2_Detected"
                │
                ▼
        Intune delivers DefenderPlugin MSI
        msiexec /i "DefenderPlugin-x64-<version>.msi" /qn /norestart
                │
                ▼
        Detection rule confirms DLL exists:
        %ProgramFiles%\Microsoft Defender for Endpoint plug-in for WSL\plug-in\
        DefenderforEndpointPlug-in.dll
                │
                ▼
        Status: Installed ✅
        WSL2 distro appears in Defender XDR as logical device tagged [WSL2]
```

### Key design decisions

- **Requirement script, not dynamic group** — A custom script requirement keeps your target assignment group simple (e.g. All Windows Devices) while eligibility logic stays in code and version-controlled here.
- **File detection over MSI product code** — Windows Update can service the plug-in and change the MSI product code. The DLL path is stable across servicing events.
- **MDE readiness gate** — The requirement script blocks install until `OnboardingState = 1` and the `Sense` service is running. This enforces correct install ordering and avoids deploying the plug-in onto unenrolled endpoints.

---

## 📦 Step 1 — Download the plug-in MSI

1. Open [https://security.microsoft.com](https://security.microsoft.com)
2. Go to **Settings → Endpoints → Onboarding**
3. Select OS: **Windows Subsystem for Linux 2 (plug-in)**
4. Download `DefenderPlugin-x64-<version>.msi` to a clean source folder

> ⚠️ **Critical:** `DefenderPlugin-x64-<version>.msi` is the Defender security plug-in. Do NOT use `IntuneWSLPluginInstaller.msi` — that is the separate Intune WSL compliance plug-in. Packaging the wrong MSI is the most common deployment error.

---

## 📦 Step 2 — Package as an Intune Win32 app

Download the [Microsoft Win32 Content Prep Tool](https://github.com/microsoft/Microsoft-Win32-Content-Prep-Tool/releases) and run:

```powershell
$PluginMsi = 'DefenderPlugin-x64-1.25.825.2.msi'   # update to your downloaded version
.\IntuneWinAppUtil.exe `
    -c C:\IntuneSource\MDE-WSL-Plugin `
    -s $PluginMsi `
    -o C:\IntuneOutput
```

> 💡 Keep the source folder limited to this single MSI. Everything in the source folder gets packaged into the `.intunewin` payload.

Upload the output `C:\IntuneOutput\DefenderPlugin-x64-<version>.intunewin` to Intune.

---

## 🧩 Step 3 — Create the Win32 app in Intune

Go to **Apps → Windows → Add → Windows app (Win32)** and upload the `.intunewin` file.

### App information

| Field | Value |
|---|---|
| Name | `Microsoft Defender for Endpoint plug-in for WSL` |
| Publisher | `Microsoft Defender` |
| Category | Security |
| Description | Installs the MDE plug-in for WSL2 on Windows devices where WSL2 is present and the host MDE sensor is onboarded. |

### Program (install / uninstall commands)

```
Install command:    msiexec /i "DefenderPlugin-x64-<version>.msi" /qn /norestart
Uninstall command:  msiexec /x "DefenderPlugin-x64-<version>.msi" /qn /norestart
Install behavior:   System
Restart behavior:   No specific action
```

> ⚠️ The MSI filename in the install/uninstall commands **must exactly match** the filename you packaged into the `.intunewin` file.

### Requirements

Built-in requirements:

```
Operating system architecture:  x64
Minimum operating system:       Windows 10 2004
```

Custom script requirement:

| Setting | Value |
|---|---|
| Script | `scripts/Detect-WSL2.ps1` |
| Run script as 32-bit process on 64-bit clients | No |
| Enforce script signature check | No |
| Select output data type | String |
| Operator | Equals |
| Value | `WSL2_Detected` |

> ⚠️ The value `WSL2_Detected` is **case-sensitive and whitespace-sensitive**. Any variation causes the app to remain `Not Applicable`.

### Detection rules

Use a **file** detection rule — not MSI product code:

| Setting | Value |
|---|---|
| Rule type | File |
| Path | `%ProgramFiles%\Microsoft Defender for Endpoint plug-in for WSL\plug-in` |
| File or folder | `DefenderforEndpointPlug-in.dll` |
| Detection method | File or folder exists |

> 💡 Windows Update can service the plug-in and change the MSI product code. The DLL path is stable across servicing events. Always prefer the file rule.

### Assignments

Assign as **Required** to your target Entra device group. The requirement script handles WSL2 eligibility within that population — non-WSL2 devices receive `Not Applicable` automatically.

---

## 🔎 Step 4 — Validate Intune installation

After the next Intune Management Extension (IME) check-in (up to 8 hours, or trigger manually from Company Portal), the install status should report installed devices.

**On the endpoint:**

```powershell
# Confirm the plug-in DLL exists
Test-Path "$env:ProgramFiles\Microsoft Defender for Endpoint plug-in for WSL\plug-in\DefenderforEndpointPlug-in.dll"

# Run the plug-in health check
Set-Location "$env:ProgramFiles\Microsoft Defender for Endpoint plug-in for WSL\tools"
.\healthcheck.exe
```

> 💡 If `healthcheck.exe` reports `Waiting for telemetry`, launch the WSL distro once (`wsl`), wait ~5 minutes, then re-run.

**Verify the requirement script locally (run as SYSTEM):**

```powershell
# Using PsExec to replicate SYSTEM context
psexec -s -i powershell.exe -ExecutionPolicy Bypass -File .\scripts\Detect-WSL2.ps1
# Expected output: WSL2_Detected
```

**IME log filtering:**

```powershell
Select-String `
    -Path 'C:\ProgramData\Microsoft\IntuneManagementExtension\Logs\IntuneManagementExtension.log' `
    -Pattern 'WSL'
```

---

## 🛰️ Step 5 — Validate Microsoft Defender XDR visibility

After plug-in initialisation, the WSL2 environment should appear in Microsoft Defender XDR as a separate logical device tagged `WSL2`, linked back to the Windows host via `HostDeviceId`.

1. Open [https://security.microsoft.com](https://security.microsoft.com)
2. Go to **Assets → Devices**
3. Filter by host name or the `WSL2` device tag

> 💡 Allow up to 30 minutes for the WSL2 logical device to propagate after first WSL session post-install.

---

## 🔍 Advanced Hunting — Coverage gap query

Find Windows devices with WSL2 activity but no MDE WSL plug-in in software inventory:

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

Devices returned = WSL2 active, plug-in missing = priority deployment targets.

Additional queries in [`docs/advanced-hunting-queries.md`](docs/advanced-hunting-queries.md).

---

## 📊 Optional: Inventory & version reporting

The `scripts/` directory includes an Intune Remediation pair for ongoing plug-in version visibility:

| Script | Purpose |
|---|---|
| `Inventory-MDEWSLPluginVersion.ps1` | Detection: emits installed plug-in version as compact JSON |
| `Remediate-MDEWSLPluginVersion-NoOp.ps1` | No-op remediation required by Intune for paired detection scripts |

**Deploy as an Intune Remediation:**

1. **Devices → Scripts and remediations → Remediations → Create**
2. Detection script: `Inventory-MDEWSLPluginVersion.ps1`
3. Remediation script: `Remediate-MDEWSLPluginVersion-NoOp.ps1`
4. Run as SYSTEM, 64-bit PowerShell, no signature check
5. Assign to the same device group as the Win32 app
6. Review output: **Devices → Monitor → Remediation report**

---

## ⚠️ Common issues

| Symptom | Fix |
|---|---|
| App shows `Not Applicable` for all devices | Check requirement script output data type = String, operator = Equals, value = `WSL2_Detected` (exact). Run script in SYSTEM context locally to test. |
| Wrong MSI packaged | Repackage using `DefenderPlugin-x64-<version>.msi` from Defender portal. Not `IntuneWSLPluginInstaller.msi`. |
| WSL installed but no distro launched | Launch any distro once: `wsl --install Ubuntu` or just `wsl`. Group A in Detect-WSL2.ps1 catches pre-launch state but telemetry needs at least one session. |
| WSL version older than 2.0.7.0 | Run `wsl --update` from an elevated prompt, or push the WSL Store app update via Intune. |
| `Sense` service not running / host not onboarded | Confirm MDE host onboarding: `sc query Sense`. Requirement script deliberately blocks plug-in until sensor is live. |
| Custom WSL kernel configured | Microsoft does not support the MDE WSL2 plug-in with custom kernels. Reset to the default kernel. |
| WSL2 device not appearing in Defender XDR | Allow up to 30 min after first WSL session post-install. Ensure at least one distro was launched. |
| `healthcheck.exe` reports `Waiting for telemetry` | Launch the WSL distro (`wsl`), wait ~5 min, re-run. Normal on first initialisation. |

See [`TROUBLESHOOTING.md`](TROUBLESHOOTING.md) for deeper diagnostics.

---

## 📚 References

- [MDE plug-in for WSL — Microsoft Learn](https://learn.microsoft.com/en-us/defender-endpoint/mde-plugin-wsl)
- [What is Windows Subsystem for Linux?](https://learn.microsoft.com/en-us/windows/wsl/about)
- [Win32 app management in Microsoft Intune](https://learn.microsoft.com/en-us/intune/app-management/deployment/win32)
- [Prepare Win32 app content for upload](https://learn.microsoft.com/en-us/intune/app-management/deployment/create-win32-package)
- [Microsoft Win32 Content Prep Tool](https://github.com/microsoft/Microsoft-Win32-Content-Prep-Tool)
- [Manage WSL settings with Microsoft Intune](https://learn.microsoft.com/en-us/windows/wsl/intune)
- [Upstream reference: dcodev1702/mde-wsl2-intune-setup](https://github.com/dcodev1702/mde-wsl2-intune-setup)

---

## 🏢 About

**Cyber Security Unit** is the managed security services division of **SOS Group Limited**, a Hong Kong-based MSSP delivering Microsoft-centric SOC, endpoint security, and security engineering services to enterprise customers across Hong Kong.

This repository is maintained by the Cyber Security Unit engineering team as an internal delivery accelerator for MDE WSL2 POC and production deployments.

---