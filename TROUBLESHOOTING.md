# Troubleshooting Guide — MDE WSL2 Plug-in via Intune

**Black Forge Security · SOS Group Limited**

---

## Diagnostic decision tree

```
App shows "Not Applicable" for all devices?
    └─ Is the requirement script assigned correctly?
        └─ Is the output data type "String", operator "Equals", value "WSL2_Detected"?
            └─ Run Detect-WSL2.ps1 in SYSTEM context on test device
                └─ Returns "WSL2_Detected"?  Yes → Intune config issue
                                             No  → WSL2 or MDE not ready on endpoint

App shows "Failed"?
    └─ Check IME log: C:\ProgramData\Microsoft\IntuneManagementExtension\Logs\
    └─ Was the correct MSI packaged? (DefenderPlugin-x64-*.msi, not IntuneWSLPluginInstaller.msi)
    └─ Does install command match the MSI filename in the .intunewin package exactly?

App shows "Installed" but healthcheck.exe reports issues?
    └─ Has the WSL distro been launched at least once since plug-in installed?
    └─ Is the Sense service running? sc query Sense
    └─ Is the Windows host still showing as onboarded in Defender XDR?

WSL2 logical device not appearing in Defender XDR?
    └─ Allow up to 30 minutes after first WSL session
    └─ Confirm healthcheck.exe reports healthy
    └─ Check distro launched: wsl --list --running
```

---

## Issue reference

### App shows "Not Applicable" for all devices

**Most likely cause:** Requirement script misconfiguration in Intune.

**Check:**
1. Open the Win32 app in Intune → Requirements → Custom script requirement
2. Confirm:
   - Script: `Detect-WSL2.ps1` uploaded
   - Output data type: **String** (not Integer, not Boolean)
   - Operator: **Equals**
   - Value: **`WSL2_Detected`** — no leading/trailing spaces, capital W and S and L, underscore, capital D

3. Run the script in SYSTEM context on a known-WSL2 device to confirm local output:
   ```powershell
   # Using PsExec64 to replicate SYSTEM context
   PsExec64.exe -s -i powershell.exe -ExecutionPolicy Bypass -File "C:\path\to\Detect-WSL2.ps1"
   ```
   Expected output: `WSL2_Detected`

4. If the script outputs nothing, the device either:
   - Has no WSL2 installed (expected — Not Applicable is correct)
   - Has WSL2 but the Sense service is not running / MDE not onboarded

---

### Wrong MSI packaged

**Symptom:** Install fails silently, or the wrong product installs.

**Fix:**
1. From the Defender portal: Settings → Endpoints → Onboarding → OS = **Windows Subsystem for Linux 2 (plug-in)**
2. The correct file is `DefenderPlugin-x64-<version>.msi`
3. `IntuneWSLPluginInstaller.msi` is the **Intune WSL compliance plug-in** — a completely different product
4. If you packaged the wrong MSI, delete the Win32 app in Intune, repackage with the correct MSI, and re-upload

---

### WSL installed but no distro ever launched

**Symptom:** `Detect-WSL2.ps1` Group A detects WSL features, but telemetry is incomplete.

**Behaviour:** Group A in the requirement script will still detect WSL and return `WSL2_Detected` — the plug-in will install. However, `healthcheck.exe` may report `Waiting for telemetry` until the distro is launched at least once.

**Fix:**
```powershell
# Launch default distro
wsl

# Or install Ubuntu if no distro registered yet
wsl --install Ubuntu
```
Wait ~5 minutes after first launch, then re-run `healthcheck.exe`.

---

### WSL version older than 2.0.7.0

**Symptom:** Plug-in installs but does not function correctly; telemetry absent.

**Check:**
```powershell
wsl --version
# Look for: WSL version: 2.x.x.x — must be 2.0.7.0 or later
```

**Fix (interactive):**
```powershell
wsl --update
```

**Fix (via Intune):** Push the WSL Store app update via a separate Win32 app or PowerShell script targeted at the same device group.

---

### MDE host not onboarded / Sense service not running

**Symptom:** `Detect-WSL2.ps1` returns nothing even though WSL2 is present.

**Check:**
```powershell
# Service status
sc.exe query Sense

# Registry onboarding state (must = 1)
Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows Advanced Threat Protection\Status' | Select OnboardingState
```

**Fix:**
- Confirm the MDE onboarding package has been deployed to this device
- Confirm the Intune MDE connector is configured for this tenant
- If Sense is stopped: `Start-Service Sense` (or investigate why it stopped)
- The requirement script intentionally blocks plug-in install until the sensor is live — this is by design

---

### Custom WSL kernel configured

**Symptom:** Plug-in installs but generates errors; telemetry unreliable.

**Context:** Microsoft explicitly does not support the MDE WSL2 plug-in when a custom WSL kernel is configured.

**Check:**
```powershell
# Check for custom kernel configuration
Get-Content "$env:USERPROFILE\.wslconfig" -ErrorAction SilentlyContinue
# Look for: kernel = <path>
```

**Fix:** Remove the custom kernel entry from `.wslconfig` and restart WSL:
```powershell
wsl --shutdown
```

---

### WSL2 logical device not appearing in Defender XDR

**Symptom:** Plug-in health check reports healthy but no `WSL2`-tagged device in Assets → Devices.

**Checklist:**
1. Has the WSL distro been launched at least once since plug-in installation?
2. Has 30 minutes elapsed? Microsoft documents up to 30 min propagation delay.
3. Is the Windows host itself showing as onboarded and active in Defender XDR?
4. Filter Devices by the `WSL2` tag (not just by device name)

**Advanced Hunting — check for recent WSL2 telemetry:**
```kql
DeviceProcessEvents
| where DeviceName == "<your-test-device>"
| where ProcessVersionInfoOriginalFileName == "wsl.exe"
| project Timestamp, DeviceName, ProcessCommandLine, InitiatingProcessFileName
| sort by Timestamp desc
| take 20
```

If this returns results, WSL activity is being captured by MDE on the Windows side. The WSL2 logical device may still be propagating.

---

### healthcheck.exe reports "Waiting for telemetry"

**Cause:** Normal on first plug-in initialisation. The plug-in needs an active WSL session to establish the telemetry pipeline.

**Fix:**
1. Launch the WSL distro: `wsl`
2. Wait approximately 5 minutes
3. Re-run:
   ```powershell
   Set-Location "$env:ProgramFiles\Microsoft Defender for Endpoint plug-in for WSL\tools"
   .\healthcheck.exe
   ```

If the issue persists after 15+ minutes with an active WSL session:
- Check Sense service: `sc query Sense`
- Review Event Viewer: Applications and Services Logs → Microsoft → Windows → SENSE

---

### IME log analysis

The Intune Management Extension log is the primary source for Win32 app deployment failures:

```
C:\ProgramData\Microsoft\IntuneManagementExtension\Logs\IntuneManagementExtension.log
```

**Filter for this app:**
```powershell
Select-String `
    -Path 'C:\ProgramData\Microsoft\IntuneManagementExtension\Logs\IntuneManagementExtension.log' `
    -Pattern 'WSL|Defender.*plug-in|DefenderPlugin' `
    | Select-Object -Last 50
```

**Key strings to look for:**

| String | Meaning |
|---|---|
| `Requirement script returned` | Shows the actual output value from `Detect-WSL2.ps1` |
| `App is not applicable` | Requirement check returned empty / non-matching value |
| `Installation succeeded` | MSI installed successfully |
| `Exit code: 1603` | MSI installation error — check MSI filename matches install command |
| `Exit code: 1618` | Another MSI install in progress — will retry automatically |
| `Detection rule matched` | DLL found at expected path — app correctly detected as installed |

---

## Useful diagnostic commands

```powershell
# Full WSL status
wsl --status
wsl --version
wsl --list --verbose

# MDE onboarding state
Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows Advanced Threat Protection\Status'

# Sense service
Get-Service Sense | Select-Object Status, StartType

# Plug-in DLL check
Test-Path "$env:ProgramFiles\Microsoft Defender for Endpoint plug-in for WSL\plug-in\DefenderforEndpointPlug-in.dll"

# Plug-in DLL version
[System.Diagnostics.FileVersionInfo]::GetVersionInfo(
    "$env:ProgramFiles\Microsoft Defender for Endpoint plug-in for WSL\plug-in\DefenderforEndpointPlug-in.dll"
) | Select-Object FileVersion, ProductVersion

# Run health check
Push-Location "$env:ProgramFiles\Microsoft Defender for Endpoint plug-in for WSL\tools"
.\healthcheck.exe
Pop-Location

# Simulate SYSTEM context to test requirement script (requires PsExec)
PsExec64.exe -s -i powershell.exe -ExecutionPolicy Bypass -File ".\scripts\Detect-WSL2.ps1"
```
