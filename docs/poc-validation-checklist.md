# POC Validation Checklist — MDE WSL2 Plug-in

**Black Forge Security · SOS Group Limited**

Use this document during and after a client POC to formally record outcomes. Complete in sequence. All items in Phases 1–5 must pass for a successful POC sign-off.

---

## Engagement details

| Field | Value |
|---|---|
| Client Name | |
| Tenant Domain | |
| Test Endpoint Hostname | |
| Test Endpoint OS | |
| WSL Version on Test Endpoint | |
| WSL Distro(s) Registered | |
| MDE Plan | |
| Intune Enrollment Type | (Entra Joined / Hybrid Entra Joined) |
| POC Date | |
| Conducted By | |
| Black Forge SE | |

---

## Phase 1 — Pre-deployment baseline

Confirm the WSL2 visibility gap exists before deploying the plug-in.

| # | Check | Expected | Result | Notes |
|---|---|---|---|---|
| 1.1 | WSL2 distro is active on test endpoint (`wsl --list --verbose`) | At least one distro at VERSION 2 | | |
| 1.2 | Windows MDE sensor is onboarded (`sc query Sense`) | Sense service Running | | |
| 1.3 | Windows host appears in Defender XDR → Assets → Devices | Host visible, status Active | | |
| 1.4 | Advanced Hunting coverage gap query returns the test endpoint | Endpoint returned (gap confirmed) | | |
| 1.5 | No WSL2-tagged logical device present in Defender XDR | No WSL2 device found (gap confirmed) | | |

---

## Phase 2 — Requirement script validation

| # | Check | Expected | Result | Notes |
|---|---|---|---|---|
| 2.1 | `Detect-WSL2.ps1` runs without error in SYSTEM context on test endpoint | No PowerShell errors | | |
| 2.2 | `Detect-WSL2.ps1` outputs `WSL2_Detected` on WSL2-enabled, MDE-onboarded endpoint | `WSL2_Detected` (exact) | | |
| 2.3 | `Detect-WSL2.ps1` outputs nothing on an endpoint without WSL2 | Empty / no output | | |
| 2.4 | `Detect-WSL2.ps1` outputs nothing on an endpoint with WSL2 but MDE not onboarded | Empty / no output | | |

---

## Phase 3 — Intune Win32 app deployment

| # | Check | Expected | Result | Notes |
|---|---|---|---|---|
| 3.1 | Correct MSI packaged (`DefenderPlugin-x64-*.msi`, not `IntuneWSLPluginInstaller.msi`) | Confirmed correct MSI | | |
| 3.2 | `.intunewin` file created successfully by IntuneWinAppUtil.exe | File created, no errors | | |
| 3.3 | Win32 app created in Intune with correct install/uninstall commands | Commands match MSI filename exactly | | |
| 3.4 | Requirement script configured: type String, operator Equals, value `WSL2_Detected` | Configured correctly | | |
| 3.5 | File detection rule configured for `DefenderforEndpointPlug-in.dll` | File rule, not MSI product code | | |
| 3.6 | App assigned as Required to target device group | Assignment visible in Intune | | |
| 3.7 | Intune shows ≥1 Installed device after IME check-in | Installed count ≥ 1 | | |
| 3.8 | Intune shows test endpoint as Not Applicable for non-WSL2 comparison device | Not Applicable | | |

---

## Phase 4 — On-endpoint validation

| # | Check | Expected | Result | Notes |
|---|---|---|---|---|
| 4.1 | `DefenderforEndpointPlug-in.dll` exists at expected path | `True` | | |
| 4.2 | `healthcheck.exe` reports healthy plug-in status | No errors / healthy | | |
| 4.3 | WSL distro launched at least once since plug-in install | Confirmed | | |
| 4.4 | `healthcheck.exe` no longer shows `Waiting for telemetry` after distro launch | Healthy status confirmed | | |

---

## Phase 5 — Defender XDR visibility

| # | Check | Expected | Result | Notes |
|---|---|---|---|---|
| 5.1 | WSL2 logical device appears in Defender XDR → Assets → Devices | Device visible, tagged WSL2 | | |
| 5.2 | WSL2 device links back to Windows host via `HostDeviceId` | HostDeviceId matches host | | |
| 5.3 | `DeviceProcessEvents` returns Linux process events from WSL2 device | Events present | | |
| 5.4 | `DeviceNetworkEvents` returns Linux network events from WSL2 device | Events present | | |
| 5.5 | `DeviceFileEvents` returns Linux file events from WSL2 device | Events present | | |
| 5.6 | Advanced Hunting coverage gap query returns zero results for test endpoint | Zero results (gap closed) | | |

---

## Phase 6 — Optional: inventory reporting

| # | Check | Expected | Result | Notes |
|---|---|---|---|---|
| 6.1 | Intune Remediation deployed with correct detection / no-op remediation scripts | Deployed | | |
| 6.2 | Remediation report shows JSON output with plug-in version for test endpoint | JSON with `Version` field | | |
| 6.3 | `Installed: true` in JSON output | `true` | | |

---

## POC sign-off summary

| Phase | Status | Pass / Fail |
|---|---|---|
| Phase 1 — Baseline gap confirmed | | |
| Phase 2 — Requirement script validated | | |
| Phase 3 — Intune app deployed | | |
| Phase 4 — On-endpoint installation confirmed | | |
| Phase 5 — Defender XDR visibility confirmed | | |
| Phase 6 — Inventory reporting (optional) | | |

**Overall POC result:** ☐ Pass   ☐ Fail   ☐ Conditional Pass

**Conditions / outstanding items:**

---

**Client sign-off name:** ___________________________

**Client sign-off title:** ___________________________

**Date:** _______________

**Black Forge Security SE:** ___________________________
