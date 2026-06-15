# Advanced Hunting Queries — MDE WSL2

**Black Forge Security · SOS Group Limited**

All queries run in **Microsoft Defender XDR → Hunting → Advanced Hunting**.  
Time range: adjust `ago()` values to suit your investigation window.

---

## 1. Coverage gap — WSL2 active devices missing the plug-in

**Use case:** Identify priority deployment targets before or after rollout.

```kql
let WSLDevices =
    DeviceProcessEvents
    | where Timestamp > ago(7d)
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
| project DeviceName
| sort by DeviceName asc
```

> Devices returned = WSL2 active in the last 7 days, plug-in not in software inventory.

---

## 2. Confirm plug-in is installed — software inventory check

**Use case:** Post-deployment coverage confirmation.

```kql
DeviceTvmSoftwareInventory
| where SoftwareName has "microsoft_defender_for_endpoint_plug-in_for_wsl"
| project DeviceName, SoftwareName, SoftwareVersion, OSPlatform, LastSeenTime
| sort by LastSeenTime desc
```

---

## 3. WSL2 activity — all devices with recent WSL process events

**Use case:** Baseline understanding of WSL2 usage in the environment.

```kql
DeviceProcessEvents
| where Timestamp > ago(7d)
| where ProcessVersionInfoOriginalFileName == "wsl.exe"
    and ProcessVersionInfoFileDescription has "Windows Subsystem for Linux"
| summarize
    FirstSeen  = min(Timestamp),
    LastSeen   = max(Timestamp),
    EventCount = count()
    by DeviceName, AccountName
| sort by LastSeen desc
```

---

## 4. WSL2 logical devices in device inventory

**Use case:** Confirm the WSL2 plug-in is surfacing Linux environments as separate logical devices.

```kql
DeviceInfo
| where DeviceCategory == "Endpoint"
| where OSPlatform has "Linux"
| where DeviceName has "wsl" or HostDeviceId != ""
| project DeviceName, OSPlatform, OSVersion, HostDeviceId, LastSeen = Timestamp
| sort by LastSeen desc
```

---

## 5. Linux process events from WSL2 environments

**Use case:** Validate telemetry quality — confirm Linux process events are flowing from the WSL2 distro after plug-in install.

```kql
DeviceProcessEvents
| where Timestamp > ago(24h)
| where DeviceName has "wsl" or InitiatingProcessFolderPath has "wsl"
| project
    Timestamp,
    DeviceName,
    FileName,
    FolderPath,
    ProcessCommandLine,
    AccountName,
    InitiatingProcessFileName
| sort by Timestamp desc
| take 50
```

---

## 6. Network events from WSL2 environments

**Use case:** Confirm network telemetry is flowing from WSL2 after plug-in install.

```kql
DeviceNetworkEvents
| where Timestamp > ago(24h)
| where DeviceName has "wsl" or InitiatingProcessFolderPath has "wsl" or InitiatingProcessFolderPath has "/home/"
| project
    Timestamp,
    DeviceName,
    RemoteIP,
    RemotePort,
    RemoteUrl,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine,
    ActionType
| sort by Timestamp desc
| take 50
```

---

## 7. File events from WSL2 environments

**Use case:** Confirm file telemetry is flowing and check for suspicious file writes inside WSL2.

```kql
DeviceFileEvents
| where Timestamp > ago(24h)
| where DeviceName has "wsl" or FolderPath has "/home/" or FolderPath has "/tmp/"
| where ActionType in ("FileCreated", "FileModified")
| project
    Timestamp,
    DeviceName,
    FileName,
    FolderPath,
    ActionType,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine
| sort by Timestamp desc
| take 50
```

---

## 8. Suspicious ELF binary execution inside WSL2

**Use case:** Threat hunting — detect execution of ELF binaries from unusual paths within WSL2.

```kql
DeviceProcessEvents
| where Timestamp > ago(7d)
| where DeviceName has "wsl"
| where FolderPath has "/tmp/" or FolderPath has "/dev/shm/" or FolderPath has "/var/tmp/"
| project
    Timestamp,
    DeviceName,
    FileName,
    FolderPath,
    ProcessCommandLine,
    AccountName,
    SHA256
| sort by Timestamp desc
```

---

## 9. WSL2 distro name and version inventory

**Use case:** Enumerate which Linux distros are active across the fleet via telemetry.

```kql
DeviceProcessEvents
| where Timestamp > ago(7d)
| where DeviceName has "wsl"
| where FileName in ("bash", "sh", "zsh", "fish")
| summarize
    DistroSeen = make_set(FolderPath),
    LastSeen   = max(Timestamp)
    by DeviceName
| sort by LastSeen desc
```

---

## 10. Alert timeline — WSL2 device alerts

**Use case:** Review any MDE alerts attributed to WSL2 logical devices.

```kql
AlertInfo
| join kind=inner AlertEvidence on AlertId
| where DeviceName has "wsl"
| project
    Timestamp,
    AlertId,
    Title,
    Severity,
    Category,
    DeviceName,
    EntityType,
    EvidenceRole
| sort by Timestamp desc
```

---

## 11. Plug-in health — detect gaps after plug-in rollout

**Use case:** Post-rollout validation — compare plug-in inventory to WSL2-active devices over the last 30 days.

```kql
let rolloutDate = datetime(2026-06-15);  // ← update to your deployment date
let WSLActive =
    DeviceProcessEvents
    | where Timestamp between (rolloutDate .. now())
    | where ProcessVersionInfoOriginalFileName == "wsl.exe"
        and ProcessVersionInfoFileDescription has "Windows Subsystem for Linux"
    | summarize LastWSLActivity = max(Timestamp) by DeviceName;
let PluginInstalled =
    DeviceTvmSoftwareInventory
    | where SoftwareName has "microsoft_defender_for_endpoint_plug-in_for_wsl"
    | summarize PluginVersion = max(SoftwareVersion) by DeviceName;
WSLActive
| join kind=leftouter PluginInstalled on DeviceName
| extend PluginStatus = iff(isnotempty(PluginVersion), "Installed", "MISSING")
| project DeviceName, LastWSLActivity, PluginStatus, PluginVersion
| sort by PluginStatus asc, LastWSLActivity desc
```

---

## 12. Quick health check — single endpoint validation query

**Use case:** POC sign-off — confirm a single test device has full coverage.

```kql
// Replace <DEVICE_NAME> with your test endpoint name
let targetDevice = "<DEVICE_NAME>";
union
(
    DeviceTvmSoftwareInventory
    | where DeviceName == targetDevice
    | where SoftwareName has "microsoft_defender_for_endpoint_plug-in_for_wsl"
    | extend CheckType = "PluginInventory", Detail = strcat("Version: ", SoftwareVersion)
),
(
    DeviceInfo
    | where HostDeviceId != "" and DeviceName has "wsl"
    | extend CheckType = "WSL2LogicalDevice", Detail = strcat("OSPlatform: ", OSPlatform)
),
(
    DeviceProcessEvents
    | where DeviceName == targetDevice
    | where ProcessVersionInfoOriginalFileName == "wsl.exe"
    | summarize LastSeen = max(Timestamp) by DeviceName
    | extend CheckType = "WSL2ProcessActivity", Detail = strcat("LastSeen: ", tostring(LastSeen))
)
| project CheckType, DeviceName, Detail
```
