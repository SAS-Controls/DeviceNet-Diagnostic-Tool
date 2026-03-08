# SAS DeviceNet Diagnostic Tool

**Standalone DeviceNet network diagnostics for industrial automation.**

Scans DeviceNet networks through PLC backplane connections or 1784-U2DN USB
adapters. Monitors node status, detects bus-off events, and identifies root
causes of intermittent DeviceNet communication problems.

Built for technicians who need to diagnose DeviceNet problems without
RSNetWorx or specialized training.

---

## Quick Start

1. Copy `SAS-DeviceNet.exe` to any Windows 10/11 PC
2. Double-click to run — no installation needed
3. Enter PLC IP and scanner slot number
4. Click **Scan DeviceNet** to read the device table

## Tools

### DeviceNet Scan
Quick snapshot of all 64 MAC IDs through a PLC backplane scanner. Shows
vendor, product type, status, and fault information for every node.

### DeviceNet Network Monitor
Continuous polling of all discovered nodes with bus-off counter tracking.
Run it while the problem is happening, then click Analyze for a root cause
report.

## Building

```
pip install -r requirements.txt
build.bat
```

Output: `dist\SAS-DeviceNet.exe`

---

*Southern Automation Solutions — 111 Hemlock St. Ste A, Valdosta, GA 31601*
