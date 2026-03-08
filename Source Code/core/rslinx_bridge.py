"""
SAS Network Diagnostics Tool — RSLinx Registry Bridge
Detects RSLinx drivers and 1784-U2DN adapters via Windows Registry.

NO dtl32.dll required — works from 64-bit or 32-bit Python.

RSLinx Classic stores driver configuration in the Windows registry:
  HKLM\\SOFTWARE\\WOW6432Node\Rockwell Software\RSLinx\Drivers\
    ├── AB_ETHIP\AB_ETHIP-1\       → EtherNet/IP driver instance
    ├── AB_VBP\AB_VBP-1\           → Virtual Backplane instance
    ├── Shortcuts\SC-1\            → USB/U2DN mapped to VBP
    │     USBMappedToVBP=1, Name=USB, Path=HOST!AB_VBP-1
    └── ...

The 1784-U2DN appears as a Shortcut with USBMappedToVBP=1, which RSLinx
maps to a Virtual Backplane driver. In RSWho it shows up as "USB" under
the VBP tree.

Detection also checks Windows Device Manager for the U2DN hardware:
  VID_14C0 & PID_000B = Rockwell Automation USB CIP Device

Architecture:
  Python → winreg (registry) → RSLinx driver configuration
  Python → WMI/PnP (device manager) → USB hardware detection
"""

import json
import logging
import os
import struct
import subprocess
import sys
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

# Rockwell USB Vendor/Product IDs for 1784-U2DN
U2DN_VID = "14C0"
U2DN_PID = "000B"

# RSLinx registry root paths (checked in order)
RSLINX_REG_ROOTS = [
    r"SOFTWARE\WOW6432Node\Rockwell Software\RSLinx",
    r"SOFTWARE\Rockwell Software\RSLinx",
]


@dataclass
class RSLinxDriver:
    """Information about a configured RSLinx driver."""
    name: str = ""
    driver_type: str = ""           # "ethip", "vbp", "usb_shortcut", "dnet", etc.
    network_type_name: str = ""     # Human-readable: "EtherNet/IP", "DeviceNet", etc.
    is_devicenet: bool = False
    is_usb: bool = False
    is_virtual_backplane: bool = False
    is_ethernet: bool = False
    is_devicenet_capable: bool = False
    registry_path: str = ""         # Full registry path for diagnostics
    properties: Dict = field(default_factory=dict)  # Raw registry values


@dataclass
class CIPResponse:
    """Result of a CIP explicit message (placeholder for future support)."""
    success: bool = False
    service: int = 0
    general_status: int = 0
    extended_status: int = 0
    data: bytes = b""
    error_text: str = ""
    elapsed_ms: float = 0.0


@dataclass
class U2DNHardware:
    """Windows Device Manager info for a 1784-U2DN adapter."""
    detected: bool = False
    friendly_name: str = ""
    status: str = ""
    instance_id: str = ""


# ── Registry Helpers ─────────────────────────────────────────────────────────

def _open_reg_key(path: str, hive=None):
    """Open a registry key, trying HKLM with WOW64 fallback."""
    import winreg

    if hive is not None:
        return winreg.OpenKey(hive, path, 0,
                              winreg.KEY_READ | winreg.KEY_ENUMERATE_SUB_KEYS)

    for root in RSLINX_REG_ROOTS:
        full_path = f"{root}\\{path}" if path else root
        try:
            return winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE, full_path, 0,
                winreg.KEY_READ | winreg.KEY_ENUMERATE_SUB_KEYS)
        except FileNotFoundError:
            continue
    return None


def _read_reg_values(key) -> Dict:
    """Read all values from an open registry key into a dict."""
    import winreg
    props = {}
    j = 0
    while True:
        try:
            vname, vdata, vtype = winreg.EnumValue(key, j)
            j += 1
            if vtype in (winreg.REG_SZ, winreg.REG_EXPAND_SZ):
                props[vname] = vdata
            elif vtype == winreg.REG_DWORD:
                props[vname] = vdata
            elif vtype == winreg.REG_BINARY and len(vdata) <= 64:
                props[vname] = vdata.hex()
        except OSError:
            break
    return props


def _enum_subkeys(key) -> List[str]:
    """Enumerate all subkey names under an open registry key."""
    import winreg
    subkeys = []
    i = 0
    while True:
        try:
            subkeys.append(winreg.EnumKey(key, i))
            i += 1
        except OSError:
            break
    return subkeys


# ── RSLinx Bridge Class ─────────────────────────────────────────────────────

class RSLinxBridge:
    """
    RSLinx driver detection via Windows Registry.
    No dtl32.dll required — works from 64-bit or 32-bit Python.
    """

    def __init__(self):
        self._drivers: List[RSLinxDriver] = []
        self._initialized = False

    def initialize(self, max_definitions: int = 128) -> Tuple[bool, str]:
        """
        'Initialize' the bridge by reading the registry.
        The max_definitions parameter is ignored (kept for API compat).
        """
        if self._initialized:
            return True, "Already initialized"

        # Verify RSLinx registry exists
        key = _open_reg_key("")
        if key is None:
            return False, (
                "RSLinx registry not found.\n\n"
                "RSLinx Classic or FactoryTalk Linx must be installed.\n"
                "Install RSLinx Classic Lite (free) from:\n"
                "  rockwellautomation.com → Downloads → RSLinx Classic"
            )

        import winreg
        winreg.CloseKey(key)
        self._initialized = True
        return True, "RSLinx registry detected"

    def shutdown(self):
        """No-op for registry-based bridge (kept for API compat)."""
        self._initialized = False

    def is_initialized(self) -> bool:
        return self._initialized

    def list_drivers(self) -> List[RSLinxDriver]:
        """
        Enumerate all configured RSLinx drivers from the registry.

        RSLinx stores drivers under:
          Drivers\\<TEMPLATE>\\<INSTANCE>\  — e.g. AB_ETHIP\AB_ETHIP-1
          Drivers\\Shortcuts\\<SC-N>\       — USB/U2DN mapped drivers
        """
        import winreg

        if not self._initialized:
            logger.warning("Bridge not initialized")
            return []

        drivers = []

        # ── Scan configured driver instances ──
        drivers_key = _open_reg_key("Drivers")
        if not drivers_key:
            logger.warning("RSLinx Drivers registry key not found")
            return []

        templates = _enum_subkeys(drivers_key)
        winreg.CloseKey(drivers_key)

        for template_name in templates:
            template_upper = template_name.upper()

            # Skip non-driver entries
            if template_upper in ("SAFEGUARD",):
                continue

            # Shortcuts are special — USB/U2DN devices
            if template_upper == "SHORTCUTS":
                self._scan_shortcuts(drivers)
                continue

            # Open template key and look for instances
            tmpl_key = _open_reg_key(f"Drivers\\{template_name}")
            if not tmpl_key:
                continue

            instances = _enum_subkeys(tmpl_key)
            tmpl_props = _read_reg_values(tmpl_key)
            winreg.CloseKey(tmpl_key)

            # If no subkey instances, the template itself might be a config
            if not instances and tmpl_props:
                drv = self._classify_driver(template_name, tmpl_props,
                                            f"Drivers\\{template_name}")
                if drv:
                    drivers.append(drv)
                continue

            for instance_name in instances:
                inst_key = _open_reg_key(
                    f"Drivers\\{template_name}\\{instance_name}")
                if not inst_key:
                    continue
                props = _read_reg_values(inst_key)
                winreg.CloseKey(inst_key)

                drv = self._classify_driver(
                    props.get("Name", instance_name),
                    props,
                    f"Drivers\\{template_name}\\{instance_name}")
                if drv:
                    drivers.append(drv)

        self._drivers = drivers

        for d in drivers:
            flags = []
            if d.is_usb:
                flags.append("USB/U2DN")
            if d.is_devicenet:
                flags.append("DeviceNet")
            if d.is_ethernet:
                flags.append("EtherNet/IP")
            if d.is_virtual_backplane:
                flags.append("VBP")
            flag_str = f" [{', '.join(flags)}]" if flags else ""
            logger.info(f"Driver: {d.name} ({d.network_type_name}){flag_str}")

        logger.info(f"Detected {len(drivers)} RSLinx driver(s)")
        return drivers

    def _scan_shortcuts(self, drivers: List[RSLinxDriver]):
        """Scan RSLinx Shortcuts for USB/U2DN-mapped devices."""
        import winreg

        sc_key = _open_reg_key("Drivers\\Shortcuts")
        if not sc_key:
            return

        for sc_name in _enum_subkeys(sc_key):
            entry_key = _open_reg_key(f"Drivers\\Shortcuts\\{sc_name}")
            if not entry_key:
                continue
            props = _read_reg_values(entry_key)
            winreg.CloseKey(entry_key)

            # USB-mapped-to-VBP = 1784-U2DN
            if props.get("USBMappedToVBP") == 1:
                name = props.get("Name", sc_name)
                path = props.get("Path", "")
                target = props.get("Target", "")

                drv = RSLinxDriver(
                    name=name,
                    driver_type="usb_shortcut",
                    network_type_name="USB/DeviceNet (1784-U2DN)",
                    is_usb=True,
                    is_devicenet=True,
                    is_devicenet_capable=True,
                    registry_path=f"Drivers\\Shortcuts\\{sc_name}",
                    properties=props,
                )
                drivers.append(drv)
                logger.info(
                    f"USB Shortcut: {name} → {path} "
                    f"(USBMappedToVBP=1, target={target})")
            else:
                # Non-USB shortcut (remote gateway, etc.)
                name = props.get("Name", sc_name)
                drv = RSLinxDriver(
                    name=name,
                    driver_type="shortcut",
                    network_type_name="Shortcut",
                    registry_path=f"Drivers\\Shortcuts\\{sc_name}",
                    properties=props,
                )
                drivers.append(drv)

        winreg.CloseKey(sc_key)

    def _classify_driver(self, name: str, props: dict,
                         reg_path: str) -> Optional[RSLinxDriver]:
        """Classify a driver instance by its name and properties."""
        name_upper = name.upper()

        drv = RSLinxDriver(
            name=name,
            registry_path=reg_path,
            properties=props,
        )

        if "ETHIP" in name_upper or "ETH" in name_upper:
            drv.driver_type = "ethip"
            drv.network_type_name = "EtherNet/IP"
            drv.is_ethernet = True

        elif "VBP" in name_upper:
            drv.driver_type = "vbp"
            drv.network_type_name = "Virtual Backplane"
            drv.is_virtual_backplane = True

        elif "PCDC" in name_upper or "DNET" in name_upper:
            drv.driver_type = "dnet"
            drv.network_type_name = "DeviceNet"
            drv.is_devicenet = True
            drv.is_devicenet_capable = True

        elif "USB" in name_upper or "U2DN" in name_upper:
            drv.driver_type = "usb"
            drv.network_type_name = "USB"
            drv.is_usb = True
            drv.is_devicenet = True
            drv.is_devicenet_capable = True

        elif "DF1" in name_upper or "MASTR" in name_upper:
            drv.driver_type = "serial"
            drv.network_type_name = "Serial/DF1"

        elif "DHP" in name_upper:
            drv.driver_type = "dh_plus"
            drv.network_type_name = "DH+"

        elif "CTL" in name_upper or "PCIC" in name_upper:
            drv.driver_type = "controlnet"
            drv.network_type_name = "ControlNet"

        else:
            drv.driver_type = "unknown"
            drv.network_type_name = "Unknown"

        return drv

    def find_devicenet_drivers(self) -> List[RSLinxDriver]:
        """Find all drivers capable of DeviceNet access."""
        all_drivers = self.list_drivers()
        dn_drivers = [d for d in all_drivers if d.is_devicenet_capable]

        if dn_drivers:
            logger.info(
                f"Found {len(dn_drivers)} DeviceNet-capable driver(s): "
                f"{[d.name for d in dn_drivers]}")
        else:
            logger.info("No DeviceNet-capable drivers found")

        return dn_drivers

    def find_u2dn_driver(self) -> Optional[RSLinxDriver]:
        """Find the 1784-U2DN adapter driver specifically."""
        dn_drivers = self.find_devicenet_drivers()
        for d in dn_drivers:
            if d.is_usb:
                return d
        return dn_drivers[0] if dn_drivers else None


# ── U2DN Hardware Detection (Windows Device Manager) ─────────────────────

def detect_u2dn_hardware() -> U2DNHardware:
    """
    Check Windows Device Manager for a physically connected 1784-U2DN.
    Uses PowerShell Get-PnpDevice to find Rockwell USB CIP devices.
    """
    result = U2DNHardware()

    try:
        proc = subprocess.run(
            ["powershell", "-Command",
             "Get-PnpDevice | Where-Object { "
             "$_.FriendlyName -like '*DeviceNet*' -or "
             "$_.FriendlyName -like '*1784*' -or "
             "$_.FriendlyName -like '*U2DN*' -or "
             "$_.FriendlyName -like '*PCDC*' -or "
             "$_.FriendlyName -like '*Rockwell*USB*' } | "
             "Select-Object -Property FriendlyName, Status, InstanceId | "
             "ConvertTo-Json"],
            capture_output=True, text=True, timeout=10
        )
        if proc.returncode == 0 and proc.stdout.strip():
            devices = json.loads(proc.stdout)
            if isinstance(devices, dict):
                devices = [devices]
            for dev in devices:
                result.detected = True
                result.friendly_name = dev.get("FriendlyName", "1784-U2DN")
                result.status = dev.get("Status", "Unknown")
                result.instance_id = dev.get("InstanceId", "")

                # Prefer an OK-status device
                if result.status == "OK":
                    break
    except Exception as e:
        logger.debug(f"Device Manager check failed: {e}")

    return result


# ── RSLinx Status Check ──────────────────────────────────────────────────

def is_rslinx_running() -> bool:
    """Check if RSLinx Classic is currently running."""
    try:
        proc = subprocess.run(
            ["powershell", "-Command",
             "Get-Process -Name 'RSLinx','rslinx','RSLINX' -ErrorAction SilentlyContinue | "
             "Select-Object -First 1 -ExpandProperty Id"],
            capture_output=True, text=True, timeout=5,
        )
        return bool(proc.stdout.strip())
    except Exception:
        pass

    try:
        proc = subprocess.run(
            ["powershell", "-Command",
             "Get-Process | Where-Object {$_.MainWindowTitle -like '*RSLinx*'} | "
             "Select-Object -First 1 -ExpandProperty Id"],
            capture_output=True, text=True, timeout=5,
        )
        return bool(proc.stdout.strip())
    except Exception:
        return False


def find_rslinx_install() -> dict:
    """
    Detect RSLinx installation and capabilities.
    """
    import winreg

    result = {
        "installed": False,
        "running": False,
        "dll_found": False,
        "dll_path": "",
        "version": "",
        "edition": "",
        "message": "",
    }

    result["running"] = is_rslinx_running()

    # Check registry for install info
    key = _open_reg_key("Last Version")
    if key:
        props = _read_reg_values(key)
        winreg.CloseKey(key)
        result["version"] = props.get("Base Version", "")
        result["edition"] = props.get("Installation Version", "")
        result["installed"] = True

    # Check install path
    if not result["installed"]:
        key = _open_reg_key("Installation Path")
        if key:
            props = _read_reg_values(key)
            winreg.CloseKey(key)
            install_path = props.get("Path", "")
            if install_path:
                result["installed"] = True
                dll_path = os.path.join(install_path, "dtl32.dll")
                if os.path.exists(dll_path):
                    result["dll_found"] = True
                    result["dll_path"] = dll_path

    # Also check common DLL locations
    if not result["dll_found"]:
        for p in [
            r"C:\Program Files (x86)\Rockwell Software\RSLinx\dtl32.dll",
            r"C:\Windows\SysWOW64\dtl32.dll",
        ]:
            if os.path.exists(p):
                result["dll_found"] = True
                result["dll_path"] = p
                result["installed"] = True
                break

    # Build message
    parts = []
    if result["installed"]:
        status = "detected" if result["running"] else "installed but not running"
        parts.append(f"RSLinx {status}")
        if result["edition"]:
            parts.append(f"Edition: {result['edition']}")
        if result["version"]:
            parts.append(f"Version: {result['version']}")
    else:
        parts.append("RSLinx not found on this system")

    result["message"] = "\n".join(parts)
    return result
