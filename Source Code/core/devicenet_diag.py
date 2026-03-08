"""
SAS Network Diagnostics Tool — DeviceNet Diagnostics Engine
Phase 2: DeviceNet network diagnostics via backplane punch-through (CIP routing)
and 1784-U2DN USB adapter (via RSLinx SDK / dtl32.dll).

Connection Methods:
  1. Backplane Punch-Through:
     EtherNet/IP → PLC → Backplane → 1756-DNB/1769-SDN → DeviceNet nodes
     Uses pycomm3 CIPDriver with CIP route paths.

  2. 1784-U2DN USB Adapter (via RSLinx):
     Python (ctypes) → dtl32.dll → RSLinx Engine → PCDC Driver → 1784-U2DN → DeviceNet
     Requires RSLinx Classic with a DeviceNet PCDC driver configured.

DeviceNet Primer:
  - Based on CAN bus, 11-bit identifiers
  - 64 possible MAC IDs (0-63)
  - Baud rates: 125 Kbps, 250 Kbps, 500 Kbps
  - CIP (Common Industrial Protocol) application layer — same family as EtherNet/IP
  - Identity Object (Class 0x01) is mandatory on every CIP device
  - DeviceNet Object (Class 0x03) contains network-specific attributes
"""

import logging
import os
import struct
import time
import threading
from dataclasses import dataclass, field
from typing import List, Dict, Optional, Callable, Tuple, Any

logger = logging.getLogger(__name__)

# ── CIP Constants ────────────────────────────────────────────────────────────

# CIP Service Codes
SVC_GET_ATTR_ALL = 0x01
SVC_GET_ATTR_SINGLE = 0x0E
SVC_SET_ATTR_SINGLE = 0x10

# CIP Class Codes
CLASS_IDENTITY = 0x01
CLASS_MSG_ROUTER = 0x02
CLASS_DEVICENET = 0x03
CLASS_CONNECTION_MGR = 0x06

# DeviceNet Object (Class 0x03) Attribute IDs
DNET_ATTR_MAC_ID = 1
DNET_ATTR_BAUD_RATE = 2
DNET_ATTR_BOI = 3        # Bus-Off Interrupt
DNET_ATTR_BUS_OFF_CNT = 4
DNET_ATTR_ALLOC_CHOICE = 5

# Baud rate mapping
BAUD_RATES = {0: "125 Kbps", 1: "250 Kbps", 2: "500 Kbps"}

# DeviceNet port number for CIP routing (port 2 on 1756-DNB)
DNET_PORT = 2

# ── Vendor ID Lookup (common DeviceNet vendors) ─────────────────────────────
# From CIP / ODVA vendor registry
CIP_VENDORS = {
    1: "Rockwell Automation/Allen-Bradley",
    2: "Namco Controls",
    4: "Parker Hannifin",
    5: "Rockwell Automation/Allen-Bradley (Drives)",
    7: "SMC",
    9: "IDEC",
    11: "Omron",
    12: "GE Fanuc",
    13: "Ford Motor Company",
    17: "Danaher Controls",
    19: "SEW Eurodrive",
    20: "ABB",
    22: "Banner Engineering",
    24: "Yaskawa",
    25: "Danfoss",
    29: "Festo",
    32: "Turck",
    33: "Cutler-Hammer/Eaton",
    34: "Lenze",
    35: "Schneider Electric",
    40: "Beckhoff",
    43: "Cognex",
    44: "Bosch Rexroth",
    47: "Sick",
    48: "WAGO",
    49: "ifm electronic",
    50: "Elau",
    58: "Siemens",
    63: "Pepperl+Fuchs",
    67: "Baldor/ABB",
    70: "Phoenix Contact",
    78: "Belden/Hirschmann",
    90: "Balluff",
    95: "Numatics/ASCO",
    96: "Leuze electronic",
    100: "Molex",
    116: "ESA Automation",
    118: "Pilz",
    149: "Mitsubishi Electric",
    160: "Red Lion Controls",
    163: "HMS Industrial Networks",
    169: "Baumer",
    174: "Keyence",
    180: "Advantech",
    205: "ProSoft Technology",
    283: "Spectrum Controls",
    291: "Weidmuller",
    345: "Bihl+Wiedemann",
}

# CIP Product Type lookup
CIP_PRODUCT_TYPES = {
    0: "Generic Device",
    2: "AC Drive",
    3: "Motor Overload",
    4: "Limit Switch",
    5: "Inductive Proximity Switch",
    6: "Photoelectric Sensor",
    7: "General Purpose Discrete I/O",
    10: "Resolver",
    12: "Communications Adapter",
    14: "Programmable Logic Controller",
    16: "Position Controller",
    18: "Safety Discrete I/O Device",
    19: "Fluid Flow Controller",
    21: "General Purpose Analog I/O",
    23: "DC Drive",
    24: "DC Power Generator",
    26: "Pneumatic Valve",
    27: "Vacuum Pressure Gauge",
    28: "Process Control Valve",
    29: "Residual Gas Analyzer",
    30: "DC Power Generator",
    31: "RF Power Generator",
    32: "Turbomolecular Vacuum Pump",
    33: "Encoder",
    34: "Safety Device",
    35: "Resolver",
    38: "Contactor",
    39: "Motor Starter",
    40: "Soft Start",
    43: "Human Machine Interface (HMI)",
    44: "Mass Flow Controller",
    50: "Safety Analog I/O Device",
    100: "Managed Ethernet Switch",
}


# ── DNB Error Code Reference ────────────────────────────────────────────────
DNB_ERROR_CODES = {
    # Scanner status / display codes
    70: {
        "name": "Device Not in Scanlist",
        "description": "A device responded on the network but is not configured in the scanner's scanlist.",
        "severity": "info",
        "fix": "Add the device to the scanlist in RSNetWorx for DeviceNet, or verify the device should be at that MAC ID.",
    },
    71: {
        "name": "Electronic Keying Mismatch",
        "description": "The device at this node does not match the electronic keying configured in the scanlist.",
        "severity": "warning",
        "fix": "Verify the correct device is at this address. Update electronic keying in RSNetWorx or set keying to 'Disable Keying'.",
    },
    72: {
        "name": "Connection Timeout",
        "description": "An I/O connection to this device timed out — the device did not respond within the expected period.",
        "severity": "error",
        "fix": "Check physical connections, wiring, and termination resistors. Increase the RPI or interscan delay. "
               "Verify baud rate matches. Check for intermittent noise from VFDs or other sources.",
    },
    73: {
        "name": "Connection Refused",
        "description": "The device refused the I/O connection request from the scanner.",
        "severity": "error",
        "fix": "Verify I/O sizes match between scanlist and device configuration. Check that the device supports the "
               "connection type configured (polled, COS, cyclic). Reset the device and retry.",
    },
    74: {
        "name": "Connection Size Mismatch",
        "description": "The I/O data size configured in the scanner doesn't match the device.",
        "severity": "error",
        "fix": "Reconfigure I/O sizes in RSNetWorx. If the device was replaced, ensure the new device is configured "
               "identically to the original.",
    },
    75: {
        "name": "Device Faulted",
        "description": "The device is reporting a fault condition.",
        "severity": "error",
        "fix": "Check the device's local fault indicators (LEDs, display). Clear the fault at the device "
               "and verify operating conditions.",
    },
    76: {
        "name": "Configuration Error",
        "description": "Error downloading configuration to the device during scanner startup.",
        "severity": "error",
        "fix": "Re-download the scanlist. Verify configuration parameters are valid for the device type. "
               "Check EDS file version matches the device firmware.",
    },
    77: {
        "name": "I/O Size Mismatch",
        "description": "The produced or consumed I/O sizes don't match between scanner and device.",
        "severity": "error",
        "fix": "Reconfigure I/O sizes in RSNetWorx to match the device's actual I/O map. This often happens "
               "after replacing a device with a different firmware version.",
    },
    78: {
        "name": "No Message Reply",
        "description": "The scanner sent an explicit message to this device but received no response.",
        "severity": "error",
        "fix": "Check that the device is powered, connected, and set to the correct MAC ID and baud rate. "
               "Verify network cabling and termination. Try increasing interscan delay.",
    },
    79: {
        "name": "Bus-Off",
        "description": "The CAN controller on the scanner has gone bus-off due to excessive bus errors. "
                       "This is a critical network health issue.",
        "severity": "critical",
        "fix": "Check for: damaged cabling, missing termination resistors (need exactly 2, one at each end, 121Ω each), "
               "baud rate mismatches, noise from VFDs/motors, ground faults. Disconnect nodes one by one to isolate "
               "the source. Use dedicated 24VDC supply for DeviceNet power.",
    },
    80: {
        "name": "Scanner Idle",
        "description": "The scanner is in Idle mode — not actively scanning the network.",
        "severity": "info",
        "fix": "The scanner needs to be put into Run mode. In ControlLogix, this is controlled by the PLC program. "
               "Check the run/idle bit in the ladder logic.",
    },
    81: {
        "name": "Duplicate MAC ID Detected",
        "description": "Two or more devices on the network have the same MAC ID.",
        "severity": "critical",
        "fix": "Use the rotary switches on each device to verify unique MAC IDs. Only one device per address (0-63). "
               "Power cycle devices after changing addresses.",
    },
    82: {
        "name": "Baud Rate Auto-Detect Failed",
        "description": "The scanner could not automatically determine the network baud rate.",
        "severity": "warning",
        "fix": "Set the baud rate manually using the DIP switches on the scanner or through RSNetWorx. "
               "Ensure at least one other device is powered and communicating on the network.",
    },
    91: {
        "name": "Bus-Off (SLC/SDN)",
        "description": "CAN bus-off error on 1747-SDN scanner. Similar to error 79 on 1756-DNB.",
        "severity": "critical",
        "fix": "Same as Error 79. Check termination, cabling, noise, and baud rate. "
               "May require module reset via DIP switch procedure.",
    },
}


# ── Data Classes ─────────────────────────────────────────────────────────────

@dataclass
class DeviceNetNode:
    """Represents a device discovered on the DeviceNet network."""
    mac_id: int
    is_online: bool = False
    vendor_id: int = 0
    vendor_name: str = ""
    product_type: int = 0
    product_type_name: str = ""
    product_code: int = 0
    revision_major: int = 0
    revision_minor: int = 0
    serial_number: str = ""
    product_name: str = ""
    device_status: int = 0
    status_text: str = ""

    # DeviceNet Object attributes (if readable)
    baud_rate: int = -1
    baud_rate_text: str = ""
    bus_off_count: int = 0

    # Scan metadata
    response_time_ms: float = 0.0
    error_code: int = 0
    error_text: str = ""
    raw_identity: bytes = b""

    # Detailed per-method scan diagnostics (populated during scan)
    # Each entry: {"method": str, "attempt": int, "resp_type": str,
    #              "error": str, "value_type": str, "raw_hex": str, ...}
    scan_diagnostics: List[Dict] = field(default_factory=list)


@dataclass
class ScannerDiagnostics:
    """Diagnostic information from the DeviceNet scanner module."""
    scanner_mac_id: int = 0
    scanner_baud_rate: str = ""
    scanner_product_name: str = ""
    scanner_vendor: str = ""
    scanner_serial: str = ""
    scanner_revision: str = ""
    scanner_status: int = 0
    scanner_status_text: str = ""

    # Error counters
    bus_off_count: int = 0
    tx_error_count: int = 0
    rx_error_count: int = 0

    # Device failure bitmap (64 bits, one per MAC ID)
    device_failure_bitmap: List[bool] = field(default_factory=lambda: [False] * 64)

    # Scanlist — set of MAC IDs the scanner is configured to communicate with
    # Populated from CIP probing and/or PLC tag discovery
    scanlist_nodes: set = field(default_factory=set)

    # Scanner mode
    is_running: bool = False
    is_idle: bool = False
    error_code: int = 0
    error_text: str = ""


@dataclass
class DeviceNetScanResult:
    """Complete result of a DeviceNet network scan."""
    nodes: List[DeviceNetNode] = field(default_factory=list)
    scanner_diag: Optional[ScannerDiagnostics] = None
    connection_method: str = ""
    plc_ip: str = ""
    scanner_slot: int = 0
    scan_time_seconds: float = 0.0
    nodes_online: int = 0
    nodes_total: int = 64
    errors: List[str] = field(default_factory=list)


# ── Identity Object Decoder ─────────────────────────────────────────────────

def decode_identity_object(data: bytes) -> dict:
    """
    Decode a CIP Identity Object (Class 0x01, Instance 1) Get_Attributes_All response.

    Identity Object format:
      UINT  Vendor ID           (2 bytes)
      UINT  Device Type         (2 bytes)
      UINT  Product Code        (2 bytes)
      USINT Revision Major      (1 byte)
      USINT Revision Minor      (1 byte)
      WORD  Status              (2 bytes)
      UDINT Serial Number       (4 bytes)
      SHORT_STRING Product Name (1 byte length + N bytes)
    """
    if len(data) < 14:
        return {}

    try:
        vendor_id = struct.unpack_from("<H", data, 0)[0]
        device_type = struct.unpack_from("<H", data, 2)[0]
        product_code = struct.unpack_from("<H", data, 4)[0]
        rev_major = data[6]
        rev_minor = data[7]
        status = struct.unpack_from("<H", data, 8)[0]
        serial = struct.unpack_from("<I", data, 10)[0]

        # Product name is a SHORT_STRING: 1 byte length, then ASCII chars
        name_len = data[14] if len(data) > 14 else 0
        product_name = ""
        if name_len > 0 and len(data) >= 15 + name_len:
            product_name = data[15:15 + name_len].decode("ascii", errors="replace").strip("\x00")

        return {
            "vendor_id": vendor_id,
            "device_type": device_type,
            "product_code": product_code,
            "revision_major": rev_major,
            "revision_minor": rev_minor,
            "status": status,
            "serial_number": f"{serial:08X}",
            "product_name": product_name,
        }
    except Exception as e:
        logger.warning(f"Error decoding identity object: {e}")
        return {}


def decode_device_status(status_word: int) -> str:
    """Decode the CIP Identity Object status word into human-readable text."""
    parts = []
    if status_word & 0x0001:
        parts.append("Owned")
    if status_word & 0x0004:
        parts.append("Configured")
    if status_word & 0x0008:
        parts.append("Extended Status Available")

    # Bits 4-7: Extended device status
    ext_status = (status_word >> 4) & 0x0F
    ext_map = {
        0: "Self-testing or unknown",
        1: "Firmware update in progress",
        2: "Waiting for connection",
        3: "At least one I/O connection established",
        4: "No I/O connections, but ready",
        5: "Non-volatile config bad",
        6: "Major fault",
        7: "At least one connection in run mode",
        8: "At least one connection in idle mode",
    }
    if ext_status in ext_map:
        parts.append(ext_map[ext_status])

    if status_word & 0x0100:
        parts.append("Minor Recoverable Fault")
    if status_word & 0x0200:
        parts.append("Minor Unrecoverable Fault")
    if status_word & 0x0400:
        parts.append("Major Recoverable Fault")
    if status_word & 0x0800:
        parts.append("Major Unrecoverable Fault")

    return "; ".join(parts) if parts else "OK"


# ── Backplane Punch-Through Scanner ─────────────────────────────────────────

class DeviceNetBackplaneScanner:
    """
    Scan a DeviceNet network by routing CIP messages through a PLC's backplane
    to the DeviceNet scanner module (1756-DNB, 1769-SDN, etc.).

    This replicates how RSNetWorx browses a DeviceNet network — by sending
    Unconnected Explicit Messages via EtherNet/IP → backplane → scanner → DeviceNet.
    """

    def __init__(self, plc_ip: str, scanner_slot: int):
        self.plc_ip = plc_ip
        self.scanner_slot = scanner_slot
        self._driver = None
        self._cancel_event = threading.Event()
        self._preferred_method: Optional[str] = None  # Learned from first success

    def cancel(self):
        """Cancel an in-progress scan."""
        self._cancel_event.set()

    def connect(self) -> Tuple[bool, str]:
        """
        Establish EtherNet/IP connection to the PLC and verify the scanner module.
        Returns (success, message).
        """
        try:
            from pycomm3 import CIPDriver
        except ImportError:
            return False, ("pycomm3 is not installed. Install it with: "
                           "pip install pycomm3")

        try:
            self._driver = CIPDriver(self.plc_ip)
            self._driver.open()
            logger.info(f"Connected to PLC at {self.plc_ip}")
            return True, "Connected to PLC"
        except Exception as e:
            return False, f"Failed to connect to PLC at {self.plc_ip}: {e}"

    def disconnect(self):
        """Close the EtherNet/IP connection."""
        if self._driver:
            try:
                self._driver.close()
            except Exception:
                pass
            self._driver = None

    def get_scanner_info(self, quick_mode: bool = False) -> Optional[ScannerDiagnostics]:
        """
        Read identity and diagnostic information from the DeviceNet scanner module.

        Args:
            quick_mode: If True, skip heavy CIP object probing (used by monitor).
                       Only reads identity, MAC ID, baud rate, and bus-off counter.
                       Preserves device_failure_bitmap from any prior full scan.
        """
        if not self._driver:
            return None

        from pycomm3 import Services, ClassCode, PADDED_EPATH, PortSegment

        diag = ScannerDiagnostics()

        try:
            # Read scanner identity via backplane
            info = self._driver.get_module_info(self.scanner_slot)
            if info:
                diag.scanner_product_name = info.get("product_name", "Unknown")
                diag.scanner_vendor = CIP_VENDORS.get(
                    info.get("vendor_id", 0),
                    info.get("vendor", "Unknown")
                )
                diag.scanner_serial = info.get("serial", "")
                rev = info.get("revision", {})
                if isinstance(rev, dict):
                    diag.scanner_revision = f"{rev.get('major', 0)}.{rev.get('minor', 0)}"
                else:
                    diag.scanner_revision = str(rev)
                diag.scanner_status = info.get("status", 0) if isinstance(info.get("status"), int) else 0
                diag.scanner_status_text = diag.scanner_product_name
                logger.info(f"Scanner at slot {self.scanner_slot}: {diag.scanner_product_name}")
        except Exception as e:
            logger.warning(f"Could not read scanner identity: {e}")
            diag.error_text = str(e)

        # Build route to scanner module (used for all attribute reads below)
        try:
            route = PADDED_EPATH.encode(
                (*self._driver._cfg["cip_path"][:-1], PortSegment("bp", self.scanner_slot)),
                length=True, pad_length=True,
            )
        except Exception as e:
            logger.warning(f"Could not build scanner route: {e}")
            return diag

        # Read DeviceNet Object (Class 0x03) from the scanner for MAC ID and baud rate
        try:
            # Get MAC ID (attribute 1)
            resp = self._driver.generic_message(
                service=SVC_GET_ATTR_SINGLE,
                class_code=CLASS_DEVICENET,
                instance=1,
                attribute=DNET_ATTR_MAC_ID,
                connected=False,
                unconnected_send=True,
                route_path=route,
                name="dnet_mac_id",
            )
            if resp and resp.value is not None:
                if isinstance(resp.value, bytes) and len(resp.value) >= 2:
                    diag.scanner_mac_id = struct.unpack_from("<H", resp.value)[0]
                elif isinstance(resp.value, int):
                    diag.scanner_mac_id = resp.value
                logger.info(f"Scanner MAC ID: {diag.scanner_mac_id}")

            # Get Baud Rate (attribute 2)
            resp = self._driver.generic_message(
                service=SVC_GET_ATTR_SINGLE,
                class_code=CLASS_DEVICENET,
                instance=1,
                attribute=DNET_ATTR_BAUD_RATE,
                connected=False,
                unconnected_send=True,
                route_path=route,
                name="dnet_baud_rate",
            )
            if resp and resp.value is not None:
                baud_val = 0
                if isinstance(resp.value, bytes) and len(resp.value) >= 1:
                    baud_val = resp.value[0]
                elif isinstance(resp.value, int):
                    baud_val = resp.value
                diag.scanner_baud_rate = BAUD_RATES.get(baud_val, f"Unknown ({baud_val})")
                logger.info(f"Scanner baud rate: {diag.scanner_baud_rate}")

            # Get Bus-Off Counter (attribute 4)
            resp = self._driver.generic_message(
                service=SVC_GET_ATTR_SINGLE,
                class_code=CLASS_DEVICENET,
                instance=1,
                attribute=DNET_ATTR_BUS_OFF_CNT,
                connected=False,
                unconnected_send=True,
                route_path=route,
                name="dnet_bus_off_cnt",
            )
            if resp and resp.value is not None:
                if isinstance(resp.value, bytes) and len(resp.value) >= 2:
                    diag.bus_off_count = struct.unpack_from("<H", resp.value)[0]
                elif isinstance(resp.value, int):
                    diag.bus_off_count = resp.value
                logger.info(f"Bus-off count: {diag.bus_off_count}")

        except Exception as e:
            logger.warning(f"Could not read DeviceNet object attributes: {e}")

        # ── Read scanner's Allocation Table / Device Status ──
        # The scanner knows which nodes are on the network.  Try reading
        # additional attributes and vendor-specific objects to find this data.
        if not quick_mode:
            self._read_scanner_status_table(diag, route)
        else:
            logger.debug("Quick mode: skipping CIP object probing")

        return diag

    def _detect_chassis_slots(self) -> set:
        """
        Probe backplane slots to identify which slots have modules installed.
        Returns a set of occupied slot numbers.

        This is used to filter false positives from CIP attribute bitmaps —
        the scanner's DeviceNet Object attributes can return data where
        bits corresponding to chassis slot positions are set, which are
        backplane module responses and NOT real DeviceNet nodes.
        """
        occupied_slots = set()
        if not self._driver:
            return occupied_slots

        # Probe slots 0-16 (covers most ControlLogix chassis sizes)
        for slot in range(17):
            if slot == self.scanner_slot:
                # The scanner slot itself — don't count as false positive
                continue
            try:
                info = self._driver.get_module_info(slot)
                if info:
                    product = info.get("product_name", f"Module at slot {slot}")
                    occupied_slots.add(slot)
                    logger.debug(f"Chassis slot {slot}: {product}")
            except Exception:
                pass  # Empty slot or no response

        logger.info(
            f"Chassis slot scan: occupied slots = {sorted(occupied_slots)} "
            f"(scanner at slot {self.scanner_slot})")
        return occupied_slots

    def _validate_node_mac_id(self, node: DeviceNetNode, expected_mac: int):
        """
        Validate that a responding node's actual DeviceNet MAC ID matches
        the address we probed.

        Reads DeviceNet Object (Class 0x03) Attribute 1 (MAC ID) from the
        device using the same route. If the device reports a different MAC ID,
        our CIP route hit the wrong device (backplane module, USB adapter, etc.)

        Returns:
          True  — MAC ID confirmed matching
          False — MAC ID confirmed NOT matching (false positive)
          None  — Could not read MAC ID (inconclusive, keep the node)
        """
        from pycomm3 import PortSegment

        # Try the same routing methods to read DeviceNet Object MAC ID
        route_configs = [
            [PortSegment("bp", self.scanner_slot),
             PortSegment(DNET_PORT, expected_mac)],
            [PortSegment("bp", self.scanner_slot),
             PortSegment(3, expected_mac)],
        ]

        for route_segments in route_configs:
            try:
                resp = self._driver.generic_message(
                    service=SVC_GET_ATTR_SINGLE,
                    class_code=CLASS_DEVICENET,   # 0x03
                    instance=1,
                    attribute=DNET_ATTR_MAC_ID,   # Attribute 1
                    connected=False,
                    unconnected_send=True,
                    route_path=route_segments,
                    name=f"validate_mac_{expected_mac}",
                )
                if resp and resp.value is not None:
                    reported_mac = -1
                    if isinstance(resp.value, bytes) and len(resp.value) >= 2:
                        reported_mac = struct.unpack_from("<H", resp.value)[0]
                    elif isinstance(resp.value, int):
                        reported_mac = resp.value

                    if reported_mac >= 0:
                        if reported_mac == expected_mac:
                            logger.debug(
                                f"Node {expected_mac}: MAC ID validated OK")
                            return True
                        else:
                            logger.info(
                                f"Node {expected_mac}: device reports MAC ID "
                                f"{reported_mac} — MISMATCH (false positive)")
                            return False
            except Exception:
                pass

        # Could not validate — inconclusive
        logger.debug(
            f"Node {expected_mac}: MAC ID validation inconclusive "
            f"(DeviceNet Object read failed)")
        return None

    def _read_scanner_status_table(self, diag: ScannerDiagnostics, route):
        """
        Read the scanner module's device status and scanlist via CIP attributes.

        Strategy:
          1. Probe Connection Object (Class 0x05) instances on the scanner —
             each active instance = a connection to a scanned DeviceNet node
          2. Probe Assembly Object (Class 0x04) instances — scanner I/O assemblies
          3. Probe vendor-specific attributes on DeviceNet Object (Class 0x03)
          4. Read Get_Attributes_All on Class 0x03 for any bitmap data

        NOTE: We do NOT filter by chassis slot numbers.  Previous versions
        attempted this but it causes false negatives — a DeviceNet node at
        MAC ID 5 gets removed if chassis slot 5 also has a module.  The data
        we read here comes from the scanner module's own CIP objects, not from
        routing to other backplane modules.
        """
        from pycomm3 import Services

        found_nodes = set()

        # ── Strategy 1: Probe Connection Object instances ──
        # The scanner creates Connection Object (Class 0x05) instances for each
        # I/O connection to a DeviceNet node.  If instance N exists, there's
        # a connection.  Attribute 3 or 4 often contains connection parameters.
        logger.info("Probing scanner CIP objects for scanlist...")
        try:
            for inst in range(1, 65):
                try:
                    resp = self._driver.generic_message(
                        service=SVC_GET_ATTR_ALL,
                        class_code=0x05,  # Connection Object
                        instance=inst,
                        connected=False,
                        unconnected_send=True,
                        route_path=route,
                        name=f"conn_obj_{inst}",
                    )
                    if resp and resp.value is not None:
                        data = resp.value if isinstance(resp.value, bytes) else b''
                        if len(data) >= 2:
                            # Connection exists — try to extract MAC ID from data
                            # Connection Object attr structure varies by vendor
                            logger.info(
                                f"Connection Object instance {inst}: "
                                f"{len(data)} bytes: {data[:24].hex()}")
                            # Instance number itself may correspond to scanlist entry
                            found_nodes.add(inst - 1)  # 1-based instance → 0-based MAC
                except Exception:
                    # Instance doesn't exist — end of connections
                    if inst > 10:
                        break  # Stop probing after a gap
                    continue
        except Exception as e:
            logger.debug(f"Connection Object probing failed: {e}")

        if found_nodes:
            logger.info(
                f"Connection Object scan: found instances → "
                f"potential nodes {sorted(found_nodes)}")

        # ── Strategy 2: Probe Assembly Object instances ──
        # Scanner creates assembly instances for I/O data.  Instance 1 = input
        # assembly, instance 2 = output assembly, higher = per-device assemblies.
        assembly_nodes = set()
        try:
            for inst in [1, 2, 3, 4] + list(range(100, 130)):
                try:
                    resp = self._driver.generic_message(
                        service=SVC_GET_ATTR_SINGLE,
                        class_code=0x04,  # Assembly Object
                        instance=inst,
                        attribute=3,      # Data attribute
                        connected=False,
                        unconnected_send=True,
                        route_path=route,
                        name=f"asm_obj_{inst}",
                    )
                    if resp and resp.value is not None:
                        data = resp.value if isinstance(resp.value, bytes) else b''
                        logger.info(
                            f"Assembly Object instance {inst}: "
                            f"{len(data)} bytes: {data[:24].hex()}")
                except Exception:
                    continue
        except Exception as e:
            logger.debug(f"Assembly Object probing failed: {e}")

        # ── Strategy 3: Probe DeviceNet Object vendor-specific attributes ──
        # The 1756-DNB may have vendor-specific attributes for the online
        # node list, allocated node list, or scanlist.
        # Standard attrs: 1=MAC, 2=Baud, 3=BOI, 4=BusOff, 5=AllocChoice
        # Vendor-specific could be 6+, 100+, etc.
        for attr_id in list(range(5, 16)) + [100, 101, 102, 200, 201]:
            try:
                resp = self._driver.generic_message(
                    service=SVC_GET_ATTR_SINGLE,
                    class_code=CLASS_DEVICENET,
                    instance=1,
                    attribute=attr_id,
                    connected=False,
                    unconnected_send=True,
                    route_path=route,
                    name=f"dnet_attr_{attr_id}",
                )
                if resp and resp.value and isinstance(resp.value, bytes):
                    data = resp.value
                    logger.info(
                        f"DeviceNet Object attr {attr_id}: "
                        f"{len(data)} bytes: {data[:32].hex()}")

                    if len(data) == 8:
                        # 8-byte response = possible 64-bit bitmap
                        bitmap_val = int.from_bytes(data, 'little')
                        bits = [i for i in range(64) if bitmap_val & (1 << i)]
                        if 1 <= len(bits) <= 50:
                            logger.info(
                                f"  → Possible bitmap: nodes = {sorted(bits)}")
                            # Don't add to found_nodes yet — could be anything
                            # Store for cross-reference
                            for mac_id in bits:
                                diag.device_failure_bitmap[mac_id] = True
                    elif len(data) == 64:
                        # 64 bytes = possible per-node status array
                        non_zero = [(i, data[i]) for i in range(64) if data[i] != 0]
                        if non_zero:
                            logger.info(
                                f"  → Possible status array, non-zero: {non_zero}")
                            for mac_id, _ in non_zero:
                                diag.device_failure_bitmap[mac_id] = True
            except Exception:
                continue

        # ── Strategy 4: Read Get_Attributes_All on DeviceNet Object ──
        # Bytes 0-5 are standard attributes.  Bytes 6+ are vendor-specific
        # and MIGHT contain a device bitmap, but we treat them cautiously.
        try:
            resp = self._driver.generic_message(
                service=SVC_GET_ATTR_ALL,
                class_code=CLASS_DEVICENET,
                instance=1,
                connected=False,
                unconnected_send=True,
                route_path=route,
                name="dnet_obj_all",
            )
            if resp and resp.value and isinstance(resp.value, bytes):
                data = resp.value
                logger.info(
                    f"DeviceNet Object Get_All: {len(data)} bytes: "
                    f"{data.hex()}")

                # Log what's beyond the standard 6 bytes
                if len(data) > 6:
                    extra = data[6:]
                    logger.info(
                        f"  → Vendor-specific bytes ({len(extra)}): "
                        f"{extra.hex()}")

                    # If it's exactly 8 bytes, try as bitmap
                    if len(extra) == 8:
                        bitmap_val = int.from_bytes(extra, 'little')
                        bits = [i for i in range(64) if bitmap_val & (1 << i)]
                        if 1 <= len(bits) <= 50:
                            logger.info(
                                f"  → Vendor bitmap bits: {sorted(bits)}")
                            # Store for cross-reference but don't trust alone
                            for mac_id in bits:
                                diag.device_failure_bitmap[mac_id] = True
        except Exception as e:
            logger.debug(f"DeviceNet Object Get_All failed: {e}")

        # ── Strategy 5: Probe scanner-specific CIP objects ──
        # Try classes that AB scanners might support
        for class_code, class_name in [
            (0x02, "MessageRouter"),
            (0x24, "UCMM"),           # DeviceNet UCMM
            (0x34, "ScannerConfig"),   # Vendor-specific
            (0xF4, "Port"),            # CIP Port Object
        ]:
            try:
                resp = self._driver.generic_message(
                    service=SVC_GET_ATTR_ALL,
                    class_code=class_code,
                    instance=1,
                    connected=False,
                    unconnected_send=True,
                    route_path=route,
                    name=f"class_{class_code:#x}",
                )
                if resp and resp.value is not None:
                    data = resp.value if isinstance(resp.value, bytes) else b''
                    if len(data) >= 2:
                        logger.info(
                            f"Class {class_code:#x} ({class_name}) inst 1: "
                            f"{len(data)} bytes: {data[:32].hex()}")
            except Exception:
                continue

        # Add found connection nodes to scanlist
        if found_nodes:
            diag.scanlist_nodes.update(found_nodes)
            for mac_id in found_nodes:
                diag.device_failure_bitmap[mac_id] = True

        # Log summary of all CIP probing
        bitmap_nodes = [i for i in range(64) if diag.device_failure_bitmap[i]]
        scanlist_nodes = sorted(diag.scanlist_nodes)
        logger.info(
            f"CIP probing summary: bitmap nodes={bitmap_nodes}, "
            f"scanlist nodes={scanlist_nodes}")

    def _discover_nodes_via_plc_tags(self) -> Dict[int, str]:
        """
        Use LogixDriver to read PLC controller tags for the scanner module's
        I/O status.  This reads the actual 1756-DNB status structures that
        Studio 5000 and RSNetWorx use for device status display.

        Correct tag paths for 1756-DNB:
          Local:{slot}:S.DeviceStatus[0..63]   SINT[64] — status code per MAC ID
          Local:{slot}:S.DeviceFailureRegister[0..7]  SINT[8] — 64-bit failure bitmap
          Local:{slot}:I.StatusRegister.Run     BOOL — scanner is running
          Local:{slot}:I.StatusRegister.DeviceFailure  BOOL — any device has failed

        DeviceStatus codes:
          0   = Not in scanlist OR healthy (ambiguous)
          16  = Connection in progress
          72  = Connection timeout / no response
          77  = I/O size mismatch
          78  = No message reply
          Other non-zero = error specific to scanner firmware

        DeviceFailureRegister:
          Bit N = 1 → Node N is in scanlist AND has communication failure
          Bit N = 0 → Node N either healthy or not in scanlist

        Returns dict of {mac_id: status_string} for discovered nodes.
        """
        # DeviceNet status code descriptions (from Rockwell 1756-PM004)
        DEVICENET_STATUS_CODES = {
            0: "OK / Not in scanlist",
            16: "Connection in progress",
            48: "Connection shutting down",
            64: "Connection timed out (idle)",
            72: "Connection timeout",
            73: "Connection timeout (duplicate MAC ID)",
            74: "Connection timeout (bus off)",
            75: "Connection timeout (resources)",
            76: "Connection timeout (not configured)",
            77: "I/O size mismatch",
            78: "No message reply",
            79: "No COS/Cyclic connection",
            80: "Explicit message connection failed",
            96: "Scanlist entry disabled",
            144: "Scanner not running",
        }

        discovered = {}

        try:
            from pycomm3 import LogixDriver
        except ImportError:
            logger.debug("LogixDriver not available for tag-based discovery")
            return discovered

        slot_str = str(self.scanner_slot)

        try:
            with LogixDriver(self.plc_ip) as plc:
                plc.open()

                # ── 1. Read DeviceStatus array (SINT[64]) ──
                # Each element is a status code for the corresponding MAC ID
                device_status_values = [0] * 64
                status_read_ok = False

                # Try array read first (most efficient)
                try:
                    result = plc.read(f"Local:{slot_str}:S.DeviceStatus{{64}}")
                    if result and result.value is not None:
                        val = result.value
                        if isinstance(val, (list, tuple)):
                            device_status_values = list(val[:64])
                            status_read_ok = True
                            logger.info(
                                f"DeviceStatus array read OK: "
                                f"{[i for i, v in enumerate(device_status_values) if v != 0]}")
                        elif isinstance(val, (bytes, bytearray)):
                            device_status_values = [
                                struct.unpack_from('b', val, i)[0]
                                for i in range(min(64, len(val)))
                            ]
                            status_read_ok = True
                            logger.info(
                                f"DeviceStatus bytes read OK: "
                                f"non-zero at {[i for i, v in enumerate(device_status_values) if v != 0]}")
                        else:
                            logger.info(
                                f"DeviceStatus unexpected type: "
                                f"{type(val).__name__} = {repr(val)[:200]}")
                except Exception as e:
                    logger.debug(f"Array read of DeviceStatus failed: {e}")

                # Fallback: read individual elements
                if not status_read_ok:
                    logger.info("Trying individual DeviceStatus element reads...")
                    any_read = False
                    for mac_id in range(64):
                        try:
                            result = plc.read(
                                f"Local:{slot_str}:S.DeviceStatus[{mac_id}]")
                            if result and result.value is not None:
                                val = result.value
                                if isinstance(val, int):
                                    device_status_values[mac_id] = val
                                    any_read = True
                                elif isinstance(val, bytes) and len(val) >= 1:
                                    device_status_values[mac_id] = struct.unpack_from(
                                        'b', val)[0]
                                    any_read = True
                        except Exception:
                            if mac_id == 0:
                                logger.debug(
                                    f"Individual DeviceStatus[0] read failed — "
                                    f"tag path may not exist for this scanner")
                                break  # No point trying the rest
                    if any_read:
                        status_read_ok = True
                        logger.info(
                            f"Individual DeviceStatus reads: non-zero at "
                            f"{[i for i, v in enumerate(device_status_values) if v != 0]}")

                # ── 2. Read DeviceFailureRegister (SINT[8] = 64-bit bitmap) ──
                failure_bitmap = 0  # 64-bit integer
                failure_read_ok = False

                try:
                    result = plc.read(
                        f"Local:{slot_str}:S.DeviceFailureRegister{{8}}")
                    if result and result.value is not None:
                        val = result.value
                        if isinstance(val, (list, tuple)):
                            # SINT[8] → 64-bit bitmap
                            for i, byte_val in enumerate(val[:8]):
                                if isinstance(byte_val, int):
                                    failure_bitmap |= (byte_val & 0xFF) << (i * 8)
                            failure_read_ok = True
                        elif isinstance(val, (bytes, bytearray)):
                            failure_bitmap = int.from_bytes(
                                val[:8].ljust(8, b'\x00'), 'little')
                            failure_read_ok = True
                        elif isinstance(val, int):
                            failure_bitmap = val
                            failure_read_ok = True

                        if failure_read_ok:
                            failed_nodes = [
                                i for i in range(64)
                                if failure_bitmap & (1 << i)]
                            logger.info(
                                f"DeviceFailureRegister: bitmap=0x{failure_bitmap:016x}, "
                                f"failed nodes={failed_nodes}")
                except Exception as e:
                    logger.debug(f"DeviceFailureRegister read failed: {e}")

                # ── 3. Read scanner running status ──
                scanner_running = None
                try:
                    result = plc.read(
                        f"Local:{slot_str}:I.StatusRegister.Run")
                    if result and result.value is not None:
                        scanner_running = bool(result.value)
                        logger.info(f"Scanner Run status: {scanner_running}")
                except Exception:
                    pass

                try:
                    result = plc.read(
                        f"Local:{slot_str}:I.StatusRegister.DeviceFailure")
                    if result and result.value is not None:
                        logger.info(
                            f"Scanner DeviceFailure flag: {bool(result.value)}")
                except Exception:
                    pass

                # ── 4. Combine results to identify nodes ──
                if status_read_ok or failure_read_ok:
                    for mac_id in range(64):
                        status_code = device_status_values[mac_id] if mac_id < len(device_status_values) else 0
                        has_failure = bool(failure_bitmap & (1 << mac_id))

                        if status_code != 0:
                            # Non-zero status = DEFINITELY in scanlist with error
                            desc = DEVICENET_STATUS_CODES.get(
                                status_code,
                                f"Error code {status_code}")
                            discovered[mac_id] = f"In Scanlist — {desc}"

                        elif has_failure:
                            # Failure bit set but status=0: comm failure
                            discovered[mac_id] = "In Scanlist — Communication Failure"

                    # Log summary
                    if discovered:
                        logger.info(
                            f"Tag-based discovery found {len(discovered)} "
                            f"faulted/configured nodes: "
                            f"{sorted(discovered.keys())}")
                    else:
                        logger.info(
                            "Tag-based status: all DeviceStatus values are 0 "
                            "and no failure bits set — nodes may all be healthy")

                # ── 4b. Try connection-specific I/O tags ──
                # The 1756-DNB creates I/O tags like Local:{slot}:I.Data
                # which contains the actual I/O data from DeviceNet nodes.
                # If input data exists and is non-zero, nodes are communicating.
                try:
                    result = plc.read(f"Local:{slot_str}:I")
                    if result and result.value is not None:
                        val = result.value
                        logger.info(
                            f"Scanner I tag: type={type(val).__name__}, "
                            f"value preview={repr(val)[:400]}")

                        # If structured, examine fields
                        if isinstance(val, dict):
                            for key, fval in val.items():
                                logger.info(
                                    f"  I.{key}: {type(fval).__name__} = "
                                    f"{repr(fval)[:200]}")
                except Exception as e:
                    logger.debug(f"Scanner I tag read failed: {e}")

                # ── 4c. Try reading scanner config tags for scanlist ──
                try:
                    result = plc.read(f"Local:{slot_str}:C")
                    if result and result.value is not None:
                        val = result.value
                        logger.info(
                            f"Scanner C (config) tag: type={type(val).__name__}, "
                            f"value preview={repr(val)[:400]}")

                        if isinstance(val, dict):
                            for key, fval in val.items():
                                logger.info(
                                    f"  C.{key}: {type(fval).__name__} = "
                                    f"{repr(fval)[:200]}")
                except Exception as e:
                    logger.debug(f"Scanner C tag read failed: {e}")

                # ── 4d. Try reading Status tag (the full S structure) ──
                try:
                    result = plc.read(f"Local:{slot_str}:S")
                    if result and result.value is not None:
                        val = result.value
                        logger.info(
                            f"Scanner S tag: type={type(val).__name__}, "
                            f"value preview={repr(val)[:400]}")

                        if isinstance(val, dict):
                            for key, fval in val.items():
                                logger.info(
                                    f"  S.{key}: {type(fval).__name__} = "
                                    f"{repr(fval)[:200]}")
                                # Look for scanlist or node-related fields
                                key_lower = key.lower()
                                if any(kw in key_lower for kw in [
                                    'scan', 'node', 'device', 'alloc',
                                    'conn', 'online', 'active', 'list',
                                ]):
                                    logger.info(
                                        f"  → Interesting field S.{key}: "
                                        f"{repr(fval)[:300]}")
                except Exception as e:
                    logger.debug(f"Scanner S tag read failed: {e}")

                # ── 5. Enumerate all scanner tags for additional clues ──
                # This always runs to log available tags for debugging
                try:
                    tag_list = plc.get_tag_list()
                    scanner_tags = []
                    for tag_info in tag_list:
                        name = (tag_info.get("tag_name", "")
                                if isinstance(tag_info, dict)
                                else str(getattr(tag_info, 'tag_name', '')))
                        if f"Local:{slot_str}:" in name:
                            scanner_tags.append(name)
                    if scanner_tags:
                        logger.info(
                            f"All scanner tags for slot {slot_str} "
                            f"({len(scanner_tags)} total): "
                            f"{scanner_tags[:50]}")

                        # Look for tags with interesting names
                        for tag_name in scanner_tags:
                            tag_lower = tag_name.lower()
                            if any(kw in tag_lower for kw in [
                                'scan', 'alloc', 'node', 'conn',
                                'online', 'active', 'map',
                            ]):
                                # Try reading this tag
                                try:
                                    result = plc.read(tag_name)
                                    if result and result.value is not None:
                                        logger.info(
                                            f"Interesting tag '{tag_name}': "
                                            f"{type(result.value).__name__} = "
                                            f"{repr(result.value)[:200]}")
                                except Exception:
                                    pass
                    else:
                        logger.warning(
                            f"No tags found for Local:{slot_str}: — "
                            f"scanner may not be configured in PLC project")
                except Exception as e:
                    logger.debug(f"Tag list enumeration failed: {e}")

        except Exception as e:
            logger.warning(f"PLC tag discovery failed: {e}")

        if discovered:
            logger.info(
                f"Tag-based discovery total: {len(discovered)} nodes: "
                f"{sorted(discovered.keys())}")
        return discovered

    def _detect_active_nodes_via_io(
        self, plc, slot_str: str
    ) -> Dict[int, str]:
        """
        Try to detect actively communicating DeviceNet nodes by reading
        the scanner's I/O input data structure.

        The 1756-DNB maps I/O data from each scanned node into the
        Local:{slot}:I.Data structure. Non-zero data at a node position
        indicates active communication.

        Also checks the scanner's tag list for connection-specific tags
        that reveal configured nodes.
        """
        io_nodes = {}

        # Try reading the full input data structure
        try:
            result = plc.read(f"Local:{slot_str}:I")
            if result and result.value is not None:
                val = result.value
                logger.info(
                    f"Scanner I tag: type={type(val).__name__}, "
                    f"value={repr(val)[:300]}")

                # If it's a dict (structured tag), look for data arrays
                if isinstance(val, dict):
                    for key, field_val in val.items():
                        key_lower = key.lower()
                        if 'data' in key_lower or 'status' in key_lower:
                            logger.info(
                                f"  Scanner I.{key}: "
                                f"{type(field_val).__name__} = "
                                f"{repr(field_val)[:200]}")
        except Exception as e:
            logger.debug(f"Scanner I tag read failed: {e}")

        # Try reading the config data which may list connections
        try:
            result = plc.read(f"Local:{slot_str}:C")
            if result and result.value is not None:
                val = result.value
                logger.info(
                    f"Scanner C (config) tag: type={type(val).__name__}, "
                    f"value={repr(val)[:300]}")
        except Exception as e:
            logger.debug(f"Scanner C tag read failed: {e}")

        return io_nodes

    def _parse_scanner_input_tag(self, value) -> Dict[int, str]:
        """Parse a scanner input tag value to extract device status."""
        discovered = {}

        if isinstance(value, dict):
            # Structured tag — look for status fields
            for key, val in value.items():
                key_lower = key.lower()
                if any(kw in key_lower for kw in [
                    "status", "online", "node", "device", "fault", "comm"
                ]):
                    logger.info(f"  Scanner I/O field '{key}': {repr(val)[:100]}")
                    if isinstance(val, (int, bytes)):
                        parsed = self._parse_bitmap_value(val)
                        if parsed:
                            for mac_id in parsed:
                                discovered[mac_id] = f"Online (from I.{key})"
                    elif isinstance(val, (list, tuple)):
                        # Array of per-node values
                        for i, v in enumerate(val):
                            if v and i < 64:
                                discovered[i] = f"Status={v} (from I.{key}[{i}])"

        elif isinstance(value, (bytes, bytearray)):
            # Raw bytes — might contain device bitmap
            if len(value) >= 8:
                parsed = self._parse_bitmap_value(value[:8])
                if parsed:
                    for mac_id in parsed:
                        discovered[mac_id] = "Online (from input data)"

        return discovered

    @staticmethod
    def _parse_bitmap_value(value) -> List[int]:
        """Parse an integer or bytes value as a 64-bit MAC ID bitmap."""
        if isinstance(value, int):
            bitmap = value
        elif isinstance(value, (bytes, bytearray)):
            bitmap = int.from_bytes(value[:8], 'little')
        else:
            return []

        macs = []
        for mac_id in range(64):
            if bitmap & (1 << mac_id):
                macs.append(mac_id)

        # Sanity check — if nearly all bits set, probably not a bitmap
        if len(macs) > 50:
            return []
        return macs

    def scan_node(self, mac_id: int, try_all: bool = False) -> DeviceNetNode:
        """
        Scan a single DeviceNet node.

        Args:
            mac_id: DeviceNet MAC ID (0-63)
            try_all: If True, try ALL methods (for pre-discovered nodes).
                     If False, stop early when short error codes indicate
                     the node is absent.
        """
        node = DeviceNetNode(mac_id=mac_id)

        if not self._driver:
            node.error_text = "Not connected"
            return node

        start_time = time.time()

        # Build method list: [(name, func, min_bytes), ...]
        methods = list(self._scan_methods())
        if self._preferred_method:
            preferred = [(n, f, m) for n, f, m in methods if n == self._preferred_method]
            others = [(n, f, m) for n, f, m in methods if n != self._preferred_method]
            methods = preferred + others

        last_error = ""
        short_error_count = 0

        for method_name, method_func, min_bytes in methods:
            if not try_all and short_error_count >= 2:
                break

            try:
                resp = method_func(mac_id)

                diag = {"method": method_name, "mac_id": mac_id}

                if resp is None:
                    diag["result"] = "resp=None"
                    node.scan_diagnostics.append(diag)
                    last_error = "No response object"
                    continue

                diag["resp_type"] = type(resp).__name__
                diag["error"] = str(getattr(resp, "error", "")) or ""

                if resp.value is not None:
                    raw_data = resp.value if isinstance(resp.value, bytes) else b""
                    if isinstance(resp.value, bytes):
                        diag["value_len"] = len(raw_data)
                        diag["value_hex"] = raw_data[:48].hex()

                    if len(raw_data) >= min_bytes and min_bytes >= 10:
                        # ── Full identity response ──
                        node.is_online = True
                        node.raw_identity = raw_data
                        node.response_time_ms = round(
                            (time.time() - start_time) * 1000, 1)

                        identity = decode_identity_object(raw_data)
                        if identity:
                            node.vendor_id = identity.get("vendor_id", 0)
                            node.vendor_name = CIP_VENDORS.get(
                                node.vendor_id, f"Vendor ID {node.vendor_id}")
                            node.product_type = identity.get("device_type", 0)
                            node.product_type_name = CIP_PRODUCT_TYPES.get(
                                node.product_type, f"Type {node.product_type}")
                            node.product_code = identity.get("product_code", 0)
                            node.revision_major = identity.get("revision_major", 0)
                            node.revision_minor = identity.get("revision_minor", 0)
                            node.serial_number = identity.get("serial_number", "")
                            node.product_name = identity.get("product_name", "")
                            node.device_status = identity.get("status", 0)
                            node.status_text = decode_device_status(node.device_status)
                        else:
                            node.product_name = f"(raw: {len(raw_data)} bytes)"
                            node.status_text = "Online (non-standard identity)"

                        diag["result"] = "SUCCESS"
                        node.scan_diagnostics.append(diag)

                        if not self._preferred_method:
                            self._preferred_method = method_name
                            logger.info(
                                f"Locking scan method to '{method_name}' "
                                f"(first success on MAC {mac_id})")

                        logger.info(
                            f"Node {mac_id}: {node.product_name} "
                            f"({node.vendor_name}) via {method_name}")
                        return node

                    elif len(raw_data) >= min_bytes and min_bytes < 10:
                        # ── Partial probe success (get-single or dnet-obj) ──
                        node.is_online = True
                        node.raw_identity = raw_data
                        node.response_time_ms = round(
                            (time.time() - start_time) * 1000, 1)

                        if "get-single" in method_name and len(raw_data) >= 2:
                            vid = struct.unpack_from("<H", raw_data)[0]
                            node.vendor_id = vid
                            node.vendor_name = CIP_VENDORS.get(
                                vid, f"Vendor ID {vid}")
                            node.product_name = "(partial — Get_Attr_Single)"
                            node.status_text = "Online (single attr read)"
                        else:
                            node.product_name = "(detected via DeviceNet Object)"
                            node.status_text = "Online (minimal probe)"

                        diag["result"] = f"SUCCESS (partial, {len(raw_data)}B)"
                        node.scan_diagnostics.append(diag)

                        # Don't lock preferred method on partial results —
                        # keep trying for a full identity from another method
                        logger.info(
                            f"Node {mac_id}: partial detection via "
                            f"{method_name} ({len(raw_data)}B)")

                        # Continue trying other methods for full identity,
                        # but we already know the node is online
                        continue

                    elif raw_data:
                        # Response shorter than this method's minimum
                        short_error_count += 1
                        diag["result"] = (
                            f"SCANNER_ERROR ({len(raw_data)}B: "
                            f"{raw_data.hex()})")
                        last_error = (
                            f"Scanner error 0x{raw_data.hex()} "
                            f"via {method_name}")
                        node.scan_diagnostics.append(diag)
                        continue

                # No value
                err = diag["error"]
                last_error = err or "No data"
                diag["result"] = f"NO_DATA: {last_error}"
                node.scan_diagnostics.append(diag)

            except Exception as e:
                err_str = str(e)
                last_error = err_str
                diag = {
                    "method": method_name,
                    "mac_id": mac_id,
                    "result": f"EXCEPTION: {err_str}",
                }
                node.scan_diagnostics.append(diag)

        # If partial detection succeeded earlier but no full identity found,
        # try reading individual identity attributes one at a time.
        # Some devices (like Flex I/O) respond to single-attribute reads
        # even when Get_Attributes_All fails through scanner routing.
        if node.is_online and not node.product_name.startswith("(raw"):
            if not (node.vendor_id and node.product_name and
                    not node.product_name.startswith("(")):
                self._read_identity_individually(node)

        if node.is_online:
            node.response_time_ms = round(
                (time.time() - start_time) * 1000, 1)
            return node

        # All methods failed
        node.is_online = False
        node.error_text = last_error
        node.response_time_ms = round((time.time() - start_time) * 1000, 1)
        return node

    def _scan_methods(self):
        """Return an ordered list of (name, callable, min_bytes) scan methods.

        min_bytes: minimum response size to consider the node online.
          - Identity Object methods: 10+ bytes (full identity is ~20-30)
          - Get_Attribute_Single methods: 2 bytes (just the attribute value)
          - DeviceNet Object methods: 1 byte (any response = device exists)

        IMPORTANT: Methods that include the CIP path prefix in the route
        (encoded-route, full-path driver) were found to route to BACKPLANE
        SLOTS instead of DeviceNet nodes.  Removed to prevent false positives.
        """
        return [
            # Nested UCMM — explicitly builds inner Unconnected Send to DeviceNet
            ("nested UCMM port 2", self._scan_via_nested_ucmm, 10),
            ("nested UCMM port 3", self._scan_via_nested_ucmm_port3, 10),
            # Raw PortSegment list — pycomm3 encodes internally
            ("raw-segment port 2", self._scan_via_multihop_ucmm, 10),
            ("raw-segment port 3", self._scan_via_multihop_port3, 10),
            # Get_Attribute_Single for vendor ID — 2 bytes is valid
            ("get-single port 2", self._scan_via_get_single_port2, 2),
            # Read DeviceNet Object — any response means device exists
            ("dnet-obj port 2", self._scan_via_dnet_object_port2, 1),
        ]

    # ── Identity attribute fallback ────────────────────────────────────
    # When Get_Attributes_All fails but the device is confirmed online,
    # try reading each Identity Object attribute individually.

    def _read_identity_individually(self, node: DeviceNetNode):
        """
        Read Identity Object attributes one at a time via Get_Attribute_Single.

        Some devices (particularly Flex I/O adapters behind scanner modules)
        don't respond to Get_Attributes_All through CIP pass-through routing,
        but DO respond to individual attribute reads.

        Identity Object (Class 0x01, Instance 1) attributes:
          1 = Vendor ID (UINT, 2 bytes)
          2 = Device Type (UINT, 2 bytes)
          3 = Product Code (UINT, 2 bytes)
          4 = Revision (USINT major + USINT minor, 2 bytes)
          5 = Status (WORD, 2 bytes)
          6 = Serial Number (UDINT, 4 bytes)
          7 = Product Name (SHORT_STRING: 1 byte len + chars)
        """
        from pycomm3 import PortSegment

        route_segments = [
            PortSegment("bp", self.scanner_slot),
            PortSegment(DNET_PORT, node.mac_id),
        ]

        attrs_read = 0

        def _read_attr(attr_id, attr_name):
            """Read a single Identity attribute, return raw bytes or None."""
            try:
                resp = self._driver.generic_message(
                    service=SVC_GET_ATTR_SINGLE,
                    class_code=CLASS_IDENTITY,
                    instance=1,
                    attribute=attr_id,
                    connected=False,
                    unconnected_send=True,
                    route_path=route_segments,
                    name=f"node{node.mac_id}_id_attr{attr_id}",
                )
                if resp and resp.value is not None:
                    data = resp.value if isinstance(resp.value, bytes) else b""
                    if isinstance(resp.value, int):
                        return resp.value
                    if data:
                        return data
            except Exception as e:
                logger.debug(
                    f"Node {node.mac_id} Identity attr {attr_id} "
                    f"({attr_name}) failed: {e}")
            return None

        # Attr 1: Vendor ID (UINT)
        val = _read_attr(1, "Vendor ID")
        if val is not None:
            if isinstance(val, int):
                node.vendor_id = val
            elif isinstance(val, bytes) and len(val) >= 2:
                node.vendor_id = struct.unpack_from("<H", val)[0]
            if node.vendor_id:
                node.vendor_name = CIP_VENDORS.get(
                    node.vendor_id, f"Vendor ID {node.vendor_id}")
                attrs_read += 1

        # Attr 2: Device Type (UINT)
        val = _read_attr(2, "Device Type")
        if val is not None:
            if isinstance(val, int):
                node.product_type = val
            elif isinstance(val, bytes) and len(val) >= 2:
                node.product_type = struct.unpack_from("<H", val)[0]
            if node.product_type:
                node.product_type_name = CIP_PRODUCT_TYPES.get(
                    node.product_type, f"Type {node.product_type}")
                attrs_read += 1

        # Attr 3: Product Code (UINT)
        val = _read_attr(3, "Product Code")
        if val is not None:
            if isinstance(val, int):
                node.product_code = val
            elif isinstance(val, bytes) and len(val) >= 2:
                node.product_code = struct.unpack_from("<H", val)[0]
            attrs_read += 1

        # Attr 4: Revision (USINT major + USINT minor)
        val = _read_attr(4, "Revision")
        if val is not None:
            if isinstance(val, bytes) and len(val) >= 2:
                node.revision_major = val[0]
                node.revision_minor = val[1]
                attrs_read += 1
            elif isinstance(val, int):
                node.revision_major = (val >> 8) & 0xFF
                node.revision_minor = val & 0xFF
                attrs_read += 1

        # Attr 5: Status (WORD)
        val = _read_attr(5, "Status")
        if val is not None:
            if isinstance(val, int):
                node.device_status = val
            elif isinstance(val, bytes) and len(val) >= 2:
                node.device_status = struct.unpack_from("<H", val)[0]
            node.status_text = decode_device_status(node.device_status)
            attrs_read += 1

        # Attr 6: Serial Number (UDINT)
        val = _read_attr(6, "Serial Number")
        if val is not None:
            if isinstance(val, int):
                node.serial_number = f"{val:08X}"
            elif isinstance(val, bytes) and len(val) >= 4:
                serial = struct.unpack_from("<I", val)[0]
                node.serial_number = f"{serial:08X}"
            attrs_read += 1

        # Attr 7: Product Name (SHORT_STRING)
        val = _read_attr(7, "Product Name")
        if val is not None:
            if isinstance(val, bytes) and len(val) >= 1:
                # SHORT_STRING: first byte = length, rest = chars
                name_len = val[0]
                if name_len > 0 and len(val) >= 1 + name_len:
                    node.product_name = val[1:1 + name_len].decode(
                        "ascii", errors="replace").strip("\x00")
                elif len(val) > 1:
                    # Some implementations skip the length byte
                    node.product_name = val.decode(
                        "ascii", errors="replace").strip("\x00")
                attrs_read += 1
            elif isinstance(val, str):
                node.product_name = val.strip("\x00")
                attrs_read += 1

        if attrs_read > 0:
            logger.info(
                f"Node {node.mac_id}: individual attr reads got "
                f"{attrs_read}/7 attributes — "
                f"vendor={node.vendor_name}, "
                f"product='{node.product_name}', "
                f"serial={node.serial_number}")
            if not node.product_name or node.product_name.startswith("("):
                node.product_name = (
                    f"{node.vendor_name or 'Unknown'} "
                    f"{node.product_type_name or 'Device'}")
                node.status_text = (
                    f"Online ({attrs_read} of 7 identity attrs read)")
        else:
            logger.info(
                f"Node {node.mac_id}: all individual attr reads failed — "
                f"device online but identity not readable via backplane")

    # ── Primary methods: PADDED_EPATH encoded routes ────────────────────
    # These match the encoding format used by get_scanner_info(), which
    # includes the CIP path prefix from the driver's config.  The raw
    # PortSegment list methods below do NOT include this prefix, which
    # is why they fail on many firmware versions.

    def _scan_via_encoded_route_port2(self, mac_id: int):
        """
        Encoded PADDED_EPATH route through DeviceNet port 2.
        Uses the same encoding approach as get_scanner_info() which is
        known to work.  Includes the driver's CIP path prefix.
        """
        from pycomm3 import PADDED_EPATH, PortSegment

        # Build full route: CIP path prefix → backplane/slot → dnet_port/mac_id
        try:
            cip_prefix = self._driver._cfg["cip_path"][:-1]
        except (AttributeError, KeyError, TypeError):
            cip_prefix = ()

        route = PADDED_EPATH.encode(
            (*cip_prefix,
             PortSegment("bp", self.scanner_slot),
             PortSegment(DNET_PORT, mac_id)),
            length=True, pad_length=True,
        )

        if mac_id <= 1:
            logger.info(
                f"Encoded route to MAC {mac_id}: "
                f"prefix={cip_prefix} → bp/{self.scanner_slot} → "
                f"port{DNET_PORT}/{mac_id}  ({route.hex()})")

        return self._driver.generic_message(
            service=SVC_GET_ATTR_ALL,
            class_code=CLASS_IDENTITY,
            instance=1,
            connected=False,
            unconnected_send=True,
            route_path=route,
            name=f"dnet_node_{mac_id}_enc_p2",
        )

    def _scan_via_encoded_route_port3(self, mac_id: int):
        """Same as port 2 but using port 3 for the DeviceNet network."""
        from pycomm3 import PADDED_EPATH, PortSegment

        try:
            cip_prefix = self._driver._cfg["cip_path"][:-1]
        except (AttributeError, KeyError, TypeError):
            cip_prefix = ()

        route = PADDED_EPATH.encode(
            (*cip_prefix,
             PortSegment("bp", self.scanner_slot),
             PortSegment(3, mac_id)),
            length=True, pad_length=True,
        )

        return self._driver.generic_message(
            service=SVC_GET_ATTR_ALL,
            class_code=CLASS_IDENTITY,
            instance=1,
            connected=False,
            unconnected_send=True,
            route_path=route,
            name=f"dnet_node_{mac_id}_enc_p3",
        )

    # ── Fallback: raw PortSegment list methods ──────────────────────────
    # These pass PortSegment objects directly.  pycomm3 encodes them but
    # may not include the CIP path prefix, causing routing failures on
    # some ENBT/scanner combinations.

    def _scan_via_multihop_ucmm(self, mac_id: int):
        """
        Raw PortSegment list — multi-hop through DeviceNet port 2.
        """
        from pycomm3 import PortSegment

        route_segments = [
            PortSegment("bp", self.scanner_slot),
            PortSegment(DNET_PORT, mac_id),
        ]

        return self._driver.generic_message(
            service=SVC_GET_ATTR_ALL,
            class_code=CLASS_IDENTITY,
            instance=1,
            connected=False,
            unconnected_send=True,
            route_path=route_segments,
            name=f"dnet_node_{mac_id}_identity",
        )

    def _scan_via_multihop_port3(self, mac_id: int):
        """
        Raw PortSegment list — multi-hop through DeviceNet port 3.
        """
        from pycomm3 import PortSegment

        route_segments = [
            PortSegment("bp", self.scanner_slot),
            PortSegment(3, mac_id),
        ]

        return self._driver.generic_message(
            service=SVC_GET_ATTR_ALL,
            class_code=CLASS_IDENTITY,
            instance=1,
            connected=False,
            unconnected_send=True,
            route_path=route_segments,
            name=f"dnet_node_{mac_id}_port3",
        )

    # ── Connected messaging methods ─────────────────────────────────────
    # Use connected=True instead of unconnected_send.  pycomm3 opens a
    # Forward Open connection first.  Some scanners route explicit messages
    # differently on connected vs unconnected paths.

    def _scan_via_connected_port2(self, mac_id: int):
        """Connected messaging — Forward Open through DeviceNet port 2."""
        from pycomm3 import PortSegment

        route_segments = [
            PortSegment("bp", self.scanner_slot),
            PortSegment(DNET_PORT, mac_id),
        ]

        return self._driver.generic_message(
            service=SVC_GET_ATTR_ALL,
            class_code=CLASS_IDENTITY,
            instance=1,
            connected=True,
            unconnected_send=False,
            route_path=route_segments,
            name=f"dnet_node_{mac_id}_conn_p2",
        )

    def _scan_via_connected_port3(self, mac_id: int):
        """Connected messaging — Forward Open through DeviceNet port 3."""
        from pycomm3 import PortSegment

        route_segments = [
            PortSegment("bp", self.scanner_slot),
            PortSegment(3, mac_id),
        ]

        return self._driver.generic_message(
            service=SVC_GET_ATTR_ALL,
            class_code=CLASS_IDENTITY,
            instance=1,
            connected=True,
            unconnected_send=False,
            route_path=route_segments,
            name=f"dnet_node_{mac_id}_conn_p3",
        )

    # ── Get_Attribute_Single (0x0E) instead of Get_Attributes_All (0x01) ──
    # Some devices (particularly Flex I/O adapters) may support single
    # attribute reads but not the "all" service.  Read vendor ID (attr 1)
    # as a minimal identity probe.

    def _scan_via_get_single_port2(self, mac_id: int):
        """Get_Attribute_Single for Identity vendor ID through port 2."""
        from pycomm3 import PortSegment

        route_segments = [
            PortSegment("bp", self.scanner_slot),
            PortSegment(DNET_PORT, mac_id),
        ]

        return self._driver.generic_message(
            service=SVC_GET_ATTR_SINGLE,
            class_code=CLASS_IDENTITY,
            instance=1,
            attribute=1,   # Vendor ID
            connected=False,
            unconnected_send=True,
            route_path=route_segments,
            name=f"dnet_node_{mac_id}_single_p2",
        )

    def _scan_via_dnet_object_port2(self, mac_id: int):
        """
        Read DeviceNet Object (Class 0x03) MAC ID attribute via port 2.

        Some devices (particularly Flex I/O adapters) may not support
        Get_Attributes_All on the Identity Object but will respond to
        reads on the DeviceNet Object, which is mandatory on all
        DeviceNet devices.
        """
        from pycomm3 import PortSegment

        route_segments = [
            PortSegment("bp", self.scanner_slot),
            PortSegment(DNET_PORT, mac_id),
        ]

        return self._driver.generic_message(
            service=SVC_GET_ATTR_SINGLE,
            class_code=CLASS_DEVICENET,   # 0x03 — DeviceNet Object
            instance=1,
            attribute=DNET_ATTR_MAC_ID,   # Attribute 1 — MAC ID
            connected=False,
            unconnected_send=True,
            route_path=route_segments,
            name=f"dnet_node_{mac_id}_dnetobj_p2",
        )

    # ── Full CIPDriver path (new connection per node) ───────────────────
    # Opens a brand new CIPDriver with the full CIP path to the target node.
    # Slow (new TCP connection + Forward Open per node) but avoids any
    # issues with how generic_message handles multi-hop route_path encoding.

    def _scan_via_full_path_driver(self, mac_id: int):
        """
        Open a dedicated CIPDriver with full path to the DeviceNet node.
        Uses pycomm3's own path parsing for the complete route.
        """
        from pycomm3 import CIPDriver

        # Build CIP path string: IP/bp/slot/dnet_port/mac_id
        path = f"{self.plc_ip}/bp/{self.scanner_slot}/{DNET_PORT}/{mac_id}"

        try:
            driver2 = CIPDriver(path)
            driver2.open()
            try:
                resp = driver2.generic_message(
                    service=SVC_GET_ATTR_ALL,
                    class_code=CLASS_IDENTITY,
                    instance=1,
                    connected=False,
                    unconnected_send=True,
                    route_path=True,
                    name=f"dnet_node_{mac_id}_fullpath",
                )
                return resp
            finally:
                try:
                    driver2.close()
                except Exception:
                    pass
        except Exception as e:
            # Create a mock response-like object for the error
            logger.debug(f"Full-path driver to MAC {mac_id} failed: {e}")
            raise

    # ── Nested UCMM methods ────────────────────────────────────────────
    # These manually build an inner Unconnected Send body and send it
    # to the scanner's Connection Manager.  The scanner then processes
    # the inner body and routes through DeviceNet.

    def _scan_via_nested_ucmm(self, mac_id: int):
        """
        Nested Unconnected Send through DeviceNet port 2.

        Outer UCMM routes to the scanner module via backplane.
        Inner UCMM body contains the actual request + DeviceNet route.
        The scanner's Connection Manager processes the inner body.
        """
        return self.__nested_ucmm_impl(mac_id, DNET_PORT)

    def _scan_via_nested_ucmm_port3(self, mac_id: int):
        """Nested Unconnected Send through DeviceNet port 3."""
        return self.__nested_ucmm_impl(mac_id, 3)

    def __nested_ucmm_impl(self, mac_id: int, port: int):
        """
        Method 2: Nested Unconnected Send (double UCMM).

        Some ENBT/scanner firmware doesn't properly forward single-UCMM
        multi-hop routes.  Instead, we manually build an inner UCMM body
        that the scanner's Connection Manager will process, routing the
        embedded Get_Attributes_All through DeviceNet to the target node.

        Outer UCMM (built by pycomm3):
          Routes to scanner via backplane
          Embedded service = 0x52 (Unconnected Send) to scanner's CM

        Inner UCMM body (our request_data):
          Priority/timeout + embedded Get_Attr_All + DeviceNet route
        """
        from pycomm3 import PADDED_EPATH, PortSegment, UINT
        from pycomm3.packets.util import request_path, PRIORITY, TIMEOUT_TICKS

        # ── Build the innermost CIP request (runs on the DeviceNet node)
        inner_service = bytes([SVC_GET_ATTR_ALL])
        inner_path = request_path(
            class_code=CLASS_IDENTITY, instance=b"\x01")
        inner_msg = inner_service + inner_path

        # ── Build the DeviceNet route
        dn_route = PADDED_EPATH.encode(
            (PortSegment(DNET_PORT, mac_id),),
            length=True, pad_length=True,
        )

        # ── Build the inner UCMM body (what the scanner's CM will process)
        # Format: priority + timeout + msg_size + message + [pad] + route
        msg_len = len(inner_msg)
        pad = b"\x00" if msg_len % 2 else b""
        inner_ucmm_body = b"".join([
            PRIORITY,
            TIMEOUT_TICKS,
            UINT.encode(msg_len),
            inner_msg,
            pad,
            dn_route,
        ])

        if mac_id == 0:
            logger.info(
                f"Nested UCMM to MAC {mac_id}: "
                f"outer=bp/{self.scanner_slot}, inner=dnet/{mac_id}, "
                f"body={inner_ucmm_body.hex()}")

        # ── Build the scanner route for the outer UCMM
        scanner_route = [
            PortSegment("bp", self.scanner_slot),
        ]

        # ── Send: outer UCMM routes to scanner, service=0x52 to scanner's CM
        # The scanner's CM receives this as an Unconnected Send request
        # and processes the inner_ucmm_body (which contains the DeviceNet route)
        return self._driver.generic_message(
            service=0x52,                    # Unconnected Send service
            class_code=CLASS_CONNECTION_MGR,  # Connection Manager (0x06)
            instance=1,
            request_data=inner_ucmm_body,
            connected=False,
            unconnected_send=True,
            route_path=scanner_route,
            name=f"dnet_node_{mac_id}_nested",
        )

    def scan_all_nodes(
        self,
        progress_callback: Optional[Callable[[int, int, str], None]] = None,
    ) -> DeviceNetScanResult:
        """
        Scan all 64 DeviceNet MAC IDs and return the results.

        Phase 1: Read scanner module identity + chassis slot map (fast)
        Phase 2: CIP bitmap pre-discovery from scanner attributes (fast)
        Phase 3: PLC tag supplementary data (fast)
        Phase 4: Per-node CIP probing through scanner (~2-4 minutes)
                 Each node gets a CIP Identity request routed through the
                 scanner's DeviceNet port — same approach as RSNetWorx.
                 Responses from backplane modules are filtered using the
                 chassis slot map from Phase 1.
        """
        self._cancel_event.clear()
        result = DeviceNetScanResult(
            connection_method="Backplane (Scanner + Node Probe)",
            plc_ip=self.plc_ip,
            scanner_slot=self.scanner_slot,
        )

        start_time = time.time()
        total_steps = 67  # 3 setup phases + 64 node probes

        # ── Phase 1: Get scanner diagnostics + chassis slot map ──
        if progress_callback:
            progress_callback(0, total_steps, "Reading scanner module info...")

        result.scanner_diag = self.get_scanner_info()
        scanner_mac = result.scanner_diag.scanner_mac_id if result.scanner_diag else -1

        logger.info(
            f"Scanner at slot {self.scanner_slot}: MAC ID {scanner_mac}, "
            f"baud={result.scanner_diag.scanner_baud_rate if result.scanner_diag else '?'}")

        # ── Phase 2: CIP bitmap pre-discovery ──
        scanner_known_nodes: Dict[int, str] = {}
        if result.scanner_diag:
            # Nodes from scanlist probing
            for mac_id in result.scanner_diag.scanlist_nodes:
                scanner_known_nodes[mac_id] = "Online (in scanlist)"

            # Nodes from CIP bitmap
            for mac_id in range(64):
                if result.scanner_diag.device_failure_bitmap[mac_id]:
                    if mac_id not in scanner_known_nodes:
                        scanner_known_nodes[mac_id] = "Detected (scanner CIP data)"
            if scanner_known_nodes:
                logger.info(
                    f"CIP pre-discovery: {len(scanner_known_nodes)} nodes: "
                    f"{sorted(scanner_known_nodes.keys())}")

        # ── Phase 3: PLC tag supplementary discovery ──
        if progress_callback:
            progress_callback(1, total_steps, "Checking PLC tags...")

        tag_discovered = self._discover_nodes_via_plc_tags()
        for mac_id, status in tag_discovered.items():
            if mac_id in scanner_known_nodes:
                scanner_known_nodes[mac_id] = status  # tag data is more detailed
            else:
                scanner_known_nodes[mac_id] = status

        if scanner_known_nodes:
            logger.info(
                f"Pre-discovered nodes (CIP + tags): "
                f"{sorted(scanner_known_nodes.keys())}")

        # ── Phase 4: Per-node CIP probing through scanner ──
        # This is the real scan — send CIP Identity requests to each of the
        # 64 MAC IDs, routed through the scanner's DeviceNet port.
        # Expected time: 2-4 minutes (like RSNetWorx).
        if progress_callback:
            progress_callback(2, total_steps,
                              "Starting per-node scan (this takes 2-4 minutes)...")

        # Scan pre-discovered nodes first (more likely to respond)
        pre_discovered_ids = set(scanner_known_nodes.keys())
        scan_order = (sorted(pre_discovered_ids) +
                      [m for m in range(64) if m not in pre_discovered_ids])

        scanned_nodes: Dict[int, DeviceNetNode] = {}

        for idx, mac_id in enumerate(scan_order):
            if self._cancel_event.is_set():
                result.errors.append("Scan cancelled by user")
                break

            elapsed = round(time.time() - start_time)
            if progress_callback:
                progress_callback(
                    3 + idx, total_steps,
                    f"Probing MAC ID {mac_id}... "
                    f"({idx + 1}/64, {elapsed}s elapsed)")

            # Scanner module itself — we already have full identity
            if mac_id == scanner_mac:
                node = DeviceNetNode(mac_id=mac_id, is_online=True)
                if result.scanner_diag:
                    node.product_name = result.scanner_diag.scanner_product_name
                    node.vendor_name = result.scanner_diag.scanner_vendor
                    node.serial_number = result.scanner_diag.scanner_serial
                    node.status_text = "Scanner (this module)"
                scanned_nodes[mac_id] = node
                continue

            # Probe this node via CIP routing through scanner
            try_all = mac_id in pre_discovered_ids
            node = self.scan_node(mac_id, try_all=try_all)

            # ── False positive filtering via MAC ID validation ──
            # After a node responds, read its DeviceNet Object MAC ID.
            # If the device's actual MAC ID doesn't match what we probed,
            # the CIP route hit the wrong device (backplane module, USB
            # adapter, or scanner itself responding on behalf of another).
            if node.is_online:
                validated = self._validate_node_mac_id(node, mac_id)
                if validated is False:
                    # Confirmed wrong device — mark as filtered
                    logger.info(
                        f"Node {mac_id}: FILTERED — device reports different "
                        f"MAC ID (product: {node.product_name}, "
                        f"serial: {node.serial_number})")
                    node.is_online = False
                    node.error_text = (
                        f"Filtered: CIP route returned wrong device "
                        f"({node.product_name or 'unknown'})")
                    node.product_name = ""
                    node.status_text = ""
                # validated=True means MAC matched, validated=None means
                # we couldn't read it (keep the node, it's probably real)

            # If node not found by probe but WAS pre-discovered via
            # bitmap/tags, keep it as detected (scanner knows it's there)
            if not node.is_online and mac_id in scanner_known_nodes:
                node.is_online = True
                status_str = scanner_known_nodes[mac_id]
                node.status_text = status_str
                node.product_name = "(detected via scanner, no CIP probe response)"

                fault_keywords = [
                    "timeout", "failure", "mismatch", "error",
                    "fault", "disabled", "not running",
                ]
                if any(kw in status_str.lower() for kw in fault_keywords):
                    node.product_name = "(faulted — use U2DN for details)"

            scanned_nodes[mac_id] = node

        # ── Build final node list in MAC ID order ──
        for mac_id in range(64):
            if mac_id in scanned_nodes:
                result.nodes.append(scanned_nodes[mac_id])
            else:
                result.nodes.append(DeviceNetNode(mac_id=mac_id, is_online=False))

        # ── Post-scan: duplicate serial detection ──
        # If the same serial number appears at multiple MAC IDs, the CIP
        # routes are hitting the same physical device from different addresses.
        # Keep only the node whose MAC ID was validated or pre-discovered.
        serial_map: Dict[str, List[int]] = {}
        for node in result.nodes:
            if node.is_online and node.serial_number:
                serial_map.setdefault(node.serial_number, []).append(node.mac_id)

        for serial, mac_ids in serial_map.items():
            if len(mac_ids) <= 1:
                continue
            # Multiple nodes with same serial — keep the best one
            logger.info(
                f"Duplicate serial {serial} at MAC IDs {mac_ids} — "
                f"filtering false positives")
            # Priority: pre-discovered > validated > lowest MAC ID
            keep_mac = None
            for m in mac_ids:
                if m in pre_discovered_ids:
                    keep_mac = m
                    break
            if keep_mac is None:
                keep_mac = mac_ids[-1]  # Highest MAC ID (less likely to be chassis slot)

            for m in mac_ids:
                if m != keep_mac:
                    dup_node = result.nodes[m]
                    logger.info(
                        f"Node {m}: FILTERED — duplicate of node {keep_mac} "
                        f"(serial {serial}, {dup_node.product_name})")
                    dup_node.is_online = False
                    dup_node.error_text = (
                        f"Filtered: duplicate serial {serial} "
                        f"(real device at MAC {keep_mac})")
                    dup_node.product_name = ""
                    dup_node.status_text = ""

        if progress_callback:
            progress_callback(total_steps, total_steps, "Scan complete")

        result.scan_time_seconds = round(time.time() - start_time, 1)
        result.nodes_online = sum(1 for n in result.nodes if n.is_online)

        if result.nodes_online <= 1 and not scanner_known_nodes:
            result.errors.append(
                "No additional DeviceNet nodes detected. CIP routing through "
                "the scanner may not be passing through to DeviceNet. "
                "Possible causes:\n"
                "• Scanner must be in Run mode for DeviceNet routing\n"
                "• Scanner firmware may not support CIP pass-through\n"
                "• Baud rate mismatch or DeviceNet bus fault\n"
                "For reliable node discovery, use the 1784-U2DN tab.\n\n"
                "Check sas-netdiag.log for detailed per-node probe results."
            )

        logger.info(
            f"DeviceNet scan complete: {result.nodes_online}/64 nodes online "
            f"in {result.scan_time_seconds}s "
            f"(pre-discovered: {len(scanner_known_nodes)})")
        return result


# ── 1784-U2DN USB Adapter Support ────────────────────────────────────────────

class U2DNAdapter:
    """
    Support for the Allen-Bradley 1784-U2DN USB-to-DeviceNet adapter.

    The 1784-U2DN is a USB device with Rockwell's proprietary PCDC driver.
    Communication is achieved by routing CIP explicit messages through
    RSLinx's dtl32.dll — the same SDK used by RSNetWorx for DeviceNet.

    Architecture:
      Python → dtl32.dll (ctypes) → RSLinx Engine → USB/PCDC Driver → 1784-U2DN → DeviceNet

    Requirements:
      - RSLinx Classic (any edition: Lite, OEM, Professional, or Gateway) running
      - 1784-U2DN connected via USB (RSLinx auto-creates a USB driver)
      - FactoryTalk Linx SDK license activated (for DTL_CIP_MESSAGE_SEND_W)
        OR RSLinx Classic SDK edition
    """

    PRODUCT_STRINGS = [
        "1784-U2DN",
        "USB-to-DeviceNet",
        "DeviceNet USB",
        "USB CIP",
        "Rockwell Automation USB",
        "PCDC",
        "AB_PCDC",
    ]

    @staticmethod
    def detect() -> dict:
        """
        Detect 1784-U2DN adapter AND RSLinx driver availability.
        Uses Windows Registry (no dtl32.dll required) + Device Manager.
        Returns dict with comprehensive detection results.
        """
        result = {
            "detected": False,
            "device_name": "",
            "com_port": "",
            "driver_installed": False,
            "rslinx_installed": False,
            "rslinx_running": False,
            "rslinx_edition": "",
            "rslinx_version": "",
            "devicenet_drivers": [],   # List of RSLinx DeviceNet driver names
            "all_drivers": [],         # ALL RSLinx drivers (for diagnostics)
            "sdk_status": "",          # Detection method status
            "message": "",
        }

        # ── Step 1: Check RSLinx status ──
        try:
            from core.rslinx_bridge import (
                find_rslinx_install, RSLinxBridge, detect_u2dn_hardware)
            rslinx_info = find_rslinx_install()
            result["rslinx_installed"] = rslinx_info.get("installed", False)
            result["rslinx_running"] = rslinx_info.get("running", False)
            result["rslinx_edition"] = rslinx_info.get("edition", "")
            result["rslinx_version"] = rslinx_info.get("version", "")
        except ImportError:
            logger.warning("rslinx_bridge module not available")
            result["sdk_status"] = "rslinx_bridge module not available"
            # Can't continue without the bridge module
            result["message"] = "❌ rslinx_bridge module not available"
            return result
        except Exception as e:
            logger.debug(f"RSLinx detection error: {e}")
            result["sdk_status"] = f"RSLinx detection error: {e}"

        # ── Step 2: Read RSLinx driver config from registry ──
        # (Works even if RSLinx isn't running — reads stored config)
        try:
            bridge = RSLinxBridge()
            ok, msg = bridge.initialize()
            if ok:
                result["sdk_status"] = "Registry scan OK"

                # Get ALL drivers from registry
                all_drivers = bridge.list_drivers()
                result["all_drivers"] = [
                    f"{d.name} ({d.network_type_name})"
                    for d in all_drivers
                ]

                # Find DeviceNet-capable drivers
                dnet_drivers = bridge.find_devicenet_drivers()
                result["devicenet_drivers"] = [d.name for d in dnet_drivers]

                # Note USB/U2DN shortcuts specifically
                usb_drivers = [d for d in dnet_drivers if d.is_usb]
                if usb_drivers:
                    result["sdk_status"] += (
                        f" | U2DN shortcut found: "
                        f"{', '.join(d.name for d in usb_drivers)}")

                if not dnet_drivers and all_drivers:
                    result["sdk_status"] += (
                        f" | {len(all_drivers)} drivers in registry, "
                        f"none DeviceNet-capable")

                bridge.shutdown()
            else:
                result["sdk_status"] = f"Registry not found: {msg}"
                logger.warning(f"RSLinx registry not found: {msg}")
        except Exception as e:
            result["sdk_status"] = f"Registry scan error: {e}"
            logger.warning(f"RSLinx registry scan failed: {e}")

        # ── Step 3: Check Windows Device Manager for U2DN hardware ──
        try:
            hw = detect_u2dn_hardware()
            if hw.detected:
                result["detected"] = True
                result["device_name"] = hw.friendly_name
                result["driver_installed"] = (hw.status == "OK")
        except Exception as e:
            logger.debug(f"Hardware detection failed: {e}")

        # Fallback: check serial/COM ports
        if not result["detected"]:
            try:
                import serial.tools.list_ports
                for port in serial.tools.list_ports.comports():
                    desc = (port.description or "").lower()
                    if any(s.lower() in desc for s in U2DNAdapter.PRODUCT_STRINGS):
                        result["detected"] = True
                        result["device_name"] = port.description
                        result["com_port"] = port.device
                        result["driver_installed"] = True
                        break
            except ImportError:
                pass
            except Exception as e:
                logger.debug(f"Serial port detection failed: {e}")

        # If RSLinx has DeviceNet drivers, that also counts as "detected"
        if result["devicenet_drivers"] and not result["detected"]:
            result["detected"] = True
            result["device_name"] = "RSLinx DeviceNet Driver"
            result["driver_installed"] = True

        # ── Build status message ──
        lines = []
        if result["detected"]:
            lines.append(f"✅ 1784-U2DN detected: {result['device_name']}")
            lines.append(f"   Driver: {'Installed' if result['driver_installed'] else 'Not found'}")
        else:
            lines.append("❌ 1784-U2DN not detected")

        if result["rslinx_installed"]:
            status = "Running" if result["rslinx_running"] else "Installed (not running)"
            lines.append(f"   RSLinx: {status}")
            if result["rslinx_edition"]:
                lines.append(f"   Edition: RSLinx {result['rslinx_edition']}")
            if result["rslinx_version"]:
                lines.append(f"   Version: {result['rslinx_version']}")
        else:
            lines.append("   RSLinx: Not installed")

        # Detection method status
        if result["sdk_status"]:
            lines.append(f"   Detection: {result['sdk_status']}")

        # Show all drivers found
        if result["all_drivers"]:
            lines.append(f"   All RSLinx drivers: {', '.join(result['all_drivers'])}")

        if result["devicenet_drivers"]:
            lines.append(f"   DeviceNet-capable: {', '.join(result['devicenet_drivers'])}")

        # Status / next steps
        can_scan = len(result["devicenet_drivers"]) > 0
        if can_scan and result["rslinx_running"]:
            lines.append(
                "\n✅ Ready — select a driver and click Scan Network\n"
                "   Note: Scanning routes through PLC backplane\n"
                "   (EtherNet/IP → PLC → scanner module → DeviceNet)")
        elif can_scan and not result["rslinx_running"]:
            lines.append(
                "\n⚠ U2DN driver configured but RSLinx is not running.\n"
                "   Start RSLinx Classic, then click Detect again.")
        elif result["rslinx_running"]:
            lines.append(
                "\n⚠ RSLinx is running but no DeviceNet driver found.\n"
                "   Ensure the 1784-U2DN is connected via USB.\n"
                "   RSLinx should auto-detect it as a USB shortcut.")
        elif result["rslinx_installed"]:
            lines.append("\n⚠ Start RSLinx Classic and connect the 1784-U2DN")
        else:
            lines.append(
                "\n⚠ Install RSLinx Classic (Lite is free) and connect the 1784-U2DN")

        result["message"] = "\n".join(lines)
        return result

    @staticmethod
    def get_setup_instructions() -> str:
        """Return detailed setup instructions for the 1784-U2DN with RSLinx."""
        return (
            "1784-U2DN USB-to-DeviceNet Adapter Setup\n"
            "=========================================\n\n"
            "Physical Setup:\n"
            "  1. Set the node address using the two rotary switches (0-63)\n"
            "     - Choose an unused address (typically 63 for a diagnostic tool)\n"
            "  2. Set the baud rate using the 3-position slide switch:\n"
            "     - Position 1: 125 Kbps\n"
            "     - Position 2: 250 Kbps\n"
            "     - Position 3: 500 Kbps\n"
            "     - Auto: Detects from network traffic (requires active network)\n"
            "  3. Wire the 10-pin DeviceNet connector:\n"
            "     - V+  (pin 1) → 24VDC positive\n"
            "     - V-  (pin 2) → 24VDC negative / common\n"
            "     - CAN_H (pin 4) → DeviceNet White wire\n"
            "     - CAN_L (pin 5) → DeviceNet Blue wire\n"
            "     - Shield/Drain (pin 3) → Shield/drain wire\n"
            "  4. Connect the USB end to your PC\n\n"
            "Software Setup:\n"
            "  1. Install RSLinx Classic (Lite edition is free with RSLogix)\n"
            "  2. Connect the 1784-U2DN via USB\n"
            "  3. RSLinx will auto-detect the adapter and create a USB driver\n"
            "  4. Open RSWho to verify the adapter and DeviceNet nodes appear\n\n"
            "In This Tool:\n"
            "  1. Click 'Detect RSLinx' to verify the connection\n"
            "  2. Select the driver name from the dropdown (typically 'USB')\n"
            "  3. Click 'Scan Network' to browse all 64 MAC IDs\n\n"
            "LED Indicators:\n"
            "  - Module Status: Solid Green = OK, Flashing Green = Self-test,\n"
            "    Flashing Red = Recoverable fault, Solid Red = Unrecoverable fault\n"
            "  - Network Status: Flashing Green = Network traffic present,\n"
            "    Solid Green = Communicating, Off = No power/not connected\n"
            "  - USB: Blue = USB connection active"
        )


# ── RSLinx-Based DeviceNet Scanner ───────────────────────────────────────────

class DeviceNetRSLinxScanner:
    """
    Scan a DeviceNet network via the 1784-U2DN adapter.

    dtl32.dll (installed by RSLinx Classic, any edition including Lite) is a
    32-bit DLL. Since the SAS tool is built with 32-bit Python (PyInstaller
    uses the 32-bit interpreter), we load it directly with ctypes — no
    subprocess bridge required.

    If the main process is somehow 64-bit, the load will fail with a clear
    error message rather than silently returning 0 devices.

    Architecture:
      DeviceNetRSLinxScanner
        \u2192 ctypes.WinDLL("dtl32.dll")  (loaded directly in-process)
          \u2192 RSLinx Classic engine
            \u2192 1784-U2DN adapter \u2192 DeviceNet bus
    """

    # dtl32.dll search paths (all known RSLinx install locations)
    _DTL32_PATHS = [
        r"C:\Program Files (x86)\Rockwell Software\RSLinx\dtl32.dll",
        r"C:\Program Files (x86)\Rockwell Software\RSLinx Classic\dtl32.dll",
        r"C:\Windows\SysWOW64\dtl32.dll",
        r"C:\Program Files (x86)\Rockwell Software\FactoryTalk Linx\dtl32.dll",
        r"C:\Program Files (x86)\Rockwell Software\FactoryTalk Linx Gateway\dtl32.dll",
    ]

    # CIP function name candidates — covers RSLinx Classic 2.x through 5.x
    # and FactoryTalk Linx SDK variants.
    # NOTE: if none match, the _load_dll failure path logs all actual exports.
    _CIP_FUNC_CANDIDATES = [
        # FactoryTalk Linx SDK (RSLinx 4.x / 5.x, ~2015+)
        "DTL_CIPSendReceive",
        "DTL_CIPSendReceiveW",
        "DTL_CIPSendReceiveA",
        "DTL_CIPSendReceiveEx",
        "DTL_CIPSendReceiveExW",
        # FactoryTalk Linx branded functions
        "FTL_CIPSendReceive",
        "FTLinx_CIPSendReceive",
        "FTLINX_CIPSendReceive",
        "FwCIPSendReceive",
        # Generic CIP send variants
        "DTL_CIPSend",
        "DTL_CIPRead",
        "DTL_CIPMessage",
        "DTL_CIPExplicit",
        "DTL_SendExplicit",
        "DTL_ExplicitMessage",
        "DTL_SendCIPRequest",
        "DTL_CIPSendMessage",
        "DTL_CIPSendRRData",
        "DTL_SendRRData",
        # Data read/write with path routing (older SDK style)
        "DTL_ReadData",
        "DTL_WriteData",
        "DTL_GetData",
        "DTL_ReadTag",
        "DTL_WriteTag",
        "DTL_GetTagValue",
        "DTL_SetTagValue",
        "DTL_ReadPLCData",
        # DeviceNet-specific
        "DTL_DNGetNodeInfo",
        "DTL_GetNodeInfo",
        "DTL_GetNodeData",
        "DTL_GetDNNodeList",
        "DTL_DeviceNetScan",
        # Message/packet send
        "DTL_SendMessage",
        "DTL_SendPacket",
        "DTL_SendRequest",
        "DTL_ExecuteMessage",
    ]

    # Initialization functions to try before CIP messaging
    _INIT_FUNC_CANDIDATES = [
        "DTL_Initialize",
        "DTL_Init",
        "DTL_Open",
        "DTL_Startup",
        "DTL_Connect",
        "DTL_APIInit",
        "DTL_Start",
        "FTL_Initialize",
        "FTLINX_Initialize",
    ]

    _SHUTDOWN_FUNC_CANDIDATES = [
        "DTL_Uninitialize",
        "DTL_Shutdown",
        "DTL_Close",
        "DTL_Disconnect",
        "DTL_APIDone",
        "DTL_Stop",
        "FTL_Shutdown",
        "FTLINX_Shutdown",
    ]

    def __init__(self, driver_name: str):
        self.driver_name = driver_name
        self._dll = None
        self._cip_func = None
        self._cip_func_name = ""
        self._is_ansi = False
        self._cancel_event = threading.Event()

    # ── DLL loading ──────────────────────────────────────────────────────────

    def _find_dtl32(self) -> Optional[str]:
        """Find dtl32.dll at known install locations and via registry."""
        import os
        # Known paths
        for path in self._DTL32_PATHS:
            if os.path.isfile(path):
                return path
        # Registry: RSLinx stores its install path
        try:
            import winreg
            for reg_root in [
                r"SOFTWARE\WOW6432Node\Rockwell Software\RSLinx\Installation Path",
                r"SOFTWARE\Rockwell Software\RSLinx\Installation Path",
            ]:
                try:
                    key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, reg_root)
                    i = 0
                    while True:
                        try:
                            _, data, _ = winreg.EnumValue(key, i); i += 1
                            if isinstance(data, str):
                                candidate = os.path.join(data.strip(), "dtl32.dll")
                                if os.path.isfile(candidate):
                                    winreg.CloseKey(key)
                                    return candidate
                        except OSError:
                            break
                    winreg.CloseKey(key)
                except FileNotFoundError:
                    continue
        except Exception:
            pass
        # Walk Rockwell Software folder
        pf86 = os.environ.get("PROGRAMFILES(X86)", r"C:\Program Files (x86)")
        rockwell = os.path.join(pf86, "Rockwell Software")
        if os.path.isdir(rockwell):
            for sub in os.listdir(rockwell):
                candidate = os.path.join(rockwell, sub, "dtl32.dll")
                if os.path.isfile(candidate):
                    return candidate
        return None

    def _load_dll(self) -> Tuple[bool, str]:
        """Load dtl32.dll and resolve the CIP send/receive function."""
        import struct as _struct
        arch_bits = _struct.calcsize("P") * 8
        if arch_bits != 32:
            return False, (
                f"Cannot load dtl32.dll: main process is {arch_bits}-bit. "
                f"dtl32.dll is a 32-bit DLL and requires a 32-bit Python process. "
                f"Rebuild the app using a 32-bit Python interpreter."
            )

        dll_path = self._find_dtl32()
        if not dll_path:
            return False, (
                "dtl32.dll not found. RSLinx Classic must be installed (any edition).\n"
                "Searched standard Rockwell Software install paths and registry."
            )

        try:
            import ctypes
            self._dll = ctypes.WinDLL(dll_path)
            logger.info(f"Loaded dtl32.dll from {dll_path}")
        except OSError as e:
            return False, f"Failed to load dtl32.dll from {dll_path}:\n{e}"

        # Read ALL exports immediately for diagnostics
        all_exports = self._get_dll_exports(dll_path)
        dtl_funcs  = [e for e in all_exports if e.startswith("DTL_")]
        ftl_funcs  = [e for e in all_exports if e.startswith(("FTL_", "FTLinx", "FTLINX", "Fw"))]
        logger.info(f"dtl32.dll exports ({len(all_exports)} total): "
                    f"DTL_={dtl_funcs}, FTL_={ftl_funcs}")

        # Write full export list to Desktop for easy viewing
        self._dump_exports_to_desktop(dll_path, all_exports)

        # Try each CIP function candidate — but ONLY if it actually exists in the DLL
        # NOTE: Do NOT call init/open functions here — they can block indefinitely
        # if RSLinx is not running. Function resolution alone is safe.
        import ctypes
        for func_name in self._CIP_FUNC_CANDIDATES:
            # First check it actually exists in the exports (avoid false AttributeErrors
            # that occur because ctypes creates stub attributes for missing functions on
            # some Windows versions)
            if func_name not in all_exports:
                continue
            try:
                fn = getattr(self._dll, func_name)
                self._is_ansi = func_name.endswith("A")
                if self._is_ansi:
                    fn.argtypes = [
                        ctypes.c_char_p, ctypes.c_ushort, ctypes.c_ushort,
                        ctypes.c_ushort, ctypes.c_ushort,
                        ctypes.c_void_p, ctypes.c_ulong,
                        ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong),
                        ctypes.c_ulong,
                    ]
                else:
                    fn.argtypes = [
                        ctypes.c_wchar_p,
                        ctypes.c_ushort, ctypes.c_ushort,
                        ctypes.c_ushort, ctypes.c_ushort,
                        ctypes.c_void_p, ctypes.c_ulong,
                        ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong),
                        ctypes.c_ulong,
                    ]
                fn.restype = ctypes.c_long
                self._cip_func = fn
                self._cip_func_name = func_name
                logger.info(f"Resolved dtl32 CIP function: {func_name}")
                return True, f"dtl32.dll loaded OK ({func_name})"
            except AttributeError:
                continue

        # Nothing matched — build a detailed diagnostic error
        desktop = os.path.join(os.path.expanduser("~"), "Desktop", "sas_dtl32_exports.txt")
        return False, (
            f"dtl32.dll loaded from {dll_path}\n"
            f"No CIP send/receive function found.\n\n"
            f"ALL exports ({len(all_exports)}):\n"
            + "\n".join(f"  {e}" for e in all_exports) +
            f"\n\nFull list also saved to:\n  {desktop}"
        )

    @staticmethod
    def _dump_exports_to_desktop(dll_path: str, exports: list):
        """Write full DLL export list to Desktop for easy diagnosis."""
        try:
            desktop = os.path.join(os.path.expanduser("~"), "Desktop",
                                   "sas_dtl32_exports.txt")
            lines = [
                "SAS Network Diagnostics Tool — dtl32.dll Export Diagnostic",
                "=" * 60,
                f"DLL path : {dll_path}",
                f"Exports  : {len(exports)} functions",
                "",
                "All exported functions:",
                "-" * 40,
            ]
            lines += [f"  {e}" for e in exports]
            lines += [
                "",
                "DTL_ functions only:",
                "-" * 40,
            ]
            lines += [f"  {e}" for e in exports if e.startswith("DTL_")]
            with open(desktop, "w", encoding="utf-8") as f:
                f.write("\n".join(lines))
            logger.info(f"Export list saved to: {desktop}")
        except Exception as e:
            logger.debug(f"Could not write export file: {e}")

    @staticmethod
    def _get_dll_exports(dll_path: str) -> list:
        """Read PE export table without loading the DLL."""
        try:
            import struct as _s
            with open(dll_path, "rb") as f:
                data = f.read()
            if data[:2] != b"MZ":
                return []
            pe_off = _s.unpack_from("<I", data, 0x3C)[0]
            opt_off = pe_off + 24
            is32 = _s.unpack_from("<H", data, opt_off)[0] == 0x10b
            exp_rva = _s.unpack_from("<I", data, opt_off + (96 if is32 else 112))[0]
            if not exp_rva:
                return []
            nsec = _s.unpack_from("<H", data, pe_off + 6)[0]
            sec_off = opt_off + (0xe0 if is32 else 0xf0)

            def r2o(rva):
                for i in range(nsec):
                    s = sec_off + i * 40
                    va, sz, ro = (_s.unpack_from("<I", data, s+12)[0],
                                  _s.unpack_from("<I", data, s+16)[0],
                                  _s.unpack_from("<I", data, s+20)[0])
                    if va <= rva < va + sz:
                        return ro + (rva - va)
                return None

            eoff = r2o(exp_rva)
            if eoff is None:
                return []
            nn = _s.unpack_from("<I", data, eoff + 24)[0]
            noff = r2o(_s.unpack_from("<I", data, eoff + 32)[0])
            exports = []
            for i in range(nn):
                no = r2o(_s.unpack_from("<I", data, noff + i * 4)[0])
                if no:
                    end = data.index(b"\x00", no)
                    exports.append(data[no:end].decode("ascii", errors="replace"))
            return sorted(exports)
        except Exception:
            return []

    # ── CIP messaging ────────────────────────────────────────────────────────

    def _cip_send(self, mac_id: int, port: int = 2, timeout_ms: int = 1000):
        """
        Send CIP Get_Attributes_All to Identity Object of a DeviceNet node.
        Returns raw response bytes, or None on failure.
        """
        import ctypes
        path_str = f"{self.driver_name}\\{port},{mac_id}"
        path = path_str.encode("ascii") if self._is_ansi else path_str

        resp_buf = ctypes.create_string_buffer(512)
        resp_len = ctypes.c_ulong(len(resp_buf))

        try:
            ret = self._cip_func(
                path,
                0x01,   # Get_Attributes_All
                0x01,   # Identity Object
                1,      # Instance 1
                0,      # Attribute 0 = all
                None, 0,
                resp_buf, ctypes.byref(resp_len),
                timeout_ms,
            )
        except Exception as e:
            logger.debug(f"CIP send MAC {mac_id} port {port}: {e}")
            return None

        if ret != 0:
            return None

        raw = bytes(resp_buf[:resp_len.value])
        return raw if len(raw) >= 10 else None

    def _scan_node(self, mac_id: int) -> "DeviceNetNode":
        """Probe one MAC ID across multiple CIP ports."""
        node = DeviceNetNode(mac_id=mac_id)
        start = time.time()

        for port in (2, 1, 3):
            if self._cancel_event.is_set():
                break
            raw = self._cip_send(mac_id, port=port)
            if raw:
                node.is_online = True
                node.raw_identity = raw
                node.response_time_ms = round((time.time() - start) * 1000, 1)
                identity = decode_identity_object(raw)
                if identity:
                    node.vendor_id       = identity.get("vendor_id", 0)
                    node.vendor_name     = CIP_VENDORS.get(node.vendor_id, f"Vendor ID {node.vendor_id}")
                    node.product_type    = identity.get("device_type", 0)
                    node.product_type_name = CIP_PRODUCT_TYPES.get(node.product_type, f"Type {node.product_type}")
                    node.product_code    = identity.get("product_code", 0)
                    node.revision_major  = identity.get("revision_major", 0)
                    node.revision_minor  = identity.get("revision_minor", 0)
                    node.serial_number   = identity.get("serial_number", "")
                    node.product_name    = identity.get("product_name", "")
                    node.device_status   = identity.get("status", 0)
                    node.status_text     = decode_device_status(node.device_status)
                else:
                    node.product_name = f"(raw: {len(raw)}B)"
                    node.status_text  = "Online"
                logger.info(f"U2DN MAC {mac_id}: {node.product_name or node.vendor_name} (port {port})")
                return node

        return node

    # ── Public interface ─────────────────────────────────────────────────────

    def connect(self) -> Tuple[bool, str]:
        """
        Load dtl32.dll with a hard timeout.
        Runs _load_dll() in a thread — if it takes more than 10 seconds,
        returns an error instead of hanging forever.
        """
        result_box = [None]   # mutable container for thread result
        exc_box    = [None]

        def _do_load():
            try:
                result_box[0] = self._load_dll()
            except Exception as e:
                exc_box[0] = e

        t = threading.Thread(target=_do_load, daemon=True)
        t.start()
        t.join(timeout=10)

        if t.is_alive():
            # Still running after 10s — dtl32 is blocking (RSLinx not responding)
            return False, (
                "dtl32.dll load timed out after 10 seconds.\n\n"
                "This usually means RSLinx Classic is installed but not running, "
                "or the 1784-U2DN adapter is not connected.\n\n"
                "Fix: Open RSLinx Classic, verify the USB driver appears, "
                "then try again."
            )

        if exc_box[0] is not None:
            return False, f"dtl32.dll load error: {exc_box[0]}"

        if result_box[0] is None:
            return False, "dtl32.dll load returned no result (unknown error)"

        return result_box[0]

    def disconnect(self):
        """Release the DLL handle."""
        self._dll = None
        self._cip_func = None

    def scan_all_nodes(
        self,
        progress_callback: Optional[Callable[[int, int, str], None]] = None,
    ) -> "DeviceNetScanResult":
        """Scan all 64 DeviceNet MAC IDs via dtl32.dll."""
        self._cancel_event.clear()
        result = DeviceNetScanResult(
            connection_method="1784-U2DN (dtl32.dll direct)",
            plc_ip="", scanner_slot=0,
        )
        start_time = time.time()

        if not self._cip_func:
            result.errors.append("dtl32.dll not loaded — call connect() first.")
            return result

        nodes = []
        online_count = 0

        for mac_id in range(64):
            if self._cancel_event.is_set():
                break
            if progress_callback:
                status = f"Probing MAC ID {mac_id}..."
                if online_count:
                    status += f"  ({online_count} found)"
                progress_callback(mac_id, 64, status)

            node = self._scan_node(mac_id)
            nodes.append(node)
            if node.is_online:
                online_count += 1

        result.nodes = nodes
        result.nodes_online = online_count
        result.scan_time_seconds = round(time.time() - start_time, 1)
        logger.info(f"U2DN scan: {online_count}/64 online in {result.scan_time_seconds}s")
        return result


# ── Convenience Functions ────────────────────────────────────────────────────

def get_error_info(error_code: int) -> dict:
    """Look up a DNB/SDN error code and return its details."""
    return DNB_ERROR_CODES.get(error_code, {
        "name": f"Unknown Error ({error_code})",
        "description": f"Error code {error_code} is not in the known error database.",
        "severity": "unknown",
        "fix": "Consult the scanner module's user manual for this error code.",
    })


def get_vendor_name(vendor_id: int) -> str:
    """Look up a CIP vendor name by ID."""
    return CIP_VENDORS.get(vendor_id, f"Vendor ID {vendor_id}")


def get_product_type_name(product_type: int) -> str:
    """Look up a CIP product type name."""
    return CIP_PRODUCT_TYPES.get(product_type, f"Type {product_type}")


def run_devicenet_scan(
    plc_ip: str,
    scanner_slot: int,
    progress_callback: Optional[Callable[[int, int, str], None]] = None,
    cancel_event: Optional[threading.Event] = None,
) -> DeviceNetScanResult:
    """
    Convenience function to run a full DeviceNet scan via backplane punch-through.

    Args:
        plc_ip: IP address of the PLC with the DeviceNet scanner
        scanner_slot: Chassis slot number of the DNB/SDN module
        progress_callback: Called with (current, total, status_text)
        cancel_event: Set this event to cancel the scan

    Returns:
        DeviceNetScanResult with all discovered nodes and diagnostics
    """
    scanner = DeviceNetBackplaneScanner(plc_ip, scanner_slot)

    if cancel_event:
        scanner._cancel_event = cancel_event

    # Connect
    if progress_callback:
        progress_callback(0, 64, f"Connecting to PLC at {plc_ip}...")

    success, msg = scanner.connect()
    if not success:
        result = DeviceNetScanResult(
            connection_method="Backplane Punch-Through",
            plc_ip=plc_ip,
            scanner_slot=scanner_slot,
        )
        result.errors.append(msg)
        return result

    try:
        return scanner.scan_all_nodes(progress_callback)
    finally:
        scanner.disconnect()


def run_u2dn_scan(
    driver_name: str,
    progress_callback: Optional[Callable[[int, int, str], None]] = None,
    cancel_event: Optional[threading.Event] = None,
) -> DeviceNetScanResult:
    """
    Convenience function to run a full DeviceNet scan via 1784-U2DN / RSLinx.

    Args:
        driver_name: RSLinx DeviceNet driver name (e.g. "AB_PCDC-1")
        progress_callback: Called with (current, total, status_text)
        cancel_event: Set this event to cancel the scan

    Returns:
        DeviceNetScanResult with all discovered nodes and diagnostics
    """
    scanner = DeviceNetRSLinxScanner(driver_name)

    if cancel_event:
        scanner._cancel_event = cancel_event

    # Connect (initializes RSLinx SDK, verifies driver)
    if progress_callback:
        progress_callback(0, 64, f"Initializing RSLinx SDK (driver: {driver_name})...")

    success, msg = scanner.connect()
    if not success:
        result = DeviceNetScanResult(
            connection_method="1784-U2DN via RSLinx",
        )
        result.errors.append(msg)
        return result

    try:
        return scanner.scan_all_nodes(progress_callback)
    finally:
        scanner.disconnect()
