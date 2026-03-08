"""
SAS Network Diagnostics Tool — U2DN Worker (32-bit Python only)
================================================================
This script MUST be run under 32-bit Python. It loads dtl32.dll (a 32-bit DLL
installed by RSLinx Classic any edition) and uses the RSLinx Classic SDK to
send CIP explicit messages to DeviceNet nodes via the 1784-U2DN adapter.

It is launched as a subprocess by u2dn_bridge.py from the main (64-bit) app.
Results are written to stdout as a JSON object.

Usage:
  python32.exe u2dn_worker.py --driver USB --action scan
  python32.exe u2dn_worker.py --action probe
  python32.exe u2dn_worker.py --driver USB --action scan_node --mac 5

Output (stdout, always JSON):
  {
    "status": "ok" | "error" | "probe",
    "message": "...",
    "arch_bits": 32,
    "dtl_version": "4.10.00",
    "exports": ["DTL_GetVersion", ...],   // probe mode only
    "nodes": [ { "mac_id": 5, "online": true, "product_name": "...", ... } ]
  }
"""

import sys
import os
import json
import struct
import ctypes
import ctypes.wintypes
import argparse
import traceback

# ── Sanity check: must be 32-bit Python ──────────────────────────────────────
ARCH_BITS = struct.calcsize("P") * 8

# ── dtl32.dll locations ──────────────────────────────────────────────────────
DTL32_PATHS = [
    r"C:\Program Files (x86)\Rockwell Software\RSLinx\dtl32.dll",
    r"C:\Program Files (x86)\Rockwell Software\RSLinx Classic\dtl32.dll",
    r"C:\Windows\SysWOW64\dtl32.dll",
    r"C:\Program Files (x86)\Rockwell Software\FactoryTalk Linx\dtl32.dll",
    r"C:\Program Files (x86)\Rockwell Software\FactoryTalk Linx Gateway\dtl32.dll",
]

# ── CIP service codes ────────────────────────────────────────────────────────
CIP_GET_ATTR_ALL    = 0x01
CIP_GET_ATTR_SINGLE = 0x0E
CIP_CLASS_IDENTITY  = 0x01
CIP_CLASS_DNET_OBJ  = 0x03

# ── Known DTL32 function signatures ─────────────────────────────────────────
# These are based on the FactoryTalk Linx SDK / RSLinx Classic SDK documentation.
# Multiple known variants are tried in order.
#
# The primary CIP messaging function has appeared under several names across
# RSLinx versions. We try them all and use whichever resolves.

DTL_FUNC_CANDIDATES = [
    # Name,                  returns,   argtypes
    # FactoryTalk Linx SDK (newer RSLinx, ~v3.90+)
    ("DTL_CIPSendReceive",   ctypes.c_long, [
        ctypes.c_wchar_p,   # lpszPath   e.g. "USB\\2,5"
        ctypes.c_ushort,    # wService   CIP service code
        ctypes.c_ushort,    # wClass
        ctypes.c_ushort,    # wInstance
        ctypes.c_ushort,    # wAttribute (0 = Get_Attr_All)
        ctypes.c_void_p,    # lpReqData
        ctypes.c_ulong,     # dwReqLen
        ctypes.c_void_p,    # lpRespData
        ctypes.POINTER(ctypes.c_ulong),  # lpdwRespLen
        ctypes.c_ulong,     # dwTimeout ms
    ]),
    # Older RSLinx Classic SDK (pre-3.x)
    ("DTL_CIPSendReceiveW",  ctypes.c_long, [
        ctypes.c_wchar_p,
        ctypes.c_ushort,
        ctypes.c_ushort,
        ctypes.c_ushort,
        ctypes.c_ushort,
        ctypes.c_void_p,
        ctypes.c_ulong,
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_ulong),
        ctypes.c_ulong,
    ]),
    # Some versions use ANSI path
    ("DTL_CIPSendReceiveA",  ctypes.c_long, [
        ctypes.c_char_p,
        ctypes.c_ushort,
        ctypes.c_ushort,
        ctypes.c_ushort,
        ctypes.c_ushort,
        ctypes.c_void_p,
        ctypes.c_ulong,
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_ulong),
        ctypes.c_ulong,
    ]),
]

# Version functions
DTL_VERSION_CANDIDATES = [
    "DTL_GetAPIVersion",
    "DTL_GetVersion",
    "DTL_GetAPIVersionW",
]


def find_dtl32():
    """
    Find dtl32.dll. Checks known paths, Windows registry, and PATH.
    RSLinx Classic (any edition) installs dtl32.dll as part of its core install.
    """
    # 1. Known install paths
    for path in DTL32_PATHS:
        if os.path.isfile(path):
            return path

    # 2. Registry: RSLinx stores its install path in the registry
    try:
        import winreg
        for reg_root in [
            r"SOFTWARE\WOW6432Node\Rockwell Software\RSLinx\Installation Path",
            r"SOFTWARE\Rockwell Software\RSLinx\Installation Path",
            r"SOFTWARE\WOW6432Node\Rockwell Software\RSLinx",
            r"SOFTWARE\Rockwell Software\RSLinx",
        ]:
            try:
                key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, reg_root)
                i = 0
                while True:
                    try:
                        name, data, _ = winreg.EnumValue(key, i)
                        i += 1
                        if isinstance(data, str) and ("RSLinx" in data or "Rockwell" in data):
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

    # 3. Search PATH
    for directory in os.environ.get("PATH", "").split(";"):
        candidate = os.path.join(directory.strip(), "dtl32.dll")
        if os.path.isfile(candidate):
            return candidate

    # 4. Walk Program Files (x86) for any RSLinx folder
    pf86 = os.environ.get("PROGRAMFILES(X86)", r"C:\Program Files (x86)")
    rockwell = os.path.join(pf86, "Rockwell Software")
    if os.path.isdir(rockwell):
        for subfolder in os.listdir(rockwell):
            candidate = os.path.join(rockwell, subfolder, "dtl32.dll")
            if os.path.isfile(candidate):
                return candidate

    return None


def get_pe_exports(dll_path):
    """Parse PE export table from a DLL file (no loading required)."""
    try:
        with open(dll_path, "rb") as f:
            data = f.read()

        if data[:2] != b"MZ":
            return []

        pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
        if data[pe_offset:pe_offset+4] != b"PE\x00\x00":
            return []

        optional_header_offset = pe_offset + 24
        optional_magic = struct.unpack_from("<H", data, optional_header_offset)[0]
        is_pe32 = (optional_magic == 0x10b)
        export_rva = struct.unpack_from(
            "<I", data,
            optional_header_offset + (96 if is_pe32 else 112)
        )[0]

        if export_rva == 0:
            return []

        num_sections = struct.unpack_from("<H", data, pe_offset + 6)[0]
        sections_offset = optional_header_offset + (0xe0 if is_pe32 else 0xf0)

        def rva_to_offset(rva):
            for i in range(num_sections):
                s = sections_offset + i * 40
                va = struct.unpack_from("<I", data, s + 12)[0]
                sz = struct.unpack_from("<I", data, s + 16)[0]
                ro = struct.unpack_from("<I", data, s + 20)[0]
                if va <= rva < va + sz:
                    return ro + (rva - va)
            return None

        export_off = rva_to_offset(export_rva)
        if export_off is None:
            return []

        num_names    = struct.unpack_from("<I", data, export_off + 24)[0]
        names_rva    = struct.unpack_from("<I", data, export_off + 32)[0]
        names_offset = rva_to_offset(names_rva)

        exports = []
        for i in range(num_names):
            name_rva = struct.unpack_from("<I", data, names_offset + i * 4)[0]
            name_off = rva_to_offset(name_rva)
            if name_off is None:
                continue
            end = data.index(b"\x00", name_off)
            exports.append(data[name_off:end].decode("ascii", errors="replace"))

        return sorted(exports)
    except Exception:
        return []


def load_dtl32(dll_path):
    """
    Load dtl32.dll and resolve the CIP send/receive function.
    Returns (dll, cip_func, version_str, error_message).
    """
    try:
        dll = ctypes.WinDLL(dll_path)
    except OSError as e:
        return None, None, "", f"Failed to load {dll_path}: {e}"

    # Try to get version
    version_str = ""
    for vname in DTL_VERSION_CANDIDATES:
        try:
            vfunc = getattr(dll, vname)
            vfunc.restype = ctypes.c_long
            vfunc.argtypes = [ctypes.c_char_p, ctypes.c_ulong]
            buf = ctypes.create_string_buffer(64)
            ret = vfunc(buf, 64)
            if ret == 0:
                version_str = buf.value.decode("ascii", errors="replace").strip("\x00")
            break
        except AttributeError:
            continue
        except Exception:
            continue

    # Resolve CIP send/receive function
    for func_name, restype, argtypes in DTL_FUNC_CANDIDATES:
        try:
            fn = getattr(dll, func_name)
            fn.restype = restype
            fn.argtypes = argtypes
            return dll, fn, version_str, None
        except AttributeError:
            continue

    # Function not found — return DLL but no CIP function
    # (probe mode can still report available exports)
    return dll, None, version_str, "No CIP send/receive function found in dtl32.dll"


def build_path_unicode(driver_name: str, mac_id: int) -> str:
    """
    Build the CIP path string for routing through RSLinx to a DeviceNet node.
    Format: "DRIVER_NAME\\PORT,NODE"
    DeviceNet is typically port 2 in RSLinx path notation.
    """
    return f"{driver_name}\\2,{mac_id}"


def build_path_ansi(driver_name: str, mac_id: int) -> bytes:
    return f"{driver_name}\\2,{mac_id}".encode("ascii")


def decode_identity(data: bytes) -> dict:
    """Parse CIP Identity Object (class 0x01, instance 1) Get_Attr_All response."""
    if len(data) < 14:
        return {}
    try:
        vendor_id   = struct.unpack_from("<H", data, 0)[0]
        device_type = struct.unpack_from("<H", data, 2)[0]
        product_code = struct.unpack_from("<H", data, 4)[0]
        rev_major   = data[6]
        rev_minor   = data[7]
        status      = struct.unpack_from("<H", data, 8)[0]
        serial      = struct.unpack_from("<I", data, 10)[0]
        name_len    = data[14] if len(data) > 14 else 0
        product_name = ""
        if name_len > 0 and len(data) >= 15 + name_len:
            product_name = data[15:15+name_len].decode("ascii", errors="replace").strip("\x00")
        return {
            "vendor_id":      vendor_id,
            "device_type":    device_type,
            "product_code":   product_code,
            "revision_major": rev_major,
            "revision_minor": rev_minor,
            "status":         status,
            "serial_number":  f"{serial:08X}",
            "product_name":   product_name,
        }
    except Exception:
        return {}


def scan_node_via_dtl(cip_func, func_name, driver_name, mac_id, timeout_ms=1000):
    """
    Send a CIP Get_Attributes_All to the Identity Object of a DeviceNet node
    via dtl32.dll. Returns a node dict or None if no response.
    """
    resp_buf = ctypes.create_string_buffer(512)
    resp_len = ctypes.c_ulong(len(resp_buf))
    is_ansi = func_name.endswith("A")

    ports_to_try = [2, 1, 3]
    for port in ports_to_try:
        if is_ansi:
            path = f"{driver_name}\\{port},{mac_id}".encode("ascii")
        else:
            path = f"{driver_name}\\{port},{mac_id}"

        resp_len.value = len(resp_buf)
        try:
            ret = cip_func(
                path,
                CIP_GET_ATTR_ALL,       # service
                CIP_CLASS_IDENTITY,      # class 0x01
                1,                       # instance 1
                0,                       # attribute 0 = all
                None,                    # no request data
                0,
                resp_buf,
                ctypes.byref(resp_len),
                timeout_ms,
            )
        except Exception as e:
            continue

        if ret != 0:
            continue

        raw = bytes(resp_buf[:resp_len.value])
        if len(raw) < 10:
            continue

        identity = decode_identity(raw)
        identity["mac_id"]    = mac_id
        identity["online"]    = True
        identity["raw_hex"]   = raw[:48].hex()
        identity["cip_port"]  = port
        return identity

    return None


def action_probe(dll_path, dll, cip_func, version_str, exports):
    """Output diagnostic probe information."""
    result = {
        "status":      "probe",
        "arch_bits":   ARCH_BITS,
        "dll_path":    dll_path,
        "dtl_version": version_str,
        "dll_loaded":  dll is not None,
        "cip_func":    "none",
        "exports":     exports,
        "dtl_funcs":   [e for e in exports if e.startswith("DTL_")],
        "message":     "",
    }
    if cip_func is not None:
        for name, _, _ in DTL_FUNC_CANDIDATES:
            try:
                if getattr(dll, name, None) is not None:
                    result["cip_func"] = name
                    break
            except Exception:
                pass

    result["message"] = (
        f"dtl32.dll loaded OK from {dll_path}. "
        f"Arch={ARCH_BITS}-bit. "
        f"Version={version_str or 'unknown'}. "
        f"CIP function: {result['cip_func']}. "
        f"Total exports: {len(exports)}."
    )
    return result


def action_scan(dll, cip_func, func_name, driver_name, mac_range, timeout_ms):
    """Scan DeviceNet nodes and return results."""
    nodes = []
    online_count = 0

    for mac_id in mac_range:
        node_result = scan_node_via_dtl(cip_func, func_name, driver_name, mac_id, timeout_ms)
        if node_result:
            nodes.append(node_result)
            online_count += 1
        else:
            nodes.append({"mac_id": mac_id, "online": False})

        # Progress to stderr (not captured by main app JSON parse)
        print(f"PROGRESS:{mac_id}:{len(mac_range)}:{online_count}", file=sys.stderr, flush=True)

    return {
        "status":    "ok",
        "arch_bits": ARCH_BITS,
        "driver":    driver_name,
        "nodes":     nodes,
        "online":    online_count,
        "message":   f"Scan complete: {online_count}/{len(mac_range)} nodes online",
    }


def main():
    parser = argparse.ArgumentParser(description="U2DN Worker - 32-bit DTL bridge")
    parser.add_argument("--driver", default="USB", help="RSLinx driver name (e.g. USB)")
    parser.add_argument("--action", default="probe",
                        choices=["probe", "scan", "scan_node"],
                        help="Action: probe (DLL info), scan (all 64), scan_node (single)")
    parser.add_argument("--mac", type=int, default=-1, help="MAC ID for scan_node")
    parser.add_argument("--timeout", type=int, default=1000, help="CIP timeout ms per node")
    args = parser.parse_args()

    # Always include arch check in output
    if ARCH_BITS != 32:
        print(json.dumps({
            "status": "error",
            "arch_bits": ARCH_BITS,
            "message": (
                f"This worker must run under 32-bit Python (currently {ARCH_BITS}-bit). "
                "Download python-3.x-embed-win32.zip from python.org."
            ),
        }))
        sys.exit(1)

    # Find and read DLL exports (no loading yet)
    dll_path = find_dtl32()
    exports = get_pe_exports(dll_path) if dll_path else []

    if not dll_path:
        print(json.dumps({
            "status": "error",
            "arch_bits": ARCH_BITS,
            "message": (
                "dtl32.dll not found. RSLinx Classic must be installed. "
                f"Searched: {DTL32_PATHS}"
            ),
        }))
        sys.exit(1)

    # Load the DLL
    dll, cip_func, version_str, load_error = load_dtl32(dll_path)

    if args.action == "probe":
        result = action_probe(dll_path, dll, cip_func, version_str, exports)
        print(json.dumps(result))
        return

    # For scan actions, we need the CIP function
    if cip_func is None:
        print(json.dumps({
            "status": "error",
            "arch_bits": ARCH_BITS,
            "dll_path": dll_path,
            "dtl_version": version_str,
            "exports": exports,
            "dtl_funcs": [e for e in exports if e.startswith("DTL_")],
            "message": (
                f"CIP send/receive function not found in dtl32.dll. "
                f"Load error: {load_error}. "
                f"Known CIP functions tried: "
                f"{[n for n,_,_ in DTL_FUNC_CANDIDATES]}. "
                f"DTL functions present: {[e for e in exports if e.startswith('DTL_')]}. "
                f"This likely means a different function name is used in this RSLinx version. "
                f"Please report the 'dtl_funcs' list above."
            ),
        }))
        sys.exit(1)

    # Resolve the actual function name used
    func_name = "unknown"
    for name, _, _ in DTL_FUNC_CANDIDATES:
        try:
            if getattr(dll, name, None) is not None:
                func_name = name
                break
        except Exception:
            pass

    if args.action == "scan_node":
        if args.mac < 0 or args.mac > 63:
            print(json.dumps({"status": "error", "message": "Invalid MAC ID"}))
            sys.exit(1)
        node = scan_node_via_dtl(cip_func, func_name, args.driver, args.mac, args.timeout)
        print(json.dumps({
            "status": "ok",
            "arch_bits": ARCH_BITS,
            "nodes": [node] if node else [{"mac_id": args.mac, "online": False}],
            "online": 1 if node else 0,
        }))
        return

    if args.action == "scan":
        result = action_scan(dll, cip_func, func_name, args.driver, range(64), args.timeout)
        print(json.dumps(result))
        return


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        print(json.dumps({
            "status": "error",
            "arch_bits": ARCH_BITS,
            "message": f"Worker crashed: {e}",
            "traceback": traceback.format_exc(),
        }))
        sys.exit(1)
