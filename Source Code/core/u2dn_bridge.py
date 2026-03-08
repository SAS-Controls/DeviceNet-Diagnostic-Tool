"""
SAS Network Diagnostics Tool — U2DN Subprocess Bridge
======================================================
The 1784-U2DN adapter is accessed through dtl32.dll, which is a 32-bit DLL
installed by RSLinx Classic (any edition including Lite). A 64-bit Python
process cannot load 32-bit DLLs, so this bridge:

  1. Finds a 32-bit Python interpreter on the system
  2. Launches u2dn_worker.py as a subprocess under that interpreter
  3. Communicates via stdout (JSON) / stderr (progress)
  4. Returns parsed results to the main app

32-bit Python locations checked (in order):
  - Bundled embeddable: <app_dir>/python32/python.exe
  - Program Files x86: C:/Python3x/python.exe (common 32-bit installs)
  - py.exe launcher:   py -3-32 (Python Launcher for Windows)
  - PATH search:       any python.exe that reports 32-bit

If no 32-bit Python is found, the bridge returns a clear error with
download instructions for the Python 3.x 32-bit embeddable zip.
"""

import os
import sys
import json
import logging
import subprocess
import threading
import time
from typing import Optional, Callable

logger = logging.getLogger(__name__)

# ── 32-bit Python discovery ──────────────────────────────────────────────────

# Common 32-bit Python install paths on Windows
_PY32_SEARCH_PATHS = [
    # Bundled embeddable (checked first — zero-install option)
    # Works from both source layout and PyInstaller bundle
    os.path.join(
        sys._MEIPASS if (getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"))
        else os.path.dirname(os.path.abspath(__file__)),
        "python32", "python.exe"),
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "python32", "python.exe"),
    # Standard 32-bit installs
    r"C:\Python313-32\python.exe",
    r"C:\Python312-32\python.exe",
    r"C:\Python311-32\python.exe",
    r"C:\Python310-32\python.exe",
    r"C:\Python39-32\python.exe",
    r"C:\Python313\python.exe",   # some 32-bit installs don't have -32 suffix
    r"C:\Python312\python.exe",
    r"C:\Python311\python.exe",
    r"C:\Python39\python.exe",
    r"C:\Python38\python.exe",
    # AppData user installs
    os.path.join(os.environ.get("LOCALAPPDATA", ""), r"Programs\Python\Python313-32\python.exe"),
    os.path.join(os.environ.get("LOCALAPPDATA", ""), r"Programs\Python\Python312-32\python.exe"),
    os.path.join(os.environ.get("LOCALAPPDATA", ""), r"Programs\Python\Python311-32\python.exe"),
    os.path.join(os.environ.get("LOCALAPPDATA", ""), r"Programs\Python\Python310-32\python.exe"),
]

def _find_worker_script() -> str:
    """
    Locate u2dn_worker.py whether running from source or a PyInstaller bundle.
    PyInstaller extracts files to sys._MEIPASS; __file__ points there too, but
    the script is co-located with u2dn_bridge.py so relative resolution works.
    """
    # When frozen by PyInstaller, sys._MEIPASS is the extraction temp dir
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        base = sys._MEIPASS
    else:
        base = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(base, "core", "u2dn_worker.py") if not os.path.isfile(
        os.path.join(base, "u2dn_worker.py")
    ) else os.path.join(base, "u2dn_worker.py")

_WORKER_SCRIPT = _find_worker_script()


def _check_python_is_32bit(python_exe: str) -> bool:
    """Verify a Python interpreter is actually 32-bit by running it."""
    try:
        result = subprocess.run(
            [python_exe, "-c",
             "import struct; print(struct.calcsize('P')*8)"],
            capture_output=True, text=True, timeout=5,
        )
        return result.returncode == 0 and result.stdout.strip() == "32"
    except Exception:
        return False


def find_32bit_python() -> Optional[str]:
    """
    Find a 32-bit Python interpreter. Returns the path or None.
    """
    # 1. Try Python Launcher (py.exe) with explicit 32-bit flag
    try:
        result = subprocess.run(
            ["py", "-3-32", "-c",
             "import struct; print(struct.calcsize('P')*8)"],
            capture_output=True, text=True, timeout=5,
        )
        if result.returncode == 0 and result.stdout.strip() == "32":
            logger.info("Found 32-bit Python via py launcher (-3-32)")
            return "py -3-32"
    except Exception:
        pass

    # 2. Check known 32-bit install paths
    for path in _PY32_SEARCH_PATHS:
        path = os.path.normpath(path)
        if os.path.isfile(path) and _check_python_is_32bit(path):
            logger.info(f"Found 32-bit Python at: {path}")
            return path

    # 3. Search PATH for python.exe that's 32-bit
    for dirname in os.environ.get("PATH", "").split(";"):
        candidate = os.path.join(dirname.strip(), "python.exe")
        if os.path.isfile(candidate) and _check_python_is_32bit(candidate):
            logger.info(f"Found 32-bit Python in PATH: {candidate}")
            return candidate

    logger.warning("No 32-bit Python interpreter found")
    return None


def get_python32_install_url() -> str:
    """Return the download URL for 32-bit Python embeddable zip."""
    return (
        "https://www.python.org/downloads/release/python-3131/\n"
        "  → Download: Windows embeddable package (32-bit)\n"
        "  → File: python-3.13.1-embed-win32.zip\n"
        "  → Extract to: <app folder>\\python32\\\n"
    )


# ── Worker subprocess launcher ───────────────────────────────────────────────

def _build_cmd(python32: str, args: list) -> list:
    """Build the subprocess command from the python32 path (handles 'py -3-32' form)."""
    if python32.startswith("py "):
        parts = python32.split()  # ["py", "-3-32"]
        return parts + [_WORKER_SCRIPT] + args
    return [python32, _WORKER_SCRIPT] + args


def _run_worker(python32: str, args: list, timeout: int = 120,
                progress_callback: Optional[Callable] = None) -> dict:
    """
    Launch u2dn_worker.py with the given args. Parse and return the JSON result.
    stderr lines starting with PROGRESS: are parsed and forwarded to progress_callback.
    """
    cmd = _build_cmd(python32, args)
    logger.debug(f"Launching worker: {' '.join(cmd)}")

    try:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
    except FileNotFoundError as e:
        return {"status": "error", "message": f"Could not launch worker: {e}"}
    except Exception as e:
        return {"status": "error", "message": f"Worker launch failed: {e}"}

    # Read stderr in a thread (progress lines)
    stderr_lines = []
    def _read_stderr():
        for line in proc.stderr:
            line = line.rstrip()
            stderr_lines.append(line)
            if line.startswith("PROGRESS:") and progress_callback:
                try:
                    _, current, total, found = line.split(":")
                    progress_callback(int(current), int(total), int(found))
                except Exception:
                    pass
    t = threading.Thread(target=_read_stderr, daemon=True)
    t.start()

    # Read stdout (JSON result)
    try:
        stdout, _ = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        return {"status": "error", "message": f"Worker timed out after {timeout}s"}

    t.join(timeout=2)

    if not stdout.strip():
        stderr_text = "\n".join(stderr_lines[-5:]) if stderr_lines else "(none)"
        return {
            "status": "error",
            "message": f"Worker produced no output. Stderr: {stderr_text}",
        }

    try:
        return json.loads(stdout.strip())
    except json.JSONDecodeError as e:
        return {
            "status": "error",
            "message": f"Worker output is not valid JSON: {e}\nOutput: {stdout[:200]}",
        }


# ── Public API ────────────────────────────────────────────────────────────────

class U2DNBridge:
    """
    Bridge between the 64-bit main app and the 32-bit dtl32.dll worker.

    Usage:
        bridge = U2DNBridge()
        ok, msg = bridge.initialize()
        if ok:
            result = bridge.scan(driver_name="USB", progress_callback=cb)
    """

    def __init__(self):
        self._python32: Optional[str] = None
        self._probe_result: Optional[dict] = None

    def initialize(self) -> tuple:
        """
        Find 32-bit Python and verify dtl32.dll is accessible.
        Returns (success: bool, message: str).
        """
        self._python32 = find_32bit_python()
        if not self._python32:
            return False, (
                "No 32-bit Python interpreter found on this system.\n\n"
                "The 1784-U2DN adapter requires dtl32.dll, which is a 32-bit DLL "
                "that cannot be loaded by the 64-bit main application.\n\n"
                "To enable U2DN scanning, install the 32-bit Python embeddable package:\n\n"
                f"{get_python32_install_url()}\n\n"
                "After extracting, restart this application."
            )

        # Run probe to verify dtl32 is accessible
        result = _run_worker(self._python32, ["--action", "probe"], timeout=15)
        self._probe_result = result

        if result.get("status") == "error":
            return False, (
                f"32-bit Python found ({self._python32}), but dtl32.dll probe failed:\n\n"
                f"{result.get('message', 'Unknown error')}"
            )

        if result.get("status") == "probe":
            if not result.get("dll_loaded"):
                return False, (
                    f"32-bit Python found, but dtl32.dll could not be loaded.\n\n"
                    f"{result.get('message', '')}\n\n"
                    "Ensure RSLinx Classic is installed (any edition)."
                )

            cip_func = result.get("cip_func", "none")
            if cip_func == "none":
                dtl_funcs = result.get("dtl_funcs", [])
                return False, (
                    f"dtl32.dll loaded but no CIP send/receive function found.\n"
                    f"DTL functions available: {dtl_funcs or '(none)'}\n\n"
                    "Please report this to SAS — a different function name may be "
                    "needed for your RSLinx version."
                )

            version = result.get("dtl_version", "")
            msg = f"dtl32.dll ready (version {version}, CIP function: {cip_func})"
            logger.info(msg)
            return True, msg

        return False, f"Unexpected probe result: {result}"

    def probe(self) -> dict:
        """Run the probe action and return raw results (for diagnostics)."""
        if not self._python32:
            return {"status": "error", "message": "Bridge not initialized"}
        return _run_worker(self._python32, ["--action", "probe"], timeout=15)

    def scan(
        self,
        driver_name: str = "USB",
        timeout_ms: int = 1000,
        progress_callback: Optional[Callable[[int, int, str], None]] = None,
        cancel_event=None,
    ) -> dict:
        """
        Scan all 64 DeviceNet MAC IDs via the U2DN adapter.

        Args:
            driver_name: RSLinx driver name (e.g. "USB")
            timeout_ms: CIP timeout per node in milliseconds
            progress_callback: Called with (current, total, status_text)
            cancel_event: threading.Event — set to request cancellation

        Returns:
            dict with keys: status, nodes, online, message
        """
        if not self._python32:
            return {"status": "error", "message": "Bridge not initialized — call initialize() first"}

        def _progress(current: int, total: int, found: int):
            if cancel_event and cancel_event.is_set():
                return
            if progress_callback:
                status = f"MAC ID {current}..."
                if found > 0:
                    status += f"  ({found} found)"
                progress_callback(current, total, status)

        args = [
            "--action", "scan",
            "--driver", driver_name,
            "--timeout", str(timeout_ms),
        ]
        # Total timeout: 64 nodes × timeout_ms + generous overhead
        total_timeout = max(120, (64 * timeout_ms // 1000) + 60)

        result = _run_worker(
            self._python32, args,
            timeout=total_timeout,
            progress_callback=_progress,
        )

        if progress_callback and result.get("status") == "ok":
            online = result.get("online", 0)
            progress_callback(64, 64, f"Done — {online} device(s) found")

        return result

    @property
    def probe_result(self) -> Optional[dict]:
        return self._probe_result

    @property
    def python32_path(self) -> Optional[str]:
        return self._python32
