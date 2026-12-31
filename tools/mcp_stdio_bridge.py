"""x64dbg-wbbified agentic MCP bridge.

Exposes the legacy x64dbg MCP HTTP endpoint as a newline-delimited JSON-RPC
server on stdio, which is the transport most AI-agent MCP clients speak.

The bridge owns one isolated debugger lifetime per process, started lazily
(the GUI only runs while the agent is actively calling tools):

1. Stage a private copy of ``WinTools/<arch>`` outside the repository.
2. Launch ``wininspect.exe`` with a fresh profile, random port and random
   bearer token, bound to an owned Windows job object (or request one UAC
   elevation without dropping the stdio session).
3. Verify the HTTP listener belongs to the expected debugger PID, then run the
   MCP ``initialize`` handshake and discover the in-process GUI/plugin agent
   endpoint.
4. Forward stdio JSON-RPC to the backend session while the agent is active
   (``initialize``, ``ping``, ``BridgeInfo`` and cached ``tools/list``
   are answered with no debugger running; the first real ``tools/call``
   launches the visible GUI).
5. Stop the owned debugger after ``--idle-timeout`` seconds without a
   backend-backed call, and shut everything down on stdin EOF and exit.
   Pass ``--eager`` to launch at startup, ``--elevate`` to launch elevated, or
   ``--list-instances`` to list every active x64dbg window/endpoint.

Bridge-native tools add UAC elevation, discovery/attachment of every live
x64dbg instance (including elevated windows), and Qt action/widget/dialog
control for installed plugins. Nothing is written to the repository or to
``WinTools``; bearer tokens stay in memory/user-scoped registry files, are
ACL-protected, and are never written to stdout, logs or tool results.

Usage (from the repository root)::

    python tools/mcp_stdio_bridge.py --arch x64
    python tools/mcp_stdio_bridge.py --smoke-test --arch x64
    python tools/mcp_stdio_bridge.py --self-test
    python tools/mcp_stdio_bridge.py --print-config cursor

Only the standard library is used so agent hosts need no extra install.
"""

import argparse
import collections
import copy
import ctypes
import hashlib
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from ctypes import wintypes
from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))
import mcp_agent_support as agent_support

BRIDGE_VERSION = "0.4.0"
BRIDGE_NAME = "x64dbg-wbbified"
ROOT = Path(__file__).resolve().parent.parent
HOST = "127.0.0.1"
BACKEND_PROTOCOL = "2024-11-05"
CLIENT_PROTOCOLS = ("2025-11-25", "2025-03-26", "2024-11-05")
DEFAULT_RUN_ROOT = Path(os.environ.get("LOCALAPPDATA", tempfile.gettempdir())) / "x64dbg-wbbified" / "Agentic"
DEFAULT_IDLE_TIMEOUT = 120
WATCHDOG_INTERVAL = 5
CATALOG_SCHEMA_VERSION = 2


def default_catalog_cache(architecture):
    # Versioned filename so older bridge processes cannot clobber the new schema.
    return Path(os.environ.get("LOCALAPPDATA", tempfile.gettempdir())) / "x64dbg-wbbified" / f"tools-catalog-{architecture}-v{CATALOG_SCHEMA_VERSION}.json"


def static_catalog(architecture):
    path = TOOLS_DIR / f"legacy-catalog-{architecture}.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or not isinstance(data.get("tools"), list):
        return None
    return {"tools": data["tools"]}
# Loader-stop profiles written into each fresh debugger profile. "off" keeps the
# initial system pause and the entry-point stop but skips TLS/DLL/thread stops,
# so one `run` reaches the entry point. "stock" preserves x64dbg defaults.
LOADER_BREAKS_PROFILES = {
    "off": {"SystemBreakpoint": 1, "EntryBreakpoint": 1, "TlsCallbacks": 0, "TlsCallbacksSystem": 0,
            "DllEntry": 0, "DllEntrySystem": 0, "DllLoad": 0, "DllLoadSystem": 0,
            "DllUnload": 0, "DllUnloadSystem": 0, "ThreadEntry": 0, "ThreadStart": 0,
            "ThreadEnd": 0, "ThreadNameSet": 0, "DebugStrings": 0, "NtTerminateProcess": 0},
    "stock": {"SystemBreakpoint": 1, "EntryBreakpoint": 1, "TlsCallbacks": 1, "TlsCallbacksSystem": 0,
              "DllEntry": 0, "DllEntrySystem": 0, "DllLoad": 0, "DllLoadSystem": 0,
              "DllUnload": 0, "DllUnloadSystem": 0, "ThreadEntry": 0, "ThreadStart": 0,
              "ThreadEnd": 0, "ThreadNameSet": 0, "DebugStrings": 0, "NtTerminateProcess": 0},
}
BARE_RVA = re.compile(r"\.([0-9A-Fa-f]+)$")


def _bridge_tool(name, description, properties=None, required=None):
    schema = {"type": "object", "properties": properties or {}}
    if required:
        schema["required"] = required
    return {"name": name, "description": description, "inputSchema": schema}


BIT = {"type": "boolean"}
INT = {"type": "integer"}
STR = {"type": "string"}
ANY = {}

BRIDGE_TOOLS = [
    _bridge_tool("BridgeListInstances",
                 "List every active x64dbg/wininspect instance and all of its windows on this system, including elevated/admin windows and instances started by the user. Shows MCP and GUI-agent endpoints, elevation, PID, architecture, and whether this bridge can attach. Never returns bearer tokens.", {}),
    _bridge_tool("BridgeAttachInstance",
                 "Attach this MCP session to an existing active x64dbg instance (for example an elevated window started by the user). Subsequent legacy tools and GUI/plugin tools target that instance. The previous bridge-owned debugger is closed if it was owned by this bridge.",
                 {"instanceId": STR, "pid": INT, "port": INT, "hwnd": STR}),
    _bridge_tool("BridgeDetachInstance",
                 "Stop using the currently attached external instance. It is left running for the user; the next real tool call starts a fresh bridge-owned debugger.", {}),
    _bridge_tool("BridgeElevate",
                 "Request Windows UAC elevation for the bridge-owned debugger. The user only clicks the UAC prompt; the stdio MCP connection and tool session stay alive and the caller can continue immediately. Not available for an attached external instance.",
                 {"restart": BIT}),
    _bridge_tool("BridgeListWindows",
                 "List visible top-level windows (dialogs, plugin dialogs, main window) of the current debugger process. Use the returned windowId with BridgeListWidgets / BridgeCloseWindow.",
                 {"includeHidden": BIT, "query": STR}),
    _bridge_tool("BridgeListActions",
                 "List semantic Qt/x64dbg actions and menu entries, including menus and dialogs added by installed plugins (for example ScyllaHide). Filter by query, menu path, enabled/visible state or checked state.",
                 {"query": STR, "menu": STR, "menuPath": STR, "enabled": BIT, "visible": BIT, "checkedOnly": BIT,
                  "includeMenus": BIT, "limit": INT, "offset": INT}),
    _bridge_tool("BridgeInvokeAction",
                 "Invoke a QAction/menu entry by actionId or by text/menuPath/objectName (for example a plugin's Options... entry). Queued on the GUI thread, so dialogs opened with exec() do not block the agent session.",
                 {"actionId": STR, "text": STR, "menuPath": STR, "objectName": STR, "checked": BIT}),
    _bridge_tool("BridgeSetActionChecked",
                 "Set the checked state of a checkable action/menu entry.",
                 {"actionId": STR, "text": STR, "menuPath": STR, "objectName": STR, "checked": BIT}, ["checked"]),
    _bridge_tool("BridgeListWidgets",
                 "Inspect widgets of a window (or all visible top-level windows): buttons, checkboxes, radio buttons, edits, combos, spinboxes, tabs, lists, trees, tables, labels, groups. Returns stable widgetIds, text, values, checked/enabled/visible state, items and geometry.",
                 {"windowId": STR, "includeHidden": BIT, "query": STR, "type": STR, "class": STR, "objectName": STR,
                  "limit": INT, "offset": INT}),
    _bridge_tool("BridgeInvokeWidget",
                 "Click a button/checkbox/radio button widget identified by widgetId or a selector (windowId/objectName/text/type/class/index). Queued on the GUI thread.",
                 {"widgetId": STR, "windowId": STR, "objectName": STR, "text": STR, "type": STR, "class": STR, "index": INT}),
    _bridge_tool("BridgeSetWidgetValue",
                 "Set a widget value: text for line/text editors, number for spinboxes/sliders, checked for checkable buttons, item/index/text for comboboxes, tab index/text for tab widgets, row/item for lists/trees/tables. Returns the updated widget state.",
                 {"widgetId": STR, "windowId": STR, "objectName": STR, "text": STR, "type": STR, "class": STR, "index": INT,
                  "value": ANY, "checked": BIT, "row": INT, "column": INT, "itemText": STR}),
    _bridge_tool("BridgeReadWidgetItems",
                 "Read items/rows/cells of a combobox, tabs, list, tree, table or item-view widget, with offset/limit pagination.",
                 {"widgetId": STR, "windowId": STR, "objectName": STR, "text": STR, "type": STR, "class": STR,
                  "offset": INT, "limit": INT}),
    _bridge_tool("BridgeActivateWindow",
                 "Bring a dialog or main window to the foreground by windowId or title/objectName.",
                 {"windowId": STR, "title": STR, "objectName": STR}),
    _bridge_tool("BridgeCloseWindow",
                 "Close/reject a dialog window by windowId or title/objectName (does not stop debugging unless the main window is closed).",
                 {"windowId": STR, "title": STR, "objectName": STR}),
    _bridge_tool("BridgeListPlugins",
                 "List installed plugin files (including sha256/loaded state) and plugin menu actions from the current debugger's plugin directory, so agents can find and use plugins such as ScyllaHide.", {}),
    {"name": "BridgeInfo",
     "description": "Describe this bridge session: versions, debugger PID/elevation/attachment, profile (PEB hiding, loader breaks), available bridge tools and environment notes.",
     "inputSchema": {"type": "object", "properties": {}}},
]
BRIDGE_TOOL_NAMES = {tool["name"] for tool in BRIDGE_TOOLS}

KERNEL = ctypes.WinDLL("kernel32", use_last_error=True)
USER = ctypes.WinDLL("user32", use_last_error=True)
JOB_OBJECT_KILL_ON_CLOSE = 0x2000
JOB_OBJECT_EXTENDED_LIMITS = 9
TCP_OWNER_PID_LISTENERS = 3
WINDOW_CLOSE = 0x10
KERNEL.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
KERNEL.CreateJobObjectW.restype = wintypes.HANDLE
KERNEL.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
KERNEL.SetInformationJobObject.restype = wintypes.BOOL
KERNEL.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
KERNEL.AssignProcessToJobObject.restype = wintypes.BOOL
KERNEL.CloseHandle.argtypes = [wintypes.HANDLE]
KERNEL.GetProcessTimes.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
USER.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.c_void_p]
USER.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]


class BridgeError(Exception):
    pass


def log(message, token=None):
    if token:
        message = message.replace(token, "[redacted]")
    sys.stderr.write(f"[bridge] {message}\n")
    sys.stderr.flush()


class JobLimits(ctypes.Structure):
    _fields_ = [("processTime", ctypes.c_int64), ("jobTime", ctypes.c_int64),
                ("flags", wintypes.DWORD), ("minimumWorkingSet", ctypes.c_size_t),
                ("maximumWorkingSet", ctypes.c_size_t), ("activeProcessLimit", wintypes.DWORD),
                ("affinity", ctypes.c_size_t), ("priority", wintypes.DWORD),
                ("scheduling", wintypes.DWORD)]


class IoCounters(ctypes.Structure):
    _fields_ = [(name, ctypes.c_uint64) for name in
                ("readOperations", "writeOperations", "otherOperations", "readBytes", "writeBytes", "otherBytes")]


class ExtendedJobLimits(ctypes.Structure):
    _fields_ = [("basic", JobLimits), ("io", IoCounters), ("processMemory", ctypes.c_size_t),
                ("jobMemory", ctypes.c_size_t), ("peakProcessMemory", ctypes.c_size_t),
                ("peakJobMemory", ctypes.c_size_t)]


class OwnedJob:
    def __init__(self):
        self.handle = KERNEL.CreateJobObjectW(None, None)
        if not self.handle:
            raise ctypes.WinError(ctypes.get_last_error())
        limits = ExtendedJobLimits()
        limits.basic.flags = JOB_OBJECT_KILL_ON_CLOSE
        if not KERNEL.SetInformationJobObject(self.handle, JOB_OBJECT_EXTENDED_LIMITS, ctypes.byref(limits), ctypes.sizeof(limits)):
            error = ctypes.get_last_error()
            self.close()
            raise ctypes.WinError(error)

    def assign(self, process):
        if not KERNEL.AssignProcessToJobObject(self.handle, wintypes.HANDLE(int(process._handle))):
            raise ctypes.WinError(ctypes.get_last_error())

    def close(self):
        if self.handle:
            KERNEL.CloseHandle(self.handle)
            self.handle = None


def process_identity(process):
    times = [wintypes.FILETIME() for _ in range(4)]
    if not KERNEL.GetProcessTimes(wintypes.HANDLE(int(process._handle)), *(ctypes.byref(value) for value in times)):
        raise ctypes.WinError(ctypes.get_last_error())
    created = (times[0].dwHighDateTime << 32) | times[0].dwLowDateTime
    return {"pid": process.pid, "creationTime": str(created)}


def listener_pid(port):
    library = ctypes.WinDLL("iphlpapi", use_last_error=True)
    size = wintypes.DWORD()
    library.GetExtendedTcpTable(None, ctypes.byref(size), False, socket.AF_INET, TCP_OWNER_PID_LISTENERS, 0)
    if size.value > 8 * 1024 * 1024:
        raise BridgeError("TCP inventory exceeded its bound")
    buffer = ctypes.create_string_buffer(size.value)
    result = library.GetExtendedTcpTable(buffer, ctypes.byref(size), False, socket.AF_INET, TCP_OWNER_PID_LISTENERS, 0)
    if result:
        raise ctypes.WinError(result)
    rows = ctypes.cast(buffer, ctypes.POINTER(wintypes.DWORD))
    for index in range(rows[0]):
        offset = 1 + index * 6
        if socket.ntohs(rows[offset + 2] & 0xFFFF) == port:
            return rows[offset + 5]
    return None


def close_owned_windows(pid):
    callback_type = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

    def close_owned_window(window, context):
        process_id = wintypes.DWORD()
        USER.GetWindowThreadProcessId(window, ctypes.byref(process_id))
        if process_id.value == pid:
            USER.PostMessageW(window, WINDOW_CLOSE, 0, 0)
        return True

    callback = callback_type(close_owned_window)
    USER.EnumWindows(callback, 0)
    return callback


def free_port():
    with socket.socket() as probe:
        probe.bind((HOST, 0))
        return probe.getsockname()[1]


def clear_directory(path, attempts=8, delay=0.25):
    """Delete a stale directory, retrying briefly while a just-killed process
    or antivirus still holds files open. Returns True once the path is gone."""
    for _ in range(attempts):
        try:
            shutil.rmtree(path)
            return True
        except FileNotFoundError:
            return True
        except OSError:
            time.sleep(delay)
    return False


def stage_deployment(deployment, run_root, architecture):
    """Copy the debugger deployment into a private run directory.

    Re-staging over an earlier stage (after an idle stop, a debugger crash or
    a manual close) must succeed, so any stale stage is cleared first. Files
    of a freshly killed debugger can stay locked for a short while; if the
    stale stage cannot be removed in time, the copy overwrites the needed
    files in place instead of failing the restart.
    """
    deployment = Path(deployment)
    suffix = ".dp64" if architecture == "x64" else ".dp32"
    baseline_plugin = deployment / "plugins" / f"x64dbg-MCP-Server{suffix}"
    if not baseline_plugin.is_file():
        raise BridgeError(f"Legacy MCP baseline plugin is unavailable for {architecture}")
    stage = Path(run_root) / "deploy"
    try:
        clear_directory(stage)
        stage.mkdir(parents=True, exist_ok=True)
        for source in deployment.iterdir():
            if source.is_file() and source.suffix.lower() in (".dll", ".exe"):
                shutil.copy2(source, stage / source.name)
        for directory in ("platforms", "iconengines", "imageformats", "styles"):
            source = deployment / directory
            if source.is_dir():
                shutil.copytree(source, stage / directory, dirs_exist_ok=True)
        shutil.copytree(deployment / "plugins", stage / "plugins", dirs_exist_ok=True)
    except OSError as error:
        raise BridgeError(f"Failed to stage the debugger deployment: {error}")
    return stage


def write_profile_ini(profile, hide_debugger, loader_breaks):
    events = "\n".join(f"{key}={value}" for key, value in sorted(LOADER_BREAKS_PROFILES[loader_breaks].items()))
    (Path(profile) / "wininspect.ini").write_text(
        f"[Engine]\nHideDebugger={int(hide_debugger)}\nNoConsoleWindow=1\n[Misc]\nLoadLastSession=0\n[Events]\n{events}\n",
        encoding="utf-8")


class ExternalProcess:
    """Process reference for an elevated or attached debugger.

    The bridge cannot put an elevated process in its job object or kill it
    directly from a medium-integrity parent; lifecycle requests go through the
    debugger's own agent endpoint instead.
    """

    def __init__(self, pid, creation_time, adopted=False):
        self.pid = int(pid)
        self.creation_time = str(creation_time)
        self.adopted = bool(adopted)
        self.returncode = None

    def poll(self):
        if self.returncode is not None:
            return self.returncode
        if agent_support.process_alive(self.pid, self.creation_time):
            return None
        self.returncode = -1
        return self.returncode

    def wait(self, timeout=None):
        deadline = None if timeout is None else time.monotonic() + timeout
        while self.poll() is None:
            if deadline is not None and time.monotonic() >= deadline:
                raise subprocess.TimeoutExpired("wininspect.exe", timeout)
            time.sleep(0.1)
        return self.returncode

    def kill(self):
        # Elevated/adopted processes are shut down through the agent endpoint.
        return None


class Backend:
    """One debugger process plus its authenticated MCP HTTP session."""

    def __init__(self, architecture, deployment=None, run_root=None, hide_debugger=True,
                 startup_timeout=45, request_timeout=60, loader_breaks="off",
                 idle_timeout=DEFAULT_IDLE_TIMEOUT, catalog_cache=None, elevate=False):
        if loader_breaks not in LOADER_BREAKS_PROFILES:
            raise BridgeError(f"Unknown loader-breaks profile '{loader_breaks}'")
        self.architecture = architecture
        self.loader_breaks = loader_breaks
        self.deployment = Path(deployment) if deployment else ROOT / "WinTools" / architecture
        self.run_root = Path(run_root) if run_root else None
        self._explicit_run_root = run_root is not None
        self.hide_debugger = hide_debugger
        self.startup_timeout = startup_timeout
        self.request_timeout = request_timeout
        self.idle_timeout = idle_timeout
        self._owned_idle_timeout = idle_timeout
        self.catalog_cache = Path(catalog_cache) if catalog_cache else default_catalog_cache(architecture)
        self.auth = secrets.token_hex(32)
        self.port = None
        self.stage = None
        self.profile = None
        self.proc = None
        self.job = None
        self.rid = 1
        self.session = None
        self.server_info = None
        self.capabilities = None
        self.instructions = None
        self.started = False
        self.elevate = bool(elevate)
        self.elevated = False
        self.adopted = False
        self.pid = None
        self.creation_time = None
        self.agent_port = None
        self.agent_token = None
        self.agent_version = None
        self.registry_path = None
        self._deployment_fingerprint_cache = None
        self.last_activity = time.monotonic()
        self._guard = threading.RLock()

    def is_running(self):
        proc = self.__dict__.get("proc")
        return proc is not None and proc.poll() is None

    def note_activity(self):
        self.last_activity = time.monotonic()

    def current_identity(self):
        if self.pid is not None and self.creation_time is not None:
            return (int(self.pid), str(self.creation_time))
        return None

    def ensure_started(self):
        """Launch the owned debugger on first use; no-op while it runs."""
        with self._guard:
            if self.is_running():
                return self.server_info
            if not self.adopted and self._try_adopt_replacement():
                return self.server_info
            self.start()
            return self.server_info

    def _try_adopt_replacement(self):
        """Reconnect when x64dbg relaunched itself (for example elevated) on our port/stage."""
        if self.adopted or self.port is None or self.stage is None:
            return False
        pid = listener_pid(self.port)
        if not pid or (self.pid is not None and int(pid) == int(self.pid)):
            return False
        info = agent_support.query_process(pid)
        if not info or not info.get("imagePath"):
            return False
        try:
            same_binary = Path(info["imagePath"]).resolve() == (Path(self.stage) / "wininspect.exe").resolve()
        except OSError:
            same_binary = False
        if not same_binary:
            return False
        log(f"debugger was relaunched externally as pid={pid}; reconnecting to the same session")
        if self.job is not None:
            self.job.close()
            self.job = None
        self.proc = ExternalProcess(pid, info["creationTime"])
        self.pid = int(pid)
        self.creation_time = str(info["creationTime"])
        self.elevated = agent_support.process_token_elevated(pid) is True
        self.session = None
        self.started = False
        self.rid = 1
        self.agent_port = None
        self.agent_token = None
        self.agent_version = None
        try:
            self._connect_ready()
        except BridgeError as error:
            log(f"reconnect after external relaunch failed: {error}")
            return False
        return True

    def check_idle(self):
        """Stop a debugger that outlived ``idle_timeout``. Returns True if stopped."""
        if not self.__dict__.get("idle_timeout"):
            return False
        with self._guard:
            if not self.is_running() or self.adopted:
                return False
            if time.monotonic() - self.last_activity < self.idle_timeout:
                return False
            log(f"debugger idle for {self.idle_timeout}s, stopping GUI (state is discarded)")
            self.stop(cleanup=True)
            return True

    def deployment_fingerprint(self):
        cached = self.__dict__.get("_deployment_fingerprint_cache")
        if cached:
            return cached
        digest = hashlib.sha256()
        digest.update(f"bridge:{BRIDGE_VERSION}\0".encode())
        deployment = Path(self.deployment)
        if deployment.is_dir():
            for path in sorted(deployment.rglob("*")):
                if not path.is_file() or path.suffix.lower() not in (".exe", ".dll", ".dp64", ".dp32"):
                    continue
                try:
                    digest.update(path.relative_to(deployment).as_posix().encode())
                    digest.update(b"\0")
                    with path.open("rb") as handle:
                        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                            digest.update(chunk)
                except OSError:
                    continue
        fingerprint = digest.hexdigest()
        self._deployment_fingerprint_cache = fingerprint
        return fingerprint

    def deployment_plugin_id(self):
        return self.deployment_fingerprint()[:32]

    def save_cached_catalog(self, result):
        try:
            self.catalog_cache.parent.mkdir(parents=True, exist_ok=True)
            self.catalog_cache.write_text(json.dumps({
                "catalogSchema": CATALOG_SCHEMA_VERSION,
                "bridgeVersion": BRIDGE_VERSION,
                "backendVersion": (self.server_info or {}).get("version", "unknown"),
                "deploymentFingerprint": self.deployment_fingerprint(),
                "pluginId": self.deployment_plugin_id(),
                "result": result,
            }), encoding="utf-8")
        except OSError as error:
            log(f"catalog cache write failed: {error}")

    def load_cached_catalog(self):
        try:
            cached = json.loads(self.catalog_cache.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        if not isinstance(cached, dict) or not isinstance(cached.get("result"), dict):
            return None
        if cached.get("catalogSchema") != CATALOG_SCHEMA_VERSION:
            return None
        if cached.get("bridgeVersion") != BRIDGE_VERSION:
            return None
        if cached.get("deploymentFingerprint") != self.deployment_fingerprint():
            return None
        return cached["result"]

    def cached_or_static_catalog(self):
        cached = self.load_cached_catalog()
        if cached is not None:
            return cached
        return static_catalog(self.architecture)

    def _remove_registry(self):
        if self.registry_path:
            agent_support.remove_registry_file(self.registry_path)
            self.registry_path = None

    def _write_registry(self):
        self._remove_registry()
        if self.pid is None or self.creation_time is None:
            return
        try:
            self.registry_path = agent_support.write_bridge_registry({
                "pid": self.pid,
                "creationTime": self.creation_time,
                "legacyPort": self.port,
                "legacyToken": self.auth,
                "architecture": self.architecture,
                "elevated": self.elevated,
                "stage": str(self.stage) if self.stage else None,
                "profile": str(self.profile) if self.profile else None,
                "executablePath": str(Path(self.stage) / "wininspect.exe") if self.stage else None,
                "bridgeVersion": BRIDGE_VERSION,
                "deploymentFingerprint": self.deployment_fingerprint(),
            })
        except OSError as error:
            log(f"bridge registry write failed: {error}")

    def _refresh_agent_endpoint(self, wait=0.0):
        if self.pid is None or self.creation_time is None:
            return False
        deadline = time.monotonic() + wait
        while True:
            entry = agent_support.find_agent_registry(self.pid, self.creation_time)
            if entry and isinstance(entry.get("port"), int) and isinstance(entry.get("token"), str):
                try:
                    info = agent_support.agent_rpc(entry["port"], entry["token"], "server.info", timeout=2.0)
                except Exception:
                    info = None
                if info and int(info.get("pid", -1)) == int(self.pid) and agent_support.listener_pid(entry["port"]) == int(self.pid):
                    self.agent_port = int(entry["port"])
                    self.agent_token = entry["token"]
                    self.agent_version = info.get("version")
                    return True
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.1)

    def agent_call(self, method, params=None):
        if self.agent_port is None or self.agent_token is None:
            self._refresh_agent_endpoint(wait=0.5)
        if self.agent_port is None or self.agent_token is None:
            raise BridgeError(
                "This debugger instance does not expose the GUI/plugin agent endpoint. "
                "Update the debugger deployment or start a bridge-owned instance with the current build.")
        try:
            return agent_support.agent_rpc(self.agent_port, self.agent_token, method, params or {}, timeout=self.request_timeout)
        except agent_support.AgentRpcError as error:
            raise BridgeError(str(error))

    def _log_backend_ready(self):
        log(f"backend ready: {self.server_info.get('name')} {self.server_info.get('version')}")

    def _connect_ready(self):
        deadline = time.monotonic() + self.startup_timeout
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                raise BridgeError(f"Debugger exited during startup with code {self.proc.returncode}")
            try:
                with socket.create_connection((HOST, self.port), 0.3):
                    break
            except OSError:
                time.sleep(0.15)
        else:
            raise BridgeError("Owned MCP endpoint did not become ready")
        if listener_pid(self.port) != self.pid:
            raise BridgeError("MCP listener does not belong to the owned debugger process")
        self.session = None
        self.rid = 1
        response = self.raw({"jsonrpc": "2.0", "id": 0, "method": "initialize",
                             "params": {"protocolVersion": BACKEND_PROTOCOL, "capabilities": {},
                                        "clientInfo": {"name": BRIDGE_NAME, "version": BRIDGE_VERSION}}})
        result = (response or {}).get("result", {})
        if not result.get("serverInfo"):
            raise BridgeError("Legacy initialization failed")
        self.server_info = result["serverInfo"]
        self.capabilities = result.get("capabilities", {})
        self.instructions = result.get("instructions")
        self.raw({"jsonrpc": "2.0", "method": "notifications/initialized"})
        self._log_backend_ready()
        self.started = True
        self.note_activity()
        self._refresh_agent_endpoint(wait=0.5)
        if self.agent_port:
            log(f"agent GUI endpoint ready on port {self.agent_port} (v{self.agent_version})")
        self._write_registry()

    def start(self):
        if self.adopted:
            log("attached debugger exited; returning to a bridge-owned debugger")
            self.detach_adopted()
        if self.job is not None:
            self.job.close()
            self.job = None
        if self.proc is not None and self.proc.poll() is not None:
            self.proc = None
        if self.run_root is None:
            DEFAULT_RUN_ROOT.mkdir(parents=True, exist_ok=True)
            self.run_root = Path(tempfile.mkdtemp(prefix="agentic-", dir=str(DEFAULT_RUN_ROOT)))
        self.run_root.mkdir(parents=True, exist_ok=True)
        self.stage = stage_deployment(self.deployment, self.run_root, self.architecture)
        agent_support.harden_path(self.stage, directory=True)
        self.profile = self.run_root / "profile"
        self.profile.mkdir(exist_ok=True)
        write_profile_ini(self.profile, self.hide_debugger, self.loader_breaks)
        self.port = free_port()
        (self.stage / "mcp_config.json").write_text(
            json.dumps({"IpAddress": HOST, "Port": self.port, "AutoStart": True, "AuthToken": self.auth}),
            encoding="utf-8")
        environment = os.environ.copy()
        for variable in ("QTDIR", "QT_PLUGIN_PATH", "QT_QPA_PLATFORM_PLUGIN_PATH", "QML_IMPORT_PATH", "QML2_IMPORT_PATH"):
            environment.pop(variable, None)
        command = [str(self.stage / "wininspect.exe"), "-userdir", str(self.profile)]
        use_elevation = self.elevate and not agent_support.current_process_elevated()
        try:
            if use_elevation:
                self.job = None
                args = subprocess.list2cmdline(["-userdir", str(self.profile)])
                log("requesting administrator elevation (UAC prompt)")
                try:
                    launched = agent_support.shell_execute_runas(self.stage / "wininspect.exe", args, str(self.run_root))
                except agent_support.DiscoveryError as error:
                    self.elevate = False
                    raise BridgeError(str(error))
                self.proc = ExternalProcess(launched["pid"], launched["creationTime"])
                self.pid = launched["pid"]
                self.creation_time = launched["creationTime"]
                self.elevated = True
            else:
                self.job = OwnedJob()
                self.proc = subprocess.Popen(command, cwd=str(self.run_root), env=environment)
                self.job.assign(self.proc)
                identity = process_identity(self.proc)
                self.pid = identity["pid"]
                self.creation_time = identity["creationTime"]
                self.elevated = agent_support.current_process_elevated() or (
                    agent_support.process_token_elevated(self.pid) is True)
            log(f"debugger pid={self.pid} port={self.port} stage={self.stage} elevated={self.elevated}")
            self._connect_ready()
        except BaseException:
            self.stop()
            raise
        return self.server_info

    def relaunch_elevated(self):
        if self.adopted:
            raise BridgeError(
                "Cannot elevate an attached external instance. Detach with BridgeDetachInstance, then call BridgeElevate.")
        if self.is_running() and self.elevated:
            return self.status_info()
        if not self.is_running() and self.stage is None:
            self.elevate = True
            self.start()
            return self.status_info()
        if not self.is_running():
            self.elevate = True
            self.start()
            return self.status_info()
        if agent_support.current_process_elevated():
            self.elevated = True
            return self.status_info()
        log("relaunching debugger elevated (UAC prompt)")
        self.stop()
        if self.stage is None or self.profile is None:
            self.elevate = True
            self.start()
            return self.status_info()
        if self.port is None:
            self.port = free_port()
        (self.stage / "mcp_config.json").write_text(
            json.dumps({"IpAddress": HOST, "Port": self.port, "AutoStart": True, "AuthToken": self.auth}),
            encoding="utf-8")
        args = subprocess.list2cmdline(["-userdir", str(self.profile)])
        self.session = None
        self.rid = 1
        self.started = False
        self.elevate = True
        try:
            try:
                launched = agent_support.shell_execute_runas(self.stage / "wininspect.exe", args, str(self.run_root))
            except agent_support.DiscoveryError as error:
                self.elevate = False
                raise BridgeError(str(error))
            self.proc = ExternalProcess(launched["pid"], launched["creationTime"])
            self.pid = launched["pid"]
            self.creation_time = launched["creationTime"]
            self.elevated = True
            self.job = None
            log(f"elevated debugger pid={self.pid} port={self.port} stage={self.stage}")
            self._connect_ready()
        except BaseException:
            self.stop()
            raise
        return self.status_info()

    def stop(self, cleanup=False):
        self._remove_registry()
        if self.adopted:
            self.session = None
            self.started = False
            return
        if self.proc is not None:
            if self.proc.poll() is None:
                if self.elevated or isinstance(self.proc, ExternalProcess):
                    stopped = False
                    self._refresh_agent_endpoint(wait=0.0)
                    if self.agent_port and self.agent_token:
                        try:
                            agent_support.agent_rpc(self.agent_port, self.agent_token, "app.exit", timeout=2.0)
                        except Exception as error:
                            log(f"agent exit request failed: {error}")
                        try:
                            self.proc.wait(timeout=5)
                            stopped = True
                        except subprocess.TimeoutExpired:
                            pass
                    if not stopped:
                        log("elevated debugger did not exit automatically; close it manually if it is still open")
                else:
                    close_owned_windows(self.proc.pid)
                    try:
                        self.proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        self.proc.kill()
                        self.proc.wait(timeout=5)
            self.proc = None
        if self.job is not None:
            self.job.close()
            self.job = None
        self.session = None
        self.started = False
        self.agent_port = None
        self.agent_token = None
        self.agent_version = None
        self.pid = None
        self.creation_time = None
        self.elevated = False
        self.elevate = False
        if cleanup and self.run_root is not None and not self._explicit_run_root:
            clear_directory(self.run_root, attempts=3, delay=0.2)

    def attach_entry(self, entry):
        port = entry.get("_legacyPort")
        token = entry.get("_legacyToken")
        if not isinstance(port, int) or not isinstance(token, str):
            raise BridgeError("The selected instance has no reachable legacy MCP endpoint")
        server_info = agent_support.probe_legacy(port, token, timeout=3.0)
        if not server_info:
            raise BridgeError("The selected instance rejected the authenticated MCP initialize")
        if self.adopted:
            self.detach_adopted()
        elif self.is_running():
            self.stop()
        self.adopted = True
        self._owned_idle_timeout = self.idle_timeout
        self.idle_timeout = 0
        self.port = port
        self.auth = token
        self.pid = int(entry["pid"])
        self.creation_time = str(entry["creationTime"])
        self.elevated = bool(entry.get("elevated"))
        self.architecture = entry.get("architecture") or self.architecture
        self.proc = ExternalProcess(self.pid, self.creation_time, adopted=True)
        self.stage = None
        self.profile = None
        self.job = None
        self.session = None
        self.server_info = None
        self.capabilities = None
        self.instructions = None
        self.started = False
        self.rid = 1
        self.agent_port = entry.get("_agentPort")
        self.agent_token = entry.get("_agentToken")
        self.agent_version = entry.get("_agentVersion")
        self.registry_path = None
        try:
            response = self.raw({"jsonrpc": "2.0", "id": 0, "method": "initialize",
                                 "params": {"protocolVersion": BACKEND_PROTOCOL, "capabilities": {},
                                            "clientInfo": {"name": BRIDGE_NAME, "version": BRIDGE_VERSION}}})
            result = (response or {}).get("result", {})
            if not result.get("serverInfo"):
                raise BridgeError("Attached instance failed MCP initialization")
            self.server_info = result["serverInfo"]
            self.capabilities = result.get("capabilities", {})
            self.instructions = result.get("instructions")
            self.raw({"jsonrpc": "2.0", "method": "notifications/initialized"})
            self.started = True
            self.note_activity()
        except BaseException:
            self.detach_adopted()
            raise
        if self.agent_port is None:
            self._refresh_agent_endpoint(wait=0.2)
        log(f"attached to instance pid={self.pid} port={self.port} elevated={self.elevated}")
        return self.status_info()

    def detach_adopted(self):
        if not self.adopted:
            return False
        self.adopted = False
        self.session = None
        self.started = False
        self.proc = None
        self.pid = None
        self.creation_time = None
        self.port = None
        self.auth = secrets.token_hex(32)
        self.server_info = None
        self.capabilities = None
        self.instructions = None
        self.agent_port = None
        self.agent_token = None
        self.agent_version = None
        self.stage = None
        self.profile = None
        self.job = None
        self.rid = 1
        self.idle_timeout = self._owned_idle_timeout
        self.elevate = False
        self.elevated = False
        return True

    def status_info(self):
        running = self.is_running()
        return {
            "pid": self.pid if running else None,
            "creationTime": self.creation_time if running else None,
            "architecture": self.architecture,
            "running": running,
            "adopted": self.adopted,
            "elevated": self.elevated if running else False,
            "agentServer": {
                "available": bool(self.agent_port and self.agent_token),
                "port": self.agent_port,
                "version": self.agent_version,
            },
            "backend": self.server_info or {"status": "not-started"},
            "deploymentFingerprint": self.deployment_fingerprint() if hasattr(self, "deployment") else None,
        }

    def raw(self, payload):
        headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
                   "Authorization": "Bearer " + self.auth}
        if self.session:
            headers["Mcp-Session-Id"] = self.session
        request = urllib.request.Request(f"http://{HOST}:{self.port}/", data=json.dumps(payload).encode(), headers=headers)
        try:
            with urllib.request.urlopen(request, timeout=self.request_timeout) as response:
                session_id = response.headers.get("Mcp-Session-Id")
                if session_id:
                    self.session = session_id
                body = response.read().decode()
                content_type = response.headers.get("Content-Type", "")
        except Exception as error:
            raise BridgeError(f"Backend request failed: {type(error).__name__}: {error}")
        if content_type.startswith("text/event-stream"):
            frames = [line[5:].strip() for line in body.splitlines() if line.startswith("data:")]
            return json.loads("\n".join(frames)) if frames else None
        return json.loads(body) if body.strip() else None

    def call_backend(self, method, params=None):
        payload = {"jsonrpc": "2.0", "id": self.rid, "method": method}
        self.rid += 1
        if params is not None:
            payload["params"] = params
        return self.raw(payload)

    def list_tools(self, cursor=None):
        params = {"cursor": cursor} if cursor else None
        response = self.call_backend("tools/list", params)
        if not response or "result" not in response:
            raise BridgeError(f"Backend tools/list failed: {json.dumps(response)[:300]}")
        return response["result"]

    def call_tool(self, name, arguments=None):
        response = self.call_backend("tools/call", {"name": name, "arguments": arguments or {}})
        if response is None:
            raise BridgeError(f"Tool {name} returned no response")
        if response.get("error"):
            raise BridgeError(f"Tool {name} RPC error: {json.dumps(response['error'])[:300]}")
        return response.get("result", {})


class StdioServer:
    """Newline-delimited JSON-RPC front end forwarding to one Backend."""

    def __init__(self, backend):
        self.backend = backend
        self.stdin = sys.stdin.buffer
        self.stdout = sys.stdout.buffer
        self.journal = collections.deque(maxlen=64)

    def reply(self, envelope):
        self.stdout.write((json.dumps(envelope) + "\n").encode())
        self.stdout.flush()

    def bridge_instructions(self):
        idle = self.backend.__dict__.get("idle_timeout", DEFAULT_IDLE_TIMEOUT)
        idle_note = (f"Debugger GUI starts visibly on the first tool call and stops after {idle}s idle. "
                     if idle else "Debugger GUI starts visibly on the first tool call and stays until the session ends. ")
        return (f"{BRIDGE_NAME} stdio bridge {BRIDGE_VERSION}. One debugger per session (staged copy, fresh profile); "
                "use BridgeListInstances to see every active x64dbg window/endpoint (including elevated admin instances) and "
                "BridgeAttachInstance to target an existing one. "
                + idle_note +
                "All backend tools plus bridge tools are callable: BridgeInfo, BridgeListInstances, BridgeAttachInstance, "
                "BridgeDetachInstance, BridgeElevate, BridgeListWindows, BridgeListActions, BridgeInvokeAction, "
                "BridgeSetActionChecked, BridgeListWidgets, BridgeInvokeWidget, BridgeSetWidgetValue, BridgeReadWidgetItems, "
                "BridgeActivateWindow, BridgeCloseWindow, BridgeListPlugins. "
                "Elevation: BridgeElevate (or LoadBinary on a requireAdministrator target) shows one UAC prompt; the stdio MCP "
                "session stays alive across the elevated relaunch. "
                "GUI/plugins: use BridgeListActions/BridgeInvokeAction to open menus and plugin dialogs (e.g. ScyllaHide), then "
                "BridgeListWidgets/BridgeInvokeWidget/BridgeSetWidgetValue to operate their controls. "
                "Backend results end with a [state] trailer and GetEventLog carries the bridge journal; loader stops are off; "
                "bare `.RVA` addresses resolve against the current module.")

    def bridge_info_text(self):
        windows = sys.getwindowsversion()
        backend = self.backend
        running = backend.is_running() if hasattr(backend, "is_running") else False
        proc = backend.__dict__.get("proc")
        pid = getattr(backend, "pid", None) or (proc.pid if running and proc is not None else None)
        creation = getattr(backend, "creation_time", None)
        backend_tool_count = None
        try:
            cached = backend.cached_or_static_catalog()
            if isinstance(cached, dict) and isinstance(cached.get("tools"), list):
                backend_tool_count = len(cached["tools"])
        except (AttributeError, BridgeError):
            backend_tool_count = None
        info = {
            "bridge": {"name": BRIDGE_NAME, "version": BRIDGE_VERSION},
            "backend": backend.server_info or {"status": "not-started"},
            "lifecycle": {"mode": "lazy", "running": running,
                          "adopted": bool(getattr(backend, "adopted", False)),
                          "elevated": bool(getattr(backend, "elevated", False)),
                          "idleTimeout": backend.__dict__.get("idle_timeout", DEFAULT_IDLE_TIMEOUT)},
            "debugger": {"pid": pid if running else None,
                         "creationTime": creation if running else None,
                         "architecture": backend.architecture,
                         "elevated": bool(getattr(backend, "elevated", False)) if running else False,
                         "adopted": bool(getattr(backend, "adopted", False))},
            "agentServer": {"available": bool(getattr(backend, "agent_port", None) and getattr(backend, "agent_token", None)),
                            "port": getattr(backend, "agent_port", None),
                            "version": getattr(backend, "agent_version", None)},
            "deployment": {"fingerprint": getattr(backend, "deployment_fingerprint", lambda: None)()},
            "profile": {"hideDebugger": backend.hide_debugger, "loaderBreaks": backend.loader_breaks},
            "tools": {"backend": backend_tool_count, "bridge": len(BRIDGE_TOOLS)},
            "host": {"windows": f"{windows.major}.{windows.minor}.{windows.build}", "isolatedStage": True},
            "notes": ["Bare `.RVA` addresses are resolved against the current module before forwarding.",
                      "BridgeListInstances lists every active x64dbg window including elevated and user-started instances.",
                      "BridgeElevate requests a single UAC prompt while preserving this stdio MCP session.",
                      "GUI/plugin tools operate the live Qt action/widget tree, including plugin dialogs such as ScyllaHide.",
                      "Third-party DLLs injected into targets (shell extensions, mods, AV) show up in ListModules.",
                      "The debugger GUI only runs while tools are in use; an idle stop discards debug state."],
        }
        return json.dumps(info, indent=2)

    @staticmethod
    def tool_text_result(data):
        if isinstance(data, str):
            text = data
        else:
            text = json.dumps(data, indent=2, ensure_ascii=False)
        return {"content": [{"type": "text", "text": text}]}

    def _agent_call(self, method, arguments):
        with self.backend._guard:
            if not self.backend.is_running():
                self.backend.ensure_started()
            result = self.backend.agent_call(method, arguments or {})
            self.backend.note_activity()
        return result

    def _maybe_elevate_for_call(self, name, arguments):
        if name != "LoadBinary" or not isinstance(arguments, dict):
            return
        target = arguments.get("filePath")
        if not isinstance(target, str) or not agent_support.pe_requires_elevation(target):
            return
        if getattr(self.backend, "elevated", False):
            return
        if getattr(self.backend, "adopted", False):
            raise BridgeError(
                "This target requires administrator privileges, but the session is attached to an unelevated external instance. "
                "Detach with BridgeDetachInstance or attach an elevated instance from BridgeListInstances.")
        if self.backend.is_running():
            log("target requires elevation; relaunching debugger through UAC")
            self.backend.relaunch_elevated()
        else:
            log("target requires elevation; starting elevated debugger through UAC")
            self.backend.elevate = True

    @staticmethod
    def _response_requests_elevation(response):
        if not isinstance(response, dict):
            return False
        result = response.get("result") or {}
        texts = [item.get("text", "") for item in result.get("content", []) if isinstance(item, dict)]
        text = "\n".join(texts).lower()
        return "winerror@740" in text or "requires elevation" in text or "error_elevation_required" in text

    def handle_bridge_tool(self, name, arguments):
        arguments = arguments if isinstance(arguments, dict) else {}
        if name == "BridgeListInstances":
            instances = agent_support.discover_instances(self.backend.architecture)
            current = self.backend.current_identity() if self.backend.is_running() else None
            public = [agent_support.sanitize_instance(item, current) for item in instances]
            payload = {
                "bridge": {"name": BRIDGE_NAME, "version": BRIDGE_VERSION, "bridgePid": os.getpid(),
                           "architecture": self.backend.architecture,
                           "currentIdentity": f"{current[0]}:{current[1]}" if current else None},
                "instances": public,
            }
            return self.tool_text_result(payload)
        if name == "BridgeAttachInstance":
            selector = {key: arguments[key] for key in ("instanceId", "pid", "port", "hwnd")
                        if arguments.get(key) not in (None, "")}
            if not selector:
                raise BridgeError("Provide at least one of instanceId, pid, port or hwnd")
            instances = agent_support.discover_instances(self.backend.architecture)
            try:
                target = agent_support.match_instance(instances, selector)
            except agent_support.DiscoveryError as error:
                raise BridgeError(str(error))
            if not target.get("attachable"):
                raise BridgeError("The selected instance has no reachable authenticated MCP endpoint")
            with self.backend._guard:
                status = self.backend.attach_entry(target)
            payload = {"attached": status, "instance": agent_support.sanitize_instance(target, self.backend.current_identity())}
            return self.tool_text_result(payload)
        if name == "BridgeDetachInstance":
            with self.backend._guard:
                detached = self.backend.detach_adopted()
            return self.tool_text_result({"detached": detached, "status": self.backend.status_info()})
        if name == "BridgeElevate":
            if getattr(self.backend, "adopted", False):
                raise BridgeError(
                    "Cannot elevate an attached external instance. Detach with BridgeDetachInstance, then call BridgeElevate.")
            with self.backend._guard:
                if not self.backend.is_running():
                    self.backend.elevate = True
                    self.backend.ensure_started()
                else:
                    self.backend.relaunch_elevated()
                status = self.backend.status_info()
            return self.tool_text_result({"elevated": True, "status": status})
        if name == "BridgeListWindows":
            params = {key: arguments[key] for key in ("includeHidden", "query") if key in arguments}
            return self.tool_text_result(self._agent_call("windows.list", params))
        if name == "BridgeListActions":
            params = {key: arguments[key] for key in (
                "query", "menu", "menuPath", "enabled", "visible", "checkedOnly", "includeMenus", "limit", "offset"
            ) if key in arguments}
            return self.tool_text_result(self._agent_call("actions.list", params))
        if name == "BridgeInvokeAction":
            params = {key: arguments[key] for key in (
                "actionId", "text", "menuPath", "objectName", "checked"
            ) if key in arguments}
            return self.tool_text_result(self._agent_call("actions.invoke", params))
        if name == "BridgeSetActionChecked":
            params = {key: arguments[key] for key in (
                "actionId", "text", "menuPath", "objectName", "checked"
            ) if key in arguments}
            return self.tool_text_result(self._agent_call("actions.setChecked", params))
        if name == "BridgeListWidgets":
            params = {key: arguments[key] for key in (
                "windowId", "includeHidden", "query", "type", "class", "objectName", "limit", "offset"
            ) if key in arguments}
            return self.tool_text_result(self._agent_call("widgets.list", params))
        if name == "BridgeInvokeWidget":
            params = {key: arguments[key] for key in (
                "widgetId", "windowId", "objectName", "text", "type", "class", "index"
            ) if key in arguments}
            return self.tool_text_result(self._agent_call("widgets.invoke", params))
        if name == "BridgeSetWidgetValue":
            params = {key: arguments[key] for key in (
                "widgetId", "windowId", "objectName", "text", "type", "class", "index",
                "value", "checked", "row", "column", "itemText"
            ) if key in arguments}
            return self.tool_text_result(self._agent_call("widgets.setValue", params))
        if name == "BridgeReadWidgetItems":
            params = {key: arguments[key] for key in (
                "widgetId", "windowId", "objectName", "text", "type", "class", "offset", "limit"
            ) if key in arguments}
            return self.tool_text_result(self._agent_call("widgets.listItems", params))
        if name == "BridgeActivateWindow":
            params = {key: arguments[key] for key in ("windowId", "title", "objectName") if key in arguments}
            return self.tool_text_result(self._agent_call("windows.activate", params))
        if name == "BridgeCloseWindow":
            params = {key: arguments[key] for key in ("windowId", "title", "objectName") if key in arguments}
            return self.tool_text_result(self._agent_call("windows.close", params))
        if name == "BridgeListPlugins":
            try:
                return self.tool_text_result(self._agent_call("plugins.list", {}))
            except BridgeError as error:
                if "agent endpoint" not in str(error).lower():
                    raise
                deployment = self.backend.deployment
                plugin_dir = Path(deployment) / "plugins"
                files = []
                if plugin_dir.is_dir():
                    for entry in sorted(plugin_dir.iterdir()):
                        if entry.is_file():
                            files.append({"name": entry.name, "path": str(entry), "size": entry.stat().st_size,
                                          "suffix": entry.suffix.lower()})
                return self.tool_text_result({
                    "agentEndpoint": False,
                    "pluginDirectory": str(plugin_dir),
                    "files": files,
                    "menuActions": [],
                    "note": "Plugin menu actions require a debugger built with the updated GUI agent endpoint.",
                })
        raise BridgeError(f"Unknown bridge tool: {name}")

    def normalize_arguments(self, arguments):
        """Rewrite a bare `.RVA` address against the current module base."""
        if not isinstance(arguments, dict) or not isinstance(arguments.get("address"), str):
            return arguments
        match = BARE_RVA.match(arguments["address"].strip())
        if not match:
            return arguments
        try:
            state = self.backend.call_tool("GetDebugState", {})
            state_text = "\n".join(item.get("text", "") for item in state.get("content", []))
            module = next(line.split(":", 1)[1].strip() for line in state_text.splitlines() if line.startswith("currentModule:"))
            modules = self.backend.call_tool("ListModules", {})
            module_text = "\n".join(item.get("text", "") for item in modules.get("content", []))
            for line in module_text.splitlines():
                fields = [field.strip() for field in line.split("|")]
                if len(fields) < 3:
                    continue
                name = fields[2]
                if name == module or name.lower() == module.lower() + ".dll" or name.split(".")[0].lower() == module.lower():
                    rewritten = {**arguments, "address": f"0x{int(fields[0], 16) + int(match.group(1), 16):x}"}
                    log(f"normalized {arguments['address']} to {rewritten['address']} via {name}")
                    return rewritten
            log(f"current module {module} not in module list; forwarding {arguments['address']} unchanged")
        except BridgeError as error:
            log(f"address normalization failed, forwarding unchanged: {error}")
        return arguments

    def record_journal(self, name, result):
        if not isinstance(result, dict):
            return
        texts = [item.get("text", "") for item in result.get("content", [])]
        events = [line for text in texts for line in text.splitlines() if line.startswith("[event:")]
        states = [line for text in texts for line in text.splitlines() if line.startswith("[state]")]
        if events and states:
            self.journal.append({"tool": name, "events": events[-4:], "state": states[-1]})

    def journal_appendix(self):
        if not self.journal:
            return None
        lines = ["[bridge journal: session events with observed addresses]"]
        for entry in list(self.journal)[-20:]:
            for event in entry["events"]:
                lines.append(f"- {event} @ {entry['state']}")
        return "\n".join(lines)

    def handle(self, message):
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0" or "method" not in message:
            if isinstance(message, dict) and "id" in message:
                return {"jsonrpc": "2.0", "id": message["id"],
                        "error": {"code": -32600, "message": "Invalid JSON-RPC request"}}
            return None
        method = message["method"]
        params = message.get("params", {})
        has_id = "id" in message
        try:
            if method == "initialize":
                requested = params.get("protocolVersion", BACKEND_PROTOCOL)
                version = requested if requested in CLIENT_PROTOCOLS else BACKEND_PROTOCOL
                backend_version = self.backend.server_info.get("version", "unknown") if self.backend.server_info else "not-started"
                result = {"protocolVersion": version, "capabilities": self.backend.capabilities or {"tools": {}},
                          "serverInfo": {"name": BRIDGE_NAME, "version": f"{BRIDGE_VERSION}+backend-{backend_version}"}}
                notes = self.bridge_instructions()
                result["instructions"] = f"{self.backend.instructions}\n{notes}" if self.backend.instructions else notes
                return {"jsonrpc": "2.0", "id": message["id"], "result": result} if has_id else None
            if method == "ping":
                return {"jsonrpc": "2.0", "id": message["id"], "result": {}} if has_id else None
            if method == "tools/list":
                if self.backend.is_running():
                    with self.backend._guard:
                        self.backend.ensure_started()
                        response = self.backend.call_backend(method, params or None)
                    if response is None:
                        raise BridgeError(f"Backend {method} returned no response")
                    if "error" in response and response["error"]:
                        return {"jsonrpc": "2.0", "id": message["id"], "error": response["error"]} if has_id else None
                    merged = dict(response.get("result", {}))
                    self.backend.note_activity()
                    self.backend.save_cached_catalog(merged)
                else:
                    cached = self.backend.cached_or_static_catalog()
                    if cached is None:
                        log("no cached tool catalog, starting debugger for tools/list")
                        with self.backend._guard:
                            self.backend.ensure_started()
                            response = self.backend.call_backend(method, params or None)
                        if response is None:
                            raise BridgeError(f"Backend {method} returned no response")
                        if "error" in response and response["error"]:
                            return {"jsonrpc": "2.0", "id": message["id"], "error": response["error"]} if has_id else None
                        merged = dict(response.get("result", {}))
                        self.backend.note_activity()
                        self.backend.save_cached_catalog(merged)
                    else:
                        merged = dict(cached)
                merged["tools"] = [*merged.get("tools", []), *copy.deepcopy(BRIDGE_TOOLS)]
                return {"jsonrpc": "2.0", "id": message["id"], "result": merged} if has_id else None
            if method == "tools/call":
                name = (params or {}).get("name")
                arguments = (params or {}).get("arguments") if isinstance(params, dict) else {}
                if not isinstance(arguments, dict):
                    arguments = {}
                if name == "BridgeInfo":
                    info = self.tool_text_result(self.bridge_info_text())
                    if self.backend.is_running():
                        self.backend.note_activity()
                    return {"jsonrpc": "2.0", "id": message["id"], "result": info} if has_id else None
                if name in BRIDGE_TOOL_NAMES:
                    result = self.handle_bridge_tool(name, arguments)
                    if self.backend.is_running():
                        self.backend.note_activity()
                    return {"jsonrpc": "2.0", "id": message["id"], "result": result} if has_id else None
                with self.backend._guard:
                    self._maybe_elevate_for_call(name, arguments)
                    self.backend.ensure_started()
                    forwarded = dict(params or {})
                    if isinstance(forwarded.get("arguments"), dict):
                        forwarded["arguments"] = self.normalize_arguments(forwarded["arguments"])
                    response = self.backend.call_backend(method, forwarded or None)
                    self.backend.note_activity()
                    if (not getattr(self.backend, "elevated", False) and not getattr(self.backend, "adopted", False)
                            and name in ("LoadBinary", "AttachProcess") and self._response_requests_elevation(response)):
                        log("backend reported elevation required; reconnecting or relaunching elevated and retrying once")
                        adopted_replacement = False
                        for _ in range(10):
                            if self.backend._try_adopt_replacement():
                                adopted_replacement = True
                                break
                            if self.backend.is_running():
                                break
                            time.sleep(0.2)
                        if not adopted_replacement:
                            self.backend.relaunch_elevated()
                        response = self.backend.call_backend(method, forwarded or None)
                        self.backend.note_activity()
                if response is None:
                    raise BridgeError(f"Backend {method} returned no response")
                if "error" in response and response["error"]:
                    return {"jsonrpc": "2.0", "id": message["id"], "error": response["error"]} if has_id else None
                merged = dict(response.get("result", {}))
                self.record_journal(name, merged)
                if name == "GetEventLog":
                    appendix = self.journal_appendix()
                    if appendix:
                        merged["content"] = [*merged.get("content", []), {"type": "text", "text": appendix}]
                return {"jsonrpc": "2.0", "id": message["id"], "result": merged} if has_id else None
            if method.startswith("notifications/"):
                if self.backend.is_running():
                    try:
                        self.backend.raw({"jsonrpc": "2.0", "method": method, "params": params or {}})
                    except BridgeError as error:
                        log(f"notification forward failed: {error}")
                return None
            if not self.backend.is_running():
                if has_id:
                    return {"jsonrpc": "2.0", "id": message["id"],
                            "error": {"code": -32601, "message": f"Method not found: {method}"}}
                return None
            with self.backend._guard:
                self.backend.ensure_started()
                response = self.backend.call_backend(method, params or None)
                self.backend.note_activity()
            if response is None or not has_id:
                return None
            if "error" in response and response["error"]:
                return {"jsonrpc": "2.0", "id": message["id"], "error": response["error"]}
            return {"jsonrpc": "2.0", "id": message["id"], "result": response.get("result", {})}
        except BridgeError as error:
            log(f"request {method} failed: {error}")
            if has_id:
                return {"jsonrpc": "2.0", "id": message["id"],
                        "error": {"code": -32603, "message": str(error)[:500]}}
            return None

    def watch_idle(self, stop_event):
        while not stop_event.wait(WATCHDOG_INTERVAL):
            try:
                self.backend.check_idle()
            except Exception as error:
                log(f"idle watchdog failed: {type(error).__name__}: {error}")

    def serve(self):
        stop_watch = threading.Event()
        watcher = None
        if self.backend.__dict__.get("idle_timeout"):
            watcher = threading.Thread(target=self.watch_idle, args=(stop_watch,), daemon=True)
            watcher.start()
        try:
            while True:
                line = self.stdin.readline()
                if not line:
                    log("stdin EOF, shutting down")
                    return
                line = line.strip()
                if not line:
                    continue
                try:
                    message = json.loads(line.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    self.reply({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}})
                    continue
                try:
                    response = self.handle(message)
                except Exception as error:  # never let one request kill the session
                    log(f"handler crashed: {type(error).__name__}: {error}")
                    response = {"jsonrpc": "2.0", "id": message.get("id"),
                                "error": {"code": -32603, "message": "Internal bridge error"}} if "id" in message else None
                if response is not None:
                    self.reply(response)
        finally:
            stop_watch.set()
            if watcher is not None:
                watcher.join(timeout=5)


def run_self_test():
    """Translate stdio<->HTTP against a fake in-process backend (no debugger)."""
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    calls = []

    class FakeBackend(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", 0))
            payload = json.loads(self.rfile.read(length).decode())
            calls.append(payload)
            if payload.get("method") == "initialize":
                result = {"protocolVersion": BACKEND_PROTOCOL, "capabilities": {"tools": {}},
                          "serverInfo": {"name": "fake-mcp", "version": "9.9"}}
            elif payload.get("method") == "tools/list":
                result = {"tools": [{"name": "Echo", "description": "echo",
                                     "inputSchema": {"type": "object", "properties": {"message": {"type": "string"}}}}]}
            elif payload.get("method") == "tools/call":
                args = (payload.get("params") or {}).get("arguments", {})
                name = (payload.get("params") or {}).get("name", "")
                if name == "GetDebugState":
                    result = {"content": [{"type": "text", "text": "currentModule: fake-mod\ncurrentAddress: 0x1010"}]}
                elif name == "ListModules":
                    result = {"content": [{"type": "text", "text": "0x1000 | 0x100 | fake-mod.dll"}]}
                elif name == "Disassemble":
                    result = {"content": [{"type": "text", "text": "disasm at " + str(args.get("address", ""))},
                                          {"type": "text", "text": "[event:info] Debugger paused.\n[state] PAUSED at 0x1010 (fake-mod)"}]}
                elif name == "GetEventLog":
                    result = {"content": [{"type": "text", "text": "[x64dbg-MCP Server] Breakpoint hit."}]}
                else:
                    result = {"content": [{"type": "text", "text": "fake:" + args.get("message", "")}]}
            elif payload.get("method") == "ping":
                result = {}
            else:
                body = json.dumps({"jsonrpc": "2.0", "id": payload.get("id"),
                                   "error": {"code": -32601, "message": "Method not found"}}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if "id" not in payload:
                self.send_response(202)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            body = json.dumps({"jsonrpc": "2.0", "id": payload["id"], "result": result}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = HTTPServer((HOST, 0), FakeBackend)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    class _RunningProc:
        def __init__(self, pid):
            self.pid = pid

        def poll(self):
            return None

    def _lazy_backend(cache_file):
        lazy = Backend.__new__(Backend)
        lazy.port = server.server_port
        lazy.auth = "self-test-token"
        lazy.session = None
        lazy.rid = 1
        lazy.request_timeout = 10
        lazy.server_info = None
        lazy.capabilities = None
        lazy.instructions = None
        lazy.proc = None
        lazy.started = False
        lazy.architecture = "x64"
        lazy.deployment = ROOT / "WinTools" / "x64"
        lazy.hide_debugger = True
        lazy.loader_breaks = "off"
        lazy.idle_timeout = 120
        lazy.catalog_cache = Path(cache_file)
        lazy.last_activity = time.monotonic()
        lazy.adopted = False
        lazy.elevated = False
        lazy.elevate = False
        lazy.pid = None
        lazy.creation_time = None
        lazy.agent_port = None
        lazy.agent_token = None
        lazy.agent_version = None
        lazy._deployment_fingerprint_cache = None
        lazy._guard = threading.RLock()
        return lazy

    def _lazy_frontend(lazy):
        frontend = StdioServer.__new__(StdioServer)
        frontend.backend = lazy
        frontend.journal = collections.deque(maxlen=64)
        return frontend

    try:
        cache_dir = tempfile.mkdtemp(prefix="bridge-catalog-")
        backend = Backend.__new__(Backend)
        backend.port = server.server_port
        backend.auth = "self-test-token"
        backend.session = None
        backend.rid = 1
        backend.request_timeout = 10
        backend.server_info = {"name": "fake-mcp", "version": "9.9"}
        backend.capabilities = {"tools": {}}
        backend.instructions = None
        backend.proc = _RunningProc(424242)
        backend.started = True
        backend.architecture = "x64"
        backend.deployment = ROOT / "WinTools" / "x64"
        backend.hide_debugger = True
        backend.loader_breaks = "off"
        backend.idle_timeout = 0
        backend.catalog_cache = Path(cache_dir) / "running-catalog.json"
        backend.last_activity = time.monotonic()
        backend.adopted = False
        backend.elevated = False
        backend.elevate = False
        backend.pid = 424242
        backend.creation_time = "1"
        backend.agent_port = None
        backend.agent_token = None
        backend.agent_version = None
        backend._deployment_fingerprint_cache = None
        backend._guard = threading.RLock()
        frontend = StdioServer.__new__(StdioServer)
        frontend.backend = backend
        frontend.journal = collections.deque(maxlen=64)

        initialize = frontend.handle({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                                      "params": {"protocolVersion": "2025-03-26", "capabilities": {},
                                                 "clientInfo": {"name": "self-test", "version": "0"}}})
        assert initialize["result"]["protocolVersion"] == "2025-03-26", initialize
        assert initialize["result"]["serverInfo"]["name"] == BRIDGE_NAME, initialize
        assert BRIDGE_NAME in initialize["result"]["instructions"], initialize
        bridge_tool_names = [tool["name"] for tool in BRIDGE_TOOLS]
        assert bridge_tool_names[-1] == "BridgeInfo", bridge_tool_names
        listed = frontend.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        assert [tool["name"] for tool in listed["result"]["tools"]] == ["Echo", *bridge_tool_names], listed
        # Discovery helpers must never leak tokens and must recognize elevation manifests.
        leaked = agent_support.sanitize_instance({
            "id": "1:2", "pid": 1, "token": "secret-token", "_legacyToken": "secret-token",
            "mcp": {"port": 9094, "tokenAvailable": True}, "agent": {"port": 1234, "token": "secret-token"},
        })
        assert "secret-token" not in json.dumps(leaked), leaked
        assert "_legacyToken" not in leaked and "token" not in leaked["mcp"], leaked
        manifest_probe = Path(cache_dir) / "elevation-probe.exe"
        manifest_probe.write_bytes(b"MZ" + b"\x00" * 62 + b"<requestedExecutionLevel level='requireAdministrator'/>")
        try:
            assert agent_support.pe_requires_elevation(manifest_probe) is True
            manifest_probe.write_bytes(b"MZ" + b"<requestedExecutionLevel level='asInvoker'/>")
            assert agent_support.pe_requires_elevation(manifest_probe) is False
        finally:
            manifest_probe.unlink(missing_ok=True)
        original_instance_dir = agent_support.INSTANCE_DIR
        try:
            agent_support.INSTANCE_DIR = Path(cache_dir) / "instances"
            registry_path = agent_support.write_bridge_registry({
                "pid": 99, "creationTime": "123", "legacyPort": 5555, "legacyToken": "hidden-token",
            })
            entries = agent_support.find_bridge_registries(99, "123")
            assert len(entries) == 1 and entries[0]["legacyToken"] == "hidden-token", entries
            agent_support.remove_registry_file(registry_path)
            assert not registry_path.exists()
        finally:
            agent_support.INSTANCE_DIR = original_instance_dir
        info = frontend.handle({"jsonrpc": "2.0", "id": 20, "method": "tools/call",
                                "params": {"name": "BridgeInfo", "arguments": {}}})
        assert f'"version": "{BRIDGE_VERSION}"' in info["result"]["content"][0]["text"], info
        assert '"loaderBreaks": "off"' in info["result"]["content"][0]["text"], info
        assert not any(call.get("method") == "tools/call" and (call.get("params") or {}).get("name") == "BridgeInfo" for call in calls)
        disasm = frontend.handle({"jsonrpc": "2.0", "id": 21, "method": "tools/call",
                                  "params": {"name": "Disassemble", "arguments": {"address": ".10", "count": 2}}})
        forwarded = [call for call in calls if (call.get("params") or {}).get("name") == "Disassemble"]
        assert forwarded and forwarded[-1]["params"]["arguments"]["address"] == "0x1010", forwarded
        assert "0x1010" in disasm["result"]["content"][0]["text"], disasm
        absolute = frontend.handle({"jsonrpc": "2.0", "id": 22, "method": "tools/call",
                                    "params": {"name": "Disassemble", "arguments": {"address": "0x2000"}}})
        forwarded = [call for call in calls if (call.get("params") or {}).get("name") == "Disassemble"]
        assert forwarded[-1]["params"]["arguments"]["address"] == "0x2000", forwarded
        assert "result" in absolute, absolute
        events = frontend.handle({"jsonrpc": "2.0", "id": 23, "method": "tools/call",
                                  "params": {"name": "GetEventLog", "arguments": {}}})
        appendix = events["result"]["content"][-1]["text"]
        assert "bridge journal" in appendix and "0x1010" in appendix, appendix
        profile_dir = tempfile.mkdtemp(prefix="bridge-profile-")
        write_profile_ini(profile_dir, True, "off")
        ini = Path(profile_dir, "wininspect.ini").read_text(encoding="utf-8")
        assert "TlsCallbacks=0" in ini and "EntryBreakpoint=1" in ini and "HideDebugger=1" in ini, ini
        write_profile_ini(profile_dir, False, "stock")
        ini = Path(profile_dir, "wininspect.ini").read_text(encoding="utf-8")
        assert "TlsCallbacks=1" in ini and "HideDebugger=0" in ini, ini
        shutil.rmtree(profile_dir, ignore_errors=True)
        staging_root = tempfile.mkdtemp(prefix="bridge-staging-")
        try:
            fake_deployment = Path(staging_root) / "deployment"
            (fake_deployment / "plugins").mkdir(parents=True)
            (fake_deployment / "plugins" / "x64dbg-MCP-Server.dp64").write_bytes(b"plugin")
            run_root = Path(staging_root) / "run"
            stage_deployment(fake_deployment, run_root, "x64")
            staged = run_root / "deploy"
            assert (staged / "plugins" / "x64dbg-MCP-Server.dp64").is_file(), staged
            stale = staged / "stale.dll"
            stale.write_bytes(b"stale")
            stage_deployment(fake_deployment, run_root, "x64")
            assert (staged / "plugins" / "x64dbg-MCP-Server.dp64").is_file(), staged
            assert not stale.exists(), "re-staging kept a stale stage file"
        finally:
            shutil.rmtree(staging_root, ignore_errors=True)
        called = frontend.handle({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                                  "params": {"name": "Echo", "arguments": {"message": "hi"}}})
        assert called["result"]["content"][0]["text"] == "fake:hi", called
        pinged = frontend.handle({"jsonrpc": "2.0", "id": 4, "method": "ping"})
        assert pinged["result"] == {}, pinged
        unknown = frontend.handle({"jsonrpc": "2.0", "id": 5, "method": "resources/list"})
        assert unknown["error"]["code"] == -32601, unknown
        assert frontend.handle({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None
        invalid = frontend.handle({"nope": True})
        assert invalid is None
        malformed = frontend.handle({"jsonrpc": "2.0", "id": 6, "method": "tools/call"})
        assert "error" in malformed or "result" in malformed, malformed
        assert any(call.get("method") == "tools/call" for call in calls), calls
        calls_before_lazy = len(calls)
        stopped = _lazy_backend(str(Path(cache_dir) / "stopped-catalog.json"))
        stopped_frontend = _lazy_frontend(stopped)

        def _must_not_start():
            raise AssertionError("lazy path launched the debugger")

        stopped.ensure_started = _must_not_start
        lazy_init = stopped_frontend.handle({"jsonrpc": "2.0", "id": 100, "method": "initialize", "params": {}})
        assert lazy_init["result"]["serverInfo"]["name"] == BRIDGE_NAME, lazy_init
        assert "not-started" in lazy_init["result"]["serverInfo"]["version"], lazy_init
        lazy_info = stopped_frontend.handle({"jsonrpc": "2.0", "id": 101, "method": "tools/call",
                                             "params": {"name": "BridgeInfo", "arguments": {}}})
        lazy_text = lazy_info["result"]["content"][0]["text"]
        assert '"running": false' in lazy_text and '"status": "not-started"' in lazy_text, lazy_text
        stopped.save_cached_catalog({"tools": [{"name": "Echo", "description": "echo",
                                                "inputSchema": {"type": "object", "properties": {}}}]})
        lazy_list = stopped_frontend.handle({"jsonrpc": "2.0", "id": 102, "method": "tools/list", "params": {}})
        assert [tool["name"] for tool in lazy_list["result"]["tools"]] == ["Echo", *bridge_tool_names], lazy_list
        static = static_catalog("x64")
        assert static and len(static["tools"]) == 80 and any(item["name"] == "Echo" for item in static["tools"])
        old_schema_cache = Path(cache_dir) / "old-schema-catalog.json"
        old_schema_cache.write_text(json.dumps({"pluginId": "old", "result": {"tools": [{"name": "Echo"}]}}), encoding="utf-8")
        old_frontend_backend = _lazy_backend(str(old_schema_cache))
        old_frontend_backend.ensure_started = _must_not_start
        old_frontend = _lazy_frontend(old_frontend_backend)
        old_list = old_frontend.handle({"jsonrpc": "2.0", "id": 109, "method": "tools/list", "params": {}})
        assert len(old_list["result"]["tools"]) == 80 + len(bridge_tool_names), "static catalog fallback failed"
        lazy_unknown = stopped_frontend.handle({"jsonrpc": "2.0", "id": 103, "method": "resources/list"})
        assert lazy_unknown["error"]["code"] == -32601, lazy_unknown
        assert stopped_frontend.handle({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None
        assert len(calls) == calls_before_lazy, "lazy metadata paths reached the backend"
        woken = _lazy_backend(str(Path(cache_dir) / "woken-catalog.json"))
        woken_frontend = _lazy_frontend(woken)
        wake_calls = []

        def _fake_ensure():
            wake_calls.append(True)
            woken.proc = _RunningProc(434343)
            woken.started = True
            woken.server_info = {"name": "fake-mcp", "version": "9.9"}
            woken.capabilities = {"tools": {}}
            woken.note_activity()
            return woken.server_info

        woken.ensure_started = _fake_ensure
        woken_echo = woken_frontend.handle({"jsonrpc": "2.0", "id": 104, "method": "tools/call",
                                            "params": {"name": "Echo", "arguments": {"message": "wake"}}})
        assert wake_calls == [True], "first tool call did not start the debugger"
        assert woken_echo["result"]["content"][0]["text"] == "fake:wake", woken_echo
        idle = _lazy_backend(str(Path(cache_dir) / "idle-catalog.json"))
        idle.proc = _RunningProc(444444)
        idle.started = True
        idle_stops = []
        idle.stop = lambda **kwargs: idle_stops.append(True)
        idle.last_activity = time.monotonic() - 121
        assert idle.check_idle() is True and idle_stops == [True], "stale debugger was not stopped"
        idle.last_activity = time.monotonic()
        assert idle.check_idle() is False, "active debugger was stopped early"
        idle.proc = None
        idle.last_activity = time.monotonic() - 1000
        assert idle.check_idle() is False, "stopped backend reported an idle stop"
        idle.idle_timeout = 0
        idle.proc = _RunningProc(444444)
        assert idle.check_idle() is False, "disabled idle timeout stopped the debugger"
        shutil.rmtree(cache_dir, ignore_errors=True)
    finally:
        server.shutdown()
        thread.join(timeout=5)
    print(json.dumps({"selfTest": "passed", "backendCalls": len(calls)}))
    return 0


def run_smoke_test(architecture, deployment, run_root, hide_debugger, startup_timeout, request_timeout, loader_breaks="off"):
    """Launch a real owned debugger and exercise list + Echo + idle state."""
    backend = Backend(architecture, deployment, run_root, hide_debugger, startup_timeout, request_timeout, loader_breaks)
    summary = {"architecture": architecture, "loaderBreaks": loader_breaks}
    try:
        server = backend.start()
        summary["server"] = server
        summary["pid"] = backend.proc.pid
        ini = (backend.profile / "wininspect.ini").read_text(encoding="utf-8")
        expected_tls = "TlsCallbacks=0" if loader_breaks == "off" else "TlsCallbacks=1"
        if expected_tls not in ini or "EntryBreakpoint=1" not in ini:
            raise BridgeError(f"Smoke profile missed loader-breaks {loader_breaks}")
        summary["profileEvents"] = expected_tls
        catalog = backend.list_tools()
        names = [tool["name"] for tool in catalog.get("tools", [])]
        summary["toolCount"] = len(names)
        for required in ("Echo", "GetDebugState"):
            if required not in names:
                raise BridgeError(f"Smoke catalog is missing {required}")
        frontend = StdioServer(backend)
        merged = frontend.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
        merged_names = [tool["name"] for tool in merged["result"]["tools"]]
        if merged_names[-1] != "BridgeInfo" or len(merged_names) != len(names) + len(BRIDGE_TOOLS):
            raise BridgeError("Smoke tools/list missed the bridge tool merge")
        summary["mergedToolCount"] = len(merged_names)
        info = frontend.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                                "params": {"name": "BridgeInfo", "arguments": {}}})
        info_text = info["result"]["content"][0]["text"]
        if f'"loaderBreaks": "{loader_breaks}"' not in info_text:
            raise BridgeError("Smoke BridgeInfo missed the loader-breaks profile")
        if '"available": true' not in info_text:
            raise BridgeError("Smoke BridgeInfo missed the GUI agent endpoint")
        windows = frontend.handle({"jsonrpc": "2.0", "id": 21, "method": "tools/call",
                                   "params": {"name": "BridgeListWindows", "arguments": {}}})
        if "windows" not in windows["result"]["content"][0]["text"]:
            raise BridgeError("Smoke BridgeListWindows failed")
        summary["guiWindows"] = True
        actions = frontend.handle({"jsonrpc": "2.0", "id": 22, "method": "tools/call",
                                   "params": {"name": "BridgeListActions", "arguments": {"query": "File"}}})
        if "actions" not in actions["result"]["content"][0]["text"]:
            raise BridgeError("Smoke BridgeListActions failed")
        summary["guiActions"] = True
        plugins = frontend.handle({"jsonrpc": "2.0", "id": 23, "method": "tools/call",
                                   "params": {"name": "BridgeListPlugins", "arguments": {}}})
        plugin_text = plugins["result"]["content"][0]["text"]
        if "x64dbg-MCP-Server" not in plugin_text:
            raise BridgeError("Smoke BridgeListPlugins missed the shipped plugin")
        summary["plugins"] = True
        instances = frontend.handle({"jsonrpc": "2.0", "id": 24, "method": "tools/call",
                                     "params": {"name": "BridgeListInstances", "arguments": {}}})
        instance_text = instances["result"]["content"][0]["text"]
        if backend.auth in instance_text or f'"pid": {backend.pid}' not in instance_text:
            raise BridgeError("Smoke BridgeListInstances missed the current instance or leaked a token")
        summary["instances"] = True
        echoed = backend.call_tool("Echo", {"message": "agentic-smoke"})
        text = "\n".join(item.get("text", "") for item in echoed.get("content", []))
        if "agentic-smoke" not in text:
            raise BridgeError(f"Echo did not round-trip: {text[:200]}")
        summary["echo"] = text[:200]
        state = backend.call_tool("GetDebugState", {})
        state_text = "\n".join(item.get("text", "") for item in state.get("content", []))
        if not state_text.strip():
            raise BridgeError("GetDebugState returned empty idle state")
        summary["idleStateLines"] = len(state_text.splitlines())
        backend.stop()
        if backend.proc is not None or backend.is_running():
            raise BridgeError("Stopped debugger is still owned by the backend")
        backend.start()
        if backend.proc is None or not backend.is_running():
            raise BridgeError("Restart on the same run root failed")
        summary["restartPid"] = backend.proc.pid
        roundtrip = backend.call_tool("Echo", {"message": "restart-smoke"})
        text = "\n".join(item.get("text", "") for item in roundtrip.get("content", []))
        if "restart-smoke" not in text:
            raise BridgeError(f"Echo after restart did not round-trip: {text[:200]}")
        summary["status"] = "passed"
    finally:
        backend.stop()
    summary["runRoot"] = str(backend.run_root)
    print(json.dumps(summary, indent=2))
    return 0


EXAMPLE_CONFIGS = {
    "claude-desktop": {"file": "%APPDATA%/Claude/claude_desktop_config.json", "key": "mcpServers"},
    "cursor": {"file": ".cursor/mcp.json  (project) or ~/.cursor/mcp.json (global)", "key": "mcpServers"},
    "claude-code": {"file": ".mcp.json  (project root)", "key": "mcpServers"},
    "vscode": {"file": ".vscode/mcp.json", "key": "servers"},
}


def print_config(client, architecture):
    if client not in EXAMPLE_CONFIGS:
        raise BridgeError(f"Unknown client '{client}'; choose from {sorted(EXAMPLE_CONFIGS)}")
    bridge = str(ROOT / "tools" / "mcp_stdio_bridge.py")
    entry = {"command": sys.executable, "args": [bridge, "--arch", architecture]}
    if client == "vscode":
        entry = {"type": "stdio", **entry}
    spec = EXAMPLE_CONFIGS[client]
    print(f"# {spec['file']}")
    print(json.dumps({spec["key"]: {"x64dbg": entry}}, indent=2))
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description="x64dbg-wbbified stdio MCP bridge for AI agents")
    parser.add_argument("--arch", choices=("x64", "x32"), default="x64")
    parser.add_argument("--deployment", default=None, help="Debugger directory (default: WinTools/<arch>)")
    parser.add_argument("--run-root", default=None, help="Private run directory (default: fresh dir under Agentic)")
    parser.add_argument("--show-debugger", action="store_true",
                        help="Leave PEB hiding off (default hides the debugger from targets)")
    parser.add_argument("--loader-breaks", choices=("off", "stock"), default="off",
                        help="Loader stops: off skips TLS/DLL/thread breaks so one run reaches the entry point; stock keeps x64dbg defaults")
    parser.add_argument("--startup-timeout", type=int, default=45)
    parser.add_argument("--request-timeout", type=int, default=60)
    parser.add_argument("--idle-timeout", type=int, default=DEFAULT_IDLE_TIMEOUT,
                        help="Stop the debugger GUI after this many idle seconds (default 120, 0 disables auto-stop)")
    parser.add_argument("--eager", action="store_true",
                        help="Launch the debugger at bridge startup instead of on the first tool call")
    parser.add_argument("--elevate", "--admin", dest="elevate", action="store_true",
                        help="Start the bridge-owned debugger elevated via a single Windows UAC prompt")
    parser.add_argument("--list-instances", action="store_true",
                        help="List active x64dbg instances/windows (including elevated ones) without starting a debugger")
    parser.add_argument("--self-test", action="store_true", help="Protocol translation check without a debugger")
    parser.add_argument("--smoke-test", action="store_true", help="Real debugger launch, list, Echo, GUI/plugin endpoints")
    parser.add_argument("--print-config", choices=sorted(EXAMPLE_CONFIGS), default=None,
                        help="Print an MCP client config snippet and exit")
    arguments = parser.parse_args(argv)
    if not 1 <= arguments.startup_timeout <= 300 or not 1 <= arguments.request_timeout <= 300:
        parser.error("Timeouts must stay within 1..300 seconds")
    if not 0 <= arguments.idle_timeout <= 3600:
        parser.error("Idle timeout must stay within 0..3600 seconds")
    try:
        if arguments.print_config:
            return print_config(arguments.print_config, arguments.arch)
        if arguments.self_test:
            return run_self_test()
        if arguments.list_instances:
            instances = [agent_support.sanitize_instance(item) for item in agent_support.discover_instances(arguments.arch)]
            print(json.dumps({"bridge": {"version": BRIDGE_VERSION}, "instances": instances}, indent=2))
            return 0
        if arguments.smoke_test:
            return run_smoke_test(arguments.arch, arguments.deployment, arguments.run_root,
                                  not arguments.show_debugger, arguments.startup_timeout, arguments.request_timeout,
                                  arguments.loader_breaks)
        backend = Backend(arguments.arch, arguments.deployment, arguments.run_root,
                          not arguments.show_debugger, arguments.startup_timeout, arguments.request_timeout,
                          arguments.loader_breaks, idle_timeout=arguments.idle_timeout, elevate=arguments.elevate)
        try:
            pruned = agent_support.prune_stale_runs()
            if pruned:
                log(f"pruned {len(pruned)} stale staged debugger run directories")
            if arguments.eager:
                backend.start()
            else:
                log(f"lazy mode: debugger GUI starts on first tool call"
                    + (f", stops after {arguments.idle_timeout}s idle" if arguments.idle_timeout else ", no auto-stop")
                    + (", elevated via UAC" if arguments.elevate else ""))
            StdioServer(backend).serve()
        finally:
            backend.stop(cleanup=True)
        return 0
    except (BridgeError, agent_support.DiscoveryError) as error:
        log(f"fatal: {error}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
