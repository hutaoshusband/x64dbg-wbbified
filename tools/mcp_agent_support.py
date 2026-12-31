"""Discovery, elevation and agent-control helpers for the x64dbg stdio bridge.

Only Python's standard library is used. All helper functions are safe to call
from a medium-integrity agent process: they inspect other x64dbg processes via
Toolhelp/limited process queries, connect to loopback endpoints with per-session
tokens, and request elevation only through the real Windows UAC prompt.
"""

import ctypes
import json
import os
import shutil
import socket
import struct
import tempfile
import time
import urllib.request
from ctypes import wintypes
from pathlib import Path

HOST = "127.0.0.1"
ROOT = Path(__file__).resolve().parent.parent
LOCAL_ROOT = Path(os.environ.get("LOCALAPPDATA", tempfile.gettempdir())) / "x64dbg-wbbified"
INSTANCE_DIR = LOCAL_ROOT / "instances"
AGENT_SERVICE = "wininspect-agent"
BRIDGE_SERVICE = "wininspect-bridge"

X64DBG_EXE_NAMES = {
    "wininspect.exe",
    "wininspect32.exe",
    "x64dbg.exe",
    "x32dbg.exe",
    "x64dbg32.exe",
    "x96dbg.exe",
}

KERNEL = ctypes.WinDLL("kernel32", use_last_error=True)
SHELL32 = ctypes.WinDLL("shell32", use_last_error=True)
IPHLPAPI = ctypes.WinDLL("iphlpapi", use_last_error=True)
ADVAPI32 = ctypes.WinDLL("advapi32", use_last_error=True)

PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
SYNCHRONIZE = 0x00100000
TH32CS_SNAPPROCESS = 0x00000002
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
TOKEN_QUERY = 0x0008
TOKEN_ELEVATION = 20
TCP_TABLE_OWNER_PID_LISTENER = 3
MIB_TCP_STATE_LISTEN = 2
SEE_MASK_NOCLOSEPROCESS = 0x00000040
SEE_MASK_NOASYNC = 0x00000100
SW_SHOWNORMAL = 1
ERROR_CANCELLED = 1223


class DiscoveryError(Exception):
    pass


class ElevationDenied(DiscoveryError):
    pass


class AgentRpcError(DiscoveryError):
    pass


class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.c_size_t),
        ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", ctypes.c_long),
        ("dwFlags", wintypes.DWORD),
        ("szExeFile", wintypes.WCHAR * 260),
    ]


class SHELLEXECUTEINFOW(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD),
        ("fMask", wintypes.ULONG),
        ("hwnd", wintypes.HWND),
        ("lpVerb", wintypes.LPCWSTR),
        ("lpFile", wintypes.LPCWSTR),
        ("lpParameters", wintypes.LPCWSTR),
        ("lpDirectory", wintypes.LPCWSTR),
        ("nShow", ctypes.c_int),
        ("hInstApp", wintypes.HINSTANCE),
        ("lpIDList", ctypes.c_void_p),
        ("lpClass", wintypes.LPCWSTR),
        ("hkeyClass", wintypes.HKEY),
        ("dwHotKey", wintypes.DWORD),
        ("hIconOrMonitor", wintypes.HANDLE),
        ("hProcess", wintypes.HANDLE),
    ]


class TOKEN_ELEVATION_STRUCT(ctypes.Structure):
    _fields_ = [("TokenIsElevated", wintypes.DWORD)]


KERNEL.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
KERNEL.OpenProcess.restype = wintypes.HANDLE
KERNEL.CloseHandle.argtypes = [wintypes.HANDLE]
KERNEL.CloseHandle.restype = wintypes.BOOL
KERNEL.GetProcessTimes.argtypes = [wintypes.HANDLE] + [ctypes.POINTER(wintypes.FILETIME)] * 4
KERNEL.GetProcessTimes.restype = wintypes.BOOL
KERNEL.GetProcessId.argtypes = [wintypes.HANDLE]
KERNEL.GetProcessId.restype = wintypes.DWORD
KERNEL.QueryFullProcessImageNameW.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
KERNEL.QueryFullProcessImageNameW.restype = wintypes.BOOL
KERNEL.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
KERNEL.WaitForSingleObject.restype = wintypes.DWORD
KERNEL.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
KERNEL.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
KERNEL.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
KERNEL.Process32FirstW.restype = wintypes.BOOL
KERNEL.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
KERNEL.Process32NextW.restype = wintypes.BOOL
ADVAPI32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
ADVAPI32.OpenProcessToken.restype = wintypes.BOOL
ADVAPI32.GetTokenInformation.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
ADVAPI32.GetTokenInformation.restype = wintypes.BOOL
ADVAPI32.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
ADVAPI32.ConvertSidToStringSidW.restype = wintypes.BOOL
USER32 = ctypes.WinDLL("user32", use_last_error=True)
USER32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
USER32.GetWindowThreadProcessId.restype = wintypes.DWORD
USER32.EnumWindows.argtypes = [ctypes.c_void_p, wintypes.LPARAM]
USER32.EnumWindows.restype = wintypes.BOOL
USER32.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
USER32.GetWindowTextW.restype = ctypes.c_int
USER32.GetClassNameW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
USER32.GetClassNameW.restype = ctypes.c_int
USER32.IsWindowVisible.argtypes = [wintypes.HWND]
USER32.IsWindowVisible.restype = wintypes.BOOL
SHELL32.ShellExecuteExW.argtypes = [ctypes.POINTER(SHELLEXECUTEINFOW)]
SHELL32.ShellExecuteExW.restype = wintypes.BOOL
ADVAPI32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
    wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p,
]
ADVAPI32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL
ADVAPI32.GetSecurityDescriptorDacl.argtypes = [
    ctypes.c_void_p, ctypes.POINTER(wintypes.BOOL), ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.BOOL),
]
ADVAPI32.GetSecurityDescriptorDacl.restype = wintypes.BOOL
ADVAPI32.SetNamedSecurityInfoW.argtypes = [
    wintypes.LPWSTR, ctypes.c_int, wintypes.DWORD, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
]
ADVAPI32.SetNamedSecurityInfoW.restype = wintypes.DWORD
KERNEL.LocalFree.argtypes = [ctypes.c_void_p]
KERNEL.LocalFree.restype = ctypes.c_void_p
IPHLPAPI.GetExtendedTcpTable.argtypes = [
    ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD), wintypes.BOOL, wintypes.ULONG, ctypes.c_int, wintypes.ULONG,
]
IPHLPAPI.GetExtendedTcpTable.restype = wintypes.DWORD


def file_time_value(value):
    return (value.dwHighDateTime << 32) | value.dwLowDateTime


def process_times(handle):
    times = [wintypes.FILETIME() for _ in range(4)]
    if not KERNEL.GetProcessTimes(handle, *(ctypes.byref(item) for item in times)):
        raise ctypes.WinError(ctypes.get_last_error())
    return str(file_time_value(times[0]))


def image_path(handle):
    buffer = ctypes.create_unicode_buffer(2048)
    length = wintypes.DWORD(len(buffer))
    if not KERNEL.QueryFullProcessImageNameW(handle, 0, buffer, ctypes.byref(length)):
        return None
    return buffer.value


def query_process(pid):
    handle = KERNEL.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, False, int(pid))
    if not handle:
        return None
    try:
        if KERNEL.WaitForSingleObject(handle, 0) == 0:
            return None
        return {"pid": int(pid), "imagePath": image_path(handle), "creationTime": process_times(handle)}
    finally:
        KERNEL.CloseHandle(handle)


def process_alive(pid, creation_time=None):
    info = query_process(pid)
    if not info:
        return False
    if creation_time is not None and str(info["creationTime"]) != str(creation_time):
        return False
    return True


def process_token_elevated(pid):
    handle = KERNEL.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
    if not handle:
        return None
    token = wintypes.HANDLE()
    try:
        if not ADVAPI32.OpenProcessToken(handle, TOKEN_QUERY, ctypes.byref(token)):
            return None
        elevation = TOKEN_ELEVATION_STRUCT()
        length = wintypes.DWORD()
        if not ADVAPI32.GetTokenInformation(token, TOKEN_ELEVATION, ctypes.byref(elevation), ctypes.sizeof(elevation), ctypes.byref(length)):
            return None
        return bool(elevation.TokenIsElevated)
    finally:
        if token.value:
            KERNEL.CloseHandle(token)
        KERNEL.CloseHandle(handle)


def current_process_elevated():
    return process_token_elevated(os.getpid()) is True


def current_user_sid():
    token = wintypes.HANDLE()
    if not ADVAPI32.OpenProcessToken(KERNEL.GetCurrentProcess(), TOKEN_QUERY, ctypes.byref(token)):
        return None
    try:
        length = wintypes.DWORD()
        ADVAPI32.GetTokenInformation(token, 1, None, 0, ctypes.byref(length))
        if length.value <= 0 or length.value > 64 * 1024:
            return None
        buffer = ctypes.create_string_buffer(length.value)
        if not ADVAPI32.GetTokenInformation(token, 1, buffer, length.value, ctypes.byref(length)):
            return None
        # TOKEN_USER starts with SID_AND_ATTRIBUTES { PSID Sid; DWORD Attributes; }
        sid_pointer = ctypes.c_void_p.from_buffer(buffer).value
        if not sid_pointer:
            return None
        text = ctypes.c_void_p()
        if not ADVAPI32.ConvertSidToStringSidW(sid_pointer, ctypes.byref(text)) or not text.value:
            return None
        try:
            return ctypes.wstring_at(text.value)
        finally:
            KERNEL.LocalFree(text)
    finally:
        KERNEL.CloseHandle(token)


def tcp_listeners():
    size = wintypes.DWORD()
    IPHLPAPI.GetExtendedTcpTable(None, ctypes.byref(size), False, socket.AF_INET, TCP_TABLE_OWNER_PID_LISTENER, 0)
    if size.value > 8 * 1024 * 1024:
        raise DiscoveryError("TCP listener inventory exceeded its bound")
    buffer = ctypes.create_string_buffer(size.value)
    result = IPHLPAPI.GetExtendedTcpTable(buffer, ctypes.byref(size), False, socket.AF_INET, TCP_TABLE_OWNER_PID_LISTENER, 0)
    if result:
        raise DiscoveryError(f"GetExtendedTcpTable failed with {result}")
    rows = ctypes.cast(buffer, ctypes.POINTER(wintypes.DWORD))
    entries = []
    for index in range(rows[0]):
        offset = 1 + index * 6
        state = rows[offset]
        if state != MIB_TCP_STATE_LISTEN:
            continue
        local_address = rows[offset + 1]
        local_port = socket.ntohs(rows[offset + 2] & 0xFFFF)
        owner_pid = rows[offset + 5]
        address = socket.inet_ntoa(struct.pack("<I", local_address))
        entries.append({"pid": int(owner_pid), "port": int(local_port), "address": address})
    return entries


def listener_pid(port):
    for entry in tcp_listeners():
        if entry["port"] == int(port):
            return entry["pid"]
    return None


def enumerate_processes():
    snapshot = KERNEL.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snapshot == INVALID_HANDLE_VALUE:
        raise ctypes.WinError(ctypes.get_last_error())
    processes = []
    try:
        entry = PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
        if not KERNEL.Process32FirstW(snapshot, ctypes.byref(entry)):
            return processes
        while True:
            processes.append({"pid": int(entry.th32ProcessID), "name": entry.szExeFile, "parentPid": int(entry.th32ParentProcessID)})
            if not KERNEL.Process32NextW(snapshot, ctypes.byref(entry)):
                break
    finally:
        KERNEL.CloseHandle(snapshot)
    return processes


def list_windows():
    windows = []
    callback_type = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

    def collect(hwnd, _context):
        process_id = wintypes.DWORD()
        USER32.GetWindowThreadProcessId(hwnd, ctypes.byref(process_id))
        title_buffer = ctypes.create_unicode_buffer(1024)
        class_buffer = ctypes.create_unicode_buffer(256)
        USER32.GetWindowTextW(hwnd, title_buffer, len(title_buffer))
        USER32.GetClassNameW(hwnd, class_buffer, len(class_buffer))
        windows.append({
            "hwnd": f"0x{int(hwnd):x}",
            "pid": int(process_id.value),
            "title": title_buffer.value,
            "class": class_buffer.value,
            "visible": bool(USER32.IsWindowVisible(hwnd)),
        })
        return True

    callback = callback_type(collect)
    USER32.EnumWindows(callback, 0)
    return windows


def registry_entries():
    if not INSTANCE_DIR.is_dir():
        return []
    entries = []
    try:
        files = sorted(INSTANCE_DIR.glob("*.json"))[:2000]
    except OSError:
        return []
    for path in files:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if not isinstance(data, dict):
            continue
        data = dict(data)
        data["_path"] = path
        entries.append(data)
    return entries


def find_agent_registry(pid, creation_time):
    for entry in registry_entries():
        if entry.get("service") != AGENT_SERVICE:
            continue
        if int(entry.get("pid", -1)) != int(pid):
            continue
        if str(entry.get("creationTime", "")) != str(creation_time):
            continue
        return entry
    return None


def find_bridge_registries(pid=None, creation_time=None):
    matches = []
    for entry in registry_entries():
        if entry.get("service") != BRIDGE_SERVICE:
            continue
        if pid is not None and int(entry.get("pid", -1)) != int(pid):
            continue
        if creation_time is not None and str(entry.get("creationTime", "")) != str(creation_time):
            continue
        matches.append(entry)
    return matches


def remove_registry_file(path):
    if not path:
        return
    try:
        Path(path).unlink()
    except OSError:
        pass


def harden_path(path, directory=False):
    """Best-effort protected DACL: current user, SYSTEM and Administrators only."""
    sid = current_user_sid() or "OW"
    if directory:
        sddl = f"D:P(A;OICI;FA;;;{sid})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
    else:
        sddl = f"D:P(A;;FA;;;{sid})(A;;FA;;;SY)(A;;FA;;;BA)"
    descriptor = ctypes.c_void_p()
    if not ADVAPI32.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, ctypes.byref(descriptor), None):
        return False
    try:
        present = wintypes.BOOL()
        dacl = ctypes.c_void_p()
        defaulted = wintypes.BOOL()
        if not ADVAPI32.GetSecurityDescriptorDacl(descriptor, ctypes.byref(present), ctypes.byref(dacl), ctypes.byref(defaulted)) or not present.value:
            return False
        buffer = ctypes.create_unicode_buffer(str(path))
        error = ADVAPI32.SetNamedSecurityInfoW(buffer, 1, 0x4 | 0x80000000, None, None, dacl, None)
        return error == 0
    finally:
        KERNEL.LocalFree(descriptor)


def write_bridge_registry(record):
    INSTANCE_DIR.mkdir(parents=True, exist_ok=True)
    harden_path(INSTANCE_DIR, directory=True)
    data = dict(record)
    data["schemaVersion"] = 1
    data["service"] = BRIDGE_SERVICE
    data.setdefault("bridgePid", os.getpid())
    data.setdefault("startedAt", int(time.time()))
    name = f"bridge-{data['bridgePid']}-{data['pid']}-{data['creationTime']}.json"
    path = INSTANCE_DIR / name
    temp = path.with_suffix(".json.tmp")
    temp.write_text(json.dumps(data), encoding="utf-8")
    os.replace(temp, path)
    harden_path(path, directory=False)
    return path


def prune_stale_runs(max_age_seconds=3600, recent_guard_seconds=600):
    """Remove old per-session staging directories and dead instance records."""
    run_root = LOCAL_ROOT / "Agentic"
    removed = []
    now = time.time()
    if run_root.is_dir():
        try:
            entries = list(run_root.iterdir())
        except OSError:
            entries = []
        for entry in entries:
            if not entry.is_dir():
                continue
            try:
                age = now - entry.stat().st_mtime
                if age < recent_guard_seconds:
                    continue
                if age < max_age_seconds and any(entry.iterdir()):
                    continue
                shutil.rmtree(entry)
                removed.append(str(entry))
            except OSError:
                continue
    if INSTANCE_DIR.is_dir():
        try:
            records = list(INSTANCE_DIR.glob("*.json"))
        except OSError:
            records = []
        for path in records:
            try:
                if now - path.stat().st_mtime < recent_guard_seconds:
                    continue
                data = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(data, dict) and process_alive(int(data.get("pid", -1)), data.get("creationTime")):
                    continue
                path.unlink()
                removed.append(str(path))
            except (OSError, ValueError, TypeError):
                continue
    return removed


def read_json_file(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def agent_rpc(port, token, method, params=None, timeout=5.0):
    payload = json.dumps({"method": method, "params": params or {}}).encode("utf-8")
    request = urllib.request.Request(
        f"http://{HOST}:{port}/rpc",
        data=payload,
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "Authorization": "Bearer " + token,
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read().decode("utf-8")
    except Exception as error:
        raise AgentRpcError(f"Agent endpoint {HOST}:{port} failed: {type(error).__name__}: {error}")
    try:
        envelope = json.loads(body)
    except ValueError as error:
        raise AgentRpcError(f"Agent endpoint returned invalid JSON: {error}")
    if not isinstance(envelope, dict) or not envelope.get("ok"):
        raise AgentRpcError(str(envelope.get("error") if isinstance(envelope, dict) else envelope))
    return envelope.get("result")


def probe_legacy(port, token, timeout=2.0):
    payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "x64dbg-instance-discovery", "version": "1"},
        },
    }
    request = urllib.request.Request(
        f"http://{HOST}:{port}/",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "Authorization": "Bearer " + token,
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read().decode("utf-8")
            content_type = response.headers.get("Content-Type", "")
    except Exception:
        return None
    try:
        if content_type.startswith("text/event-stream"):
            frames = [line[5:].strip() for line in body.splitlines() if line.startswith("data:")]
            result = json.loads("\n".join(frames)) if frames else {}
        else:
            result = json.loads(body) if body.strip() else {}
    except ValueError:
        return None
    server_info = (result or {}).get("result", {}).get("serverInfo")
    if isinstance(server_info, dict) and server_info.get("name"):
        return server_info
    return None


def pe_requires_elevation(path):
    try:
        target = Path(path)
        if not target.is_file():
            return False
        size = target.stat().st_size
        if size <= 0 or size > 256 * 1024 * 1024:
            return False
        with target.open("rb") as handle:
            data = handle.read(min(size, 16 * 1024 * 1024))
    except OSError:
        return False
    if not data.startswith(b"MZ"):
        return False
    for marker in ("requireAdministrator", "highestAvailable"):
        if marker.encode("ascii") in data or marker.encode("utf-16-le") in data:
            return True
    return False


def pe_architecture(path):
    try:
        with Path(path).open("rb") as handle:
            header = handle.read(4096)
    except OSError:
        return None
    if len(header) < 0x40 or not header.startswith(b"MZ"):
        return None
    offset = int.from_bytes(header[0x3C:0x40], "little")
    if offset + 6 > len(header) or header[offset:offset + 4] != b"PE\0\0":
        return None
    machine = int.from_bytes(header[offset + 4:offset + 6], "little")
    if machine == 0x8664:
        return "x64"
    if machine in (0x14C, 0x1C0):
        return "x32"
    return None


def shell_execute_runas(executable, arguments, working_directory):
    info = SHELLEXECUTEINFOW()
    info.cbSize = ctypes.sizeof(SHELLEXECUTEINFOW)
    info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC
    info.lpVerb = "runas"
    info.lpFile = str(executable)
    info.lpParameters = str(arguments)
    info.lpDirectory = str(working_directory)
    info.nShow = SW_SHOWNORMAL
    if not SHELL32.ShellExecuteExW(ctypes.byref(info)):
        error = ctypes.get_last_error()
        if error == ERROR_CANCELLED:
            raise ElevationDenied("Elevation was cancelled or denied in the UAC prompt")
        raise DiscoveryError(f"ShellExecuteEx(runas) failed with Windows error {error}")
    handle = info.hProcess
    if not handle:
        raise DiscoveryError("Elevated process did not return a process handle")
    try:
        pid = int(KERNEL.GetProcessId(handle))
        try:
            creation_time = process_times(handle)
        except OSError:
            record = query_process(pid)
            if not record:
                raise DiscoveryError("Elevated process identity could not be queried")
            creation_time = record["creationTime"]
        return {"pid": pid, "creationTime": creation_time}
    finally:
        KERNEL.CloseHandle(handle)


def current_user_config_candidates(architecture):
    candidates = []
    for arch in (architecture, "x64", "x32"):
        candidates.append(ROOT / "WinTools" / arch / "mcp_config.json")
        candidates.append(ROOT / "x64dbg" / "bin" / arch / "mcp_config.json")
    return candidates


def parse_config(path):
    data = read_json_file(path)
    if not isinstance(data, dict):
        return None
    port = data.get("Port")
    token = data.get("AuthToken")
    if not isinstance(port, int) or not isinstance(token, str) or not token:
        return None
    address = str(data.get("IpAddress", HOST))
    if address not in ("127.0.0.1", "localhost", "::1"):
        return None
    return {"port": port, "token": token, "path": str(path)}


def discover_instances(architecture="x64"):
    """Return all live wininspect/x64dbg instances, including elevated windows.

    Entries retain private connection tokens in keys beginning with ``_`` for
    internal use; callers must use :func:`sanitize_instance` before exposing
    results to an agent.
    """
    windows_by_pid = {}
    for window in list_windows():
        windows_by_pid.setdefault(window["pid"], []).append(window)

    listeners_by_pid = {}
    for listener in tcp_listeners():
        listeners_by_pid.setdefault(listener["pid"], set()).add(listener["port"])

    candidates = []
    for process in enumerate_processes():
        pid = process["pid"]
        if pid in (0, 4):
            continue
        name = process["name"].lower()
        quick = name in X64DBG_EXE_NAMES
        info = query_process(pid)
        if not info:
            continue
        exe_name = Path(info["imagePath"] or "").name.lower()
        if not quick and exe_name not in X64DBG_EXE_NAMES:
            continue
        windows = windows_by_pid.get(pid, [])
        visible_windows = [item for item in windows if item["visible"]]
        if not quick and not windows:
            continue
        candidates.append((info, windows, visible_windows))

    registry = registry_entries()
    agent_by_identity = {}
    bridge_by_identity = {}
    for entry in registry:
        identity = (int(entry.get("pid", -1)), str(entry.get("creationTime", "")))
        if entry.get("service") == AGENT_SERVICE:
            agent_by_identity[identity] = entry
        elif entry.get("service") == BRIDGE_SERVICE:
            bridge_by_identity.setdefault(identity, []).append(entry)

    known_configs = []
    for config_path in current_user_config_candidates(architecture):
        parsed = parse_config(config_path)
        if parsed:
            known_configs.append(parsed)

    instances = []
    for info, windows, visible_windows in candidates:
        pid = info["pid"]
        creation_time = str(info["creationTime"])
        exe_path = info.get("imagePath") or ""
        title = next((item["title"] for item in visible_windows if item["title"]), "")
        elevated = process_token_elevated(pid)
        if elevated is None:
            elevated = "[Elevated]" in title or "[Elevated]" in " ".join(item["title"] for item in windows)

        identity = (pid, creation_time)
        agent_entry = agent_by_identity.get(identity)
        bridge_entries = bridge_by_identity.get(identity, [])
        if agent_entry and elevated is False and agent_entry.get("elevated") is True:
            elevated = True

        # Gather candidate config/token pairs for this process.
        token_by_port = {}
        all_tokens = []
        def add_config(config):
            if not config:
                return
            token_by_port.setdefault(int(config["port"]), []).append(config["token"])
            if config["token"] not in all_tokens:
                all_tokens.append(config["token"])

        if exe_path:
            add_config(parse_config(Path(exe_path).parent / "mcp_config.json"))
        for entry in bridge_entries:
            port = entry.get("legacyPort")
            token = entry.get("legacyToken")
            if isinstance(port, int) and isinstance(token, str):
                token_by_port.setdefault(port, []).append(token)
                if token not in all_tokens:
                    all_tokens.append(token)
        for config in known_configs:
            if config["token"] not in all_tokens:
                all_tokens.append(config["token"])

        owned_ports = sorted(listeners_by_pid.get(pid, set()))
        mcp = None
        for port in owned_ports:
            for token in token_by_port.get(port, []):
                server_info = probe_legacy(port, token)
                if server_info:
                    mcp = {"port": port, "token": token, "serverName": server_info.get("name"), "version": server_info.get("version")}
                    break
            if mcp:
                break
        if not mcp:
            for port in owned_ports:
                for token in all_tokens:
                    if token in token_by_port.get(port, []):
                        continue
                    server_info = probe_legacy(port, token)
                    if server_info:
                        mcp = {"port": port, "token": token, "serverName": server_info.get("name"), "version": server_info.get("version")}
                        break
                if mcp:
                    break

        agent_info = None
        if agent_entry and isinstance(agent_entry.get("port"), int) and isinstance(agent_entry.get("token"), str):
            try:
                server_info = agent_rpc(agent_entry["port"], agent_entry["token"], "server.info", timeout=2.0)
                if server_info and int(server_info.get("pid", -1)) == pid:
                    if listener_pid(agent_entry["port"]) == pid:
                        agent_info = {
                            "port": int(agent_entry["port"]),
                            "token": agent_entry["token"],
                            "version": server_info.get("version"),
                            "elevated": server_info.get("elevated"),
                            "architecture": server_info.get("architecture"),
                        }
            except (AgentRpcError, DiscoveryError):
                agent_info = None

        arch = None
        if agent_info and agent_info.get("architecture"):
            arch = agent_info["architecture"]
        elif exe_path:
            arch = pe_architecture(exe_path)
        arch = arch or architecture

        main_window = None
        for window in sorted(visible_windows, key=lambda item: (0 if "wininspect" in item["title"].lower() or "x64dbg" in item["title"].lower() else 1, item["title"])):
            if window["title"]:
                main_window = window
                break
        if main_window is None and visible_windows:
            main_window = visible_windows[0]

        entry = {
            "id": f"{pid}:{creation_time}",
            "pid": pid,
            "creationTime": creation_time,
            "architecture": arch,
            "executablePath": exe_path,
            "elevated": bool(elevated),
            "windows": windows,
            "windowCount": len(windows),
            "windowTitle": title,
            "mainWindow": main_window,
            "hwnd": main_window["hwnd"] if main_window else None,
            "mcp": (
                {
                    "port": mcp["port"],
                    "serverName": mcp.get("serverName"),
                    "version": mcp.get("version"),
                    "reachable": True,
                    "tokenAvailable": True,
                }
                if mcp
                else None
            ),
            "agent": (
                {
                    "port": agent_info["port"],
                    "version": agent_info.get("version"),
                    "reachable": True,
                    "tokenAvailable": True,
                }
                if agent_info
                else None
            ),
            "attachable": bool(mcp),
            "bridgeManaged": bool(bridge_entries),
            "_legacyPort": mcp["port"] if mcp else None,
            "_legacyToken": mcp["token"] if mcp else None,
            "_legacyServerName": mcp.get("serverName") if mcp else None,
            "_legacyVersion": mcp.get("version") if mcp else None,
            "_agentPort": agent_info["port"] if agent_info else None,
            "_agentToken": agent_info["token"] if agent_info else None,
            "_agentVersion": agent_info.get("version") if agent_info else None,
            "_registryPaths": [str(entry.get("_path")) for entry in bridge_entries] + ([str(agent_entry["_path"])] if agent_entry and agent_entry.get("_path") else []),
        }
        instances.append(entry)

    instances.sort(key=lambda item: item["pid"])
    return instances


def sanitize_instance(instance, current_identity=None):
    """Strip tokens and private helper fields from an instance record."""
    result = {}
    for key, value in instance.items():
        if key.startswith("_"):
            continue
        if key in ("token", "authToken", "legacyToken", "agentToken"):
            continue
        if isinstance(value, dict):
            result[key] = sanitize_instance(value, current_identity)
        elif isinstance(value, list):
            result[key] = [sanitize_instance(item, current_identity) if isinstance(item, dict) else item for item in value]
        else:
            result[key] = value
    if current_identity is not None:
        result["current"] = (result.get("pid"), result.get("creationTime")) == current_identity
    return result


def match_instance(instances, selector):
    def matches(item):
        if selector.get("instanceId") and item.get("id") != selector["instanceId"]:
            return False
        if selector.get("pid") is not None and int(item.get("pid", -1)) != int(selector["pid"]):
            return False
        if selector.get("port") is not None:
            mcp = item.get("mcp") or {}
            if int(mcp.get("port", -1)) != int(selector["port"]):
                return False
        if selector.get("hwnd"):
            wanted = str(selector["hwnd"]).lower()
            if not any(str(window.get("hwnd", "")).lower() == wanted for window in item.get("windows", [])):
                return False
        return True

    matches_list = [item for item in instances if matches(item)]
    if not matches_list:
        raise DiscoveryError("No active x64dbg instance matched the selector")
    # Prefer an instance that is actually attachable.
    attachable = [item for item in matches_list if item.get("attachable")]
    if len(attachable) == 1:
        return attachable[0]
    chosen = attachable or matches_list
    if len(chosen) > 1:
        raise DiscoveryError(
            "Selector matched multiple instances: "
            + ", ".join(f"{item['pid']} ({item.get('windowTitle') or item.get('executablePath')})" for item in chosen[:6])
        )
    return chosen[0]
