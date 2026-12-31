"""Refresh the x64dbg MCP server entry for every agent client on this machine.

Run after updating the repository/bridge/debugger so existing MCP clients always
launch the current bridge script from this checkout. Only the ``x64dbg`` entry
is touched; all other MCP servers and settings are preserved.
"""

import argparse
import json
import os
import re
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BRIDGE = str(ROOT / "tools" / "mcp_stdio_bridge.py")
sys.path.insert(0, str(Path(__file__).resolve().parent))
import mcp_agent_support as agent_support
HOME = Path(os.path.expanduser("~"))
APPDATA = Path(os.environ.get("APPDATA", HOME / "AppData" / "Roaming"))
LOCALAPPDATA = Path(os.environ.get("LOCALAPPDATA", HOME / "AppData" / "Local"))


def preferred_python(existing=None):
    candidates = []
    if isinstance(existing, str):
        candidates.append(existing)
    elif isinstance(existing, list) and existing and isinstance(existing[0], str):
        candidates.append(existing[0])
    candidates.extend([
        str(LOCALAPPDATA / "Python" / "bin" / "python.exe"),
        sys.executable,
    ])
    for candidate in candidates:
        if candidate and Path(candidate).is_file():
            return candidate
    return sys.executable


def write_json_atomic(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(path.suffix + ".tmp")
    temp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(temp, path)


def update_standard_json(path, key, existing_command=None, as_opencode=False, vscode=False, dry_run=False, create=False):
    created = False
    if not path.is_file():
        if not create or not path.parent.is_dir():
            return {"path": str(path), "status": "missing"}
        created = True
        data = {}
    else:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as error:
            return {"path": str(path), "status": "error", "error": str(error)}
    if not isinstance(data, dict):
        return {"path": str(path), "status": "error", "error": "root is not an object"}
    section = data.get(key)
    if not isinstance(section, dict):
        section = {}
        data[key] = section
    previous = section.get("x64dbg") if isinstance(section.get("x64dbg"), dict) else {}
    python = preferred_python(previous.get("command") or existing_command)
    if as_opencode:
        entry = {
            "type": "local",
            "command": [python, BRIDGE, "--arch", "x64"],
            "enabled": True,
        }
    elif vscode:
        entry = {"type": "stdio", "command": python, "args": [BRIDGE, "--arch", "x64"]}
    else:
        entry = {"command": python, "args": [BRIDGE, "--arch", "x64"]}
    changed = section.get("x64dbg") != entry
    section["x64dbg"] = entry
    if changed and not dry_run:
        write_json_atomic(path, data)
    return {"path": str(path), "status": "updated" if changed else "current", "entry": entry}


def update_codex_toml(path, dry_run=False):
    if not path.is_file():
        return {"path": str(path), "status": "missing"}
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as error:
        return {"path": str(path), "status": "error", "error": str(error)}
    match = re.search(r"(?ms)^\[mcp_servers\.x64dbg\]\n.*?(?=^\[|\Z)", text)
    existing = match.group(0) if match else ""
    command_match = re.search(r"(?m)^command\s*=\s*'([^']+)'", existing)
    existing_command = command_match.group(1).replace("\\\\", "\\") if command_match else None
    python = preferred_python(existing_command)
    if "'" in python or "'" in BRIDGE:
        raise ValueError("TOML literal path contains a single quote")
    block = (
        "[mcp_servers.x64dbg]\n"
        f"args = ['{BRIDGE}', '--arch', 'x64']\n"
        f"command = '{python}'\n"
        "startup_timeout_sec = 120\n\n"
    )
    if existing:
        new_text = text[:match.start()] + block + text[match.end():]
    else:
        new_text = text.rstrip("\n") + "\n\n" + block
    changed = new_text != text
    if changed and not dry_run:
        path.write_text(new_text, encoding="utf-8", newline="\n")
    return {"path": str(path), "status": "updated" if changed else "current"}


def prune_old_caches(dry_run=False):
    cache_root = LOCALAPPDATA / "x64dbg-wbbified"
    removed = []
    if not cache_root.is_dir():
        return removed
    for pattern in ("tools-catalog-*.json",):
        for path in cache_root.glob(pattern):
            removed.append(str(path))
            if not dry_run:
                try:
                    path.unlink()
                except OSError:
                    pass
    return removed


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dry-run", action="store_true")
    arguments = parser.parse_args(argv)
    results = []
    results.append(update_standard_json(HOME / ".cursor" / "mcp.json", "mcpServers", dry_run=arguments.dry_run))
    results.append(update_standard_json(HOME / ".gemini" / "config" / "mcp_config.json", "mcpServers", dry_run=arguments.dry_run))
    results.append(update_standard_json(HOME / ".config" / "opencode" / "opencode.json", "mcp", as_opencode=True, dry_run=arguments.dry_run))
    results.append(update_standard_json(APPDATA / "Code" / "User" / "mcp.json", "servers", vscode=True,
                                        dry_run=arguments.dry_run, create=True))
    claude_desktop = APPDATA / "Claude" / "claude_desktop_config.json"
    if (APPDATA / "Claude").is_dir():
        results.append(update_standard_json(claude_desktop, "mcpServers", dry_run=arguments.dry_run))
    else:
        results.append({"path": str(claude_desktop), "status": "client-not-installed"})
    claude_code = HOME / ".claude.json"
    if claude_code.is_file():
        results.append(update_standard_json(claude_code, "mcpServers", dry_run=arguments.dry_run))
    else:
        results.append({"path": str(claude_code), "status": "client-not-installed"})
    results.append(update_codex_toml(HOME / ".codex" / "config.toml", dry_run=arguments.dry_run))
    removed = prune_old_caches(dry_run=arguments.dry_run)
    pruned_runs = [] if arguments.dry_run else agent_support.prune_stale_runs()
    summary = {"bridge": BRIDGE, "dryRun": arguments.dry_run, "clients": results,
               "prunedCatalogs": removed, "prunedStaleRuns": len(pruned_runs)}
    print(json.dumps(summary, indent=2))
    return int(any(item.get("status") == "error" for item in results))


if __name__ == "__main__":
    sys.exit(main())
