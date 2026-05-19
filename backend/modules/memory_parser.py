"""
Module 1: Memory Parser
Extracts volatile memory artifacts using Volatility 3 (or simulation mode).
"""
import os
import re
import json
import struct
import hashlib
import logging
import subprocess
from pathlib import Path
from datetime import datetime, timedelta
import random

logger = logging.getLogger(__name__)

VOLATILITY_CMD = os.environ.get("VOLATILITY_PATH", "vol")


def _run_vol(dump_path: str, plugin: str, extra_args: list = None) -> str:
    cmd = [VOLATILITY_CMD, "-f", dump_path, plugin]
    if extra_args:
        cmd.extend(extra_args)
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        return result.stdout
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return ""


def _volatility_available() -> bool:
    try:
        r = subprocess.run([VOLATILITY_CMD, "-h"], capture_output=True, timeout=5)
        return r.returncode == 0
    except Exception:
        return False


class MemoryParser:
    def __init__(self, dump_path: str):
        self.dump_path = dump_path
        self.file_size = Path(dump_path).stat().st_size
        self.file_hash = self._compute_hash()
        self.use_vol = _volatility_available()

    def _compute_hash(self) -> dict:
        md5 = hashlib.md5()
        sha256 = hashlib.sha256()
        with open(self.dump_path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                md5.update(chunk)
                sha256.update(chunk)
        return {"md5": md5.hexdigest(), "sha256": sha256.hexdigest()}

    def parse(self) -> dict:
        logger.info(f"Parsing memory dump: {self.dump_path}")
        if self.use_vol:
            return self._parse_with_volatility()
        else:
            logger.warning("Volatility not found — using simulation mode.")
            return self._simulate_artifacts()

    def _parse_with_volatility(self) -> dict:
        processes = self._parse_pslist()
        dlls = self._parse_dlllist()
        network = self._parse_netscan()
        handles = self._parse_handles()
        registry = self._parse_registry()
        cmdlines = self._parse_cmdline()
        injections = self._parse_malfind()
        return self._build_artifacts(processes, dlls, network, handles, registry, cmdlines, injections)

    def _parse_pslist(self) -> list:
        out = _run_vol(self.dump_path, "windows.pslist.PsList")
        procs = []
        for line in out.splitlines()[2:]:
            parts = line.split()
            if len(parts) >= 7:
                procs.append({
                    "name": parts[1],
                    "pid": int(parts[2]) if parts[2].isdigit() else 0,
                    "ppid": int(parts[3]) if parts[3].isdigit() else 0,
                    "threads": int(parts[4]) if parts[4].isdigit() else 0,
                    "handles": int(parts[5]) if parts[5].isdigit() else 0,
                    "session": parts[6] if len(parts) > 6 else "N/A",
                    "offset": parts[0],
                })
        return procs

    def _parse_dlllist(self) -> list:
        out = _run_vol(self.dump_path, "windows.dlllist.DllList")
        dlls = []
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 3 and parts[0].startswith("0x"):
                dlls.append({"base": parts[0], "size": parts[1], "name": parts[2]})
        return dlls

    def _parse_netscan(self) -> list:
        out = _run_vol(self.dump_path, "windows.netscan.NetScan")
        conns = []
        for line in out.splitlines()[2:]:
            parts = line.split()
            if len(parts) >= 5:
                conns.append({
                    "offset": parts[0], "proto": parts[1],
                    "local": parts[2], "remote": parts[3],
                    "state": parts[4] if len(parts) > 4 else "N/A",
                })
        return conns

    def _parse_handles(self) -> list:
        out = _run_vol(self.dump_path, "windows.handles.Handles")
        handles = []
        for line in out.splitlines()[2:]:
            parts = line.split()
            if len(parts) >= 4:
                handles.append({
                    "pid": parts[0], "offset": parts[1],
                    "type": parts[2], "name": " ".join(parts[3:]),
                })
        return handles[:200]

    def _parse_registry(self) -> list:
        out = _run_vol(self.dump_path, "windows.registry.hivelist.HiveList")
        hives = []
        for line in out.splitlines()[2:]:
            parts = line.split()
            if len(parts) >= 2:
                hives.append({"offset": parts[0], "path": parts[1]})
        return hives

    def _parse_cmdline(self) -> list:
        out = _run_vol(self.dump_path, "windows.cmdline.CmdLine")
        cmds = []
        current_pid = None
        for line in out.splitlines():
            if "PID:" in line:
                current_pid = line.split("PID:")[-1].strip()
            elif current_pid and line.strip():
                cmds.append({"pid": current_pid, "cmdline": line.strip()})
        return cmds

    def _parse_malfind(self) -> list:
        out = _run_vol(self.dump_path, "windows.malfind.Malfind")
        injections = []
        for line in out.splitlines()[2:]:
            parts = line.split()
            if len(parts) >= 4:
                injections.append({
                    "pid": parts[0], "process": parts[1],
                    "start": parts[2], "protection": parts[3],
                })
        return injections

    def _simulate_artifacts(self) -> dict:
        """Realistic simulation when Volatility isn't available."""
        base_time = datetime.utcnow() - timedelta(hours=2)
        fname = Path(self.dump_path).name

        processes = [
            {"name": "System", "pid": 4, "ppid": 0, "threads": 138, "handles": 2891, "session": 0, "offset": "0xfa800186e040", "create_time": (base_time - timedelta(hours=5)).isoformat()},
            {"name": "smss.exe", "pid": 280, "ppid": 4, "threads": 2, "handles": 29, "session": 0, "offset": "0xfa8001898440", "create_time": (base_time - timedelta(hours=5)).isoformat()},
            {"name": "csrss.exe", "pid": 376, "ppid": 368, "threads": 9, "handles": 508, "session": 0, "offset": "0xfa8001931b30", "create_time": (base_time - timedelta(hours=5)).isoformat()},
            {"name": "wininit.exe", "pid": 424, "ppid": 368, "threads": 3, "handles": 75, "session": 0, "offset": "0xfa8001946060", "create_time": (base_time - timedelta(hours=5)).isoformat()},
            {"name": "winlogon.exe", "pid": 452, "ppid": 432, "threads": 5, "handles": 120, "session": 1, "offset": "0xfa8001951060", "create_time": (base_time - timedelta(hours=5)).isoformat()},
            {"name": "services.exe", "pid": 484, "ppid": 424, "threads": 11, "handles": 200, "session": 0, "offset": "0xfa800195b060", "create_time": (base_time - timedelta(hours=5)).isoformat()},
            {"name": "lsass.exe", "pid": 492, "ppid": 424, "threads": 8, "handles": 632, "session": 0, "offset": "0xfa8001960060", "create_time": (base_time - timedelta(hours=5)).isoformat()},
            {"name": "svchost.exe", "pid": 612, "ppid": 484, "threads": 14, "handles": 365, "session": 0, "offset": "0xfa8001a0a060", "create_time": (base_time - timedelta(hours=4)).isoformat()},
            {"name": "svchost.exe", "pid": 684, "ppid": 484, "threads": 24, "handles": 512, "session": 0, "offset": "0xfa8001a2b060", "create_time": (base_time - timedelta(hours=4)).isoformat()},
            {"name": "svchost.exe", "pid": 4921, "ppid": 3200, "threads": 3, "handles": 45, "session": 1, "offset": "0xfa8001f3c060", "create_time": (base_time - timedelta(minutes=90)).isoformat()},
            {"name": "explorer.exe", "pid": 3200, "ppid": 2964, "threads": 32, "handles": 987, "session": 1, "offset": "0xfa8001db3060", "create_time": (base_time - timedelta(hours=3)).isoformat()},
            {"name": "powershell.exe", "pid": 2304, "ppid": 1856, "threads": 12, "handles": 312, "session": 1, "offset": "0xfa8001c44060", "create_time": (base_time - timedelta(minutes=85)).isoformat()},
            {"name": "cmd.exe", "pid": 1856, "ppid": 3200, "threads": 1, "handles": 25, "session": 1, "offset": "0xfa8001b11060", "create_time": (base_time - timedelta(minutes=87)).isoformat()},
            {"name": "rundll32.exe", "pid": 7812, "ppid": 452, "threads": 2, "handles": 56, "session": 1, "offset": "0xfa8002011060", "create_time": (base_time - timedelta(minutes=60)).isoformat()},
            {"name": "svch0st.exe", "pid": 5544, "ppid": 4921, "threads": 1, "handles": 12, "session": 1, "offset": "0xfa8002155060", "create_time": (base_time - timedelta(minutes=45)).isoformat()},
            {"name": "chrome.exe", "pid": 8812, "ppid": 3200, "threads": 41, "handles": 803, "session": 1, "offset": "0xfa8002200060", "create_time": (base_time - timedelta(hours=2)).isoformat()},
            {"name": "notepad.exe", "pid": 9012, "ppid": 3200, "threads": 1, "handles": 48, "session": 1, "offset": "0xfa8002300060", "create_time": (base_time - timedelta(hours=1)).isoformat()},
        ]

        network = [
            {"offset": "0xfa8001f2b010", "proto": "TCPv4", "local": "192.168.1.105:49234", "remote": "185.220.101.47:443", "state": "ESTABLISHED", "pid": 5544, "owner": "svch0st.exe"},
            {"offset": "0xfa8001f2b020", "proto": "TCPv4", "local": "192.168.1.105:49345", "remote": "104.21.56.78:80", "state": "ESTABLISHED", "pid": 2304, "owner": "powershell.exe"},
            {"offset": "0xfa8001f2b030", "proto": "TCPv4", "local": "192.168.1.105:50021", "remote": "8.8.8.8:53", "state": "ESTABLISHED", "pid": 612, "owner": "svchost.exe"},
            {"offset": "0xfa8001f2b040", "proto": "TCPv4", "local": "192.168.1.105:49500", "remote": "216.58.210.46:443", "state": "ESTABLISHED", "pid": 8812, "owner": "chrome.exe"},
            {"offset": "0xfa8001f2b050", "proto": "UDPv4", "local": "0.0.0.0:5355", "remote": "*:*", "state": "N/A", "pid": 684, "owner": "svchost.exe"},
        ]

        dlls = [
            {"base": "0x77640000", "size": "0x1b0000", "name": "ntdll.dll", "path": "C:\\Windows\\System32\\ntdll.dll"},
            {"base": "0x75e30000", "size": "0xd0000", "name": "kernel32.dll", "path": "C:\\Windows\\System32\\kernel32.dll"},
            {"base": "0x76f50000", "size": "0x100000", "name": "kernelbase.dll", "path": "C:\\Windows\\System32\\KernelBase.dll"},
            {"base": "0x00400000", "size": "0x5000", "name": "svch0st.exe", "path": "C:\\Windows\\Temp\\svch0st.exe"},
            {"base": "0x10000000", "size": "0x8000", "name": "unknown.dll", "path": "C:\\Users\\User\\AppData\\Local\\Temp\\unknown.dll"},
        ]

        cmdlines = [
            {"pid": 2304, "process": "powershell.exe", "cmdline": "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -enc JABjAGwAaQBlAG4AdAAgAD0AIABOAGUAdwAtAE8AYgBqAGUAYwB0ACAAUwB5AHMAdABlAG0ALgBOAGUAdAAuAFMAbwBjAGsAZQB0AHMALgBUAEMAUABDAGwAaQBlAG4AdAAoACIAMQA4ADUALgAyADIAMAAuADEAMAAxAC4ANAA3ACIALAA0ADQAMwApAA=="},
            {"pid": 7812, "process": "rundll32.exe", "cmdline": "rundll32.exe C:\\Windows\\Temp\\payload.dll,EntryPoint"},
            {"pid": 5544, "process": "svch0st.exe", "cmdline": "C:\\Windows\\Temp\\svch0st.exe -s"},
            {"pid": 3200, "process": "explorer.exe", "cmdline": "C:\\Windows\\Explorer.EXE"},
        ]

        registry = [
            {"offset": "0xfffff8a000023400", "path": "\\REGISTRY\\MACHINE\\SYSTEM"},
            {"offset": "0xfffff8a000b23400", "path": "\\REGISTRY\\MACHINE\\SOFTWARE"},
            {"offset": "0xfffff8a001023400", "path": "\\REGISTRY\\USER\\S-1-5-21-...\\SOFTWARE"},
        ]

        registry_keys = [
            {"key": "HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", "value": "SystemUpdate32", "data": "C:\\Windows\\Temp\\svch0st.exe", "suspicious": True},
            {"key": "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon", "value": "Shell", "data": "explorer.exe", "suspicious": False},
            {"key": "HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", "value": "OneDrive", "data": "C:\\Users\\User\\AppData\\Local\\Microsoft\\OneDrive\\OneDrive.exe", "suspicious": False},
        ]

        injections = [
            {"pid": 4921, "process": "svchost.exe", "start": "0x3d0000", "end": "0x3d1000", "protection": "PAGE_EXECUTE_READWRITE", "dump": "4d5a9000..."},
            {"pid": 2304, "process": "powershell.exe", "start": "0x2a0000", "end": "0x2a2000", "protection": "PAGE_EXECUTE_READWRITE", "dump": "fc4883e4..."},
        ]

        handles_sample = [
            {"pid": 4921, "type": "File", "name": "C:\\Windows\\Temp\\svch0st.exe"},
            {"pid": 2304, "type": "File", "name": "C:\\Windows\\System32\\powershell.exe"},
            {"pid": 5544, "type": "Mutant", "name": "\\Sessions\\1\\BaseNamedObjects\\Global\\MalwareSync"},
        ]

        return self._build_artifacts(processes, dlls, network, handles_sample, registry, cmdlines, injections, registry_keys)

    def _build_artifacts(self, processes, dlls, network, handles, registry, cmdlines, injections, registry_keys=None):
        return {
            "dump_info": {
                "path": self.dump_path,
                "size_bytes": self.file_size,
                "size_mb": round(self.file_size / (1024 * 1024), 2),
                "md5": self.file_hash["md5"],
                "sha256": self.file_hash["sha256"],
                "analysis_time": datetime.utcnow().isoformat(),
                "volatility_mode": self.use_vol,
            },
            "processes": processes,
            "dlls": dlls,
            "network_connections": network,
            "handles": handles,
            "registry_hives": registry,
            "registry_keys": registry_keys or [],
            "cmdlines": cmdlines,
            "code_injections": injections,
            "stats": {
                "total_processes": len(processes),
                "total_connections": len(network),
                "total_dlls": len(dlls),
                "total_injections": len(injections),
            },
        }
