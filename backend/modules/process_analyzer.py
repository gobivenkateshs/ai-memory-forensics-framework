"""
Module 2: Process Analyzer
Detects suspicious processes using heuristics and behavioral rules.
"""
import logging
from datetime import datetime

logger = logging.getLogger(__name__)

KNOWN_SYSTEM_PARENTS = {
    "smss.exe": [4],
    "csrss.exe": [368, 376],
    "wininit.exe": [368],
    "winlogon.exe": [368, 432],
    "services.exe": [424, 4],
    "lsass.exe": [424, 4],
    "svchost.exe": [484, 624],
    "explorer.exe": [2964, 1],
}

SUSPICIOUS_NAMES = [
    "svch0st", "scvhost", "svhost", "lsasss", "csrs",
    "winlogon0", "svchost32", "rundll64", "iexplore32",
]

SYSTEM_PROCS_SINGLE = {
    "smss.exe", "wininit.exe", "lsass.exe", "services.exe",
    "winlogon.exe", "csrss.exe",
}

HIGH_RISK_PATHS = [
    "\\temp\\", "\\appdata\\local\\temp\\", "\\users\\public\\",
    "\\programdata\\", "\\recycler\\", "\\$recycle.bin\\",
]


def _pid_to_name(processes: list, pid: int) -> str:
    for p in processes:
        if p.get("pid") == pid:
            return p.get("name", "unknown")
    return "unknown"


class ProcessAnalyzer:
    def __init__(self, mem_artifacts: dict):
        self.processes = mem_artifacts.get("processes", [])
        self.network = mem_artifacts.get("network_connections", [])
        self.cmdlines = mem_artifacts.get("cmdlines", [])
        self.injections = mem_artifacts.get("code_injections", [])
        self.registry_keys = mem_artifacts.get("registry_keys", [])

    def analyze(self) -> dict:
        logger.info("Analyzing processes...")
        analyzed = []
        name_counts: dict = {}

        for proc in self.processes:
            name = proc.get("name", "").lower()
            name_counts[name] = name_counts.get(name, 0) + 1

        for proc in self.processes:
            result = self._analyze_process(proc, name_counts)
            analyzed.append(result)

        suspicious = [p for p in analyzed if p["risk_level"] in ("high", "critical")]
        suspicious.sort(key=lambda x: x["risk_score"], reverse=True)

        return {
            "analyzed_processes": analyzed,
            "suspicious_processes": suspicious,
            "total_analyzed": len(analyzed),
            "total_suspicious": len(suspicious),
            "summary": self._build_summary(analyzed),
        }

    def _analyze_process(self, proc: dict, name_counts: dict) -> dict:
        name = proc.get("name", "")
        pid = proc.get("pid", 0)
        ppid = proc.get("ppid", 0)
        risk_flags = []
        risk_score = 0

        # Typosquatting check
        for sus_name in SUSPICIOUS_NAMES:
            if sus_name in name.lower():
                risk_flags.append(f"Typosquatted process name: {name}")
                risk_score += 40
                break

        # Wrong parent check
        parent_name = _pid_to_name(self.processes, ppid)
        expected_parents = KNOWN_SYSTEM_PARENTS.get(name.lower(), [])
        if expected_parents and ppid not in expected_parents:
            risk_flags.append(f"Unexpected parent: {parent_name} (PID {ppid})")
            risk_score += 30

        # Duplicate singleton check
        if name.lower() in SYSTEM_PROCS_SINGLE and name_counts.get(name.lower(), 0) > 1:
            risk_flags.append(f"Multiple instances of singleton process: {name}")
            risk_score += 25

        # Suspicious cmd check
        cmdline = ""
        for c in self.cmdlines:
            if c.get("pid") == pid or str(c.get("pid")) == str(pid):
                cmdline = c.get("cmdline", "")
                break

        if cmdline:
            lower_cmd = cmdline.lower()
            if "-enc " in lower_cmd or "-encodedcommand" in lower_cmd:
                risk_flags.append("Base64-encoded PowerShell command")
                risk_score += 35
            if "-executionpolicy bypass" in lower_cmd:
                risk_flags.append("PowerShell execution policy bypass")
                risk_score += 20
            if "iex(" in lower_cmd or "invoke-expression" in lower_cmd:
                risk_flags.append("PowerShell Invoke-Expression detected")
                risk_score += 25
            if "downloadstring" in lower_cmd or "webclient" in lower_cmd:
                risk_flags.append("Remote download via PowerShell")
                risk_score += 30
            if "\\temp\\" in lower_cmd or "\\appdata\\local\\temp\\" in lower_cmd:
                risk_flags.append("Executing from temp directory")
                risk_score += 20

        # Code injection
        for inj in self.injections:
            if str(inj.get("pid")) == str(pid):
                risk_flags.append(f"Code injection detected at {inj.get('start')} ({inj.get('protection')})")
                risk_score += 45

        # Network from suspicious process
        for conn in self.network:
            if str(conn.get("pid")) == str(pid):
                remote = conn.get("remote", "")
                if remote and "*" not in remote:
                    risk_flags.append(f"Active network connection to {remote}")
                    risk_score += 15

        risk_score = min(risk_score, 100)
        risk_level = "critical" if risk_score >= 80 else "high" if risk_score >= 50 else "medium" if risk_score >= 25 else "low"

        return {
            **proc,
            "parent_name": parent_name,
            "cmdline": cmdline,
            "risk_flags": risk_flags,
            "risk_score": risk_score,
            "risk_level": risk_level,
            "has_injection": any(str(i.get("pid")) == str(pid) for i in self.injections),
            "network_activity": [c for c in self.network if str(c.get("pid")) == str(pid)],
        }

    def _build_summary(self, analyzed: list) -> dict:
        levels = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for p in analyzed:
            levels[p.get("risk_level", "low")] += 1
        return levels
