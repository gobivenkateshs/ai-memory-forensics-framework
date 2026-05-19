"""
Module 6: Timeline Engine
Reconstructs chronological attack timeline from forensic artifacts.
"""
import logging
from datetime import datetime, timedelta

logger = logging.getLogger(__name__)


class TimelineEngine:
    def __init__(self, mem_artifacts, proc_results, ai_results, ioc_results):
        self.mem = mem_artifacts
        self.proc_results = proc_results
        self.ai_results = ai_results
        self.ioc_results = ioc_results

    def reconstruct(self) -> dict:
        logger.info("Reconstructing attack timeline...")
        events = []

        # Pull from process create times
        for proc in self.mem.get("processes", []):
            ct = proc.get("create_time")
            if not ct:
                continue
            risk = next((p.get("risk_level","low") for p in self.proc_results.get("analyzed_processes",[]) if p.get("pid") == proc.get("pid")), "low")
            if risk in ("high","critical"):
                events.append({
                    "timestamp": ct,
                    "type": "process_start",
                    "severity": risk,
                    "title": f"Process started: {proc.get('name')}",
                    "detail": f"PID {proc.get('pid')} spawned by PID {proc.get('ppid')}",
                    "pid": proc.get("pid"),
                })

        # Network connections
        for conn in self.mem.get("network_connections", []):
            remote = conn.get("remote","")
            if remote and "*" not in remote and conn.get("pid"):
                owner = conn.get("owner","unknown")
                pid = conn.get("pid")
                risk = next((p.get("risk_level","low") for p in self.proc_results.get("analyzed_processes",[]) if p.get("pid") == pid), "low")
                if risk in ("high","critical") or any(ip["ip"] in remote for ip in self.ioc_results.get("ip_addresses",[])):
                    events.append({
                        "timestamp": datetime.utcnow().isoformat(),
                        "type": "network_connection",
                        "severity": "high",
                        "title": f"C2 connection: {remote}",
                        "detail": f"{owner} (PID {pid}) connected to {remote}",
                        "pid": pid,
                    })

        # Code injections
        for inj in self.mem.get("code_injections", []):
            events.append({
                "timestamp": datetime.utcnow().isoformat(),
                "type": "code_injection",
                "severity": "critical",
                "title": f"Code injection in {inj.get('process','unknown')}",
                "detail": f"Region {inj.get('start')} marked {inj.get('protection')} — shellcode or injected DLL",
                "pid": inj.get("pid"),
            })

        # Registry persistence
        for key in self.ioc_results.get("registry_keys", []):
            events.append({
                "timestamp": datetime.utcnow().isoformat(),
                "type": "persistence",
                "severity": "high",
                "title": "Persistence mechanism established",
                "detail": f"{key.get('key')} → {key.get('data','')}",
                "pid": None,
            })

        # Suspicious commands
        for cmd in self.ioc_results.get("suspicious_commands", []):
            if cmd.get("severity") in ("critical","high"):
                events.append({
                    "timestamp": datetime.utcnow().isoformat(),
                    "type": "command_execution",
                    "severity": cmd.get("severity","high"),
                    "title": f"Suspicious command: {cmd.get('process','')}",
                    "detail": cmd.get("cmd","")[:120],
                    "pid": cmd.get("pid"),
                })

        # MITRE techniques
        for tech in self.ai_results.get("mitre_techniques", []):
            events.append({
                "timestamp": datetime.utcnow().isoformat(),
                "type": "mitre_technique",
                "severity": "high",
                "title": f"MITRE {tech['id']}: {tech['name']}",
                "detail": f"Tactic: {tech['tactic']}",
                "pid": None,
            })

        # Sort and assign relative times if needed
        events.sort(key=lambda e: e.get("timestamp",""))
        if events:
            try:
                base = datetime.fromisoformat(events[0]["timestamp"].replace("Z",""))
                for i, ev in enumerate(events):
                    try:
                        t = datetime.fromisoformat(ev["timestamp"].replace("Z",""))
                        delta = int((t - base).total_seconds())
                        ev["relative_seconds"] = delta
                        ev["relative_label"] = f"T+{delta//60:02d}:{delta%60:02d}"
                    except Exception:
                        ev["relative_seconds"] = i * 60
                        ev["relative_label"] = f"T+{i:02d}:00"
            except Exception:
                for i, ev in enumerate(events):
                    ev["relative_seconds"] = i * 120
                    ev["relative_label"] = f"T+{i*2:02d}:00"

        phases = self._classify_phases(events)

        return {
            "events": events,
            "phases": phases,
            "total_events": len(events),
            "attack_duration_estimate": f"{max(e.get('relative_seconds',0) for e in events) // 60} minutes" if events else "Unknown",
            "reconstruction_time": datetime.utcnow().isoformat(),
        }

    def _classify_phases(self, events: list) -> list:
        type_map = {
            "process_start": "Initial Access / Execution",
            "code_injection": "Defense Evasion / Privilege Escalation",
            "network_connection": "Command & Control",
            "persistence": "Persistence",
            "command_execution": "Execution / Lateral Movement",
            "mitre_technique": "Identified Technique",
        }
        phases = {}
        for ev in events:
            phase = type_map.get(ev.get("type",""), "Other")
            if phase not in phases:
                phases[phase] = {"name": phase, "events": [], "severity": "low"}
            phases[phase]["events"].append(ev)
            if ev.get("severity") == "critical":
                phases[phase]["severity"] = "critical"
            elif ev.get("severity") == "high" and phases[phase]["severity"] != "critical":
                phases[phase]["severity"] = "high"
        return list(phases.values())
