"""
Module 3: AI Detection Engine
Uses ML-based anomaly detection to identify suspicious behaviors.
"""
import logging
import math
from datetime import datetime

logger = logging.getLogger(__name__)

try:
    import numpy as np
    from sklearn.ensemble import IsolationForest
    from sklearn.preprocessing import StandardScaler
    ML_AVAILABLE = True
except ImportError:
    ML_AVAILABLE = False
    logger.warning("scikit-learn/numpy not available — using rule-based detection.")


def _feature_vector(proc: dict) -> list:
    name = proc.get("name", "")
    return [
        proc.get("threads", 0),
        proc.get("handles", 0),
        proc.get("risk_score", 0),
        1 if proc.get("has_injection") else 0,
        len(proc.get("risk_flags", [])),
        len(proc.get("network_activity", [])),
        1 if any(c in name.lower() for c in ["0", "1", "rr", "ll"]) else 0,
        1 if proc.get("ppid", 0) == 0 and proc.get("pid", 0) != 4 else 0,
    ]


class AIDetectionEngine:
    def __init__(self, mem_artifacts: dict, proc_results: dict):
        self.mem = mem_artifacts
        self.proc_results = proc_results
        self.processes = proc_results.get("analyzed_processes", [])

    def detect(self) -> dict:
        logger.info("Running AI anomaly detection...")
        threats = []
        anomaly_scores = {}

        if ML_AVAILABLE and len(self.processes) >= 5:
            anomaly_scores = self._run_isolation_forest()
        else:
            anomaly_scores = self._rule_based_scores()

        for proc in self.processes:
            pid = proc.get("pid", 0)
            score = anomaly_scores.get(pid, 0.0)
            risk_score = proc.get("risk_score", 0)
            combined = (risk_score * 0.6) + (score * 40)

            if combined >= 40 or proc.get("risk_level") in ("high", "critical"):
                threat = self._build_threat(proc, score, combined)
                threats.append(threat)

        threats.sort(key=lambda x: x["combined_score"], reverse=True)

        severity = self._compute_severity(threats)
        techniques = self._map_mitre_techniques(threats)
        behavior_summary = self._behavior_analysis()

        return {
            "threats": threats,
            "anomaly_scores": {str(k): round(v, 3) for k, v in anomaly_scores.items()},
            "severity_score": severity,
            "mitre_techniques": techniques,
            "behavior_summary": behavior_summary,
            "ml_used": ML_AVAILABLE,
            "detection_stats": {
                "total_threats": len(threats),
                "critical": sum(1 for t in threats if t["severity"] == "critical"),
                "high": sum(1 for t in threats if t["severity"] == "high"),
                "medium": sum(1 for t in threats if t["severity"] == "medium"),
            },
        }

    def _run_isolation_forest(self) -> dict:
        try:
            import numpy as np
            from sklearn.ensemble import IsolationForest
            from sklearn.preprocessing import StandardScaler

            pids = [p.get("pid", 0) for p in self.processes]
            X = [_feature_vector(p) for p in self.processes]
            scaler = StandardScaler()
            X_scaled = scaler.fit_transform(X)
            clf = IsolationForest(contamination=0.15, random_state=42, n_estimators=100)
            clf.fit(X_scaled)
            raw_scores = clf.decision_function(X_scaled)
            normalized = [(1 - ((s - raw_scores.min()) / (raw_scores.max() - raw_scores.min() + 1e-9))) for s in raw_scores]
            return dict(zip(pids, normalized))
        except Exception as e:
            logger.error(f"Isolation Forest failed: {e}")
            return self._rule_based_scores()

    def _rule_based_scores(self) -> dict:
        scores = {}
        for proc in self.processes:
            pid = proc.get("pid", 0)
            score = proc.get("risk_score", 0) / 100.0
            if proc.get("has_injection"):
                score = min(1.0, score + 0.3)
            if proc.get("network_activity"):
                score = min(1.0, score + 0.1)
            scores[pid] = round(score, 3)
        return scores

    def _build_threat(self, proc: dict, anomaly_score: float, combined: float) -> dict:
        severity = "critical" if combined >= 80 else "high" if combined >= 55 else "medium"
        return {
            "pid": proc.get("pid"),
            "process": proc.get("name"),
            "severity": severity,
            "combined_score": round(combined, 1),
            "anomaly_score": round(anomaly_score, 3),
            "risk_score": proc.get("risk_score", 0),
            "risk_flags": proc.get("risk_flags", []),
            "network_activity": proc.get("network_activity", []),
            "has_injection": proc.get("has_injection", False),
            "cmdline": proc.get("cmdline", ""),
            "description": self._describe_threat(proc),
        }

    def _describe_threat(self, proc: dict) -> str:
        name = proc.get("name", "")
        flags = proc.get("risk_flags", [])
        if proc.get("has_injection"):
            return f"{name} has injected code in memory — possible process hollowing or shellcode injection."
        if any("encoded" in f.lower() for f in flags):
            return f"{name} executed obfuscated base64-encoded commands, a common malware evasion technique."
        if any("typosquatt" in f.lower() for f in flags):
            return f"{name} resembles a legitimate system process name but is not — likely malware masquerading."
        if any("parent" in f.lower() for f in flags):
            return f"{name} was spawned by an unexpected parent process, suggesting process injection or lateral movement."
        return f"{name} exhibits multiple suspicious behavioral indicators."

    def _compute_severity(self, threats: list) -> float:
        if not threats:
            return 0.0
        scores = [t["combined_score"] for t in threats]
        base = max(scores) * 0.6 + sum(scores) / len(scores) * 0.4
        injection_bonus = 10 if any(t["has_injection"] for t in threats) else 0
        return round(min(10.0, (base / 10) + injection_bonus / 10), 1)

    def _map_mitre_techniques(self, threats: list) -> list:
        techniques = []
        seen = set()
        for threat in threats:
            flags = " ".join(threat.get("risk_flags", [])).lower()
            cmdline = threat.get("cmdline", "").lower()

            if "injection" in flags and "T1055" not in seen:
                techniques.append({"id": "T1055", "name": "Process Injection", "tactic": "Defense Evasion / Privilege Escalation"})
                seen.add("T1055")
            if ("encoded" in flags or "encoded" in cmdline) and "T1027" not in seen:
                techniques.append({"id": "T1027", "name": "Obfuscated Files or Information", "tactic": "Defense Evasion"})
                seen.add("T1027")
            if "bypass" in cmdline and "T1562" not in seen:
                techniques.append({"id": "T1562", "name": "Impair Defenses", "tactic": "Defense Evasion"})
                seen.add("T1562")
            if "download" in flags and "T1105" not in seen:
                techniques.append({"id": "T1105", "name": "Ingress Tool Transfer", "tactic": "Command and Control"})
                seen.add("T1105")
            if "typosquatt" in flags and "T1036" not in seen:
                techniques.append({"id": "T1036", "name": "Masquerading", "tactic": "Defense Evasion"})
                seen.add("T1036")
            if "network" in flags and "T1071" not in seen:
                techniques.append({"id": "T1071", "name": "Application Layer Protocol", "tactic": "Command and Control"})
                seen.add("T1071")
            if "parent" in flags and "T1134" not in seen:
                techniques.append({"id": "T1134", "name": "Access Token Manipulation", "tactic": "Privilege Escalation"})
                seen.add("T1134")

        return techniques

    def _behavior_analysis(self) -> dict:
        procs = self.processes
        has_c2 = any(p.get("network_activity") and p.get("risk_score", 0) > 40 for p in procs)
        has_persistence = len(self.mem.get("registry_keys", [])) > 0 and any(k.get("suspicious") for k in self.mem.get("registry_keys", []))
        has_injection = any(p.get("has_injection") for p in procs)
        has_encoded_cmds = any("encoded" in " ".join(p.get("risk_flags", [])).lower() for p in procs)
        has_masq = any("typosquatt" in " ".join(p.get("risk_flags", [])).lower() for p in procs)

        return {
            "c2_communication": has_c2,
            "persistence_mechanism": has_persistence,
            "code_injection": has_injection,
            "obfuscated_execution": has_encoded_cmds,
            "process_masquerading": has_masq,
            "lateral_movement_indicators": any("unexpected parent" in " ".join(p.get("risk_flags", [])).lower() for p in procs),
        }
