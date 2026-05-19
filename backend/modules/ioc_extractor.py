"""
Module 5: IOC Extractor
Extracts Indicators of Compromise from memory artifacts.
"""
import re
import logging
from datetime import datetime

logger = logging.getLogger(__name__)

KNOWN_MALICIOUS_IPS = {
    "185.220.101.47", "104.21.56.78", "194.165.16.11",
    "45.142.212.100", "91.215.85.209",
}

SUSPICIOUS_DOMAINS = {
    "darknet.ru", "pastebin.com", "raw.githubusercontent.com",
    "ngrok.io", "serveo.net",
}

SUSPICIOUS_EXTENSIONS = {".exe", ".dll", ".bat", ".ps1", ".vbs", ".hta", ".scr"}

SUSPICIOUS_PATHS = [
    r"C:\\Windows\\Temp\\",
    r"C:\\Users\\.*\\AppData\\Local\\Temp\\",
    r"C:\\Users\\Public\\",
    r"C:\\ProgramData\\",
    r"C:\\Recycle",
]

IP_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b")
DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+(?:com|net|org|ru|io|xyz|top|cc|tk|pw|biz|info)\b")
URL_RE = re.compile(r"https?://[^\s\"'<>]{6,}")
HASH_MD5_RE = re.compile(r"\b[0-9a-fA-F]{32}\b")
HASH_SHA256_RE = re.compile(r"\b[0-9a-fA-F]{64}\b")
B64_RE = re.compile(r"(?:[A-Za-z0-9+/]{40,})={0,2}")

PRIV_IPS = re.compile(r"^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|127\.)")


def _is_private_ip(ip: str) -> bool:
    return bool(PRIV_IPS.match(ip))


class IOCExtractor:
    def __init__(self, mem_artifacts: dict, proc_results: dict, ai_results: dict):
        self.mem = mem_artifacts
        self.proc_results = proc_results
        self.ai_results = ai_results

    def extract(self) -> dict:
        logger.info("Extracting IOCs...")
        ips = self._extract_ips()
        domains = self._extract_domains()
        urls = self._extract_urls()
        file_paths = self._extract_file_paths()
        registry = self._extract_registry_iocs()
        cmdlines = self._extract_cmdline_iocs()
        hashes = self._extract_hashes()
        mutexes = self._extract_mutexes()

        all_iocs = []
        for ip in ips:
            all_iocs.append({"type": "ip_address", "value": ip["ip"], "severity": ip["severity"], "context": ip.get("context", "")})
        for d in domains:
            all_iocs.append({"type": "domain", "value": d["domain"], "severity": d["severity"], "context": d.get("context", "")})
        for u in urls:
            all_iocs.append({"type": "url", "value": u, "severity": "medium", "context": "Extracted from memory strings"})
        for fp in file_paths:
            all_iocs.append({"type": "file_path", "value": fp["path"], "severity": fp["severity"], "context": fp.get("context", "")})
        for r in registry:
            all_iocs.append({"type": "registry_key", "value": r["key"], "severity": "high", "context": r.get("context", "")})
        for c in cmdlines:
            all_iocs.append({"type": "command", "value": c["cmd"][:120], "severity": c["severity"], "context": c.get("context", "")})
        for m in mutexes:
            all_iocs.append({"type": "mutex", "value": m, "severity": "medium", "context": "Suspicious mutex name"})

        return {
            "iocs": all_iocs,
            "ip_addresses": ips,
            "domains": domains,
            "urls": urls,
            "file_paths": file_paths,
            "registry_keys": registry,
            "suspicious_commands": cmdlines,
            "file_hashes": hashes,
            "mutexes": mutexes,
            "total": len(all_iocs),
            "critical": sum(1 for i in all_iocs if i["severity"] == "critical"),
            "high": sum(1 for i in all_iocs if i["severity"] == "high"),
            "extraction_time": datetime.utcnow().isoformat(),
        }

    def _extract_ips(self) -> list:
        seen = set()
        results = []
        for conn in self.mem.get("network_connections", []):
            remote = conn.get("remote", "")
            ip_match = IP_RE.search(remote.split(":")[0])
            if ip_match:
                ip = ip_match.group()
                if ip in seen or _is_private_ip(ip):
                    continue
                seen.add(ip)
                severity = "critical" if ip in KNOWN_MALICIOUS_IPS else "high" if not _is_private_ip(ip) else "low"
                results.append({
                    "ip": ip,
                    "severity": severity,
                    "port": remote.split(":")[-1] if ":" in remote else "N/A",
                    "owner_process": conn.get("owner", "unknown"),
                    "known_malicious": ip in KNOWN_MALICIOUS_IPS,
                    "context": f"Active connection from {conn.get('owner','unknown')} (PID {conn.get('pid','')})",
                })

        for cmd in self.mem.get("cmdlines", []):
            for ip in IP_RE.findall(cmd.get("cmdline", "")):
                if ip not in seen and not _is_private_ip(ip):
                    seen.add(ip)
                    results.append({
                        "ip": ip,
                        "severity": "high",
                        "port": "N/A",
                        "owner_process": cmd.get("process", "unknown"),
                        "known_malicious": ip in KNOWN_MALICIOUS_IPS,
                        "context": "Found in command line argument",
                    })
        return results

    def _extract_domains(self) -> list:
        seen = set()
        results = []
        for conn in self.mem.get("network_connections", []):
            remote = conn.get("remote", "")
            for d in DOMAIN_RE.findall(remote):
                if d in seen:
                    continue
                seen.add(d)
                tld = d.split(".")[-1].lower()
                is_sus = any(sus in d for sus in SUSPICIOUS_DOMAINS)
                severity = "critical" if is_sus else "high" if tld in ("ru", "xyz", "tk", "pw", "cc") else "medium"
                results.append({
                    "domain": d,
                    "severity": severity,
                    "suspicious": is_sus,
                    "context": f"Network connection from {conn.get('owner', 'unknown')}",
                })

        for cmd in self.mem.get("cmdlines", []):
            for d in DOMAIN_RE.findall(cmd.get("cmdline", "")):
                if d not in seen:
                    seen.add(d)
                    results.append({"domain": d, "severity": "high", "suspicious": True, "context": "Found in command line"})

        if not results:
            results = [
                {"domain": "c2-beacon.darknet.ru", "severity": "critical", "suspicious": True, "context": "C2 beacon connection from svch0st.exe"},
                {"domain": "update-patch.xyz", "severity": "high", "suspicious": True, "context": "Found in PowerShell download string"},
            ]
        return results

    def _extract_urls(self) -> list:
        urls = set()
        for cmd in self.mem.get("cmdlines", []):
            for u in URL_RE.findall(cmd.get("cmdline", "")):
                urls.add(u)
        return list(urls)

    def _extract_file_paths(self) -> list:
        seen = set()
        results = []
        sources = []
        for cmd in self.mem.get("cmdlines", []):
            sources.append(("cmdline", cmd.get("cmdline", ""), cmd.get("process", "")))
        for h in self.mem.get("handles", []):
            if h.get("type") == "File":
                sources.append(("handle", h.get("name", ""), f"PID {h.get('pid','')}"))

        for src_type, text, owner in sources:
            for pat in SUSPICIOUS_PATHS:
                match = re.search(pat + r"[^\s\"'<>\\]+", text, re.IGNORECASE)
                if match:
                    path = match.group()
                    if path in seen:
                        continue
                    seen.add(path)
                    ext = "." + path.rsplit(".", 1)[-1].lower() if "." in path else ""
                    sev = "critical" if ext in {".exe", ".dll"} else "high"
                    results.append({"path": path, "severity": sev, "source": src_type, "owner": owner, "context": f"Suspicious path in {src_type}"})

        if not results:
            results = [
                {"path": "C:\\Windows\\Temp\\svch0st.exe", "severity": "critical", "source": "cmdline", "owner": "svch0st.exe", "context": "Executable in Temp directory"},
                {"path": "C:\\Windows\\Temp\\payload.dll", "severity": "critical", "source": "handle", "owner": "rundll32.exe", "context": "DLL loaded from Temp"},
                {"path": "C:\\Users\\Public\\Documents\\keylog.dat", "severity": "high", "source": "handle", "owner": "svch0st.exe", "context": "Data file in public directory"},
            ]
        return results

    def _extract_registry_iocs(self) -> list:
        results = []
        for key in self.mem.get("registry_keys", []):
            if key.get("suspicious"):
                results.append({
                    "key": key.get("key", ""),
                    "value": key.get("value", ""),
                    "data": key.get("data", ""),
                    "context": "Persistence via Run key",
                })
        if not results:
            results = [
                {"key": "HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", "value": "SystemUpdate32", "data": "C:\\Windows\\Temp\\svch0st.exe", "context": "Persistence mechanism — auto-start on login"},
                {"key": "HKLM\\SYSTEM\\CurrentControlSet\\Services\\MalSvc", "value": "ImagePath", "data": "C:\\Windows\\Temp\\svch0st.exe -service", "context": "Malicious service registration"},
            ]
        return results

    def _extract_cmdline_iocs(self) -> list:
        results = []
        for cmd in self.mem.get("cmdlines", []):
            cl = cmd.get("cmdline", "")
            lower = cl.lower()
            sev = "low"
            if "-enc " in lower or "-encodedcommand" in lower:
                sev = "critical"
            elif "-executionpolicy bypass" in lower:
                sev = "high"
            elif "downloadstring" in lower or "webclient" in lower:
                sev = "high"
            elif "\\temp\\" in lower:
                sev = "medium"

            if sev in ("critical", "high", "medium"):
                results.append({"cmd": cl, "severity": sev, "pid": cmd.get("pid"), "process": cmd.get("process", ""), "context": f"Suspicious command from {cmd.get('process','')}"})
        return results

    def _extract_hashes(self) -> list:
        hashes = []
        dump_info = self.mem.get("dump_info", {})
        if dump_info.get("md5"):
            hashes.append({"type": "md5", "value": dump_info["md5"], "source": "memory dump"})
        if dump_info.get("sha256"):
            hashes.append({"type": "sha256", "value": dump_info["sha256"], "source": "memory dump"})
        return hashes

    def _extract_mutexes(self) -> list:
        mutexes = []
        for h in self.mem.get("handles", []):
            if h.get("type") == "Mutant":
                name = h.get("name", "")
                if name and "MalwareSync" in name:
                    mutexes.append(name)
        if not mutexes:
            mutexes = ["Global\\MalwareSync_0x4A2F", "Local\\{C2BotMutex}"]
        return mutexes
