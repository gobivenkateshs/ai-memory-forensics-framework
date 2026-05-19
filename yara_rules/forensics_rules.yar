/*
    Sample YARA Rules for AI Memory Forensics Framework
    These are educational/detection rules for defensive forensics use.
    Place additional .yar files in this directory to extend scanning coverage.
*/

rule Suspicious_PowerShell_Encoded {
    meta:
        description = "Detects encoded PowerShell execution commonly used by malware"
        author = "MemForensics Framework"
        severity = "high"
        reference = "MITRE T1027"
    strings:
        $e1 = "-EncodedCommand" nocase
        $e2 = "-enc " nocase
        $e3 = "-ExecutionPolicy Bypass" nocase
        $e4 = "IEX(" nocase
        $e5 = "Invoke-Expression" nocase
        $e6 = "DownloadString(" nocase
    condition:
        2 of them
}

rule Process_Hollowing_MZ_Header {
    meta:
        description = "Detects MZ headers in unexpected memory regions (process hollowing indicator)"
        author = "MemForensics Framework"
        severity = "critical"
        reference = "MITRE T1055.012"
    strings:
        $mz = { 4D 5A }
        $pe = "PE\x00\x00"
        $rwx = "PAGE_EXECUTE_READWRITE"
    condition:
        $mz at 0 and ($pe or $rwx)
}

rule Credential_Dumping_Strings {
    meta:
        description = "Detects strings associated with credential dumping tools"
        author = "MemForensics Framework"
        severity = "critical"
        reference = "MITRE T1003"
    strings:
        $s1 = "sekurlsa" nocase
        $s2 = "lsadump" nocase
        $s3 = "mimikatz" nocase
        $s4 = "wdigest" nocase
        $s5 = "logonpasswords" nocase
        $s6 = "kerberos::list" nocase
    condition:
        2 of them
}

rule CobaltStrike_Beacon_Indicators {
    meta:
        description = "Detects Cobalt Strike beacon memory patterns"
        author = "MemForensics Framework"
        severity = "critical"
        reference = "MITRE T1055"
    strings:
        $s1 = "ReflectiveLoader" nocase
        $s2 = "beacon" nocase
        $s3 = "%02d/%02d/%02d %02d:%02d:%02d"
        $s4 = "VirtualAllocEx" nocase
        $s5 = "WriteProcessMemory" nocase
    condition:
        3 of them
}

rule Ransomware_Generic_Indicators {
    meta:
        description = "Generic ransomware behavioral indicators"
        author = "MemForensics Framework"
        severity = "critical"
        reference = "MITRE T1486"
    strings:
        $e1 = ".encrypted" nocase
        $e2 = ".locked" nocase
        $e3 = ".crypted" nocase
        $m1 = "YOUR FILES HAVE BEEN ENCRYPTED" nocase
        $m2 = "BITCOIN" nocase
        $m3 = "DECRYPT" nocase
        $m4 = "RANSOM" nocase
        $m5 = "HOW TO RECOVER" nocase
    condition:
        1 of ($e*) and 2 of ($m*)
}

rule Suspicious_Network_Strings {
    meta:
        description = "Detects suspicious network communication strings"
        author = "MemForensics Framework"
        severity = "high"
        reference = "MITRE T1071"
    strings:
        $s1 = "InternetOpenUrlA" nocase
        $s2 = "HttpSendRequest" nocase
        $s3 = "WinHttpOpen" nocase
        $s4 = "URLDownloadToFile" nocase
        $s5 = "socket" nocase
        $b64 = /[A-Za-z0-9+\/]{60,}={0,2}/
    condition:
        3 of ($s*) or ($b64 and 2 of ($s*))
}

rule Keylogger_Indicators {
    meta:
        description = "Detects common keylogger API strings"
        author = "MemForensics Framework"
        severity = "high"
        reference = "MITRE T1056.001"
    strings:
        $s1 = "SetWindowsHookEx" nocase
        $s2 = "GetAsyncKeyState" nocase
        $s3 = "GetForegroundWindow" nocase
        $s4 = "keylog" nocase
        $s5 = "GetKeyState" nocase
    condition:
        2 of them
}

rule Persistence_Registry_Run {
    meta:
        description = "Detects registry run key manipulation for persistence"
        author = "MemForensics Framework"
        severity = "high"
        reference = "MITRE T1547.001"
    strings:
        $r1 = "CurrentVersion\\Run" nocase
        $r2 = "CurrentVersion\\RunOnce" nocase
        $r3 = "CurrentVersion\\RunServices" nocase
        $api1 = "RegSetValueEx" nocase
        $api2 = "RegCreateKey" nocase
    condition:
        1 of ($r*) and 1 of ($api*)
}

rule Temp_Directory_Execution {
    meta:
        description = "Detects executables running from temporary directories"
        author = "MemForensics Framework"
        severity = "medium"
        reference = "MITRE T1036"
    strings:
        $t1 = "\\Temp\\" nocase
        $t2 = "\\AppData\\Local\\Temp\\" nocase
        $t3 = "\\Users\\Public\\" nocase
        $t4 = "\\ProgramData\\" nocase
        $exe = ".exe" nocase
        $dll = ".dll" nocase
    condition:
        1 of ($t*) and (1 of ($exe, $dll))
}

rule AntiAnalysis_VM_Detection {
    meta:
        description = "Detects anti-analysis and VM detection techniques"
        author = "MemForensics Framework"
        severity = "medium"
        reference = "MITRE T1497"
    strings:
        $s1 = "VMware" nocase
        $s2 = "VirtualBox" nocase
        $s3 = "IsDebuggerPresent" nocase
        $s4 = "CheckRemoteDebuggerPresent" nocase
        $s5 = "NtQueryInformationProcess" nocase
        $s6 = "VBOX" nocase
        $s7 = "QEMU" nocase
    condition:
        2 of them
}
