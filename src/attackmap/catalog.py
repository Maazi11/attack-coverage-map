"""Small, hand-maintained ATT&CK Enterprise catalog: the techniques this portfolio maps plus a
list of priority gaps. Names and tactics follow ATT&CK Enterprise (v15+). Keep it small and
correct rather than large; unknown IDs are reported instead of guessed."""
from __future__ import annotations

TACTICS = [
    ("reconnaissance", "Reconnaissance"), ("resource-development", "Resource Development"),
    ("initial-access", "Initial Access"), ("execution", "Execution"), ("persistence", "Persistence"),
    ("privilege-escalation", "Privilege Escalation"), ("defense-evasion", "Defense Evasion"),
    ("credential-access", "Credential Access"), ("discovery", "Discovery"), ("lateral-movement", "Lateral Movement"),
    ("collection", "Collection"), ("command-and-control", "Command and Control"), ("exfiltration", "Exfiltration"),
    ("impact", "Impact"),
]

_R, _RD, _IA, _EX, _PE, _PR, _DE, _CA, _DI, _LM, _C2, _EF, _IM = (
    "reconnaissance", "resource-development", "initial-access", "execution", "persistence", "privilege-escalation",
    "defense-evasion", "credential-access", "discovery", "lateral-movement", "command-and-control", "exfiltration",
    "impact")

TECHNIQUES: dict[str, tuple[str, tuple[str, ...]]] = {
    "T1003": ("OS Credential Dumping", (_CA,)),
    "T1003.001": ("OS Credential Dumping: LSASS Memory", (_CA,)),
    "T1021.001": ("Remote Services: Remote Desktop Protocol", (_LM,)),
    "T1021.002": ("Remote Services: SMB/Windows Admin Shares", (_LM,)),
    "T1021.004": ("Remote Services: SSH", (_LM,)),
    "T1027": ("Obfuscated Files or Information", (_DE,)),
    "T1033": ("System Owner/User Discovery", (_DI,)),
    "T1036": ("Masquerading", (_DE,)),
    "T1040": ("Network Sniffing", (_CA, _DI)),
    "T1041": ("Exfiltration Over C2 Channel", (_EF,)),
    "T1046": ("Network Service Discovery", (_DI,)),
    "T1047": ("Windows Management Instrumentation", (_EX,)),
    "T1048": ("Exfiltration Over Alternative Protocol", (_EF,)),
    "T1048.003": ("Exfiltration Over Alternative Protocol: Unencrypted Non-C2 Protocol", (_EF,)),
    "T1053": ("Scheduled Task/Job", (_EX, _PE, _PR)),
    "T1053.005": ("Scheduled Task/Job: Scheduled Task", (_EX, _PE, _PR)),
    "T1055": ("Process Injection", (_DE, _PR)),
    "T1059": ("Command and Scripting Interpreter", (_EX,)),
    "T1059.001": ("Command and Scripting Interpreter: PowerShell", (_EX,)),
    "T1070": ("Indicator Removal", (_DE,)),
    "T1070.001": ("Indicator Removal: Clear Windows Event Logs", (_DE,)),
    "T1071.001": ("Application Layer Protocol: Web Protocols", (_C2,)),
    "T1071.004": ("Application Layer Protocol: DNS", (_C2,)),
    "T1078": ("Valid Accounts", (_DE, _PE, _PR, _IA)),
    "T1087": ("Account Discovery", (_DI,)),
    "T1087.002": ("Account Discovery: Domain Account", (_DI,)),
    "T1098": ("Account Manipulation", (_PE, _PR)),
    "T1105": ("Ingress Tool Transfer", (_C2,)),
    "T1110": ("Brute Force", (_CA,)),
    "T1110.001": ("Brute Force: Password Guessing", (_CA,)),
    "T1110.003": ("Brute Force: Password Spraying", (_CA,)),
    "T1112": ("Modify Registry", (_DE, _PE)),
    "T1136.001": ("Create Account: Local Account", (_PE,)),
    "T1140": ("Deobfuscate/Decode Files or Information", (_DE,)),
    "T1204.002": ("User Execution: Malicious File", (_EX,)),
    "T1218.011": ("System Binary Proxy Execution: Rundll32", (_DE,)),
    "T1482": ("Domain Trust Discovery", (_DI,)),
    "T1486": ("Data Encrypted for Impact", (_IM,)),
    "T1490": ("Inhibit System Recovery", (_IM,)),
    "T1543.003": ("Create or Modify System Process: Windows Service", (_PE, _PR)),
    "T1547.001": ("Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder", (_PE, _PR)),
    "T1548.003": ("Abuse Elevation Control Mechanism: Sudo and Sudo Caching", (_PR, _DE)),
    "T1550.002": ("Use Alternate Authentication Material: Pass the Hash", (_DE, _LM)),
    "T1552": ("Unsecured Credentials", (_CA,)),
    "T1558.003": ("Steal or Forge Kerberos Tickets: Kerberoasting", (_CA,)),
    "T1562": ("Impair Defenses", (_DE,)),
    "T1562.001": ("Impair Defenses: Disable or Modify Tools", (_DE,)),
    "T1566": ("Phishing", (_IA,)),
    "T1566.001": ("Phishing: Spearphishing Attachment", (_IA,)),
    "T1566.002": ("Phishing: Spearphishing Link", (_IA,)),
    "T1567": ("Exfiltration Over Web Service", (_EF,)),
    "T1569.002": ("System Services: Service Execution", (_EX,)),
    "T1573": ("Encrypted Channel", (_C2,)),
    "T1583.001": ("Acquire Infrastructure: Domains", (_RD,)),
    "T1585.002": ("Establish Accounts: Email Accounts", (_RD,)),
    "T1595": ("Active Scanning", (_R,)),
    "T1595.001": ("Active Scanning: Scanning IP Blocks", (_R,)),
    "T1598.003": ("Phishing for Information: Spearphishing Link", (_R,)),
    "T1656": ("Impersonation", (_DE,)),
}

# Techniques the next lab projects (Wazuh + Active Directory) are planned to cover.
# A planning list for this portfolio, not a ranking of real-world prevalence.
PRIORITY_GAPS = ["T1558.003", "T1550.002", "T1021.002", "T1047", "T1569.002", "T1543.003", "T1547.001",
                 "T1053.005", "T1112", "T1055", "T1036", "T1482", "T1486", "T1567"]


def name(tid: str) -> str:
    return TECHNIQUES.get(tid, ("(not in catalog)", ()))[0]


def tactics(tid: str) -> tuple[str, ...]:
    if tid in TECHNIQUES:
        return TECHNIQUES[tid][1]
    parent = tid.split(".")[0]
    return TECHNIQUES.get(parent, ("", ()))[1]


def parent(tid: str) -> str:
    return tid.split(".")[0]
