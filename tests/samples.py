"""Synthetic events for the detection rules, shared by the tests of the conversions and of the Wazuh
rules. They are made up here, with the field names of the field-check evidence: they show that a
query or rule says what it means, and are not evidence of a detection."""

from __future__ import annotations

import json
from typing import Any

SYSMON = "Microsoft-Windows-Sysmon/Operational"
SYSTEM32 = "C:\\Windows\\System32\\"
POWERSHELL = SYSTEM32 + "WindowsPowerShell\\v1.0\\powershell.exe"
RUN_KEY = "HKU\\S-1-5-21-0-0-0-1001\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Sample"

# Sigma field -> the field of an Elastic Agent event (docs/lab/field-check.md). Written out here,
# not taken from the pipelines, so that a wrong pipeline cannot agree with itself.
ELASTIC_FIELDS = {
    "Image": "process.executable",
    "SourceImage": "process.executable",
    "CommandLine": "process.command_line",
    "OriginalFileName": "process.pe.original_file_name",
    "TargetObject": "registry.path",
    "Details": "registry.data.strings",
    "TargetImage": "winlog.event_data.TargetImage",
    "GrantedAccess": "winlog.event_data.GrantedAccess",
    "LogonType": "winlog.event_data.LogonType",
}
DATASETS = {
    SYSMON: "windows.sysmon_operational",
    "Security": "system.security",
    "System": "system.system",
}


def splunk_event(channel: str, event_id: int, provider: str, **data: str) -> dict[str, str]:
    return {
        "index": "soclab",
        "source": f"XmlWinEventLog:{channel}",
        "EventCode": str(event_id),
        "Name": provider,
        **data,
    }


def elastic_event(channel: str, event_id: int, provider: str, **data: str) -> dict[str, str]:
    return {
        "data_stream.dataset": DATASETS[channel],
        "winlog.channel": channel,
        "event.code": str(event_id),
        "winlog.provider_name": provider,
        **{ELASTIC_FIELDS[name]: value for name, value in data.items()},
    }


def wazuh_event(channel: str, event_id: int, provider: str, **data: str) -> dict[str, str]:
    """Wazuh starts names with a lower-case letter and keeps the JSON escapes of text values. A
    process event always has an original file name; by default it is the name of the image."""
    if "Image" in data and "CommandLine" in data and "OriginalFileName" not in data:
        data["OriginalFileName"] = data["Image"].rpartition("\\")[2]
    return {
        "win.system.eventID": str(event_id),
        "win.system.channel": channel,
        "win.system.providerName": provider,
        **{
            f"win.eventdata.{name[0].lower()}{name[1:]}": json.dumps(value)[1:-1]
            for name, value in data.items()
        },
    }


def process(image: str, command: str, original: str | None = None) -> Any:
    data = {"Image": image, "CommandLine": command}
    if original is not None:
        data["OriginalFileName"] = original
    return SYSMON, 1, "Microsoft-Windows-Sysmon", data


def access(source: str, mask: str, target: str = SYSTEM32 + "lsass.exe") -> Any:
    data = {"SourceImage": source, "TargetImage": target, "GrantedAccess": mask}
    return SYSMON, 10, "Microsoft-Windows-Sysmon", data


def registry(target: str, event_id: int = 13) -> Any:
    data = {"TargetObject": target, "Details": "C:\\Path\\Sample.exe"}
    return SYSMON, event_id, "Microsoft-Windows-Sysmon", data


def security(event_id: int, **data: str) -> Any:
    return "Security", event_id, "Microsoft-Windows-Security-Auditing", data


ENCODED = "t1059_001_powershell_encoded_command"
NET = "t1136_001_net_user_add"
RUN = "t1547_001_run_key_set"
SCHTASKS = "t1053_005_schtasks_create"
LSASS = "t1003_001_lsass_access"
COMSVCS = "t1003_001_comsvcs_minidump"
WEVTUTIL = "t1685_005_wevtutil_clear"
SYSTEM_CLEARED = "t1685_005_system_log_cleared"
BASE64 = "VwByAGkAdABlAA=="
DEFENDER = "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4\\MsMpEng.exe"
WAZUH_AGENT = "C:\\Program Files (x86)\\ossec-agent\\wazuh-agent.exe"
DUMP = f'"{SYSTEM32}rundll32.exe" {SYSTEM32}comsvcs.dll, MiniDump 640 C:\\Temp\\a.dmp full'

# (rule, event, does the rule match). The first line of each group is the shape of the Atomic test.
SAMPLES: list[tuple[str, Any, bool]] = [
    (ENCODED, process(POWERSHELL, f"powershell.exe  -e  {BASE64}"), True),
    (ENCODED, process(POWERSHELL.upper(), f"POWERSHELL -ENC {BASE64}"), True),
    (ENCODED, process(POWERSHELL, f"powershell -nop -EncodedCommand {BASE64}"), True),
    (ENCODED, process("C:\\Temp\\a.exe", f"a.exe -ec {BASE64}", "PowerShell.EXE"), True),
    (ENCODED, process(POWERSHELL, "powershell -ExecutionPolicy Bypass -File a.ps1"), False),
    (ENCODED, process(POWERSHELL, "powershell Get-Content a -Encoding utf8"), False),
    (ENCODED, process(SYSTEM32 + "cmd.exe", f"cmd /c powershell -e {BASE64}"), False),
    (NET, process(SYSTEM32 + "net.exe", 'net  user /add "T1136.001_CMD" "x"', "net.exe"), True),
    (NET, process(SYSTEM32 + "net1.exe", SYSTEM32 + "net1  USER sample x /ADD"), True),
    (NET, process("C:\\Temp\\n.exe", "n user sample x /add", "NET1.EXE"), True),
    (NET, process(SYSTEM32 + "net.exe", "net user sample x /add /domain"), False),
    (NET, process(SYSTEM32 + "net.exe", "net user sample"), False),
    (NET, process(SYSTEM32 + "dotnet.exe", "dotnet user x /add"), False),
    (RUN, registry(RUN_KEY), True),
    (RUN, registry(RUN_KEY.replace("Software", "SOFTWARE").replace("Run\\", "RUN\\")), True),
    (RUN, registry(RUN_KEY.replace("\\Run\\", "\\RunOnce\\")), True),
    (RUN, registry(RUN_KEY.replace("\\Run\\", "\\Policies\\Explorer\\Run\\")), True),
    (RUN, registry(RUN_KEY.replace("\\Run\\", "\\RunMRU\\")), False),
    (RUN, registry(RUN_KEY, event_id=12), False),
    (SCHTASKS, process(SYSTEM32 + "schtasks.exe", "SCHTASKS  /Create /SC ONCE /TN spawn"), True),
    (SCHTASKS, process("C:\\Temp\\s.exe", "s -create /tn a", "schtasks.exe"), True),
    (SCHTASKS, process(SYSTEM32 + "schtasks.exe", "schtasks /query"), False),
    (LSASS, access(SYSTEM32 + "rundll32.exe", "0x1fffff"), True),
    (LSASS, access("C:\\Temp\\a.exe", "0x1FFFFF", "c:\\windows\\system32\\LSASS.EXE"), True),
    (LSASS, access("C:\\Temp\\a.exe", "0x1010"), True),
    (LSASS, access("C:\\Temp\\a.exe", "0x1000"), False),
    (LSASS, access("C:\\Temp\\a.exe", "0x1010", SYSTEM32 + "svchost.exe"), False),
    (LSASS, access("C:\\WINDOWS\\system32\\csrss.exe", "0x1fffff"), False),
    (LSASS, access("C:\\Temp\\csrss.exe", "0x1fffff"), True),
    (LSASS, access(DEFENDER, "0x1010"), False),
    (LSASS, access(WAZUH_AGENT, "0x1fffff"), False),
    (LSASS, access(WAZUH_AGENT.replace(" (x86)", ""), "0x1fffff"), True),
    (COMSVCS, process(SYSTEM32 + "rundll32.exe", DUMP), True),
    (COMSVCS, process(SYSTEM32 + "rundll32.exe", "rundll32 COMSVCS.DLL,#24 640 a full"), True),
    (COMSVCS, process("C:\\Temp\\r.exe", "r comsvcs.dll #+24 640 a", "RUNDLL32.EXE"), True),
    (COMSVCS, process(SYSTEM32 + "rundll32.exe", "rundll32 comsvcs.dll,Other"), False),
    (WEVTUTIL, process(SYSTEM32 + "wevtutil.exe", "wevtutil  cl Security"), True),
    (WEVTUTIL, process(SYSTEM32 + "wevtutil.exe", "WEVTUTIL CLEAR-LOG System"), True),
    (WEVTUTIL, process(SYSTEM32 + "wevtutil.exe", "wevtutil gl Security"), False),
    ("t1110_001_failed_network_logon", security(4625, LogonType="3"), True),
    ("t1110_001_failed_network_logon", security(4625, LogonType="2"), False),
    ("t1110_001_failed_network_logon", security(4624, LogonType="3"), False),
    ("t1136_001_local_account_created", security(4720), True),
    ("t1136_001_local_account_created", security(4726), False),
    ("t1053_005_task_registered", security(4698), True),
    ("t1053_005_task_registered", security(4699), False),
    ("t1685_005_security_log_cleared", security(1102), True),
    ("t1685_005_security_log_cleared", security(1100), False),
    (SYSTEM_CLEARED, ("System", 104, "Microsoft-Windows-Eventlog", {}), True),
    (SYSTEM_CLEARED, ("System", 104, "Other-Provider", {}), False),
    (SYSTEM_CLEARED, ("Security", 104, "Microsoft-Windows-Eventlog", {}), False),
]
