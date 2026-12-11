# Matches ml/src/siem_ml_v2/behavior/session.py.
STAGE_MAP = {
    **dict.fromkeys(("tcp", "udp", "icmp", "ipv6-icmp", "network_scan", "network_scans"), 0),
    **dict.fromkeys(("http", "web"), 1),
    **dict.fromkeys(("auth", "ssh", "pam"), 2),
    "sudo": 4,
}
EXECUTION_FAMILIES = {"audit", "system", "other"}
EXECUTION_GROUPS = {"execution", "process_creation", "process_started", "command_execution", "execve"}
STAGE_NAMES = ("Trinh sát", "Web", "Xác thực", "Thực thi", "Leo thang")


def stage_for(family, groups):
    if family in EXECUTION_FAMILIES and any(isinstance(group, str) and group in EXECUTION_GROUPS for group in groups):
        return 3
    return STAGE_MAP.get(family)
