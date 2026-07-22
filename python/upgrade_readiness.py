#!/usr/bin/env python3
"""
upgrade_readiness.py

Enterprise macOS major-upgrade readiness checker for Jamf-managed Macs.

This script:
- Does NOT install or trigger macOS updates.
- Does NOT permanently block macOS updates.
- Evaluates whether a Mac is ready for a major macOS upgrade.
- Produces text and JSON reports.
- Can return a Jamf Extension Attribute result.

Examples:
    sudo python3 upgrade_readiness.py

    sudo python3 upgrade_readiness.py \
        --approved-major 16 \
        --minimum-free-gb 40 \
        --require-app "/Applications/Microsoft Outlook.app" \
        --require-app "/Applications/CrowdStrike Falcon.app"

    sudo python3 upgrade_readiness.py --json

    sudo python3 upgrade_readiness.py --extension-attribute

Exit codes:
    0 = READY
    1 = REVIEW REQUIRED
    2 = BLOCKED
    3 = SCRIPT ERROR
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import platform
import re
import shutil
import subprocess
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Iterable, Optional


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

PROFILES = Path("/usr/bin/profiles")
SOFTWAREUPDATE = Path("/usr/sbin/softwareupdate")
FDESETUP = Path("/usr/bin/fdesetup")
DISKUTIL = Path("/usr/sbin/diskutil")
SYSTEM_EXTENSIONS_CTL = Path("/usr/bin/systemextensionsctl")
KMUTIL = Path("/usr/bin/kmutil")
TMUTIL = Path("/usr/bin/tmutil")
JAMF = Path("/usr/local/bin/jamf")
JAMF_LOG = Path("/var/log/jamf.log")
SW_VERS = Path("/usr/bin/sw_vers")
SCUTIL = Path("/usr/sbin/scutil")
LOG_COMMAND = Path("/usr/bin/log")
CSRUTIL = Path("/usr/bin/csrutil")
IOREG = Path("/usr/sbin/ioreg")
PMSET = Path("/usr/bin/pmset")
SYSTEM_PROFILER = Path("/usr/sbin/system_profiler")

WORK_DIR = Path("/tmp/upgrade_readiness")
TEXT_REPORT = WORK_DIR / "upgrade_readiness.txt"
JSON_REPORT = WORK_DIR / "upgrade_readiness.json"
PROFILE_DUMP = WORK_DIR / "configuration_profiles.txt"
SOFTWARE_UPDATE_DUMP = WORK_DIR / "software_updates.txt"
UPDATE_LOG_DUMP = WORK_DIR / "software_update_logs.txt"

DEFAULT_MINIMUM_FREE_GB = 35.0
DEFAULT_BACKUP_MAX_AGE_HOURS = 168
DEFAULT_MINIMUM_BATTERY_PERCENT = 50

DEFERRAL_KEYS = (
    "MajorPeriodInDays",
    "MinorPeriodInDays",
    "SystemPeriodInDays",
    "forceDelayedSoftwareUpdates",
    "enforcedSoftwareUpdateMajorOSDeferredInstallDelay",
    "enforcedSoftwareUpdateMinorOSDeferredInstallDelay",
    "enforcedSoftwareUpdateNonOSDeferredInstallDelay",
    "enforcedSoftwareUpdateDelay",
)

SECURITY_PRODUCTS = {
    "CrowdStrike Falcon": [
        Path("/Applications/Falcon.app"),
        Path("/Applications/CrowdStrike Falcon.app"),
        Path("/Library/CS/falcond"),
    ],
    "Microsoft Defender": [
        Path("/Applications/Microsoft Defender.app"),
        Path("/Library/Application Support/Microsoft/Defender"),
    ],
    "SentinelOne": [
        Path("/Applications/SentinelOne"),
        Path("/Library/Sentinel"),
    ],
    "Carbon Black": [
        Path("/Applications/VMware Carbon Black Cloud.app"),
        Path("/Library/Extensions/CbDefenseSensor.kext"),
    ],
    "Jamf Protect": [
        Path("/Applications/Jamf Protect.app"),
        Path("/Library/Application Support/JamfProtect"),
    ],
}

VPN_PRODUCTS = {
    "GlobalProtect": [
        Path("/Applications/GlobalProtect.app"),
        Path("/Library/Extensions/gp"),
    ],
    "Cisco Secure Client": [
        Path("/Applications/Cisco/Cisco Secure Client.app"),
        Path("/opt/cisco/secureclient"),
    ],
    "Zscaler": [
        Path("/Applications/Zscaler"),
        Path("/Library/Application Support/Zscaler"),
    ],
    "Netskope": [
        Path("/Applications/Netskope Client.app"),
        Path("/Library/Application Support/Netskope"),
    ],
}

CRITICAL_PROCESS_PATTERNS = (
    "Parallels",
    "VMware Fusion",
    "vmware-vmx",
    "VirtualBox",
    "UTM",
    "Xcode",
    "Final Cut Pro",
)

SUSPICIOUS_UPDATE_LOG_PATTERN = re.compile(
    r"error|failed|failure|denied|not permitted|insufficient|"
    r"missing bootstrap|authorization|volume owner|timed out|"
    r"system extension blocked|tcc denied",
    re.IGNORECASE,
)


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------

@dataclass
class CommandResult:
    returncode: int
    stdout: str
    stderr: str


@dataclass
class CheckResult:
    name: str
    status: str
    details: str
    points: int
    max_points: int
    evidence: list[str] = field(default_factory=list)


@dataclass
class ReadinessReport:
    generated_at: str
    hostname: str
    serial_number: str
    model_identifier: str
    current_macos: str
    current_build: str
    architecture: str
    approved_major: Optional[int]
    overall_status: str = "REVIEW REQUIRED"
    readiness_score: int = 0
    checks: list[CheckResult] = field(default_factory=list)

    @property
    def blocked_count(self) -> int:
        return sum(1 for item in self.checks if item.status == "BLOCKED")

    @property
    def review_count(self) -> int:
        return sum(1 for item in self.checks if item.status == "REVIEW")

    @property
    def passed_count(self) -> int:
        return sum(1 for item in self.checks if item.status == "PASS")

    @property
    def total_points(self) -> int:
        return sum(item.points for item in self.checks)

    @property
    def maximum_points(self) -> int:
        return sum(item.max_points for item in self.checks)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def run_command(
    command: list[str],
    *,
    timeout: int = 60,
    input_text: Optional[str] = None,
) -> CommandResult:
    try:
        completed = subprocess.run(
            command,
            input=input_text,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return CommandResult(
            completed.returncode,
            completed.stdout.strip(),
            completed.stderr.strip(),
        )
    except subprocess.TimeoutExpired as exc:
        stdout = exc.stdout or ""
        stderr = exc.stderr or ""
        if isinstance(stdout, bytes):
            stdout = stdout.decode(errors="replace")
        if isinstance(stderr, bytes):
            stderr = stderr.decode(errors="replace")
        return CommandResult(
            124,
            stdout.strip(),
            f"Command timed out. {stderr}".strip(),
        )
    except OSError as exc:
        return CommandResult(127, "", str(exc))


def executable(path: Path) -> bool:
    return path.exists() and os.access(path, os.X_OK)


def combined_output(result: CommandResult) -> str:
    return "\n".join(part for part in (result.stdout, result.stderr) if part)


def write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8", errors="replace")


def add_check(
    report: ReadinessReport,
    name: str,
    status: str,
    details: str,
    *,
    max_points: int = 5,
    evidence: Optional[Iterable[str]] = None,
) -> None:
    point_map = {
        "PASS": max_points,
        "REVIEW": max(0, max_points // 2),
        "BLOCKED": 0,
    }
    report.checks.append(
        CheckResult(
            name=name,
            status=status,
            details=details,
            points=point_map.get(status, 0),
            max_points=max_points,
            evidence=list(evidence or []),
        )
    )


def sw_vers_value(flag: str) -> str:
    result = run_command([str(SW_VERS), flag])
    return result.stdout or "Unknown"


def get_hostname() -> str:
    if executable(SCUTIL):
        result = run_command([str(SCUTIL), "--get", "ComputerName"])
        if result.stdout:
            return result.stdout
    return platform.node() or "Unknown"


def get_serial_number() -> str:
    result = run_command(
        [str(SYSTEM_PROFILER), "SPHardwareDataType"],
        timeout=45,
    )
    match = re.search(r"Serial Number.*:\s*(\S+)", result.stdout)
    return match.group(1) if match else "Unknown"


def get_model_identifier() -> str:
    result = run_command(
        [str(SYSTEM_PROFILER), "SPHardwareDataType"],
        timeout=45,
    )
    match = re.search(r"Model Identifier:\s*(\S+)", result.stdout)
    return match.group(1) if match else "Unknown"


def get_console_user() -> Optional[str]:
    if not executable(SCUTIL):
        return None

    result = run_command(
        [str(SCUTIL)],
        input_text="show State:/Users/ConsoleUser\n",
    )
    match = re.search(r"^\s*Name\s*:\s*(.+)$", result.stdout, re.MULTILINE)

    if not match:
        return None

    username = match.group(1).strip()

    if username in {"loginwindow", "_mbsetupuser", "root"}:
        return None

    return username


def parse_major_version(version: str) -> Optional[int]:
    match = re.match(r"^(\d+)", version)
    return int(match.group(1)) if match else None


# ---------------------------------------------------------------------------
# Readiness checks
# ---------------------------------------------------------------------------

def check_platform(report: ReadinessReport) -> None:
    if sys.platform != "darwin":
        add_check(
            report,
            "Platform",
            "BLOCKED",
            "This script must run on macOS.",
            max_points=5,
        )
        return

    add_check(
        report,
        "Platform",
        "PASS",
        f"macOS {report.current_macos} ({report.current_build}), "
        f"{report.architecture}.",
        max_points=5,
    )


def check_target_version(report: ReadinessReport) -> None:
    if report.approved_major is None:
        add_check(
            report,
            "Approved major version",
            "REVIEW",
            "No --approved-major value was supplied.",
            max_points=5,
            evidence=["Provide the major version approved by the testing team."],
        )
        return

    current_major = parse_major_version(report.current_macos)

    if current_major is None:
        add_check(
            report,
            "Approved major version",
            "REVIEW",
            "Unable to parse the installed macOS version.",
            max_points=5,
        )
    elif current_major > report.approved_major:
        add_check(
            report,
            "Approved major version",
            "BLOCKED",
            f"Installed macOS {current_major} is newer than the approved "
            f"major version {report.approved_major}.",
            max_points=5,
        )
    elif current_major == report.approved_major:
        add_check(
            report,
            "Approved major version",
            "PASS",
            f"The Mac is already running approved major version "
            f"{report.approved_major}.",
            max_points=5,
        )
    else:
        add_check(
            report,
            "Approved major version",
            "PASS",
            f"Installed major version {current_major}; approved target "
            f"is {report.approved_major}.",
            max_points=5,
        )


def check_free_space(
    report: ReadinessReport,
    minimum_gb: float,
) -> None:
    usage = shutil.disk_usage("/")
    free_gb = usage.free / (1024 ** 3)

    if free_gb >= minimum_gb:
        add_check(
            report,
            "Free disk space",
            "PASS",
            f"{free_gb:.1f} GB free; minimum is {minimum_gb:.1f} GB.",
            max_points=10,
        )
    else:
        add_check(
            report,
            "Free disk space",
            "BLOCKED",
            f"{free_gb:.1f} GB free; at least {minimum_gb:.1f} GB is required.",
            max_points=10,
        )


def check_memory(report: ReadinessReport, minimum_ram_gb: float) -> None:
    result = run_command(["/usr/sbin/sysctl", "-n", "hw.memsize"])
    try:
        ram_gb = int(result.stdout) / (1024 ** 3)
    except (ValueError, TypeError):
        add_check(
            report,
            "Installed memory",
            "REVIEW",
            "Unable to determine installed RAM.",
            max_points=5,
        )
        return

    if ram_gb >= minimum_ram_gb:
        add_check(
            report,
            "Installed memory",
            "PASS",
            f"{ram_gb:.1f} GB RAM installed.",
            max_points=5,
        )
    else:
        add_check(
            report,
            "Installed memory",
            "REVIEW",
            f"{ram_gb:.1f} GB RAM installed; recommended minimum is "
            f"{minimum_ram_gb:.1f} GB.",
            max_points=5,
        )


def check_power(report: ReadinessReport, minimum_battery_percent: int) -> None:
    result = run_command([str(PMSET), "-g", "batt"])
    output = combined_output(result)

    if "AC Power" in output:
        add_check(
            report,
            "Power source",
            "PASS",
            "The Mac is connected to AC power.",
            max_points=5,
        )
        return

    match = re.search(r"(\d+)%", output)
    if match:
        battery = int(match.group(1))
        if battery >= minimum_battery_percent:
            add_check(
                report,
                "Power source",
                "PASS",
                f"Battery is at {battery}%.",
                max_points=5,
            )
        else:
            add_check(
                report,
                "Power source",
                "BLOCKED",
                f"Battery is at {battery}%; connect AC power or charge above "
                f"{minimum_battery_percent}%.",
                max_points=5,
            )
    else:
        add_check(
            report,
            "Power source",
            "REVIEW",
            "Unable to determine battery or AC power state.",
            max_points=5,
            evidence=output.splitlines()[-5:],
        )


def check_mdm(report: ReadinessReport) -> None:
    if not executable(PROFILES):
        add_check(
            report,
            "MDM enrollment",
            "BLOCKED",
            "The profiles command was not found.",
            max_points=10,
        )
        return

    result = run_command([str(PROFILES), "status", "-type", "enrollment"])
    output = combined_output(result)

    if "MDM enrollment: Yes" not in output:
        add_check(
            report,
            "MDM enrollment",
            "BLOCKED",
            "Active MDM enrollment was not confirmed.",
            max_points=10,
            evidence=output.splitlines()[-10:],
        )
        return

    user_approved = "User Approved" in output
    ade = bool(
        re.search(
            r"Enrolled via (DEP|Automated Device Enrollment): Yes",
            output,
            re.IGNORECASE,
        )
    )

    evidence = [
        "User-approved MDM detected."
        if user_approved
        else "User-approved MDM was not explicitly reported.",
        "Automated Device Enrollment detected."
        if ade
        else "ADE enrollment was not detected.",
    ]

    add_check(
        report,
        "MDM enrollment",
        "PASS" if user_approved else "REVIEW",
        "MDM enrollment is active.",
        max_points=10,
        evidence=evidence,
    )


def check_jamf(report: ReadinessReport, max_log_age_hours: int = 24) -> None:
    if not executable(JAMF):
        add_check(
            report,
            "Jamf binary",
            "BLOCKED",
            f"Jamf binary was not found at {JAMF}.",
            max_points=8,
        )
        return

    version = run_command([str(JAMF), "version"]).stdout
    add_check(
        report,
        "Jamf binary",
        "PASS",
        version or "Jamf binary is installed.",
        max_points=4,
    )

    if not JAMF_LOG.exists():
        add_check(
            report,
            "Jamf check-in activity",
            "REVIEW",
            f"{JAMF_LOG} does not exist.",
            max_points=4,
        )
        return

    age_hours = (
        dt.datetime.now().timestamp() - JAMF_LOG.stat().st_mtime
    ) / 3600

    if age_hours <= max_log_age_hours:
        add_check(
            report,
            "Jamf check-in activity",
            "PASS",
            f"Jamf log modified {age_hours:.1f} hour(s) ago.",
            max_points=4,
        )
    else:
        add_check(
            report,
            "Jamf check-in activity",
            "REVIEW",
            f"Jamf log has not changed for {age_hours:.1f} hour(s).",
            max_points=4,
        )


def check_filevault(report: ReadinessReport) -> None:
    result = run_command([str(FDESETUP), "status"])
    output = combined_output(result)

    if "FileVault is On" in output:
        add_check(
            report,
            "FileVault",
            "PASS",
            output,
            max_points=8,
        )
    elif "Encryption in progress" in output or "Decryption in progress" in output:
        add_check(
            report,
            "FileVault",
            "BLOCKED",
            "FileVault conversion is still in progress.",
            max_points=8,
            evidence=[output],
        )
    else:
        add_check(
            report,
            "FileVault",
            "REVIEW",
            "FileVault is not enabled or could not be confirmed.",
            max_points=8,
            evidence=[output],
        )


def check_bootstrap_token(report: ReadinessReport) -> None:
    result = run_command(
        [str(PROFILES), "status", "-type", "bootstraptoken"],
        timeout=30,
    )
    output = combined_output(result)

    escrowed = bool(
        re.search(
            r"Bootstrap Token.*escrowed.*(YES|Yes)",
            output,
            re.IGNORECASE,
        )
    )

    if escrowed:
        add_check(
            report,
            "Bootstrap token",
            "PASS",
            "Bootstrap-token escrow was reported.",
            max_points=8,
            evidence=output.splitlines(),
        )
    else:
        status = "BLOCKED" if report.architecture == "arm64" else "REVIEW"
        add_check(
            report,
            "Bootstrap token",
            status,
            "Bootstrap-token escrow could not be confirmed.",
            max_points=8,
            evidence=output.splitlines() or ["No output returned."],
        )


def check_secure_tokens(report: ReadinessReport) -> None:
    result = run_command([str(DISKUTIL), "apfs", "listcryptousers", "/"])
    output = combined_output(result)

    if result.returncode == 0 and re.search(
        r"Cryptographic users|Local Open Directory User",
        output,
        re.IGNORECASE,
    ):
        add_check(
            report,
            "Secure-token users",
            "PASS",
            "Cryptographic user information was returned.",
            max_points=5,
        )
    else:
        add_check(
            report,
            "Secure-token users",
            "REVIEW",
            "Could not confirm a local cryptographic user.",
            max_points=5,
            evidence=output.splitlines()[-10:],
        )


def check_sip(report: ReadinessReport) -> None:
    result = run_command([str(CSRUTIL), "status"])
    output = combined_output(result)

    if "enabled" in output.lower():
        add_check(
            report,
            "System Integrity Protection",
            "PASS",
            output,
            max_points=5,
        )
    elif "disabled" in output.lower():
        add_check(
            report,
            "System Integrity Protection",
            "REVIEW",
            output,
            max_points=5,
        )
    else:
        add_check(
            report,
            "System Integrity Protection",
            "REVIEW",
            "Unable to determine SIP status.",
            max_points=5,
            evidence=[output],
        )


def check_required_apps(report: ReadinessReport, app_paths: list[str]) -> None:
    if not app_paths:
        add_check(
            report,
            "Required applications",
            "REVIEW",
            "No required applications were supplied.",
            max_points=8,
            evidence=["Use --require-app once for each critical application."],
        )
        return

    missing = [path for path in app_paths if not Path(path).exists()]

    if missing:
        add_check(
            report,
            "Required applications",
            "BLOCKED",
            f"{len(missing)} required application(s) are missing.",
            max_points=8,
            evidence=missing,
        )
    else:
        add_check(
            report,
            "Required applications",
            "PASS",
            f"All {len(app_paths)} required application(s) are installed.",
            max_points=8,
            evidence=app_paths,
        )


def detect_products(report: ReadinessReport) -> None:
    security_found = [
        product
        for product, paths in SECURITY_PRODUCTS.items()
        if any(path.exists() for path in paths)
    ]
    vpn_found = [
        product
        for product, paths in VPN_PRODUCTS.items()
        if any(path.exists() for path in paths)
    ]

    add_check(
        report,
        "Security software",
        "PASS" if security_found else "REVIEW",
        (
            f"Detected: {', '.join(security_found)}"
            if security_found
            else "No recognized endpoint-security product was detected."
        ),
        max_points=5,
    )

    add_check(
        report,
        "VPN software",
        "PASS" if vpn_found else "REVIEW",
        (
            f"Detected: {', '.join(vpn_found)}"
            if vpn_found
            else "No recognized enterprise VPN client was detected."
        ),
        max_points=4,
    )


def check_system_extensions(report: ReadinessReport) -> None:
    result = run_command([str(SYSTEM_EXTENSIONS_CTL), "list"])
    output = combined_output(result)

    problematic = [
        line.strip()
        for line in output.splitlines()
        if re.search(
            r"waiting for user|terminated|uninstalling|invalid",
            line,
            re.IGNORECASE,
        )
    ]

    if problematic:
        add_check(
            report,
            "System extensions",
            "BLOCKED",
            "One or more system extensions appear unhealthy or pending.",
            max_points=8,
            evidence=problematic[:20],
        )
    else:
        active_count = len(
            [
                line
                for line in output.splitlines()
                if re.search(r"\[activated enabled\]", line, re.IGNORECASE)
            ]
        )
        add_check(
            report,
            "System extensions",
            "PASS",
            f"No obvious problems detected; {active_count} active "
            "extension(s) found.",
            max_points=8,
        )


def check_kernel_extensions(report: ReadinessReport) -> None:
    result = run_command([str(KMUTIL), "showloaded", "--list-only"], timeout=45)
    output = combined_output(result)

    third_party = [
        line.strip()
        for line in output.splitlines()
        if line.strip()
        and not re.search(
            r"com\.apple\.|No variant specified|Index Refs Address",
            line,
            re.IGNORECASE,
        )
    ]

    if third_party:
        add_check(
            report,
            "Third-party kernel extensions",
            "REVIEW",
            f"{len(third_party)} possible third-party kernel extension(s) "
            "require compatibility validation.",
            max_points=6,
            evidence=third_party[:20],
        )
    else:
        add_check(
            report,
            "Third-party kernel extensions",
            "PASS",
            "No obvious loaded third-party kernel extensions were found.",
            max_points=6,
        )


def check_running_processes(report: ReadinessReport) -> None:
    result = run_command(["/bin/ps", "-axo", "comm="])
    running = []

    for pattern in CRITICAL_PROCESS_PATTERNS:
        if re.search(re.escape(pattern), result.stdout, re.IGNORECASE):
            running.append(pattern)

    if running:
        add_check(
            report,
            "Upgrade-sensitive processes",
            "REVIEW",
            "Applications that may need to be closed are running.",
            max_points=4,
            evidence=running,
        )
    else:
        add_check(
            report,
            "Upgrade-sensitive processes",
            "PASS",
            "No known upgrade-sensitive processes were detected.",
            max_points=4,
        )


def collect_profile_dump() -> str:
    result = run_command(
        [str(PROFILES), "show", "-type", "configuration"],
        timeout=120,
    )
    output = combined_output(result)
    write_text(PROFILE_DUMP, output)
    return output


def check_update_deferral(report: ReadinessReport, profile_text: str) -> None:
    findings: list[str] = []

    for key in DEFERRAL_KEYS:
        pattern = re.compile(rf"{re.escape(key)}[^\n]*", re.IGNORECASE)
        findings.extend(
            match.group(0).strip()
            for match in pattern.finditer(profile_text)
        )

    findings = list(dict.fromkeys(findings))

    if findings:
        add_check(
            report,
            "Major-upgrade deferral",
            "PASS",
            "A software-update deferral setting was found locally.",
            max_points=8,
            evidence=findings[:20],
        )
    else:
        add_check(
            report,
            "Major-upgrade deferral",
            "REVIEW",
            "No recognized major-upgrade deferral key was found locally.",
            max_points=8,
            evidence=[
                "Verify that the Jamf Pro deferral profile is installed "
                "and scoped to this Mac."
            ],
        )


def check_available_updates(report: ReadinessReport) -> None:
    result = run_command([str(SOFTWAREUPDATE), "--list"], timeout=180)
    output = combined_output(result)
    write_text(SOFTWARE_UPDATE_DUMP, output)

    if result.returncode not in {0, 1}:
        add_check(
            report,
            "Available updates",
            "REVIEW",
            "Unable to query available software updates.",
            max_points=5,
            evidence=output.splitlines()[-15:],
        )
        return

    if re.search(r"No new software available", output, re.IGNORECASE):
        add_check(
            report,
            "Available updates",
            "PASS",
            "No new software updates are currently offered.",
            max_points=5,
        )
        return

    major_lines = [
        line.strip()
        for line in output.splitlines()
        if re.search(
            r"Title:\s*macOS|macOS\s+\d+|Product Key:.*macOS",
            line,
            re.IGNORECASE,
        )
    ]

    if major_lines:
        add_check(
            report,
            "Available updates",
            "REVIEW",
            "A macOS update or upgrade may be visible to the device.",
            max_points=5,
            evidence=major_lines[:20],
        )
    else:
        add_check(
            report,
            "Available updates",
            "PASS",
            "Updates were returned, but no obvious major upgrade was found.",
            max_points=5,
            evidence=output.splitlines()[-15:],
        )


def check_pending_restart(report: ReadinessReport) -> None:
    indicators: list[str] = []

    if Path("/var/run/reboot-required").exists():
        indicators.append("/var/run/reboot-required")

    update_index = Path("/Library/Updates/index.plist")
    if update_index.exists():
        try:
            raw = update_index.read_bytes()
            if b"restart" in raw.lower():
                indicators.append(f"{update_index}: restart reference found")
        except OSError:
            pass

    if indicators:
        add_check(
            report,
            "Pending restart",
            "BLOCKED",
            "A possible pending restart was detected.",
            max_points=5,
            evidence=indicators,
        )
    else:
        add_check(
            report,
            "Pending restart",
            "PASS",
            "No obvious pending restart indicator was found.",
            max_points=5,
        )


def check_time_machine_backup(
    report: ReadinessReport,
    maximum_age_hours: int,
    required: bool,
) -> None:
    result = run_command([str(TMUTIL), "latestbackup"], timeout=30)
    output = combined_output(result)

    if result.returncode != 0 or not result.stdout:
        add_check(
            report,
            "Backup status",
            "BLOCKED" if required else "REVIEW",
            "No recent Time Machine backup could be confirmed.",
            max_points=5,
            evidence=output.splitlines()[-10:],
        )
        return

    backup_path = Path(result.stdout.strip())
    match = re.search(r"(\d{4}-\d{2}-\d{2}-\d{6})", backup_path.name)

    if not match:
        add_check(
            report,
            "Backup status",
            "REVIEW",
            "A backup exists, but its age could not be parsed.",
            max_points=5,
            evidence=[str(backup_path)],
        )
        return

    try:
        backup_time = dt.datetime.strptime(
            match.group(1),
            "%Y-%m-%d-%H%M%S",
        )
    except ValueError:
        add_check(
            report,
            "Backup status",
            "REVIEW",
            "A backup exists, but its timestamp is invalid.",
            max_points=5,
            evidence=[str(backup_path)],
        )
        return

    age_hours = (
        dt.datetime.now() - backup_time
    ).total_seconds() / 3600

    if age_hours <= maximum_age_hours:
        add_check(
            report,
            "Backup status",
            "PASS",
            f"Latest backup is {age_hours:.1f} hour(s) old.",
            max_points=5,
            evidence=[str(backup_path)],
        )
    else:
        add_check(
            report,
            "Backup status",
            "BLOCKED" if required else "REVIEW",
            f"Latest backup is {age_hours:.1f} hour(s) old; maximum is "
            f"{maximum_age_hours} hour(s).",
            max_points=5,
            evidence=[str(backup_path)],
        )


def check_connectivity(report: ReadinessReport) -> None:
    targets = (
        ("Apple software update", "swscan.apple.com"),
        ("Apple CDN", "mesu.apple.com"),
        ("Jamf Cloud", "jamfcloud.com"),
    )

    failures = []
    successes = []

    for name, host in targets:
        result = run_command(
            ["/usr/bin/nc", "-G", "5", "-z", host, "443"],
            timeout=10,
        )
        if result.returncode == 0:
            successes.append(name)
        else:
            failures.append(name)

    if failures:
        add_check(
            report,
            "Network connectivity",
            "REVIEW",
            "One or more required services were unreachable.",
            max_points=5,
            evidence=[f"Failed: {item}" for item in failures],
        )
    else:
        add_check(
            report,
            "Network connectivity",
            "PASS",
            f"Connectivity succeeded for {len(successes)} required services.",
            max_points=5,
            evidence=successes,
        )


def collect_update_logs(report: ReadinessReport, hours: int = 4) -> None:
    predicate = (
        'process == "softwareupdated" OR '
        'process == "softwareupdate" OR '
        'process == "mdmclient" OR '
        'subsystem CONTAINS[c] "SoftwareUpdate"'
    )

    result = run_command(
        [
            str(LOG_COMMAND),
            "show",
            "--last",
            f"{hours}h",
            "--style",
            "compact",
            "--predicate",
            predicate,
        ],
        timeout=180,
    )

    output = combined_output(result)
    write_text(UPDATE_LOG_DUMP, output)

    if result.returncode != 0:
        add_check(
            report,
            "Software-update logs",
            "REVIEW",
            "Unable to collect recent update logs.",
            max_points=4,
            evidence=output.splitlines()[-10:],
        )
        return

    suspicious = [
        line.strip()
        for line in output.splitlines()
        if SUSPICIOUS_UPDATE_LOG_PATTERN.search(line)
    ]

    if suspicious:
        add_check(
            report,
            "Software-update logs",
            "REVIEW",
            f"{len(suspicious)} suspicious update-related log entries found.",
            max_points=4,
            evidence=suspicious[-15:],
        )
    else:
        add_check(
            report,
            "Software-update logs",
            "PASS",
            f"No obvious update errors found in the last {hours} hour(s).",
            max_points=4,
        )


# ---------------------------------------------------------------------------
# Scoring and output
# ---------------------------------------------------------------------------

def calculate_score(report: ReadinessReport) -> int:
    if report.maximum_points == 0:
        return 0
    return round((report.total_points / report.maximum_points) * 100)


def determine_overall_status(report: ReadinessReport) -> str:
    if report.blocked_count > 0:
        return "BLOCKED"
    if report.readiness_score >= 90 and report.review_count == 0:
        return "READY"
    return "REVIEW REQUIRED"


def report_as_text(report: ReadinessReport) -> str:
    lines = [
        "=" * 78,
        "macOS Major Upgrade Readiness Report",
        "=" * 78,
        f"Generated       : {report.generated_at}",
        f"Computer        : {report.hostname}",
        f"Serial Number   : {report.serial_number}",
        f"Model Identifier: {report.model_identifier}",
        f"Current macOS   : {report.current_macos} ({report.current_build})",
        f"Architecture    : {report.architecture}",
        f"Approved Major  : {report.approved_major or 'Not specified'}",
        "",
    ]

    for item in report.checks:
        lines.append(
            f"[{item.status:<7}] {item.name}: {item.details} "
            f"({item.points}/{item.max_points})"
        )
        lines.extend(f"           {entry}" for entry in item.evidence)

    lines.extend(
        [
            "",
            "-" * 78,
            f"Passed          : {report.passed_count}",
            f"Review          : {report.review_count}",
            f"Blocked         : {report.blocked_count}",
            f"Readiness Score : {report.readiness_score}/100",
            f"OVERALL RESULT  : {report.overall_status}",
            f"Text report     : {TEXT_REPORT}",
            f"JSON report     : {JSON_REPORT}",
            "=" * 78,
        ]
    )

    return "\n".join(lines)


def report_to_dict(report: ReadinessReport) -> dict:
    return {
        **asdict(report),
        "passed_count": report.passed_count,
        "review_count": report.review_count,
        "blocked_count": report.blocked_count,
        "total_points": report.total_points,
        "maximum_points": report.maximum_points,
    }


def print_extension_attribute(report: ReadinessReport) -> None:
    print(
        f"<result>{report.overall_status}|"
        f"{report.readiness_score}</result>"
    )


# ---------------------------------------------------------------------------
# Arguments and main
# ---------------------------------------------------------------------------

def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Evaluate a Mac for major macOS upgrade readiness."
    )

    parser.add_argument(
        "--approved-major",
        type=int,
        help="Major macOS version approved by the testing team.",
    )

    parser.add_argument(
        "--minimum-free-gb",
        type=float,
        default=DEFAULT_MINIMUM_FREE_GB,
        help=f"Minimum required free disk space. Default: "
        f"{DEFAULT_MINIMUM_FREE_GB} GB.",
    )

    parser.add_argument(
        "--minimum-ram-gb",
        type=float,
        default=8.0,
        help="Recommended minimum installed RAM. Default: 8 GB.",
    )

    parser.add_argument(
        "--minimum-battery-percent",
        type=int,
        default=DEFAULT_MINIMUM_BATTERY_PERCENT,
        help=f"Minimum battery percentage when not on AC power. Default: "
        f"{DEFAULT_MINIMUM_BATTERY_PERCENT}.",
    )

    parser.add_argument(
        "--require-app",
        action="append",
        default=[],
        metavar="PATH",
        help="Required application path. May be supplied multiple times.",
    )

    parser.add_argument(
        "--require-backup",
        action="store_true",
        help="Treat a missing or old Time Machine backup as BLOCKED.",
    )

    parser.add_argument(
        "--backup-max-age-hours",
        type=int,
        default=DEFAULT_BACKUP_MAX_AGE_HOURS,
        help=f"Maximum acceptable backup age. Default: "
        f"{DEFAULT_BACKUP_MAX_AGE_HOURS} hours.",
    )

    parser.add_argument(
        "--json",
        action="store_true",
        help="Print JSON instead of the formatted report.",
    )

    parser.add_argument(
        "--extension-attribute",
        action="store_true",
        help="Print only the Jamf Extension Attribute result.",
    )

    return parser.parse_args()


def main() -> int:
    args = parse_arguments()

    if sys.platform != "darwin":
        print("ERROR: This script must run on macOS.", file=sys.stderr)
        return 3

    if os.geteuid() != 0:
        print("ERROR: Run this script with sudo.", file=sys.stderr)
        return 3

    WORK_DIR.mkdir(parents=True, exist_ok=True)

    report = ReadinessReport(
        generated_at=dt.datetime.now().astimezone().isoformat(
            timespec="seconds"
        ),
        hostname=get_hostname(),
        serial_number=get_serial_number(),
        model_identifier=get_model_identifier(),
        current_macos=sw_vers_value("-productVersion"),
        current_build=sw_vers_value("-buildVersion"),
        architecture=platform.machine(),
        approved_major=args.approved_major,
    )

    check_platform(report)
    check_target_version(report)
    check_free_space(report, args.minimum_free_gb)
    check_memory(report, args.minimum_ram_gb)
    check_power(report, args.minimum_battery_percent)
    check_mdm(report)
    check_jamf(report)
    check_filevault(report)
    check_bootstrap_token(report)
    check_secure_tokens(report)
    check_sip(report)
    check_required_apps(report, args.require_app)
    detect_products(report)
    check_system_extensions(report)
    check_kernel_extensions(report)
    check_running_processes(report)

    profile_text = collect_profile_dump()
    check_update_deferral(report, profile_text)

    check_available_updates(report)
    check_pending_restart(report)
    check_time_machine_backup(
        report,
        args.backup_max_age_hours,
        args.require_backup,
    )
    check_connectivity(report)
    collect_update_logs(report)

    report.readiness_score = calculate_score(report)
    report.overall_status = determine_overall_status(report)

    text_output = report_as_text(report)
    json_output = json.dumps(report_to_dict(report), indent=2)

    write_text(TEXT_REPORT, text_output)
    write_text(JSON_REPORT, json_output)

    if args.extension_attribute:
        print_extension_attribute(report)
    elif args.json:
        print(json_output)
    else:
        print(text_output)

    if report.overall_status == "READY":
        return 0
    if report.overall_status == "REVIEW REQUIRED":
        return 1
    return 2


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        sys.exit(130)
    except Exception as exc:
        print(f"ERROR: Unexpected failure: {exc}", file=sys.stderr)
        sys.exit(3)
