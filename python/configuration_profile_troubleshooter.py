#!/usr/bin/env python3

"""
Script Name:
    configuration_profile_troubleshooter.py

Description:
    Troubleshoots why macOS configuration-profile settings are not applying
    even though the profile appears to have deployed successfully.

Checks:
    - MDM enrollment
    - User Approved MDM status
    - MDM server
    - Installed configuration profiles
    - Target profile identifier
    - System-level versus user-level profile scope
    - Managed preference domains and keys
    - Expected preference values
    - Conflicting profile domains or keys
    - Logged-in user context
    - PPPC/TCC, system-extension, and kernel-extension payloads
    - Jamf binary and recent Jamf log errors
    - Recent MDM and configuration-profile unified logs
    - Possible logout, application restart, or reboot requirements

Usage:
    sudo python3 configuration_profile_troubleshooter.py

    sudo python3 configuration_profile_troubleshooter.py \
        --profile-id com.company.security.settings

    sudo python3 configuration_profile_troubleshooter.py \
        --profile-id com.company.screensaver \
        --domain com.apple.screensaver \
        --key askForPassword \
        --expected 1

Exit Codes:
    0 = No major issue detected
    1 = Warnings detected
    2 = One or more likely causes detected
    3 = Script or usage error

Compatibility:
    - macOS
    - Python 3.8+
"""

from __future__ import annotations

import argparse
import datetime
import os
import plistlib
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional


# ---------------------------------------------------------------------------
# Paths and constants
# ---------------------------------------------------------------------------

PROFILES = Path("/usr/bin/profiles")
PLUTIL = Path("/usr/bin/plutil")
SCUTIL = Path("/usr/sbin/scutil")
SW_VERS = Path("/usr/bin/sw_vers")
DSCL = Path("/usr/bin/dscl")
PGREP = Path("/usr/bin/pgrep")
LOG_COMMAND = Path("/usr/bin/log")

JAMF_BINARY = Path("/usr/local/bin/jamf")
JAMF_LOG = Path("/var/log/jamf.log")

SYSTEM_MANAGED_PREFERENCES = Path("/Library/Managed Preferences")
SYSTEM_PROFILE_OUTPUT = Path("/tmp/profile_troubleshooter/system_profiles.plist")
USER_PROFILE_OUTPUT = Path("/tmp/profile_troubleshooter/user_profiles.plist")
PROFILE_TEXT_OUTPUT = Path("/tmp/profile_troubleshooter/all_profiles.txt")
UNIFIED_LOG_OUTPUT = Path("/tmp/profile_troubleshooter/profile_mdm_logs.txt")
OUTPUT_LOG = Path("/tmp/configuration_profile_troubleshooter.log")
WORKING_DIRECTORY = Path("/tmp/profile_troubleshooter")

SPECIAL_PAYLOAD_TYPES = (
    "com.apple.TCC.configuration-profile-policy",
    "com.apple.system-extension-policy",
    "com.apple.syspolicy.kernel-extension-policy",
    "com.apple.webcontent-filter",
    "com.apple.networkextension",
    "com.apple.vpn.managed",
    "com.apple.notificationsettings",
    "com.apple.applicationaccess",
)


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------

@dataclass
class CommandResult:
    returncode: int
    stdout: str
    stderr: str


@dataclass
class DiagnosticArguments:
    profile_id: Optional[str]
    domain: Optional[str]
    key: Optional[str]
    expected: Optional[str]


# ---------------------------------------------------------------------------
# Diagnostic reporter
# ---------------------------------------------------------------------------

class Reporter:
    def __init__(self, log_path: Path) -> None:
        self.log_path = log_path
        self.pass_count = 0
        self.warning_count = 0
        self.fail_count = 0
        self.error_count = 0

        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self.log_path.write_text("", encoding="utf-8")

    @staticmethod
    def header() -> None:
        print("=" * 72)
        print("          macOS Configuration Profile Troubleshooter")
        print("=" * 72)

    @staticmethod
    def section(title: str) -> None:
        print()
        print(title)
        print("-" * 72)

    def _write_log(self, status: str, name: str, details: str) -> None:
        timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with self.log_path.open("a", encoding="utf-8") as log_file:
            log_file.write(
                f"{timestamp} [{status}] {name} - {details}\n"
            )

    def result(self, status: str, name: str, details: str) -> None:
        print(f"[{status:<7}] {name:<31} {details}")
        self._write_log(status, name, details)

        if status == "PASS":
            self.pass_count += 1
        elif status == "WARNING":
            self.warning_count += 1
        elif status == "FAIL":
            self.fail_count += 1
        elif status == "ERROR":
            self.error_count += 1

    def detail(self, details: str) -> None:
        print(f"           {details}")

        timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with self.log_path.open("a", encoding="utf-8") as log_file:
            log_file.write(f"{timestamp} [DETAIL] {details}\n")

    def exit_code(self) -> int:
        if self.error_count > 0:
            return 3
        if self.fail_count > 0:
            return 2
        if self.warning_count > 0:
            return 1
        return 0


# ---------------------------------------------------------------------------
# Command helpers
# ---------------------------------------------------------------------------

def run_command(
    command: list[str],
    *,
    input_text: Optional[str] = None,
    timeout: int = 60,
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
            returncode=completed.returncode,
            stdout=completed.stdout.strip(),
            stderr=completed.stderr.strip(),
        )

    except subprocess.TimeoutExpired as exc:
        stdout = exc.stdout or ""
        stderr = exc.stderr or ""

        if isinstance(stdout, bytes):
            stdout = stdout.decode(errors="replace")

        if isinstance(stderr, bytes):
            stderr = stderr.decode(errors="replace")

        return CommandResult(
            returncode=124,
            stdout=stdout.strip(),
            stderr=f"Command timed out. {stderr}".strip(),
        )

    except OSError as exc:
        return CommandResult(
            returncode=127,
            stdout="",
            stderr=str(exc),
        )


def command_exists(path: Path) -> bool:
    return path.exists() and os.access(path, os.X_OK)


def normalize_value(value: Any) -> str:
    if isinstance(value, bool):
        return "1" if value else "0"

    if value is None:
        return ""

    normalized = str(value).strip().strip('"').strip("'")

    lowered = normalized.lower()

    if lowered == "true":
        return "1"

    if lowered == "false":
        return "0"

    return normalized


# ---------------------------------------------------------------------------
# User and system context
# ---------------------------------------------------------------------------

def get_console_user() -> Optional[str]:
    if not command_exists(SCUTIL):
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


def get_user_home(username: str) -> Optional[Path]:
    result = run_command(
        [
            str(DSCL),
            ".",
            "-read",
            f"/Users/{username}",
            "NFSHomeDirectory",
        ]
    )

    if result.returncode != 0:
        return None

    match = re.search(
        r"NFSHomeDirectory:\s*(.+)",
        result.stdout,
    )

    if not match:
        return None

    return Path(match.group(1).strip())


def get_system_version() -> tuple[str, str]:
    version = run_command(
        [str(SW_VERS), "-productVersion"]
    ).stdout or "Unknown"

    build = run_command(
        [str(SW_VERS), "-buildVersion"]
    ).stdout or "Unknown"

    return version, build


def show_system_context(
    reporter: Reporter,
    arguments: DiagnosticArguments,
) -> None:
    version, build = get_system_version()
    console_user = get_console_user() or "No interactive user"

    machine_result = run_command(["/usr/bin/uname", "-m"])
    architecture = machine_result.stdout or "Unknown"

    print(f"macOS Version     : {version}")
    print(f"Build Version     : {build}")
    print(f"Architecture      : {architecture}")
    print(f"Console User      : {console_user}")
    print(f"Target Profile ID : {arguments.profile_id or 'Not specified'}")
    print(f"Preference Domain : {arguments.domain or 'Not specified'}")
    print(f"Preference Key    : {arguments.key or 'Not specified'}")
    print(f"Expected Value    : {arguments.expected or 'Not specified'}")


# ---------------------------------------------------------------------------
# MDM enrollment
# ---------------------------------------------------------------------------

def get_enrollment_status() -> str:
    if not command_exists(PROFILES):
        return ""

    result = run_command(
        [str(PROFILES), "status", "-type", "enrollment"]
    )

    return "\n".join(
        item for item in (result.stdout, result.stderr) if item
    )


def check_mdm_enrollment(reporter: Reporter) -> None:
    if not command_exists(PROFILES):
        reporter.result(
            "ERROR",
            "MDM Enrollment",
            "The profiles command was not found.",
        )
        return

    output = get_enrollment_status()

    if "MDM enrollment: Yes" in output:
        reporter.result(
            "PASS",
            "MDM Enrollment",
            "The Mac reports an active MDM enrollment.",
        )
    elif "MDM enrollment: No" in output:
        reporter.result(
            "FAIL",
            "MDM Enrollment",
            "The Mac is not enrolled in MDM.",
        )
    else:
        reporter.result(
            "ERROR",
            "MDM Enrollment",
            "Unable to determine MDM enrollment status.",
        )

    if "User Approved" in output:
        reporter.result(
            "PASS",
            "User Approved MDM",
            "User-approved MDM is reported.",
        )
    elif "MDM enrollment: Yes" in output:
        reporter.result(
            "WARNING",
            "User Approved MDM",
            "MDM is active, but user-approved status was not confirmed.",
        )

    server_match = re.search(
        r"^MDM server:\s*(.+)$",
        output,
        re.MULTILINE,
    )

    if server_match:
        reporter.result(
            "PASS",
            "MDM Server",
            server_match.group(1).strip(),
        )
    else:
        reporter.result(
            "WARNING",
            "MDM Server",
            "The MDM server address was not reported.",
        )


# ---------------------------------------------------------------------------
# Profile collection
# ---------------------------------------------------------------------------

def prepare_working_directory() -> None:
    if WORKING_DIRECTORY.exists():
        shutil.rmtree(WORKING_DIRECTORY)

    WORKING_DIRECTORY.mkdir(parents=True, exist_ok=True)


def collect_profile_data(
    reporter: Reporter,
    console_user: Optional[str],
) -> str:
    prepare_working_directory()

    result = run_command(
        [str(PROFILES), "show", "-type", "configuration"],
        timeout=120,
    )

    combined_output = "\n".join(
        item for item in (result.stdout, result.stderr) if item
    )

    PROFILE_TEXT_OUTPUT.write_text(
        combined_output,
        encoding="utf-8",
    )

    if result.returncode == 0 and combined_output:
        reporter.result(
            "PASS",
            "Profile Collection",
            "Configuration profile data was collected.",
        )
    else:
        reporter.result(
            "FAIL",
            "Profile Collection",
            "Unable to collect configuration profile data.",
        )

    collect_profile_plist(
        output_path=SYSTEM_PROFILE_OUTPUT,
        username=None,
    )

    if console_user:
        collect_profile_plist(
            output_path=USER_PROFILE_OUTPUT,
            username=console_user,
        )

    return combined_output


def collect_profile_plist(
    output_path: Path,
    username: Optional[str],
) -> None:
    command = [
        str(PROFILES),
        "show",
        "-type",
        "configuration",
        "-output",
        str(output_path),
    ]

    if username:
        command.extend(["-user", username])

    run_command(command, timeout=120)


def load_plist(path: Path) -> Any:
    if not path.exists():
        return None

    try:
        with path.open("rb") as plist_file:
            return plistlib.load(plist_file)
    except (OSError, plistlib.InvalidFileException):
        return None


def recursively_contains(data: Any, search_value: str) -> bool:
    if isinstance(data, dict):
        return any(
            recursively_contains(key, search_value)
            or recursively_contains(value, search_value)
            for key, value in data.items()
        )

    if isinstance(data, list):
        return any(
            recursively_contains(item, search_value)
            for item in data
        )

    return search_value in str(data)


def count_recursive_occurrences(data: Any, search_value: str) -> int:
    if isinstance(data, dict):
        return sum(
            count_recursive_occurrences(key, search_value)
            + count_recursive_occurrences(value, search_value)
            for key, value in data.items()
        )

    if isinstance(data, list):
        return sum(
            count_recursive_occurrences(item, search_value)
            for item in data
        )

    return str(data).count(search_value)


# ---------------------------------------------------------------------------
# Target profile checks
# ---------------------------------------------------------------------------

def check_target_profile(
    reporter: Reporter,
    profile_text: str,
    profile_id: Optional[str],
) -> None:
    if not profile_id:
        reporter.result(
            "WARNING",
            "Target Profile",
            "No --profile-id was supplied; running a general assessment.",
        )
        return

    if profile_id not in profile_text:
        reporter.result(
            "FAIL",
            "Target Profile",
            f"The profile identifier was not found locally: {profile_id}",
        )
        return

    reporter.result(
        "PASS",
        "Target Profile",
        f"The profile identifier was found: {profile_id}",
    )

    occurrence_count = profile_text.count(profile_id)

    if occurrence_count > 1:
        reporter.result(
            "WARNING",
            "Duplicate Identifier",
            f"The identifier appears {occurrence_count} times in profile output.",
        )
    else:
        reporter.result(
            "PASS",
            "Duplicate Identifier",
            "No obvious duplicate profile identifier was detected.",
        )


def check_profile_scope(
    reporter: Reporter,
    profile_id: Optional[str],
) -> None:
    if not profile_id:
        return

    system_data = load_plist(SYSTEM_PROFILE_OUTPUT)
    user_data = load_plist(USER_PROFILE_OUTPUT)

    system_found = (
        system_data is not None
        and recursively_contains(system_data, profile_id)
    )

    user_found = (
        user_data is not None
        and recursively_contains(user_data, profile_id)
    )

    if system_found and user_found:
        reporter.result(
            "WARNING",
            "Profile Scope",
            "The identifier appears in both system and user profile data.",
        )
    elif system_found:
        reporter.result(
            "PASS",
            "Profile Scope",
            "The profile appears to be installed at the system level.",
        )
    elif user_found:
        reporter.result(
            "PASS",
            "Profile Scope",
            "The profile appears to be installed for the logged-in user.",
        )
    else:
        reporter.result(
            "WARNING",
            "Profile Scope",
            "The profile was found, but its installation scope is unclear.",
        )


def show_target_profile_context(
    profile_text: str,
    profile_id: Optional[str],
) -> None:
    if not profile_id or profile_id not in profile_text:
        return

    lines = profile_text.splitlines()

    matching_indexes = [
        index
        for index, line in enumerate(lines)
        if profile_id in line
    ]

    if not matching_indexes:
        return

    first_match = matching_indexes[0]
    start = max(0, first_match - 8)
    end = min(len(lines), first_match + 36)

    for line in lines[start:end]:
        print(f"    {line}")


# ---------------------------------------------------------------------------
# Payload analysis
# ---------------------------------------------------------------------------

def check_special_payload_types(
    reporter: Reporter,
    profile_text: str,
) -> None:
    found_types = [
        payload_type
        for payload_type in SPECIAL_PAYLOAD_TYPES
        if payload_type in profile_text
    ]

    if not found_types:
        reporter.result(
            "PASS",
            "Special Payloads",
            "No PPPC, TCC, system-extension, or kernel-extension payload was detected.",
        )
        return

    for payload_type in found_types:
        reporter.result(
            "WARNING",
            "Special Payload",
            f"Detected payload type: {payload_type}",
        )

    reporter.detail(
        "Verify bundle IDs, Team IDs, code requirements, authorization "
        "values, application state, and any required user approval."
    )


# ---------------------------------------------------------------------------
# Managed preferences
# ---------------------------------------------------------------------------

def get_managed_preference_directories(
    console_user: Optional[str],
) -> list[Path]:
    directories = [SYSTEM_MANAGED_PREFERENCES]

    if console_user:
        user_home = get_user_home(console_user)

        if user_home:
            directories.append(
                user_home / "Library" / "Managed Preferences"
            )

    return directories


def managed_preference_files(
    directories: list[Path],
) -> list[Path]:
    files: list[Path] = []

    for directory in directories:
        if not directory.exists():
            continue

        for path in directory.rglob("*"):
            if path.is_file() and path.suffix.lower() in {".plist", ".xml"}:
                files.append(path)

    return files


def check_managed_preference_files(
    reporter: Reporter,
    directories: list[Path],
) -> None:
    system_files: list[Path] = []
    user_files: list[Path] = []

    for directory in directories:
        files = managed_preference_files([directory])

        if directory == SYSTEM_MANAGED_PREFERENCES:
            system_files.extend(files)
        else:
            user_files.extend(files)

    if system_files or user_files:
        reporter.result(
            "PASS",
            "Managed Preferences",
            f"System files: {len(system_files)}; "
            f"user files: {len(user_files)}.",
        )
    else:
        reporter.result(
            "WARNING",
            "Managed Preferences",
            "No managed preference files were found.",
        )


def find_domain_files(
    directories: list[Path],
    domain: str,
) -> list[Path]:
    matching_files: list[Path] = []

    target_names = {
        f"{domain}.plist",
        f"{domain}.xml",
    }

    for directory in directories:
        if not directory.exists():
            continue

        for path in directory.rglob("*"):
            if path.is_file() and path.name in target_names:
                matching_files.append(path)

    return matching_files


def check_preference_domain(
    reporter: Reporter,
    directories: list[Path],
    domain: Optional[str],
) -> list[Path]:
    if not domain:
        reporter.result(
            "WARNING",
            "Preference Domain",
            "No --domain was supplied.",
        )
        return []

    files = find_domain_files(directories, domain)

    if not files:
        reporter.result(
            "FAIL",
            "Preference Domain",
            f"No managed preference file was found for {domain}.",
        )
        return []

    reporter.result(
        "PASS",
        "Preference Domain",
        f"Managed files were found for {domain}.",
    )

    for path in files:
        reporter.detail(str(path))

    return files


def read_nested_key(data: Any, key_path: str) -> Any:
    current = data

    for component in key_path.split("."):
        if not isinstance(current, dict):
            raise KeyError(key_path)

        if component not in current:
            raise KeyError(key_path)

        current = current[component]

    return current


def read_key_from_plist(
    plist_path: Path,
    key: str,
) -> tuple[bool, Any]:
    data = load_plist(plist_path)

    if data is None:
        return False, None

    try:
        return True, read_nested_key(data, key)
    except KeyError:
        pass

    if isinstance(data, dict) and key in data:
        return True, data[key]

    return False, None


def check_preference_key(
    reporter: Reporter,
    domain_files: list[Path],
    domain: Optional[str],
    key: Optional[str],
    expected: Optional[str],
) -> None:
    if not domain or not key:
        reporter.result(
            "WARNING",
            "Preference Key",
            "No complete domain and key combination was supplied.",
        )
        return

    if not domain_files:
        reporter.result(
            "FAIL",
            "Preference Key",
            "The domain file was not found, so the key cannot be verified.",
        )
        return

    found_values: list[tuple[Path, Any]] = []

    for path in domain_files:
        found, value = read_key_from_plist(path, key)

        if found:
            found_values.append((path, value))
            reporter.detail(f"{path} -> {key} = {value!r}")

    if not found_values:
        reporter.result(
            "FAIL",
            "Preference Key",
            f"The key {key} was not found in managed domain files.",
        )
        return

    if expected is None:
        reporter.result(
            "PASS",
            "Preference Key",
            "The key exists in at least one managed preference file.",
        )
        return

    normalized_expected = normalize_value(expected)

    matching_values = [
        value
        for _, value in found_values
        if normalize_value(value) == normalized_expected
    ]

    if matching_values:
        reporter.result(
            "PASS",
            "Expected Value",
            f"{key} matches the expected value: {expected}",
        )
    else:
        actual_values = ", ".join(
            repr(value)
            for _, value in found_values
        )

        reporter.result(
            "FAIL",
            "Expected Value",
            f"{key} does not match {expected}. "
            f"Observed value(s): {actual_values}",
        )


# ---------------------------------------------------------------------------
# Conflict detection
# ---------------------------------------------------------------------------

def check_domain_conflicts(
    reporter: Reporter,
    profile_text: str,
    domain: Optional[str],
) -> None:
    if not domain:
        return

    occurrences = profile_text.count(domain)

    if occurrences > 1:
        reporter.result(
            "WARNING",
            "Domain Conflicts",
            f"{domain} appears {occurrences} times in profile data.",
        )
        reporter.detail(
            "Multiple profiles may be managing the same preference domain."
        )
    elif occurrences == 1:
        reporter.result(
            "PASS",
            "Domain Conflicts",
            "Only one obvious reference to the domain was detected.",
        )
    else:
        reporter.result(
            "FAIL",
            "Domain Conflicts",
            "The requested domain was not found in installed profile output.",
        )


def check_key_conflicts(
    reporter: Reporter,
    profile_text: str,
    key: Optional[str],
) -> None:
    if not key:
        return

    occurrences = profile_text.count(key)

    if occurrences > 1:
        reporter.result(
            "WARNING",
            "Key Conflicts",
            f"{key} appears {occurrences} times in profile data.",
        )
        reporter.detail(
            "Conflicting payloads may be delivering different values."
        )
    elif occurrences == 1:
        reporter.result(
            "PASS",
            "Key Conflicts",
            "Only one obvious reference to the key was detected.",
        )
    else:
        reporter.result(
            "WARNING",
            "Key Conflicts",
            "The requested key was not visible in profile output.",
        )


# ---------------------------------------------------------------------------
# User and application context
# ---------------------------------------------------------------------------

def check_user_context(
    reporter: Reporter,
    console_user: Optional[str],
    profile_id: Optional[str],
) -> None:
    if not console_user:
        reporter.result(
            "WARNING",
            "Logged-In User",
            "No regular interactive user is currently logged in.",
        )
        return

    uid_result = run_command(["/usr/bin/id", "-u", console_user])
    uid = uid_result.stdout or "Unknown"

    reporter.result(
        "PASS",
        "Logged-In User",
        f"{console_user}, UID {uid}",
    )

    if profile_id and USER_PROFILE_OUTPUT.exists():
        user_profile_data = load_plist(USER_PROFILE_OUTPUT)

        if (
            user_profile_data is not None
            and not recursively_contains(user_profile_data, profile_id)
        ):
            reporter.detail(
                "The target profile may be device-scoped while the "
                "affected setting expects user context."
            )


def check_application_caching(
    reporter: Reporter,
    domain: Optional[str],
) -> None:
    if not domain:
        return

    probable_process = domain.rsplit(".", maxsplit=1)[-1]

    result = run_command(
        [str(PGREP), "-if", probable_process]
    )

    if result.returncode == 0 and result.stdout:
        reporter.result(
            "WARNING",
            "Application Cache",
            f"A related process may be running: {probable_process}",
        )
        reporter.detail(
            "Quit and reopen the application, log out, or restart "
            "before retesting."
        )
    else:
        reporter.result(
            "PASS",
            "Application Cache",
            "No obvious matching application process was detected.",
        )


def check_restart_indicators(reporter: Reporter) -> None:
    restart_required = Path("/var/run/reboot-required").exists()

    update_index = Path("/Library/Updates/index.plist")

    if update_index.exists():
        try:
            update_text = update_index.read_text(
                encoding="utf-8",
                errors="ignore",
            )

            if "restart" in update_text.lower():
                restart_required = True
        except OSError:
            pass

    if restart_required:
        reporter.result(
            "WARNING",
            "Restart Requirement",
            "A possible restart requirement was detected.",
        )
    else:
        reporter.result(
            "PASS",
            "Restart Requirement",
            "No obvious pending restart indicator was detected.",
        )

    reporter.detail(
        "Some payloads require an application restart, logout, service "
        "restart, or full reboot even when installation succeeds."
    )


# ---------------------------------------------------------------------------
# Jamf checks
# ---------------------------------------------------------------------------

def check_jamf_health(reporter: Reporter) -> None:
    if command_exists(JAMF_BINARY):
        result = run_command(
            [str(JAMF_BINARY), "version"]
        )

        version = result.stdout or "Installed, version unavailable"

        reporter.result(
            "PASS",
            "Jamf Binary",
            version,
        )
    else:
        reporter.result(
            "WARNING",
            "Jamf Binary",
            f"Jamf binary was not found at {JAMF_BINARY}.",
        )

    if not JAMF_LOG.is_file() or not os.access(JAMF_LOG, os.R_OK):
        reporter.result(
            "WARNING",
            "Jamf Log",
            f"{JAMF_LOG} is unavailable.",
        )
        return

    try:
        lines = JAMF_LOG.read_text(
            encoding="utf-8",
            errors="replace",
        ).splitlines()[-1000:]
    except OSError as exc:
        reporter.result(
            "ERROR",
            "Jamf Log",
            f"Unable to read Jamf log: {exc}",
        )
        return

    relevant_pattern = re.compile(
        r"profile|mdm|error|failed|failure|unable|"
        r"install.*profile|remove.*profile",
        re.IGNORECASE,
    )

    error_pattern = re.compile(
        r"error|failed|failure|unable",
        re.IGNORECASE,
    )

    relevant_lines = [
        line for line in lines if relevant_pattern.search(line)
    ]

    error_lines = [
        line for line in relevant_lines if error_pattern.search(line)
    ]

    if not error_lines:
        reporter.result(
            "PASS",
            "Jamf Profile Errors",
            "No obvious profile-related errors were found in recent Jamf logs.",
        )
        return

    reporter.result(
        "WARNING",
        "Jamf Profile Errors",
        f"{len(error_lines)} possible recent errors were found.",
    )

    for line in error_lines[-10:]:
        reporter.detail(line)


# ---------------------------------------------------------------------------
# Unified logging
# ---------------------------------------------------------------------------

def collect_profile_logs(reporter: Reporter) -> None:
    if not command_exists(LOG_COMMAND):
        reporter.result(
            "ERROR",
            "Unified Logs",
            "The log command was not found.",
        )
        return

    predicate = (
        'process == "mdmclient" OR '
        'process == "profiles" OR '
        'subsystem CONTAINS[c] "ManagedClient" OR '
        'subsystem CONTAINS[c] "ConfigurationProfiles"'
    )

    result = run_command(
        [
            str(LOG_COMMAND),
            "show",
            "--last",
            "2h",
            "--style",
            "compact",
            "--predicate",
            predicate,
        ],
        timeout=180,
    )

    combined_output = "\n".join(
        item for item in (result.stdout, result.stderr) if item
    )

    UNIFIED_LOG_OUTPUT.write_text(
        combined_output,
        encoding="utf-8",
    )

    if result.returncode != 0:
        reporter.result(
            "WARNING",
            "Unified Profile Logs",
            "Unable to collect recent MDM and profile logs.",
        )
        return

    lines = combined_output.splitlines()

    suspicious_pattern = re.compile(
        r"error|failed|failure|conflict|invalid|denied|"
        r"not permitted|ignored|mismatch",
        re.IGNORECASE,
    )

    suspicious_lines = [
        line for line in lines
        if suspicious_pattern.search(line)
    ]

    if suspicious_lines:
        reporter.result(
            "WARNING",
            "Unified Profile Logs",
            f"{len(suspicious_lines)} suspicious log entries detected.",
        )

        for line in suspicious_lines[-15:]:
            reporter.detail(line)
    else:
        reporter.result(
            "PASS",
            "Unified Profile Logs",
            f"{len(lines)} recent log lines collected; "
            "no obvious errors found.",
        )

    reporter.detail(
        f"Full unified log export: {UNIFIED_LOG_OUTPUT}"
    )


# ---------------------------------------------------------------------------
# Recommendations and summary
# ---------------------------------------------------------------------------

def print_recommendations() -> None:
    recommendations = (
        "Confirm the profile identifier and payload identifier are installed.",
        "Verify whether the profile is device-scoped or user-scoped.",
        "Confirm the payload is supported by the installed macOS version.",
        "Verify that the preference domain and key match Apple's schema.",
        "Look for another profile managing the same domain or key.",
        "For PPPC/TCC, verify the bundle ID, Team ID, and code requirement.",
        "For system extensions, verify the Team ID and extension bundle ID.",
        "Quit and reopen the affected application.",
        "Log out and back in when the setting applies to the user session.",
        "Restart the Mac when the payload affects system services or extensions.",
        "Confirm that the application supports managed preferences.",
        "Review mdmclient and ManagedClient logs for rejected payloads.",
        "Compare the locally installed payload with the Jamf Pro payload.",
        "Remove stale or conflicting profiles before redeploying.",
    )

    for index, recommendation in enumerate(recommendations, start=1):
        print(f"{index}. {recommendation}")


def print_summary(reporter: Reporter) -> None:
    Reporter.section("Diagnostic Summary")

    print(f"Passed      : {reporter.pass_count}")
    print(f"Warnings    : {reporter.warning_count}")
    print(f"Failed      : {reporter.fail_count}")
    print(f"Errors      : {reporter.error_count}")
    print(f"Main Log    : {OUTPUT_LOG}")
    print(f"Profile Data: {PROFILE_TEXT_OUTPUT}")
    print(f"Unified Logs: {UNIFIED_LOG_OUTPUT}")
    print(f"Working Dir : {WORKING_DIRECTORY}")
    print()

    if reporter.error_count > 0:
        print("RESULT: TROUBLESHOOTING COMPLETED WITH SCRIPT ERRORS")
    elif reporter.fail_count > 0:
        print("RESULT: ONE OR MORE LIKELY CAUSES DETECTED")
    elif reporter.warning_count > 0:
        print("RESULT: NO DEFINITIVE FAILURE; REVIEW WARNINGS")
    else:
        print("RESULT: NO OBVIOUS PROFILE DELIVERY ISSUE DETECTED")


# ---------------------------------------------------------------------------
# Argument parsing
# ---------------------------------------------------------------------------

def parse_arguments() -> DiagnosticArguments:
    parser = argparse.ArgumentParser(
        description=(
            "Troubleshoot why a successfully installed macOS "
            "configuration profile is not applying its settings."
        )
    )

    parser.add_argument(
        "--profile-id",
        help="Configuration profile identifier to investigate.",
    )

    parser.add_argument(
        "--domain",
        help=(
            "Managed preference domain, such as "
            "com.apple.screensaver."
        ),
    )

    parser.add_argument(
        "--key",
        help="Preference key to inspect.",
    )

    parser.add_argument(
        "--expected",
        help="Expected value for the preference key.",
    )

    parsed = parser.parse_args()

    if parsed.key and not parsed.domain:
        parser.error("--key requires --domain.")

    if parsed.expected is not None and not parsed.key:
        parser.error("--expected requires --key and --domain.")

    return DiagnosticArguments(
        profile_id=parsed.profile_id,
        domain=parsed.domain,
        key=parsed.key,
        expected=parsed.expected,
    )


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> int:
    if sys.platform != "darwin":
        print("ERROR: This script is intended for macOS.")
        return 3

    if os.geteuid() != 0:
        print("ERROR: Run this script using sudo.")
        print()
        print("Example:")
        print(
            "sudo python3 "
            "python/configuration_profile_troubleshooter.py"
        )
        return 3

    arguments = parse_arguments()
    reporter = Reporter(OUTPUT_LOG)
    console_user = get_console_user()

    reporter.header()

    reporter.section("System Context")
    show_system_context(reporter, arguments)

    reporter.section("MDM Enrollment")
    check_mdm_enrollment(reporter)

    reporter.section("Profile Collection")
    profile_text = collect_profile_data(
        reporter,
        console_user,
    )

    reporter.section("Target Profile")
    check_target_profile(
        reporter,
        profile_text,
        arguments.profile_id,
    )
    check_profile_scope(
        reporter,
        arguments.profile_id,
    )

    if arguments.profile_id:
        reporter.section("Target Profile Context")
        show_target_profile_context(
            profile_text,
            arguments.profile_id,
        )

    reporter.section("Payload Analysis")
    check_special_payload_types(
        reporter,
        profile_text,
    )

    reporter.section("Managed Preferences")

    managed_directories = get_managed_preference_directories(
        console_user
    )

    check_managed_preference_files(
        reporter,
        managed_directories,
    )

    domain_files = check_preference_domain(
        reporter,
        managed_directories,
        arguments.domain,
    )

    check_preference_key(
        reporter,
        domain_files,
        arguments.domain,
        arguments.key,
        arguments.expected,
    )

    reporter.section("Conflict Detection")

    check_domain_conflicts(
        reporter,
        profile_text,
        arguments.domain,
    )

    check_key_conflicts(
        reporter,
        profile_text,
        arguments.key,
    )

    reporter.section("User and Application Context")

    check_user_context(
        reporter,
        console_user,
        arguments.profile_id,
    )

    check_application_caching(
        reporter,
        arguments.domain,
    )

    check_restart_indicators(reporter)

    reporter.section("Jamf Health")
    check_jamf_health(reporter)

    reporter.section("Recent Profile and MDM Logs")
    collect_profile_logs(reporter)

    reporter.section("Recommended Troubleshooting Sequence")
    print_recommendations()

    print_summary(reporter)

    return reporter.exit_code()


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\nInterrupted by user.")
        sys.exit(130)
    except Exception as exc:
        print(f"ERROR: Unexpected script failure: {exc}")
        sys.exit(3)