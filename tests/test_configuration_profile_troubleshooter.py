from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest


PROJECT_ROOT = Path(__file__).resolve().parents[1]
MODULE_PATH = (
    PROJECT_ROOT / "python" / "configuration_profile_troubleshooter.py"
)


def load_module():
    spec = importlib.util.spec_from_file_location(
        "configuration_profile_troubleshooter",
        MODULE_PATH,
    )
    assert spec is not None and spec.loader is not None

    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture()
def cpt():
    return load_module()


def test_normalize_value(cpt):
    assert cpt.normalize_value(True) == "1"
    assert cpt.normalize_value(False) == "0"
    assert cpt.normalize_value("true") == "1"
    assert cpt.normalize_value("false") == "0"
    assert cpt.normalize_value('"enabled"') == "enabled"
    assert cpt.normalize_value(None) == ""


def test_run_command_success(cpt):
    result = cpt.run_command(["/bin/echo", "hello"])
    assert result.returncode == 0
    assert result.stdout == "hello"
    assert result.stderr == ""


def test_run_command_failure(cpt):
    result = cpt.run_command(["/usr/bin/false"])
    assert result.returncode != 0


def test_reporter_exit_code_success(cpt, tmp_path):
    reporter = cpt.Reporter(tmp_path / "test.log")
    assert reporter.exit_code() == 0


def test_reporter_exit_code_warning(cpt, tmp_path):
    reporter = cpt.Reporter(tmp_path / "test.log")
    reporter.result("WARNING", "Test", "warning")
    assert reporter.exit_code() == 1


def test_reporter_exit_code_fail(cpt, tmp_path):
    reporter = cpt.Reporter(tmp_path / "test.log")
    reporter.result("FAIL", "Test", "fail")
    assert reporter.exit_code() == 2


def test_reporter_exit_code_error(cpt, tmp_path):
    reporter = cpt.Reporter(tmp_path / "test.log")
    reporter.result("ERROR", "Test", "error")
    assert reporter.exit_code() == 3


def test_recursively_contains(cpt):
    data = {
        "PayloadIdentifier": "com.company.root",
        "PayloadContent": [
            {"PayloadIdentifier": "com.company.child"},
        ],
    }
    assert cpt.recursively_contains(data, "com.company.child") is True
    assert cpt.recursively_contains(data, "missing") is False


def test_count_recursive_occurrences(cpt):
    data = {
        "a": "com.company.test",
        "b": ["com.company.test", "other"],
    }
    assert cpt.count_recursive_occurrences(data, "com.company.test") == 2


def test_read_nested_key_success(cpt):
    data = {"outer": {"inner": {"enabled": True}}}
    assert cpt.read_nested_key(data, "outer.inner.enabled") is True


def test_read_nested_key_missing(cpt):
    with pytest.raises(KeyError):
        cpt.read_nested_key({"outer": {}}, "outer.missing")


def test_load_plist_success(cpt, tmp_path):
    import plistlib

    path = tmp_path / "test.plist"
    with path.open("wb") as handle:
        plistlib.dump({"Enabled": True}, handle)

    assert cpt.load_plist(path) == {"Enabled": True}


def test_load_plist_missing(cpt, tmp_path):
    assert cpt.load_plist(tmp_path / "missing.plist") is None


def test_find_domain_files(cpt, tmp_path):
    managed = tmp_path / "Managed Preferences"
    managed.mkdir()

    target = managed / "com.apple.screensaver.plist"
    target.write_text("test")

    results = cpt.find_domain_files(
        [managed],
        "com.apple.screensaver",
    )

    assert results == [target]


def test_managed_preference_files(cpt, tmp_path):
    managed = tmp_path / "Managed Preferences"
    managed.mkdir()

    plist = managed / "one.plist"
    xml = managed / "two.xml"
    ignored = managed / "three.txt"

    plist.write_text("x")
    xml.write_text("x")
    ignored.write_text("x")

    results = cpt.managed_preference_files([managed])

    assert plist in results
    assert xml in results
    assert ignored not in results


def test_read_key_from_plist_top_level(cpt, tmp_path):
    import plistlib

    path = tmp_path / "prefs.plist"
    with path.open("wb") as handle:
        plistlib.dump({"askForPassword": 1}, handle)

    found, value = cpt.read_key_from_plist(path, "askForPassword")

    assert found is True
    assert value == 1


def test_read_key_from_plist_nested(cpt, tmp_path):
    import plistlib

    path = tmp_path / "prefs.plist"
    with path.open("wb") as handle:
        plistlib.dump({"outer": {"inner": 42}}, handle)

    found, value = cpt.read_key_from_plist(path, "outer.inner")

    assert found is True
    assert value == 42


def test_read_key_from_plist_missing(cpt, tmp_path):
    import plistlib

    path = tmp_path / "prefs.plist"
    with path.open("wb") as handle:
        plistlib.dump({"present": 1}, handle)

    found, value = cpt.read_key_from_plist(path, "missing")

    assert found is False
    assert value is None


def test_check_target_profile_pass(cpt, tmp_path):
    reporter = cpt.Reporter(tmp_path / "test.log")

    cpt.check_target_profile(
        reporter,
        "PayloadIdentifier = com.company.security",
        "com.company.security",
    )

    assert reporter.fail_count == 0
    assert reporter.pass_count >= 1


def test_check_target_profile_fail(cpt, tmp_path):
    reporter = cpt.Reporter(tmp_path / "test.log")

    cpt.check_target_profile(
        reporter,
        "PayloadIdentifier = com.company.other",
        "com.company.security",
    )

    assert reporter.fail_count == 1


def test_check_preference_key_expected_value_pass(cpt, tmp_path):
    import plistlib

    prefs = tmp_path / "prefs.plist"
    with prefs.open("wb") as handle:
        plistlib.dump({"askForPassword": 1}, handle)

    reporter = cpt.Reporter(tmp_path / "test.log")

    cpt.check_preference_key(
        reporter,
        [prefs],
        "com.apple.screensaver",
        "askForPassword",
        "1",
    )

    assert reporter.fail_count == 0
    assert reporter.pass_count == 1


def test_check_preference_key_expected_value_fail(cpt, tmp_path):
    import plistlib

    prefs = tmp_path / "prefs.plist"
    with prefs.open("wb") as handle:
        plistlib.dump({"askForPassword": 0}, handle)

    reporter = cpt.Reporter(tmp_path / "test.log")

    cpt.check_preference_key(
        reporter,
        [prefs],
        "com.apple.screensaver",
        "askForPassword",
        "1",
    )

    assert reporter.fail_count == 1


def test_check_domain_conflicts_warning(cpt, tmp_path):
    reporter = cpt.Reporter(tmp_path / "test.log")

    cpt.check_domain_conflicts(
        reporter,
        "com.apple.screensaver\ncom.apple.screensaver",
        "com.apple.screensaver",
    )

    assert reporter.warning_count == 1


def test_check_key_conflicts_warning(cpt, tmp_path):
    reporter = cpt.Reporter(tmp_path / "test.log")

    cpt.check_key_conflicts(
        reporter,
        "askForPassword\naskForPassword",
        "askForPassword",
    )

    assert reporter.warning_count == 1
