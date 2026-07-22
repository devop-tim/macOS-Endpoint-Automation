from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest


PROJECT_ROOT = Path(__file__).resolve().parents[1]
MODULE_PATH = PROJECT_ROOT / "python" / "upgrade_readiness.py"


def load_module():
    spec = importlib.util.spec_from_file_location("upgrade_readiness", MODULE_PATH)
    assert spec is not None and spec.loader is not None

    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture()
def ur():
    return load_module()


@pytest.fixture()
def report(ur):
    return ur.ReadinessReport(
        generated_at="2026-07-22T08:00:00-04:00",
        hostname="test-mac",
        serial_number="SERIAL123",
        model_identifier="MacBookPro18,3",
        current_macos="15.6",
        current_build="24G84",
        architecture="arm64",
        approved_major=16,
    )


@pytest.mark.parametrize(
    ("version", "expected"),
    [
        ("15.6", 15),
        ("16.0", 16),
        ("14", 14),
        ("invalid", None),
        ("", None),
    ],
)
def test_parse_major_version(ur, version, expected):
    assert ur.parse_major_version(version) == expected


def test_combined_output(ur):
    result = ur.CommandResult(1, "stdout", "stderr")
    assert ur.combined_output(result) == "stdout\nstderr"


def test_add_check_pass_points(ur, report):
    ur.add_check(report, "Storage", "PASS", "ok", max_points=10)
    item = report.checks[-1]
    assert item.points == 10
    assert item.status == "PASS"


def test_add_check_review_points(ur, report):
    ur.add_check(report, "Storage", "REVIEW", "review", max_points=10)
    assert report.checks[-1].points == 5


def test_add_check_blocked_points(ur, report):
    ur.add_check(report, "Storage", "BLOCKED", "bad", max_points=10)
    assert report.checks[-1].points == 0


def test_calculate_score(ur, report):
    ur.add_check(report, "A", "PASS", "ok", max_points=10)
    ur.add_check(report, "B", "REVIEW", "review", max_points=10)
    ur.add_check(report, "C", "BLOCKED", "bad", max_points=10)
    assert ur.calculate_score(report) == 50


def test_determine_overall_status_blocked(ur, report):
    ur.add_check(report, "A", "BLOCKED", "bad")
    report.readiness_score = 100
    assert ur.determine_overall_status(report) == "BLOCKED"


def test_determine_overall_status_ready(ur, report):
    ur.add_check(report, "A", "PASS", "ok")
    report.readiness_score = 100
    assert ur.determine_overall_status(report) == "READY"


def test_determine_overall_status_review(ur, report):
    ur.add_check(report, "A", "REVIEW", "review")
    report.readiness_score = 95
    assert ur.determine_overall_status(report) == "REVIEW REQUIRED"


def test_target_version_passes(ur, report):
    ur.check_target_version(report)
    assert report.checks[-1].status == "PASS"


def test_target_version_blocks_when_newer(ur, report):
    report.current_macos = "17.0"
    ur.check_target_version(report)
    assert report.checks[-1].status == "BLOCKED"


def test_free_space_passes(ur, report, monkeypatch):
    fake = SimpleNamespace(
        total=500 * 1024**3,
        used=400 * 1024**3,
        free=100 * 1024**3,
    )
    monkeypatch.setattr(ur.shutil, "disk_usage", lambda _: fake)
    ur.check_free_space(report, 35)
    assert report.checks[-1].status == "PASS"


def test_free_space_blocks(ur, report, monkeypatch):
    fake = SimpleNamespace(
        total=500 * 1024**3,
        used=490 * 1024**3,
        free=10 * 1024**3,
    )
    monkeypatch.setattr(ur.shutil, "disk_usage", lambda _: fake)
    ur.check_free_space(report, 35)
    assert report.checks[-1].status == "BLOCKED"


def test_memory_passes(ur, report, monkeypatch):
    monkeypatch.setattr(
        ur,
        "run_command",
        lambda *_a, **_k: ur.CommandResult(0, str(16 * 1024**3), ""),
    )
    ur.check_memory(report, 8)
    assert report.checks[-1].status == "PASS"


def test_power_passes_on_ac(ur, report, monkeypatch):
    monkeypatch.setattr(
        ur,
        "run_command",
        lambda *_a, **_k: ur.CommandResult(
            0, "Now drawing from 'AC Power'", ""
        ),
    )
    ur.check_power(report, 50)
    assert report.checks[-1].status == "PASS"


def test_power_blocks_low_battery(ur, report, monkeypatch):
    monkeypatch.setattr(
        ur,
        "run_command",
        lambda *_a, **_k: ur.CommandResult(
            0, "InternalBattery-0 20%; discharging", ""
        ),
    )
    ur.check_power(report, 50)
    assert report.checks[-1].status == "BLOCKED"


def test_mdm_passes(ur, report, monkeypatch):
    monkeypatch.setattr(ur, "executable", lambda _: True)
    monkeypatch.setattr(
        ur,
        "run_command",
        lambda *_a, **_k: ur.CommandResult(
            0,
            "Enrolled via DEP: Yes\nMDM enrollment: Yes (User Approved)",
            "",
        ),
    )
    ur.check_mdm(report)
    assert report.checks[-1].status == "PASS"


def test_mdm_blocks(ur, report, monkeypatch):
    monkeypatch.setattr(ur, "executable", lambda _: True)
    monkeypatch.setattr(
        ur,
        "run_command",
        lambda *_a, **_k: ur.CommandResult(0, "MDM enrollment: No", ""),
    )
    ur.check_mdm(report)
    assert report.checks[-1].status == "BLOCKED"


def test_filevault_passes(ur, report, monkeypatch):
    monkeypatch.setattr(
        ur,
        "run_command",
        lambda *_a, **_k: ur.CommandResult(0, "FileVault is On.", ""),
    )
    ur.check_filevault(report)
    assert report.checks[-1].status == "PASS"


def test_filevault_blocks_during_conversion(ur, report, monkeypatch):
    monkeypatch.setattr(
        ur,
        "run_command",
        lambda *_a, **_k: ur.CommandResult(
            0, "Encryption in progress: 50%", ""
        ),
    )
    ur.check_filevault(report)
    assert report.checks[-1].status == "BLOCKED"


def test_bootstrap_token_passes(ur, report, monkeypatch):
    monkeypatch.setattr(
        ur,
        "run_command",
        lambda *_a, **_k: ur.CommandResult(
            0, "Bootstrap Token escrowed to server: YES", ""
        ),
    )
    ur.check_bootstrap_token(report)
    assert report.checks[-1].status == "PASS"


def test_bootstrap_token_blocks_arm_when_missing(ur, report, monkeypatch):
    monkeypatch.setattr(
        ur,
        "run_command",
        lambda *_a, **_k: ur.CommandResult(
            0, "Bootstrap Token escrowed to server: NO", ""
        ),
    )
    ur.check_bootstrap_token(report)
    assert report.checks[-1].status == "BLOCKED"


def test_required_apps_pass(ur, report, tmp_path):
    app1 = tmp_path / "A.app"
    app2 = tmp_path / "B.app"
    app1.mkdir()
    app2.mkdir()
    ur.check_required_apps(report, [str(app1), str(app2)])
    assert report.checks[-1].status == "PASS"


def test_required_apps_block(ur, report, tmp_path):
    app1 = tmp_path / "A.app"
    app1.mkdir()
    app2 = tmp_path / "Missing.app"
    ur.check_required_apps(report, [str(app1), str(app2)])
    assert report.checks[-1].status == "BLOCKED"


def test_update_deferral_passes(ur, report):
    ur.check_update_deferral(report, "MajorPeriodInDays = 60")
    assert report.checks[-1].status == "PASS"


def test_update_deferral_reviews_when_missing(ur, report):
    ur.check_update_deferral(report, "PayloadIdentifier = com.example.test")
    assert report.checks[-1].status == "REVIEW"


def test_report_output(ur, report):
    ur.add_check(report, "Example", "PASS", "ok")
    report.readiness_score = 100
    report.overall_status = "READY"
    output = ur.report_as_text(report)
    assert "Readiness Score : 100/100" in output
    assert "OVERALL RESULT  : READY" in output


def test_report_to_dict_counts(ur, report):
    ur.add_check(report, "A", "PASS", "ok")
    ur.add_check(report, "B", "REVIEW", "review")
    data = ur.report_to_dict(report)
    assert data["passed_count"] == 1
    assert data["review_count"] == 1
    assert data["blocked_count"] == 0
