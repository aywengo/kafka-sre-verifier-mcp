"""Test configuration: a skipped or xfailed test is a failure, never a silent pass."""

from __future__ import annotations

import pytest


def _fail_if_skipped(report, label: str) -> None:
    if report.outcome == "skipped" or hasattr(report, "wasxfail"):
        report.outcome = "failed"
        report.longrepr = f"{label}: skipped or xfailed tests are not allowed"


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    outcome = yield
    _fail_if_skipped(outcome.get_result(), item.nodeid)


@pytest.hookimpl(hookwrapper=True)
def pytest_make_collect_report(collector):
    # Module-level pytest.skip() and importorskip() surface as skipped collect reports.
    outcome = yield
    _fail_if_skipped(outcome.get_result(), str(getattr(collector, "nodeid", "collection")))
