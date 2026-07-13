"""JUnit XML report generator."""
from __future__ import annotations

import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def generate_junit_xml(
    *,
    run_id: str,
    campaign_name: str,
    stats: dict[str, Any],
    oracle_summary: dict[str, Any] | None = None,
    summary: dict[str, Any] | None = None,
) -> str:
    """Generate JUnit XML from run results.

    Maps one run into one testsuite plus a small set of metric testcases.
    """
    cases_count = int(stats.get("cases", 0))
    tx = int(stats.get("tx", 0))
    rx = int(stats.get("rx", 0))
    errors = int(stats.get("errors", 0))
    anomalies = int(stats.get("anomalies", 0))
    duration_s = float(stats.get("duration_s", 0.0))

    testsuites = ET.Element("testsuites")
    testsuites.set("name", "vehfuzz")
    testsuites.set("time", f"{duration_s:.3f}")

    suite = ET.SubElement(testsuites, "testsuite")
    suite.set("name", campaign_name)
    suite.set("tests", str(_count_test_cases(oracle_summary)))
    suite.set("failures", str(anomalies))
    suite.set("errors", str(errors))
    suite.set("time", f"{duration_s:.3f}")
    suite.set("timestamp", datetime.now(timezone.utc).isoformat())

    props = ET.SubElement(suite, "properties")
    _add_property(props, "run_id", run_id)
    _add_property(props, "campaign", campaign_name)
    _add_property(props, "total_cases", str(cases_count))
    _add_property(props, "tx_messages", str(tx))
    _add_property(props, "rx_messages", str(rx))

    if summary and isinstance(summary.get("metrics"), dict):
        metrics = summary["metrics"]
        overall = metrics.get("overall", {})
        if isinstance(overall, dict):
            status = overall.get("status")
            if status is not None:
                _add_property(props, "metrics_status", str(status))

    _add_execution_test(suite, stats)
    _add_parsing_test(suite, summary)
    _add_anomaly_test(suite, stats, oracle_summary)
    if oracle_summary:
        _add_anomaly_findings(suite, oracle_summary)

    tree = ET.ElementTree(testsuites)
    ET.indent(tree, space="  ")
    return ET.tostring(testsuites, encoding="unicode", xml_declaration=True)


def write_junit_xml(
    path: Path,
    *,
    run_id: str,
    campaign_name: str,
    stats: dict[str, Any],
    oracle_summary: dict[str, Any] | None = None,
    summary: dict[str, Any] | None = None,
) -> None:
    """Write JUnit XML report to file."""
    xml_str = generate_junit_xml(
        run_id=run_id,
        campaign_name=campaign_name,
        stats=stats,
        oracle_summary=oracle_summary,
        summary=summary,
    )
    path.write_text(xml_str, encoding="utf-8")


def _count_test_cases(oracle_summary: dict[str, Any] | None) -> int:
    count = 2
    if oracle_summary:
        count += 1
        findings = oracle_summary.get("findings", [])
        if isinstance(findings, list):
            count += len(findings)
    else:
        count += 1
    return count


def _add_property(parent: ET.Element, name: str, value: str) -> None:
    prop = ET.SubElement(parent, "property")
    prop.set("name", name)
    prop.set("value", value)


def _add_execution_test(suite: ET.Element, stats: dict[str, Any]) -> None:
    cases = max(int(stats.get("cases", 0)), 1)
    errors = int(stats.get("errors", 0))
    success_rate = (cases - errors) / cases * 100

    tc = ET.SubElement(suite, "testcase")
    tc.set("name", "execution_success_rate")
    tc.set("classname", "vehfuzz.metrics")
    tc.set("time", f"{float(stats.get('duration_s', 0)):.3f}")

    if success_rate < 90.0:
        failure = ET.SubElement(tc, "failure")
        failure.set("message", f"Execution success rate {success_rate:.1f}% < 90% target")
        failure.set("type", "MetricBelowTarget")
        failure.text = (
            f"Total cases: {cases}\n"
            f"Errors: {errors}\n"
            f"Success rate: {success_rate:.1f}%\n"
            f"Target: >= 90%"
        )
    else:
        stdout = ET.SubElement(tc, "system-out")
        stdout.text = f"Success rate: {success_rate:.1f}% (target: >=90%)"


def _add_parsing_test(suite: ET.Element, summary: dict[str, Any] | None) -> None:
    tc = ET.SubElement(suite, "testcase")
    tc.set("name", "protocol_parsing_accuracy")
    tc.set("classname", "vehfuzz.metrics")

    if summary and isinstance(summary.get("metrics"), dict):
        metrics = summary["metrics"]
        parsing = metrics.get("parsing", {})
        if isinstance(parsing, dict):
            total = int(parsing.get("total_parsed", 0))
            failed = int(parsing.get("failed_parses", 0))
            if total > 0:
                accuracy = (total - failed) / total * 100
                tc.set("time", "0")
                if accuracy < 90.0:
                    failure = ET.SubElement(tc, "failure")
                    failure.set("message", f"Parsing accuracy {accuracy:.1f}% < 90% target")
                    failure.set("type", "MetricBelowTarget")
                    failure.text = f"Total parsed: {total}\nFailed: {failed}\nAccuracy: {accuracy:.1f}%"
                else:
                    stdout = ET.SubElement(tc, "system-out")
                    stdout.text = f"Parsing accuracy: {accuracy:.1f}% (target: >=90%)"
                return

    tc.set("time", "0")
    skipped = ET.SubElement(tc, "skipped")
    skipped.set("message", "No parsing metrics available")


def _add_anomaly_test(
    suite: ET.Element,
    stats: dict[str, Any],
    oracle_summary: dict[str, Any] | None,
) -> None:
    tc = ET.SubElement(suite, "testcase")
    tc.set("name", "anomaly_detection")
    tc.set("classname", "vehfuzz.oracle")
    tc.set("time", "0")

    anomalies = int(stats.get("anomalies", 0))
    if anomalies > 0:
        failure = ET.SubElement(tc, "failure")
        failure.set("message", f"{anomalies} anomalies detected")
        failure.set("type", "AnomalyFound")
        details = [f"Total anomalies: {anomalies}"]
        if oracle_summary and isinstance(oracle_summary, dict):
            anomaly_by_category = oracle_summary.get("anomaly_by_category")
            if isinstance(anomaly_by_category, dict):
                for key, value in anomaly_by_category.items():
                    count = int(value or 0)
                    if count > 0:
                        details.append(f"{key}: {count}")
            crash_summary = oracle_summary.get("crash_summary")
            if isinstance(crash_summary, dict):
                total_crashes = int(crash_summary.get("total_crashes", 0) or 0)
                unique_crashes = int(crash_summary.get("unique_crashes", 0) or 0)
                if total_crashes > 0:
                    details.append(f"crash_signatures: {unique_crashes}")
                    details.append(f"crash_events: {total_crashes}")
        failure.text = "\n".join(details)
    else:
        stdout = ET.SubElement(tc, "system-out")
        stdout.text = "No anomalies detected"


def _add_anomaly_findings(
    suite: ET.Element,
    oracle_summary: dict[str, Any],
) -> None:
    findings = oracle_summary.get("findings", [])
    if not isinstance(findings, list):
        return

    for i, finding in enumerate(findings):
        if not isinstance(finding, dict):
            continue

        tc = ET.SubElement(suite, "testcase")
        severity = finding.get("severity", "unknown")
        finding_type = finding.get("type", "anomaly")
        tc.set("name", f"finding_{i}_{finding_type}")
        tc.set("classname", f"vehfuzz.findings.{severity}")
        tc.set("time", "0")

        failure = ET.SubElement(tc, "failure")
        failure.set("message", finding.get("description", f"Anomaly finding #{i}"))
        failure.set("type", finding_type)

        details = []
        for key in ("case_id", "severity", "type", "description", "response_hex"):
            val = finding.get(key)
            if val is not None:
                details.append(f"{key}: {val}")
        failure.text = "\n".join(details) if details else None
