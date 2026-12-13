# Copyright 2026 The Kruise Authors
# SPDX-License-Identifier: Apache-2.0
"""Replay the report policy examples against the read-only Agentio workbench."""
import argparse
import getpass
import http.cookiejar
import json
from pathlib import Path
import urllib.error
import urllib.parse
import urllib.request


def check_traffic(api, cases):
    snapshots = {}
    for case in cases:
        query = urllib.parse.urlencode({"target": "workload", "namespace": case["namespace"], "name": case["pod"]})
        path = "diagnosis?" + query
        if path not in snapshots:
            snapshots[path] = api(path)
        snapshot = snapshots[path]
        assert snapshot["state"] == "published", (case["pod"], snapshot["state"])

        request = dict(case["request"], inspectionID=snapshot["inspectionID"])
        if case["scope"] != "workload":
            request["sandboxUID"] = next(s["uid"] for s in snapshot["sandboxes"] if s["name"] == case["scope"])
        trace = api(path, request)["trace"]
        want = case["expected"]
        assert (trace["outcome"], trace.get("status")) == (want["outcome"], want.get("status")), (case["name"], trace)
        steps = trace["steps"]
        if "rule" in want:
            index = next(i for i, step in enumerate(steps) if step["outcome"] == want["outcome"])
            assert steps[index]["rule"] == want["rule"], (case["name"], steps)
            if "match" in want:
                assert steps[index]["match"] == want["match"], (case["name"], steps[index])
            if "before" in want:
                assert any(s["rule"] == want["before"] and s["outcome"] == "matched" for s in steps[:index]), steps
            assert all(s["outcome"] == "skipped" for s in steps[index + 1:]), (case["name"], steps)
        else:
            assert all(s["outcome"] == "notMatched" for s in steps), (case["name"], trace)
        print("PASS", case["name"], "-", trace["outcome"])


def check_drafts(api, files):
    for filename, existing, rows in [
        ("draft-selector.yaml", True, {
            "policy-lab/report-canary": "added",
            "policy-lab/archive-worker": "removed",
            "policy-lab/report-runner": "retained",
        }),
        ("draft-global.yaml", False, {
            "policy-lab/report-canary": "added",
            "policy-lab/report-runner": "added",
            "policy-lab-west/report-runner": "added",
        }),
    ]:
        report = api("preview", {"yaml": (files / filename).read_text()})
        assert not report["issues"], (filename, report)
        coverage = report["coverage"]
        got = {p["namespace"] + "/" + p["name"]: p["change"] for p in coverage["pods"]}
        assert coverage["existing"] == existing and got == rows, (filename, coverage)
        for change in ("added", "removed", "retained"):
            assert coverage[change] == list(rows.values()).count(change), (filename, coverage)
        print("PASS", filename, "-", got)

    invalid = (files / "draft-invalid-cidr.yaml").read_text()
    line = next(i for i, text in enumerate(invalid.splitlines(), 1) if "/33" in text)
    report = api("preview", {"yaml": invalid})
    assert not report.get("coverage") and len(report["issues"]) == 1, report
    issue = report["issues"][0]
    assert (issue["path"], issue["line"]) == ("spec.egress.rules[0].to[0].cidr", line), issue
    print("PASS draft-invalid-cidr.yaml -", issue["path"], "line", issue["line"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", default="http://127.0.0.1:18765")
    parser.add_argument("--password-file", type=Path)
    args = parser.parse_args()
    base = args.url.rstrip("/")
    if args.password_file:
        password = args.password_file.read_text().rstrip("\r\n")
    else:
        password = getpass.getpass("Admin password: ")
    browser = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def api(path, payload=None):
        body = json.dumps(payload).encode() if payload is not None else None
        req = urllib.request.Request(base + "/api/" + path, data=body,
                                     headers={"Content-Type": "application/json", "Origin": base})
        try:
            with browser.open(req, timeout=15) as response:
                data = response.read()
        except urllib.error.HTTPError as error:
            raise RuntimeError(f"{path}: HTTP {error.code} {error.read().decode()}") from error
        return json.loads(data)["data"] if data else None

    files = Path(__file__).resolve().parent
    cases = json.loads((files / "http-cases.json").read_text())
    api("login", {"username": "admin", "password": password})
    try:
        check_traffic(api, cases)
        check_drafts(api, files)
    finally:
        api("logout", {})
    print(f"Passed {len(cases)} HTTP simulations and 3 draft previews.")


if __name__ == "__main__":
    main()
