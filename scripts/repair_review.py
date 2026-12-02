#!/usr/bin/env python3
"""Independent review of fictional repair-contract deposit/refund cases.

Each case is staged from its published ZIP into a fresh temporary directory
and verified by a separate Python process using only the verifier and signed
artifacts inside that ZIP.  This program never reads ``cabinet/private`` and
never imports the cooperative builder.

Expected verdicts encode the brief's required behaviours; the reviewer also
checks specific findings/figures for the illustrative scenarios.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

os.umask(0o022)
WORKSPACE = Path(__file__).resolve().parent.parent
CASES = WORKSPACE / "deliverables" / "repair-cases"
REVIEWS = WORKSPACE / "deliverables" / "reviews"
NOW = "2026-11-26T09:00:00Z"


@dataclass(frozen=True)
class Case:
    name: str
    expect_ok: bool
    expect_failure: str | None = None
    # Subset of computed figures to assert (dotted path into report["computed"]).
    expect_figures: dict[str, Any] = field(default_factory=dict)
    expect_check_ids: tuple[str, ...] = ()
    expect_warn_ids: tuple[str, ...] = ()


def cases() -> list[Case]:
    return [
        Case("repair-01-ordinary-close", expect_ok=True,
             expect_figures={
                 "ledger.actual_cash": 8,
                 "ledger.preservation_expenses_paid": 2,
                 "ledger.available_security": 6,
                 "ledger.paid_total": 3,
                 "ledger.remaining_security": 3,
                 "settlement.receipts_total": 3,
                 "settlement.settlement_total": 3,
                 "paid_items": ["A"],
             },
             expect_check_ids=("settlement-reconciled",)),        Case("repair-02-past-and-pending", expect_ok=True,
             expect_figures={
                 "ledger.registered_refundable": 3,
                 "ledger.paid_total": 0,
                 "eligible_items": ["A"],
                 "paid_items": [],
                 "held_items": ["A"],
             },
             expect_check_ids=("method-b-ledger",)),
        Case("repair-03-contract-replaced", expect_ok=True,
             expect_figures={
                 "ledger.paid_total": 7,
                 "settlement.settlement_total": 7,
             },
             expect_check_ids=("settlement-reconciled",)),
        Case("repair-04-shortfall-held", expect_ok=True,
             expect_figures={
                 "ledger.actual_cash": 2,
                 "ledger.preservation_expenses_paid": 2,
                 "ledger.available_security": 0,
                 "ledger.paid_total": 0,
                 "ledger.registered_refundable": 3,
                 "held_items": ["A"],
             },
             expect_check_ids=("method-b-ledger",)),
        Case("repair-04b-shortfall-forbidden-receipt", expect_ok=False,
             expect_failure="refund-exceeds-available"),
        Case("repair-05-wrong-item", expect_ok=False,
             expect_failure="acceptance-item-mismatch",
             expect_figures={"ledger.paid_total": 0,
                             "ledger.registered_refundable": 0},
             expect_warn_ids=("estimate-excluded",)),
        Case("repair-06-applications-and-duplicates", expect_ok=True,
             expect_figures={
                 "ledger.paid_total": 7,
                 "settlement.receipts_total": 7,
                 "settlement.settlement_total": 7,
             },
             expect_check_ids=("settlement-reconciled",),
             expect_warn_ids=("duplicate-application-excluded",
                              "duplicate-receipt-excluded")),
        Case("repair-07-dispute-lock", expect_ok=True,
             expect_figures={
                 "ledger.actual_cash": 7,
                 "ledger.locked_disputed": 3,
                 "ledger.available_security": 3,
                 "ledger.paid_total": 3,
             },
             expect_check_ids=("settlement-reconciled",)),
        Case("repair-08-queue-number-not-payment", expect_ok=False,
             expect_failure="queue-number-not-payment",
             expect_figures={"ledger.paid_total": 0}),
    ]


def dig(obj: Any, dotted: str) -> Any:
    cur = obj
    for part in dotted.split("."):
        if not isinstance(cur, dict):
            return "<<missing>>"
        cur = cur.get(part, "<<missing>>")
    return cur


def run_case(case: Case) -> dict[str, Any]:
    zip_path = CASES / f"{case.name}.zip"
    if not zip_path.is_file():
        return {"case": case.name, "passed": False,
                "problems": [f"missing zip {zip_path}"]}
    with tempfile.TemporaryDirectory(prefix=f"repair-review-{case.name}-") as td:
        stage = Path(td)
        shutil.copy2(zip_path, stage / zip_path.name)
        with zipfile.ZipFile(stage / zip_path.name) as zf:
            zf.extractall(stage)
        manifests = list(stage.glob("**/manifest.json"))
        if len(manifests) != 1:
            return {"case": case.name, "passed": False,
                    "problems": [f"expected 1 manifest, found {len(manifests)}"]}
        bundle = manifests[0].parent
        verifier = bundle / "verify_repair_independent.py"
        proc = subprocess.run(
            [sys.executable, str(verifier), str(bundle), "--json", "--now", NOW],
            cwd=stage, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(stage),
                 "PYTHONDONTWRITEBYTECODE": "1", "LANG": os.environ.get("LANG", "C.UTF-8")},
        )
        try:
            report = json.loads(proc.stdout)
        except json.JSONDecodeError:
            return {"case": case.name, "passed": False,
                    "problems": [f"non-JSON verifier output: {proc.stdout[:200]}"],
                    "stderr": proc.stderr}

        problems: list[str] = []
        if report.get("ok") is not case.expect_ok:
            problems.append(f"ok={report.get('ok')} != expected {case.expect_ok}")
        expected_rc = 0 if case.expect_ok else 2
        if proc.returncode != expected_rc:
            problems.append(f"exit {proc.returncode} != expected {expected_rc}")
        if case.expect_failure:
            ids = {f.get("id") for f in report.get("failures", [])}
            if case.expect_failure not in ids:
                problems.append(f"missing failure {case.expect_failure}; got {sorted(ids)}")
        computed = report.get("computed", {})
        for path, want in case.expect_figures.items():
            got = dig(computed, path)
            if got != want:
                problems.append(f"{path}: got {got!r} != expected {want!r}")
        check_ids = {c.get("id") for c in report.get("checks", [])}
        for cid in case.expect_check_ids:
            if cid not in check_ids:
                problems.append(f"missing check {cid}")
        warn_ids = {c.get("id") for c in report.get("checks", []) if c.get("status") == "warn"}
        for wid in case.expect_warn_ids:
            if wid not in warn_ids:
                problems.append(f"missing warning {wid}; warnings={sorted(warn_ids)}")

        return {
            "case": case.name,
            "passed": not problems,
            "problems": problems,
            "exit_code": proc.returncode,
            "summary": report.get("summary"),
            "computed": computed,
            "failures": report.get("failures", []),
            "warnings": sorted(warn_ids),
        }


def main() -> int:
    results = [run_case(c) for c in cases()]
    REVIEWS.mkdir(parents=True, exist_ok=True)
    for r in results:
        (REVIEWS / f"repair-{r['case']}.json").write_text(
            json.dumps(r, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    passed = sum(1 for r in results if r["passed"])
    lines = [
        "# Repair-contract deposit/refund review",
        "",
        f"Passed expectations: **{passed}/{len(results)}**",
        "",
        "Every case was staged from its published ZIP into a fresh temporary directory and",
        "verified by a separate process using only the signed artifacts inside the ZIP.",
        "",
        "| Case | Result | Exit | Summary |",
        "|---|---|---:|---|",
    ]
    for r in results:
        status = "PASS" if r["passed"] else "FAIL"
        lines.append(f"| {r['case']} | {status} | {r.get('exit_code', 'ERR')} | "
                     f"{r.get('summary', '')} |")
        for p in r.get("problems", []):
            lines.append(f"| | ↳ | | {p} |")
    (REVIEWS / "REPAIR_REVIEW.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    (REVIEWS / "repair-review-summary.json").write_text(
        json.dumps({"passed": passed, "total": len(results), "results": results},
                   ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    for r in results:
        print(("PASS " if r["passed"] else "FAIL ") + r["case"]
              + ("" if r["passed"] else f"  {r['problems']}"))
    print(f"\nWrote {REVIEWS / 'REPAIR_REVIEW.md'}  ({passed}/{len(results)})")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
