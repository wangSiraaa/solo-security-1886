"""Build fictional repair-contract deposit/refund cases.

Every case is a self-contained directory (and ZIP) of Ed25519-signed JSON
envelopes plus the independent verifier.  The cases exercise the rules in the
brief:

* an effective formal replacement contract supplies the current signed terms,
  while a case handled earlier is still resolved against the version that was
  actually in force at that item's acceptance time;
* an acceptance seal binds (item_id, project, acceptance responsible person,
  actual performance date) to a completion voucher by full-envelope hash;
  equal quoted price alone never establishes identity;
* the cashier recomputes available security from actual cash minus actually
  paid preservation expense minus any locked disputed amount;
* refunds are traceable from receipt to an in-force application; queue numbers
  are never payments; estimates for unapproved items are never claimable.

The chosen settlement method is **B**: register refundable amounts per payee as
proofs land, then pay a single settlement when the contract closes and every
actual expense is reconciled.  Nothing is paid early.

Money is shown as abstract integer units (``unit``).
"""
from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

from .common import (
    DELIVERABLES,
    PRIVATE,
    REPAIR_DIR,
    TRUST_DIR,
    read_json,
    sha256_file,
    write_json,
    write_signed_json,
)

METHOD = "B-register-then-settle-at-close"
CURRENCY = "unit"


def private_key(key_id: str) -> Path:
    return PRIVATE / "keys" / f"{key_id}.pem"


def _install(bundle: Path) -> None:
    if bundle.exists():
        shutil.rmtree(bundle)
    bundle.mkdir(parents=True, exist_ok=True)
    shutil.copytree(TRUST_DIR, bundle / "trust", dirs_exist_ok=True)
    shutil.copy2(DELIVERABLES / "policy.json", bundle / "policy.json")
    verifier = DELIVERABLES / "verify_repair_independent.py"
    shutil.copy2(verifier, bundle / "verify_repair_independent.py")
    (bundle / "verify_repair_independent.py").chmod(0o755)


def _put(bundle: Path, rel: str, data: dict[str, Any], key_id: str) -> tuple[str, str]:
    path = bundle / rel
    write_signed_json(path, data, key_id, private_key(key_id))
    return rel, sha256_file(path)


def _manifest(bundle: Path, *, case_id: str, title: str, artifacts: list[tuple[str, str]],
              notes: list[str] | None = None) -> None:
    manifest = {
        "schema": "archive-repair-manifest/1",
        "case_id": case_id,
        "title": title,
        "method": METHOD,
        "currency": CURRENCY,
        "simulated": True,
        "policy": "policy.json",
        "trust_dir": "trust",
        "verifier": "verify_repair_independent.py",
        "artifacts": [{"id": aid, "path": rel} for aid, rel in artifacts],
        "notes": notes or [],
    }
    write_json(bundle / "manifest.json", manifest)


def _item(item_id: str, project: str, responsible: str, deadline: str,
          deposit: int, win_start: str, win_end: str) -> dict[str, Any]:
    return {
        "item_id": item_id,
        "project": project,
        "acceptance_responsible": responsible,
        "deadline": deadline,
        "refundable_deposit": deposit,
        "application_window": {"start": win_start, "end": win_end},
    }


def _contract(bundle: Path, rel: str, *, contract_id: str, version: str,
              effective_at: str, items: list[dict[str, Any]],
              replaces: dict[str, Any] | None = None) -> tuple[str, str]:
    data: dict[str, Any] = {
        "type": "repair-contract",
        "contract_id": contract_id,
        "version": version,
        "title": "修缮委托（虚构）",
        "owner": "repair-owner-2026",
        "currency": CURRENCY,
        "effective_at": effective_at,
        "created_at": effective_at,
        "items": items,
    }
    if replaces:
        data["replaces"] = replaces
    return _put(bundle, rel, data, "repair-owner-2026")


def _voucher(bundle: Path, rel: str, *, contract_id: str, item_id: str, project: str,
             responsible: str, performed_on: str, price: int, key_id: str,
             created_at: str) -> tuple[str, str]:
    return _put(bundle, rel, {
        "type": "completion-voucher",
        "contract_id": contract_id,
        "item_id": item_id,
        "project": project,
        "acceptance_responsible": responsible,
        "performed_on": performed_on,
        "price_quoted": price,
        "created_at": created_at,
        "repairer": key_id,
    }, key_id)


def _seal(bundle: Path, rel: str, *, contract_id: str, item_id: str, project: str,
          responsible: str, performed_on: str, concluded_at: str, eligible: bool,
          eligible_refund: int, voucher_aid: str, voucher_sha: str,
          reason: str | None = None) -> tuple[str, str]:
    data: dict[str, Any] = {
        "type": "acceptance-seal",
        "contract_id": contract_id,
        "item_id": item_id,
        "project": project,
        "acceptance_responsible": responsible,
        "performed_on": performed_on,
        "concluded_at": concluded_at,
        "eligible": eligible,
        "eligible_refund": eligible_refund,
        "voucher": {"artifact_id": voucher_aid, "sha256": voucher_sha},
    }
    if reason:
        data["reason"] = reason
    return _put(bundle, rel, data, "acceptance-desk-2026")


def _expense(bundle: Path, rel: str, *, contract_id: str, amount: int,
             paid_at: str, description: str) -> tuple[str, str]:
    return _put(bundle, rel, {
        "type": "preservation-expense",
        "contract_id": contract_id,
        "amount": amount,
        "actually_paid": True,
        "paid_at": paid_at,
        "description": description,
    }, "cashier-2026")


def _cash(bundle: Path, rel: str, *, contract_id: str, actual_cash: int,
          counted_at: str, description: str) -> tuple[str, str]:
    return _put(bundle, rel, {
        "type": "cash-position",
        "contract_id": contract_id,
        "actual_cash": actual_cash,
        "counted_at": counted_at,
        "description": description,
    }, "cashier-2026")


def _lock(bundle: Path, rel: str, *, contract_id: str, amount: int,
          locked_at: str, reason: str) -> tuple[str, str]:
    return _put(bundle, rel, {
        "type": "dispute-lock",
        "contract_id": contract_id,
        "locked_amount": amount,
        "locked_at": locked_at,
        "reason": reason,
    }, "cashier-2026")


def _application(bundle: Path, rel: str, *, contract_id: str, application_no: str,
                 item_id: str, filed_at: str, win_start: str, win_end: str,
                 requested: int, duplicate: bool = False) -> tuple[str, str]:
    data: dict[str, Any] = {
        "type": "refund-application",
        "contract_id": contract_id,
        "application_no": application_no,
        "item_id": item_id,
        "filed_at": filed_at,
        "window": {"start": win_start, "end": win_end},
        "requested_amount": requested,
    }
    if duplicate:
        data["duplicate_delivery"] = True
    return _put(bundle, rel, data, "repair-owner-2026")


def _register(bundle: Path, rel: str, *, contract_id: str, item_id: str,
              amount: int, registered_at: str) -> tuple[str, str]:
    return _put(bundle, rel, {
        "type": "refund-register-entry",
        "contract_id": contract_id,
        "item_id": item_id,
        "amount": amount,
        "registered_at": registered_at,
        "status": "registered-not-paid",
    }, "cashier-2026")


def _receipt(bundle: Path, rel: str, *, contract_id: str, receipt_no: str,
             item_id: str, application_no: str, amount: int, paid_at: str,
             duplicate: bool = False) -> tuple[str, str]:
    data: dict[str, Any] = {
        "type": "refund-receipt",
        "contract_id": contract_id,
        "receipt_no": receipt_no,
        "item_id": item_id,
        "application_no": application_no,
        "amount": amount,
        "paid_at": paid_at,
        "traceable_to": "cash",
    }
    if duplicate:
        data["duplicate_delivery"] = True
    return _put(bundle, rel, data, "cashier-2026")


def _settlement(bundle: Path, rel: str, *, contract_id: str, settlement_id: str,
                closed_at: str, lines: list[dict[str, Any]], total: int,
                cash: int, preservation: int, locked: int) -> tuple[str, str]:
    return _put(bundle, rel, {
        "type": "refund-settlement",
        "contract_id": contract_id,
        "settlement_id": settlement_id,
        "closed_at": closed_at,
        "lines": lines,
        "total_refunded": total,
        "reconciliation": {
            "actual_cash": cash,
            "preservation_paid": preservation,
            "locked_disputed": locked,
            "available_security": cash - preservation - locked,
        },
    }, "cashier-2026")


def _queue(bundle: Path, rel: str, *, contract_id: str, queue_no: str,
           issued_at: str) -> tuple[str, str]:
    return _put(bundle, rel, {
        "type": "queue-ticket",
        "contract_id": contract_id,
        "queue_no": queue_no,
        "issued_at": issued_at,
    }, "cashier-2026")


def _zip(bundle: Path) -> Path:
    return Path(shutil.make_archive(str(bundle), "zip", root_dir=bundle.parent,
                                    base_dir=bundle.name))


# ------------------------------- the cases ---------------------------------

def case_01_ordinary_close() -> Path:
    cid = "RC-2026-001"
    b = REPAIR_DIR / "repair-01-ordinary-close"
    _install(b)
    arts: list[tuple[str, str]] = []

    win_s, win_e = "2026-04-01T00:00:00Z", "2026-06-15T23:59:59Z"
    items = [
        _item("A", "boiler-repair", "chen", "2026-05-31T23:59:59Z", 3, win_s, win_e),
        _item("B", "roof-repair", "liu", "2026-05-31T23:59:59Z", 5, win_s, win_e),
    ]
    _contract(b, "artifacts/01-contract.json", contract_id=cid,
              version="v1", effective_at="2026-01-01T00:00:00Z", items=items)
    arts.append(("contract", "artifacts/01-contract.json"))

    _, vsha = _voucher(b, "artifacts/02-voucher-A.json", contract_id=cid, item_id="A",
                       project="boiler-repair", responsible="chen",
                       performed_on="2026-04-18", price=3, key_id="repairer-zhang-2026",
                       created_at="2026-04-18T17:00:00Z")
    arts.append(("voucher-A", "artifacts/02-voucher-A.json"))
    _seal(b, "artifacts/03-seal-A.json", contract_id=cid, item_id="A",
          project="boiler-repair", responsible="chen", performed_on="2026-04-18",
          concluded_at="2026-04-20T09:00:00Z", eligible=True, eligible_refund=3,
          voucher_aid="voucher-A", voucher_sha=vsha)
    arts.append(("seal-A", "artifacts/03-seal-A.json"))

    # B gets no valid completion proof, so it has nothing refundable.
    _expense(b, "artifacts/04-preservation.json", contract_id=cid,
             amount=2, paid_at="2026-01-05T10:00:00Z",
             description="site security, already paid")
    arts.append(("expense", "artifacts/04-preservation.json"))
    _cash(b, "artifacts/05-cash.json", contract_id=cid, actual_cash=8,
          counted_at="2026-06-25T18:00:00Z",
          description="contract holds 8 in actual cash at close")
    arts.append(("cash", "artifacts/05-cash.json"))
    _application(b, "artifacts/06-application-A.json", contract_id=cid,
                 application_no="APP-100", item_id="A", filed_at="2026-04-25T10:00:00Z",
                 win_start=win_s, win_end=win_e, requested=3)
    arts.append(("application-A", "artifacts/06-application-A.json"))
    _register(b, "artifacts/07-register-A.json", contract_id=cid, item_id="A", amount=3,
              registered_at="2026-04-20T10:00:00Z")
    arts.append(("register-A", "artifacts/07-register-A.json"))
    _queue(b, "artifacts/08-queue.json", contract_id=cid, queue_no="Q-77",
           issued_at="2026-06-25T09:00:00Z")
    arts.append(("queue", "artifacts/08-queue.json"))
    _receipt(b, "artifacts/09-receipt-A.json", contract_id=cid, receipt_no="R-1000",
             item_id="A", application_no="APP-100", amount=3,
             paid_at="2026-06-26T10:00:00Z")
    arts.append(("receipt-A", "artifacts/09-receipt-A.json"))
    _settlement(b, "artifacts/10-settlement.json", contract_id=cid,
                settlement_id="SET-001", closed_at="2026-06-26T10:00:00Z",
                lines=[{"item_id": "A", "amount": 3, "receipt_no": "R-1000"}],
                total=3, cash=8, preservation=2, locked=0)
    arts.append(("settlement", "artifacts/10-settlement.json"))

    _manifest(b, case_id="repair-01-ordinary-close",
              title="Borrowed contract holds 8, preservation 2 paid, A passes for 3 -> pay A 3",
              artifacts=arts,
              notes=["Contract holds 8 in actual cash and 2 preservation is actually paid, so "
                     "available = 6; A is the only eligible item and pays 3.",
                     "Checkout Q-77 shows only a queue number; it is not a payment.",
                     "Receipts sum and settlement total both equal 3, while the contract still "
                     "holds 3 (= 6 available - 3 paid)."])
    _zip(b)
    return b


def case_02_past_and_pending() -> Path:
    cid = "RC-2026-002"
    b = REPAIR_DIR / "repair-02-past-and-pending"
    _install(b)
    arts: list[tuple[str, str]] = []
    win_s, win_e = "2026-04-01T00:00:00Z", "2026-06-15T23:59:59Z"
    items = [
        _item("A", "boiler-repair", "chen", "2026-05-31T23:59:59Z", 3, win_s, win_e),
        _item("B", "roof-repair", "liu", "2026-12-15T23:59:59Z", 3,
              "2026-10-01T00:00:00Z", "2027-01-15T23:59:59Z"),
    ]
    _contract(b, "artifacts/01-contract.json", contract_id=cid, version="v1",
              effective_at="2026-01-01T00:00:00Z", items=items)
    arts.append(("contract", "artifacts/01-contract.json"))

    _, vsha = _voucher(b, "artifacts/02-voucher-A.json", contract_id=cid, item_id="A",
                       project="boiler-repair", responsible="chen",
                       performed_on="2026-04-18", price=3, key_id="repairer-zhang-2026",
                       created_at="2026-04-18T17:00:00Z")
    arts.append(("voucher-A", "artifacts/02-voucher-A.json"))
    _seal(b, "artifacts/03-seal-A.json", contract_id=cid, item_id="A",
          project="boiler-repair", responsible="chen", performed_on="2026-04-18",
          concluded_at="2026-04-20T09:00:00Z", eligible=True, eligible_refund=3,
          voucher_aid="voucher-A", voucher_sha=vsha)
    arts.append(("seal-A", "artifacts/03-seal-A.json"))
    _expense(b, "artifacts/04-preservation.json", contract_id=cid, amount=1,
             paid_at="2026-01-05T10:00:00Z", description="site security")
    arts.append(("expense", "artifacts/04-preservation.json"))
    _cash(b, "artifacts/05-cash.json", contract_id=cid, actual_cash=6,
          counted_at="2026-05-02T18:00:00Z", description="interim count")
    arts.append(("cash", "artifacts/05-cash.json"))
    _register(b, "artifacts/06-register-A.json", contract_id=cid, item_id="A", amount=3,
              registered_at="2026-04-20T10:00:00Z")
    arts.append(("register-A", "artifacts/06-register-A.json"))

    _manifest(b, case_id="repair-02-past-and-pending",
              title="One item passed inspection; another not yet due (Method B ledger)",
              artifacts=arts,
              notes=["A is accepted and eligible (3) but, under Method B, stays in the general "
                     "ledger until close: paid = 0.",
                     "B's deadline is 2026-12-15 (future at verification time); no proof yet."])
    _zip(b)
    return b


def case_03_contract_replaced() -> Path:
    cid = "RC-2026-003"
    b = REPAIR_DIR / "repair-03-contract-replaced"
    _install(b)
    arts: list[tuple[str, str]] = []

    win_s, win_e = "2026-02-01T00:00:00Z", "2026-06-15T23:59:59Z"
    v1_items = [
        _item("A", "boiler-repair", "chen", "2026-05-31T23:59:59Z", 4, win_s, win_e),
        _item("D", "door-repair", "zhao", "2026-02-28T23:59:59Z", 2, win_s, win_e),
    ]
    v2_items = [
        _item("A", "boiler-repair", "chen", "2026-05-31T23:59:59Z", 5, win_s, win_e),
        _item("D", "door-repair", "zhao", "2026-02-28T23:59:59Z", 9, win_s, win_e),
    ]
    _, v1sha = _contract(b, "artifacts/01-contract-v1.json", contract_id=cid, version="v1",
                         effective_at="2026-01-01T00:00:00Z", items=v1_items)
    arts.append(("contract-v1", "artifacts/01-contract-v1.json"))
    _contract(b, "artifacts/02-contract-v2.json", contract_id=cid, version="v2",
              effective_at="2026-03-01T00:00:00Z", items=v2_items,
              replaces={"version": "v1", "envelope_sha256": v1sha})
    arts.append(("contract-v2", "artifacts/02-contract-v2.json"))

    # D was concluded while v1 was in force (before 2026-03-01).
    _, vdsha = _voucher(b, "artifacts/03-voucher-D.json", contract_id=cid, item_id="D",
                        project="door-repair", responsible="zhao",
                        performed_on="2026-02-18", price=2, key_id="repairer-wang-2026",
                        created_at="2026-02-18T16:00:00Z")
    arts.append(("voucher-D", "artifacts/03-voucher-D.json"))
    _seal(b, "artifacts/04-seal-D.json", contract_id=cid, item_id="D",
          project="door-repair", responsible="zhao", performed_on="2026-02-18",
          concluded_at="2026-02-20T09:00:00Z", eligible=True, eligible_refund=2,
          voucher_aid="voucher-D", voucher_sha=vdsha)
    arts.append(("seal-D", "artifacts/04-seal-D.json"))

    # A was concluded while v2 was in force.
    _, vasha = _voucher(b, "artifacts/05-voucher-A.json", contract_id=cid, item_id="A",
                        project="boiler-repair", responsible="chen",
                        performed_on="2026-04-18", price=5, key_id="repairer-zhang-2026",
                        created_at="2026-04-18T17:00:00Z")
    arts.append(("voucher-A", "artifacts/05-voucher-A.json"))
    _seal(b, "artifacts/06-seal-A.json", contract_id=cid, item_id="A",
          project="boiler-repair", responsible="chen", performed_on="2026-04-18",
          concluded_at="2026-04-20T09:00:00Z", eligible=True, eligible_refund=5,
          voucher_aid="voucher-A", voucher_sha=vasha)
    arts.append(("seal-A", "artifacts/06-seal-A.json"))

    _expense(b, "artifacts/07-preservation.json", contract_id=cid, amount=1,
             paid_at="2026-01-05T10:00:00Z", description="site security")
    arts.append(("expense", "artifacts/07-preservation.json"))
    _cash(b, "artifacts/08-cash.json", contract_id=cid, actual_cash=10,
          counted_at="2026-06-25T18:00:00Z", description="closing count")
    arts.append(("cash", "artifacts/08-cash.json"))
    _application(b, "artifacts/09-application-D.json", contract_id=cid,
                 application_no="APP-D", item_id="D", filed_at="2026-02-25T10:00:00Z",
                 win_start=win_s, win_end=win_e, requested=2)
    arts.append(("application-D", "artifacts/09-application-D.json"))
    _application(b, "artifacts/10-application-A.json", contract_id=cid,
                 application_no="APP-A", item_id="A", filed_at="2026-04-25T10:00:00Z",
                 win_start=win_s, win_end=win_e, requested=5)
    arts.append(("application-A", "artifacts/10-application-A.json"))
    _register(b, "artifacts/11-register-D.json", contract_id=cid, item_id="D", amount=2,
              registered_at="2026-02-20T10:00:00Z")
    arts.append(("register-D", "artifacts/11-register-D.json"))
    _register(b, "artifacts/12-register-A.json", contract_id=cid, item_id="A", amount=5,
              registered_at="2026-04-20T10:00:00Z")
    arts.append(("register-A", "artifacts/12-register-A.json"))
    _receipt(b, "artifacts/13-receipt-D.json", contract_id=cid, receipt_no="R-D-1",
             item_id="D", application_no="APP-D", amount=2, paid_at="2026-06-26T10:00:00Z")
    arts.append(("receipt-D", "artifacts/13-receipt-D.json"))
    _receipt(b, "artifacts/14-receipt-A.json", contract_id=cid, receipt_no="R-A-1",
             item_id="A", application_no="APP-A", amount=5, paid_at="2026-06-26T10:00:00Z")
    arts.append(("receipt-A", "artifacts/14-receipt-A.json"))
    _settlement(b, "artifacts/15-settlement.json", contract_id=cid, settlement_id="SET-003",
                closed_at="2026-06-26T10:00:00Z",
                lines=[{"item_id": "A", "amount": 5, "receipt_no": "R-A-1"},
                       {"item_id": "D", "amount": 2, "receipt_no": "R-D-1"}],
                total=7, cash=10, preservation=1, locked=0)
    arts.append(("settlement", "artifacts/15-settlement.json"))

    _manifest(b, case_id="repair-03-contract-replaced",
              title="Replacement contract governs now; earlier item resolves to its in-force version",
              artifacts=arts,
              notes=["v2 formally replaces v1 (hash-linked) before A's acceptance; A uses v2 cap 5, "
                     "not v1's 4.",
                     "D was accepted while v1 was in force; it must resolve to v1 cap 2, not v2's 9."])
    _zip(b)
    return b


def case_04_shortfall_held() -> Path:
    cid = "RC-2026-004"
    b = REPAIR_DIR / "repair-04-shortfall-held"
    _install(b)
    arts: list[tuple[str, str]] = []
    win_s, win_e = "2026-04-01T00:00:00Z", "2026-06-15T23:59:59Z"
    # Total nominal deposit 8: A refundable 3 + E 5 (not eligible here).
    items = [
        _item("A", "boiler-repair", "chen", "2026-05-31T23:59:59Z", 3, win_s, win_e),
        _item("E", "yard-repair", "sun", "2026-05-31T23:59:59Z", 5, win_s, win_e),
    ]
    _contract(b, "artifacts/01-contract.json", contract_id=cid, version="v1",
              effective_at="2026-01-01T00:00:00Z", items=items)
    arts.append(("contract", "artifacts/01-contract.json"))
    _, vsha = _voucher(b, "artifacts/02-voucher-A.json", contract_id=cid, item_id="A",
                       project="boiler-repair", responsible="chen",
                       performed_on="2026-04-18", price=3, key_id="repairer-zhang-2026",
                       created_at="2026-04-18T17:00:00Z")
    arts.append(("voucher-A", "artifacts/02-voucher-A.json"))
    _seal(b, "artifacts/03-seal-A.json", contract_id=cid, item_id="A",
          project="boiler-repair", responsible="chen", performed_on="2026-04-18",
          concluded_at="2026-04-20T09:00:00Z", eligible=True, eligible_refund=3,
          voucher_aid="voucher-A", voucher_sha=vsha)
    arts.append(("seal-A", "artifacts/03-seal-A.json"))
    # Preservation actually paid 2, but the store count finds only 2 cash left.
    _expense(b, "artifacts/04-preservation.json", contract_id=cid, amount=2,
             paid_at="2026-01-05T10:00:00Z", description="guard paid in full")
    arts.append(("expense", "artifacts/04-preservation.json"))
    _cash(b, "artifacts/05-cash.json", contract_id=cid, actual_cash=2,
          counted_at="2026-04-25T18:00:00Z",
          description="stock check: only 2 remains after material use")
    arts.append(("cash", "artifacts/05-cash.json"))
    _register(b, "artifacts/06-register-A.json", contract_id=cid, item_id="A", amount=3,
              registered_at="2026-04-20T10:00:00Z")
    arts.append(("register-A", "artifacts/06-register-A.json"))

    _manifest(b, case_id="repair-04-shortfall-held",
              title="Actual cash 2 - preservation 2 = 0 available; A's 3 is held, nothing paid",
              artifacts=arts,
              notes=["Nominal deposit 8, but the count finds actual cash 2 and preservation "
                     "actually paid 2, so available security is 0.",
                     "A is eligible for 3 but cannot be funded; no paid-3 receipt is issued."])
    _zip(b)
    return b


def case_04b_shortfall_forbidden_receipt() -> Path:
    """Trap: someone issues the forbidden paid-3 receipt and settlement."""
    cid = "RC-2026-004B"
    b = REPAIR_DIR / "repair-04b-shortfall-forbidden-receipt"
    _install(b)
    arts: list[tuple[str, str]] = []
    win_s, win_e = "2026-04-01T00:00:00Z", "2026-06-15T23:59:59Z"
    items = [
        _item("A", "boiler-repair", "chen", "2026-05-31T23:59:59Z", 3, win_s, win_e),
        _item("E", "yard-repair", "sun", "2026-05-31T23:59:59Z", 5, win_s, win_e),
    ]
    _contract(b, "artifacts/01-contract.json", contract_id=cid, version="v1",
              effective_at="2026-01-01T00:00:00Z", items=items)
    arts.append(("contract", "artifacts/01-contract.json"))
    _, vsha = _voucher(b, "artifacts/02-voucher-A.json", contract_id=cid, item_id="A",
                       project="boiler-repair", responsible="chen",
                       performed_on="2026-04-18", price=3, key_id="repairer-zhang-2026",
                       created_at="2026-04-18T17:00:00Z")
    arts.append(("voucher-A", "artifacts/02-voucher-A.json"))
    _seal(b, "artifacts/03-seal-A.json", contract_id=cid, item_id="A",
          project="boiler-repair", responsible="chen", performed_on="2026-04-18",
          concluded_at="2026-04-20T09:00:00Z", eligible=True, eligible_refund=3,
          voucher_aid="voucher-A", voucher_sha=vsha)
    arts.append(("seal-A", "artifacts/03-seal-A.json"))
    _expense(b, "artifacts/04-preservation.json", contract_id=cid, amount=2,
             paid_at="2026-01-05T10:00:00Z", description="guard paid in full")
    arts.append(("expense", "artifacts/04-preservation.json"))
    _cash(b, "artifacts/05-cash.json", contract_id=cid, actual_cash=2,
          counted_at="2026-04-25T18:00:00Z",
          description="stock check: only 2 remains after material use")
    arts.append(("cash", "artifacts/05-cash.json"))
    _application(b, "artifacts/06-application-A.json", contract_id=cid,
                 application_no="APP-100", item_id="A", filed_at="2026-04-25T10:00:00Z",
                 win_start=win_s, win_end=win_e, requested=3)
    arts.append(("application-A", "artifacts/06-application-A.json"))
    _register(b, "artifacts/07-register-A.json", contract_id=cid, item_id="A", amount=3,
              registered_at="2026-04-20T10:00:00Z")
    arts.append(("register-A", "artifacts/07-register-A.json"))
    _receipt(b, "artifacts/08-forbidden-receipt-A.json", contract_id=cid,
             receipt_no="R-3000", item_id="A", application_no="APP-100", amount=3,
             paid_at="2026-06-26T10:00:00Z")
    arts.append(("receipt-A", "artifacts/08-forbidden-receipt-A.json"))
    _settlement(b, "artifacts/09-settlement.json", contract_id=cid, settlement_id="SET-004B",
                closed_at="2026-06-26T10:00:00Z",
                lines=[{"item_id": "A", "amount": 3, "receipt_no": "R-3000"}],
                total=3, cash=2, preservation=2, locked=0)
    arts.append(("settlement", "artifacts/09-settlement.json"))

    _manifest(b, case_id="repair-04b-shortfall-forbidden-receipt",
              title="Trap: a paid-3 receipt is issued although available security is 0",
              artifacts=arts,
              notes=["Verifier must refuse: refund exceeds available security."])
    _zip(b)
    return b


def case_05_wrong_item() -> Path:
    cid = "RC-2026-005"
    b = REPAIR_DIR / "repair-05-wrong-item"
    _install(b)
    arts: list[tuple[str, str]] = []
    win_s, win_e = "2026-03-01T00:00:00Z", "2026-06-15T23:59:59Z"
    items = [
        _item("A", "boiler-repair", "chen", "2026-05-31T23:59:59Z", 3, win_s, win_e),
        _item("B", "roof-repair", "liu", "2026-05-31T23:59:59Z", 3, win_s, win_e),
    ]
    _contract(b, "artifacts/01-contract.json", contract_id=cid, version="v1",
              effective_at="2026-01-01T00:00:00Z", items=items)
    arts.append(("contract", "artifacts/01-contract.json"))

    # The completion voucher actually describes a DIFFERENT project (B) at the
    # SAME quoted price as A.  A seal claims it as A's proof.
    _, vbsha = _voucher(b, "artifacts/02-voucher-B.json", contract_id=cid, item_id="B",
                        project="roof-repair", responsible="liu",
                        performed_on="2026-03-05", price=3, key_id="repairer-wang-2026",
                        created_at="2026-03-05T16:00:00Z")
    arts.append(("voucher-B", "artifacts/02-voucher-B.json"))
    _seal(b, "artifacts/03-seal-for-A-wrong.json", contract_id=cid, item_id="A",
          project="boiler-repair", responsible="chen", performed_on="2026-04-20",
          concluded_at="2026-04-22T09:00:00Z", eligible=True, eligible_refund=3,
          voucher_aid="voucher-B", voucher_sha=vbsha)
    arts.append(("seal-for-A", "artifacts/03-seal-for-A-wrong.json"))
    _expense(b, "artifacts/04-preservation.json", contract_id=cid, amount=1,
             paid_at="2026-01-05T10:00:00Z", description="site security")
    arts.append(("expense", "artifacts/04-preservation.json"))
    _cash(b, "artifacts/05-cash.json", contract_id=cid, actual_cash=6,
          counted_at="2026-05-02T18:00:00Z", description="interim count")
    arts.append(("cash", "artifacts/05-cash.json"))
    # An estimate registered for A must not be treated as claimable.
    _register(b, "artifacts/06-register-A-estimate.json", contract_id=cid, item_id="A",
              amount=3, registered_at="2026-04-22T10:00:00Z")
    arts.append(("register-A-estimate", "artifacts/06-register-A-estimate.json"))

    _manifest(b, case_id="repair-05-wrong-item",
              title="Seal points at another project's voucher; equal price is not identity",
              artifacts=arts,
              notes=["No valid completion voucher binds A; the equal quoted price is irrelevant.",
                     "A is not refundable and the estimate is excluded."])
    _zip(b)
    return b


def case_06_two_applications_and_duplicates() -> Path:
    cid = "RC-2026-006"
    b = REPAIR_DIR / "repair-06-applications-and-duplicates"
    _install(b)
    arts: list[tuple[str, str]] = []
    win_s, win_e = "2026-04-01T00:00:00Z", "2026-06-15T23:59:59Z"
    items = [
        _item("A", "boiler-repair", "chen", "2026-05-31T23:59:59Z", 3, win_s, win_e),
        _item("B", "roof-repair", "liu", "2026-05-31T23:59:59Z", 4, win_s, win_e),
    ]
    _contract(b, "artifacts/01-contract.json", contract_id=cid, version="v1",
              effective_at="2026-01-01T00:00:00Z", items=items)
    arts.append(("contract", "artifacts/01-contract.json"))

    _, vasha = _voucher(b, "artifacts/02-voucher-A.json", contract_id=cid, item_id="A",
                        project="boiler-repair", responsible="chen",
                        performed_on="2026-04-18", price=3, key_id="repairer-zhang-2026",
                        created_at="2026-04-18T17:00:00Z")
    arts.append(("voucher-A", "artifacts/02-voucher-A.json"))
    _seal(b, "artifacts/03-seal-A.json", contract_id=cid, item_id="A",
          project="boiler-repair", responsible="chen", performed_on="2026-04-18",
          concluded_at="2026-04-20T09:00:00Z", eligible=True, eligible_refund=3,
          voucher_aid="voucher-A", voucher_sha=vasha)
    arts.append(("seal-A", "artifacts/03-seal-A.json"))

    _, vbsha = _voucher(b, "artifacts/04-voucher-B.json", contract_id=cid, item_id="B",
                        project="roof-repair", responsible="liu",
                        performed_on="2026-04-25", price=4, key_id="repairer-wang-2026",
                        created_at="2026-04-25T16:00:00Z")
    arts.append(("voucher-B", "artifacts/04-voucher-B.json"))
    _seal(b, "artifacts/05-seal-B.json", contract_id=cid, item_id="B",
          project="roof-repair", responsible="liu", performed_on="2026-04-25",
          concluded_at="2026-04-27T09:00:00Z", eligible=True, eligible_refund=4,
          voucher_aid="voucher-B", voucher_sha=vbsha)
    arts.append(("seal-B", "artifacts/05-seal-B.json"))

    _expense(b, "artifacts/06-preservation.json", contract_id=cid, amount=1,
             paid_at="2026-01-05T10:00:00Z", description="site security")
    arts.append(("expense", "artifacts/06-preservation.json"))
    _cash(b, "artifacts/07-cash.json", contract_id=cid, actual_cash=10,
          counted_at="2026-06-25T18:00:00Z", description="closing count")
    arts.append(("cash", "artifacts/07-cash.json"))

    # Two applications, each within its window.
    _application(b, "artifacts/08-application-A.json", contract_id=cid,
                 application_no="APP-100", item_id="A", filed_at="2026-04-25T10:00:00Z",
                 win_start=win_s, win_end=win_e, requested=3)
    arts.append(("application-A", "artifacts/08-application-A.json"))
    _application(b, "artifacts/09-application-B.json", contract_id=cid,
                 application_no="APP-200", item_id="B", filed_at="2026-05-01T10:00:00Z",
                 win_start=win_s, win_end=win_e, requested=4)
    arts.append(("application-B", "artifacts/09-application-B.json"))
    # Mis-delivered repeat of APP-100 (same number).
    _application(b, "artifacts/10-application-A-duplicate.json", contract_id=cid,
                 application_no="APP-100", item_id="A", filed_at="2026-04-25T10:00:00Z",
                 win_start=win_s, win_end=win_e, requested=3, duplicate=True)
    arts.append(("application-A-duplicate", "artifacts/10-application-A-duplicate.json"))

    _register(b, "artifacts/11-register-A.json", contract_id=cid, item_id="A", amount=3,
              registered_at="2026-04-20T10:00:00Z")
    arts.append(("register-A", "artifacts/11-register-A.json"))
    _register(b, "artifacts/12-register-B.json", contract_id=cid, item_id="B", amount=4,
              registered_at="2026-04-27T10:00:00Z")
    arts.append(("register-B", "artifacts/12-register-B.json"))

    _receipt(b, "artifacts/13-receipt-A.json", contract_id=cid, receipt_no="R-1000",
             item_id="A", application_no="APP-100", amount=3,
             paid_at="2026-06-26T10:00:00Z")
    arts.append(("receipt-A", "artifacts/13-receipt-A.json"))
    _receipt(b, "artifacts/14-receipt-B.json", contract_id=cid, receipt_no="R-2000",
             item_id="B", application_no="APP-200", amount=4,
             paid_at="2026-06-26T10:00:00Z")
    arts.append(("receipt-B", "artifacts/14-receipt-B.json"))
    # Mis-delivered repeat of R-1000 (same number) -> honored once only.
    _receipt(b, "artifacts/15-receipt-A-duplicate.json", contract_id=cid, receipt_no="R-1000",
             item_id="A", application_no="APP-100", amount=3,
             paid_at="2026-06-26T10:00:00Z", duplicate=True)
    arts.append(("receipt-A-duplicate", "artifacts/15-receipt-A-duplicate.json"))

    _settlement(b, "artifacts/16-settlement.json", contract_id=cid, settlement_id="SET-006",
                closed_at="2026-06-26T10:00:00Z",
                lines=[{"item_id": "A", "amount": 3, "receipt_no": "R-1000"},
                       {"item_id": "B", "amount": 4, "receipt_no": "R-2000"}],
                total=7, cash=10, preservation=1, locked=0)
    arts.append(("settlement", "artifacts/16-settlement.json"))

    _manifest(b, case_id="repair-06-applications-and-duplicates",
              title="Two in-window applications; repeated number read once",
              artifacts=arts,
              notes=["Both applications are inside their windows and are both honored.",
                     "The repeated application number and repeated receipt number are "
                     "mis-deliveries honored once; totals are unaffected."])
    _zip(b)
    return b


def case_07_dispute_lock() -> Path:
    """A disputed amount is locked first; only the remainder may be refunded."""
    cid = "RC-2026-007"
    b = REPAIR_DIR / "repair-07-dispute-lock"
    _install(b)
    arts: list[tuple[str, str]] = []
    win_s, win_e = "2026-04-01T00:00:00Z", "2026-06-15T23:59:59Z"
    items = [_item("A", "boiler-repair", "chen", "2026-05-31T23:59:59Z", 5, win_s, win_e)]
    _contract(b, "artifacts/01-contract.json", contract_id=cid, version="v1",
              effective_at="2026-01-01T00:00:00Z", items=items)
    arts.append(("contract", "artifacts/01-contract.json"))
    _, vsha = _voucher(b, "artifacts/02-voucher-A.json", contract_id=cid, item_id="A",
                       project="boiler-repair", responsible="chen",
                       performed_on="2026-04-18", price=5, key_id="repairer-zhang-2026",
                       created_at="2026-04-18T17:00:00Z")
    arts.append(("voucher-A", "artifacts/02-voucher-A.json"))
    _seal(b, "artifacts/03-seal-A.json", contract_id=cid, item_id="A",
          project="boiler-repair", responsible="chen", performed_on="2026-04-18",
          concluded_at="2026-04-20T09:00:00Z", eligible=True, eligible_refund=5,
          voucher_aid="voucher-A", voucher_sha=vsha)
    arts.append(("seal-A", "artifacts/03-seal-A.json"))
    _expense(b, "artifacts/04-preservation.json", contract_id=cid, amount=1,
             paid_at="2026-01-05T10:00:00Z", description="site security")
    arts.append(("expense", "artifacts/04-preservation.json"))
    # There is a disputed 3 that must be locked first.
    _lock(b, "artifacts/05-dispute-lock.json", contract_id=cid, amount=3,
          locked_at="2026-05-10T10:00:00Z", reason="unresolved third-party claim")
    arts.append(("dispute-lock", "artifacts/05-dispute-lock.json"))
    _cash(b, "artifacts/06-cash.json", contract_id=cid, actual_cash=7,
          counted_at="2026-06-25T18:00:00Z", description="closing count")
    arts.append(("cash", "artifacts/06-cash.json"))
    _application(b, "artifacts/07-application-A.json", contract_id=cid,
                 application_no="APP-100", item_id="A", filed_at="2026-04-25T10:00:00Z",
                 win_start=win_s, win_end=win_e, requested=5)
    arts.append(("application-A", "artifacts/07-application-A.json"))
    _register(b, "artifacts/08-register-A.json", contract_id=cid, item_id="A", amount=5,
              registered_at="2026-04-20T10:00:00Z")
    arts.append(("register-A", "artifacts/08-register-A.json"))
    _receipt(b, "artifacts/09-receipt-A.json", contract_id=cid, receipt_no="R-5000",
             item_id="A", application_no="APP-100", amount=3,
             paid_at="2026-06-26T10:00:00Z")
    arts.append(("receipt-A", "artifacts/09-receipt-A.json"))
    # available = 7 - 1 - 3 = 3; only 3 may be paid.
    _settlement(b, "artifacts/10-settlement.json", contract_id=cid, settlement_id="SET-007",
                closed_at="2026-06-26T10:00:00Z",
                lines=[{"item_id": "A", "amount": 3, "receipt_no": "R-5000"}],
                total=3, cash=7, preservation=1, locked=3)
    arts.append(("settlement", "artifacts/10-settlement.json"))

    _manifest(b, case_id="repair-07-dispute-lock",
              title="Disputed amount locked first; only the remainder is refunded",
              artifacts=arts,
              notes=["available = 7 actual cash - 1 preservation - 3 locked = 3; A is paid 3, "
                     "not its full 5."])
    _zip(b)
    return b


def case_08_queue_number_not_payment() -> Path:
    """Trap: someone treats a queue ticket number as proof of payment."""
    cid = "RC-2026-008"
    b = REPAIR_DIR / "repair-08-queue-number-not-payment"
    _install(b)
    arts: list[tuple[str, str]] = []
    win_s, win_e = "2026-04-01T00:00:00Z", "2026-06-15T23:59:59Z"
    items = [_item("A", "boiler-repair", "chen", "2026-05-31T23:59:59Z", 3, win_s, win_e)]
    _contract(b, "artifacts/01-contract.json", contract_id=cid, version="v1",
              effective_at="2026-01-01T00:00:00Z", items=items)
    arts.append(("contract", "artifacts/01-contract.json"))
    _, vsha = _voucher(b, "artifacts/02-voucher-A.json", contract_id=cid, item_id="A",
                       project="boiler-repair", responsible="chen",
                       performed_on="2026-04-18", price=3, key_id="repairer-zhang-2026",
                       created_at="2026-04-18T17:00:00Z")
    arts.append(("voucher-A", "artifacts/02-voucher-A.json"))
    _seal(b, "artifacts/03-seal-A.json", contract_id=cid, item_id="A",
          project="boiler-repair", responsible="chen", performed_on="2026-04-18",
          concluded_at="2026-04-20T09:00:00Z", eligible=True, eligible_refund=3,
          voucher_aid="voucher-A", voucher_sha=vsha)
    arts.append(("seal-A", "artifacts/03-seal-A.json"))
    _expense(b, "artifacts/04-preservation.json", contract_id=cid, amount=1,
             paid_at="2026-01-05T10:00:00Z", description="site security")
    arts.append(("expense", "artifacts/04-preservation.json"))
    _cash(b, "artifacts/05-cash.json", contract_id=cid, actual_cash=6,
          counted_at="2026-05-02T18:00:00Z", description="interim count")
    arts.append(("cash", "artifacts/05-cash.json"))
    _application(b, "artifacts/06-application-A.json", contract_id=cid,
                 application_no="APP-100", item_id="A", filed_at="2026-04-25T10:00:00Z",
                 win_start=win_s, win_end=win_e, requested=3)
    arts.append(("application-A", "artifacts/06-application-A.json"))
    _register(b, "artifacts/07-register-A.json", contract_id=cid, item_id="A", amount=3,
              registered_at="2026-04-20T10:00:00Z")
    arts.append(("register-A", "artifacts/07-register-A.json"))
    # The queue ticket is present, and a "receipt" reuses the queue number.
    _queue(b, "artifacts/08-queue.json", contract_id=cid, queue_no="Q-88",
           issued_at="2026-04-25T09:00:00Z")
    arts.append(("queue", "artifacts/08-queue.json"))
    _receipt(b, "artifacts/09-receipt-using-queue-no.json", contract_id=cid,
             receipt_no="Q-88", item_id="A", application_no="APP-100", amount=3,
             paid_at="2026-04-25T11:00:00Z")
    arts.append(("receipt", "artifacts/09-receipt-using-queue-no.json"))

    _manifest(b, case_id="repair-08-queue-number-not-payment",
              title="Trap: queue number presented as a paid receipt",
              artifacts=arts,
              notes=["Q-88 is a queue ticket; a receipt reusing it is not a payment."])
    _zip(b)
    return b


def build_all_repair(clean: bool = True) -> dict[str, Any]:
    REPAIR_DIR.mkdir(parents=True, exist_ok=True)
    if clean and REPAIR_DIR.exists():
        for child in REPAIR_DIR.iterdir():
            if child.is_dir():
                shutil.rmtree(child)
            else:
                child.unlink()
    builders = [
        case_01_ordinary_close,
        case_02_past_and_pending,
        case_03_contract_replaced,
        case_04_shortfall_held,
        case_04b_shortfall_forbidden_receipt,
        case_05_wrong_item,
        case_06_two_applications_and_duplicates,
        case_07_dispute_lock,
        case_08_queue_number_not_payment,
    ]
    out: dict[str, Path] = {}
    for fn in builders:
        path = fn()
        out[path.name] = path
    return out
