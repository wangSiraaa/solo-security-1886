#!/usr/bin/env python3
"""Independent verifier for fictional repair-contract deposit/refund cases.

This program is deliberately self-contained: it imports only the Python
standard library and shells out to OpenSSL for Ed25519 signature checking.  It
never imports the cooperative's builder code and never reads ``cabinet/private``.

The chosen settlement method for every case is **B**: as each item's valid
proof lands the cashier records the clearly-refundable share in a per-payee
register, but no money leaves until the contract closes and every actual
expense is reconciled.  The verifier enforces that no advance payment exists
under method B.

It recomputes, from primary signed evidence only:

* which contract version was actually in force at each acceptance / seal time;
* which named item + acceptance responsible person + actual performance date a
  completion voucher and seal really bind (price equality alone is NOT identity);
* each item's accepted refund (capped by the in-force contract and by timeliness);
* actual available security = actual cash - actually-paid preservation - locked dispute;
* valid, de-duplicated real refund receipts (queue numbers are not payments);
* the closing settlement, reconciling two independent totals:
  the sum of receipts and the settlement statement's own total.

Exit status: 0 verified-consistent, 2 present-but-inconsistent, 3 environment error.

Typical use:
    python3 verify_repair_independent.py CASE_DIR [--now ISO] [--json]
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPAIRER_KEYS = {"repairer-zhang-2026", "repairer-wang-2026"}

# Expected signer role for each artifact type.  Anything else is a role error.
EXPECTED_SIGNER = {
    "repair-contract": "repair-owner-2026",
    "completion-voucher": None,          # one of REPAIRER_KEYS, checked below
    "acceptance-seal": "acceptance-desk-2026",
    "preservation-expense": "cashier-2026",
    "cash-position": "cashier-2026",
    "dispute-lock": "cashier-2026",
    "refund-application": "repair-owner-2026",
    "refund-receipt": "cashier-2026",
    "refund-register-entry": "cashier-2026",
    "refund-settlement": "cashier-2026",
    "queue-ticket": "cashier-2026",
}


# ------------------------------ basic helpers ------------------------------

def parse_iso(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        v = value[:-1] + "+00:00" if value.endswith("Z") else value
        dt = datetime.fromisoformat(v)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def canonical_bytes(obj: Any) -> bytes:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def openssl_bin() -> str:
    exe = shutil.which("openssl")
    if not exe:
        raise RuntimeError("openssl executable was not found on PATH")
    return exe


def verify_ed25519(data: Any, signature_b64: str, pub_path: Path) -> tuple[bool, str]:
    if not pub_path.is_file():
        return False, f"public key missing: {pub_path}"
    try:
        sig = base64.b64decode(signature_b64, validate=True)
    except Exception as exc:  # noqa: BLE001
        return False, f"signature is not valid base64: {exc}"
    with tempfile.TemporaryDirectory(prefix="repair-verify-") as td:
        root = Path(td)
        msg = root / "msg"
        sigf = root / "sig"
        msg.write_bytes(canonical_bytes(data))
        sigf.write_bytes(sig)
        proc = subprocess.run(
            [openssl_bin(), "pkeyutl", "-verify", "-pubin", "-inkey", str(pub_path),
             "-rawin", "-in", str(msg), "-sigfile", str(sigf)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        if proc.returncode == 0:
            return True, "valid Ed25519 signature"
        detail = (proc.stderr or proc.stdout).decode("utf-8", "replace").strip()
        return False, detail or "OpenSSL rejected signature"


# --------------------------------- report ----------------------------------

class Report:
    def __init__(self, case: Path, now: datetime):
        self.case = case
        self.now = now
        self.checks: list[dict[str, Any]] = []
        self.failures: list[dict[str, Any]] = []
        self.computed: dict[str, Any] = {}
        self.summary = ""
        self.ok = False

    def add(self, cid: str, status: str, msg: str, **extra: Any) -> None:
        item = {"id": cid, "status": status, "message": msg}
        item.update(extra)
        self.checks.append(item)
        if status == "fail":
            self.failures.append(item)

    def pass_(self, cid: str, msg: str, **extra: Any) -> None:
        self.add(cid, "pass", msg, **extra)

    def warn(self, cid: str, msg: str, **extra: Any) -> None:
        self.add(cid, "warn", msg, **extra)

    def fail(self, cid: str, msg: str, **extra: Any) -> None:
        self.add(cid, "fail", msg, **extra)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "summary": self.summary,
            "case": str(self.case),
            "verifier_now": self.now.isoformat().replace("+00:00", "Z"),
            "failure_count": len(self.failures),
            "failures": self.failures,
            "checks": self.checks,
            "computed": self.computed,
        }


# -------------------------------- verifier ---------------------------------

class RepairVerifier:
    def __init__(self, case: Path, args: argparse.Namespace, report: Report):
        self.case = case.resolve()
        self.args = args
        self.r = report
        self.manifest: dict[str, Any] = {}
        self.policy: dict[str, Any] = {}
        self.policy_env: dict[str, Any] = {}
        self.key_map: dict[str, str] = {}
        self.anchors: dict[str, Any] = {}
        self.datas: dict[str, dict[str, Any]] = {}
        self.envelopes: dict[str, dict[str, Any]] = {}
        self.hashes: dict[str, str] = {}
        self.paths: dict[str, str] = {}
        self.by_type: dict[str, list[str]] = {}

    # -- loading ----------------------------------------------------------
    def path(self, rel: str | None) -> Path | None:
        if rel is None:
            return None
        p = Path(rel)
        return p if p.is_absolute() else (self.case / p)

    def load(self) -> None:
        mp = self.case / "manifest.json"
        if not mp.is_file():
            raise RuntimeError(f"manifest.json missing in {self.case}")
        self.manifest = load_json(mp)

        trust = self.path(self.manifest.get("trust_dir", "trust"))
        assert trust is not None
        keys = trust / "keys.json"
        if keys.is_file():
            self.key_map = load_json(keys)
        anchors = trust / "anchors.json"
        if anchors.is_file():
            self.anchors = load_json(anchors)

        for entry in self.manifest.get("artifacts", []):
            aid = entry.get("id")
            rel = entry.get("path")
            if not aid or not rel:
                continue
            p = self.path(rel)
            assert p is not None
            self.paths[aid] = rel
            if not p.is_file():
                self.r.fail("artifact-missing", f"{aid}: {rel} missing", artifact_id=aid)
                continue
            self.hashes[aid] = sha256_file(p)
            env = load_json(p)
            self.envelopes[aid] = env
            data = env.get("data")
            if not isinstance(data, dict):
                self.r.fail("artifact-shape", f"{aid}: signed envelope has no object data",
                            artifact_id=aid)
                continue
            self.datas[aid] = data
            t = data.get("type", "unknown")
            self.by_type.setdefault(t, []).append(aid)

        pol_rel = self.manifest.get("policy", "policy.json")
        pp = self.path(pol_rel)
        if pp and pp.is_file():
            self.policy_env = load_json(pp)
            if isinstance(self.policy_env.get("data"), dict):
                self.policy = self.policy_env["data"]
        else:
            self.r.fail("policy-missing", f"policy not found: {pol_rel}")

    def public_key(self, key_id: str) -> Path:
        trust = self.path(self.manifest.get("trust_dir", "trust"))
        assert trust is not None
        rel = self.key_map.get(key_id, f"{key_id}.pub.pem")
        p = Path(rel)
        return p if p.is_absolute() else trust / p

    # -- signatures & roles ----------------------------------------------
    def verify_all_signatures(self) -> None:
        bad = 0
        for aid, env in self.envelopes.items():
            key_id = env.get("key_id")
            data = env.get("data")
            sig = env.get("signature_b64")
            if env.get("schema") != "archive-coop-envelope/1" or not key_id or not isinstance(data, dict) or not sig:
                self.r.fail("envelope-shape", f"{aid}: malformed signed envelope", artifact_id=aid)
                bad += 1
                continue
            ok, detail = verify_ed25519(data, sig, self.public_key(key_id))
            if not ok:
                self.r.fail("signature-invalid", f"{aid}: {detail}", artifact_id=aid, key_id=key_id)
                bad += 1
                continue
            auth = (self.policy.get("authorities") or {}).get(key_id)
            if auth is None:
                self.r.fail("authority-unknown", f"{aid}: signer {key_id} not in policy", artifact_id=aid)
                bad += 1
                continue
            t = parse_iso(data.get("issued_at") or data.get("created_at")
                          or data.get("concluded_at") or data.get("counted_at")
                          or data.get("paid_at") or data.get("closed_at"))
            vf = parse_iso(auth.get("valid_from"))
            en = parse_iso(auth.get("trust_not_after"))
            if t and vf and t < vf:
                self.r.fail("authority-not-yet-valid", f"{aid}: {key_id} used before valid_from", artifact_id=aid)
                bad += 1
                continue
            if t and en and t > en:
                self.r.fail("authority-after-trust-end", f"{aid}: {key_id} used after trust_not_after", artifact_id=aid)
                bad += 1
                continue
            self.check_role(aid, key_id, data.get("type", "unknown"))
        if bad == 0 and self.envelopes:
            self.r.pass_("signatures", f"{len(self.envelopes)} signed artifact(s) verify against pinned policy keys")

    def check_role(self, aid: str, key_id: str, typ: str) -> None:
        expected = EXPECTED_SIGNER.get(typ, "__unconstrained__")
        if expected == "__unconstrained__":
            return
        if typ == "completion-voucher":
            if key_id not in REPAIRER_KEYS:
                self.r.fail("signer-role", f"{aid}: completion voucher signed by {key_id}, "
                            "not a repairer key", artifact_id=aid)
            return
        if expected and key_id != expected:
            self.r.fail("signer-role", f"{aid}: {typ} must be signed by {expected}, got {key_id}",
                        artifact_id=aid)

    def verify_anchors(self) -> None:
        if not self.anchors:
            self.r.warn("anchors", "no anchors.json; key fingerprints not pinned")
            return
        bad = 0
        for kid, a in self.anchors.items():
            expected = a.get("sha256") if isinstance(a, dict) else None
            p = self.public_key(kid)
            if not p.is_file():
                self.r.fail("anchor-missing", f"{kid}: {p}")
                bad += 1
                continue
            actual = sha256_file(p)
            if expected and actual != expected:
                self.r.fail("anchor-mismatch", f"{kid}: public key fingerprint differs from anchors.json")
                bad += 1
        if bad == 0:
            self.r.pass_("anchors", f"{len(self.anchors)} pinned public key(s) match")

    # -- contracts and versions ------------------------------------------
    def _contract_versions(self, contract_id: str) -> list[dict[str, Any]]:
        out = []
        for aid in self.by_type.get("repair-contract", []):
            d = self.datas[aid]
            if d.get("contract_id") == contract_id:
                start = parse_iso(d.get("effective_at") or d.get("created_at"))
                out.append({"artifact_id": aid, "data": d, "start": start})
        out.sort(key=lambda x: (x["start"] or datetime.min.replace(tzinfo=timezone.utc),
                                x["data"].get("version", "")))
        return out

    def resolve_contracts(self) -> dict[str, list[dict[str, Any]]]:
        """Validate replacement chain and map contract_id -> ordered versions."""
        groups: dict[str, list[dict[str, Any]]] = {}
        for cid in {d.get("contract_id") for d in self.datas.values()
                    if d.get("type") == "repair-contract"}:
            if cid:
                groups[cid] = self._contract_versions(cid)

        for cid, versions in groups.items():
            for v in versions:
                rep = v["data"].get("replaces")
                if not rep:
                    continue
                target_id = rep.get("version")
                target_hash = rep.get("envelope_sha256")
                match = next((w for w in versions
                              if w["data"].get("version") == target_id), None)
                if match is None:
                    self.r.fail("contract-replacement-broken",
                                f"{cid}/{v['data'].get('version')}: replaces unknown version {target_id!r}",
                                contract_id=cid)
                    continue
                if self.hashes.get(match["artifact_id"]) != target_hash:
                    self.r.fail("contract-replacement-broken",
                                f"{cid}/{v['data'].get('version')}: replaced-envelope hash does not match "
                                f"{target_id}", contract_id=cid)
                    continue
                if not v["data"].get("effective_at"):
                    self.r.fail("contract-replacement-broken",
                                f"{cid}/{v['data'].get('version')}: replacement lacks effective_at",
                                contract_id=cid)
                    continue
                if v["start"] and match["start"] and v["start"] < match["start"]:
                    self.r.fail("contract-replacement-broken",
                                f"{cid}: replacement becomes effective before the version it replaces",
                                contract_id=cid)
            self.r.pass_("contract-versions",
                         f"{cid}: {len(versions)} signed version(s) with validated replacement links")
        return groups

    def in_force(self, versions: list[dict[str, Any]], t: datetime | None) -> dict[str, Any] | None:
        if t is None:
            return None
        candidates = [v for v in versions if v["start"] and v["start"] <= t]
        if not candidates:
            return None
        return candidates[-1]

    # -- money helpers ----------------------------------------------------
    @staticmethod
    def _int(x: Any) -> int:
        return int(x) if isinstance(x, (int, float)) and not isinstance(x, bool) else 0

    def cash_and_expenses(self, contract_id: str) -> tuple[int, int, int]:
        actual_cash = None
        positions = [(parse_iso(d.get("counted_at")), aid, d)
                     for aid, d in ((a, self.datas[a]) for a in self.by_type.get("cash-position", []))
                     if d.get("contract_id") == contract_id]
        positions.sort(key=lambda x: x[0] or datetime.min.replace(tzinfo=timezone.utc))
        if positions:
            actual_cash = self._int(positions[-1][2].get("actual_cash"))
        else:
            self.r.fail("cash-position-missing", f"{contract_id}: no cash-position artifact")
            actual_cash = 0

        preservation = 0
        for aid in self.by_type.get("preservation-expense", []):
            d = self.datas[aid]
            if d.get("contract_id") != contract_id:
                continue
            if d.get("actually_paid") is not True:
                self.r.warn("expense-not-paid", f"{aid}: preservation expense is not marked actually_paid; excluded",
                            artifact_id=aid)
                continue
            preservation += self._int(d.get("amount"))

        locked = 0
        for aid in self.by_type.get("dispute-lock", []):
            d = self.datas[aid]
            if d.get("contract_id") != contract_id:
                continue
            locked += self._int(d.get("locked_amount"))
        return actual_cash, preservation, locked

    # -- item eligibility -------------------------------------------------
    def compute_items(self, groups: dict[str, list[dict[str, Any]]],
                      contract_id: str) -> list[dict[str, Any]]:
        versions = groups.get(contract_id, [])
        if not versions:
            self.r.fail("contract-missing", f"{contract_id}: no repair-contract artifact")
            return []
        latest = versions[-1]["data"]
        item_ids = [it.get("item_id") for it in latest.get("items", [])]
        items: dict[str, dict[str, Any]] = {
            it.get("item_id"): {
                "item_id": it.get("item_id"),
                "in_force_version": None,
                "refundable_deposit": 0,
                "eligible": False,
                "accepted_refund": 0,
                "reason": "awaiting-valid-proof",
                "seal": None,
                "voucher": None,
            }
            for it in latest.get("items", [])
        }

        # Index seals and vouchers by item_id.
        seals = [aid for aid in self.by_type.get("acceptance-seal", [])
                 if self.datas[aid].get("contract_id") == contract_id]
        vouchers = {aid: self.datas[aid] for aid in self.by_type.get("completion-voucher", [])
                    if self.datas[aid].get("contract_id") == contract_id}

        for seal_aid in seals:
            seal = self.datas[seal_aid]
            item_id = seal.get("item_id")
            if item_id not in items:
                self.r.fail("seal-unknown-item", f"{seal_aid}: item {item_id!r} not in contract",
                            artifact_id=seal_aid)
                continue
            if items[item_id]["seal"] is not None:
                self.r.fail("duplicate-seal", f"{contract_id}/{item_id}: multiple acceptance seals",
                            artifact_id=seal_aid)
                continue

            concluded = parse_iso(seal.get("concluded_at"))
            governing = self.in_force(versions, concluded)
            if governing is None:
                self.r.fail("seal-no-in-force-contract",
                            f"{seal_aid}: no contract version was in force at concluded_at",
                            artifact_id=seal_aid)
                continue
            gov_data = governing["data"]
            gov_item = next((it for it in gov_data.get("items", [])
                             if it.get("item_id") == item_id), None)
            if gov_item is None:
                self.r.fail("seal-item-not-in-force",
                            f"{seal_aid}: item {item_id} is not present in the in-force "
                            f"version {gov_data.get('version')}", artifact_id=seal_aid)
                continue

            cap = self._int(gov_item.get("refundable_deposit"))
            rec = items[item_id]
            rec["in_force_version"] = gov_data.get("version")
            rec["in_force_effective_at"] = governing["start"].isoformat().replace("+00:00", "Z")
            rec["refundable_deposit"] = cap
            rec["seal"] = seal_aid

            # Resolve the referenced completion voucher by full-envelope hash.
            vref = seal.get("voucher") or {}
            vaid = vref.get("artifact_id")
            vhash = vref.get("sha256")
            voucher = vouchers.get(vaid)
            if voucher is None or self.hashes.get(vaid) != vhash:
                self.r.fail("voucher-hash-mismatch",
                            f"{seal_aid}: referenced voucher {vaid!r} missing or hash mismatch",
                            artifact_id=seal_aid)
                rec["reason"] = "no-valid-completion-voucher"
                continue
            rec["voucher"] = vaid

            # Identity = (item_id, project, responsible, performed_on).  Equal
            # price alone is explicitly NOT sufficient identity.
            performed = parse_iso(seal.get("performed_on"))
            mismatch = []
            if seal.get("project") != gov_item.get("project"):
                mismatch.append("project")
            if voucher.get("project") != gov_item.get("project"):
                mismatch.append("voucher-project")
            if seal.get("acceptance_responsible") != gov_item.get("acceptance_responsible"):
                mismatch.append("responsible")
            if voucher.get("acceptance_responsible") != gov_item.get("acceptance_responsible"):
                mismatch.append("voucher-responsible")
            if voucher.get("item_id") != item_id:
                mismatch.append("voucher-item")
            if performed != parse_iso(voucher.get("performed_on")):
                mismatch.append("performed-on")
            if mismatch:
                self.r.fail("acceptance-item-mismatch",
                            f"{seal_aid}: seal/voucher do not bind the named item on project, "
                            f"responsible person and actual performance date (mismatch: {mismatch}); "
                            "an equal quoted price does not make it the same project",
                            artifact_id=seal_aid, mismatch=mismatch)
                rec["reason"] = "identity-mismatch"
                continue

            rec["application_window"] = gov_item.get("application_window")

            # Lateness is not an integrity failure: it is a legitimate state in
            # which the item simply has no refund.  Only items performed within
            # the in-force contract deadline can become refundable.
            deadline = parse_iso(gov_item.get("deadline"))
            if performed and deadline and performed > deadline:
                self.r.warn("acceptance-not-timely",
                            f"{seal_aid}: performed {performed.isoformat()} after item deadline "
                            f"{deadline.isoformat()}; this item is not refundable", artifact_id=seal_aid)
                rec["reason"] = "performed-after-deadline"
                continue

            if seal.get("eligible") is not True:
                rec["reason"] = f"seal-declared-ineligible:{seal.get('reason', '')}"
                continue

            claimed = self._int(seal.get("eligible_refund"))
            if claimed > cap:
                self.r.warn("seal-amount-capped",
                            f"{seal_aid}: seal claims {claimed} but in-force version "
                            f"{gov_data.get('version')} caps this item at {cap}; capped",
                            artifact_id=seal_aid)
            rec["eligible"] = True
            rec["accepted_refund"] = min(claimed, cap)
            rec["reason"] = "eligible"

        for item_id, rec in items.items():
            if rec["seal"] is None:
                gov_item = next((it for it in latest.get("items", [])
                                 if it.get("item_id") == item_id), {})
                deadline = parse_iso(gov_item.get("deadline"))
                if deadline and deadline > self.r.now:
                    rec["reason"] = "awaiting-deadline-or-proof"
                else:
                    rec["reason"] = "no-valid-proof"
                rec["in_force_version"] = latest.get("version")
                rec["refundable_deposit"] = self._int(gov_item.get("refundable_deposit"))
        return list(items.values())

    # -- register (method B) ---------------------------------------------
    def compute_register(self, contract_id: str,
                         items: list[dict[str, Any]]) -> tuple[dict[str, int], list[dict[str, Any]]]:
        by_item = {it["item_id"]: it for it in items}
        registered: dict[str, int] = {}
        excluded: list[dict[str, Any]] = []
        for aid in self.by_type.get("refund-register-entry", []):
            d = self.datas[aid]
            if d.get("contract_id") != contract_id:
                continue
            item_id = d.get("item_id")
            amount = self._int(d.get("amount"))
            it = by_item.get(item_id)
            if it is None or not it["eligible"]:
                # An estimate for an unapproved item is never pending funds.
                self.r.warn("estimate-excluded",
                            f"{aid}: register amount {amount} for item {item_id!r} is not an "
                            "approved/eligible refund and is NOT counted as claimable",
                            artifact_id=aid)
                excluded.append({"artifact_id": aid, "item_id": item_id, "amount": amount,
                                 "reason": "not-eligible-estimate"})
                continue
            capped = min(amount, it["accepted_refund"])
            registered[item_id] = registered.get(item_id, 0) + capped
            if amount > it["accepted_refund"]:
                self.r.warn("register-capped",
                            f"{aid}: register {amount} exceeds accepted {it['accepted_refund']}; capped",
                            artifact_id=aid)
        return registered, excluded

    # -- refund applications ---------------------------------------------
    def compute_applications(self, contract_id: str,
                             versions: list[dict[str, Any]]) -> set[str]:
        """Validate refund applications; return the set of usable application numbers.

        Two applications that are both within their in-force window are both
        usable (separate items).  A repeated application number delivered twice
        is honored once: the repeat is read as a mis-delivery and does not
        create a second entitlement.
        """
        usable: set[str] = set()
        seen: dict[str, str] = {}
        for aid in self.by_type.get("refund-application", []):
            d = self.datas[aid]
            if d.get("contract_id") != contract_id:
                continue
            app_no = d.get("application_no")
            filed = parse_iso(d.get("filed_at"))
            governing = self.in_force(versions, filed)
            if governing is None:
                self.r.fail("application-no-contract",
                            f"{aid}: no contract version in force at filed_at", artifact_id=aid)
                continue
            window = d.get("window") or {}
            w_start = parse_iso(window.get("start"))
            w_end = parse_iso(window.get("end"))
            if (w_start and filed and filed < w_start) or (w_end and filed and filed > w_end):
                self.r.fail("application-out-of-window",
                            f"{aid}: application {app_no!r} filed at {filed.isoformat()} outside "
                            f"its window", artifact_id=aid)
                continue
            if app_no in seen:
                self.r.warn("duplicate-application-excluded",
                            f"{aid}: application_no {app_no!r} already honored by {seen[app_no]}; "
                            "the repeated delivery does not create a second refund",
                            artifact_id=aid, original=seen[app_no])
                continue
            seen[app_no] = aid
            usable.add(app_no)
        return usable

    # -- receipts / settlement -------------------------------------------
    def compute_payments(self, contract_id: str,
                         items: list[dict[str, Any]],
                         usable_apps: set[str]) -> tuple[int, list[dict[str, Any]], list[dict[str, Any]]]:
        by_item = {it["item_id"]: it for it in items}
        # Queue numbers are never payments.
        queue_numbers = {self.datas[a].get("queue_no")
                         for a in self.by_type.get("queue-ticket", [])
                         if self.datas[a].get("contract_id") == contract_id}

        receipts = [aid for aid in self.by_type.get("refund-receipt", [])
                    if self.datas[aid].get("contract_id") == contract_id]
        receipts.sort(key=lambda a: (parse_iso(self.datas[a].get("paid_at"))
                                     or datetime.min.replace(tzinfo=timezone.utc), a))

        seen: dict[str, str] = {}
        applied: list[dict[str, Any]] = []
        excluded: list[dict[str, Any]] = []
        per_item_paid: dict[str, int] = {}
        for aid in receipts:
            d = self.datas[aid]
            rno = d.get("receipt_no")
            if rno in queue_numbers:
                self.r.fail("queue-number-not-payment",
                            f"{aid}: receipt_no {rno!r} is a queue number, not a paid receipt",
                            artifact_id=aid)
                excluded.append({"artifact_id": aid, "reason": "queue-number-not-payment"})
                continue
            if rno in seen:
                self.r.warn("duplicate-receipt-excluded",
                            f"{aid}: duplicate receipt_no {rno!r} already settled by {seen[rno]}; "
                            "mis-delivery is read against the original settlement, not paid again",
                            artifact_id=aid, original=seen[rno])
                excluded.append({"artifact_id": aid, "reason": "duplicate-receipt-no",
                                 "original": seen[rno]})
                continue
            item_id = d.get("item_id")
            it = by_item.get(item_id)
            amount = self._int(d.get("amount"))
            # Real refunds must be traceable from receipt to a valid application.
            app_no = d.get("application_no")
            if app_no not in usable_apps:
                self.r.fail("receipt-not-traceable",
                            f"{aid}: receipt {rno!r} is not traceable to an in-force refund "
                            f"application (application_no={app_no!r})", artifact_id=aid)
                excluded.append({"artifact_id": aid, "reason": "no-valid-application"})
                continue
            if it is None or not it["eligible"]:
                self.r.fail("refund-not-eligible",
                            f"{aid}: item {item_id!r} has no accepted refund; cannot pay {amount}",
                            artifact_id=aid)
                excluded.append({"artifact_id": aid, "reason": "item-not-eligible"})
                continue
            used = per_item_paid.get(item_id, 0)
            if used + amount > it["accepted_refund"]:
                self.r.fail("refund-exceeds-eligibility",
                            f"{aid}: paying {amount} (item total would be {used + amount}) exceeds "
                            f"accepted refund {it['accepted_refund']} for item {item_id}",
                            artifact_id=aid)
                excluded.append({"artifact_id": aid, "reason": "exceeds-eligibility"})
                continue
            seen[rno] = aid
            per_item_paid[item_id] = used + amount
            applied.append({"artifact_id": aid, "receipt_no": rno, "item_id": item_id,
                            "amount": amount})
        return sum(a["amount"] for a in applied), applied, excluded

    def validate_settlements(self, contract_id: str, items: list[dict[str, Any]],
                             paid_total: int, applied: list[dict[str, Any]],
                             actual_cash: int, preservation: int, locked: int) -> dict[str, Any]:
        settlements = [aid for aid in self.by_type.get("refund-settlement", [])
                       if self.datas[aid].get("contract_id") == contract_id]
        available = actual_cash - preservation - locked
        out: dict[str, Any] = {"available_before_refund": available}
        if not settlements:
            out["settlement_total"] = None
            out["settled"] = False
            if paid_total > 0:
                self.r.fail("advance-payment-under-method-b",
                            f"{contract_id}: {paid_total} was paid but no closing settlement exists; "
                            "under method B no money leaves before the contract closes")
            return out

        # Method B: every receipt must fall at or after the closing time.
        sid = settlements[0]
        closed_at = parse_iso(self.datas[sid].get("closed_at"))
        for a in applied:
            paid = parse_iso(self.datas[a["artifact_id"]].get("paid_at"))
            if closed_at and paid and paid < closed_at:
                self.r.fail("advance-payment-under-method-b",
                            f"{a['artifact_id']}: paid at {paid.isoformat()}, before contract close "
                            f"{closed_at.isoformat()}; method B settles only at close",
                            artifact_id=a["artifact_id"])

        if len(settlements) > 1:
            self.r.fail("multiple-settlements",
                        f"{contract_id}: more than one closing settlement present: {settlements}")
        s = self.datas[sid]
        lines = s.get("lines") or []
        line_sum = sum(self._int(l.get("amount")) for l in lines)
        stated = self._int(s.get("total_refunded"))

        # Route 1: sum of valid receipt artifacts.  Route 2: settlement statement.
        if stated != paid_total:
            self.r.fail("settlement-total-mismatch",
                        f"{sid}: settlement states total {stated} but valid receipts sum to "
                        f"{paid_total}; the two routes must reconcile", artifact_id=sid)
        if line_sum != stated:
            self.r.fail("settlement-lines-mismatch",
                        f"{sid}: line items sum to {line_sum} but stated total is {stated}",
                        artifact_id=sid)
        if paid_total > available:
            self.r.fail("refund-exceeds-available",
                        f"{sid}: total paid {paid_total} exceeds available security {available} "
                        f"(actual cash {actual_cash} - preservation {preservation} - locked {locked})",
                        artifact_id=sid)

        # Each line must match the per-item accepted refund and receipts.
        per_item_valid: dict[str, int] = {}
        for a in applied:
            per_item_valid[a["item_id"]] = per_item_valid.get(a["item_id"], 0) + a["amount"]
        for l in lines:
            item_id = l.get("item_id")
            amount = self._int(l.get("amount"))
            it = next((x for x in items if x["item_id"] == item_id), None)
            if it is None or not it["eligible"]:
                self.r.fail("settlement-line-ineligible",
                            f"{sid}: line for item {item_id!r} which has no accepted refund",
                            artifact_id=sid)
                continue
            if amount > it["accepted_refund"]:
                self.r.fail("settlement-line-exceeds-eligibility",
                            f"{sid}: line {item_id}={amount} exceeds accepted {it['accepted_refund']}",
                            artifact_id=sid)
            if per_item_valid.get(item_id, 0) != amount:
                self.r.fail("settlement-line-receipt-mismatch",
                            f"{sid}: line {item_id}={amount} but receipts for it total "
                            f"{per_item_valid.get(item_id, 0)}", artifact_id=sid)

        if not any(c["status"] == "fail" for c in self.r.checks):
            self.r.pass_("settlement-reconciled",
                         f"{sid}: receipts total {paid_total} == settlement total {stated}; "
                         f"available security {available}")
        out.update({"settled": True, "settlement_id": sid, "settlement_total": stated,
                    "receipts_total": paid_total, "available_before_refund": available})
        return out

    # -- driver -----------------------------------------------------------
    def run(self) -> bool:
        try:
            self.load()
            self.verify_anchors()
            self.verify_all_signatures()
            groups = self.resolve_contracts()

            method = self.manifest.get("method", "B-register-then-settle-at-close")
            self.r.computed["method"] = method

            # Determine the (single) contract this case is about.
            cids = [c for c in groups if c]
            if len(cids) != 1:
                self.r.fail("contract-count", f"case must describe exactly one contract_id, got {cids}")
                self.finish()
                return self.r.ok
            cid = cids[0]

            items = self.compute_items(groups, cid)
            usable_apps = self.compute_applications(cid, groups[cid])
            registered, reg_excluded = self.compute_register(cid, items)
            actual_cash, preservation, locked = self.cash_and_expenses(cid)
            available = actual_cash - preservation - locked
            paid_total, applied, pay_excluded = self.compute_payments(cid, items, usable_apps)
            settle = self.validate_settlements(cid, items, paid_total, applied,
                                               actual_cash, preservation, locked)

            registered_total = sum(registered.values())
            paid_items = sorted({a["item_id"] for a in applied})
            eligible_items = [it["item_id"] for it in items if it["eligible"]]
            held = [it["item_id"] for it in items if it["eligible"]
                    and it["accepted_refund"] > 0 and it["item_id"] not in paid_items]

            # Method B invariant: registered-but-not-yet-closed funds stay in the
            # general ledger rather than being paid out early.
            if method.startswith("B") and not settle.get("settled") and registered_total > 0:
                self.r.pass_("method-b-ledger",
                             f"item(s) {sorted(registered)} are registered ({registered_total}) in the "
                             "general ledger; under method B they are not paid until contract close")

            self.r.computed.update({
                "contract_id": cid,
                "contract_versions": [
                    {"version": v["data"].get("version"),
                     "artifact_id": v["artifact_id"],
                     "effective_at": v["start"].isoformat().replace("+00:00", "Z") if v["start"] else None,
                     "replaces": (v["data"].get("replaces") or {}).get("version")}
                    for v in groups[cid]
                ],
                "items": items,
                "ledger": {
                    "deposit_total": sum(self._int(it.get("refundable_deposit"))
                                         for it in groups[cid][-1]["data"].get("items", [])),
                    "actual_cash": actual_cash,
                    "preservation_expenses_paid": preservation,
                    "locked_disputed": locked,
                    "available_security": available,
                    "registered_refundable": registered_total,
                    "registered_by_item": registered,
                    "paid_total": paid_total,
                    "paid_by_item": {k: v for k, v in
                                     ((i, sum(a["amount"] for a in applied if a["item_id"] == i))
                                      for i in paid_items)},
                    "remaining_security": available - paid_total,
                },
                "eligible_items": eligible_items,
                "paid_items": paid_items,
                "held_items": held,
                "settlement": settle,
                "excluded": reg_excluded + pay_excluded,
            })
            self.finish()
        except Exception as exc:  # noqa: BLE001
            self.r.fail("verifier-exception", f"{type(exc).__name__}: {exc}")
            self.r.summary = "ERROR: verifier could not complete."
            self.r.ok = False
        return self.r.ok

    def finish(self) -> None:
        if self.r.failures:
            self.r.ok = False
            first = self.r.failures[0]
            self.r.summary = (f"NOT CONSISTENT ({len(self.r.failures)} finding(s)); first is "
                              f"{first['id']}.")
            return
        self.r.ok = True
        paid = self.r.computed.get("ledger", {}).get("paid_total", 0)
        reg = self.r.computed.get("ledger", {}).get("registered_refundable", 0)
        settled = (self.r.computed.get("settlement") or {}).get("settled")
        if settled:
            self.r.summary = (f"CONSISTENT: contract closed; refunded total {paid}, receipts and "
                              "settlement reconcile to the same figure.")
        else:
            self.r.summary = (f"CONSISTENT: no closing yet; registered refundable {reg} remains in the "
                              "general ledger and nothing has been paid.")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Independently verify a repair-contract deposit/refund case")
    p.add_argument("case", help="repair case directory containing manifest.json")
    p.add_argument("--now", help="ISO time used as verifier current time")
    p.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    p.add_argument("--out", help="also write JSON report here")
    return p


def resolve_case_input(raw: str) -> tuple[Path, str | None]:
    """Accept a case directory, a manifest.json, or a ZIP of the case."""
    p = Path(raw).resolve()
    cleanup_dir: str | None = None
    if p.is_file() and p.suffix.lower() == ".zip":
        td = tempfile.mkdtemp(prefix="verify-repair-zip-")
        cleanup_dir = td
        with zipfile.ZipFile(p) as zf:
            zf.extractall(td)
        p = Path(td)
    if p.is_file() and p.name == "manifest.json":
        p = p.parent
    if p.is_dir() and not (p / "manifest.json").is_file():
        manifests = [q for q in p.glob("**/manifest.json") if q.is_file()]
        manifests.sort(key=lambda q: len(q.relative_to(p).parts))
        if manifests:
            p = manifests[0].parent
    return p, cleanup_dir


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    cleanup_dir: str | None = None
    try:
        case, cleanup_dir = resolve_case_input(args.case)
    except Exception as exc:  # noqa: BLE001
        print(f"cannot read case: {exc}", file=sys.stderr)
        return 3
    now = parse_iso(args.now) or datetime.now(timezone.utc)
    if not case.is_dir():
        print(f"case directory not found: {case}", file=sys.stderr)
        if cleanup_dir:
            shutil.rmtree(cleanup_dir, ignore_errors=True)
        return 3
    report = Report(case, now)
    verifier = RepairVerifier(case, args, report)
    try:
        verifier.run()
        data = report.to_dict()
        if args.out:
            Path(args.out).parent.mkdir(parents=True, exist_ok=True)
            Path(args.out).write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        if args.json:
            print(json.dumps(data, ensure_ascii=False, indent=2))
        else:
            print("=" * 78)
            print("Repair-contract deposit/refund independent verification")
            print("=" * 78)
            print(f"Case : {case}")
            print(f"Method: {data['computed'].get('method')}")
            led = data["computed"].get("ledger", {})
            if led:
                print(f"Ledger: cash={led.get('actual_cash')} preservation={led.get('preservation_expenses_paid')} "
                      f"locked={led.get('locked_disputed')} available={led.get('available_security')} "
                      f"registered={led.get('registered_refundable')} paid={led.get('paid_total')}")
            print("-" * 78)
            icons = {"pass": "[PASS]", "fail": "[FAIL]", "warn": "[WARN]"}
            for c in data["checks"]:
                print(f"{icons.get(c['status'], '[....]')} {c['id']}: {c['message']}")
            print("-" * 78)
            print(data["summary"])
        rc = 0 if data["ok"] else 2
    finally:
        if cleanup_dir:
            shutil.rmtree(cleanup_dir, ignore_errors=True)
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
