# Repair-contract deposit/refund review

Passed expectations: **9/9**

Every case was staged from its published ZIP into a fresh temporary directory and
verified by a separate process using only the signed artifacts inside the ZIP.

| Case | Result | Exit | Summary |
|---|---|---:|---|
| repair-01-ordinary-close | PASS | 0 | CONSISTENT: contract closed; refunded total 3, receipts and settlement reconcile to the same figure. |
| repair-02-past-and-pending | PASS | 0 | CONSISTENT: no closing yet; registered refundable 3 remains in the general ledger and nothing has been paid. |
| repair-03-contract-replaced | PASS | 0 | CONSISTENT: contract closed; refunded total 7, receipts and settlement reconcile to the same figure. |
| repair-04-shortfall-held | PASS | 0 | CONSISTENT: no closing yet; registered refundable 3 remains in the general ledger and nothing has been paid. |
| repair-04b-shortfall-forbidden-receipt | PASS | 2 | NOT CONSISTENT (1 finding(s)); first is refund-exceeds-available. |
| repair-05-wrong-item | PASS | 2 | NOT CONSISTENT (1 finding(s)); first is acceptance-item-mismatch. |
| repair-06-applications-and-duplicates | PASS | 0 | CONSISTENT: contract closed; refunded total 7, receipts and settlement reconcile to the same figure. |
| repair-07-dispute-lock | PASS | 0 | CONSISTENT: contract closed; refunded total 3, receipts and settlement reconcile to the same figure. |
| repair-08-queue-number-not-payment | PASS | 2 | NOT CONSISTENT (1 finding(s)); first is queue-number-not-payment. |
