# 修缮委托保证金退还（虚构）— 独立核验说明

本目录是同一“旧见证/签名回条”制度下的第二个动作：**档主用原有见证系统公布一份虚构修缮委托，修复人交合成完工凭单，验章处签出退费资格，收银岗按实际现金与实付保全开支退还保证金。** 全部凭据都是 Ed25519 签名 JSON envelope，独立验证器只用标准库 + 系统 `openssl`，不读 `cabinet/private`。

## 跑一遍

```bash
./coop build                     # 生成 9 个修复案例目录 + ZIP
python3 scripts/repair_review.py # 从每个 ZIP 暂存到临时目录后独立进程复核
./coop repair-verify deliverables/repair-cases/repair-01-ordinary-close --now 2026-11-26T09:00:00Z
```

当前复核：`deliverables/reviews/REPAIR_REVIEW.md`，`9/9`。

## 首句问题的回答

> 两个修复项只有一个赶在契约期限内，返还保证金能先办多少？

先办**赶在期限内的那一项**。但本案选定的退费方式决定“能先办多少”：

- 本题采用**方式 B：登记可退数，合约关账时发一笔结款**。因此在关账前，已过检项目的份额只**登记入总账**、并不提前支付；提前办好的责任人仍要等关账。`repair-02` 即此场景：A 已合格可退 3，但 `paid_total = 0`，`registered_refundable = 3` 仍留在总账。
- 另一种可行方式是“每项证明落定时逐笔退已明确可返的份额”，但必须独立为还可能发生的保全支出锁足约定余额。本题不选它，验证器会拒绝“方式 B 下提前支付”（`advance-payment-under-method-b`）。

## 规则与验证器实际检查

| 规则 | 实现要点 | 案例 |
|---|---|---|
| 正式替换且已生效的修约取新签定内容；旧案按当时**实际生效**版本核对 | 每个验收/签章时刻按 `effective_at` 解析在册版本；替换必须 hash 链接且不早于被替换版生效 | `repair-03`：A 用 v2 上限 5（非 v1 的 4），D 在 v1 有效期内验收，回落到 v1 上限 2（非 v2 的 9） |
| 凭证身份 = 具名项目 + 验收责任人 + 实际履约日期；**同价不算同一项** | 验章引用的完工凭单按整件 envelope hash 绑定，再逐字段比对项目/责任人/履约日 | `repair-05`：凭单 hash 有效，但描述的是另一项目，`acceptance-item-mismatch`，A 不可退；预估额被排除 |
| 只退具备资格的项目，总额不超“先扣实付保全后尚存的实际担保” | `available = 实际现金 − 已实付保全 − 已锁争议款` | `repair-04b`：现金 2 − 保全 2 = 0，却开了“已付 3”回条 → `refund-exceeds-available` |
| 不得把未获准项目的预估当待领资金 | 登记项若对应不具资格项目，仅告警并从可退计数中排除 | `repair-05` 的 A 预估 3 被 `estimate-excluded` 排除 |
| 真实退款可从收据追查；排队号不算已付 | 收据必须追到有效申请；`receipt_no` 命中排队号即失败 | `repair-08`：`queue-number-not-payment`，`paid_total = 0` |
| 有待争议款先锁其剩额 | 结算前先扣 `locked_disputed` | `repair-07`：可用 = 7 − 1 − 3 = 3，只退 3（非全额 5） |
| 重送已办的记录照读原结单 | 重复申请号/回条号只认一次，原结单照读 | `repair-06`：两份在期申请都有效；重复号 `duplicate-application-excluded` / `duplicate-receipt-excluded`，总额不受影响 |

## 两个必答场景

### 1. 无未决款的普通结案（两路收据说明相同总额）

`repair-01-ordinary-close`：合同存 8、实付保全 2 → 可用 6；只有 A 合格可退 3，B 无可退。

- 路线一（累加有效回条）：`receipts_total = 3`
- 路线二（结款单自身总额）：`settlement_total = 3`
- 两路一致，且 `paid_total ≤ available`；剩余担保 `remaining_security = 3`。
- 排队号 `Q-77` 存在，但不计入已付。

### 2. 一项已过检、另一项未到期限

`repair-02-past-and-pending`：A 已过检可退 3；B 期限在核验时尚未到、无凭据。

- 方式 B 下 `paid_total = 0`、`registered_refundable = 3`、`held_items = ["A"]`。
- 结论明确是“**留在总账**”，而非“真退一部分”；验证器输出 `method-b-ledger` 说明这一点。

> 若改用“逐笔退”，则必须另行锁足保全余额；本题未采用，故对提前支付直接判失败。

## 资金口径

所有金额为抽象整数单位（`unit`）。任何时候都不以“预估”代替“真支出及锁款”：

- 保全开支只在 `actually_paid: true` 时计入；
- 现金取最近一次 `cash-position` 的 `actual_cash`（例如 `repair-04` 清查后仅 2）；
- 争议款 `dispute-lock` 先行锁定；
- 未获准项目的登记/预估额永不进入“待领资金”。

## 目录

```text
deliverables/repair-cases/
  repair-01-ordinary-close/            普通结案，两路总额都为 3
  repair-02-past-and-pending/          一项合格可退但方式 B 只登记不付
  repair-03-contract-replaced/         替换修约；旧案回落到当时有效版本
  repair-04-shortfall-held/            实存不足，合格项留待、不发已付回条
  repair-04b-shortfall-forbidden-receipt/  反例：实存不足却开“已付 3” → 拒绝
  repair-05-wrong-item/                签错项目，同价不算同项
  repair-06-applications-and-duplicates/   两份在期申请 + 重复号只认一次
  repair-07-dispute-lock/              先锁争议款再退余量
  repair-08-queue-number-not-payment/  反例：排队号当已付 → 拒绝
```

每个目录含 `manifest.json`、`artifacts/*.json`（签名凭据）、`trust/`、`policy.json` 和 `verify_repair_independent.py`；同名 `.zip` 可直接交给陌生进程离线复核。
