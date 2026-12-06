# attacks.csv and equivocation.csv

Produced by the attack suite in `crates/tmcp-eval` (deterministic; no timing):

```
cargo run --locked -p tmcp-eval --bin attacks -- paper/data/attacks.csv paper/data/equivocation.csv
```

- `attacks.csv`: one row per scenario and tier (plain, lite, full) with the mechanism, the outcome and the evidence (the error or decision that blocked or flagged the attack).
- `equivocation.csv`: scenario L1, the translog baseline versus the BFT ledger under a split view. Columns `anchor,variant,outcome,evidence`; every field is quoted. Outcomes: `blocked`, `detected` (the client reports the split with evidence; it can only do so if one client sees both views) and `passed` (the split goes unnoticed). Five rows, in this order:
  - `translog,one-client`: one stateful client ingests head A, then a same-size head B signed by the same operator: `detected`, Fork evidence with both STHs.
  - `translog,two-clients`: two isolated clients each accept one side: `passed`.
  - `ledger,f-faulty`: N=4, f=1, validator 0 signs both headers and honest validators 1 to 3 split, so the second header has fewer than 2f+1 votes and is not final; both clients end in the same state: `blocked`.
  - `ledger,f+1-one-client`: validators 0 and 1 sign both headers, both are final; one client that sees both gets `Equivocation` naming double signers 0 and 1: `detected`.
  - `ledger,f+1-two-clients`: two isolated clients each accept one side: `passed`.
  The evidence of a `passed` row is `(none)`. The matrix equals the table in `docs/spec.md` section 9.

Checks: `committed_csv_files_match_a_fresh_run` (crates/tmcp-eval/src/scenarios_b.rs) compares the committed files with a fresh run; `crates/tmcp-eval/tests/spec_table.rs` compares every row with the table in `docs/spec.md` §9.
