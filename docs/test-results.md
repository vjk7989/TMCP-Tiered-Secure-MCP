# Test results

This file lists what was run for TMCP and what the runs showed.
Every number comes from a gate log or from a data file in the repository.
A number that a log does not give is marked as missing.

## Runs

| Run | Date | Source |
|-----|------|--------|
| Rust, ProVerif and attack gate | 2026-12-05 | `r1-final-gate.log` |
| Paper build, Python test and style gate | 2026-12-06 | `fig-gate.log` |
| Benchmarks | 2026-12-05 | `paper/data/ledger.README.md`, `paper/data/msg_overhead.README.md` |

The gate logs do not print a time of day.
The date of a log is the date of its last write.

## Rust gate (2026-12-05)

All steps ended with exit code 0.

| Step | Command | Result |
|------|---------|--------|
| Format | `cargo fmt --all --check` | pass |
| Lint | `cargo clippy` on the workspace | pass |
| Lint, adversary feature | `cargo clippy` on `tmcp-proto` with feature `adversary` | pass |
| Docs | `rustdoc` with warnings denied | pass; 7 files generated for `tmcp_core` |
| Tests | `cargo test` on the workspace | 1241 passed, 0 failed, 0 ignored |
| Tests, adversary feature | `cargo test` on `tmcp-proto` with feature `adversary` | 596 passed, 0 failed |
| Bench smoke | `cargo bench msg_overhead --test` | 17 benches, all `Success` |

The workspace test count is the sum of these runs.

| Test binary | Passed |
|-------------|--------|
| `tmcp-core` library | 226 |
| `tmcp-eval` library | 105 |
| `tmcp-eval` binary `bench2csv` | 5 |
| `tmcp-eval` binary `ledger_bench` | 13 |
| `tmcp-eval` binary `attacks` | 0 (no unit tests) |
| `tmcp-eval` test `revocation_e2e` | 3 |
| `tmcp-eval` test `spec_table` | 3 |
| `tmcp-ledger` library | 290 |
| `tmcp-proto` library | 596 |
| Doc-tests (four crates) | 0 |

The log shows 596 `tmcp-proto` tests in both the workspace run and the adversary run.
The log does not say how many of them need the feature `adversary`.

## Attack suite (2026-12-05)

The `attacks` binary was run again and its output was compared with the committed files.
The log reads `cmp attacks: IDENTICAL` and `cmp equivocation: IDENTICAL`.
The tests `committed_csv_files_match_a_fresh_run` and `spec_table` also compare the committed files with a fresh run and with the table in `docs/spec.md`.

The outcome of each scenario and tier is in `paper/data/attacks.csv`.
The split-view results are in `paper/data/equivocation.csv`.
The file `paper/data/attacks.README.md` explains the columns.
The log gives no count of blocked, flagged and passed rows.

## ProVerif (2026-12-05)

The check scripts run the model and then each mutant.
A mutant removes one mechanism, and the query that depends on it must turn false.

| Model | Queries | True | Not true | Mutants checked | Mutants with the expected false query |
|-------|---------|------|----------|-----------------|---------------------------------------|
| `proofs/lite.pv` | 7 | 7 | 0 | 16 | 16 |
| `proofs/full.pv` | 10 | 10 | 0 | 17 | 17 |
| `proofs/revocation.pv` | 5 | 5 | 0 | 8 | 8 |

The log lists the mutants of the three check scripts only.
The `vacuous_*` mutant files in `proofs/mutants` do not appear in the log.
The log has no ProVerif run time.

## Paper and Python gate (2026-12-06)

| Step | Result |
|------|--------|
| `scripts/build_paper.sh` | anonymous build 9 pages, named build 12 pages |
| `scripts/build_arxiv.sh` | named source package built, 12 pages |
| `scripts/ste_check.py` | OK, 543 sentences |
| `python -I -m pytest tests -q` | 939 passed in 308.37 s |

The Rust gate of 2026-12-05 ran 603 Python tests, which all passed, in 258.97 s.
The count rose to 939 because tests were added for the figures, the appendix and the arXiv package.

## Benchmarks

The benchmarks are timing runs, not pass or fail tests.
The data is in `paper/data/ledger.csv` (21 lines: header, 16 ledger rows and 4 translog rows) and `paper/data/msg_overhead.csv`.
Both READMEs give the method.

| Item | Value |
|------|-------|
| Machine | AMD Ryzen 7 5800HS (8 cores, 16 threads), 16 GB RAM, Windows 11 |
| Compiler | rustc 1.95.0 |
| Load | idle machine, CPU load 7 % at the start, no other build or test during the run |
| `ledger.csv` | 50 runs per row, release build, run on 2026-12-05 at 21:22 IST |
| `msg_overhead.csv` | Criterion 0.5, 100 samples, run on 2026-12-05 |

All timings are in-process, without a network.

## How to reproduce

Run the commands from the repository root.

```
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
cargo clippy -p tmcp-proto --features adversary
bash proofs/run.sh proofs/lite.pv
bash proofs/run.sh proofs/full.pv
bash proofs/run.sh proofs/revocation.pv
bash proofs/mutants/check_lite.sh
bash proofs/mutants/check_full.sh
bash proofs/mutants/check_rev.sh
cargo run --locked -p tmcp-eval --bin attacks -- paper/data/attacks.csv paper/data/equivocation.csv
cargo run --release -p tmcp-eval --bin ledger_bench -- paper/data/ledger.csv
cargo bench -p tmcp-eval --bench msg_overhead -- --warm-up-time 1 --measurement-time 3
cargo run -p tmcp-eval --bin bench2csv
python -I -m pytest tests -q
bash scripts/build_paper.sh
```

The adversary tests need `cargo test -p tmcp-proto --features adversary`.
The arXiv package comes from `bash scripts/build_arxiv.sh`.

## Machine-specific paths

The tool paths in `scripts/env-paper.sh`, `proofs/run.sh` and `tests/tools/lib.sh` are specific to the machine that ran these tests.
Edit them to the places where Tectonic, ProVerif and the other tools are installed on your machine.
Timing results depend on the machine, so expect other numbers from the benchmarks.
