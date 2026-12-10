# TMCP: A Tiered Secure Model Context Protocol with a Quorum-Signed Ledger for Off-Path Trust

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25034023.svg)](https://doi.org/10.5281/zenodo.25034023)

Tadepalli Vijaya Krishna, Buckleson, vijay@buckleson.com

## Links

- https://www.buckleson.com
- https://www.pavii.tech
- https://hyper0x.org

## Summary

Model Context Protocol (MCP) messages carry no message-level authentication. MCP binds no agent identity to messages. MCP pins no tools.

TMCP has two tiers in one wire format.
LITE adds capability certificates, signed tool records, per-message MACs with nonces and origin tags, and tier pinning.
FULL adds user, agent and server identity, one-hop delegation, a MAC-bound security context, a default-deny policy point, taint checks and a signed audit log.
Registrations, revocations and audit roots go to an off-path quorum-signed ledger.
We compare the ledger with a stateful single-operator transparency log.

With at most f of N=3f+1 validators faulty, the quorum prevents a split view.
The log, and the ledger with f+1 double signers, only detect a split view.
Detection needs one client to receive two signed heads of the same log size or ledger height.

## At a glance

![TMCP at a glance: the concept and the key results](docs/img/teaser.svg)

The figure shows MCP today, where TMCP adds checks, and the main results.

## How it works

### MCP today and with TMCP

![MCP today compared with MCP and TMCP](docs/img/today-vs-tmcp.svg)

Today, MCP messages have no authentication and no agent identity.
With TMCP, each message carries proof of who sent it and under which tier.

### Where TMCP sits in the stack

![TMCP layers](docs/img/layers.svg)

TMCP runs inside the MCP client and the MCP server.
It keeps the MCP message format and adds the LITE or FULL checks to each message.

### System architecture

![TMCP system architecture](docs/img/system.svg)

Users, agents and servers talk over TMCP.
Registrations, revocations and audit roots go to the quorum-signed ledger, off the message path.

## Results

- In the scripted attack suite, FULL blocks or flags every mechanism-level attack except semantic poisoning by a registered publisher.
- In one process on one thread, with no network, the median commit of one transaction takes 679 µs with four validators. The transparency log takes 60 µs.
- ProVerif models of both tiers and revocation satisfy all 22 queries.
- Each of 41 targeted mutants falsifies its query.

The scripted attackers show that the mechanisms reject these attacks. They say nothing about LLM behaviour.

The full list of test runs, their results and the commands to repeat them is in [docs/test-results.md](docs/test-results.md).

Read the paper: [paper/pdf/TMCP-Tiered-Secure-MCP.pdf](paper/pdf/TMCP-Tiered-Secure-MCP.pdf).
An anonymous version is in `paper/pdf/TMCP-Tiered-Secure-MCP-anonymous.pdf`.

## Repository layout

- `crates/tmcp-core`: cryptographic and data-model core. It has no I/O and no protocol state machines.
- `crates/tmcp-proto`: the protocol layer. It has the plain JSON-RPC baseline, the LITE tier and the FULL tier.
- `crates/tmcp-ledger`: transactions, blocks with a fixed validator set, light-client proofs and the transparency-log baseline.
- `crates/tmcp-eval`: evaluation harness, attack scenarios and benchmarks.
- `proofs`: ProVerif models, the mutants and `run.sh`.
- `paper`: LaTeX source, data, figures and the built PDFs.
- `tests`: tests for the paper, the figures, the data and the tools.
- `scripts`: build scripts for the paper and the figures.
- `docs`: protocol specification, related work and the diagram images.

## Build and test

- Run the Rust tests with `cargo test --locked`.
- The proofs need ProVerif. See `proofs/run.sh`.
- The paper needs Tectonic. See `scripts/build_paper.sh`.

The files `scripts/env-paper.sh`, `proofs/run.sh` and `tests/tools/lib.sh` contain tool paths of the author's machine. Set them for your machine.

## Status

This is a research prototype. Do not use it in production.
The authors submitted the paper for peer review. A preprint will follow on arXiv.

## How to cite

Tadepalli Vijaya Krishna. *TMCP: A Tiered Secure Model Context Protocol with a Quorum-Signed Ledger for Off-Path Trust.* Preprint, Zenodo, 2026. https://doi.org/10.5281/zenodo.25034023

```bibtex
@misc{tadepalli2026tmcp,
  author    = {Tadepalli, Vijaya Krishna},
  title     = {{TMCP}: A Tiered Secure Model Context Protocol with a Quorum-Signed Ledger for Off-Path Trust},
  year      = {2026},
  publisher = {Zenodo},
  doi       = {10.5281/zenodo.25034023},
  url       = {https://doi.org/10.5281/zenodo.25034023}
}
```

## Licence

The code, ProVerif models, tests and scripts are licensed under the Apache License 2.0 (`LICENSE`).
The paper in `paper/pdf/` and the figures are licensed under Creative Commons Attribution 4.0 (`LICENSE-CC-BY-4.0`).
Third-party notices are in `THIRD_PARTY_LICENSES.md`.
