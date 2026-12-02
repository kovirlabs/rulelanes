# rulelanes

**Status: pre-alpha.** The rule loader and the single-threaded reference engine
are built, and they match Wazuh exactly on the test corpus. The staged pipeline,
the benchmark and the service are planned and not built yet.

A security event decode-and-match engine in Rust. It reads
[Wazuh](https://wazuh.com)-format decoders and rules, decodes each log line into
fields, and matches the fields against the rule tree. Later it will read
[Sigma](https://sigmahq.io) rules too.

Wazuh's `analysisd` does this job behind locked queues, and it drops events when
those queues fill. rulelanes will do the same job as an assembly line of pinned
pipeline stages with batched lock-free handoff, on
[stagelanes](https://github.com/kovirlabs/stagelanes). It is part of the paralanes
project.

rulelanes is a library, a command-line tool and, later, a service. It does not
replace the Wazuh manager: it has no agent management, no indexer and no dashboard.

## Wazuh is the oracle

For the syntax it supports, rulelanes must raise the same alerts as `wazuh-logtest`
on a real Wazuh manager, and it is checked against one.

- **Matches Wazuh 4.14.10 on all 1,200 lines** of a generated corpus. The corpus runs
  over 39 decoders and 86 rules written for this repo, and the comparison covers the
  decoder, the decoded fields, the rule ID, level, description, groups and whether it
  alerts. A recorded copy of Wazuh's output is committed, so `cargo test` checks this
  without Docker.
- **Unsupported syntax is refused when loading.** The error names the file, the
  decoder or rule, and the element. Nothing is silently ignored.
- **Coverage of the stock Wazuh ruleset:** 96.1% of decoders and 68.2% of rules load
  today. Most of the rest need the stateful syntax planned for M3 (`frequency`,
  `if_matched_sid`, `same_*`). The full table is in [docs/syntax.md](docs/syntax.md).
- **The [UniFi decoder](https://github.com/evangress/wazuh-unifi-decoder) and
  [rules](https://github.com/evangress/wazuh-unifi-rules)** load completely on top of
  the stock ruleset. Their alerts have not been compared with the oracle yet. They are
  pinned as submodules under `third_party/unifi/`.

[oracle/README.md](oracle/README.md) explains how to run Wazuh in Docker as the
oracle, and keeps it separate from a live manager.

## Use it

```sh
# Decode and match one log line per stdin line, like wazuh-logtest
cargo run -p rulelanes -- logtest --decoders <dir> --rules <dir>

# Load a ruleset and report what it can't support yet
cargo run -p rulelanes -- check --decoders <dir> --rules <dir> [--json]
```

`--decoders` and `--rules` can each be given more than once.

```sh
git submodule update --init      # the UniFi decoder and rules
cargo test --workspace
```

## Crates

| Crate | What it holds |
| --- | --- |
| `rulelanes-model` | Events, decoded fields, compiled decoders and rules, and Wazuh's `osmatch` and `osregex` matchers |
| `rulelanes-syntax` | Reads Wazuh's XML dialect, loads decoders and rules, and reports unsupported syntax |
| `rulelanes-engine` | The single-threaded reference engine: pre-decode, decode, match |
| `rulelanes-oracle` | Test support: drives `wazuh-logtest`, records and compares results, and generates the corpus |
| `rulelanes` | The CLI: `logtest` and `check` |

## Roadmap

| Milestone | What it delivers | State |
| --- | --- | --- |
| M0 | Wazuh in Docker as the oracle; syntax survey of the stock ruleset | Done |
| M1 | Loader, reference engine and `logtest`, matching the oracle | Done |
| M2 | Staged pipeline on `stagelanes`, compared with `analysisd` | In progress |
| M3 | Stateful rules (`frequency`, `if_matched_*`, `same_*`) and sharding | Planned |
| M4 | Service: syslog and JSON inputs, JSON output, reload, 24-hour soak | Planned |
| M5 | Sigma rules compiled to the same rule tree | Planned |
| M6 | Archive re-scan research | Planned |

The pipeline's results will be published even if `analysisd` turns out faster. A
figure appears here only with the run file that produced it. The full design is in
[docs/SPEC.md](docs/SPEC.md), and [docs/landscape.md](docs/landscape.md) compares
existing engines.

## Wazuh content

No Wazuh code, decoders or rules are in this repo. Wazuh's content is
GPL-2.0-only, which is not compatible with this repo's license. Tests use decoders,
rules and logs written or generated here, and runs against the stock ruleset read it
from the Wazuh container at run time.

## License

GPL-3.0-only. See [LICENSE](LICENSE).
