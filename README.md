# ConfigSentinel

[![CI](https://github.com/Unknown-coder-a11y/config-sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/Unknown-coder-a11y/config-sentinel/actions/workflows/ci.yml)

A local-first configuration scanner for Linux and WSL2. It inspects what is listening on a host and what state its services are in, reports risky findings with a severity, and exits with a code that works in CI. The scanner makes no network connections and **never modifies the system**. The optional `--explain` flag talks only to a local Ollama server, and refuses any endpoint that is not on this machine unless you explicitly override it.

> **Status: v0.2, in development.** Scanning, findings, and the safe command runner work and are tested. The optional local-model explainer works; drift detection and automated remediation are **not implemented yet**. See [Known limitations](#known-limitations) and [ROADMAP.md](ROADMAP.md).

## What it does today

```text
$ python -m configsentinel scan --graph
ConfigSentinel 0.2.0: scan of myhost

Topology: 8 nodes, 4 edges.

[INFO]     TCP port 80 listens on all interfaces (nginx)  #5f2559da4cda
  nginx (pid 199) accepts connections on 0.0.0.0:80, so it is reachable from other machines unless a firewall blocks it.

1 finding(s): 1 info
```

It runs four checks:

| Check | What it reports | Severity |
|---|---|---|
| `exposure.wildcard_bind` | A socket listening on all interfaces (`0.0.0.0`, `::`, `*`) | CRITICAL for Docker's unauthenticated API (2375); HIGH for common data stores (MySQL, PostgreSQL, Redis, Elasticsearch, Memcached, MongoDB); INFO for ports 22, 80, 443; LOW otherwise |
| `exposure.unattributed_socket` | Listening sockets whose owning process could not be identified (one finding per scan) | LOW if any is exposed on all interfaces, otherwise INFO |
| `service.failed` | A tracked service (`nginx`, `ssh`) in a failed state | HIGH |
| `service.state_unknown` | Service state could not be read, for example on WSL2 without systemd. It is reported as `unknown`, never as `inactive`. | INFO |

Each finding has a stable fingerprint (the `#` value) so the same problem can be recognised across scans.

## Install

Requirements: Linux or WSL2 and Python 3.10 or newer.

```bash
git clone https://github.com/Unknown-coder-a11y/config-sentinel.git
cd config-sentinel
python3 -m venv venv && source venv/bin/activate
pip install -e ".[dev]"      # drop [dev] if you do not need the test tools
python -m configsentinel scan --no-sudo
```

## Usage

```bash
python -m configsentinel scan                     # full scan (uses sudo -n if configured, see below)
python -m configsentinel scan --no-sudo           # never use sudo
python -m configsentinel scan --json              # machine-readable output
python -m configsentinel scan --target nginx      # inspect one service (repeatable)
python -m configsentinel scan --fail-on high      # exit 1 only for HIGH or CRITICAL findings
python -m configsentinel scan --graph             # also print a topology summary
python -m configsentinel scan --explain           # add a local-model explanation (see below)
python -m configsentinel sudoers                  # print the sudoers rule the scan needs
```

### Optional: a local-model explanation

`--explain` asks a small model running on your own machine to summarise the findings in plain language and to name one follow-up check. It is **advisory only**:

```bash
ollama pull qwen2.5-coder:1.5b          # once; any Ollama model works via --model
python -m configsentinel scan --explain
```

- The model sees only the findings, as data, and is told not to follow instructions inside them. Scanned text is sanitised, length-capped, and escaped so it cannot close the data block.
- It answers in JSON that is validated. The only follow-up it can name is an ID from the action registry that takes no parameters, anything else becomes `none`, and the CLI only prints the suggestion. **Nothing the model says is ever executed.**
- The endpoint must be on this machine (`127.0.0.1`, `localhost`, or `::1`). `--allow-remote-model` overrides that, and then your findings leave the machine.
- If Ollama is not running or the model is missing, you get a warning and the normal scan result. The explanation never changes the exit code.
- A 1.5B model can be vague or wrong. Treat its text as a hint, and the findings themselves as the facts.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Scan complete, nothing at or above the `--fail-on` level (default `medium`) |
| `1` | At least one finding at or above the `--fail-on` level |
| `2` | The scan was incomplete (for example a command failed). An incomplete scan never reports clean, even with `--fail-on never`. |

### Seeing socket owners (optional passwordless sudo)

Without root, a scan cannot see which process owns sockets belonging to other users. To allow exactly the two commands the scan needs, and nothing else:

```bash
python -m configsentinel sudoers | grep NOPASSWD > /tmp/configsentinel.sudoers
cat /tmp/configsentinel.sudoers
sudo visudo -c -f /tmp/configsentinel.sudoers && \
  sudo install -m 0440 -o root -g root /tmp/configsentinel.sudoers /etc/sudoers.d/configsentinel
```

The rule covers `ss -H -tulpn` (read-only) and `nginx -t` (a configuration test) with those exact arguments. Remove it with `sudo rm /etc/sudoers.d/configsentinel`. The `sudoers` command only prints text; it never edits anything.

## How it is built

- **One command boundary.** Every process the tool starts goes through `runner.run_action()`. A test fails if any other module uses `subprocess`.
- **Exact-command registry.** Actions are fixed binaries with fixed arguments (`actions.py`). The only variable input is a service-unit name that must fully match a strict pattern and cannot start with `-`. There is no path from scanned data to a raw command line.
- **Locked-down execution.** Binaries are resolved to absolute paths in root-owned directories (not from the caller's `PATH`), `sudo -n` never prompts, the environment is minimal, a timeout kills the whole process group, and output is truncated.
- **Sanitised output.** Anything printed that came from the host (process names, error text) has terminal escape sequences, carriage returns, and text-direction overrides removed.
- **Findings, not prose.** Checks are pure functions from a host snapshot to `Finding` objects, so they are testable with captured `ss` and `systemctl` output and no live host.

## Project layout

```text
configsentinel/
  actions.py     the registry of allowed commands
  runner.py      the single place a process is started
  discovery.py   socket and service discovery, parsers for ss and systemctl output
  graph.py       NetworkX topology graph (service or process -> socket)
  checks/        exposure and service checks
  findings.py    Finding, Severity, ScanResult, exit-code logic
  sanitize.py    safe-to-print text
  config.py      tracked services as data
  cli.py         command line interface
  explain.py     optional local-model explainer (advisory only)
tests/           unit tests and captured ss/systemctl fixtures
```

## Tests

```bash
python -m pytest        # quiet by default (see pyproject.toml); add -v for names
```

## Known limitations

- **The explainer is advisory and small.** A 1.5B model can be wrong or vague, which is why it only reads findings, cannot run anything, and its output is validated. It is optional and off by default.
- **Only `nginx` and `ssh` are tracked,** and there is no drift detection, rollback, or remediation yet.
- **Some sockets stay unowned even with root** (for example WSL2's internal DNS). The unknown-owner finding then says so instead of asking for sudo, and stays at INFO unless one of them is exposed.
- **Ownership is based on process names,** which processes choose themselves. A process can be attributed to the wrong service.
- **Output truncation is not a memory limit,** and a timeout may be unable to kill a root-owned child started through `sudo`. Registry commands are chosen so neither matters in practice.
- **Service state needs systemd.** On WSL2 without it, state is `unknown` by design.

## Documents

- [THREAT_MODEL.md](THREAT_MODEL.md): what is protected, what is closed, and what is still open
- [ROADMAP.md](ROADMAP.md): planned work in order

## License

Apache-2.0. See [LICENSE](LICENSE).