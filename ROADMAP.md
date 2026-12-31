# Roadmap

Work is split into small, independent milestones. Each ends with passing tests and its own commit. Checked items are done in the repository; unchecked items are planned.

## v0.1: Prototype (done)

- [x] System discovery (sockets, `nginx` and `ssh` service state)
- [x] NetworkX topology graph
- [x] Local LLM prototype through Ollama
- [x] Whitelisted command runner
- [x] End-to-end demo pipeline

## v0.2: Safety core (in progress)

- [x] Exact-command action registry with validated parameters (closes T2)
- [x] Single process runner: absolute paths, `sudo -n`, minimal environment, process-group kill on timeout, output truncation (T5, T8)
- [x] Findings model, severity levels, stable fingerprints, exit codes `0`/`1`/`2`
- [x] Discovery fixes: bind addresses, `ssh`/`sshd` unit names, systemd-absent state reported as `unknown`, malformed lines no longer discard a scan, errors returned instead of swallowed
- [x] Graph fixes: fresh graph per build, namespaced nodes, TCP and UDP kept apart, deterministic output
- [x] Four checks: wildcard bind, unknown owner, failed service, unknown state
- [x] CLI: `scan` (`--json`, `--fail-on`, `--target`, `--no-sudo`, `--graph`) and `sudoers`
- [x] Terminal-safe output (T11)
- [x] Unit tests against captured `ss` and `systemctl` output; policy tests (single process boundary, no shell)
- [x] Clearer wording when root still cannot see a socket owner
- [x] Local-model explainer: reads only findings, answers in schema-checked JSON, can only name registry actions, loopback-only endpoint by default (T1, T3, T6)
- [x] `--explain` flag and tests against a fake Ollama server (no model needed in CI)
- [x] GitHub Actions on Python 3.10 to 3.14: ruff, mypy, pytest; actions pinned to commit SHAs; Dependabot for actions and pip
- [ ] `SECURITY.md` with a disclosure address
- [x] Remove the v0.1 prototype `copilot.py`

## v0.3: Configuration and drift

- [ ] Settings file (targets, model name, thresholds)
- [ ] Service definitions as plugins, so adding a service means adding one file
- [ ] Baseline hashes of watched config files and a structured diff against the last known-good state
- [ ] PID and executable-path cross-check for ownership (T4)

## v0.4: Transactional remediation

- [ ] Governance as plain code: risk tiers, default deny for unknown paths and actions
- [ ] Snapshot with SHA-256 manifest before any change
- [ ] Atomic writes, then verify (syntax check, reload, health check)
- [ ] Automatic rollback when any verification step fails
- [ ] `--apply` flow for hand-written patches, dry-run by default

## v0.5: Audit log

- [ ] Append-only JSONL record of every decision, action, approval, and result

## v0.6: More scanners

- [ ] SSH configuration risks (for example root login enabled)
- [ ] World-writable and wrongly-owned sensitive files
- [ ] More services

## v0.7: Model-proposed patches

*Only after v0.4 and v0.5 are trustworthy.*

- [ ] The model proposes a diff, which goes through the same governance, snapshot, and verification path as a hand-written one

## v1.0: Polish

- [ ] Packaging and installation docs
- [ ] Lockfile and dependency auditing (T9)
- [ ] Updated threat model

## Working agreements

- One branch per milestone, merged only when its tests pass.
- Safety-related behaviour gets a test first.
- Modules talk to each other through plain data, not each other's internals.
- Every new capability updates `THREAT_MODEL.md`.