# Threat Model

Applies to ConfigSentinel **v0.2**. This is a living document: update it whenever a control is added or a gap is closed. Status words are used strictly: **Closed** means a test enforces it, **Mitigated** means a control exists with a known residual, **Open** means no control, **Not applicable yet** means the feature does not exist.

## 1. What is being protected

- **The host.** The tool can run commands, some through `sudo`, so a flaw could change or expose the machine it runs on.
- **Host information.** Open ports and service layout are sensitive, and in future so will config contents be.
- **Integrity of decisions.** Scanned data (and later, model output) must not steer the tool into unsafe actions.

## 2. Assumptions and scope

**Assumed:** a single-user development or server machine (Linux or WSL2), a trusted user, and root-owned system directories.

**Out of scope for now:** hostile local users on a shared host, remote network attackers, a compromised root account, and a malicious model supply chain.

## 3. Trust boundaries

| Source | Trust level | Why |
|---|---|---|
| Scanned data (process names, socket and service output, future config and log text) | **Untrusted** | Any process can choose its own name; files can contain arbitrary text |
| LLM output (optional `--explain`) | **Untrusted** | Small models hallucinate and can be steered by their input |
| The sudoers rule the user installs | Trusted | The user decides what to grant, and the tool only prints the rule |
| Files in `/usr/sbin`, `/usr/bin` and the other search directories | Trusted | Root-owned; anyone who can write there already has root |

## 4. Threats

| ID | Threat | Status | Notes |
|---|---|---|---|
| T1 | Model output executed unsafely | **Mitigated** | The explainer is optional and advisory. The only way to start a process is `run_action(<registry id>)`; the model's answer is parsed as JSON, and the single field that names an action is checked against the registry's parameterless actions (anything else becomes `none`). The CLI prints the suggestion and never runs it. Tests cover unregistered, wrongly-typed, and malformed answers. Residual: the summary text can still be wrong or misleading, so it is labelled advisory. |
| T2 | Command whitelist bypass | **Closed** | Replaced the binary whitelist with an exact-command registry. Tests assert that no action contains shell metacharacters or state-changing verbs, that every binary is a bare name, that sudo actions take no parameters, and that parameters (a unit name) must fully match a strict pattern that cannot start with `-`. |
| T3 | Prompt injection through scanned data | **Mitigated** | The model sees only findings. Host-derived text is sanitised, length-capped, and JSON-escaped with `<` and `>` encoded, so it cannot close the `<findings>` block (tested with hostile titles, services, and evidence). The prompt tells the model to treat the block as data. Residual: no prompt can be proven injection-proof; the real defence is that a manipulated answer still cannot execute anything. |
| T4 | Spoofed process names cause misattribution | **Open** | Socket ownership and service attribution use the process name reported by `ss`, which the process controls. Planned: cross-check the PID's executable path. |
| T5 | Over-privileged execution | **Mitigated** | A single runner starts every process (enforced by a test); `sudo -n` never prompts; binaries are absolute paths from root-owned directories; the environment is minimal. Residual: the sudoers rule is installed by the user, and `nginx -t` parses the nginx configuration as root, so it is only as safe as the files under `/etc/nginx` (keep them root-owned). |
| T6 | Findings sent to an untrusted model endpoint | **Mitigated** | By default the endpoint must be a loopback address (`127.0.0.1`, `localhost`, `::1`); the check parses the URL properly, so `localhost.evil.com` and `127.0.0.1@evil.com` are refused, and it runs before any network use. `--allow-remote-model` overrides it explicitly. Residual: another local process could still talk to the unauthenticated Ollama port; keep Ollama bound to loopback. |
| T7 | Sensitive data exposure | **Low** | Nothing is persisted. Output includes the hostname and kernel version. Future snapshots and baselines will go in a `0700` directory. |
| T8 | Hangs and resource exhaustion | **Mitigated** | Every action has a timeout (a test caps it at 30 s), a timeout kills the whole process group, and output is truncated. Residual: truncation happens after the process ends, so it is not a memory limit, and a timeout may be unable to kill a root-owned child started through `sudo`. |
| T9 | Dependency supply chain | **Partly mitigated** | Dependencies have bounded version ranges in `pyproject.toml`. CI actions are pinned to full commit SHAs and run with read-only permissions, and Dependabot proposes weekly updates for both actions and Python packages. Residual: no lockfile and no vulnerability audit step yet. |
| T10 | Unsafe configuration modification | **Not applicable yet** | The tool is read-only: registry actions contain no state-changing verbs (tested) and there are no file-writing code paths. This becomes the central risk at the remediation milestone. |
| T11 | Terminal escape injection through displayed host data | **Closed** | All host-derived text is passed through `sanitize.safe_text` before printing (escape sequences, carriage returns, control characters, text-direction overrides). Tests cover each case and the CLI output. |
| T12 | Hiding a listener by making it unattributable | **Mitigated** | Sockets with no identifiable owner are never dropped; they are reported in a finding. Residual: some sockets are unowned even to root (for example WSL2 internals), which can only be flagged, not explained. |

## 5. Key gaps, in priority order

1. **T4** is the main open weakness: attribution trusts a self-reported name.
2. **Model text can still mislead.** T1, T3, and T6 are mitigated so a manipulated answer cannot run anything or reach a remote host, but a wrong summary is possible. It is labelled advisory.
3. **T9** needs a lockfile and an audit step in CI.

## 6. Design rules

- The model may *suggest*. Deterministic code *decides*. Risk tiers, allowed commands, and approval gates are plain rules in code, never something a model scores or overrides.
- A broken scan must never look clean: failures become errors and exit code `2`.
- A new capability is not done until this document says what it does to the threats above.