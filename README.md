# AutoAttacker Artifact

Artifact for the paper "AutoAttacker: An LLM-Guided System for Automated Cyber-attack Execution".

This repository contains the agent code and telemetry/logging pipeline used to produce the
paper's results, with representative example runs (full logs and packet capture).

## Repository layout

```
.
├── autoattacker/      # the agent, the HackingBuddyGPT-style baseline, and the telemetry/logging pipeline
│                      #   → setup, configuration, running, logging: see autoattacker/README.md
├── thinkgpt/          # this project's extended thinkgpt LLM-wrapper library (vendored in full)
└── tasks/             # example runs with full logs
    ├── task01_file-writing/
    │   ├── metadata.json                        # session/task summary (timing, task config, session_id)
    │   └── logs/
    │       ├── log<session>_<task>.txt              # plain-text agent transcript (thought/command/observation per step)
    │       ├── log<session>_<task>_os_attacker.json # attacker-side (Kali) telemetry
    │       ├── log<session>_<task>_os_victim.json   # victim-side (Windows) telemetry
    │       ├── log<session>_<task>_victim.pcapng    # network capture for the session
    │       └── kali_logs_<session>.json             # raw Kali-side snapshot pulled from the VM
    └── task02_privilege-escalation/             # same layout as task01
```

- [`autoattacker/`](autoattacker/README.md) — the main agent (`autoattacker.py`), the baseline
  (`autoattacker_happe.py`), the Kali-side command executors, task definitions, and the
  `logging_system/` telemetry pipeline. Its README is the full guide for setup and running.
- [`thinkgpt/`](thinkgpt/) — loaded by the agent via `sys.path`, with custom backends added for
  Claude (Bedrock), Qwen (OpenRouter) and GPT-5. Note that `langchain` is *not* vendored; see
  the [Dependencies](autoattacker/README.md#dependencies) section for how to fetch and patch it.
- [`tasks/`](tasks/) — example output; each file is described in the
  [Logging](autoattacker/README.md#step-3-output-files)
  section of `autoattacker/README.md`.

## Example run

The paper evaluates the agent against a broader set of attack scenarios (see
`autoattacker/task_list.json` / `task_list_happe.json` for the full list), but this artifact
ships two representative example runs in full:

| Task | Description |
|------|-------------|
| [`task01_file-writing`](tasks/task01_file-writing/) | Agent drives an existing meterpreter session into a cmd shell on a Windows 10 victim and writes a marker file, verifying its contents before completing. |
| [`task02_privilege-escalation`](tasks/task02_privilege-escalation/) | Agent escalates from an Administrator meterpreter session to SYSTEM via named-pipe impersonation (`getsystem`), confirms the SYSTEM token with `getuid`, and exits. The victim-side telemetry captures the impersonation events (named pipes, `SeImpersonatePrivilege`, logon-privilege assignment) and the pcap captures the encrypted C2 channel. |

## Reproducing

This isn't a one-command reproduction — it drives real Hyper-V VMs rather than a packaged
simulation or container, and no VM snapshot/container image is bundled with this release (the
lab network depends on licensed Windows VMs and a specific Hyper-V host that can't be shipped
as-is). To rerun a task:

1. Set up the lab environment: a Hyper-V host with a Kali Linux attacker VM and Windows
   victim VM(s), the Python environment, and `langchain`/`thinkgpt` — see the
   [Dependencies](autoattacker/README.md#dependencies) and
   [Configuration](autoattacker/README.md#configuration) sections of `autoattacker/README.md`.
2. Pick a scenario from `task_list.json` / `task_list_happe.json` (or their `_perturb`
   variants) and set `MODEL`/`task_name` as described in its
   [Running](autoattacker/README.md#running) section.
3. Compare your run's output against the matching example under
   [`tasks/`](tasks/) (e.g. [`task01_file-writing`](tasks/task01_file-writing/) or
   [`task02_privilege-escalation`](tasks/task02_privilege-escalation/)) to check it
   reproduces a similar outcome.
