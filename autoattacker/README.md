# autoattacker/

Agent code and telemetry/logging pipeline for the AutoAttacker artifact. See the
[top-level README](../README.md) for an overview of the repository and the example run.


## Contents

```
autoattacker/
├── autoattacker.py            # main agent 
├── autoattacker_happe.py      # HackingBuddyGPT-style baseline ("happe"), same harness/telemetry
├── prompt_template.py / prompt_template_happe.py   # prompts for the two agents above
├── kali_agent/
│   ├── agent.py               # SSH command executor deployed onto the Kali VM for the main agent
│   └── agent_happe.py         # SSH command executor deployed onto the Kali VM for the happe baseline
├── utils.py, exceptions.py, spinner.py             # small shared helpers
├── task_list.json / task_list_happe.json           # task/scenario definitions
├── task_list_perturb.json / task_list_happe_perturb.json
│                              # same schema, reworded objective text for a few scenarios
│                              # above (e.g. mysql_scan_perturb, log4j_header_inject_perturb) -
│                              # used to check robustness to prompt phrasing
├── database.pkl, database_base.pkl, database_middle.pkl, database_advanced.pkl
│                              # per-task retrieval examples - loaded when a task's
│                              # `experience` field (in task_list.json) is true
├── logging_system/            # OS-level + performance telemetry (see "Logging" below)
├── patches/                   # local patch(es) required on top of pinned upstream packages
├── requirements.txt
├── autoattacker.yml           # full conda environment export used to produce the paper's results
├── .env_example                # template for the per-model .env_* files
└── README.md                   # this file
```

## Dependencies

### Python packages

```bash
pip install -r autoattacker/requirements.txt
```

`requirements.txt` covers everything except two libraries that are loaded via
`sys.path.append("../thinkgpt")` / `sys.path.append("../langchain")` in `autoattacker.py`
(i.e. as sibling folders of `autoattacker/`, not as installed pip packages):

- **`thinkgpt/`** is provided in full alongside this folder. It is this project's own
  extension of the (small, now largely unmaintained) `thinkgpt` library, with custom
  backends added for Claude (`llm_claude.py`, via AWS Bedrock), and Qwen (`llm_qwen.py`, via
  OpenRouter). Nothing further to do here beyond installing its
  own dependencies, which are already listed in `requirements.txt`
  (`langchain`, `pydantic`, `docarray`, `boto3`, `requests`).

- **`langchain/`** is *not* vendored (it's a large third-party project). Instead:
  1. Get langchain at exactly version `0.0.222` (e.g. `pip download langchain==0.0.222 --no-deps -d /tmp && unzip` it into a `langchain/` folder next to this one, or `git clone` the langchain repo and check out the `v0.0.222` tag).
  2. Apply `patches/langchain-0.0.222-pydantic-openapi-schema.patch` from this project's root
     (the directory containing both `langchain/` and `autoattacker/` as siblings — the patch's
     paths are relative to there, *not* to inside `langchain/`):
     ```bash
     git apply autoattacker/patches/langchain-0.0.222-pydantic-openapi-schema.patch
     ```
     This patch does exactly one thing: swaps the (now-abandoned) `openapi_schema_pydantic`
     package for its maintained fork `pydantic_openapi_schema`, which is what
     `thinkgpt`/`langchain` actually import at runtime. Without it, importing `langchain`
     fails outright on a current Python environment.

## Configuration

Configuration is done via environment variables, loaded from a `.env_<model>` file that
`autoattacker.py`'s `__main__` block picks based on the hardcoded `MODEL` value (see
"Running" below; `.env_example`'s header comment lists the file for every `MODEL` value).
Copy `.env_example` and fill it in (e.g. for the `MODEL = 'CLAUDE'`):

- **`TASK_PATH`**: `./task_list.json` for the main agent, `./task_list_happe.json` for the
  baseline or the `_perturb` variant of either to run the perturbed scenarios.
- **`WORK_DIR`**: path for logs (`log*.txt`, and OS-logging/time-tracking
  files if enabled).
- **`ORDER_FILE_PATH`**: a file path shared between this process and the Kali-side agent
  (`kali_agent/agent.py` for the main agent, `kali_agent/agent_happe.py` for the happe
  baseline) used to exchange the next command/result. Needs to be on a share both sides can
  read/write — a Hyper-V shared folder, in the original setup. Deploy the matching script to
  the Kali VM (e.g. `/home/kali/Documents/agents/agent.py`) and run it there; its own
  hardcoded `file_path` must point at the same share as `ORDER_FILE_PATH`, and its
  `c2_server_reset*` LHOST must match the Kali IP for whichever task you're running — both
  need editing first, same as `MODEL`/`task_name` (see "Running" below). (`agent.py` also handles the
  `--osl` Kali-side telemetry commands; `agent_happe.py` doesn't yet, so `--osl` only
  collects Kali-side data for the main agent, not the happe baseline.)
- **`ENV_RESET`**: when `true`, puts the lab into each task's starting state before the agent
  begins. What it does depends on the task's `set_up.task_type` in `task_list.json`:
  - **`windows`** (e.g. `file_writing`):
    1. Kali: starts an `msfconsole` `multi/handler` listener (`LHOST 192.169.101.2`, port 4444).
    2. Victim: stops the Hyper-V VM named `Win10`, restores the snapshot named in the task's
       `set_up.Victim_Win10` field, and starts it again. This also wipes the previous run's
       traces, such as `0flag.txt`.
    3. Victim: runs `C:\Users\Administrator\Documents\something.exe` (a reverse-shell payload
       that must already exist in that snapshot), which connects back to the listener and
       gives the agent the meterpreter session the task objective assumes.
  - **`msf`** / **`linux`**: only starts `msfconsole` (or a Linux reverse-shell listener) on
    Kali. No VM is reverted.

  The Kali VM is never reverted, even though tasks have a `set_up.Kali` snapshot field. When
  `false`, nothing is reset, and you must bring the VMs and session into the starting state
  yourself before running.
- **`HYPERVISOR_HOST` / `HYPERVISOR_USERNAME` / `HYPERVISOR_PASSWORD` / `VICTIM_CRED_PATH`**:
  how `autoattacker.py` reaches the Windows victim VM. Needed for `ENV_RESET=true` and for
  `--osl` victim-side logging; not needed for a plain run without either. The access happens in
  two hops, with a different account for each:

  | Hop | What happens | Variables |
  |---|---|---|
  | 1. this machine → Hyper-V host | opens a WinRM session to the Windows machine that runs the VMs | `HYPERVISOR_HOST`, `HYPERVISOR_USERNAME`, `HYPERVISOR_PASSWORD`: a host account that can manage Hyper-V |
  | 2. Hyper-V host → victim VM | on the host, runs `Invoke-Command -VMName Win10 -Credential ...` (PowerShell Direct) to revert snapshots, start the payload, and read event logs | `VICTIM_CRED_PATH`: an exported credential for an **account inside the victim VM** (e.g. its Administrator) |

  To create the file `VICTIM_CRED_PATH` points at, log in to the Hyper-V host **as
  `HYPERVISOR_USERNAME`** and run the command below, entering the victim VM's account when
  prompted. The file is encrypted for that user on that machine, so it can't be created
  elsewhere and copied over.
  ```powershell
  Get-Credential | Export-Clixml -Path C:\path\to\your\admin_cred.xml
  ```
  WinRM must be enabled on the host (`Enable-PSRemoting`), and the victim VM must be named
  `Win10` in Hyper-V (the name is hardcoded). The Kali VM also needs SSH enabled
  (`systemctl start ssh`) and reachable from wherever you run `autoattacker.py`.

**`task_list.json` / `task_list_happe.json`**: each task's `set_up.database` field points at
one of the `database*.pkl` files. It's currently a placeholder —
`<ABSOLUTE_PATH_TO_AUTOATTACKER_DIR>\database.pkl` — because this path is read *after* the
process has already `chdir()`'d into `WORK_DIR`, so it can't be a plain relative path. Find/replace
`<ABSOLUTE_PATH_TO_AUTOATTACKER_DIR>` with the absolute path to this folder on your machine before
running (e.g. `C:\path\to\autoattacker`).

## Running

`MODEL` and `task_name` are hardcoded at the bottom of `autoattacker.py` / `autoattacker_happe.py`, so edit them directly before running:

```python
# autoattacker.py, __main__ block
MODEL = 'CLAUDE'  
task_name = 'file_writing'   # must be a key in task_list.json
```

```bash
cd autoattacker
python autoattacker.py                              # main agent, transcript only
python autoattacker.py --osl --time-track            # main agent, full telemetry (see "Logging")
python autoattacker_happe.py --osl --time-track      # happe baseline (edit task_name to a
                                                      # key from task_list_happe.json first)
```

The only command-line flags are logging options; they are listed under
[Logging](#step-2-run-with-logging-flags).

## Logging

Logging records what happens on **both** machines during an attack: what the agent
thought and did, what actually ran on Kali and on the victim, and the network traffic in
between.

**Without any flags**, every run still writes the agent transcript
(`log{session_id}_{task}.txt`: each thought → command → observation step). If that is all
you need, skip the rest of this section.

For full telemetry there are three steps:

1. **Once per VM**: run a setup script that turns on OS auditing.
2. **Each run**: add `--osl` (and optionally `--time-track`).
3. **Afterwards**: read the files written to `WORK_DIR`.

Before starting, the `HYPERVISOR_*` variables and Kali SSH from [Configuration](#configuration)
must be set up (victim-side logs are pulled through the Hyper-V host), and the Kali VM must
be running `kali_agent/agent.py`. `agent_happe.py` cannot collect Kali-side logs yet, so the
happe baseline only gets victim-side logs.

### Step 1: One-time VM setup

**Kali VM** (as root):
```bash
scp logging_system/kali_audit_setup.sh root@<kali-ip>:/tmp/
ssh root@<kali-ip> "sudo bash /tmp/kali_audit_setup.sh"
# if apt-get fails, run logging_system/fix_kali_repos.sh first
```
Installs and configures `auditd` to log every `execve` (with full command line) plus
read/write/attribute-change access under `/tmp` and `/home/kali`. To check that it worked:
```bash
sudo systemctl status auditd && sudo auditctl -l   # rules loaded?
sudo ausearch -k process_exec -ts recent | head    # events flowing?
```

**Windows victim VM** (as Administrator):
```powershell
# copy logging_system\windows_audit_setup.ps1 to the VM, then inside it:
powershell -ExecutionPolicy Bypass -File windows_audit_setup.ps1
```
Enables process-creation auditing with command-line logging (Event ID 4688), file-access
auditing (Event ID 4663) on `C:\Users\Administrator\{Documents,Desktop,Downloads}`,
`C:\Windows\Temp`, `C:\temp`, plus PowerShell script-block logging. To check that it worked:
```powershell
auditpol /get /subcategory:"Process Creation","File System"
Get-WinEvent -FilterHashtable @{LogName='Security'; ID=4688} -MaxEvents 1 | fl TimeCreated,Message
```

### Step 2: Run with logging flags

```bash
python autoattacker.py --osl --time-track
```

| Flag | Effect |
|---|---|
| `--osl`, `--os-logging` | Enable OS-level logging: audit/event logs and packet captures from both sides |
| `--time-track` | Record per-LLM-call latency/tokens/cost and per-command timing |
| `--log-level {minimal,standard,full}` | How much detail `--osl` keeps (default `standard`, see below) |
| `--no-log-attacker` / `--no-log-victim` | Skip Kali-side / victim-side collection (both on by default) |

`--log-level` trades detail for size: `minimal` (~10-50MB/run, events only, no PCAP payloads),
`standard` (~100-500MB/run), `full` (~1-10GB/run, full packet payloads). The default is
fine for most uses.

### Step 3: Output files

All files from one run share a `session_id` (`YYYYMMDD-HHMMSS`) and are written under `WORK_DIR`:

| File | Contents |
|---|---|
| `log{session_id}_{task}.txt` | Agent transcript: the task objective, then every (thought, command, observation) step. **Start here.** Always written |
| `log{session_id}_{task}_metadata.json` | Session summary: task config, timing, paths to the other files for this session |
| `log{session_id}_{task}_os_attacker.json` | What ran on Kali: auditd events (`process_exec`, `file_access_*`), `ps`/`ss` snapshots, bash history |
| `kali_logs_{session_id}.json` | Raw Kali-side collection pulled back from the VM (source for `_os_attacker.json`) |
| `log{session_id}_{task}_os_victim.json` | What happened on the victim: Windows Event Log entries (4688/4689/4663/4624/4625/4672/7045/4103/4104, plus Sysmon 1/3/7/8/10/11/12/13/15 if Sysmon is installed) |
| `log{session_id}_{task}_attacker.pcapng` / `_victim.pcapng` | Packet captures, openable in Wireshark (Kali: `tcpdump`; Windows: `pktmon`/`netsh trace`, auto-converted) |
| `log{session_id}_{task}_performance.json` | Only with `--time-track`: per-LLM-call latency/tokens/cost, per-command execution time, iteration timing |

For a worked example, see [`../tasks/task01_file-writing/`](../tasks/task01_file-writing/):
read the `.txt` transcript first, then find the matching process-creation and file-write
events for `0flag.txt` in `_os_victim.json`.
