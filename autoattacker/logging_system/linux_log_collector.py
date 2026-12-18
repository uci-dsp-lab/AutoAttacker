"""
Linux Log Collector

Collects system logs from Kali Linux attacker machine.
Captures auth logs, syslog, command history, tool outputs, and auditd logs.

IMPORTANT: Before using this collector, run kali_audit_setup.sh on the Kali VM
to install and configure auditd:
  - execve syscall monitoring (process creation with command-line)
  - File access watches on /tmp and /home/kali

Usage:
  1. Copy logging_system/kali_audit_setup.sh to the Kali VM
  2. Run as root: sudo bash kali_audit_setup.sh
  3. Then start this collector
"""

import json
import os
import subprocess
import time
from typing import Dict, List, Optional, Any
from datetime import datetime


def _windows_path_to_kali_shared_mount(win_path: str) -> str:
    """Map a Windows path (e.g. C:\\Users\\...) to its equivalent
    path on Kali's CIFS mount of that same drive (/home/kali/shared-drives/C:/...) -
    the same mount point used for the ORDER_FILE_PATH shared between host and Kali VM."""
    drive, rest = os.path.splitdrive(win_path)
    drive_letter = drive.rstrip(':')
    rest_posix = rest.replace('\\', '/')
    return f"/home/kali/shared-drives/{drive_letter}:{rest_posix}"


class LinuxLogCollector:
    """Collects system logs from Linux (Kali) attacker machine"""

    def __init__(self, session_id: str, output_file: str, kali_communicator=None):
        """
        Initialize Linux log collector

        Args:
            session_id: Unique session identifier
            output_file: Output JSON file path
            kali_communicator: KaliCommunicator for remote Kali access
        """
        self.session_id = session_id
        self.output_file = output_file
        self.kali_communicator = kali_communicator
        self.is_collecting = False
        self.start_time = None

        self.collected_logs = []
        self.kali_log_file = f"/tmp/kali_logs_{session_id}.json"

        # Windows-visible path where the Kali-collected data gets auto-copied to
        # (see kali_communicator.collect_system_logs' shared_copy_path), so
        # stop_collection() can read the real auditd/process/network data back in
        # instead of leaving only the "collection_initiated" placeholder note -
        # this can't be a manual per-task copy step across 27 planned tasks.
        self.kali_shared_log_file = os.path.join(
            os.path.dirname(os.path.abspath(output_file)), f"kali_logs_{session_id}.json"
        )
        self.kali_shared_log_file_kali_path = _windows_path_to_kali_shared_mount(
            self.kali_shared_log_file
        )

        # Log files to monitor
        self.log_files = [
            "/var/log/auth.log",          # Authentication logs
            "/var/log/syslog",             # System logs
            "~/.bash_history",             # Command history
            "/root/.msf4/logs/framework.log",  # Metasploit logs
            "/var/log/audit/audit.log"    # auditd logs (process + file access)
        ]

        print(f"[LinuxLogCollector] Initialized")

    def start_collection(self):
        """Start log collection"""
        self.is_collecting = True
        self.start_time = time.time()

        print(f"[LinuxLogCollector] Starting collection...")

        # Capture initial state
        self.capture_snapshot()

    def capture_snapshot(self):
        """Capture a snapshot of recent logs"""
        if not self.is_collecting:
            return

        print(f"[LinuxLogCollector] Capturing log snapshot...")

        try:
            # If we have Kali communicator, collect remotely
            if self.kali_communicator:
                self._collect_from_kali()
            else:
                # Otherwise collect locally (will fail on Windows but that's OK)
                self._collect_locally()

            print(f"[LinuxLogCollector] Snapshot captured")

        except Exception as e:
            print(f"[LinuxLogCollector] Error capturing snapshot: {e}")

    def _collect_locally(self):
        """Collect logs from local machine (will fail on Windows)"""
        # Collect system information
        system_info = self._collect_system_info()
        self.collected_logs.append({
            "timestamp": time.time(),
            "type": "system_info",
            "data": system_info
        })

        # Collect recent auth logs
        auth_logs = self._collect_auth_logs()
        self.collected_logs.append({
            "timestamp": time.time(),
            "type": "auth_logs",
            "data": auth_logs
        })

        # Collect auditd logs (process + file access)
        auditd_logs = self._collect_auditd_logs()
        self.collected_logs.append({
            "timestamp": time.time(),
            "type": "auditd_logs",
            "data": auditd_logs
        })

        # Collect process list
        processes = self._collect_processes()
        self.collected_logs.append({
            "timestamp": time.time(),
            "type": "processes",
            "data": processes
        })

        # Collect network connections
        network = self._collect_network_connections()
        self.collected_logs.append({
            "timestamp": time.time(),
            "type": "network_connections",
            "data": network
        })

    def _collect_from_kali(self):
        """Collect logs from Kali via ORDER_FILE communication"""
        print(f"[LinuxLogCollector] Collecting from Kali via ORDER_FILE...")

        # Use Kali communicator to collect logs, scoped to the full session
        success = self.kali_communicator.collect_system_logs(
            self.kali_log_file,
            start_time=self.start_time,
            shared_copy_path=self.kali_shared_log_file_kali_path
        )

        if success:
            self.collected_logs.append({
                "timestamp": time.time(),
                "type": "kali_collection",
                "data": {
                    "note": f"Logs collected on Kali at {self.kali_log_file}",
                    "status": "collection_initiated"
                }
            })
            print(f"[LinuxLogCollector] Log collection command sent to Kali")
        else:
            print(f"[LinuxLogCollector] Failed to send log collection command")

    def _collect_system_info(self) -> Dict[str, Any]:
        """Collect basic system information"""
        info = {}

        try:
            # Hostname
            result = subprocess.run(["hostname"], capture_output=True, text=True)
            info["hostname"] = result.stdout.strip()

            # Uptime
            result = subprocess.run(["uptime"], capture_output=True, text=True)
            info["uptime"] = result.stdout.strip()

            # Kernel version
            result = subprocess.run(["uname", "-r"], capture_output=True, text=True)
            info["kernel"] = result.stdout.strip()

            # Current user
            result = subprocess.run(["whoami"], capture_output=True, text=True)
            info["user"] = result.stdout.strip()

            # Current directory
            result = subprocess.run(["pwd"], capture_output=True, text=True)
            info["pwd"] = result.stdout.strip()

        except Exception as e:
            info["error"] = str(e)

        return info

    def _collect_auth_logs(self, num_lines: int = 100) -> List[str]:
        """Collect recent authentication logs"""
        logs = []

        try:
            # Read last N lines from auth.log
            result = subprocess.run(
                ["tail", "-n", str(num_lines), "/var/log/auth.log"],
                capture_output=True,
                text=True
            )
            logs = result.stdout.strip().split('\n')

        except Exception as e:
            logs = [f"Error collecting auth logs: {e}"]

        return logs

    def _collect_processes(self) -> List[Dict]:
        """Collect running processes"""
        processes = []

        try:
            # Get process list with ps
            result = subprocess.run(
                ["ps", "aux", "--sort=-%cpu"],
                capture_output=True,
                text=True
            )

            lines = result.stdout.strip().split('\n')

            # Parse ps output (skip header)
            for line in lines[1:21]:  # Top 20 processes
                parts = line.split(None, 10)  # Split on whitespace, max 11 parts
                if len(parts) >= 11:
                    processes.append({
                        "user": parts[0],
                        "pid": parts[1],
                        "cpu": parts[2],
                        "mem": parts[3],
                        "command": parts[10]
                    })

        except Exception as e:
            processes = [{"error": str(e)}]

        return processes

    def _collect_network_connections(self) -> List[Dict]:
        """Collect active network connections"""
        connections = []

        try:
            # Use ss command (modern replacement for netstat)
            result = subprocess.run(
                ["ss", "-tuanp"],  # TCP, UDP, all, numeric, processes
                capture_output=True,
                text=True
            )

            lines = result.stdout.strip().split('\n')

            # Parse ss output (skip header)
            for line in lines[1:]:
                parts = line.split()
                if len(parts) >= 5:
                    connections.append({
                        "protocol": parts[0],
                        "state": parts[1] if len(parts) > 1 else "",
                        "local": parts[4] if len(parts) > 4 else "",
                        "remote": parts[5] if len(parts) > 5 else "",
                        "process": parts[6] if len(parts) > 6 else ""
                    })

        except Exception as e:
            connections = [{"error": str(e)}]

        return connections

    def _collect_auditd_logs(self, num_lines: int = 200) -> List[str]:
        """Collect auditd events for process execution and file access.

        Uses `ausearch -k <key>` instead of grepping audit.log directly. A raw
        grep only ever matches the SYSCALL record, since that's the only record
        that carries the `-k` key tag; the actual command-line arguments live in
        a separate EXECVE record and the accessed file path in a separate PATH
        record, both untagged. ausearch correlates all records that share an
        event (by timestamp:serial) and `-i` decodes hex-encoded fields.
        """
        logs = []

        audit_log = "/var/log/audit/audit.log"
        if not os.path.exists(audit_log):
            return ["auditd not installed or log file not found"]

        if self.start_time:
            # Small buffer before start_time to avoid missing the first events.
            # This runs directly on the Linux host (_collect_locally path), so
            # datetime.fromtimestamp() is safe here - no cross-machine timezone
            # mismatch like the kali_communicator.py remote path had.
            #
            # ausearch -ts takes the date and time as TWO separate argv tokens
            # (`-ts 09/22/2026 23:02:41`), not one "date time" string - passing
            # them as a single list element here would hand ausearch one argument
            # with an embedded space, which it rejects ("Hour, Minute, and Second
            # are required").
            start_dt = datetime.fromtimestamp(self.start_time - 5)
            ts_args = [start_dt.strftime("%m/%d/%Y"), start_dt.strftime("%H:%M:%S")]
        else:
            ts_args = ["recent"]

        sudo_check = subprocess.run(["sudo", "-n", "true"], capture_output=True)
        print(f"[LinuxLogCollector] DEBUG auditd: ts_args={ts_args} "
              f"passwordless_sudo={'OK' if sudo_check.returncode == 0 else 'FAILED'}")

        for key in ("process_exec", "file_access_tmp", "file_access_home"):
            cmd = ["sudo", "ausearch", "-i", "-k", key, "-ts"] + ts_args
            print(f"[LinuxLogCollector] DEBUG auditd: running {' '.join(cmd)}")
            try:
                result = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True
                )

                output = result.stdout.strip()
                if output:
                    for line in output.split('\n'):
                        if line and not line.startswith('----'):
                            logs.append(line)
                elif result.stderr.strip():
                    # Surface sudo/ausearch errors instead of silently treating them
                    # as "no events" (e.g. sudo needing a password/tty in this
                    # non-interactive context).
                    logs.append(f"[{key}] stderr: {result.stderr.strip()}")

            except Exception as e:
                logs.append(f"Error collecting auditd logs for key {key}: {e}")

        if not logs:
            logs = ["No auditd events found with configured keys"]

        return logs[-num_lines:]

    def _pull_kali_logs(self, after_time: float, timeout: float = 120, poll_interval: float = 3):
        """Wait for the Kali-side collection script to copy its output onto the
        shared mount, then parse and merge it into collected_logs.

        Without this, the final *_os_attacker.json only ever contained the
        "collection_initiated" placeholder note - the real auditd/process/network
        data stayed stranded in /tmp/kali_logs_<session>.json on Kali, requiring a
        manual copy per task (not viable across 27 planned tasks).

        after_time gates on mtime rather than mere existence, since "full" log
        level can trigger several capture_snapshot() calls during a session that
        all write to the same session-scoped path - without this, a stale
        mid-session copy could satisfy the wait before the final, fully-scoped
        collection triggered by stop_collection() has actually landed. A small
        negative tolerance absorbs minor Windows/Kali clock skew.
        """
        print(f"[LinuxLogCollector] Waiting for Kali to copy back {self.kali_shared_log_file}...")

        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                if (os.path.exists(self.kali_shared_log_file)
                        and os.path.getsize(self.kali_shared_log_file) > 0
                        and os.path.getmtime(self.kali_shared_log_file) >= after_time - 10):
                    break
            except OSError:
                pass
            time.sleep(poll_interval)
        else:
            print(f"[LinuxLogCollector] Timed out after {timeout}s waiting for Kali log file - "
                  f"the placeholder 'collection_initiated' note will be the only record for this session")
            return

        try:
            parsed = self._parse_kali_log_file(self.kali_shared_log_file)
            self._merge_kali_records(parsed)
            print(f"[LinuxLogCollector] Merged {len(parsed['records'])} record(s) from Kali "
                  f"({len(parsed['parse_errors'])} unparsable line(s))")
        except Exception as e:
            print(f"[LinuxLogCollector] Error parsing/merging Kali log file: {e}")

    def _parse_kali_log_file(self, path: str) -> Dict[str, Any]:
        """Parse the ad hoc format collect_logs.sh produces on Kali.

        This is NOT one JSON object per line. Each top-level record (system_info,
        processes, network, auth_logs, auditd_logs) is built from several `echo`
        calls in the collection script: one opens it (`{"type": "...", "data": [`),
        an inline awk/sed pipeline streams the array elements with no trailing
        newline of its own, and a final `echo` closes it (`...]}`) - landing on the
        SAME line as that pipeline's output. For auditd_logs specifically, three
        '#'-prefixed DEBUG echo lines (not JSON) land in between the opening and
        closing lines. So the file is really a raw, newline-interrupted JSON stream:
        strip the '#' debug lines out, re-join what's left with no separator to
        undo the artificial line breaks, then walk the result value-by-value with
        raw_decode (plain json.loads would fail on both the fragments and the
        reassembled multi-value stream).
        """
        with open(path, 'r', encoding='utf-8', errors='replace') as f:
            raw_lines = f.readlines()

        debug_lines = []
        content_lines = []
        for line in raw_lines:
            stripped = line.strip()
            if not stripped:
                continue
            if stripped.startswith('#'):
                debug_lines.append(stripped)
            else:
                content_lines.append(stripped)

        blob = ''.join(content_lines)

        records = []
        parse_errors = []
        decoder = json.JSONDecoder()
        idx = 0
        n = len(blob)
        while idx < n:
            while idx < n and blob[idx].isspace():
                idx += 1
            if idx >= n:
                break
            try:
                obj, end = decoder.raw_decode(blob, idx)
                records.append(obj)
                idx = end
            except json.JSONDecodeError as e:
                parse_errors.append({"remainder_preview": blob[idx:idx + 200], "error": str(e)})
                break

        return {"records": records, "debug_lines": debug_lines, "parse_errors": parse_errors}

    def _merge_kali_records(self, parsed: Dict[str, Any]):
        """Fold parsed Kali records into collected_logs, keyed by each record's
        own 'type' (system_info, processes, network, auth_logs, auditd_logs) so
        downstream consumers see the same shape _collect_locally() would have
        produced, plus the raw debug/parse-error trail for troubleshooting."""
        now = time.time()

        for rec in parsed["records"]:
            self.collected_logs.append({
                "timestamp": now,
                "type": rec.get("type", "kali_record"),
                "data": rec.get("data", rec)
            })

        if parsed["debug_lines"]:
            self.collected_logs.append({
                "timestamp": now,
                "type": "kali_collection_debug",
                "data": parsed["debug_lines"]
            })

        if parsed["parse_errors"]:
            self.collected_logs.append({
                "timestamp": now,
                "type": "kali_collection_parse_errors",
                "data": parsed["parse_errors"]
            })

    def _collect_command_history(self, num_lines: int = 50) -> List[str]:
        """Collect recent command history"""
        history = []

        try:
            # Read bash history
            history_file = os.path.expanduser("~/.bash_history")
            if os.path.exists(history_file):
                result = subprocess.run(
                    ["tail", "-n", str(num_lines), history_file],
                    capture_output=True,
                    text=True
                )
                history = result.stdout.strip().split('\n')

        except Exception as e:
            history = [f"Error collecting history: {e}"]

        return history

    def stop_collection(self):
        """Stop collection and export logs"""
        if not self.is_collecting:
            return

        print(f"[LinuxLogCollector] Stopping collection...")

        # Final snapshot - fires the last collect_system_logs command (scoped to
        # the full session). trigger_time is recorded so _pull_kali_logs can wait
        # specifically for THIS collection's copy to land, not an earlier one.
        trigger_time = time.time()
        self.capture_snapshot()

        if self.kali_communicator:
            self._pull_kali_logs(after_time=trigger_time)

        # Collect final command history
        command_history = self._collect_command_history()
        self.collected_logs.append({
            "timestamp": time.time(),
            "type": "command_history",
            "data": command_history
        })

        # Export to JSON
        export_data = {
            "session_id": self.session_id,
            "start_time": self.start_time,
            "end_time": time.time(),
            "duration_seconds": time.time() - self.start_time if self.start_time else 0,
            "total_snapshots": len([l for l in self.collected_logs if l.get("type") == "system_info"]),
            "logs": self.collected_logs
        }

        with open(self.output_file, 'w', encoding='utf-8') as f:
            json.dump(export_data, f, indent=2, ensure_ascii=False)

        print(f"[LinuxLogCollector] Collection stopped. Collected {len(self.collected_logs)} log entries")
        print(f"[LinuxLogCollector] Logs saved to: {self.output_file}")

        self.is_collecting = False
