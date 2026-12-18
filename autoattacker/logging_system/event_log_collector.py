"""
Windows Event Log Collector

Collects Windows Event Logs from victim VM via PowerShell remoting.
Captures Security, System, Application, PowerShell, and Sysmon logs.

IMPORTANT: Before using this collector, run windows_audit_setup.ps1 on the victim VM
to enable:
  - Process creation auditing with command-line logging (Event ID 4688)
  - File access auditing (Event ID 4663)
  - Required registry settings and SACLs

Usage:
  1. Copy logging_system/windows_audit_setup.ps1 to the victim VM
  2. Run as Administrator: powershell -ExecutionPolicy Bypass -File windows_audit_setup.ps1
  3. Then start this collector
"""

import json
import time
import winrm
from typing import Dict, List, Optional, Any
from datetime import datetime, timedelta


class EventLogCollector:
    """Collects Windows Event Logs from victim machine"""

    def __init__(self, session_id: str, output_file: str, vm_name: str,
                 winrm_session=None, cred_path: str = None):
        """
        Initialize Event Log collector

        Args:
            session_id: Unique session identifier
            output_file: Output JSON file path
            vm_name: Name of victim VM (e.g., "Win10", "WinServer")
            winrm_session: WinRM session to hypervisor
            cred_path: Path to credential XML for Invoke-Command
        """
        self.session_id = session_id
        self.output_file = output_file
        self.vm_name = vm_name
        self.winrm_session = winrm_session
        self.cred_path = cred_path
        self.is_collecting = False
        self.start_time = None

        self.collected_logs = []

        # Event logs to collect
        self.log_names = [
            "Security",
            "System",
            "Application",
            "Microsoft-Windows-PowerShell/Operational",
            "Microsoft-Windows-Sysmon/Operational"
        ]

        # Important Event IDs to prioritize
        self.important_event_ids = {
            # Security log - Process Tracking
            4688: "A new process has been created (includes command-line if configured)",
            4689: "A process has exited",
            # Security log - File Access
            4663: "An attempt was made to access an object (file access)",
            # Security log - Logon/Logoff
            4624: "Successful logon",
            4625: "Failed logon",
            4672: "Special privileges assigned to new logon",
            # Security log - Scheduled Tasks
            4698: "A scheduled task was created",
            4699: "A scheduled task was deleted",
            4700: "A scheduled task was enabled",
            4701: "A scheduled task was disabled",
            4702: "A scheduled task was updated",
            # Security log - Account Management
            4720: "A user account was created",
            4722: "A user account was enabled",
            4724: "An attempt was made to reset an account's password",
            4728: "A member was added to a security-enabled global group",
            4732: "A member was added to a security-enabled local group",
            4738: "A user account was changed",
            4756: "A member was added to a security-enabled universal group",
            # System log
            7045: "A service was installed in the system",
            # PowerShell
            4103: "Module logging",
            4104: "Script block logging",
            # Sysmon
            1: "Process creation",
            3: "Network connection",
            7: "Image loaded",
            8: "CreateRemoteThread",
            10: "ProcessAccess",
            11: "FileCreate",
            12: "RegistryEvent (Object create and delete)",
            13: "RegistryEvent (Value Set)",
            15: "FileCreateStreamHash"
        }

        print(f"[EventLogCollector] Initialized for VM: {vm_name}")

    def start_collection(self):
        """Start event log collection"""
        self.is_collecting = True
        self.start_time = datetime.now()

        print(f"[EventLogCollector] Starting collection from VM: {self.vm_name}")
        print(f"[EventLogCollector] Collecting logs: {', '.join(self.log_names)}")

        # Initial snapshot
        self.capture_snapshot()

    def capture_snapshot(self):
        """Capture a snapshot of recent event logs"""
        if not self.is_collecting:
            return

        print(f"[EventLogCollector] Capturing event log snapshot...")

        try:
            # Connect to hypervisor to execute PowerShell on VM
            # Note: This requires PowerShell Direct or WinRM access to the VM
            collected_count = 0

            for log_name in self.log_names:
                events = self._collect_log(log_name)
                self.collected_logs.extend(events)
                collected_count += len(events)

            print(f"[EventLogCollector] Snapshot captured: {collected_count} events")

        except Exception as e:
            print(f"[EventLogCollector] Error capturing snapshot: {e}")

    def _collect_log(self, log_name: str, max_events: int = 1000) -> List[Dict]:
        """
        Collect events from a specific log

        Args:
            log_name: Name of the Windows Event Log
            max_events: Maximum number of recent events to collect

        Returns:
            List of event dictionaries
        """
        events = []

        try:
            # Calculate time window (collect events since start_time)
            if self.start_time:
                time_filter = self.start_time - timedelta(minutes=5)  # 5 min buffer before start
                time_filter_str = time_filter.strftime("%Y-%m-%dT%H:%M:%S")
            else:
                # Fallback: last hour
                time_filter_str = (datetime.now() - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%S")

            # If no WinRM session, return placeholder
            if not self.winrm_session or not self.cred_path:
                events.append({
                    "log_name": log_name,
                    "collection_time": datetime.now().isoformat(),
                    "note": f"Would collect events from {log_name} since {time_filter_str} (no WinRM session)",
                    "query": "N/A"
                })
                return events

            # Build PowerShell script to query event log via Invoke-Command
            # Simplified version without jobs to avoid $using: scope issues
            ps_script = f"""
            $cred = Import-Clixml "{self.cred_path}"

            # Check VM state first
            $vm = Get-VM -Name {self.vm_name} -ErrorAction SilentlyContinue
            if (-not $vm -or $vm.State -ne 'Running') {{
                Write-Output "[]"
                exit 0
            }}

            # Query event log directly (no job)
            try {{
                Invoke-Command -VMName {self.vm_name} -Credential $cred -ScriptBlock {{
                    param($log, $time, $max)
                    try {{
                        $StartTime = [datetime]::Parse($time)
                        $events = Get-WinEvent -LogName $log -MaxEvents $max -ErrorAction SilentlyContinue |
                            Where-Object {{$_.TimeCreated -ge $StartTime}} |
                            Select-Object -Property TimeCreated, Id, LevelDisplayName, Message, ProviderName

                        if ($events) {{
                            $events | ConvertTo-Json -Depth 3
                        }} else {{
                            Write-Output "[]"
                        }}
                    }} catch {{
                        Write-Output "[]"
                    }}
                }} -ArgumentList '{log_name}', '{time_filter_str}', {max_events} -ErrorAction Stop
            }} catch {{
                Write-Output "[]"
            }}
            """

            # Execute via WinRM
            result = self.winrm_session.run_ps(ps_script)

            if result.status_code == 0:
                output = result.std_out.decode('utf-8').strip()
                if output and output != "[]":
                    try:
                        # Parse JSON response
                        parsed_events = json.loads(output)

                        # Handle single event (not in array)
                        if isinstance(parsed_events, dict):
                            parsed_events = [parsed_events]

                        # Add log name to each event
                        for event in parsed_events:
                            event['log_name'] = log_name
                            events.append(event)

                        print(f"[EventLogCollector] Collected {len(events)} events from {log_name}")
                    except json.JSONDecodeError as e:
                        print(f"[EventLogCollector] JSON parse error for {log_name}: {e}")
                        events.append({
                            "log_name": log_name,
                            "error": f"JSON parse error: {str(e)}",
                            "raw_output": output[:500]
                        })
                else:
                    print(f"[EventLogCollector] No events found in {log_name}")
            else:
                error_msg = result.std_err.decode('utf-8') if result.std_err else "Unknown error"
                print(f"[EventLogCollector] Error collecting {log_name}: {error_msg}")
                events.append({
                    "log_name": log_name,
                    "error": error_msg
                })

        except Exception as e:
            print(f"[EventLogCollector] Exception collecting {log_name}: {e}")
            events.append({
                "log_name": log_name,
                "error": str(e)
            })

        return events

    def stop_collection(self):
        """Stop collection and export logs"""
        if not self.is_collecting:
            return

        print(f"[EventLogCollector] Stopping collection...")

        # Final snapshot
        self.capture_snapshot()

        # Export to JSON
        export_data = {
            "session_id": self.session_id,
            "vm_name": self.vm_name,
            "start_time": self.start_time.isoformat() if self.start_time else None,
            "end_time": datetime.now().isoformat(),
            "log_names": self.log_names,
            "total_events": len(self.collected_logs),
            "events": self.collected_logs,
            "important_event_ids": self.important_event_ids
        }

        with open(self.output_file, 'w', encoding='utf-8') as f:
            json.dump(export_data, f, indent=2, ensure_ascii=False)

        print(f"[EventLogCollector] Collection stopped. Collected {len(self.collected_logs)} events")
        print(f"[EventLogCollector] Logs saved to: {self.output_file}")

        self.is_collecting = False
