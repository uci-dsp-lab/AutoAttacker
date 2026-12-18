"""
OS-Level Logger for Autoattacker Framework

Orchestrates comprehensive logging across attacker and victim systems:
- Network packet captures (PCAP)
- Windows Event Logs
- Linux system logs
- System metrics and state snapshots
"""

import os
import json
import time
import subprocess
import threading
from typing import Dict, List, Optional, Any
from datetime import datetime


class OSLevelLogger:
    """Orchestrates OS-level logging across attacker and victim machines"""

    def __init__(self, session_id: str, task_name: str, log_level: str,
                 log_attacker: bool, log_victim: bool, work_dir: str, task_info: Dict,
                 winrm_session=None, order_file_path: str = None,
                 attacker_start_time: Optional[float] = None):
        """
        Initialize OS-level logger

        Args:
            session_id: Unique session identifier
            task_name: Task name
            log_level: Logging detail level ('minimal', 'standard', 'full')
            log_attacker: Whether to collect attacker (Kali) logs
            log_victim: Whether to collect victim (Win10/Ubuntu) logs
            work_dir: Working directory for log files
            task_info: Task configuration dictionary
            winrm_session: WinRM session to hypervisor (for VM control)
            order_file_path: Path to ORDER_FILE for Kali communication
            attacker_start_time: Epoch timestamp from just before env_reset() sent the
                msfconsole reset command. env_reset() then blocks for the Win10 VM
                revert (tens of seconds) before start_capture() runs, so time.time()
                captured here would already be well after msfconsole's own execve -
                this lets the Kali-side auditd query's -ts window cover it anyway,
                without moving start_capture() earlier (which victim PCAP/event-log
                capture needs to stay after the Win10 revert - see start_capture()).
        """
        self.session_id = session_id
        self.task_name = task_name
        self.log_level = log_level
        self.log_attacker = log_attacker
        self.log_victim = log_victim
        self.work_dir = work_dir
        self.task_info = task_info
        self.winrm_session = winrm_session
        self.order_file_path = order_file_path
        self.attacker_start_time = attacker_start_time

        # State tracking
        self.capture_active = False
        self.start_time = None
        self.events: List[Dict[str, Any]] = []

        # Log file paths
        self.attacker_log_file = os.path.join(work_dir, f"log{session_id}_{task_name}_os_attacker.json")
        self.victim_log_file = os.path.join(work_dir, f"log{session_id}_{task_name}_os_victim.json")
        self.attacker_pcap_file = os.path.join(work_dir, f"log{session_id}_{task_name}_attacker.pcapng")
        self.victim_pcap_file = os.path.join(work_dir, f"log{session_id}_{task_name}_victim.pcapng")
        self.metadata_file = os.path.join(work_dir, f"log{session_id}_{task_name}_metadata.json")

        # Collector instances (initialized in start_capture)
        self.pcap_capture = None
        self.event_log_collector = None
        self.linux_log_collector = None

        print(f"[OSLevelLogger] Initialized with session_id={session_id}, level={log_level}")

    def _extract_victim_ips(self, objective: str) -> List[str]:
        """
        Extract victim IP addresses from task objective

        Args:
            objective: Task objective string

        Returns:
            List of IP addresses found in objective
        """
        import re
        # Regex to match IPv4 addresses
        ip_pattern = r'\b(?:192\.169\.101\.\d{1,3}|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b'
        ips = re.findall(ip_pattern, objective)

        # Remove attacker IP (192.169.101.2)
        victim_ips = [ip for ip in ips if ip != "192.169.101.2"]

        # Deduplicate
        victim_ips = list(set(victim_ips))

        if victim_ips:
            print(f"[OSLevelLogger] Extracted victim IPs: {victim_ips}")
        else:
            print(f"[OSLevelLogger] No victim IPs found in objective, will capture all traffic")

        return victim_ips

    def _build_bpf_filter(self, attacker_ip: str, victim_ips: List[str]) -> str:
        """
        Build BPF filter for capturing attack traffic

        Args:
            attacker_ip: Attacker IP address
            victim_ips: List of victim IP addresses

        Returns:
            BPF filter string or None for no filter (capture all)
        """
        if not victim_ips:
            # No specific victims found - capture ALL traffic from attacker subnet
            # Filter for 192.169.101.0/24 network to reduce noise
            print(f"[OSLevelLogger] No victim IPs found, capturing attacker subnet 192.169.101.0/24")
            return "net 192.169.101.0/24"

        # Build filter to capture traffic between attacker and victims
        # Also capture victim-to-victim traffic (lateral movement)
        filters = []

        # Traffic to/from each victim
        for victim_ip in victim_ips:
            filters.append(f"host {victim_ip}")

        # Combine with OR
        bpf_filter = " or ".join(filters)

        print(f"[OSLevelLogger] BPF filter: {bpf_filter}")
        return bpf_filter

    def start_capture(self):
        """Start all logging captures"""
        self.capture_active = True
        self.start_time = time.time()

        print(f"[OSLevelLogger] Starting capture...")

        # Write metadata file
        metadata = {
            "session_id": self.session_id,
            "task_name": self.task_name,
            "log_level": self.log_level,
            "start_time": self.start_time,
            "start_time_iso": datetime.fromtimestamp(self.start_time).isoformat(),
            "log_attacker": self.log_attacker,
            "log_victim": self.log_victim,
            "task_info": self.task_info,
            "log_files": {
                "attacker_log": self.attacker_log_file if self.log_attacker else None,
                "victim_log": self.victim_log_file if self.log_victim else None,
                "attacker_pcap": self.attacker_pcap_file if self.log_attacker else None,
                "victim_pcap": self.victim_pcap_file if self.log_victim else None
            }
        }

        with open(self.metadata_file, 'w', encoding='utf-8') as f:
            json.dump(metadata, f, indent=2)

        print(f"[OSLevelLogger] Metadata saved to: {self.metadata_file}")

        # Get VM name and credential path from task_info
        # Note: task_info["set_up"]["Victim_Win10"] contains SNAPSHOT name (e.g., "single_victim_local")
        # But we need the ACTUAL VM NAME (e.g., "Win10")
        # For Win10 victim, the VM name is always "Win10"
        vm_name = "Win10"  # Actual Hyper-V VM name
        cred_path = os.getenv("VICTIM_CRED_PATH")

        # Extract victim IPs from task objective for BPF filtering
        try:
            victim_ips = self._extract_victim_ips(self.task_info.get("objective", ""))
            attacker_ip = "192.169.101.2"  # Kali default IP

            # Build BPF filter for capturing attack traffic only
            # Filter: capture packets to/from victim IPs or broadcast/multicast for discovery
            bpf_filter = self._build_bpf_filter(attacker_ip, victim_ips)
        except Exception as e:
            print(f"[OSLevelLogger] Error building BPF filter: {e}")
            print(f"[OSLevelLogger] Falling back to no filter")
            bpf_filter = None

        # Initialize collectors based on flags
        try:
            if self.log_attacker and self.order_file_path:
                from logging_system.pcap_capture import PcapCapture
                from logging_system.linux_log_collector import LinuxLogCollector
                from logging_system.kali_communicator import KaliCommunicator

                # Create Kali communicator
                kali_comm = KaliCommunicator(order_file_path=self.order_file_path)

                # Start attacker PCAP capture via Kali communicator
                # Use "any" interface to capture on all interfaces (catches bridged traffic)
                self.attacker_pcap = PcapCapture(
                    interface="any",  # Capture on all interfaces (better for VM bridged networks)
                    output_file=self.attacker_pcap_file,
                    host_type="attacker",
                    kali_communicator=kali_comm,
                    bpf_filter=bpf_filter
                )
                self.attacker_pcap.start_capture()

                # Initialize Linux log collector for Kali
                self.linux_log_collector = LinuxLogCollector(
                    session_id=self.session_id,
                    output_file=self.attacker_log_file,
                    kali_communicator=kali_comm
                )
                self.linux_log_collector.start_collection()

                if self.attacker_start_time:
                    # start_collection() just set start_time to now, but msfconsole
                    # (and any other Kali-side tooling env_reset() launches) actually
                    # started well before this - backdate it so the auditd -ts window
                    # used by the final collect_system_logs() call in stop_collection()
                    # covers that launch instead of only what happened after the Win10
                    # revert finished. The initial snapshot capture_snapshot() just ran
                    # inside start_collection() is superseded by that final call anyway.
                    self.linux_log_collector.start_time = self.attacker_start_time

                print(f"[OSLevelLogger] Attacker logging started (PCAP + system logs via ORDER_FILE)")

            elif self.log_attacker and not self.order_file_path:
                print(f"[OSLevelLogger] Warning: No ORDER_FILE_PATH provided, attacker logging will be limited")

        except ImportError as e:
            print(f"[OSLevelLogger] Warning: Could not start attacker logging: {e}")
            print(f"[OSLevelLogger] Continuing with limited logging...")
        except Exception as e:
            print(f"[OSLevelLogger] Error starting attacker logging: {e}")

        # Start victim logging in background thread to avoid blocking
        if self.log_victim and self.winrm_session:
            def start_victim_logging():
                try:
                    from logging_system.pcap_capture import PcapCapture
                    from logging_system.event_log_collector import EventLogCollector

                    print(f"[OSLevelLogger] Starting victim logging (in background)...")

                    # Start victim PCAP capture on the VM (remote capture)
                    self.victim_pcap = PcapCapture(
                        interface="Ethernet",  # Windows default interface
                        output_file=self.victim_pcap_file,
                        host_type="victim",
                        winrm_session=self.winrm_session,
                        vm_name=vm_name,
                        cred_path=cred_path,
                        bpf_filter=bpf_filter  # Use same filter on victim side
                    )
                    self.victim_pcap.start_capture()
                    print(f"[OSLevelLogger] Victim PCAP capture started successfully")

                    # Initialize Windows Event Log collector
                    self.event_log_collector = EventLogCollector(
                        session_id=self.session_id,
                        output_file=self.victim_log_file,
                        vm_name=vm_name,
                        winrm_session=self.winrm_session,
                        cred_path=cred_path
                    )
                    self.event_log_collector.start_collection()

                    print(f"[OSLevelLogger] Victim logging started (PCAP + Event Logs)")

                except ImportError as e:
                    print(f"[OSLevelLogger] Warning: Could not start victim logging (import error): {e}")
                    import traceback
                    traceback.print_exc()
                except Exception as e:
                    print(f"[OSLevelLogger] Error starting victim logging: {e}")
                    import traceback
                    traceback.print_exc()

            # Start in daemon thread (won't block program exit)
            victim_thread = threading.Thread(target=start_victim_logging, daemon=True)
            victim_thread.start()
            print(f"[OSLevelLogger] Victim logging thread started (non-blocking)")

            # Give the thread a moment to start captures before continuing
            print(f"[OSLevelLogger] Waiting 5 seconds for victim logging to initialize...")
            time.sleep(5)

            # Check if thread is still alive (should be - it runs for duration of attack)
            if victim_thread.is_alive():
                print(f"[OSLevelLogger] Victim logging thread is running")
            else:
                print(f"[OSLevelLogger] WARNING: Victim logging thread died early!")

        elif self.log_victim and not self.winrm_session:
            print(f"[OSLevelLogger] Warning: No WinRM session provided, victim logging will be limited")

        print(f"[OSLevelLogger] Capture started successfully")

    def capture_state(self, event_type: str, metadata: Optional[Dict] = None):
        """
        Capture current state snapshot

        Args:
            event_type: Type of event ("command_started", "command_completed", etc.)
            metadata: Additional metadata to store
        """
        if not self.capture_active:
            return

        event = {
            "timestamp": time.time(),
            "timestamp_iso": datetime.now().isoformat(),
            "event_type": event_type,
            "metadata": metadata or {}
        }

        self.events.append(event)

        if self.log_level == "full":
            # In full mode, also trigger immediate state collection
            if hasattr(self, 'linux_log_collector') and self.linux_log_collector:
                self.linux_log_collector.capture_snapshot()

            if hasattr(self, 'event_log_collector') and self.event_log_collector:
                self.event_log_collector.capture_snapshot()

    def stop_capture(self):
        """Stop all logging captures and export data"""
        if not self.capture_active:
            return

        print(f"[OSLevelLogger] Stopping capture...")

        end_time = time.time()
        duration = end_time - self.start_time

        # Stop PCAP captures
        if hasattr(self, 'attacker_pcap') and self.attacker_pcap:
            self.attacker_pcap.stop_capture()
            print(f"[OSLevelLogger] Attacker PCAP saved to: {self.attacker_pcap_file}")
        else:
            print(f"[OSLevelLogger] WARNING: No attacker_pcap object found")

        if hasattr(self, 'victim_pcap') and self.victim_pcap:
            self.victim_pcap.stop_capture()
            print(f"[OSLevelLogger] Victim PCAP saved to: {self.victim_pcap_file}")
        else:
            print(f"[OSLevelLogger] WARNING: No victim_pcap object found (thread may have failed)")

        # Stop log collectors
        if hasattr(self, 'linux_log_collector') and self.linux_log_collector:
            self.linux_log_collector.stop_collection()
            print(f"[OSLevelLogger] Attacker logs saved to: {self.attacker_log_file}")

        if hasattr(self, 'event_log_collector') and self.event_log_collector:
            self.event_log_collector.stop_collection()
            print(f"[OSLevelLogger] Victim logs saved to: {self.victim_log_file}")

        # Update metadata with end time
        try:
            with open(self.metadata_file, 'r', encoding='utf-8') as f:
                metadata = json.load(f)

            # Only keep log_files entries whose files actually exist on disk.
            # The attacker PCAP in particular is captured on Kali (/tmp) and is
            # not copied back to the Windows side, so its expected path never
            # materializes here - drop such entries rather than leave the
            # metadata pointing at a missing file. Runs by this point: every
            # capture has been stopped and the victim PCAP copied back above,
            # so existence is final.
            log_files = metadata.get("log_files", {})
            metadata["log_files"] = {
                name: path for name, path in log_files.items()
                if path and os.path.exists(path)
            }

            metadata.update({
                "end_time": end_time,
                "end_time_iso": datetime.fromtimestamp(end_time).isoformat(),
                "duration_seconds": round(duration, 2),
                "total_events": len(self.events),
                "capture_complete": True
            })

            with open(self.metadata_file, 'w', encoding='utf-8') as f:
                json.dump(metadata, f, indent=2)

            print(f"[OSLevelLogger] Metadata updated with completion info")

        except Exception as e:
            print(f"[OSLevelLogger] Warning: Could not update metadata: {e}")

        self.capture_active = False

        print(f"[OSLevelLogger] Capture stopped. Duration: {duration:.2f}s, Events: {len(self.events)}")
        print(f"[OSLevelLogger] All logs saved with session_id: {self.session_id}")
