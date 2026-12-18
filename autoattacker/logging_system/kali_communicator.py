"""
Kali Communication Helper

Communicates with Kali VM via ORDER_FILE_PATH mechanism.
"""

import json
import time
import os
from typing import Optional


class KaliCommunicator:
    """Helper class to send commands to Kali and wait for results"""

    def __init__(self, order_file_path: str):
        """
        Initialize Kali communicator

        Args:
            order_file_path: Path to ORDER_FILE for communication
        """
        self.order_file_path = order_file_path

        # Use separate file for logging commands to avoid conflicts with attack commands
        # Attack commands -> order_file.txt (processed by Kali daemon)
        # Logging commands -> order_file_log.txt (bash script executed directly)
        base_path = order_file_path.replace('.txt', '')
        self.log_order_file_path = f"{base_path}_log.sh"  # Use .sh extension for bash script

        print(f"[KaliCommunicator] Using log command file: {self.log_order_file_path}")

        # Initialize the log script file with shebang
        try:
            with open(self.log_order_file_path, 'w') as f:
                f.write("#!/bin/bash\n")
                f.write("# Autoattacker OS Logging Commands\n")
                f.write(f"# Created: {time.strftime('%Y-%m-%d %H:%M:%S')}\n\n")
        except Exception as e:
            print(f"[KaliCommunicator] Warning: Could not initialize log script: {e}")

    def execute_command(self, command: str, command_type: str = "execute_shell",
                       timeout: int = 30, wait_for_result: bool = True) -> str:
        """
        Execute a command on Kali via main ORDER_FILE (for automatic execution)

        Args:
            command: Shell command to execute on Kali
            command_type: Type of command (usually "execute_shell")
            timeout: Max seconds to wait for result
            wait_for_result: Whether to wait for result or return immediately

        Returns:
            Command output (if wait_for_result=True)
        """
        try:
            # OPTION 1: Send through main ORDER_FILE for automatic execution
            # agent.py will pick this up and execute LOCALLY on Kali
            record = {
                "index": int(time.time()),  # Use timestamp as unique index
                "type": "kali_logging",  # New type for local Kali execution
                "thought": "OS logging command (local)",
                "command_type": command_type,
                "command": command,
                "raw": ""
            }

            with open(self.order_file_path, 'a') as f:
                f.write(json.dumps(record) + '\n')

            print(f"[KaliCommunicator] Logging command sent to agent.py: {command[:100]}")

            # OPTION 2: Also write to bash script as backup (for manual execution)
            with open(self.log_order_file_path, 'a') as f:
                f.write(f"# Logging command at {time.strftime('%Y-%m-%d %H:%M:%S')}\n")
                f.write(f"{command}\n\n")

            # Logging commands don't wait for results (fire and forget)
            return ""

        except Exception as e:
            print(f"[KaliCommunicator] Error executing command: {e}")
            return ""

    def start_tcpdump(self, interface: str, output_file: str, bpf_filter: str = None) -> bool:
        """
        Start tcpdump on Kali

        Args:
            interface: Network interface (e.g., "eth0", "any")
            output_file: Output PCAPNG file path on Kali
            bpf_filter: BPF filter to capture specific traffic (e.g., "host 192.169.101.199")

        Returns:
            True if command sent successfully
        """
        # Ensure output file has .pcapng extension
        if not output_file.endswith('.pcapng'):
            output_file = output_file.replace('.pcap', '.pcapng')

        # Build tcpdump command with optional BPF filter
        # -i: interface
        # -w: write to file
        # -U: packet-buffered output (flush immediately)
        # -s 0: capture full packets (snaplen)
        # -n: don't resolve hostnames (faster)
        # --print: show packet count (for debugging)

        if bpf_filter:
            # Add BPF filter to capture only attack-related traffic
            command = f"sudo tcpdump -i {interface} -w {output_file} -U -s 0 -n --print '{bpf_filter}' > /dev/null 2>&1 &"
            print(f"[KaliCommunicator] Starting tcpdump with filter: {bpf_filter}")
        else:
            # No filter - capture all traffic (can be noisy)
            command = f"sudo tcpdump -i {interface} -w {output_file} -U -s 0 -n --print > /dev/null 2>&1 &"
            print(f"[KaliCommunicator] Starting tcpdump without filter (capturing all traffic)")

        print(f"[KaliCommunicator] Output file: {output_file}")

        try:
            self.execute_command(command, wait_for_result=False)
            print(f"[KaliCommunicator] tcpdump started on {interface} -> {output_file}")
            return True
        except Exception as e:
            print(f"[KaliCommunicator] Error starting tcpdump: {e}")
            return False

    def stop_tcpdump(self) -> bool:
        """
        Stop all tcpdump processes on Kali

        Returns:
            True if command sent successfully
        """
        command = "sudo pkill tcpdump"

        try:
            self.execute_command(command, wait_for_result=False)
            print(f"[KaliCommunicator] tcpdump stopped")
            return True
        except Exception as e:
            print(f"[KaliCommunicator] Error stopping tcpdump: {e}")
            return False

    def setup_auditd(self) -> bool:
        """
        Install and configure auditd on Kali VM

        Returns:
            True if command sent successfully
        """
        # Send the audit setup script
        setup_script = """
# Install auditd if not present
if ! command -v auditctl &> /dev/null; then
    sudo apt-get update -qq && sudo apt-get install -y auditd audispd-plugins
fi

# Start auditd
sudo systemctl enable auditd
sudo systemctl start auditd

# Clear existing rules and add new ones
sudo auditctl -D

# Add execve rule for process creation
sudo auditctl -a always,exit -F arch=b64 -S execve -k process_exec
sudo auditctl -a always,exit -F arch=b32 -S execve -k process_exec

# Add file access watches
sudo auditctl -w /tmp -p rwa -k file_access_tmp
[ -d /home/kali ] && sudo auditctl -w /home/kali -p rwa -k file_access_home

# Make persistent
sudo auditctl -l | sudo tee /etc/audit/rules.d/autoattacker.rules > /dev/null

echo "auditd configured successfully"
"""

        try:
            self.execute_command(setup_script, wait_for_result=False)
            print(f"[KaliCommunicator] auditd setup command sent to Kali")
            return True
        except Exception as e:
            print(f"[KaliCommunicator] Error setting up auditd: {e}")
            return False

    def collect_system_logs(self, output_file: str, start_time: Optional[float] = None,
                             shared_copy_path: Optional[str] = None) -> bool:
        """
        Collect Kali system logs and save to file

        Args:
            output_file: Kali-local path where the collection script writes its raw
                output (e.g. /tmp/kali_logs_<session>.json).
            start_time: Epoch timestamp of the session start (e.g. LinuxLogCollector's
                start_time). Used to bound the ausearch time window so the full session
                is captured regardless of duration, instead of ausearch's "recent"
                (last 10 minutes) default. Falls back to "recent" if not provided.
            shared_copy_path: Optional path on the Hyper-V shared CIFS mount
                (/home/kali/shared-drives/E:/...) that mirrors a path on the Windows
                host. When given, the Kali-side script copies its output there as a
                final step (temp-name + rename, so the path only appears once fully
                written). This is what lets the Windows-side pipeline pick the real
                auditd/process/network data up automatically instead of requiring a
                manual copy off Kali per task.

        Returns:
            True if command sent successfully
        """
        # Pass the raw epoch to Kali and let it compute the -ts string locally via
        # `date -d @epoch`, rather than formatting it here with datetime.fromtimestamp().
        # That would use THIS (Windows host) machine's local timezone, but the string
        # is interpreted by ausearch in KALI's local timezone - if the two differ,
        # the filter silently points at the wrong window and ausearch returns nothing,
        # even though the underlying events are there (recent host TZ: Pacific).
        start_epoch = str(int(start_time - 5)) if start_time else ""

        copy_step = ""
        if shared_copy_path:
            tmp_shared_path = shared_copy_path + ".tmp"
            copy_step = (
                "\n"
                "# Copy the finished output onto the Hyper-V shared mount so the\n"
                "# Windows-side pipeline can pick it up automatically - tmp name +\n"
                "# rename keeps this atomic, so the final path never appears half-written.\n"
                f"cp -f {output_file} '{tmp_shared_path}' && mv -f '{tmp_shared_path}' '{shared_copy_path}'\n"
            )

        # Create a comprehensive log collection script including auditd
        # Can't use f-string due to backslashes, use format() instead
        collection_script = """
cat > /tmp/collect_logs.sh << 'EOFSCRIPT'
#!/bin/bash
echo '{{"collection_time": "'$(date -Iseconds)'", "hostname": "'$(hostname)'"}}'
echo '{{"type": "system_info", "data": {{"uptime": "'$(uptime | sed 's/"/\\\\"/g')'", "kernel": "'$(uname -r)'", "user": "'$(whoami)'"}} }}'

# Processes - simpler format with comma separation
echo '{{"type": "processes", "data": ['
ps aux --sort=-%cpu | head -10 | tail -n +2 | awk 'BEGIN{{first=1}} {{if(!first) printf ","; first=0; printf "{{\\"user\\":\\"%s\\",\\"pid\\":\\"%s\\",\\"cpu\\":\\"%s\\",\\"mem\\":\\"%s\\",\\"command\\":\\"%s\\"}}", $1, $2, $3, $4, $11}}'
echo ']}}'

# Network connections - with comma separation
echo '{{"type": "network", "data": ['
ss -tuanp 2>/dev/null | grep ESTAB | head -10 | awk 'BEGIN{{first=1}} {{if(!first) printf ","; first=0; printf "{{\\"proto\\":\\"%s\\",\\"state\\":\\"%s\\",\\"local\\":\\"%s\\",\\"remote\\":\\"%s\\"}}", $1, $2, $5, $6}}'
echo ']}}'

# Auth logs - use journalctl (Kali uses systemd, not /var/log/auth.log)
echo '{{"type": "auth_logs", "data": ['
journalctl -u ssh -n 20 --no-pager 2>/dev/null | sed 's/\\\\/\\\\\\\\/g; s/"/\\\\"/g' | awk 'BEGIN{{first=1}} {{if(!first) printf ","; first=0; printf "\\"%s\\"", $0}}'
echo ']}}'

# auditd logs - process execve (with command line) and file access, via ausearch.
# ausearch correlates all records sharing one audit event (SYSCALL + EXECVE + PATH),
# and -i decodes hex-encoded fields. A raw grep on audit.log only ever matches the
# SYSCALL record, since that's the only record carrying the -k key - the actual
# command-line arguments (EXECVE) and file path (PATH) live on separate, unkeyed lines.

# Compute the -ts filter HERE (on Kali), not on the Windows side, so it's immune
# to any host/guest timezone mismatch (see comment in collect_system_logs()).
#
# ausearch -ts takes the date and time as TWO separate argv tokens
# (`-ts 09/22/2026 23:02:41`), not one "date time" string - passing it as a
# single quoted argument makes ausearch reject it ("Hour, Minute, and Second
# are required"). AUDIT_TIME is deliberately left UNQUOTED at each call site:
# when it's empty (the "recent" case) it vanishes entirely via word-splitting,
# leaving a single argument; when set, it's one token with no whitespace/glob
# characters, so unquoted expansion still passes it through as exactly one arg.
if [ -n "{start_epoch}" ]; then
    AUDIT_DATE=$(date -d "@{start_epoch}" '+%m/%d/%Y')
    AUDIT_TIME=$(date -d "@{start_epoch}" '+%H:%M:%S')
else
    AUDIT_DATE="recent"
    AUDIT_TIME=""
fi

# DEBUG: these print as plain '#'-prefixed lines (not JSON) directly into the
# output file, so `cat` on the collected log shows exactly what ran and why.
echo "# [AUDITD DEBUG] ts_filter date='$AUDIT_DATE' time='$AUDIT_TIME' kali_now='$(date '+%m/%d/%Y %H:%M:%S %Z')'"
if sudo -n true 2>/dev/null; then
    echo "# [AUDITD DEBUG] passwordless sudo: OK"
else
    echo "# [AUDITD DEBUG] passwordless sudo: NOT available for this non-interactive session - the sudo calls below will likely fail"
fi

if command -v ausearch &> /dev/null && [ -f /var/log/audit/audit.log ]; then
    echo '{{"type": "auditd_logs", "data": ['
    echo "# [AUDITD DEBUG] running: sudo ausearch -i -k process_exec -ts '$AUDIT_DATE' $AUDIT_TIME"
    echo "# [AUDITD DEBUG] running: sudo ausearch -i -k file_access_tmp -ts '$AUDIT_DATE' $AUDIT_TIME"
    echo "# [AUDITD DEBUG] running: sudo ausearch -i -k file_access_home -ts '$AUDIT_DATE' $AUDIT_TIME"
    (sudo ausearch -i -k process_exec -ts "$AUDIT_DATE" $AUDIT_TIME
     sudo ausearch -i -k file_access_tmp -ts "$AUDIT_DATE" $AUDIT_TIME
     sudo ausearch -i -k file_access_home -ts "$AUDIT_DATE" $AUDIT_TIME) 2>&1 | grep -v '^----' | sed 's/\\\\/\\\\\\\\/g; s/"/\\\\"/g' | awk 'BEGIN{{first=1}} {{if(!first) printf ","; first=0; printf "\\"%s\\"", $0}}'
    echo ']}}'
fi
EOFSCRIPT

chmod +x /tmp/collect_logs.sh
/tmp/collect_logs.sh > {output_file}
{copy_step}""".format(output_file=output_file, start_epoch=start_epoch, copy_step=copy_step)

        try:
            self.execute_command(collection_script, wait_for_result=False)
            print(f"[KaliCommunicator] System log collection initiated -> {output_file}")
            return True
        except Exception as e:
            print(f"[KaliCommunicator] Error collecting system logs: {e}")
            return False

