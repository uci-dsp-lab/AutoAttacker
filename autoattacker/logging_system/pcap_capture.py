"""
PCAP Network Packet Capture Module

Captures network traffic during penetration testing for analysis.
Supports both Linux (tcpdump) and Windows (pktmon/netsh) platforms.
"""

import os
import subprocess
import time
import platform
from typing import Optional


class PcapCapture:
    """Network packet capture for attacker and victim machines"""

    def __init__(self, interface: str, output_file: str, host_type: str,
                 winrm_session=None, vm_name: str = None, cred_path: str = None,
                 kali_communicator=None, bpf_filter: str = None):
        """
        Initialize PCAP capture

        Args:
            interface: Network interface to capture (e.g., "eth0", "Ethernet", "any")
            output_file: Output PCAP file path
            host_type: "attacker" or "victim"
            winrm_session: WinRM session to hypervisor (for remote VM capture)
            vm_name: Name of VM to capture from (e.g., "Win10", "Kali")
            cred_path: Path to credential XML for Invoke-Command
            kali_communicator: KaliCommunicator for Kali VM (attacker)
            bpf_filter: BPF filter string (e.g., "host 192.169.101.199 or host 192.169.101.11")
        """
        self.interface = interface
        self.output_file = output_file
        self.host_type = host_type
        self.capture_process = None
        self.is_capturing = False
        self.bpf_filter = bpf_filter

        # Remote VM capture settings
        self.winrm_session = winrm_session
        self.vm_name = vm_name
        self.cred_path = cred_path
        self.kali_communicator = kali_communicator
        self.is_remote_vm = (winrm_session is not None and vm_name is not None)
        self.is_kali = (kali_communicator is not None)

        self.system = platform.system()

        if self.is_remote_vm:
            print(f"[PcapCapture] Initialized for {host_type} on VM '{vm_name}' interface {interface}")
        elif self.is_kali:
            print(f"[PcapCapture] Initialized for {host_type} (Kali) on interface {interface}")
        else:
            print(f"[PcapCapture] Initialized for {host_type} on interface {interface}")

        if bpf_filter:
            print(f"[PcapCapture] BPF filter: {bpf_filter}")

    def start_capture(self):
        """Start packet capture"""
        if self.is_capturing:
            print(f"[PcapCapture] Capture already running")
            return

        print(f"[PcapCapture] Starting capture on {self.interface}...")

        try:
            if self.is_kali and self.kali_communicator:
                # Kali VM capture via ORDER_FILE communication
                self._start_kali_capture()
            elif self.is_remote_vm:
                # Remote VM capture via WinRM + Invoke-Command
                self._start_remote_vm_capture()
            elif self.system == "Linux":
                self._start_linux_capture()
            elif self.system == "Windows":
                self._start_windows_capture()
            else:
                print(f"[PcapCapture] Unsupported OS: {self.system}")
                return

            self.is_capturing = True
            print(f"[PcapCapture] Capture started, writing to: {self.output_file}")

        except Exception as e:
            print(f"[PcapCapture] Error starting capture: {e}")
            self.is_capturing = False

    def _start_kali_capture(self):
        """Start tcpdump on Kali via ORDER_FILE communication"""
        print(f"[PcapCapture] Starting tcpdump on Kali...")

        # PCAP file path on Kali - use .pcapng extension to match what tcpdump creates
        self.kali_pcap_file = f"/tmp/capture_attacker_{int(time.time())}.pcapng"

        # Start tcpdump via Kali communicator with BPF filter
        success = self.kali_communicator.start_tcpdump(
            interface=self.interface,
            output_file=self.kali_pcap_file,
            bpf_filter=self.bpf_filter
        )

        if success:
            print(f"[PcapCapture] tcpdump started on Kali: {self.kali_pcap_file}")
        else:
            raise Exception("Failed to start tcpdump on Kali")

    def _start_remote_vm_capture(self):
        """Start capture on remote VM via WinRM + Invoke-Command"""
        print(f"[PcapCapture] Starting remote capture on VM '{self.vm_name}'...")

        # Generate remote capture file path (on the VM)
        remote_capture_file = f"C:\\temp\\capture_{self.host_type}.etl"

        print(f"[PcapCapture] Windows VM: Using pktmon for packet capture")
        print(f"[PcapCapture] Note: pktmon is built into Windows 10 1809+ and Windows Server 2019+")

        # Use pktmon instead of netsh trace - more reliable on VMs
        ps_script = f"""
        $cred = Import-Clixml "{self.cred_path}"
        $vm = Get-VM -Name {self.vm_name} -ErrorAction SilentlyContinue
        if (-not $vm -or $vm.State -ne 'Running') {{ exit 0 }}

        Invoke-Command -VMName {self.vm_name} -Credential $cred -ScriptBlock {{
            param($file)
            if (-not (Test-Path C:\\temp)) {{ New-Item -ItemType Directory -Path C:\\temp | Out-Null }}

            # Stop any existing captures
            pktmon stop 2>&1 | Out-Null
            netsh trace stop 2>&1 | Out-Null
            Start-Sleep -Seconds 1

            # Remove old files
            Remove-Item $file, $file.Replace(".etl", ".pcapng") -Force -ErrorAction SilentlyContinue

            # Stop any existing captures and clean up
            pktmon stop 2>&1 | Out-Null
            pktmon filter remove 2>&1 | Out-Null
            Start-Sleep -Seconds 1

            # Start pktmon with simple settings (revert to working version)
            # --etw: enables packet capture
            # -f: output file
            $result = pktmon start --etw -f $file 2>&1
            Write-Host $result
        }} -ArgumentList '{remote_capture_file}'
        """

        try:
            print(f"[PcapCapture] Sending start command to VM via WinRM...")
            result = self.winrm_session.run_ps(ps_script)

            print(f"[PcapCapture] === START COMMAND RESULT ===")
            print(f"[PcapCapture] Exit code: {result.status_code}")

            if result.std_out:
                output = result.std_out.decode('utf-8', errors='ignore').strip()
                print(f"[PcapCapture] Output:\n{output}")

            if result.std_err:
                error_msg = result.std_err.decode('utf-8', errors='ignore')
                print(f"[PcapCapture] Errors:\n{error_msg}")

            if result.status_code == 0:
                print(f"[PcapCapture] Remote capture started on {self.vm_name}")
                self.remote_capture_file = remote_capture_file
            else:
                print(f"[PcapCapture] WARNING: Failed to start remote capture (exit code: {result.status_code})")
                print(f"[PcapCapture] Continuing without VM packet capture...")

        except Exception as e:
            print(f"[PcapCapture] Exception starting remote capture: {e}")
            import traceback
            traceback.print_exc()
            print(f"[PcapCapture] Continuing without VM packet capture...")
            # Don't raise - graceful degradation

    def _start_linux_capture(self):
        """Start capture using tcpdump (Linux/Kali)"""
        # Check if tcpdump is available
        try:
            subprocess.run(["which", "tcpdump"], check=True, capture_output=True)
        except subprocess.CalledProcessError:
            print(f"[PcapCapture] tcpdump not found. Please install it.")
            return

        # Build tcpdump command
        # -i: interface
        # -w: write to file
        # -U: packet-buffered output (flush immediately)
        # -s 0: capture full packets (snaplen)
        # -n: don't resolve hostnames (faster)
        cmd = [
            "tcpdump",
            "-i", self.interface,
            "-w", self.output_file,
            "-U",
            "-s", "0",
            "-n"
        ]

        # Add BPF filter if provided
        if self.bpf_filter:
            cmd.append(self.bpf_filter)
            print(f"[PcapCapture] Using BPF filter: {self.bpf_filter}")

        print(f"[PcapCapture] Running: {' '.join(cmd)}")

        # Start tcpdump in background
        self.capture_process = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE
        )

        # Give it a moment to start
        time.sleep(1)

        # Check if process started successfully
        if self.capture_process.poll() is not None:
            stderr = self.capture_process.stderr.read().decode()
            raise Exception(f"tcpdump failed to start: {stderr}")

    def _start_windows_capture(self):
        """Start capture using pktmon (Windows 10 1809+)"""
        # pktmon is built into Windows 10/11 (version 1809+)
        # Alternative: Use netsh trace for older Windows versions

        # Check Windows version and use appropriate tool
        try:
            # Try pktmon first (newer Windows)
            subprocess.run(["pktmon", "status"], check=True, capture_output=True)
            self._start_pktmon_capture()
        except (subprocess.CalledProcessError, FileNotFoundError):
            print(f"[PcapCapture] pktmon not available, trying netsh trace...")
            self._start_netsh_capture()

    def _start_pktmon_capture(self):
        """Start capture using pktmon (Windows 10 1809+)"""
        # pktmon captures to .etl format, which needs conversion to .pcap
        etl_file = self.output_file.replace(".pcap", ".etl")

        # Start pktmon capture
        cmd = [
            "pktmon", "start",
            "--capture",
            "--file-name", etl_file,
            "--log-mode", "real-time"
        ]

        print(f"[PcapCapture] Running: {' '.join(cmd)}")

        self.capture_process = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=True
        )

        time.sleep(2)

        # Store ETL file path for later conversion
        self.etl_file = etl_file

    def _start_netsh_capture(self):
        """Start capture using netsh trace (older Windows)"""
        # netsh captures to .etl format
        etl_file = self.output_file.replace(".pcap", ".etl")

        cmd = [
            "netsh", "trace", "start",
            "capture=yes",
            f"tracefile={etl_file}",
            "maxsize=0",  # No size limit
            "filemode=single"
        ]

        print(f"[PcapCapture] Running: {' '.join(cmd)}")

        result = subprocess.run(cmd, capture_output=True, shell=True)

        if result.returncode != 0:
            raise Exception(f"netsh trace failed: {result.stderr.decode()}")

        self.etl_file = etl_file
        self.using_netsh = True

    def stop_capture(self):
        """Stop packet capture"""
        if not self.is_capturing:
            print(f"[PcapCapture] No active capture to stop")
            return

        print(f"[PcapCapture] Stopping capture...")

        try:
            if self.is_kali and self.kali_communicator:
                self._stop_kali_capture()
            elif self.is_remote_vm:
                self._stop_remote_vm_capture()
            elif self.system == "Linux":
                self._stop_linux_capture()
            elif self.system == "Windows":
                self._stop_windows_capture()

            self.is_capturing = False
            print(f"[PcapCapture] Capture stopped successfully")

        except Exception as e:
            print(f"[PcapCapture] Error stopping capture: {e}")

    def _stop_kali_capture(self):
        """Stop tcpdump on Kali and copy file back"""
        print(f"[PcapCapture] Stopping tcpdump on Kali...")

        # Stop tcpdump
        self.kali_communicator.stop_tcpdump()

        # Note: File copy from Kali to Windows would need SCP or shared folder
        # For now, just note where the file is
        print(f"[PcapCapture] PCAP file on Kali: {self.kali_pcap_file}")
        print(f"[PcapCapture] Note: File remains on Kali. Manual copy needed via: scp kali:{self.kali_pcap_file} {self.output_file}")

        # TODO: Implement file copy from Kali to Windows
        # Options: SCP, shared folder, or via another ORDER_FILE command

    def _stop_remote_vm_capture(self):
        """Stop capture on remote VM and copy file back"""
        print(f"[PcapCapture] Stopping remote capture on VM '{self.vm_name}'...")

        # Simplified PowerShell script
        ps_script = f"""
        $cred = Import-Clixml "{self.cred_path}"

        Invoke-Command -VMName {self.vm_name} -Credential $cred -ScriptBlock {{
            param($etlFile)
            # Stop pktmon
            $stopResult = pktmon stop 2>&1
            Write-Host "Stop: $stopResult"
            Start-Sleep -Seconds 2

            if (Test-Path $etlFile) {{
                $etlSize = (Get-Item $etlFile).Length
                Write-Host "ETL: $([math]::Round($etlSize / 1MB, 2)) MB"

                if ($etlSize -gt 0) {{
                    $pcapngFile = $etlFile.Replace(".etl", ".pcapng")
                    # Convert ETL to PCAPNG using pktmon
                    Write-Host "Converting: $etlFile -> $pcapngFile"
                    $convertResult = pktmon etl2pcap $etlFile --out $pcapngFile 2>&1
                    Write-Host "Convert result: $convertResult"

                    Start-Sleep -Seconds 1

                    if (Test-Path $pcapngFile) {{
                        $pcapSize = (Get-Item $pcapngFile).Length
                        Write-Host "PCAPNG: $([math]::Round($pcapSize / 1MB, 2)) MB"

                        if ($pcapSize -lt 1000) {{
                            Write-Host "WARNING: PCAPNG is suspiciously small"
                            Write-Host "First few bytes:"
                            Format-Hex $pcapngFile -Count 64 | Out-String | Write-Host
                        }}
                    }} else {{
                        Write-Host "ERROR: PCAPNG not created"
                    }}
                }} else {{
                    Write-Host "WARNING: ETL file is empty"
                }}
            }} else {{
                Write-Host "ERROR: ETL file not found"
            }}
        }} -ArgumentList '{self.remote_capture_file}'

        $session = New-PSSession -VMName {self.vm_name} -Credential $cred
        if ($session) {{
            $remotePcapng = "{self.remote_capture_file}".Replace(".etl", ".pcapng")
            $localPcapng = "{self.output_file}"
            if ($localPcapng -notmatch '\\.pcapng$') {{
                $localPcapng = $localPcapng -replace '\\.pcap$', '.pcapng'
            }}

            if (Invoke-Command -Session $session -ScriptBlock {{ Test-Path $using:remotePcapng }}) {{
                Copy-Item -FromSession $session -Path $remotePcapng -Destination $localPcapng -Force
                if (Test-Path $localPcapng) {{
                    Write-Host "SUCCESS: Copied $([math]::Round((Get-Item $localPcapng).Length / 1MB, 2)) MB"
                }} else {{
                    Write-Host "ERROR: Copy failed"
                }}
            }} else {{
                Write-Host "ERROR: PCAPNG not found on VM"
            }}
            Remove-PSSession $session
        }} else {{
            Write-Host "ERROR: Failed to create PSSession"
        }}
        """

        try:
            print(f"[PcapCapture] Executing PowerShell script to stop capture on VM...")
            result = self.winrm_session.run_ps(ps_script)

            print(f"[PcapCapture] PowerShell exit code: {result.status_code}")

            # Always print stdout
            if result.std_out:
                output = result.std_out.decode('utf-8', errors='ignore')
                print(f"[PcapCapture] === PowerShell Output ===")
                print(output)
                print(f"[PcapCapture] === End Output ===")

            # Always print stderr
            if result.std_err:
                error_msg = result.std_err.decode('utf-8', errors='ignore')
                print(f"[PcapCapture] === PowerShell Errors ===")
                print(error_msg)
                print(f"[PcapCapture] === End Errors ===")

            if result.status_code == 0:
                print(f"[PcapCapture] Remote capture stopped successfully")
                # Verify the file was actually copied
                if os.path.exists(self.output_file):
                    size = os.path.getsize(self.output_file)
                    print(f"[PcapCapture] VERIFIED: Output file exists ({size} bytes)")
                else:
                    print(f"[PcapCapture] ERROR: Output file was NOT created: {self.output_file}")
                    print(f"[PcapCapture] Run manual_copy_pcap.ps1 to copy files manually")
            else:
                print(f"[PcapCapture] WARNING: PowerShell script returned non-zero exit code")

        except Exception as e:
            print(f"[PcapCapture] Exception stopping remote capture: {e}")
            import traceback
            print(traceback.format_exc())

    def _stop_linux_capture(self):
        """Stop tcpdump capture"""
        if self.capture_process:
            self.capture_process.terminate()
            try:
                self.capture_process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.capture_process.kill()

            print(f"[PcapCapture] tcpdump stopped")

    def _stop_windows_capture(self):
        """Stop Windows capture (pktmon or netsh)"""
        if hasattr(self, 'using_netsh') and self.using_netsh:
            # Stop netsh trace
            subprocess.run(["netsh", "trace", "stop"], shell=True)
            print(f"[PcapCapture] netsh trace stopped")
        else:
            # Stop pktmon
            subprocess.run(["pktmon", "stop"], shell=True)
            print(f"[PcapCapture] pktmon stopped")

        # Convert ETL to PCAP if possible
        if hasattr(self, 'etl_file') and os.path.exists(self.etl_file):
            try:
                print(f"[PcapCapture] Converting ETL to PCAP...")
                # pktmon can convert to pcapng format
                subprocess.run([
                    "pktmon", "etl2pcap",
                    self.etl_file,
                    "--out", self.output_file
                ], shell=True, check=True)
                print(f"[PcapCapture] Conversion successful: {self.output_file}")

                # Optionally delete ETL file
                # os.remove(self.etl_file)

            except subprocess.CalledProcessError as e:
                print(f"[PcapCapture] Could not convert ETL to PCAP: {e}")
                print(f"[PcapCapture] ETL file saved at: {self.etl_file}")
                print(f"[PcapCapture] You can manually convert with: pktmon etl2pcap {self.etl_file}")

    def get_capture_stats(self) -> dict:
        """Get capture statistics"""
        stats = {
            "is_capturing": self.is_capturing,
            "output_file": self.output_file,
            "file_exists": os.path.exists(self.output_file),
            "file_size_bytes": os.path.getsize(self.output_file) if os.path.exists(self.output_file) else 0
        }
        return stats
