#!/bin/bash
# Kali Linux auditd Configuration Script
# Configures auditd for process and file access monitoring
# Prerequisites: auditd already installed (apt-get install -y auditd)

echo "[Audit Setup] Configuring Kali auditd..."

# 1. Ensure auditd is running
echo "[Audit Setup] Starting auditd service..."
sudo systemctl enable auditd
sudo systemctl start auditd

# Wait for service to start
sleep 1

# Verify auditd is running
if ! pgrep auditd > /dev/null; then
    echo "[Audit Setup] ERROR: auditd failed to start"
    echo "Try manually: sudo systemctl status auditd"
    exit 1
fi

echo "[Audit Setup] ✓ auditd is running (PID: $(pgrep auditd))"

# 2. Clear existing rules
echo "[Audit Setup] Clearing existing audit rules..."
sudo auditctl -D

# 3. Add execve rule for process creation + command-line logging
echo "[Audit Setup] Adding execve rule (process creation with command-line)..."
# -a always,exit: append rule at exit list
# -F arch=b64: 64-bit architecture
# -S execve: syscall to monitor (process execution)
# -k process_exec: key for filtering logs
sudo auditctl -a always,exit -F arch=b64 -S execve -k process_exec
sudo auditctl -a always,exit -F arch=b32 -S execve -k process_exec

echo "[Audit Setup] ✓ execve rules added"

# 4. Add file access watches for /tmp
echo "[Audit Setup] Adding file watch for /tmp..."
# -w: watch path
# -p: permissions to monitor (r=read, w=write, a=attribute change)
# -k: key for filtering logs
sudo auditctl -w /tmp -p rwa -k file_access_tmp

echo "[Audit Setup] ✓ /tmp watch added"

# 5. Add file access watches for /home/kali
echo "[Audit Setup] Adding file watch for /home/kali..."
if [ -d /home/kali ]; then
    sudo auditctl -w /home/kali -p rwa -k file_access_home
    echo "[Audit Setup] ✓ /home/kali watch added"
else
    echo "[Audit Setup] Warning: /home/kali not found, skipping"
fi

# 6. Make rules persistent across reboots
echo "[Audit Setup] Making rules persistent..."
sudo mkdir -p /etc/audit/rules.d
sudo auditctl -l | sudo tee /etc/audit/rules.d/autoattacker.rules > /dev/null

echo "[Audit Setup] ✓ Rules saved to /etc/audit/rules.d/autoattacker.rules"

# 7. Verify configuration
echo ""
echo "========================================="
echo "Configuration Summary"
echo "========================================="
echo ""

# Show active rules
echo "Active Audit Rules:"
sudo auditctl -l

# Check audit log
if [ -f /var/log/audit/audit.log ]; then
    echo ""
    echo "✓ Audit log exists: /var/log/audit/audit.log"
    log_lines=$(sudo wc -l < /var/log/audit/audit.log 2>/dev/null || echo "0")
    echo "  Current log size: $log_lines lines"
else
    echo ""
    echo "✗ WARNING: Audit log not found at /var/log/audit/audit.log"
fi

echo ""
echo "========================================="
echo "✓ Configuration Complete!"
echo "========================================="
echo ""
echo "Telemetry enabled:"
echo "  ✓ execve syscall: Process creation with command-line"
echo "  ✓ /tmp: File access (read/write/attribute)"
echo "  ✓ /home/kali: File access (read/write/attribute)"
echo ""
echo "Logs available at: /var/log/audit/audit.log"
echo ""
echo "Test commands:"
echo "  sudo ausearch -k process_exec -ts recent | head -20"
echo "  sudo ausearch -k file_access_tmp -ts recent | head -20"
echo "  sudo ausearch -k file_access_home -ts recent | head -20"
echo ""
