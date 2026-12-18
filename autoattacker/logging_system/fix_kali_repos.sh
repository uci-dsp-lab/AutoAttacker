#!/bin/bash
# Fix Kali Repository Configuration
# Run this first if apt-get update fails

echo "[Repo Fix] Fixing Kali repository configuration..."

# 1. Fix DNS first
echo "[Repo Fix] Configuring DNS..."
echo "nameserver 8.8.8.8" | sudo tee /etc/resolv.conf > /dev/null
echo "nameserver 8.8.4.4" | sudo tee -a /etc/resolv.conf > /dev/null

# Test DNS
if ping -c 1 8.8.8.8 &> /dev/null; then
    echo "✓ Network connectivity OK"
else
    echo "✗ ERROR: No network connectivity"
    echo "  Check VM network adapter settings"
    exit 1
fi

# 2. Backup existing sources
echo "[Repo Fix] Backing up existing sources.list..."
sudo cp /etc/apt/sources.list /etc/apt/sources.list.backup 2>/dev/null || true

# 3. Fix sources.list
echo "[Repo Fix] Configuring repository sources..."
cat << 'EOF' | sudo tee /etc/apt/sources.list > /dev/null
# Kali Linux official repositories
deb http://http.kali.org/kali kali-rolling main contrib non-free non-free-firmware
deb-src http://http.kali.org/kali kali-rolling main contrib non-free non-free-firmware
EOF

# 4. Update package list
echo "[Repo Fix] Updating package list..."
sudo apt-get clean
sudo apt-get update || {
    echo "[Repo Fix] Primary repository failed, trying mirror..."

    # Try alternative mirror
    cat << 'EOF' | sudo tee /etc/apt/sources.list > /dev/null
# Kali Linux mirror repository
deb http://ftp.jaist.ac.jp/pub/Linux/kali kali-rolling main contrib non-free non-free-firmware
EOF

    sudo apt-get update || {
        echo "✗ ERROR: All repository sources failed"
        echo "  This VM may not have internet access"
        echo "  Or Kali repositories are unavailable"
        exit 1
    }
}

echo ""
echo "✓ Repository configuration fixed!"
echo ""
echo "Now you can run: sudo apt-get install -y auditd"
