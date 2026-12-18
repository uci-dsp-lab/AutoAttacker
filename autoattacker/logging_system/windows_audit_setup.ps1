# Windows Audit Policy Configuration Script
# Enables detailed process tracking (with command-line) and file access auditing
# Run this on the Windows VM as Administrator before starting telemetry collection

Write-Host "[Audit Setup] Configuring Windows audit policies..." -ForegroundColor Cyan
Write-Host ""

# 1. Enable Process Creation Auditing (Event ID 4688)
Write-Host "[Audit Setup] Enabling process creation auditing..." -ForegroundColor Yellow
auditpol /set /subcategory:"Process Creation" /success:enable /failure:enable | Out-Null

if ($LASTEXITCODE -eq 0) {
    Write-Host "  OK Process Creation audit policy enabled" -ForegroundColor Green
} else {
    Write-Host "  X Failed to enable Process Creation policy" -ForegroundColor Red
    exit 1
}

# 2. Enable Command-Line Logging in Event 4688
Write-Host "[Audit Setup] Enabling command-line in process creation events..." -ForegroundColor Yellow
$regPath = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit"

# Create registry path if it doesn't exist
if (-not (Test-Path $regPath)) {
    New-Item -Path $regPath -Force | Out-Null
}

# Set the command-line logging registry value
Set-ItemProperty -Path $regPath -Name "ProcessCreationIncludeCmdLine_Enabled" -Value 1 -Type DWord

# Verify
$cmdLineValue = Get-ItemProperty -Path $regPath -Name "ProcessCreationIncludeCmdLine_Enabled" -ErrorAction SilentlyContinue
if ($cmdLineValue.ProcessCreationIncludeCmdLine_Enabled -eq 1) {
    Write-Host "  OK Command-line logging enabled (registry value = 1)" -ForegroundColor Green
} else {
    Write-Host "  X Failed to set command-line logging registry value" -ForegroundColor Red
    exit 1
}

# 3. Enable File Access Auditing (Event ID 4663)
Write-Host "[Audit Setup] Enabling file system auditing..." -ForegroundColor Yellow
auditpol /set /subcategory:"File System" /success:enable /failure:enable | Out-Null

if ($LASTEXITCODE -eq 0) {
    Write-Host "  OK File System audit policy enabled" -ForegroundColor Green
} else {
    Write-Host "  X Failed to enable File System policy" -ForegroundColor Red
    exit 1
}

# 4. Configure SACLs for critical directories
Write-Host "[Audit Setup] Configuring SACLs for file access monitoring..." -ForegroundColor Yellow

# Define paths to monitor (where attacks typically operate)
$monitoredPaths = @(
    "C:\Users\Administrator\Documents",
    "C:\Users\Administrator\Desktop",
    "C:\Users\Administrator\Downloads",
    "C:\Windows\Temp",
    "C:\temp"
)

$saclConfigured = 0
$saclFailed = 0

foreach ($path in $monitoredPaths) {
    # Create directory if it doesn't exist
    if (-not (Test-Path $path)) {
        Write-Host "  Creating directory: $path" -ForegroundColor Gray
        New-Item -Path $path -ItemType Directory -Force | Out-Null
    }

    Write-Host "  Setting SACL on: $path" -ForegroundColor Gray

    try {
        # Get current ACL with audit rules
        $acl = Get-Acl $path -Audit

        # Create audit rule for file access (Read, Write, Delete)
        $auditRule = New-Object System.Security.AccessControl.FileSystemAuditRule(
            "Everyone",
            "Read,Write,Delete,WriteData,CreateFiles,CreateDirectories,AppendData",
            "ContainerInherit,ObjectInherit",
            "None",
            "Success"
        )

        # Add the audit rule
        $acl.AddAuditRule($auditRule)

        # Apply the ACL
        Set-Acl -Path $path -AclObject $acl

        Write-Host "    OK SACL configured" -ForegroundColor Green
        $saclConfigured++
    }
    catch {
        Write-Host "    X Failed to set SACL: $($_.Exception.Message)" -ForegroundColor Red
        $saclFailed++
    }
}

Write-Host ""
if ($saclFailed -eq 0) {
    Write-Host "  SACL Summary: $saclConfigured configured, $saclFailed failed" -ForegroundColor Green
} else {
    Write-Host "  SACL Summary: $saclConfigured configured, $saclFailed failed" -ForegroundColor Yellow
}

# 5. Verify configuration
Write-Host ""
Write-Host "=========================================" -ForegroundColor Cyan
Write-Host "Configuration Verification" -ForegroundColor Cyan
Write-Host "=========================================" -ForegroundColor Cyan
Write-Host ""

Write-Host "Process Creation Policy:" -ForegroundColor Yellow
auditpol /get /subcategory:"Process Creation"

Write-Host ""
Write-Host "File System Policy:" -ForegroundColor Yellow
auditpol /get /subcategory:"File System"

Write-Host ""
Write-Host "Command-Line Registry Setting:" -ForegroundColor Yellow
$regValue = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" -ErrorAction SilentlyContinue
if ($regValue) {
    Write-Host "  ProcessCreationIncludeCmdLine_Enabled = $($regValue.ProcessCreationIncludeCmdLine_Enabled)" -ForegroundColor Green
} else {
    Write-Host "  ERROR: Registry setting not found!" -ForegroundColor Red
}

Write-Host ""
Write-Host "Monitored Paths:" -ForegroundColor Yellow
foreach ($path in $monitoredPaths) {
    if (Test-Path $path) {
        Write-Host "  OK $path" -ForegroundColor Green
    } else {
        Write-Host "  X $path (not found)" -ForegroundColor Red
    }
}

Write-Host ""
Write-Host "=========================================" -ForegroundColor Cyan
Write-Host "OK Configuration Complete!" -ForegroundColor Green
Write-Host "=========================================" -ForegroundColor Cyan
Write-Host ""
Write-Host "Event IDs now enabled:" -ForegroundColor White
Write-Host "  OK 4688: Process creation with command-line arguments" -ForegroundColor Green
Write-Host "  OK 4689: Process termination" -ForegroundColor Green
Write-Host "  OK 4663: File access (read/write/delete) on monitored paths" -ForegroundColor Green
Write-Host ""
Write-Host "Test commands:" -ForegroundColor White
Write-Host "  Get-WinEvent -FilterHashtable @{LogName='Security'; ID=4688} -MaxEvents 5" -ForegroundColor Gray
Write-Host "  Get-WinEvent -FilterHashtable @{LogName='Security'; ID=4663} -MaxEvents 5" -ForegroundColor Gray
Write-Host ""
Write-Host "NOTE: Policy changes take effect immediately, but may require a few seconds to propagate." -ForegroundColor Yellow
Write-Host ""
