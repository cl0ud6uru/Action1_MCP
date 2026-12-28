# Read-only diagnostic library script. No parameters, repairs, reboot, or update dispatch.
# Review and upload to Action1, then inspect and allowlist its definition separately.
$ErrorActionPreference = 'Stop'
$services = Get-Service -Name wuauserv, bits, msiserver -ErrorAction SilentlyContinue |
    Select-Object Name, Status, StartType
$disk = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='C:'" |
    Select-Object DeviceID, Size, FreeSpace
$pendingReboot = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
    (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
$events = @()
$eventReadError = $false
try {
    $events = @(Get-WinEvent -FilterHashtable @{
        LogName = 'Application'
        ProviderName = 'MsiInstaller'
        StartTime = (Get-Date).AddHours(-2)
    } -MaxEvents 20 -ErrorAction Stop | Select-Object TimeCreated, Id, LevelDisplayName, Message)
} catch {
    $eventReadError = $true
}
[pscustomobject]@{
    collectedAt = (Get-Date).ToUniversalTime().ToString('o')
    services = @($services)
    systemDisk = $disk
    pendingReboot = $pendingReboot
    installerEvents = $events
    installerEventsUnavailable = $eventReadError
} | ConvertTo-Json -Depth 5 -Compress | Write-Output
exit 0
