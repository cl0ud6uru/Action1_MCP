# Action1 library parameter: Service (String), default Spooler.
# Action1 supplies $Service; this script does not change service state.
$ErrorActionPreference = 'Stop'

try {
    if ($Service -notin @('Spooler', 'W32Time')) {
        throw 'Unsupported service name'
    }

    $item = Get-Service -Name $Service -ErrorAction Stop
    [pscustomobject]@{
        ComputerName = $env:COMPUTERNAME
        ServiceName = $item.Name
        DisplayName = $item.DisplayName
        Status = $item.Status.ToString()
    } | ConvertTo-Json -Compress
    exit 0
}
catch {
    Write-Output 'Service status collection failed; confirm the service exists on this endpoint.'
    exit 1
}
