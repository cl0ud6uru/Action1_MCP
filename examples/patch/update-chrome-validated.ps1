# Candidate library-script revision. Requires Action1 administrator review and a two-endpoint pilot.
# Parameterless; machine-wide Chrome only. Does not install prerequisites or reboot.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$work = Join-Path $env:ProgramData ('Action1Chrome-' + [Guid]::NewGuid().ToString('N'))
$msi = Join-Path $work 'chrome.msi'
$uri = 'https://dl.google.com/chrome/install/GoogleChromeStandaloneEnterprise64.msi'
$exitCode = 1
$keepWork = $false
$script:chromeStage = 'setup'

function Assert-ChromeMsi([string]$path) {
    $script:chromeStage = 'msi_format'
    if (!(Test-Path -LiteralPath $path) -or (Get-Item -LiteralPath $path).Length -lt 1MB) {
        throw 'Download is missing or too small.'
    }
    $stream = [IO.File]::OpenRead($path)
    try {
        $header = New-Object byte[] 8
        if ($stream.Read($header, 0, 8) -ne 8 -or [BitConverter]::ToString($header) -ne 'D0-CF-11-E0-A1-B1-1A-E1') {
            throw 'Download is not an MSI compound file.'
        }
    } finally { $stream.Dispose() }
    $script:chromeStage = 'google_signature'
    $signature = Get-AuthenticodeSignature -LiteralPath $path
    if ($signature.Status -ne 'Valid' -or !$signature.SignerCertificate -or
        $signature.SignerCertificate.Subject -notmatch '(^|,\s*)O="?Google (LLC|Inc\.?)"?(,|$)') {
        throw 'MSI must have a valid trusted Google signature.'
    }
    $script:chromeStage = 'msi_product'
    $installer = New-Object -ComObject WindowsInstaller.Installer
    $database = $null
    $view = $null
    $record = $null
    try {
        $database = $installer.OpenDatabase($path, 0)
        $view = $database.OpenView("SELECT ``Value`` FROM ``Property`` WHERE ``Property`` = 'ProductName'")
        $view.Execute()
        $record = $view.Fetch()
        if (!$record -or $record.StringData(1) -ne 'Google Chrome') { throw 'Unexpected MSI product.' }
    } finally {
        if ($view) { $view.Close() }
        foreach ($item in @($record, $view, $database, $installer)) {
            if ($item) { [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($item) }
        }
    }
}

function Get-ChromeWithBits([string]$destination, [int]$timeoutSeconds = 120) {
    $script:chromeStage = 'bits_download'
    Import-Module BitsTransfer -ErrorAction Stop
    $job = Start-BitsTransfer -Source $uri -Destination $destination -Asynchronous -ErrorAction Stop
    $jobId = $job.JobId
    try {
        $until = [DateTime]::UtcNow.AddSeconds($timeoutSeconds)
        do {
            $job = Get-BitsTransfer -JobId $jobId -ErrorAction Stop
            if ($job.JobState -eq 'Transferred') { Complete-BitsTransfer -BitsJob $job; return }
            if ($job.JobState -in @('Error', 'Cancelled', 'Acknowledged')) { throw 'BITS download failed.' }
            Start-Sleep -Seconds 2
        } while ([DateTime]::UtcNow -lt $until)
        throw 'BITS download timed out.'
    } finally {
        Get-BitsTransfer -JobId $jobId -ErrorAction SilentlyContinue | Remove-BitsTransfer -ErrorAction SilentlyContinue
    }
}

try {
    if (![Environment]::Is64BitOperatingSystem) { throw 'This reviewed package requires Windows x64.' }
    $pending = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
        (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
    if ($pending) { Write-Output 'Pending reboot detected; Chrome update was not attempted.'; exit 3010 }
    [void](New-Item -ItemType Directory -Path $work)
    # Limit access before downloading an executable package.
    $acl = New-Object Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in @('S-1-5-18', 'S-1-5-32-544')) {
        $identity = [Security.Principal.SecurityIdentifier]::new($sid)
        $rule = [Security.AccessControl.FileSystemAccessRule]::new($identity, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
        $acl.AddAccessRule($rule)
    }
    Set-Acl -LiteralPath $work -AclObject $acl
    $validated = $false
    for ($attempt = 1; $attempt -le 3 -and !$validated; $attempt++) {
        foreach ($method in @('WebRequest', 'BITS')) {
            try {
                Remove-Item -LiteralPath $msi -Force -ErrorAction SilentlyContinue
                if ($method -eq 'WebRequest') {
                    $script:chromeStage = 'webrequest_download'
                    Invoke-WebRequest -Uri $uri -OutFile $msi -UseBasicParsing -TimeoutSec 120
                } else { Get-ChromeWithBits $msi }
                Assert-ChromeMsi $msi
                $validated = $true
                break
            } catch {
                # Do not print exception objects, URLs with query strings, or proxy credentials.
                Write-Output "Chrome download/validation failed: attempt $attempt, method $method, stage $script:chromeStage, exception $($_.Exception.GetType().Name), HResult $($_.Exception.HResult)."
            }
        }
        if (!$validated -and $attempt -lt 3) { Start-Sleep -Seconds (5 * $attempt) }
    }
    if (!$validated) { throw 'Download could not be validated; Chrome remains open.' }
    # Application closure is deliberately after download, format, product and signature validation.
    $script:chromeStage = 'close_chrome'
    Get-Process -Name chrome -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction Stop
    $script:chromeStage = 'msi_install'
    $process = Start-Process -FilePath "$env:SystemRoot\System32\msiexec.exe" -ArgumentList @('/i', "`"$msi`"", '/qn', '/norestart', 'ALLUSERS=1', 'REBOOT=ReallySuppress') -PassThru
    if (!$process.WaitForExit(1200000)) {
        # Do not terminate Windows Installer or imply it is safe to retry.
        $keepWork = $true
        Write-Output 'Unknown execution: installer exceeded monitoring window and may still be running.'
        exit 1460
    }
    $exitCode = $process.ExitCode
    Write-Output "MSI exit code: $exitCode"
    if ($exitCode -in @(0, 3010)) {
        $paths = @("$env:ProgramFiles\Google\Chrome\Application\chrome.exe", "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe")
        foreach ($path in $paths) {
            if (Test-Path -LiteralPath $path) { Write-Output ('Installed Chrome version: ' + (Get-Item -LiteralPath $path).VersionInfo.ProductVersion) }
        }
        $perUser = @(Get-ChildItem "$env:SystemDrive\Users\*\AppData\Local\Google\Chrome\Application\chrome.exe" -ErrorAction SilentlyContinue)
        if ($perUser.Count -gt 0) { Write-Output 'Per-user Chrome installations found; these were not updated.' }
        if ($exitCode -eq 3010) { Write-Output 'Reboot required; no reboot was requested by this script.' }
    }
} catch {
    Write-Output "Chrome update failed at stage $script:chromeStage; exception $($_.Exception.GetType().Name), HResult $($_.Exception.HResult)."
} finally {
    if (!$keepWork) { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }
}
exit $exitCode
