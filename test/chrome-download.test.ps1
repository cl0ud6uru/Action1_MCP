# Local regression checks with mocked BITS cmdlets. Never executes the script's main body.
# Run: pwsh -NoProfile -File test/chrome-download.test.ps1
param([string]$ScriptPath = (Join-Path $PSScriptRoot '../examples/patch/update-chrome-validated.ps1'))
$ErrorActionPreference = 'Stop'
$path = $ScriptPath
$tokens = $null
$parseErrors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count) { throw 'Chrome script has PowerShell parse errors.' }
$function = $ast.Find({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Get-ChromeWithBits' }, $true)
if (!$function) { throw 'BITS helper missing.' }
Invoke-Expression $function.Extent.Text
$uri = 'https://example.invalid/not-downloaded.msi'
$script:expectedId = [Guid]::NewGuid()

function Import-Module { param($Name, $ErrorAction) if ($Name -ne 'BitsTransfer') { throw 'Unexpected module' } }
function Start-BitsTransfer {
    [CmdletBinding()] param($Source, $Destination, [switch]$Asynchronous)
    # Model the real BITS API: its result exposes JobId, not Id.
    [pscustomobject]@{ JobId = $script:expectedId; JobState = 'Connecting' }
}
function Get-BitsTransfer {
    [CmdletBinding()] param([Parameter(Mandatory)][Alias('Id')][Guid]$JobId)
    if ($JobId -ne $script:expectedId) { throw 'Wrong BITS job was polled or removed.' }
    $script:lookups++
    if ($script:completed) { return }
    $state = if ($script:mode -eq 'success' -and $script:lookups -gt 1) { 'Transferred' }
             elseif ($script:mode -eq 'error') { 'Error' }
             elseif ($script:mode -eq 'complete_error') { 'Transferred' }
             else { 'Transferring' }
    [pscustomobject]@{ JobId = $JobId; JobState = $state }
}
function Complete-BitsTransfer {
    [CmdletBinding()] param($BitsJob)
    if ($BitsJob.JobId -ne $script:expectedId) { throw 'Wrong BITS completion target.' }
    if ($script:mode -eq 'complete_error') { throw 'Simulated completion failure.' }
    $script:completed = $true
}
function Remove-BitsTransfer {
    [CmdletBinding()] param([Parameter(ValueFromPipeline)]$BitsJob)
    process {
        if ($BitsJob.JobId -ne $script:expectedId) { throw 'Wrong BITS removal target.' }
        $script:removed++
    }
}
function Start-Sleep { [CmdletBinding()] param([int]$Seconds) $script:sleeps++ }

foreach ($mode in @('success', 'error', 'timeout', 'complete_error')) {
    $script:mode = $mode
    $script:lookups = 0
    $script:completed = $false
    $script:removed = 0
    $script:sleeps = 0
    $failed = $false
    try {
        $seconds = if ($mode -eq 'timeout') { 0 } else { 120 }
        Get-ChromeWithBits -destination 'mock.msi' -timeoutSeconds $seconds
    } catch { $failed = $true }
    if ($mode -eq 'success') {
        if ($failed -or !$script:completed -or $script:removed -ne 0 -or $script:sleeps -ne 1) { throw 'Successful BITS transfer regression.' }
    } else {
        if (!$failed -or $script:completed -or $script:removed -ne 1) { throw "BITS cleanup regression: $mode" }
    }
}
Write-Output 'PASS: PowerShell parsing; BITS polling with JobId; successful completion; error, timeout and completion-failure cleanup.'
