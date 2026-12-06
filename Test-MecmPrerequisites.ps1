#Requires -Version 5.1
<#
.SYNOPSIS
Checks MP, DP and SUP prerequisites locally or through PowerShell remoting.
.DESCRIPTION
Read-only unless -Remediate is specified. Writes an offline HTML5 dashboard
and JSON findings. Never reboots. See README.md for coverage and limitations.
.EXAMPLE
.\Test-MecmPrerequisites.ps1 -MP -DP
.EXAMPLE
.\Test-MecmPrerequisites.ps1 -ComputerName CM01,CM02 -SUP -Remediate -WsusDatabase WID
.EXAMPLE
.\Test-MecmPrerequisites.ps1 -SUP -Remediate -ConfigureWsus -WsusDatabase SQL -SqlInstance SQL01 -WsusContentPath D:\WSUS
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [switch]$MP,
    [switch]$DP,
    [switch]$SUP,
    [ValidateNotNullOrEmpty()][string[]]$ComputerName = @($env:COMPUTERNAME),
    [pscredential]$Credential,
    [switch]$Remediate,
    [switch]$ConfigureWsus,
    [ValidateSet('WID', 'SQL')][string]$WsusDatabase,
    [string]$SqlInstance,
    [string]$WsusContentPath,
    [string]$FeatureSource,
    [ValidateSet('2403', '2409', '2503', '2509', '2603', '2609')]
    [string]$ConfigMgrVersion = '2609',
    [ValidateNotNullOrEmpty()][string]$IisSiteName = 'Default Web Site',
    [ValidateNotNullOrEmpty()][string]$ReportPath = (Join-Path $PWD 'Mecm-Prerequisites.html')
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not ($MP -or $DP -or $SUP)) { throw 'Specify at least one role: -MP, -DP or -SUP.' }
if ($ConfigureWsus -and (-not $SUP -or -not $Remediate)) {
    throw '-ConfigureWsus requires -SUP and -Remediate.'
}
if (($WsusDatabase -or $SqlInstance -or $WsusContentPath) -and -not $SUP) {
    throw 'WSUS options require -SUP.'
}
if ($SqlInstance -and $WsusDatabase -ne 'SQL') { throw '-SqlInstance requires -WsusDatabase SQL.' }
if ($ConfigureWsus -and (-not $WsusDatabase -or -not $WsusContentPath)) {
    throw '-ConfigureWsus requires an explicit -WsusDatabase and -WsusContentPath.'
}
if ($ConfigureWsus -and $WsusDatabase -eq 'SQL' -and -not $SqlInstance) {
    throw 'SQL WSUS post-installation requires -SqlInstance.'
}
$htmlPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ReportPath)
if ([IO.Path]::GetExtension($htmlPath) -notin @('.html', '.htm')) { throw '-ReportPath must end in .html or .htm.' }
$jsonPath = [IO.Path]::ChangeExtension($htmlPath, '.json')
$modulePath = Join-Path $PSScriptRoot 'MecmPrerequisites.psm1'
Import-Module $modulePath -Force
$moduleText = Get-Content -LiteralPath $modulePath -Raw
$roles = @()
if ($MP) { $roles += 'MP' }
if ($DP) { $roles += 'DP' }
if ($SUP) { $roles += 'SUP' }
$results = [System.Collections.Generic.List[object]]::new()
$remoteWorker = {
    param($Source, $Options)
    $module = New-Module -ScriptBlock ([scriptblock]::Create($Source))
    & $module { param($Parameters) Invoke-MecmLocalCheck @Parameters } $Options
}
foreach ($computer in ($ComputerName | Select-Object -Unique)) {
    $apply = $false
    $action = 'Not requested'
    if ($Remediate) {
        $apply = $PSCmdlet.ShouldProcess($computer, 'Install missing role prerequisites and start required services; optionally configure WSUS')
        $action = if ($apply) { 'Authorized' } elseif ($WhatIfPreference) { 'WhatIf' } else { 'Declined' }
    }
    $options = @{
        Roles = $roles; Remediate = $apply; ActionMode = $action
        ConfigureWsus = [bool]$ConfigureWsus; WsusDatabase = $WsusDatabase
        SqlInstance = $SqlInstance; WsusContentPath = $WsusContentPath
        FeatureSource = $FeatureSource; ConfigMgrVersion = $ConfigMgrVersion
        IisSiteName = $IisSiteName
    }
    try {
        $local = $computer -in @('.', 'localhost', $env:COMPUTERNAME)
        if ($local -and -not $Credential) {
            $findings = @(Invoke-MecmLocalCheck @options)
        }
        else {
            $invoke = @{
                ComputerName = $computer; ScriptBlock = $remoteWorker
                ArgumentList = @($moduleText, $options); ErrorAction = 'Stop'
            }
            if ($Credential) { $invoke.Credential = $Credential }
            $findings = @(Invoke-Command @invoke)
        }
        foreach ($finding in $findings) { $results.Add($finding) }
    }
    catch {
        Write-Warning "Unable to check ${computer}: $($_.Exception.Message)"
        $results.Add((New-MecmFinding -Computer $computer -Roles ($roles -join ', ') -Id 'Execution' `
            -Category 'Execution' -Status 'Error' -Observed $_.Exception.Message `
            -Required 'Windows Server, elevated permissions and (for remote targets) WinRM connectivity' `
            -Remediation 'Resolve connection, authentication or execution failure and rerun.'))
    }
}
# Reports are intentional outputs even when -WhatIf suppresses server changes.
$parent = Split-Path -Parent $htmlPath
if (-not (Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Path $parent -Force -WhatIf:$false | Out-Null }
$utf8 = [Text.UTF8Encoding]::new($false)
[IO.File]::WriteAllText($jsonPath, (ConvertTo-Json -InputObject @($results.ToArray()) -Depth 6), $utf8)
[IO.File]::WriteAllText($htmlPath, (New-MecmHtmlReport -Findings $results.ToArray() -ConfigMgrVersion $ConfigMgrVersion), $utf8)
Write-Host "HTML dashboard: $htmlPath"
Write-Host "JSON findings:  $jsonPath"
$results.ToArray()
