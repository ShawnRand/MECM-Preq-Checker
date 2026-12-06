#Requires -Version 5.1
Set-StrictMode -Version Latest

function New-MecmFinding {
    param(
        [string]$Computer, [string]$Roles, [string]$Id, [string]$Category,
        [ValidateSet('Pass', 'Fail', 'Warning', 'Error')][string]$Status,
        [string]$Observed, [string]$Required, [string]$Remediation,
        [string]$Action = 'Not requested', [string]$Before = '',
        [bool]$RestartRequired = $false
    )
    [pscustomobject][ordered]@{
        Computer = $Computer; Roles = $Roles; Id = $Id; Category = $Category
        Status = $Status; Before = $Before; Observed = $Observed; Required = $Required
        Remediation = $Remediation; Action = $Action; RestartRequired = $RestartRequired
        CheckedAt = [DateTime]::UtcNow.ToString('o')
    }
}

function Get-MecmFeaturePlan {
    param([string[]]$Roles, [string]$WsusDatabase)
    $map = [ordered]@{}
    foreach ($role in $Roles) {
        $names = @('Web-Server')
        if ($role -in @('MP', 'DP')) {
            $names += @('Web-ISAPI-Ext', 'Web-Windows-Auth', 'Web-Metabase', 'Web-WMI')
        }
        if ($role -eq 'MP') { $names += @('BITS', 'BITS-IIS-Ext') }
        if ($role -eq 'DP') { $names += 'RDC' }
        if ($role -eq 'SUP') {
            $names += @(
                'Web-Default-Doc', 'Web-Dir-Browsing', 'Web-Http-Errors',
                'Web-Static-Content', 'Web-Http-Logging', 'Web-Stat-Compression',
                'Web-Filtering', 'Web-Mgmt-Console'
            )
            $names += @('NET-Framework-Core', 'UpdateServices-Services', 'UpdateServices-RSAT', 'UpdateServices-UI')
            # Install the WSUS leaf features, not the parent that can select WID implicitly.
            if ($WsusDatabase -eq 'WID') { $names += 'UpdateServices-WidDB' }
            if ($WsusDatabase -eq 'SQL') { $names += 'UpdateServices-DB' }
        }
        foreach ($name in $names) {
            if (-not $map.Contains($name)) { $map[$name] = @() }
            $map[$name] += $role
        }
    }
    foreach ($name in $map.Keys) {
        [pscustomobject]@{ Name = $name; Roles = ($map[$name] -join ', ') }
    }
}

function Get-MecmRebootState {
    $reasons = [System.Collections.Generic.List[string]]::new()
    foreach ($key in @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
    )) {
        if (Test-Path -LiteralPath $key -ErrorAction Stop) { $reasons.Add($key) }
    }
    $session = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -ErrorAction Stop
    if ($session.PSObject.Properties['PendingFileRenameOperations'] -and $session.PendingFileRenameOperations) {
        $reasons.Add('PendingFileRenameOperations')
    }
    $active = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName\ActiveComputerName' -ErrorAction Stop
    $configured = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName' -ErrorAction Stop
    if ($active.ComputerName -ne $configured.ComputerName) { $reasons.Add('Pending computer rename') }
    $reasons.ToArray()
}

function Test-MecmAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    ([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Invoke-MecmLocalCheck {
    [CmdletBinding()]
    param(
        [string[]]$Roles, [bool]$Remediate = $false, [string]$ActionMode = 'Not requested',
        [bool]$ConfigureWsus = $false, [string]$WsusDatabase, [string]$SqlInstance,
        [string]$WsusContentPath, [string]$FeatureSource,
        [string]$ConfigMgrVersion = '2609', [string]$IisSiteName = 'Default Web Site'
    )
    $ErrorActionPreference = 'Stop'
    $computer = $env:COMPUTERNAME
    $roleText = $Roles -join ', '
    $findings = [System.Collections.Generic.List[object]]::new()
    function Add-Finding {
        param($Id, $Category, $Status, $Observed, $Required, $Remediation,
            $Action = $ActionMode, $Before = '', $RestartRequired = $false, $ForRoles = $roleText)
        $findings.Add((New-MecmFinding -Computer $computer -Roles $ForRoles -Id $Id -Category $Category `
            -Status $Status -Observed $Observed -Required $Required -Remediation $Remediation `
            -Action $Action -Before $Before -RestartRequired $RestartRequired))
    }
    $os = Get-CimInstance Win32_OperatingSystem
    $system = Get-CimInstance Win32_ComputerSystem
    $version = [version]$os.Version
    $installation = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').InstallationType
    $supported = $os.ProductType -ne 1 -and [Environment]::Is64BitOperatingSystem -and
        $version.Build -in @(14393, 17763, 20348, 26100) -and
        ($os.Caption -match 'Standard|Datacenter') -and
        ($installation -ne 'Server Core' -or (@($Roles | Where-Object { $_ -ne 'DP' }).Count -eq 0))
    Add-Finding 'OS' 'Platform' $(if ($supported) { 'Pass' } else { 'Fail' }) `
        "$($os.Caption); $installation; $($os.Version)" `
        '64-bit Windows Server 2016/2019/2022/2025 Standard or Datacenter; Server Core for DP only' `
        'Use a supported OS/edition and verify compatibility with the target ConfigMgr release.'
    $admin = Test-MecmAdministrator
    Add-Finding 'Elevation' 'Platform' $(if ($admin) { 'Pass' } else { 'Fail' }) `
        "Elevated administrator: $admin" 'Elevated local administrator' 'Run in an elevated session with target administrator rights.'
    Add-Finding 'Domain' 'Platform' $(if ($system.PartOfDomain) { 'Pass' } else { 'Warning' }) `
        "Domain joined: $($system.PartOfDomain); domain: $($system.Domain)" `
        'Domain membership, trust and site-system account configuration appropriate for the deployment' `
        'Review site-system account and trust requirements; workgroup DPs have additional constraints.'
    if (-not $supported -or -not $admin) {
        Add-Finding 'ScanBlocked' 'Execution' 'Error' 'Remaining checks skipped; no changes attempted.' `
            'Supported server and elevated session' 'Resolve platform/elevation findings and rerun.'
        return $findings.ToArray()
    }
    $restart = $false
    $rebootKnown = $true
    try {
        $pending = @(Get-MecmRebootState)
        $restart = $pending.Count -gt 0
        Add-Finding 'RebootInitial' 'Platform' $(if ($restart) { 'Warning' } else { 'Pass' }) `
            $(if ($restart) { $pending -join '; ' } else { 'No OS reboot indicators found' }) `
            'No pending reboot before prerequisite installation' 'Restart during an approved maintenance window, then rerun.' `
            -RestartRequired $restart
    }
    catch {
        $rebootKnown = $false
        Add-Finding 'RebootInitial' 'Platform' 'Error' $_.Exception.Message 'Readable reboot state' 'Resolve registry access and rerun.'
    }
    $canChange = $Remediate -and -not $restart -and $rebootKnown
    $effectiveAction = if ($Remediate -and -not $canChange) { 'Blocked: reboot state' } else { $ActionMode }
    Import-Module ServerManager -ErrorAction Stop
    $inventory = @{}
    foreach ($feature in Get-WindowsFeature -ErrorAction Stop) { $inventory[$feature.Name] = $feature }
    $backendSafe = $true
    if ('SUP' -in $Roles) {
        $wid = $inventory.ContainsKey('UpdateServices-WidDB') -and $inventory['UpdateServices-WidDB'].Installed
        $sql = $inventory.ContainsKey('UpdateServices-DB') -and $inventory['UpdateServices-DB'].Installed
        if (-not $WsusDatabase) {
            if ($wid -and -not $sql) { $WsusDatabase = 'WID' }
            elseif ($sql -and -not $wid) { $WsusDatabase = 'SQL' }
        }
        $backendSafe = [bool]$WsusDatabase -and -not ($wid -and $sql) -and
            -not ($WsusDatabase -eq 'SQL' -and $wid) -and -not ($WsusDatabase -eq 'WID' -and $sql)
        Add-Finding 'WsusBackend' 'WSUS' $(if ($backendSafe) { 'Pass' } else { 'Warning' }) `
            "Selected: $WsusDatabase; WID feature: $wid; SQL feature: $sql" `
            'Explicit or unambiguously detected WID/SQL backend; no automatic backend migration' `
            'Specify -WsusDatabase WID or SQL. Resolve conflicting installed backends manually.' -ForRoles 'SUP'
    }
    $plan = @(Get-MecmFeaturePlan -Roles $Roles -WsusDatabase $WsusDatabase)
    $before = @{}
    $missing = @()
    foreach ($item in $plan) {
        $before[$item.Name] = if ($inventory.ContainsKey($item.Name)) { [string]$inventory[$item.Name].InstallState } else { 'Unavailable' }
        if ($inventory.ContainsKey($item.Name) -and -not $inventory[$item.Name].Installed) {
            if ($item.Name -notlike 'UpdateServices-*' -or $backendSafe) { $missing += $item.Name }
        }
    }
    $installError = ''
    $installedAttempted = $false
    if ($canChange -and $missing.Count -gt 0) {
        $installedAttempted = $true
        try {
            $install = @{ Name = $missing; IncludeManagementTools = $true; ErrorAction = 'Stop' }
            if ($FeatureSource) { $install.Source = $FeatureSource }
            $outcome = Install-WindowsFeature @install
            $restart = $restart -or ([string]$outcome.RestartNeeded -eq 'Yes')
            if (-not $outcome.Success) { throw "Install-WindowsFeature failed: $($outcome.ExitCode)" }
        }
        catch { $installError = $_.Exception.Message }
        $inventory = @{}
        foreach ($feature in Get-WindowsFeature -ErrorAction Stop) { $inventory[$feature.Name] = $feature }
    }
    foreach ($item in $plan) {
        $available = $inventory.ContainsKey($item.Name)
        $ok = $available -and $inventory[$item.Name].Installed
        $observed = if ($available) { [string]$inventory[$item.Name].InstallState } else { 'Feature not available on this OS' }
        $action = if ($before[$item.Name] -eq 'Installed') { 'Not needed' } else { $effectiveAction }
        if ($item.Name -like 'UpdateServices-*' -and -not $backendSafe -and -not $ok) { $action = 'Blocked: WSUS backend decision' }
        if ($installedAttempted -and $item.Name -in $missing) {
            $action = if ($ok) { 'Installed; verified' } else { "Installation failed or incomplete: $installError" }
        }
        Add-Finding "Feature:$($item.Name)" 'Windows feature' $(if ($ok) { 'Pass' } elseif ($available) { 'Fail' } else { 'Error' }) `
            $observed 'Installed' 'Use -Remediate; supply -FeatureSource for missing Windows payload (especially .NET 3.5).' `
            -Action $action -Before $before[$item.Name] -RestartRequired $restart -ForRoles $item.Roles
    }
    if ($installError) { Add-Finding 'FeatureInstall' 'Remediation' 'Error' $installError 'Successful feature installation' 'Resolve the servicing error and rerun.' }
    $canChange = $canChange -and -not $restart
    if ($restart -and $Remediate) { $effectiveAction = 'Blocked: pending reboot' }
    if (@($Roles | Where-Object { $_ -in @('MP', 'SUP') }).Count -gt 0) {
        try {
            $netKey = 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full'
            $release = 0
            if (Test-Path $netKey) {
                $net = Get-ItemProperty $netKey
                if ($net.PSObject.Properties['Release']) { $release = [int]$net.Release }
            }
            Add-Finding 'DotNet48' 'Runtime' $(if ($release -ge 528040) { 'Pass' } else { 'Fail' }) `
                "Release DWORD: $release" '.NET Framework 4.8 or later (Release >= 528040)' `
                'Install the Microsoft-signed .NET Framework 4.8/4.8.1 offline installer appropriate for this OS, restart and rerun.' `
                -Action 'Manual installer required' -ForRoles (($Roles | Where-Object { $_ -in @('MP', 'SUP') }) -join ', ')
            $apps = @(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' |
                Where-Object { $_.PSObject.Properties['DisplayName'] })
            $odbc = @($apps | Where-Object { $_.DisplayName -match '^Microsoft ODBC Driver (17|18) for SQL Server$' })
            $blocked = @($odbc | Where-Object { $_.DisplayVersion -eq '18.7.1.1' -and [int]$ConfigMgrVersion -lt 2609 })
            Add-Finding 'ODBC' 'Runtime' $(if ($blocked.Count) { 'Fail' } elseif ($odbc.Count) { 'Warning' } else { 'Fail' }) `
                $(if ($odbc.Count) { ($odbc | ForEach-Object { "$($_.DisplayName) $($_.DisplayVersion)" }) -join '; ' } else { 'No x64 ODBC 17/18 driver detected' }) `
                "Supported x64 ODBC driver for ConfigMgr $ConfigMgrVersion; 18.7.1.1 blocked on 2603 and earlier" `
                'Install/verify the x64 Microsoft ODBC driver against the version-specific prerequisite matrix; presence alone is not certification.' `
                -Action 'Manual version validation/installer required' -ForRoles (($Roles | Where-Object { $_ -in @('MP', 'SUP') }) -join ', ')
            Add-Finding 'SqlRedistributables' 'Runtime' 'Warning' "Target ConfigMgr $ConfigMgrVersion" `
                $(if ([int]$ConfigMgrVersion -ge 2609) { 'MP OLE DB driver is installed by ConfigMgr; Native Client no longer required' } else { 'SQL Server Native Client prerequisite for MP/SUP' }) `
                'Verify the version-specific redistributables from your ConfigMgr installation media; do not install obsolete Native Client for 2609+.' `
                -Action 'ConfigMgr setup / manual verification'
        }
        catch { Add-Finding 'RuntimeInventory' 'Runtime' 'Error' $_.Exception.Message 'Readable runtime inventory' 'Resolve inventory access and rerun.' }
    }
    $services = @('WAS', 'W3SVC')
    foreach ($name in $services) {
        try {
            $service = Get-Service -Name $name
            $prior = [string]$service.Status
            $action = 'Not needed'
            if ($service.Status -ne 'Running') {
                $action = $effectiveAction
                if ($canChange) {
                    Start-Service -Name $name
                    $service = Get-Service -Name $name
                    $action = 'Start requested; verified'
                }
            }
            Add-Finding "Service:$name" 'Service' $(if ($service.Status -eq 'Running') { 'Pass' } else { 'Fail' }) `
                ([string]$service.Status) 'Running' 'Enable/start the service after prerequisites and WSUS post-installation; disabled services require manual review.' `
                -Action $action -Before $prior
        }
        catch { Add-Finding "Service:$name" 'Service' 'Error' $_.Exception.Message 'Running' 'Resolve missing/disabled service or start failure.' }
    }
    if ('DP' -in $Roles) {
        Add-Finding 'DPRedistributable' 'Runtime' 'Warning' 'Not installed or validated by this checker' `
            'Platform-matched Visual C++ redistributable provided by ConfigMgr DP setup' `
            'Allow DP setup to install its redistributable and verify DP setup logs.' -ForRoles 'DP'
    }
    if ('SUP' -in $Roles) {
        $wsusAction = 'Manual post-installation required'
        try {
            $setupKey = 'HKLM:\SOFTWARE\Microsoft\Update Services\Server\Setup'
            $setup = if (Test-Path $setupKey) { Get-ItemProperty $setupKey } else { $null }
            $complete = $null -ne $setup -and $setup.PSObject.Properties['ContentDir'] -and
                $setup.ContentDir -and $setup.PSObject.Properties['SqlServerName'] -and $setup.SqlServerName
            if ($ConfigureWsus -and -not $complete) {
                $wsusAction = $effectiveAction
                $wsusFeaturesReady = @($plan | Where-Object {
                    $_.Name -like 'UpdateServices-*' -and
                    (-not $inventory.ContainsKey($_.Name) -or -not $inventory[$_.Name].Installed)
                }).Count -eq 0
                if ($canChange -and $backendSafe -and $wsusFeaturesReady) {
                    if ($WsusContentPath -notmatch '^[A-Za-z]:\\') { throw 'WSUS content must be an absolute local drive path on the target.' }
                    $tool = Join-Path $env:ProgramFiles 'Update Services\Tools\WsusUtil.exe'
                    if (-not (Test-Path -LiteralPath $tool)) { throw "WSUS tool missing: $tool" }
                    $arguments = @('postinstall', "CONTENT_DIR=$WsusContentPath")
                    if ($WsusDatabase -eq 'SQL') { $arguments += "SQL_INSTANCE_NAME=$SqlInstance" }
                    $log = & $tool @arguments 2>&1
                    if ($LASTEXITCODE -ne 0) { throw "WsusUtil exit ${LASTEXITCODE}: $($log -join ' ')" }
                    $setup = Get-ItemProperty $setupKey
                    $complete = $setup.PSObject.Properties['ContentDir'] -and $setup.ContentDir -and
                        $setup.PSObject.Properties['SqlServerName'] -and $setup.SqlServerName
                    $wsusAction = 'Post-installation completed; registry verified'
                }
                elseif (-not $backendSafe -or -not $wsusFeaturesReady) { $wsusAction = 'Blocked: WSUS backend/features' }
            }
            $details = if ($complete) { "Content: $($setup.ContentDir); database server: $($setup.SqlServerName)" } else { 'WSUS setup registry not complete' }
            Add-Finding 'WsusPostInstall' 'WSUS' $(if ($complete) { 'Pass' } else { 'Fail' }) $details `
                'Completed WSUS post-installation (content and database configured)' `
                'Use -Remediate -ConfigureWsus with backend, content path and SQL instance when applicable; existing configuration is never migrated.' `
                -Action $wsusAction -ForRoles 'SUP'
            if ($complete) {
                if ($Remediate -and $ConfigureWsus) {
                    $existingBackend = if ($setup.SqlServerName -match 'MICROSOFT##WID|MICROSOFT##SSEE') { 'WID' } else { 'SQL' }
                    $matches = $existingBackend -eq $WsusDatabase -and
                        $setup.ContentDir.TrimEnd('\') -eq $WsusContentPath.TrimEnd('\') -and
                        ($WsusDatabase -ne 'SQL' -or $setup.SqlServerName -eq $SqlInstance)
                    Add-Finding 'WsusConfigurationMatch' 'WSUS' $(if ($matches) { 'Pass' } else { 'Warning' }) `
                        $details 'Existing WSUS configuration matches requested settings' `
                        'Existing configuration is preserved; resolve mismatches through a planned manual migration.' -ForRoles 'SUP'
                }
                Add-Type -Path (Join-Path $env:ProgramFiles 'Update Services\Api\Microsoft.UpdateServices.Administration.dll')
                $port = if ($setup.PSObject.Properties['PortNumber']) { [int]$setup.PortNumber } else { 8530 }
                $ssl = if ($setup.PSObject.Properties['UsingSSL']) { [bool]$setup.UsingSSL } else { $false }
                $wsus = [Microsoft.UpdateServices.Administration.AdminProxy]::GetUpdateServer($computer, $ssl, $port)
                $null = $wsus.GetConfiguration()
                Add-Finding 'WsusApi' 'WSUS' 'Pass' "WSUS API/database accessible on port $port; SSL: $ssl" `
                    'Working WSUS API and database connection' 'No action required.' -ForRoles 'SUP'
            }
        }
        catch { Add-Finding 'WsusConfiguration' 'WSUS' 'Error' $_.Exception.Message 'Working WSUS post-installation/API' 'Resolve WSUS database, content, service or API errors and rerun.' -Action $wsusAction -ForRoles 'SUP' }
        try {
            $service = Get-Service -Name WsusService
            $prior = [string]$service.Status
            $action = 'Not needed'
            if ($service.Status -ne 'Running') {
                $action = $effectiveAction
                if ($canChange) {
                    Start-Service -Name WsusService
                    $service = Get-Service -Name WsusService
                    $action = 'Start requested; verified'
                }
            }
            Add-Finding 'Service:WsusService' 'Service' $(if ($service.Status -eq 'Running') { 'Pass' } else { 'Fail' }) `
                ([string]$service.Status) 'Running' 'Resolve WSUS post-installation or disabled service startup, then start the service.' `
                -Action $action -Before $prior -ForRoles 'SUP'
        }
        catch { Add-Finding 'Service:WsusService' 'Service' 'Error' $_.Exception.Message 'Running' 'Resolve WSUS service installation/start errors.' -ForRoles 'SUP' }
        Add-Finding 'WsusDeploymentReview' 'Manual review' 'Warning' 'Requires site-wide and update-level validation' `
            'Supported WSUS updates/UUP MIME types, matching site-server WSUS console, no SUP load balancer, correct TLS/proxy and synchronization settings' `
            'Verify cumulative updates, .wim/.msu MIME types, WSUS console on remote site server and SUP topology; configure synchronization only through ConfigMgr.' -ForRoles 'SUP'
    }
    if (@($Roles | Where-Object { $_ -in @('MP', 'DP') }).Count -gt 0) {
        try {
            Add-Type -Path (Join-Path $env:windir 'System32\inetsrv\Microsoft.Web.Administration.dll')
            $manager = [Microsoft.Web.Administration.ServerManager]::new()
            try {
                if (-not $manager.Sites[$IisSiteName]) { throw "IIS site '$IisSiteName' not found; specify -IisSiteName for your intended role website." }
                $configuration = $manager.GetWebConfiguration($IisSiteName)
                $filter = $configuration.GetSection('system.webServer/security/requestFiltering')
                $verbElement = $filter.GetChildElement('verbs')
                $allowedUnlisted = [bool]$verbElement.GetAttributeValue('allowUnlisted')
                $verbs = @('GET', 'HEAD', 'PROPFIND')
                if ('MP' -in $Roles) { $verbs += @('POST', 'CCM_POST') }
                foreach ($verb in $verbs) {
                    $entry = @($verbElement.GetCollection() | Where-Object { $_.GetAttributeValue('verb') -eq $verb })
                    $allowed = if ($entry.Count) { [bool]$entry[0].GetAttributeValue('allowed') } else { $allowedUnlisted }
                    Add-Finding "IISVerb:$verb" 'IIS filtering' $(if ($allowed) { 'Pass' } else { 'Fail' }) `
                        "Site $IisSiteName; allowed: $allowed" "Allow $verb" `
                        'Review and allow the required verb at the appropriate IIS site/application scope; no security filters are changed automatically.'
                }
                if ('DP' -in $Roles) {
                    $extensions = $filter.GetChildElement('fileExtensions')
                    foreach ($extension in @('.pck', '.pkg', '.sta', '.tar')) {
                        $entry = @($extensions.GetCollection() | Where-Object { $_.GetAttributeValue('fileExtension') -eq $extension })
                        $allowed = if ($entry.Count) { [bool]$entry[0].GetAttributeValue('allowed') } else { [bool]$extensions.GetAttributeValue('allowUnlisted') }
                        Add-Finding "IISExtension:$extension" 'IIS filtering' $(if ($allowed) { 'Pass' } else { 'Fail' }) `
                            "Site $IisSiteName; allowed: $allowed" "Allow $extension" `
                            'Review the content and allow required extensions at the DP application scope.' -ForRoles 'DP'
                    }
                }
            }
            finally { $manager.Dispose() }
        }
        catch { Add-Finding 'IISFiltering' 'IIS filtering' 'Error' $_.Exception.Message 'Readable intended IIS website configuration' 'Install IIS, select the correct website and rerun.' }
    }
    Add-Finding 'EnvironmentReview' 'Manual review' 'Warning' 'Not automatically certified' `
        'Site server computer/account rights, DNS, firewall ports, PKI/enhanced HTTP, role application-level IIS overrides, capacity and content-specific filtering' `
        'Validate these against the site design and Microsoft prerequisite checker. PXE/WDS, multicast, BranchCache and deduplication are optional and are not installed.'
    try {
        $finalPending = @(Get-MecmRebootState)
        $restart = $restart -or $finalPending.Count -gt 0
        Add-Finding 'RebootFinal' 'Platform' $(if ($restart) { 'Warning' } else { 'Pass' }) `
            $(if ($restart) { "Restart required. $($finalPending -join '; ')" } else { 'No OS reboot indicators found' }) `
            'Restart and rescan after feature/runtime installation when required' `
            'The checker never reboots. Restart during an approved window and rerun before installing roles.' -RestartRequired $restart
    }
    catch { Add-Finding 'RebootFinal' 'Platform' 'Error' $_.Exception.Message 'Readable reboot state' 'Resolve registry access and rerun.' }
    $findings.ToArray()
}

function New-MecmHtmlReport {
    param([object[]]$Findings, [string]$ConfigMgrVersion)
    function Encode($Value) { [System.Net.WebUtility]::HtmlEncode([string]$Value) }
    $rows = foreach ($finding in $Findings) {
        '<tr data-status="{0}"><td>{1}</td><td>{2}</td><td>{3}<small>{4}</small></td><td><span class="badge {0}">{0}</span></td><td>{5}<small>Before: {6}</small></td><td>{7}</td><td>{8}<small>{9}</small></td></tr>' -f `
            (Encode $finding.Status), (Encode $finding.Computer), (Encode $finding.Roles),
            (Encode $finding.Id), (Encode $finding.Category), (Encode $finding.Observed),
            (Encode $finding.Before), (Encode $finding.Required), (Encode $finding.Action),
            (Encode $finding.Remediation)
    }
    $cards = foreach ($status in @('Pass', 'Fail', 'Warning', 'Error')) {
        $count = @($Findings | Where-Object { $_.Status -eq $status }).Count
        '<div class="card {0}"><strong>{1}</strong>{0}</div>' -f $status, $count
    }
    $servers = @($Findings | Select-Object -ExpandProperty Computer -Unique).Count
    $rebootServers = @($Findings | Where-Object RestartRequired | Select-Object -ExpandProperty Computer -Unique).Count
    $generated = Encode ([DateTime]::UtcNow.ToString('yyyy-MM-dd HH:mm:ss UTC'))
    @"
<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>MECM prerequisite dashboard</title>
<style>
:root{color-scheme:dark}*{box-sizing:border-box}body{margin:0;background:#101827;color:#e7edf8;font:15px system-ui,Segoe UI,sans-serif}
main{max-width:1600px;margin:auto;padding:32px}h1{margin:0 0 10px}p,small{color:#b9c6da}
.cards{display:flex;flex-wrap:wrap;gap:16px;margin:24px 0}.card{background:#1c293e;border-top:4px solid;padding:18px;min-width:140px;border-radius:8px}
.card strong{display:block;font-size:32px}.Pass{border-color:#42cc9b}.Fail{border-color:#ff7373}.Warning{border-color:#f7cb62}.Error{border-color:#ca9bff}
.toolbar{display:flex;flex-wrap:wrap;gap:12px;align-items:center;margin-bottom:16px}input,select,button{font:inherit;padding:10px;border:1px solid #55647d;border-radius:5px;background:#1c293e;color:#fff}
.table-wrap{overflow:auto}table{width:100%;border-collapse:collapse;background:#162236}th,td{text-align:left;padding:12px;vertical-align:top;border-bottom:1px solid #34425b}
th{background:#23334d}td{overflow-wrap:anywhere}small{display:block;margin-top:6px}.badge{display:inline-block;padding:4px 8px;border:1px solid;border-radius:5px}
[hidden]{display:none!important}footer{margin-top:24px;color:#b9c6da}a{color:#8cc9ff}
@media print{:root{color-scheme:light}body,table,th{background:white;color:black}.toolbar{display:none}main{padding:0}small,p,footer{color:#333}}
</style></head><body><main>
<h1>MECM prerequisite dashboard</h1>
<p>ConfigMgr $(Encode $ConfigMgrVersion) profile | $servers server(s) | $generated | $rebootServers server(s) require restart</p>
<p>Readiness is not certified until failures, errors and manual-review warnings are resolved. Findings reflect post-remediation checks; no automatic reboot.</p>
<section class="cards" aria-label="Finding counts">$($cards -join '')</section>
<div class="toolbar"><label for="search">Search</label><input id="search" type="search" placeholder="Server, role, feature or finding">
<label for="status">Status</label><select id="status"><option value="">All statuses</option><option>Pass</option><option>Fail</option><option>Warning</option><option>Error</option></select>
<button id="print" type="button">Print / save PDF</button><span id="visible" aria-live="polite"></span></div>
<div class="table-wrap"><table><caption>Prerequisite findings and remediation outcomes</caption><thead><tr><th>Server</th><th>Roles</th><th>Check</th><th>Status</th><th>Observed</th><th>Required</th><th>Action / guidance</th></tr></thead>
<tbody>$($rows -join "`n")</tbody></table></div>
<footer>Scope: Windows Server MP/DP/SUP. Manual reviews are intentional; this is not a replacement for ConfigMgr setup prerequisite checks.
<a href="https://learn.microsoft.com/en-us/intune/configmgr/core/plan-design/configs/site-and-site-system-prerequisites">Microsoft role prerequisites</a></footer>
</main><script>
const search=document.getElementById('search'),status=document.getElementById('status'),rows=Array.from(document.querySelectorAll('tbody tr'));
function filter(){let count=0;const query=search.value.toLowerCase();for(const row of rows){row.hidden=!(row.textContent.toLowerCase().includes(query)&&(!status.value||row.dataset.status===status.value));if(!row.hidden)count++;}
document.getElementById('visible').textContent=count+' / '+rows.length+' findings shown';}
search.addEventListener('input',filter);status.addEventListener('change',filter);document.getElementById('print').addEventListener('click',()=>window.print());filter();
</script></body></html>
"@
}

Export-ModuleMember -Function Invoke-MecmLocalCheck, Get-MecmFeaturePlan, New-MecmFinding, New-MecmHtmlReport
