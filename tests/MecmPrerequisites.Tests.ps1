BeforeDiscovery {
    Import-Module (Join-Path (Split-Path -Parent $PSScriptRoot) 'MecmPrerequisites.psm1') -Force
}

BeforeAll {
    $root = Split-Path -Parent $PSScriptRoot
    Import-Module (Join-Path $root 'MecmPrerequisites.psm1') -Force
    # ServerManager commands are not available in PowerShell 7 on every test host.
    function global:Get-WindowsFeature { param($Name) throw 'Unmocked Get-WindowsFeature' }
    function global:Install-WindowsFeature { param($Name, $IncludeManagementTools, $Source) throw 'Unmocked Install-WindowsFeature' }
}

Describe 'Role feature selection' {
    It 'deduplicates combined roles and retains role attribution' {
        $plan = @(Get-MecmFeaturePlan -Roles MP,DP,SUP -WsusDatabase SQL)
        @($plan | Where-Object Name -eq 'Web-Server').Count | Should -Be 1
        ($plan | Where-Object Name -eq 'Web-Server').Roles | Should -Be 'MP, DP, SUP'
        $plan.Name | Should -Contain 'UpdateServices-DB'
        $plan.Name | Should -Not -Contain 'UpdateServices-WidDB'
        $plan.Name | Should -Not -Contain 'UpdateServices'
    }
    It 'does not add MP BITS or .NET 3.5 requirements to DP only' {
        $plan = @(Get-MecmFeaturePlan -Roles DP)
        $plan.Name | Should -Contain 'RDC'
        $plan.Name | Should -Not -Contain 'BITS-IIS-Ext'
        $plan.Name | Should -Not -Contain 'NET-Framework-Core'
    }
    It 'selects WID without the SQL database feature' {
        $plan = @(Get-MecmFeaturePlan -Roles SUP -WsusDatabase WID)
        $plan.Name | Should -Contain 'UpdateServices-WidDB'
        $plan.Name | Should -Not -Contain 'UpdateServices-DB'
        $plan.Name | Should -Contain 'NET-Framework-Core'
    }
    It 'does not silently choose a WSUS backend' {
        $plan = @(Get-MecmFeaturePlan -Roles SUP)
        $plan.Name | Should -Not -Contain 'UpdateServices-WidDB'
        $plan.Name | Should -Not -Contain 'UpdateServices-DB'
    }
}

Describe 'Report and result contract' {
    It 'encodes all external content and emits an offline HTML5 dashboard' {
        $finding = New-MecmFinding -Computer '<script>alert(1)</script>' -Roles DP -Id RDC `
            -Category Feature -Status Fail -Observed 'Missing & removed' -Required Installed `
            -Remediation '<img src=x onerror=alert(1)>' -Before Available -Action WhatIf -RestartRequired $true
        $html = New-MecmHtmlReport -Findings @($finding) -ConfigMgrVersion 2609
        $html | Should -Match '<!doctype html>'
        $html | Should -Match '&lt;script&gt;alert\(1\)&lt;/script&gt;'
        $html | Should -Not -Match '<img src=x'
        $html | Should -Match '1 server\(s\) require restart'
        $html | Should -Match 'data-status="Fail"'
        $html | Should -Match 'aria-live="polite"'
        $html | Should -Not -Match '<script src='
        $roundTrip = @(ConvertFrom-Json (ConvertTo-Json -InputObject @($finding)))
        $roundTrip.Count | Should -Be 1
        $roundTrip[0].RestartRequired | Should -BeTrue
        $roundTrip[0].Before | Should -Be 'Available'
        $roundTrip[0].Action | Should -Be 'WhatIf'
        @($finding.PSObject.Properties).Count | Should -Be 12
    }
    It 'supports an empty finding collection' {
        $html = New-MecmHtmlReport -Findings @() -ConfigMgrVersion 2503
        $html | Should -Match '0 server\(s\)'
    }
}

Describe 'Input validation before mutation' {
    BeforeAll { $scriptPath = Join-Path (Split-Path -Parent $PSScriptRoot) 'Test-MecmPrerequisites.ps1' }
    It 'requires a role' { { & $scriptPath } | Should -Throw '*at least one role*' }
    It 'requires remediation for WSUS configuration' {
        { & $scriptPath -SUP -ConfigureWsus } | Should -Throw '*requires -SUP and -Remediate*'
    }
    It 'requires an explicit WSUS content path and backend' {
        { & $scriptPath -SUP -Remediate -ConfigureWsus } | Should -Throw '*explicit*'
    }
    It 'requires a SQL instance for SQL post-installation' {
        { & $scriptPath -SUP -Remediate -ConfigureWsus -WsusDatabase SQL -WsusContentPath D:\WSUS } |
            Should -Throw '*requires -SqlInstance*'
    }
    It 'rejects a non-HTML report path before scanning' {
        { & $scriptPath -DP -Remediate -ReportPath D:\report.txt } | Should -Throw '*must end in*'
    }
}

Describe 'Guarded local servicing' {
    InModuleScope MecmPrerequisites {
        BeforeEach {
            $script:featureInstalled = $false
            Mock Test-MecmAdministrator { $true }
            Mock Get-CimInstance {
                if ($ClassName -eq 'Win32_OperatingSystem') {
                    [pscustomobject]@{ Caption = 'Microsoft Windows Server 2022 Standard'; Version = '10.0.20348'; ProductType = 3 }
                }
                else { [pscustomobject]@{ PartOfDomain = $true; Domain = 'example.test' } }
            }
            Mock Get-ItemProperty {
                if ($Path -like '*Windows NT*') { [pscustomobject]@{ InstallationType = 'Server' } }
                else { [pscustomobject]@{} }
            }
            Mock Get-MecmRebootState { @() }
            Mock Import-Module {} -ParameterFilter { $Name -eq 'ServerManager' }
            Mock Get-WindowsFeature {
                foreach ($name in @('Web-Server','Web-ISAPI-Ext','Web-Windows-Auth','Web-Metabase','Web-WMI','RDC')) {
                    $installed = $name -ne 'RDC' -or $script:featureInstalled
                    [pscustomobject]@{ Name = $name; Installed = $installed; InstallState = $(if ($installed) { 'Installed' } else { 'Available' }) }
                }
            }
            Mock Install-WindowsFeature {
                $script:featureInstalled = $true
                [pscustomobject]@{ Success = $true; RestartNeeded = 'No'; ExitCode = 'Success' }
            }
            Mock Get-Service { [pscustomobject]@{ Status = 'Running' } }
            Mock Start-Service { throw 'Unexpected service mutation' }
            Mock Add-Type { throw 'IIS assembly unavailable in fixture' }
        }
        It 'is read-only by default and records missing features' {
            $result = @(Invoke-MecmLocalCheck -Roles DP)
            ($result | Where-Object Id -eq 'Feature:RDC').Status | Should -Be 'Fail'
            Should -Invoke Install-WindowsFeature -Times 0 -Exactly
            Should -Invoke Start-Service -Times 0 -Exactly
        }
        It 'keeps WhatIf read-only and visible in actions' {
            $result = @(Invoke-MecmLocalCheck -Roles DP -Remediate $false -ActionMode WhatIf)
            ($result | Where-Object Id -eq 'Feature:RDC').Action | Should -Be 'WhatIf'
            Should -Invoke Install-WindowsFeature -Times 0 -Exactly
        }
        It 'installs only missing features and verifies the refreshed state' {
            $result = @(Invoke-MecmLocalCheck -Roles DP -Remediate $true)
            $rdc = $result | Where-Object Id -eq 'Feature:RDC'
            $rdc.Status | Should -Be 'Pass'
            $rdc.Before | Should -Be 'Available'
            $rdc.Action | Should -Be 'Installed; verified'
            Should -Invoke Install-WindowsFeature -Times 1 -Exactly -ParameterFilter { $Name.Count -eq 1 -and $Name[0] -eq 'RDC' }
        }
        It 'does not claim installation succeeded when verification fails' {
            Mock Install-WindowsFeature { [pscustomobject]@{ Success = $true; RestartNeeded = 'No'; ExitCode = 'Success' } }
            $result = @(Invoke-MecmLocalCheck -Roles DP -Remediate $true)
            ($result | Where-Object Id -eq 'Feature:RDC').Status | Should -Be 'Fail'
            ($result | Where-Object Id -eq 'Feature:RDC').Action | Should -Match 'incomplete'
        }
        It 'reports servicing errors explicitly' {
            Mock Install-WindowsFeature { throw 'Payload unavailable' }
            $result = @(Invoke-MecmLocalCheck -Roles DP -Remediate $true)
            ($result | Where-Object Id -eq 'FeatureInstall').Status | Should -Be 'Error'
            ($result | Where-Object Id -eq 'FeatureInstall').Observed | Should -Match 'Payload unavailable'
        }
        It 'blocks mutations when a reboot is already pending' {
            Mock Get-MecmRebootState { 'PendingFileRenameOperations' }
            $result = @(Invoke-MecmLocalCheck -Roles DP -Remediate $true)
            ($result | Where-Object Id -eq 'RebootFinal').RestartRequired | Should -BeTrue
            Should -Invoke Install-WindowsFeature -Times 0 -Exactly
            Should -Invoke Start-Service -Times 0 -Exactly
        }
        It 'blocks mutations when reboot state cannot be read' {
            Mock Get-MecmRebootState { throw 'Access denied' }
            $result = @(Invoke-MecmLocalCheck -Roles DP -Remediate $true)
            ($result | Where-Object Id -eq 'RebootInitial').Status | Should -Be 'Error'
            Should -Invoke Install-WindowsFeature -Times 0 -Exactly
        }
        It 'stops later mutations when feature installation requires restart' {
            Mock Install-WindowsFeature {
                $script:featureInstalled = $true
                [pscustomobject]@{ Success = $true; RestartNeeded = 'Yes'; ExitCode = 'SuccessRestartRequired' }
            }
            Mock Get-Service { [pscustomobject]@{ Status = 'Stopped' } }
            $result = @(Invoke-MecmLocalCheck -Roles DP -Remediate $true)
            ($result | Where-Object Id -eq 'RebootFinal').RestartRequired | Should -BeTrue
            Should -Invoke Start-Service -Times 0 -Exactly
        }
        It 'blocks the remainder of a non-elevated scan' {
            Mock Test-MecmAdministrator { $false }
            $result = @(Invoke-MecmLocalCheck -Roles DP -Remediate $true)
            ($result | Where-Object Id -eq 'ScanBlocked').Status | Should -Be 'Error'
            Should -Invoke Get-WindowsFeature -Times 0 -Exactly
        }
        It 'rejects Server Core for MP but supports DP only' {
            Mock Get-ItemProperty { [pscustomobject]@{ InstallationType = 'Server Core' } }
            $result = @(Invoke-MecmLocalCheck -Roles MP,DP -Remediate $true)
            ($result | Where-Object Id -eq 'OS').Status | Should -Be 'Fail'
            Should -Invoke Install-WindowsFeature -Times 0 -Exactly
        }
        It 'does not install WSUS features without an explicit backend' {
            Mock Test-Path { $false }
            Mock Get-WindowsFeature {
                foreach ($item in (Get-MecmFeaturePlan -Roles SUP)) {
                    [pscustomobject]@{ Name = $item.Name; Installed = $false; InstallState = 'Available' }
                }
            }
            Mock Install-WindowsFeature { [pscustomobject]@{ Success = $true; RestartNeeded = 'No'; ExitCode = 'Success' } }
            $result = @(Invoke-MecmLocalCheck -Roles SUP -Remediate $true)
            ($result | Where-Object Id -eq 'WsusBackend').Status | Should -Be 'Warning'
            ($result | Where-Object Id -eq 'Feature:UpdateServices-Services').Action | Should -Be 'Blocked: WSUS backend decision'
            Should -Invoke Install-WindowsFeature -Times 1 -Exactly -ParameterFilter {
                @($Name | Where-Object { $_ -like 'UpdateServices-*' }).Count -eq 0
            }
        }
        It 'does not migrate an installed WID backend to SQL' {
            Mock Test-Path { $false }
            Mock Get-WindowsFeature {
                foreach ($item in (Get-MecmFeaturePlan -Roles SUP -WsusDatabase SQL)) {
                    [pscustomobject]@{ Name = $item.Name; Installed = $false; InstallState = 'Available' }
                }
                [pscustomobject]@{ Name = 'UpdateServices-WidDB'; Installed = $true; InstallState = 'Installed' }
            }
            Mock Install-WindowsFeature { [pscustomobject]@{ Success = $true; RestartNeeded = 'No'; ExitCode = 'Success' } }
            $result = @(Invoke-MecmLocalCheck -Roles SUP -Remediate $true -WsusDatabase SQL)
            ($result | Where-Object Id -eq 'WsusBackend').Status | Should -Be 'Warning'
            Should -Invoke Install-WindowsFeature -Times 1 -Exactly -ParameterFilter {
                @($Name | Where-Object { $_ -like 'UpdateServices-*' }).Count -eq 0
            }
        }
        It 'uses the exact .NET 4.8 release threshold' {
            Mock Test-Path { $true } -ParameterFilter { $Path -like '*NDP*v4*' }
            Mock Test-Path { $false } -ParameterFilter { $Path -notlike '*NDP*v4*' }
            Mock Get-ItemProperty { [pscustomobject]@{ Release = 528040 } } -ParameterFilter { $Path -like '*NDP*v4*' }
            $result = @(Invoke-MecmLocalCheck -Roles SUP)
            ($result | Where-Object Id -eq 'DotNet48').Status | Should -Be 'Pass'
            Mock Get-ItemProperty { [pscustomobject]@{ Release = 528039 } } -ParameterFilter { $Path -like '*NDP*v4*' }
            $result = @(Invoke-MecmLocalCheck -Roles SUP)
            ($result | Where-Object Id -eq 'DotNet48').Status | Should -Be 'Fail'
        }
    }
}

Describe 'Multi-server orchestration and persisted outputs' {
    BeforeAll {
        $scriptPath = Join-Path (Split-Path -Parent $PSScriptRoot) 'Test-MecmPrerequisites.ps1'
    }
    It 'scans all targets, records connection errors and writes HTML plus JSON under WhatIf' {
        Mock Invoke-Command {
            if ($ComputerName -eq 'CM02') { throw 'Simulated WinRM access denied' }
            if ($ArgumentList[1].Remediate) { throw 'WhatIf authorized a mutation' }
            New-MecmFinding -Computer $ComputerName -Roles 'MP, DP' -Id Fixture -Category Execution `
                -Status Pass -Observed 'Mock remote response' -Required 'Reachable' -Action $ArgumentList[1].ActionMode
        }
        $report = Join-Path $TestDrive 'Combined.html'
        $result = @(& $scriptPath -ComputerName CM01,CM02 -MP -DP -Remediate -WhatIf -ReportPath $report)
        $result.Count | Should -Be 2
        ($result | Where-Object Computer -eq CM01).Action | Should -Be WhatIf
        ($result | Where-Object Computer -eq CM02).Status | Should -Be Error
        Test-Path $report | Should -BeTrue
        $jsonPath = [IO.Path]::ChangeExtension($report, '.json')
        $json = @(Get-Content $jsonPath -Raw | ConvertFrom-Json)
        $json.Count | Should -Be 2
        (Get-Content $report -Raw) | Should -Match 'Simulated WinRM access denied'
        Should -Invoke Invoke-Command -Times 2 -Exactly
    }
}

AfterAll {
    Remove-Item Function:\Get-WindowsFeature,Function:\Install-WindowsFeature -ErrorAction SilentlyContinue
}
