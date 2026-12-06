# MECM role-server prerequisite checker

PowerShell 5.1+ solution for **Management Point (`-MP`)**, **Distribution Point
(`-DP`)**, and **Software Update Point (`-SUP`)**. Combine any switches.
Scans Windows Server 2016/2019/2022/2025 Standard/Datacenter (64-bit);
Server Core is accepted only for DP. Client-OS DPs are outside this tool's scope.
The explicit ConfigMgr profile defaults to **2609**; select your actual release.

## Dashboard preview

The offline HTML5 report includes status counts, search, status filtering and
print/PDF support. This screenshot uses fictional demo findings, not a live scan.

![MECM prerequisite dashboard showing Pass, Fail, Warning and Error findings](docs/images/dashboard-report.png)

## Usage

Keep the script and module together. Run from an **elevated PowerShell session**:

```powershell
# Local, read-only
.\Test-MecmPrerequisites.ps1 -MP -DP -ConfigMgrVersion 2503

# Combined roles on several servers; sequential WinRM scanning, one dashboard
.\Test-MecmPrerequisites.ps1 -ComputerName CM01,CM02 -MP -DP -SUP `
    -Credential (Get-Credential) -ReportPath C:\Reports\MECM.html

# Preview remediation (still scans and writes reports)
.\Test-MecmPrerequisites.ps1 -MP -DP -Remediate -WhatIf

# Install missing SUP prerequisites, explicitly selecting WID
.\Test-MecmPrerequisites.ps1 -SUP -Remediate -WsusDatabase WID `
    -FeatureSource D:\sources\sxs

# Optional WSUS post-installation with SQL
.\Test-MecmPrerequisites.ps1 -SUP -Remediate -ConfigureWsus `
    -WsusDatabase SQL -SqlInstance 'SQL01\WSUS' -WsusContentPath D:\WSUS

# Remote WSUS post-installation with WID
.\Test-MecmPrerequisites.ps1 -ComputerName SUP01,SUP02 -SUP `
    -Remediate -ConfigureWsus -WsusDatabase WID -WsusContentPath D:\WSUS `
    -ReportPath C:\Reports\SUP.html

# Custom role website (otherwise Default Web Site is checked)
.\Test-MecmPrerequisites.ps1 -MP -DP -IisSiteName 'SMS WEB'
```

All selected roles and WSUS settings apply to **every named target**. For different
role combinations or database settings, run separate invocations. Remote targets
need Windows PowerShell remoting/WinRM, administrator permissions and firewall
access. The module is loaded in memory remotely; no script files are copied.
The local machine is not configured for remoting automatically.

Reports are written **on the machine launching the script**. Feature source,
WSUS content and SQL instance settings are interpreted **on each target**.
Prefer a local feature source on remote servers; UNC sources may need separate
authentication due to the WinRM double-hop. Match .NET 3.5 sources to the target OS.
Do not weaken execution policy or use CredSSP just to run this tool.

## Remediation safety

* Read-only by default. `-Remediate` asks for confirmation for each server.
  `-Confirm:$false` is available for approved unattended maintenance.
* `-WhatIf` and declined confirmation suppress all server mutations, **not**
  the requested HTML/JSON output.
* Missing Windows features are installed once as a deduplicated union of roles;
  required IIS/WSUS services are started. Disabled service startup types are
  deliberately not changed. Service errors remain visible.
* No reboot, runtime downloads, role installation, firewall changes, PKI changes
  or IIS security-filter changes. Pending/unknown reboot state blocks remediation;
  a feature installation requiring restart blocks later actions. Restart and rerun.
* WSUS installation requires an explicit backend unless an existing backend can
  be unambiguously detected. Conflicting backends are flagged, never migrated.
  Backend-independent prerequisites can still be installed.
* `-ConfigureWsus` is an additional explicit opt-in to `WsusUtil postinstall`.
  Existing content/database configuration is preserved; requested mismatches are
  warnings. SQL must already exist and be reachable with suitable permissions.
  The checker does not configure WSUS products, classifications or synchronization.
* Review the dashboard after remediation. Features are inventoried again; actions
  are not assumed to succeed. WSUS registry settings and API/database connectivity
  are checked. The WSUS service is checked after post-installation.

## Coverage and limits

| Area | Checks / behavior |
| --- | --- |
| Platform | Supported server build/edition, architecture, Core restriction, elevation, domain membership, OS reboot indicators |
| MP | IIS, ISAPI extensions, Windows authentication, IIS metabase/WMI compatibility, BITS and BITS IIS extensions |
| DP | Same documented IIS components, RDC; **no BITS IIS extension requirement** for DP-only |
| SUP | Default IIS role, .NET 3.5, WSUS services/management console and selected WID/SQL feature |
| Runtimes | .NET 4.8 Release DWORD >= 528040 for MP/SUP; x64 ODBC 17/18 inventory; 18.7.1.1 incompatibility with ConfigMgr <=2603 |
| IIS | Effective selected website-root request-filtering verbs; DP .pck/.pkg/.sta/.tar extension rules |
| WSUS | Backend ambiguity, post-installation content/database markers, API/database connection, requested existing-setting mismatches |
| Reports | Offline HTML5, counts, search/status filter, responsive table, print/PDF; JSON and pipeline objects with before/after/action/restart fields |

**Not every deployment requirement is discoverable from a role server alone.**
Warnings deliberately prevent a misleading "all ready" result. Manually validate:

* ODBC **version-specific minimums**, supported versions and cumulative updates;
  driver presence is not a pass. .NET and SQL drivers require approved,
  Microsoft-signed installers; this checker never executes downloaded code.
* Native Client for MP/SUP through 2603; from 2609 it is no longer required and
  ConfigMgr installs the MP OLE DB driver. DP Visual C++ is supplied by role setup.
* WSUS cumulative updates and UUP MIME types (`.wim`, `.msu`); matching WSUS
  console on the site server when SUP is remote; SUP TLS, proxy and topology.
* Site-server computer/site-system account rights, DNS, site/client firewall
  ports, PKI or enhanced HTTP, capacity, application/virtual-directory IIS overrides,
  hidden segments and content-specific extensions.
* Optional PXE/WDS, multicast, BranchCache and deduplication are not selected.

The checker **does not replace Microsoft ConfigMgr Setup's prerequisite checker**.
No site-server/database-server/ADK requirements are implied by selecting a role.
OS build matching is a platform baseline, not certification for every historical
ConfigMgr version or patch level. Registry reboot detection does not cover every
vendor installer. Connection/access failures appear as `Error`, not as passes.

Output objects have `Computer`, `Roles`, `Id`, `Category`, `Status`, `Before`,
`Observed`, `Required`, `Remediation`, `Action`, `RestartRequired`, `CheckedAt`.
`Fail` means a missing/incorrect prerequisite, `Error` means incomplete checks or
failed execution, and `Warning` means restart/manual review needed. HTML and JSON
are overwritten at the requested path on subsequent runs; use unique paths if
retaining history. Reports contain infrastructure names and should be protected.

## Validation

```powershell
Invoke-Pester .\tests\MecmPrerequisites.Tests.ps1
```

Tests use mocks and do not install features, change services, configure WSUS or
reboot this machine. Live servicing and remote integration must be validated on
an approved disposable/maintenance role server.

## Microsoft references

Prerequisite profiles were checked against the documentation on 2026-12-05:

* [Site and site system prerequisites](https://learn.microsoft.com/en-us/intune/configmgr/core/plan-design/configs/site-and-site-system-prerequisites)
* [Prepare Windows Servers: IIS filtering and verbs](https://learn.microsoft.com/en-us/intune/configmgr/core/plan-design/network/prepare-windows-servers)
* [Supported site system operating systems](https://learn.microsoft.com/en-us/intune/configmgr/core/plan-design/configs/supported-operating-systems-for-site-system-servers)
* [Software update prerequisites](https://learn.microsoft.com/en-us/intune/configmgr/sum/plan-design/prerequisites-for-software-updates)
* [Version-specific prerequisite checks](https://learn.microsoft.com/en-us/intune/configmgr/core/servers/deploy/install/list-of-prerequisite-checks#odbc-driver-for-sql-server)
* [ConfigMgr 2609 ODBC compatibility change](https://learn.microsoft.com/en-us/intune/configmgr/core/plan-design/changes/whats-new-version-2609)
