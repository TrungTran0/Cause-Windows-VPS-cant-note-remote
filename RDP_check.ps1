<#
Check-VPS-RemoteIssue-Lite.ps1

Option 1:
    Group related logs, count warnings, and guess why VPS could not remote / black screen / freeze.

Option 2:
    Export detailed logs in custom hours so you can copy and send for deeper analysis.

This script does NOT check firewall or RDP port.
#>

param(
    [ValidateSet("Menu","Analyze","Logs")]
    [string]$Mode = "Menu",

    [int]$Hours = 24,

    [string]$OutputDir = "$env:SystemDrive\VPS_Remote_Diagnostic"
)

# Try to avoid encoding issues on Windows PowerShell console.
try {
    chcp 65001 | Out-Null
    [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
    $OutputEncoding = [System.Text.Encoding]::UTF8
} catch {}

$ErrorActionPreference = "SilentlyContinue"

New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null

$RunId = Get-Date -Format "yyyyMMdd_HHmmss"
$StartTime = (Get-Date).AddHours(-$Hours)
$EndTime = Get-Date

$SummaryReport = Join-Path $OutputDir "VPS_Summary_$RunId.txt"
$DetailReport  = Join-Path $OutputDir "VPS_Detail_Logs_$RunId.txt"
$CsvReport     = Join-Path $OutputDir "VPS_Detail_Logs_$RunId.csv"

function Title {
    param([string]$Text)
    Write-Host "`n========== $Text ==========" -ForegroundColor Cyan
}

function Warn {
    param([string]$Text)
    Write-Host $Text -ForegroundColor Yellow
}

function Good {
    param([string]$Text)
    Write-Host $Text -ForegroundColor Green
}

function Bad {
    param([string]$Text)
    Write-Host $Text -ForegroundColor Red
}

function SafeMessage {
    param($Text, [int]$Max = 1000)

    if ($null -eq $Text) {
        return ""
    }

    $s = [string]$Text
    $s = $s -replace "`r|`n", " "
    $s = $s -replace "\s+", " "

    if ($s.Length -gt $Max) {
        return $s.Substring(0, $Max) + "..."
    }

    return $s
}

function IsAdmin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function EventLogExists {
    param([string]$LogName)

    try {
        Get-WinEvent -ListLog $LogName -ErrorAction Stop | Out-Null
        return $true
    } catch {
        return $false
    }
}

function GetEventsSafe {
    param(
        [string]$LogName,
        [datetime]$Start,
        [int[]]$Ids = $null
    )

    try {
        $filter = @{
            LogName   = $LogName
            StartTime = $Start
        }

        if ($Ids) {
            $filter.Id = $Ids
        }

        Get-WinEvent -FilterHashtable $filter -ErrorAction Stop
    } catch {
        @()
    }
}

function NormalizeEvent {
    param($Event)

    [PSCustomObject]@{
        TimeCreated = $Event.TimeCreated
        LogName     = $Event.LogName
        Provider    = $Event.ProviderName
        EventId     = $Event.Id
        Level       = $Event.LevelDisplayName
        Message     = SafeMessage $Event.Message 1400
    }
}

function GetSystemSnapshot {
    $os = Get-CimInstance Win32_OperatingSystem
    $cs = Get-CimInstance Win32_ComputerSystem
    $uptime = (Get-Date) - $os.LastBootUpTime

    $disks = Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" |
        Select-Object DeviceID,
            @{n="SizeGB";e={[math]::Round($_.Size/1GB,2)}},
            @{n="FreeGB";e={[math]::Round($_.FreeSpace/1GB,2)}},
            @{n="FreePercent";e={
                if ($_.Size) {
                    [math]::Round(($_.FreeSpace/$_.Size)*100,2)
                } else {
                    0
                }
            }}

    $services = foreach ($name in @("TermService","UmRdpService","SessionEnv","ProfSvc","EventLog","Winmgmt","wuauserv")) {
        $svc = Get-Service $name -ErrorAction SilentlyContinue
        if ($svc) {
            [PSCustomObject]@{
                Name   = $svc.Name
                Status = $svc.Status
            }
        }
    }

    $dumps = @()

    if (Test-Path "$env:SystemRoot\MEMORY.DMP") {
        $dumps += Get-Item "$env:SystemRoot\MEMORY.DMP" |
            Select-Object FullName, Length, LastWriteTime
    }

    if (Test-Path "$env:SystemRoot\Minidump") {
        $dumps += Get-ChildItem "$env:SystemRoot\Minidump" -Filter "*.dmp" |
            Sort-Object LastWriteTime -Descending |
            Select-Object FullName, Length, LastWriteTime
    }

    [PSCustomObject]@{
        ComputerName   = $env:COMPUTERNAME
        OS             = "$($os.Caption) $($os.Version)"
        LastBoot       = $os.LastBootUpTime
        Uptime         = "{0} days {1} hours {2} minutes" -f [int]$uptime.TotalDays, $uptime.Hours, $uptime.Minutes
        TotalRAMGB     = [math]::Round($cs.TotalPhysicalMemory/1GB,2)
        FreeRAMGB      = [math]::Round($os.FreePhysicalMemory/1MB,2)
        FreeRAMPercent = if ($cs.TotalPhysicalMemory) {
            [math]::Round((($os.FreePhysicalMemory*1KB) / $cs.TotalPhysicalMemory) * 100,2)
        } else {
            0
        }
        Disks          = $disks
        Services       = $services
        Dumps          = $dumps
    }
}

function CollectRelatedEvents {
    param([datetime]$Start)

    $all = @()

    # System logs related to freeze, reboot, crash, storage, RAM, service, display.
    $all += GetEventsSafe "System" $Start @(
        41,       # Kernel-Power unexpected reboot
        6008,     # Unexpected shutdown
        6005,     # Event log started
        6006,     # Event log stopped
        1074,     # Planned restart/shutdown
        1001,     # BugCheck
        7000,7001,7009,7011,7022,7023,7024,7031,7034,
        7,11,15,51,55,57,129,153,157,158,
        2004,2019,2020,
        4101,
        18,19,47,
        10010
    )

    # Application crash and hang.
    $all += GetEventsSafe "Application" $Start @(
        1000, # Application Error
        1001, # Windows Error Reporting
        1002, # Application Hang
        1026  # .NET Runtime
    )

    # RDP logs.
    $rdpLogs = @(
        "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
        "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational",
        "Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational"
    )

    foreach ($log in $rdpLogs) {
        if (EventLogExists $log) {
            $all += GetEventsSafe $log $Start
        }
    }

    # Resource exhaustion.
    $resourceLogs = @(
        "Microsoft-Windows-Resource-Exhaustion-Detector/Operational",
        "Microsoft-Windows-Resource-Exhaustion-Resolver/Operational"
    )

    foreach ($log in $resourceLogs) {
        if (EventLogExists $log) {
            $all += GetEventsSafe $log $Start
        }
    }

    # Windows Update / Setup. Used only to detect update/reboot/service changes.
    foreach ($log in @("Microsoft-Windows-WindowsUpdateClient/Operational","Setup")) {
        if (EventLogExists $log) {
            $all += GetEventsSafe $log $Start
        }
    }

    $all |
        Where-Object { $_ -ne $null } |
        Sort-Object TimeCreated |
        ForEach-Object { NormalizeEvent $_ }
}

function NewFinding {
    param(
        [string]$Severity,
        [int]$Score,
        [string]$Group,
        [int]$Count,
        [string]$Meaning,
        [string]$Guess,
        [string]$Advice
    )

    [PSCustomObject]@{
        Severity = $Severity
        Score    = $Score
        Group    = $Group
        Count    = $Count
        Meaning  = $Meaning
        Guess    = $Guess
        Advice   = $Advice
    }
}

function AnalyzeCompact {
    param(
        [array]$Events,
        $Snapshot
    )

    $findings = @()

    $power = $Events | Where-Object {
        $_.EventId -in 41,6008
    }

    if ($power.Count -gt 0) {
        $findings += NewFinding `
            "CRITICAL" 100 "Unexpected reboot / power loss" $power.Count `
            "Windows detected unexpected reboot or shutdown." `
            "VPS may have crashed, hard reset, host node reset, or hypervisor/storage issue from provider side." `
            "Compare event 41/6008 time with the time when remote access failed. If matched, send logs to provider and check crash dump."
    }

    $bugcheck = $Events | Where-Object {
        ($_.EventId -eq 1001 -and $_.Message -match "bugcheck|BlueScreen|dump|crash") -or
        ($_.Provider -match "BugCheck")
    }

    if ($bugcheck.Count -gt 0 -or $Snapshot.Dumps.Count -gt 0) {
        $count = $bugcheck.Count + $Snapshot.Dumps.Count

        $findings += NewFinding `
            "CRITICAL" 95 "BSOD / kernel crash" $count `
            "There is evidence of Windows kernel crash or dump file." `
            "VPS may have BSOD or crashed silently, causing RDP or console black screen/freeze." `
            "Collect MEMORY.DMP or Minidump and analyze it with WinDbg to find the faulty driver."
    }

    $storage = $Events | Where-Object {
        $_.EventId -in 7,11,15,51,55,57,129,153,157,158 -or
        $_.Provider -match "disk|stor|ntfs|volmgr|partmgr" -or
        $_.Message -match "Reset to device|I/O|bad block|disk|ntfs|storage|storport|corrupt"
    }

    if ($storage.Count -gt 0) {
        $findings += NewFinding `
            "HIGH" 90 "Disk / storage timeout" $storage.Count `
            "Disk, storage, or NTFS warning/error was found." `
            "This is a common reason for VPS freeze, console black screen, and RDP failure even when firewall/port is fine." `
            "Check IOPS limit, backup/snapshot schedule, storage node issue, low disk space, or ask provider to migrate VPS to another node."
    }

    $resource = $Events | Where-Object {
        $_.EventId -in 2004,2019,2020 -or
        $_.LogName -match "Resource-Exhaustion" -or
        $_.Message -match "resource exhaustion|low virtual memory|pool|commit|memory"
    }

    if ($resource.Count -gt 0 -or $Snapshot.FreeRAMPercent -lt 10) {
        $findings += NewFinding `
            "HIGH" 85 "RAM / resource exhaustion" $resource.Count `
            "Low RAM, low pagefile, pool exhaustion, or system resource issue was found." `
            "VPS may still be online but overloaded, causing RDP black screen, slow login, or stuck session." `
            "Check high memory processes, increase RAM, enable/increase pagefile, and reduce background apps/services."
    }

    $service = $Events | Where-Object {
        $_.Provider -match "Service Control Manager" -and
        $_.EventId -in 7000,7001,7009,7011,7022,7023,7024,7031,7034
    }

    if ($service.Count -gt 0) {
        $findings += NewFinding `
            "HIGH" 78 "Service timeout / crash" $service.Count `
            "A Windows service timed out, crashed, stopped unexpectedly, or did not respond." `
            "If affected service is TermService, ProfSvc, DWM related service, Windows Update, VPS agent, storage, or network service, RDP may fail." `
            "Use option 2 to see exactly which service failed."
    }

    $blackScreen = $Events | Where-Object {
        $_.Message -match "dwm.exe|explorer.exe|LogonUI.exe|winlogon.exe|rdpclip.exe|ProfSvc|user profile|Desktop Window Manager|Display driver"
    }

    if ($blackScreen.Count -gt 0) {
        $findings += NewFinding `
            "HIGH" 75 "Black screen / desktop shell" $blackScreen.Count `
            "Events related to Explorer, DWM, LogonUI, Winlogon, user profile, or display driver were found." `
            "VPS may be online but Windows session is black screen or desktop shell failed to load." `
            "Check user profile, startup apps, Explorer/DWM, virtual display driver, and recent updates."
    }

    $rdp = $Events | Where-Object {
        $_.LogName -match "TerminalServices|RdpCoreTS|RemoteDesktop" -or
        $_.Provider -match "TerminalServices|RdpCoreTS|RemoteDesktop"
    }

    $rdpBad = $rdp | Where-Object {
        $_.Level -match "Error|Warning" -or
        $_.Message -match "disconnect|failed|error|timeout|transport|protocol|session"
    }

    if ($rdpBad.Count -gt 0) {
        $findings += NewFinding `
            "MEDIUM" 68 "RDP session error" $rdpBad.Count `
            "RDP session warning/error was found." `
            "Because firewall/port is excluded, possible causes are stuck session, bad user profile, TermService/UmRdpService issue, or overloaded OS." `
            "Compare RDP error time with disk/RAM/service events to find the root cause."
    }

    $display = $Events | Where-Object {
        $_.EventId -eq 4101 -or
        $_.Message -match "display driver|graphics|video|BasicDisplay|nvlddmkm|igfx"
    }

    if ($display.Count -gt 0) {
        $findings += NewFinding `
            "MEDIUM" 60 "Display driver issue" $display.Count `
            "Display driver or virtual GPU reset/error was found." `
            "This can cause console or RDP black screen, especially when virtual display driver is old or unstable." `
            "Update VMware Tools, VirtIO driver, Hyper-V Integration, or related virtual display driver."
    }

    $whea = $Events | Where-Object {
        $_.Provider -match "WHEA" -or
        $_.EventId -in 18,19,47
    }

    if ($whea.Count -gt 0) {
        $findings += NewFinding `
            "HIGH" 80 "Hardware / hypervisor error" $whea.Count `
            "WHEA hardware error was found." `
            "Issue may come from host node, CPU/RAM/storage layer, or hypervisor, not only inside Windows VPS." `
            "Send logs to provider and consider requesting VPS migration if this happens repeatedly."
    }

    $update = $Events | Where-Object {
        $_.LogName -match "WindowsUpdate|Setup" -or
        $_.Provider -match "WindowsUpdate|Servicing|MsiInstaller" -or
        $_.Message -match "update|servicing|installer|restart required|reboot required"
    }

    if ($update.Count -gt 0) {
        $findings += NewFinding `
            "LOW" 40 "Windows Update / installer activity" $update.Count `
            "Windows Update, servicing, setup, or installer activity was found." `
            "If it happened around the remote failure time, update may have caused high disk/CPU, service restart, or pending reboot." `
            "Check recent updates and pending reboot state."
    }

    foreach ($disk in $Snapshot.Disks) {
        if ($disk.FreePercent -lt 10) {
            $findings += NewFinding `
                "HIGH" 82 "Low disk space" 1 `
                "Drive $($disk.DeviceID) has less than 10 percent free space." `
                "Low C drive space can cause Windows freeze, profile load failure, update failure, and RDP black screen." `
                "Clean temp/log/dump files, increase disk size, or extend partition."
        }
    }

    foreach ($svcName in @("TermService","UmRdpService","ProfSvc")) {
        $svc = $Snapshot.Services | Where-Object { $_.Name -eq $svcName }
        if ($svc -and $svc.Status -ne "Running") {
            $findings += NewFinding `
                "CRITICAL" 88 "$svcName not running" 1 `
                "Service $svcName is not running." `
                "RDP or user session loading may be directly affected." `
                "Check option 2 to find why the service stopped or crashed."
        }
    }

    if ($findings.Count -eq 0) {
        $findings += NewFinding `
            "INFO" 10 "No clear evidence" 0 `
            "No clear critical log was found in the selected time range." `
            "If VPS was hard frozen but no log was written, root cause may be host node, hypervisor, storage freeze, or OS froze before writing event logs." `
            "Increase check hours or use option 2 and send detailed logs for deeper analysis."
    }

    $findings | Sort-Object Score -Descending
}

function PrintCompactAnalysis {
    param(
        [array]$Findings,
        [array]$Events,
        $Snapshot
    )

    Title "QUICK INFO"

    Write-Host "Computer       : $($Snapshot.ComputerName)"
    Write-Host "OS             : $($Snapshot.OS)"
    Write-Host "Last boot      : $($Snapshot.LastBoot)"
    Write-Host "Uptime         : $($Snapshot.Uptime)"
    Write-Host "RAM            : Free $($Snapshot.FreeRAMGB) GB / Total $($Snapshot.TotalRAMGB) GB, Free $($Snapshot.FreeRAMPercent)%"
    Write-Host "Check range    : Last $Hours hours"
    Write-Host "Events checked : $($Events.Count)"

    Write-Host "`nDisk:"
    $Snapshot.Disks | Format-Table -AutoSize

    Write-Host "RDP/User services:"
    $Snapshot.Services | Format-Table -AutoSize

    Title "TOP CONCLUSION"

    $top = $Findings | Select-Object -First 3

    foreach ($f in $top) {
        if ($f.Severity -eq "CRITICAL") {
            Bad "[$($f.Severity)] $($f.Group) - $($f.Count) warnings"
        } elseif ($f.Severity -eq "HIGH") {
            Warn "[$($f.Severity)] $($f.Group) - $($f.Count) warnings"
        } else {
            Write-Host "[$($f.Severity)] $($f.Group) - $($f.Count) warnings"
        }

        Write-Host "Meaning : $($f.Meaning)"
        Write-Host "Guess   : $($f.Guess)"
        Write-Host "Advice  : $($f.Advice)"
        Write-Host ""
    }

    Title "GROUPED WARNING TABLE"

    $Findings |
        Select-Object Severity, Score, Group, Count, Guess |
        Format-Table -Wrap

    Title "IMPORTANT TIME MARKS"

    $important = $Events | Where-Object {
        $_.EventId -in 41,6008,1001,129,153,51,55,7,11,2004,2019,2020,7009,7011,7022,7031,7034,4101,18,19,47
    } |
    Sort-Object TimeCreated -Descending |
    Select-Object -First 20 TimeCreated, EventId, Provider, Level, Message

    if ($important) {
        $important | Format-Table -Wrap
    } else {
        Good "No important critical time mark found."
    }
}

function RunAnalyze {
    Title "OPTION 1 - COMPACT ANALYSIS FOR VPS REMOTE ISSUE"

    if (-not (IsAdmin)) {
        Warn "Warning: Run PowerShell as Administrator to read all logs."
    }

    Write-Host "Checking last $Hours hours..."
    Write-Host "From: $StartTime"
    Write-Host "To  : $EndTime"

    $snapshot = GetSystemSnapshot
    $events = CollectRelatedEvents $StartTime
    $findings = AnalyzeCompact $events $snapshot

    PrintCompactAnalysis $findings $events $snapshot

    $reportText = @"
VPS REMOTE ISSUE SUMMARY
Generated: $(Get-Date)
Computer : $($snapshot.ComputerName)
Range    : Last $Hours hours
Start    : $StartTime
End      : $EndTime

==================== QUICK INFO ====================
Computer       : $($snapshot.ComputerName)
OS             : $($snapshot.OS)
Last boot      : $($snapshot.LastBoot)
Uptime         : $($snapshot.Uptime)
RAM            : Free $($snapshot.FreeRAMGB) GB / Total $($snapshot.TotalRAMGB) GB, Free $($snapshot.FreeRAMPercent)%
Events checked : $($events.Count)

==================== DISK ====================
$($snapshot.Disks | Format-Table -AutoSize | Out-String)

==================== SERVICES ====================
$($snapshot.Services | Format-Table -AutoSize | Out-String)

==================== FINDINGS ====================
$($findings | Format-List | Out-String)

==================== IMPORTANT TIMELINE ====================
$(($events | Where-Object {
    $_.EventId -in 41,6008,1001,129,153,51,55,7,11,2004,2019,2020,7009,7011,7022,7031,7034,4101,18,19,47
} | Sort-Object TimeCreated -Descending | Select-Object -First 30 | Format-Table TimeCreated, EventId, Provider, Level, Message -Wrap | Out-String -Width 320))
"@

    $reportText | Out-File $SummaryReport -Encoding UTF8

    Title "REPORT FILE"
    Good "Summary report: $SummaryReport"
}

function RunLogs {
    Title "OPTION 2 - EXPORT DETAILED LOGS FOR COPY"

    if (-not (IsAdmin)) {
        Warn "Warning: Run PowerShell as Administrator to read all logs."
    }

    Write-Host "Collecting detailed logs from last $Hours hours..."
    Write-Host "From: $StartTime"
    Write-Host "To  : $EndTime"

    $events = CollectRelatedEvents $StartTime

    Title "QUICK STATS"

    Write-Host "Total related events: $($events.Count)"

    Write-Host "`nBy Event ID:"
    $events |
        Group-Object EventId |
        Sort-Object Count -Descending |
        Select-Object Count, Name |
        Format-Table -AutoSize

    Write-Host "`nBy Provider:"
    $events |
        Group-Object Provider |
        Sort-Object Count -Descending |
        Select-Object -First 30 Count, Name |
        Format-Table -AutoSize

    Title "DETAILED LOGS"

    $text = $events |
        Sort-Object TimeCreated -Descending |
        Format-Table TimeCreated, LogName, Provider, EventId, Level, Message -Wrap |
        Out-String -Width 420

    Write-Host $text

    $text | Out-File $DetailReport -Encoding UTF8
    $events | Export-Csv $CsvReport -NoTypeInformation -Encoding UTF8

    Title "LOG FILES"
    Good "TXT: $DetailReport"
    Good "CSV: $CsvReport"
}

function AskHours {
    $h = Read-Host "Enter hours to check, press Enter to use default [$Hours]"
    if (-not [string]::IsNullOrWhiteSpace($h)) {
        $script:Hours = [int]$h
        $script:StartTime = (Get-Date).AddHours(-$script:Hours)
        $script:EndTime = Get-Date
    }
}

function ShowMenu {
    while ($true) {
        Title "VPS REMOTE ISSUE CHECKER LITE"

        Write-Host "1. Check related logs, group warnings, and guess root cause"
        Write-Host "2. Export detailed logs in custom hours for copy"
        Write-Host "0. Exit"

        $choice = Read-Host "Choose option"

        switch ($choice) {
            "1" {
                AskHours
                RunAnalyze
            }
            "2" {
                AskHours
                RunLogs
            }
            "0" {
                break
            }
            default {
                Warn "Invalid option."
            }
        }
    }
}

switch ($Mode) {
    "Analyze" {
        RunAnalyze
    }
    "Logs" {
        RunLogs
    }
    default {
        ShowMenu
    }
}
