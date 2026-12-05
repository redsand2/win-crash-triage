# Read-only evidence collector for a misbehaving Windows program (crash, hang, slow, vanished).
# Changes nothing on the machine. ASCII only: Windows PowerShell 5.1.
param(
    [string]$ProcessName = '',   # e.g. 'notepad' (with or without .exe)
    [string]$At = '',            # local time of the incident, e.g. '2025-01-15 14:30'
    [int]$Minutes = 10,          # half-width of the window around -At
    [int]$Days = 14,             # look-back for crash history
    [string]$PackageName = '',   # MSIX package name; it often differs from the exe name
    [string]$ProfilePath = '',   # profile of the user who saw the crash, if not this account
    [switch]$Save,               # write the report to a new UTF-8 file instead of the console
    [string]$OutDir = '',        # where -Save writes
    [string]$SysmonFile = '',    # exported .evtx, for reading Sysmon records without admin
    [switch]$Inner               # used by the script itself: unmasked pass
)
$ErrorActionPreference = 'Stop'

# Best effort only: removes the usual shapes of secrets and personal names from free text.
function Hide-Private([string]$text) {
    $text = $text -replace '(?i)(password|passwd|pwd|secret|token|api[_-]?key|authorization)(["'']?\s*[=:]\s*)(bearer\s+|basic\s+)?[^\s&;,"'']+', '$1$2<hidden>'
    $text = $text -replace '(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}', '$1 <hidden>'
    $text = $text -replace '(?i)\b([a-z][a-z0-9+.-]*://)[^/\s:@]+:[^/\s@]+@', '$1<hidden>@'
    $text = $text -replace '(?i)(https?://[^\s?"'']+)\?[^\s"'']+', '$1?<hidden>'
    $text = $text -replace '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}', '<email>'
    $text = $text -replace '(?i)([A-Z]:\\Users\\)(?!Public\\|Default\\)[^\\\r\n"'']+', '$1<user>'
    $text -replace '\b(?=[A-Za-z0-9_+/=]*[0-9])(?=[A-Za-z0-9_+/=]*[A-Za-z])[A-Za-z0-9_+/=]{32,}', '<long-value>'
}
# Event messages are localized; without this they can arrive garbled.
try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch { }
# Every run of the file goes through Hide-Private, saved or not.
if ($PSCommandPath -and -not $Inner) {
    $rest = @{} + $PSBoundParameters
    $rest.Remove('Save'); $rest.Remove('OutDir')
    if (-not $Save) {
        & $PSCommandPath @rest -Inner | ForEach-Object { Hide-Private "$_" }
        return
    }
    # The folder name is Korean for "diagnosis log"; built from code points to keep this file ASCII.
    if (-not $OutDir) { $OutDir = Join-Path $env:USERPROFILE (-join [char[]](0xC9C4, 0xB2E8, 0xAE30, 0xB85D)) }
    $null = New-Item -ItemType Directory -Force -Path $OutDir
    $report = Join-Path $OutDir ('collect-{0:yyyyMMdd-HHmmss-fff}-{1}.txt' -f (Get-Date), $PID)
    # Written here rather than piped by the caller: no shell syntax or code page in between.
    & $PSCommandPath @rest -Inner | ForEach-Object { Hide-Private "$_" } | Out-File -LiteralPath $report -Encoding utf8 -NoClobber
    "saved=$report"   # not masked: the caller has to open this file
    "complete=$([bool](Select-String -LiteralPath $report -Pattern '^=== done ===' -Quiet))"
    return
}
$name = $ProcessName -replace '\.exe$', ''
$since = (Get-Date).AddDays(-$Days)
if (-not $ProfilePath) { $ProfilePath = $env:USERPROFILE }
$scanCap = 20000

function Section($title) { "`n=== $title ===" }

# "(none)" = queried and empty. "(QUERY FAILED)" = unknown, never read it as empty.
function Events($filter, $match, $max) {
    try { $ev = @(Get-WinEvent -FilterHashtable $filter -MaxEvents $scanCap) }
    catch {
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { '(none)' }
        else { "(QUERY FAILED) $($_.Exception.Message)" }
        return
    }
    $scanned = $ev.Count
    $cut = $scanned -ge $scanCap
    if ($match) { $ev = @($ev | Where-Object { $_.Message -match [regex]::Escape($match) }) }
    if ($cut) { "(TRUNCATED at $scanCap events: older ones were not read, narrow with -Days or -At)" }
    if ($ev.Count -eq 0) {
        if ($cut) { '(UNKNOWN: no match in the part that was read)' } else { "(none; scanned $scanned)" }
        return
    }
    # Windows re-logs the same WER report on every upload retry. Collapse only those;
    # every other event is a separate occurrence and keeps its own time.
    $groups = @($ev | Group-Object {
        if ($_.ProviderName -eq 'Windows Error Reporting' -and $_.Id -eq 1001) { "wer|$($_.Message)" }
        else { "rec|$($_.LogName)|$($_.RecordId)" }
    })
    "(matched $($ev.Count) of $scanned scanned, $($groups.Count) distinct, showing up to $max)"
    # Newest first before cutting: Group-Object orders by key, which can drop the latest incident.
    $groups | Sort-Object { ($_.Group | ForEach-Object { $_.TimeCreated } | Measure-Object -Minimum).Minimum } -Descending |
        Select-Object -First $max | ForEach-Object {
        $times = @($_.Group | ForEach-Object { $_.TimeCreated } | Sort-Object)
        $e = $_.Group[0]
        $msg = Hide-Private ("$($e.Message)" -replace '\s+', ' ')
        if ($msg.Length -gt 500) { $msg = $msg.Substring(0, 500) + '...' }
        $rep = ''
        if ($_.Count -gt 1) { $rep = ' (re-logged x{0}, last {1:MM-dd HH:mm})' -f $_.Count, $times[-1] }
        '{0:yyyy-MM-dd HH:mm:ss}{1} id={2} rec={3} [{4}] {5}' -f $times[0], $rep, $e.Id, $e.RecordId, $e.ProviderName, $msg
    }
}

# Walk parent -> child links. Items need Key, ParentKey, Start; roots are given by key.
# A child older than its "parent" means the parent id was reused, so it is skipped.
function Get-Descendants($items, $rootKeys) {
    $byParent = @{}
    foreach ($i in $items) {
        $k = "$($i.ParentKey)"
        if (-not $byParent.ContainsKey($k)) { $byParent[$k] = New-Object System.Collections.ArrayList }
        [void]$byParent[$k].Add($i)
    }
    $byKey = @{}
    foreach ($i in $items) { $byKey["$($i.Key)"] = $i }
    $seen = @{}
    $stack = New-Object System.Collections.Stack
    foreach ($r in $rootKeys) { $stack.Push(@("$r", 0)) }
    while ($stack.Count) {
        $cur = $stack.Pop(); $key = $cur[0]; $depth = $cur[1]
        foreach ($c in @($byParent[$key])) {
            if ($null -eq $c -or $seen.ContainsKey("$($c.Key)")) { continue }
            $parent = $byKey[$key]
            if ($parent -and $parent.Start -and $c.Start -and $c.Start -lt $parent.Start) { continue }
            $seen["$($c.Key)"] = $true
            [pscustomobject]@{ Depth = $depth + 1; Item = $c }
            $stack.Push(@("$($c.Key)", ($depth + 1)))
        }
    }
}

Section 'host'
try {
    $os = Get-CimInstance Win32_OperatingSystem
    "os=$($os.Caption) build=$($os.BuildNumber)"
    "boot=$($os.LastBootUpTime) now=$(Get-Date)"
    "freeMemMB=$([int]($os.FreePhysicalMemory / 1024)) totalMemMB=$([int]($os.TotalVisibleMemorySize / 1024))"
} catch { "(QUERY FAILED) $($_.Exception.Message)" }
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
"admin=$admin"
Get-PSDrive -PSProvider FileSystem | Where-Object { $_.Used -ne $null } |
    ForEach-Object { 'drive {0}: freeGB={1:N1}' -f $_.Name, ($_.Free / 1GB) }

Section "app crash/hang events (Application 1000,1001,1002,1026), $Days days"
Events @{LogName='Application'; Id=1000,1001,1002,1026; StartTime=$since} $name 40

Section "crash/hang events of ANY program (child processes crash under their own names), $Days days"
Events @{LogName='Application'; Id=1000,1002,1026; StartTime=$since} '' 40

Section "system events: power loss, bugcheck, low memory, GPU reset, hardware, $Days days"
Events @{LogName='System'; Id=41,6008,4101; StartTime=$since} '' 30
# id 2004 is shared by unrelated providers, so filter by provider.
Events @{LogName='System'; ProviderName='Microsoft-Windows-Resource-Exhaustion-Detector'; StartTime=$since} '' 10
Events @{LogName='System'; ProviderName='Microsoft-Windows-WER-SystemErrorReporting'; StartTime=$since} '' 10
Events @{LogName='System'; ProviderName='Microsoft-Windows-WHEA-Logger'; StartTime=$since} '' 10

Section "storage errors (disk, Ntfs), $Days days"
Events @{LogName='System'; ProviderName='disk'; Level=1,2,3; StartTime=$since} '' 10
Events @{LogName='System'; ProviderName='Ntfs'; Level=1,2; StartTime=$since} '' 10

Section 'top processes now (CPU percent over 3 seconds, then memory)'
try {
    $cores = [Environment]::ProcessorCount
    $t0 = @{}
    foreach ($p0 in Get-Process) { try { $t0[$p0.Id] = $p0.TotalProcessorTime.TotalSeconds } catch { } }
    Start-Sleep -Seconds 3
    $now = @(Get-Process)
    $now | ForEach-Object {
        $sec = $null
        try { $sec = $_.TotalProcessorTime.TotalSeconds } catch { }
        if ($null -ne $sec -and $t0.ContainsKey($_.Id)) {
            [pscustomobject]@{ Id = $_.Id; Name = $_.ProcessName; Cpu = [math]::Round(($sec - $t0[$_.Id]) / 3 / $cores * 100, 1) }
        }
    } | Sort-Object Cpu -Descending | Select-Object -First 8 | ForEach-Object { 'cpu {0}% pid={1} {2}' -f $_.Cpu, $_.Id, $_.Name }
    $now | Sort-Object WorkingSet64 -Descending | Select-Object -First 8 | ForEach-Object { 'mem {0}MB pid={1} {2}' -f [int]($_.WorkingSet64 / 1MB), $_.Id, $_.ProcessName }
    '(processes whose CPU time cannot be read without admin are missing from the CPU list)'
} catch { "(QUERY FAILED) $($_.Exception.Message)" }

Section "MSIX activation failures (AppModel-Runtime id 6), $Days days"
"package filter: $(if ($PackageName) { $PackageName } else { '(none, showing all packages)' })"
Events @{LogName='Microsoft-Windows-AppModel-Runtime/Admin'; Id=6; StartTime=$since} $PackageName 10

Section "Defender detections, $Days days"
Events @{LogName='Microsoft-Windows-Windows Defender/Operational'; Id=1116,1117; StartTime=$since} '' 10

Section 'dump and report folders (newest 15 each)'
"profile queried: $ProfilePath"
if (-not (Test-Path -LiteralPath "$ProfilePath\AppData\Local" -ErrorAction SilentlyContinue)) {
    '(QUERY FAILED) cannot read that profile: its WER and CrashDumps entries below are unknown'
}
$folders = @(
    "$env:ProgramData\Microsoft\Windows\WER\ReportArchive",
    "$env:ProgramData\Microsoft\Windows\WER\ReportQueue",
    "$ProfilePath\AppData\Local\Microsoft\Windows\WER\ReportArchive",
    "$ProfilePath\AppData\Local\Microsoft\Windows\WER\ReportQueue",
    "$ProfilePath\AppData\Local\CrashDumps",
    "$env:SystemRoot\Minidump",
    "$env:SystemRoot\LiveKernelReports\WATCHDOG"
)
foreach ($f in $folders) {
    "-- $f"
    try {
        if (-not (Test-Path -LiteralPath $f)) { '(folder absent)'; continue }
        $items = @(Get-ChildItem -LiteralPath $f -Force)
        if ($name -and $f -notlike "$env:SystemRoot\*") { $items = @($items | Where-Object { $_.Name -like "*$name*" }) }
        if ($items.Count -eq 0) { '(none)'; continue }
        $items | Sort-Object LastWriteTime -Descending | Select-Object -First 15 |
            ForEach-Object { '{0:yyyy-MM-dd HH:mm:ss} {1}' -f $_.LastWriteTime, $_.Name }
    } catch { "(QUERY FAILED) $($_.Exception.Message)" }
}

Section 'WER LocalDumps setting'
$ld = 'HKLM:\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps'
try {
    if (Test-Path $ld) {
        Get-ItemProperty $ld | Select-Object DumpFolder, DumpType, DumpCount | Format-List | Out-String
        Get-ChildItem $ld | ForEach-Object { "per-app: $($_.PSChildName)" }
    } else { '(not configured)' }
} catch { "(QUERY FAILED) $($_.Exception.Message)" }

Section 'recorders already present'
$svc = @(Get-Service -Name 'Sysmon*' -ErrorAction SilentlyContinue)
if ($svc.Count) { $svc | ForEach-Object { "service $($_.Name)=$($_.Status)" } } else { 'no service named Sysmon*' }
# The channel can hold records even when no such service is found, so ask it directly.
$sysmonLog = 'Microsoft-Windows-Sysmon/Operational'
$sysmonState = 'present'
$sysmonSource = @{ LogName = $sysmonLog }
if ($SysmonFile) { $sysmonSource = @{ Path = $SysmonFile } }
try { if (-not $SysmonFile) { $null = Get-WinEvent -ListLog $sysmonLog } }
catch {
    if ($_.FullyQualifiedErrorId -like 'NoMatchingLogsFound*') { $sysmonState = 'absent' }
    else { $sysmonState = "unknown: $($_.Exception.Message)" }
}
"sysmon channel: $sysmonState"

if ($name) {
    Section "running processes named $name"
    $p = @(Get-Process -Name $name -ErrorAction SilentlyContinue)
    if ($p.Count -eq 0) { '(none running)' }
    else {
        $p | Select-Object -First 30 | ForEach-Object {
            $start = try { $_.StartTime } catch { '?' }
            'pid={0} start={1} wsMB={2} path={3}' -f $_.Id, $start, [int]($_.WorkingSet64 / 1MB), $_.Path
        }
    }
}

if ($name) {
    # Command lines are left out on purpose: they often carry tokens.
    Section "live process tree under $name (running right now only; exited processes are not here)"
    try {
        $all = @(Get-CimInstance Win32_Process | ForEach-Object {
            [pscustomobject]@{ Key = [int]$_.ProcessId; ParentKey = [int]$_.ParentProcessId
                Start = $_.CreationDate; Name = $_.Name; Path = $_.ExecutablePath }
        })
        $roots = @($all | Where-Object { $_.Name -eq "$name.exe" })
        if ($roots.Count -eq 0) { '(none running)' }
        else {
            $kids = @(Get-Descendants $all @($roots | ForEach-Object { $_.Key }) |
                Where-Object { $_.Item.Name -ne "$name.exe" })
            "roots named $name.exe: $($roots.Count); descendants with other names: $($kids.Count)"
            $kids | Select-Object -First 80 | ForEach-Object {
                'depth={0} pid={1} ppid={2} start={3:MM-dd HH:mm:ss} {4} {5}' -f $_.Depth, $_.Item.Key, $_.Item.ParentKey, $_.Item.Start, $_.Item.Name, $_.Item.Path
            }
        }
        Section 'running processes whose parent has exited (outside the Windows folder; owner unknown)'
        $alive = @{}
        foreach ($p0 in $all) { $alive[$p0.Key] = $p0 }
        $orphans = @($all | Where-Object {
            $_.Path -and $_.Path -notlike "$env:SystemRoot\*" -and
            (-not $alive.ContainsKey($_.ParentKey) -or $alive[$_.ParentKey].Start -gt $_.Start)
        })
        "count=$($orphans.Count)"
        $orphans | Sort-Object Start -Descending | Select-Object -First 30 | ForEach-Object {
            'pid={0} ppid={1} start={2:MM-dd HH:mm:ss} {3} {4}' -f $_.Key, $_.ParentKey, $_.Start, $_.Name, $_.Path
        }
    } catch { "(QUERY FAILED) $($_.Exception.Message)" }
}

if ($At) {
    $t = [datetime]$At
    $from = $t.AddMinutes(-$Minutes); $to = $t.AddMinutes($Minutes)
    Section "window $from .. $to : Application (levels 1-3)"
    Events @{LogName='Application'; Level=1,2,3; StartTime=$from; EndTime=$to} '' 60
    Section 'window: System (levels 1-3)'
    Events @{LogName='System'; Level=1,2,3; StartTime=$from; EndTime=$to} '' 60
    Section 'window: Sysmon (1=create 5=exit 10=access)'
    if ($sysmonState -eq 'absent') { '(not recorded: no sysmon channel)' }
    else {
        # Never print the event message: process-create records carry the whole command line.
        try {
            $win = @(Get-WinEvent -FilterHashtable ($sysmonSource + @{Id=1,5,10; StartTime=$from; EndTime=$to}) -MaxEvents $scanCap)
            if ($win.Count -ge $scanCap) { "(TRUNCATED at $scanCap events)" }
            $lines = New-Object System.Collections.ArrayList
            foreach ($e in $win) {
                $d = @{}
                foreach ($n0 in ([xml]$e.ToXml()).Event.EventData.Data) { $d[$n0.Name] = $n0.'#text' }
                $who = "$($d.Image) $($d.ParentImage) $($d.SourceImage) $($d.TargetImage)"
                if ($name -and $who -notmatch [regex]::Escape($name)) { continue }
                $what = if ($e.Id -eq 10) { "source=$($d.SourceImage) target=$($d.TargetImage) access=$($d.GrantedAccess)" }
                        else { "pid=$($d.ProcessId) image=$($d.Image) parent=$($d.ParentImage) ppid=$($d.ParentProcessId)" }
                [void]$lines.Add(('{0:yyyy-MM-dd HH:mm:ss} id={1} {2}' -f $e.TimeCreated, $e.Id, $what))
                if ($lines.Count -ge 80) { break }
            }
            if ($lines.Count) { $lines } else { "(none; scanned $($win.Count))" }
        } catch {
            if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { '(none)' }
            else { "(QUERY FAILED) $($_.Exception.Message)" }
        }
    }

    if ($name) {
        Section "recorded process tree under $name (sysmon create/exit, 24h before the window end)"
        if ($sysmonState -eq 'absent') {
            '(not recorded: no sysmon channel, so children that already exited cannot be listed)'
        } else {
            try {
                $recs = @(Get-WinEvent -FilterHashtable ($sysmonSource + @{Id=1,5; StartTime=$to.AddHours(-24); EndTime=$to}) -MaxEvents $scanCap)
                if ($recs.Count -ge $scanCap) { "(TRUNCATED at $scanCap events: the tree below is incomplete)" }
                $made = New-Object System.Collections.ArrayList; $ended = @{}
                foreach ($e in $recs) {
                    $d = @{}
                    foreach ($n0 in ([xml]$e.ToXml()).Event.EventData.Data) { $d[$n0.Name] = $n0.'#text' }
                    if ($e.Id -eq 5) { $ended[$d.ProcessGuid] = $e.TimeCreated; continue }
                    [void]$made.Add([pscustomobject]@{ Key = $d.ProcessGuid; ParentKey = $d.ParentProcessGuid; Start = $e.TimeCreated
                        ProcId = $d.ProcessId; Image = $d.Image; ParentImage = $d.ParentImage })
                }
                # The app itself may have started before the 24h: take parents by image name too.
                $rootKeys = @($made | Where-Object { $_.Image -like "*\$name.exe" } | ForEach-Object { $_.Key })
                $rootKeys += @($made | Where-Object { $_.ParentImage -like "*\$name.exe" } | ForEach-Object { $_.ParentKey })
                $rootKeys = @($rootKeys | Sort-Object -Unique)
                $tree = @(Get-Descendants $made $rootKeys | Where-Object { $_.Item.Image -notlike "*\$name.exe" })
                "create records read: $($made.Count); descendants with other names: $($tree.Count) (only what the sysmon config records)"
                $tree | Sort-Object { $_.Item.Start } -Descending | Select-Object -First 80 | ForEach-Object {
                    $end = if ($ended.ContainsKey($_.Item.Key)) { '{0:HH:mm:ss}' -f $ended[$_.Item.Key] } else { 'no exit record' }
                    'depth={0} pid={1} start={2:MM-dd HH:mm:ss} end={3} {4}' -f $_.Depth, $_.Item.ProcId, $_.Item.Start, $end, $_.Item.Image
                }
            } catch {
                if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { '(none)' }
                else { "(QUERY FAILED) $($_.Exception.Message)" }
            }
        }
    }
}
"`n=== done ==="
