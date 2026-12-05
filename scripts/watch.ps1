# Records a program and its children until it is told to stop. Installs nothing.
# Writes only inside -OutDir. Command lines are never recorded (they can hold passwords).
# One command form works from any shell (PowerShell, cmd, bash):
#   powershell -NoProfile -ExecutionPolicy Bypass -File watch.ps1 -Start -ProcessName x
#   ... -Status        ... -Stop
# Without a switch it runs the recording loop itself. ASCII only: Windows PowerShell 5.1.
param(
    [string]$ProcessName = '',
    [switch]$Start,
    [switch]$Status,
    [switch]$Stop,
    [switch]$SameSession,         # start as a normal child so window hangs can be seen
    [string]$OutDir = '',
    [int]$IntervalSeconds = 5,
    [double]$Hours = 72,
    [double]$MaxMB = 200           # disk cap for both files together; oldest rows go first
)
$ErrorActionPreference = 'Stop'
try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch { }
$name = $ProcessName -replace '\.exe$', ''
# The folder name is Korean for "diagnosis log"; built from code points to keep this file ASCII.
if (-not $OutDir) { $OutDir = Join-Path $env:USERPROFILE (-join [char[]](0xC9C4, 0xB2E8, 0xAE30, 0xB85D)) }
$OutDir = $OutDir.TrimEnd('\')
# -Status and -Stop only read: they must not create the folder.
if (-not ($Status -or $Stop)) { $null = New-Item -ItemType Directory -Force -Path $OutDir }
$csv = Join-Path $OutDir 'watch.csv'
$old = Join-Path $OutDir 'watch.old.csv'
$stopFile = Join-Path $OutDir 'watch.stop'
$pidFile = Join-Path $OutDir 'watch.pid'
$header = 'time,kind,pid,ppid,name,cpu_pct,mem_mb,responding,exit'

# The recorder that owns this folder, or $null. Start time guards against a reused pid.
function Get-Running {
    if (-not (Test-Path -LiteralPath $pidFile)) { return $null }
    try {
        $f = (Get-Content -LiteralPath $pidFile -TotalCount 1) -split ',', 3
        $p = Get-Process -Id ([int]$f[0])
        if ("$($p.StartTime.Ticks)" -ne $f[1]) { return $null }
        return [pscustomobject]@{ Id = [int]$f[0]; Target = $f[2]; Process = $p }
    } catch { return $null }
}

# Only the newest rows: reading 200 MB on every status check would take minutes.
function Get-Rows([int]$tail = 20000) {
    foreach ($f in @($old, $csv)) {
        if (Test-Path -LiteralPath $f) { Get-Content -LiteralPath $f -Encoding UTF8 -Tail $tail }
    }
}

function Show-Status {
    $r = Get-Running
    if ($r) { "running=yes pid=$($r.Id) target=$($r.Target)" } else { 'running=no' }
    if ($r) {
        $mine = (Get-Process -Id $r.Id -ErrorAction SilentlyContinue).SessionId
        $desk = (Get-Process -Name explorer -ErrorAction SilentlyContinue | Select-Object -First 1).SessionId
        if ($null -ne $desk -and $mine -eq $desk) { 'window_hang_visible=yes' }
        else { 'window_hang_visible=no (empty responding values mean unknown; -Stop then -Start -SameSession)' }
    }
    $rows = @(Get-Rows | Where-Object { $_ -match '^\d{4}-' })
    if ($rows.Count -eq 0) { 'rows=0'; return }
    "first_row=$(($rows[0] -split ',')[0])"
    "last_row=$(($rows[-1] -split ',')[0]) now=$('{0:yyyy-MM-dd HH:mm:ss}' -f (Get-Date))"
    # Count only the current run: rows after the last watch-start.
    $from = 0
    for ($i = $rows.Count - 1; $i -ge 0; $i--) { if ($rows[$i] -match ',watch-start,') { $from = $i; break } }
    $run = @($rows[$from..($rows.Count - 1)])
    "target_seen=$(@($run | Where-Object { $_ -match ',(appeared|sample),' }).Count) (0 means the program is not being recorded: wrong name or not running)"
    "errors=$(@($run | Where-Object { $_ -match ',error,' }).Count)"
    "dropped_rows_reports=$(@($run | Where-Object { $_ -match ',dropped,' }).Count) (rows could not be written: that stretch is unknown)"
}

if ($Status) { Show-Status; exit 0 }

if ($Stop) {
    $r = Get-Running
    if (-not $r) { 'running=no (nothing to stop)'; exit 0 }
    $null = New-Item -ItemType File -Force -Path $stopFile
    if ($r.Process.WaitForExit(($IntervalSeconds + 60) * 1000)) { "stopped pid=$($r.Id)"; exit 0 }
    "STILL RUNNING pid=$($r.Id): not confirmed stopped"
    exit 1
}

if (-not $name -or $name -match '["\\/]') { 'ERROR: -ProcessName must be a plain program name'; exit 2 }
$running = Get-Running

if ($Start) {
    if ($running) {
        "already-running pid=$($running.Id) target=$($running.Target) (use -Stop first to change the target)"
        exit 0
    }
    $inv = [Globalization.CultureInfo]::InvariantCulture   # "0,5" would break the child
    $cmd = 'powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "{0}" -ProcessName "{1}" -OutDir "{2}" -IntervalSeconds {3} -Hours {4} -MaxMB {5}' -f $PSCommandPath, $name, $OutDir, $IntervalSeconds, $Hours.ToString($inv), $MaxMB.ToString($inv)
    # Created through WMI so it is not a child of the caller: an AI agent that cleans up
    # its own process tree after a command would otherwise take the recorder with it.
    if ($SameSession) {
        $child = Start-Process powershell.exe -WindowStyle Hidden -PassThru -ArgumentList ($cmd -replace '^powershell\.exe ', '')
        $childId = $child.Id
    } else {
        $si = New-CimInstance -ClassName Win32_ProcessStartup -ClientOnly -Property @{ ShowWindow = [uint16]0 }
        $res = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = $cmd; ProcessStartupInformation = $si }
        if ($res.ReturnValue -ne 0) { "ERROR: could not start (code $($res.ReturnValue))"; exit 1 }
        $childId = [int]$res.ProcessId
    }
    # Ready means: this very process owns the folder and has written one full sample.
    $ready = $false
    $deadline = (Get-Date).AddSeconds(60)
    while (-not $ready -and (Get-Date) -lt $deadline) {
        Start-Sleep -Seconds 2
        $r = Get-Running
        if (-not $r -or $r.Id -ne $childId) { continue }
        $mine = $false
        foreach ($row in @(Get-Rows 3000)) {
            if ($row -match ",watch-start,$childId,") { $mine = $true }
            elseif ($mine -and $row -match ',free-mem-mb,') { $ready = $true; break }
        }
    }
    Show-Status
    if ($ready) { exit 0 }
    'ERROR: not confirmed recording (another start may have won, or nothing could be written)'
    exit 1
}

# ---- recording loop ----
# One recorder per folder, held for its whole life. A file handle works across
# Windows sessions, and the system releases it however the process ends.
try { $lock = [IO.File]::Open((Join-Path $OutDir 'watch.lock'), 'OpenOrCreate', 'ReadWrite', 'None') }
catch { 'already-running'; exit 0 }
if (Test-Path -LiteralPath $stopFile) { Remove-Item -LiteralPath $stopFile }
Set-Content -LiteralPath $pidFile -Value ('{0},{1},{2}' -f $PID, (Get-Process -Id $PID).StartTime.Ticks, $name) -Encoding UTF8

function Row($kind, $procId, $ppid, $pname, $cpu, $ws, $resp, $exit) {
    $line = '{0:yyyy-MM-dd HH:mm:ss},{1},{2},{3},"{4}",{5},{6},{7},{8}' -f (Get-Date), $kind, $procId, $ppid, ($pname -replace '"', "'"), $cpu, $ws, $resp, $exit
    # A reader (an editor, a virus scanner) may hold the file for a moment.
    for ($try = 1; $try -le 5; $try++) {
        try {
            if ($script:dropped) {
                Add-Content -LiteralPath $csv -Value ('{0:yyyy-MM-dd HH:mm:ss},dropped,,,"{1} rows lost",,,,' -f (Get-Date), $script:dropped) -Encoding UTF8
                $script:dropped = 0
            }
            Add-Content -LiteralPath $csv -Value $line -Encoding UTF8; return
        }
        catch { Start-Sleep -Milliseconds 200 }
    }
    $script:dropped++
}
$script:dropped = 0

if (-not (Test-Path -LiteralPath $csv)) { Set-Content -LiteralPath $csv -Value $header -Encoding UTF8 }
Row 'watch-start' $PID '' $name '' '' '' ''

$cores = [Environment]::ProcessorCount
$deadline = (Get-Date).AddHours($Hours)
$tracked = @{}    # pid -> info about a process of the target tree
$prevCpu = @{}    # pid -> total processor seconds at the previous tick
$prevAt = $null
$why = 'time-limit'

while ((Get-Date) -lt $deadline) {
    if (Test-Path -LiteralPath $stopFile) { $why = 'stop-file'; break }
    try {
        # Rotate instead of stopping: the user may wait days for the problem to come back.
        if ((Get-Item -LiteralPath $csv).Length -gt ($MaxMB * 1MB / 2)) {
            Move-Item -LiteralPath $csv -Destination $old -Force
            Set-Content -LiteralPath $csv -Value $header -Encoding UTF8
            Row 'rotated' $PID '' $name '' '' '' ''
        }
        $now = Get-Date
        $all = @(Get-CimInstance Win32_Process)
        $procs = @{}
        foreach ($p in @(Get-Process)) { $procs[[int]$p.Id] = $p }
        $alive = @{}
        foreach ($c in $all) { $alive[[int]$c.ProcessId] = $c }

        # target tree first, while parents that just exited are still remembered
        $inTree = @{}
        foreach ($c in $all) { if ($c.Name -eq "$name.exe") { $inTree[[int]$c.ProcessId] = $true } }
        foreach ($k in @($tracked.Keys)) {
            if ($alive.ContainsKey($k) -and $alive[$k].CreationDate -eq $tracked[$k].Created) { $inTree[$k] = $true }
        }
        do {
            $added = 0
            foreach ($c in $all) {
                $id = [int]$c.ProcessId; $par = [int]$c.ParentProcessId
                if ($inTree.ContainsKey($id)) { continue }
                # A child older than its "parent" means the parent id was reused.
                $fromLive = $inTree.ContainsKey($par) -and $c.CreationDate -ge $alive[$par].CreationDate
                $fromExited = $tracked.ContainsKey($par) -and $c.CreationDate -ge $tracked[$par].Created -and
                    (-not $alive.ContainsKey($par) -or $c.CreationDate -lt $alive[$par].CreationDate)
                if (-not ($fromLive -or $fromExited)) { continue }
                $inTree[$id] = $true; $added++
            }
        } while ($added)

        # gone: the exit code is readable only if a handle was taken while it was alive
        foreach ($k in @($tracked.Keys)) {
            $was = $tracked[$k]
            if ($alive.ContainsKey($k) -and $alive[$k].CreationDate -eq $was.Created) { continue }
            $code = ''
            try { if ($was.Proc.HasExited -and $null -ne $was.Proc.ExitCode) { $code = '0x{0:X8}' -f $was.Proc.ExitCode } } catch { }
            Row 'gone' $k $was.Parent $was.Name '' '' '' $code
            $tracked.Remove($k); $prevCpu.Remove($k)
        }

        # do not record the recorder if the target happens to be powershell
        $inTree.Remove([int]$PID)

        $secs = 0
        if ($prevAt) { $secs = ($now - $prevAt).TotalSeconds }
        $usage = @{}
        foreach ($id in $procs.Keys) {
            $total = $null
            try { $total = $procs[$id].TotalProcessorTime.TotalSeconds } catch { }
            if ($null -ne $total) {
                if ($secs -gt 0 -and $prevCpu.ContainsKey($id)) {
                    $usage[$id] = [math]::Max(0, [math]::Round(($total - $prevCpu[$id]) / $secs / $cores * 100, 1))
                }
                $prevCpu[$id] = $total
            }
        }
        $prevAt = $now

        $seen = 0
        foreach ($id in $inTree.Keys) {
            if (-not $alive.ContainsKey($id) -or -not $procs.ContainsKey($id)) { continue }
            $c = $alive[$id]; $p = $procs[$id]
            if (-not $tracked.ContainsKey($id)) {
                try { $null = $p.Handle } catch { }
                $tracked[$id] = [pscustomobject]@{ Proc = $p; Created = $c.CreationDate; Name = $c.Name; Parent = [int]$c.ParentProcessId }
                Row 'appeared' $id $c.ParentProcessId $c.Name '' '' '' ''
            }
            $resp = ''
            if ($p.MainWindowHandle -ne 0) { $resp = $p.Responding }
            Row 'sample' $id $c.ParentProcessId $c.Name $usage[$id] ([int]($p.WorkingSet64 / 1MB)) $resp ''
            $seen++
        }
        if ($seen -eq 0) { Row 'no-target' '' '' $name '' '' '' '' }

        $usage.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 5 | ForEach-Object {
            if ($procs.ContainsKey($_.Key)) {
                Row 'top-cpu' $_.Key '' $procs[$_.Key].ProcessName $_.Value ([int]($procs[$_.Key].WorkingSet64 / 1MB)) '' ''
            }
        }
        $os = Get-CimInstance Win32_OperatingSystem
        Row 'free-mem-mb' '' '' '' '' ([int]($os.FreePhysicalMemory / 1024)) '' ''
    } catch {
        Row 'error' '' '' ($_.Exception.Message -replace '[\r\n,]+', ' ') '' '' '' ''
    }
    Start-Sleep -Seconds $IntervalSeconds
}
Row 'watch-stop' $PID '' $why '' '' '' ''
Remove-Item -LiteralPath $pidFile -ErrorAction SilentlyContinue
if (Test-Path -LiteralPath $stopFile) { Remove-Item -LiteralPath $stopFile }
