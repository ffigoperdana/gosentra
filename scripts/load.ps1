# Measures gosentra under load: simulated agents send lines at a steady rate to
# gosentra and VictoriaLogs, which have the CPUs and the memory that they are to
# get on the server. Exits 0 only if every check at the end passes, the most
# important of which is that gosentra loses no line. How many lines real agents
# would lose is another question: the simulated ones keep all that they cannot
# send, see tests/loadgen/src/agent.rs.
#
# -Outage stops VictoriaLogs for a minute in the middle. What a run leaves behind
# is in tests/load/.out/.
param(
    [ValidateRange(1, 720)][int]$Minutes = 10,
    [switch]$Outage,
    [ValidateRange(1, 999)][int]$Agents = 50,
    # Lines per second, of all agents together.
    [ValidateRange(1, 100000)][int]$Rate = 500,
    # For everything after the images are built.
    [int]$TimeoutSeconds = 60 * $Minutes + 600
)

. (Join-Path $PSScriptRoot 'docker-jobs.ps1')

if ($Outage -and $Minutes -lt 2) {
    Write-Host 'load: -Outage needs at least -Minutes 2'
    exit 1
}

$root = Split-Path -Parent $PSScriptRoot
$out = Join-Path $root 'tests\load\.out'
# -p, because COMPOSE_PROJECT_NAME would override the project.
$compose = 'compose', '-p', 'gosentra-load', '-f', (Join-Path $root 'tests\load\compose.yml')

# Runs in a job. Prints the measurements and fails if a check does.
$runLoad = {
    param([string]$Out, [string[]]$Compose, [int]$Seconds, [bool]$Outage, [int]$Agents, [int]$Rate)

    # A measurement that went wrong must not pass.
    $ErrorActionPreference = 'Stop'
    # Numbers with a decimal point, whatever the language of Windows is.
    [Threading.Thread]::CurrentThread.CurrentCulture = [Globalization.CultureInfo]::InvariantCulture
    $outageSeconds = 60

    # Returns what docker prints on either stream. PowerShell makes error records
    # of the lines on stderr; "$_" is their text.
    function Invoke-Docker {
        $ErrorActionPreference = 'Continue'
        $output = docker @args 2>&1 | ForEach-Object { "$_" }
        if ($LASTEXITCODE -ne 0) {
            throw "docker $args failed with exit code ${LASTEXITCODE}:`n$($output -join "`n")"
        }
        $output
    }

    function Invoke-Tools {
        Invoke-Docker @Compose exec -T tools bash /tools.sh @args
    }

    # The name=value lines of a text.
    function Read-Values([string[]]$Lines) {
        $values = @{}
        foreach ($line in $Lines) {
            if ($line -cmatch '^(\w+)=(.*)$') { $values[$Matches[1]] = $Matches[2] }
        }
        $values
    }

    # What gosentra counts: each metric by its name, summed up over its labels,
    # and also each one with labels.
    function Get-Metrics {
        $metrics = @{}
        foreach ($line in Invoke-Tools metrics) {
            if ($line -cmatch '^(\w+)(\{.*\})? (\S+)$') {
                $name, $labels, $value = $Matches[1], $Matches[2], [double]$Matches[3]
                $metrics[$name] += $value
                if ($labels) { $metrics["$name$labels"] = $value }
            }
        }
        $metrics
    }

    # Adds to $Total what a container has used since it was started.
    function Add-Usage([hashtable]$Total, [string]$Container) {
        $usage = Read-Values (Invoke-Tools usage $Container)
        foreach ($name in 'cpu_usec', 'memory_peak', 'memory_anon', 'memory_file', 'oom_kills') {
            if (-not $usage.ContainsKey($name)) { throw "the cgroup of $Container has no $name" }
        }
        $Total.Cpu += [double]$usage.cpu_usec / 1e6
        $Total.Peak = [Math]::Max([double]$Total.Peak, [double]$usage.memory_peak)
        $Total.Anon = [double]$usage.memory_anon
        $Total.File = [double]$usage.memory_file
        $Total.OomKills += [int]$usage.oom_kills
    }

    function Get-State([string]$Container) {
        "$(Invoke-Docker inspect -f '{{.State.Status}} {{.State.OOMKilled}} {{.RestartCount}}' $Container)"
    }

    function Format-MiB([double]$Bytes) { '{0:N1} MiB' -f ($Bytes / 1MB) }

    function Format-Check([bool]$Passed, [string]$What) {
        "$(if ($Passed) { 'PASS' } else { 'FAIL' })  $What"
    }

    $env:LOAD_AGENTS = $Agents
    $env:LOAD_RATE = $Rate
    $env:LOAD_SECONDS = $Seconds

    $bytes = New-Object byte[] 32
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    $masterKey = -join ($bytes | ForEach-Object { $_.ToString('x2') })
    [IO.File]::WriteAllText((Join-Path $Out 'secrets\master.key'), "$masterKey`n")

    Invoke-Docker @Compose up -d gosentra tools | Out-Null
    $gosentra = "$(Invoke-Docker @Compose ps -q gosentra)"
    $vlogs = "$(Invoke-Docker @Compose ps -q victoria-logs)"
    $deadline = (Get-Date).AddSeconds(30)
    while ($true) {
        try { Get-Metrics | Out-Null; break }
        catch { if ((Get-Date) -ge $deadline) { throw } }
        Start-Sleep -Milliseconds 500
    }
    Invoke-Tools tokens $Agents | Out-Null

    $gosentraBefore, $vlogsBefore, $gosentraUsage, $vlogsUsage = @{}, @{}, @{}, @{}
    Add-Usage $gosentraBefore $gosentra
    Add-Usage $vlogsBefore $vlogs
    $usageFrom = Get-Date
    Invoke-Docker @Compose up -d --no-deps loadgen | Out-Null
    $loadgen = "$(Invoke-Docker @Compose ps -a -q loadgen)"

    $lines = $Rate * $Seconds
    $states = @()
    $begunAt = $stoppedAt = $startedAt = $caughtUpAfter = $drainUntil = $null
    $peakRss = $peakQueue = 0
    # Until the generator has ended and all that gosentra has received is stored.
    while ($true) {
        $isRunning = "$(Invoke-Docker inspect -f '{{.State.Running}}' $loadgen)" -eq 'true'
        $metrics = Get-Metrics
        $now = Get-Date
        $received = $metrics.gosentra_events_received_total
        $stored = $metrics.gosentra_events_stored_total
        $peakRss = [Math]::Max($peakRss, $metrics.process_resident_memory_bytes)
        $peakQueue = [Math]::Max($peakQueue, $metrics.gosentra_queue_bytes)
        if (-not $begunAt -and $received) {
            # When the first line was due.
            $begunAt = $now.AddSeconds(-$received / $Rate)
        }
        if ($startedAt -and $null -eq $caughtUpAfter) {
            # Not only what gosentra holds: agents that could not send are late too.
            $due = [Math]::Min($lines, ($now - $begunAt).TotalSeconds * $Rate)
            if ($stored -ge $due - 2 * $Rate) { $caughtUpAfter = ($now - $startedAt).TotalSeconds }
        }

        if (-not $isRunning) {
            if (-not $drainUntil) { $drainUntil = $now.AddSeconds(120) }
            $isDrained = $received -le $stored + $metrics.gosentra_events_dropped_total
            if ($isDrained -or $now -ge $drainUntil) { break }
        }
        elseif ($Outage -and $begunAt -and -not $stoppedAt) {
            if (($now - $begunAt).TotalSeconds -ge ($Seconds - $outageSeconds) / 2) {
                # Starting it again makes a new cgroup, which counts from 0.
                Add-Usage $vlogsUsage $vlogs
                Invoke-Docker @Compose stop victoria-logs | Out-Null
                $stoppedAt = Get-Date
                $states += Get-State $vlogs
                'VictoriaLogs stopped after {0:N0}s' -f ($stoppedAt - $begunAt).TotalSeconds
            }
        }
        if ($stoppedAt -and -not $startedAt -and ($now - $stoppedAt).TotalSeconds -ge $outageSeconds) {
            Invoke-Docker @Compose start victoria-logs | Out-Null
            $startedAt = Get-Date
            'VictoriaLogs started again after {0:N0}s' -f ($startedAt - $stoppedAt).TotalSeconds
        }
        Start-Sleep -Milliseconds 800
    }
    if ($Outage -and -not $startedAt) { throw 'the load ended before the outage did' }

    # Before the queries, which are not part of the load.
    Add-Usage $gosentraUsage $gosentra
    Add-Usage $vlogsUsage $vlogs
    $usageSeconds = ((Get-Date) - $usageFrom).TotalSeconds
    $states += (Get-State $gosentra), (Get-State $vlogs)

    $exitCode = "$(Invoke-Docker inspect -f '{{.State.ExitCode}}' $loadgen)"
    $output = @(Invoke-Docker @Compose logs --no-color --no-log-prefix loadgen)
    '--- loadgen'
    $output
    if ($output[-1] -cnotmatch '^sent=(\d+)$') { throw "loadgen ended with exit code $exitCode and no result" }
    $sent = [int64]$Matches[1]
    $load = Read-Values $output
    foreach ($name in 'is_rate_kept', 'longest_delay', 'largest_backlog') {
        if (-not $load.ContainsKey($name)) { throw "loadgen has not printed $name" }
    }
    # If the generator gave up, each agent got to another number, and lines that
    # were on their way ended with it. So there is nothing to compare or wait for.
    $isComplete = $sent -eq $lines
    $count = Read-Values (Invoke-Tools count $sent $(if ($isComplete) { 60 } else { 5 }))
    $metrics = Get-Metrics
    $dropped = $metrics.gosentra_events_dropped_total
    $peak = $metrics.gosentra_cgroup_memory_peak_bytes
    # gosentra has this metric only after the first one.
    $retries = [int]$metrics.gosentra_vlogs_retries_total
    # The rate alone is an average, which hides a stall that is caught up. Without
    # an outage a line is some milliseconds late, so a second is a stall. During an
    # outage agents may be held up all the time, and one that lost its connection
    # tries again only every 10 seconds. What is later than that was held up by
    # something else.
    $delayLimit = 1
    if ($Outage) { $delayLimit = 10 + ($startedAt - $stoppedAt).TotalSeconds }
    foreach ($name in 'gosentra_events_dropped_total', 'gosentra_cgroup_memory_peak_bytes') {
        if (-not $metrics.ContainsKey($name)) { throw "gosentra has no metric $name" }
    }

    '--- servers'
    foreach ($server in @(('gosentra', $gosentraBefore, $gosentraUsage), ('VictoriaLogs', $vlogsBefore, $vlogsUsage))) {
        $name, $before, $usage = $server
        $cpu = $usage.Cpu - $before.Cpu
        '{0}: CPU time {1:N1}s in {2:N0}s, {3:N1}% of one CPU; memory peak {4}, at the end {5} own and {6} files' -f $name,
        $cpu, $usageSeconds, (100 * $cpu / $usageSeconds), (Format-MiB $usage.Peak), (Format-MiB $usage.Anon), (Format-MiB $usage.File)
    }
    "gosentra: resident memory at most $(Format-MiB $peakRss), lines waiting for VictoriaLogs at most $(Format-MiB $peakQueue)"
    'gosentra: {0} lines received, {1} stored, {2} failed requests to VictoriaLogs' -f $metrics.gosentra_events_received_total,
    $metrics.gosentra_events_stored_total, $retries
    'dropped by reason: ' + (($metrics.Keys | Where-Object { $_ -clike 'gosentra_events_dropped_total{*' } | Sort-Object |
                ForEach-Object { "$($_ -creplace '^.*reason="|".*$')=$($metrics[$_])" }) -join ' ')
    'stored by source: ' + (($count.Keys | Where-Object { $_ -clike 'source_*' } | Sort-Object |
                ForEach-Object { "$($_ -creplace '^source_')=$($count[$_])" }) -join ' ')
    if ($Outage) {
        if ($null -eq $caughtUpAfter) { 'VictoriaLogs has not caught up' }
        else { 'VictoriaLogs caught up {0:N0}s after its start' -f $caughtUpAfter }
    }
    "lines with a country from GeoIP: $($count.with_country)"

    '--- checks'
    $checks = @(
        Format-Check ($exitCode -eq '0' -and $load.is_rate_kept -eq 'true') `
            "rate: $($load.rate_reached) lines/s of $Rate, $sent of $lines lines sent"
        Format-Check ([double]$load.longest_delay -le $delayLimit) `
            "delay: a line was sent at most $($load.longest_delay)s late, limit $('{0:N0}' -f $delayLimit)s"
        if ($isComplete) {
            Format-Check ($count.unique -eq $sent -and $count.missing -eq '0' -and $count.unknown -eq '0') `
                "stored: $($count.unique) unique lines of $sent, $($count.missing) missing, $($count.unknown) unknown"
        }
        else {
            Format-Check $false "stored: $($count.unique) unique lines, not compared because the generator gave up"
        }
        # Without an answer from VictoriaLogs gosentra has to send a batch again,
        # although it may be stored.
        $duplicates = "duplicates: $($count.duplicates), $retries failed requests to VictoriaLogs"
        if ($retries) { "      $duplicates" } else { Format-Check ($count.duplicates -eq '0') $duplicates }
        Format-Check ($dropped -eq 0) "dropped: $dropped"
        Format-Check ($gosentraUsage.OomKills + $vlogsUsage.OomKills -eq 0 -and
            -not ($states -match ' true ') -and -not ($states[-2, -1] -cne 'running false 0')) `
            "out of memory: $($gosentraUsage.OomKills) kills in gosentra, $($vlogsUsage.OomKills) in VictoriaLogs"
        Format-Check ($peak -gt 0 -and $peak -lt 268435456) "memory peak of gosentra: $peak bytes, limit 268435456"
        # gosentra has this metric, too, only after the first one.
        Format-Check ($count.undecoded -eq '0' -and -not $metrics.gosentra_decode_failures_total) `
            "stored without fields: $($count.undecoded)"
        # A stock agent also disconnects when it is held up for long, so after an
        # outage this is no failure.
        $connections = "agents: $($load.disconnects) disconnects, $($load.refused) refused connections, " +
        "$($load.unanswered) of $($load.keepalives) keepalives without ack, " +
        "longest wait for an ack $($load.longest_ack_wait)s, longest send $($load.longest_send)s"
        if ($Outage) { "      $connections" }
        else {
            Format-Check ($load.disconnects -eq '0' -and $load.refused -eq '0' -and $load.unanswered -eq '0') $connections
        }
    )
    $checks
    if ($isComplete -and $count.missing -ne '0') { "missing: $($count.missing_numbers)" }
    if ([int64]$load.largest_backlog -gt 1024) {
        "NOTE  Up to $($load.largest_backlog) lines waited in one agent. A stock agent keeps only 1024 while it is"
        '      offline, so it could have dropped lines here. The simulated one keeps them all.'
    }
    if ($Rate -gt 500 * $Agents) {
        "NOTE  Each agent was to send $('{0:N0}' -f ($Rate / $Agents)) lines/s. A stock agent sends at most 500 by default,"
        '      so it could have dropped lines here even if gosentra kept up. The simulated one has no such limit.'
    }
    if ($checks -cmatch '^FAIL') { throw 'a check has failed' }
}

# Nothing in the containers is worth waiting for, the logs are saved before.
function Remove-Project {
    # compose wants to know them, whatever it is to do.
    $env:LOAD_AGENTS = $env:LOAD_RATE = $env:LOAD_SECONDS = '1'
    Invoke-DockerJob ($compose + '--progress', 'quiet', 'down', '-v', '-t', '0') 120
}

$code = 1
$job = $null
try {
    # Containers left by an interrupted run would still use the files in .out.
    Remove-Project
    if (Test-Path $out) { Remove-Item $out -Recurse -Force -ErrorAction Stop }
    New-Item -ItemType Directory (Join-Path $out 'secrets') -ErrorAction Stop | Out-Null
    Invoke-DockerJob ('build', '-q', '-t', 'gosentra:dev', $root) 1800
    Invoke-DockerJob ($compose + '--progress', 'quiet', 'build', 'loadgen') 1800

    $kind = if ($Outage) { ', VictoriaLogs stopped for a minute' }
    Write-Host "`n=== $Agents agents, $Rate lines/s, $Minutes min$kind"
    $job = Start-Job -Name 'the load test' -ScriptBlock $runLoad `
        -ArgumentList $out, $compose, (60 * $Minutes), $Outage.IsPresent, $Agents, $Rate
    Complete-Job $job $TimeoutSeconds
    Write-Host "`nload: passed"
    $code = 0
}
catch {
    Write-Host "`nload: $_"
}
finally {
    try {
        if ($job) {
            Remove-Job $job -Force
            Invoke-DockerJob ($compose + 'logs', '--no-color') 60 |
                Out-File (Join-Path $out 'compose.log') -Encoding utf8
        }
    }
    catch {
        Write-Host "load: the logs are not saved: $_"
        $code = 1
    }
    try { Remove-Project }
    catch {
        Write-Host "load: not everything is removed: $_"
        $code = 1
    }
    Remove-Item Env:LOAD_AGENTS, Env:LOAD_RATE, Env:LOAD_SECONDS -ErrorAction SilentlyContinue
}
exit $code
