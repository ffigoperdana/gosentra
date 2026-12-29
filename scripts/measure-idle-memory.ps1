# Measures the memory of VictoriaLogs and the CrowdSec LAPI from
# deploy/docker-compose.dev.yml: idle, then after 10,000 synthetic log lines.
# Exits 0 only if both stayed up without an OOM kill and all lines were counted.
# The containers are left running; stop them with `docker compose ... down`.
#
# Two figures per container:
#   docker stats  usage without most of the page cache
#   cgroup peak   /sys/fs/cgroup/memory.peak, which includes page cache, as the
#                 memory limit of an LXC container does
#
# docker writes its progress to stderr, so only $LASTEXITCODE tells whether a
# command failed.

$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'

$root = Split-Path -Parent $PSScriptRoot
# -p, because COMPOSE_PROJECT_NAME would override the name in the file.
$compose = 'compose', '-p', 'gosentra-dev', '-f', (Join-Path $root 'deploy\docker-compose.dev.yml')
$services = 'victoria-logs', 'crowdsec'
$limits = @{ 'victoria-logs' = '512 MiB'; 'crowdsec' = '256 MiB' }
$vlogs = 'http://127.0.0.1:9428'
$lapi = 'http://127.0.0.1:8080'
$lineCount = 10000

function Assert-LastExitCode([string]$Step) {
    if ($LASTEXITCODE -ne 0) { throw "$Step failed with exit code $LASTEXITCODE" }
}

function Get-ContainerId([string]$Service) {
    $id = docker @compose ps -a -q --no-trunc $Service
    Assert-LastExitCode 'docker compose ps'
    # Without an id, `docker stats` would list every container.
    if (-not $id) { throw "no container for service '$Service'" }
    return $id
}

# Status code and body of a GET; status 0 if there is no HTTP answer.
function Get-Http([string]$Url) {
    try {
        $r = Invoke-WebRequest -Uri $Url -UseBasicParsing -TimeoutSec 5 -ErrorAction Stop
        $body = $r.Content
        if ($body -is [byte[]]) { $body = [Text.Encoding]::UTF8.GetString($body) }
        return @{ Status = [int]$r.StatusCode; Body = "$body".Trim() }
    }
    catch {
        $status = 0
        if ($_.Exception.Response) { $status = [int]$_.Exception.Response.StatusCode }
        return @{ Status = $status; Body = '' }
    }
}

# The cgroup peak in MiB. An image without `cat` cannot read its own, so a
# throwaway container that sees the Docker host's cgroup tree reads it instead.
function Get-CgroupPeak([string]$Id) {
    $source = 'in container'
    $bytes = docker exec $Id cat /sys/fs/cgroup/memory.peak 2>$null
    if ($LASTEXITCODE -ne 0) {
        $source = 'helper container'
        # The path of Docker's cgroupfs driver, the one Docker Desktop uses.
        $bytes = docker run --rm --network none --cgroupns host --entrypoint cat `
            crowdsecurity/crowdsec:v1.8.3 "/sys/fs/cgroup/docker/$Id/memory.peak" 2>$null
        if ($LASTEXITCODE -ne 0) { return 'cannot be read' }
    }
    return '{0:N1} MiB ({1})' -f ([double]"$bytes" / 1MB), $source
}

# One entry per service: the docker stats line and the cgroup peak.
function Get-Usage($Ids) {
    $usage = @{}
    foreach ($service in $services) {
        $line = docker stats --no-stream --format '{{.Name}} {{.MemUsage}}' $Ids[$service]
        Assert-LastExitCode 'docker stats'
        Write-Host $line
        $usage[$service] = @{
            Stats = ("$line" -split ' ')[1]
            Peak  = Get-CgroupPeak $Ids[$service]
        }
    }
    return $usage
}

try {
    docker @compose up -d @services
    Assert-LastExitCode 'docker compose up'
    $ids = @{}
    foreach ($service in $services) { $ids[$service] = Get-ContainerId $service }

    $deadline = (Get-Date).AddSeconds(120)
    while ($true) {
        $health = Get-Http "$vlogs/health"
        # Without an API key the LAPI must refuse the request.
        $decisions = Get-Http "$lapi/v1/decisions"
        if ($health.Body -eq 'OK' -and $decisions.Status -in 401, 403) { break }
        if ((Get-Date) -gt $deadline) {
            throw "not ready within 120s: health '$($health.Body)', decisions status $($decisions.Status)"
        }
        Start-Sleep -Seconds 2
    }
    Write-Host "ready: VictoriaLogs health OK, LAPI /v1/decisions status $($decisions.Status)"

    Write-Host 'waiting 120s before the idle sample'
    Start-Sleep -Seconds 120
    Write-Host '--- idle'
    $idle = Get-Usage $ids

    # The run id keeps lines of an earlier run out of the count.
    $runId = [guid]::NewGuid().ToString('N')
    $now = (Get-Date).ToUniversalTime()
    $body = New-Object System.Text.StringBuilder
    foreach ($i in 1..$lineCount) {
        $ip = "203.0.113.$($i % 254 + 1)"
        $status = if ($i % 10 -eq 0) { 404 } else { 200 }
        $url = "/page/$i"
        # Invariant, because ':' in the format would follow the user's locale.
        $time = $now.AddMilliseconds($i - $lineCount).ToString('yyyy-MM-ddTHH:mm:ss.fffZ',
            [Globalization.CultureInfo]::InvariantCulture)
        $json = [ordered]@{
            _time       = $time
            _msg        = "$ip - - `"GET $url HTTP/1.1`" $status 153"
            agent_name  = 'e2e-agent'
            source      = 'nginx'
            type        = 'access'
            src_ip      = $ip
            status_code = $status
            url         = $url
            run_id      = $runId
        } | ConvertTo-Json -Compress
        [void]$body.Append($json).Append("`n")
    }
    $bytes = (New-Object System.Text.UTF8Encoding $false).GetBytes($body.ToString())
    Invoke-WebRequest -Method Post -UseBasicParsing -TimeoutSec 60 -ErrorAction Stop `
        -Uri "$vlogs/insert/jsonline?_stream_fields=agent_name,source,type&_msg_field=_msg&_time_field=_time" `
        -ContentType 'application/stream+json' -Body $bytes | Out-Null
    Write-Host "sent $lineCount lines ($($bytes.Length) bytes), run_id $runId"

    # VictoriaLogs answers 200 even for lines it drops, so count them.
    $query = [uri]::EscapeDataString("_time:5m run_id:=`"$runId`" | stats count() as n")
    $deadline = (Get-Date).AddSeconds(10)
    while ($true) {
        $answer = Get-Http "$vlogs/select/logsql/query?query=$query"
        $n = 0
        if ($answer.Body) { $n = [int]($answer.Body | ConvertFrom-Json).n }
        if ($n -eq $lineCount) { break }
        if ((Get-Date) -gt $deadline) { throw "counted $n of $lineCount lines after 10s" }
        Start-Sleep -Seconds 1
    }
    Write-Host "counted $n of $lineCount lines"

    Write-Host "--- after $lineCount lines"
    $after = Get-Usage $ids

    $rows = foreach ($service in $services) {
        $state = docker inspect --format '{{.State.Status}} {{.State.OOMKilled}}' $ids[$service]
        Assert-LastExitCode 'docker inspect'
        [pscustomobject]@{
            Component    = $service
            Limit        = $limits[$service]
            Idle         = $idle[$service].Stats
            'After load' = $after[$service].Stats
            'Peak idle'  = $idle[$service].Peak
            'Peak after' = $after[$service].Peak
            State        = ("$state" -split ' ')[0]
            OOMKilled    = ("$state" -split ' ')[1]
        }
    }
    $rows | Format-List | Out-String | Write-Host

    foreach ($row in $rows) {
        if ($row.State -ne 'running' -or $row.OOMKilled -ne 'false') {
            throw "$($row.Component) is $($row.State), OOMKilled $($row.OOMKilled)"
        }
    }
}
catch {
    Write-Host "measure: $_"
    exit 1
}
exit 0
