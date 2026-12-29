# Runs the end-to-end test of tests/e2e against a real Wazuh agent. Exits 0 only
# if all four checks passed and the agent blocks the test address. Results are in
# tests/e2e/.out/.
#
# docker writes its progress to stderr, so only $LASTEXITCODE tells whether a
# command failed.

$root = Split-Path -Parent $PSScriptRoot
$out = Join-Path $root 'tests\e2e\.out'
# -p, because COMPOSE_PROJECT_NAME would override the name in the file and point
# `down -v` at another project.
$compose = 'compose', '-p', 'gosentra-e2e', '-f', (Join-Path $root 'tests\e2e\compose.yml')
# Blocks the address that check 4 in tests/e2e/runner/run.sh sends to the agent.
$blockRule = '-s 203.0.113.7/32 -j DROP'

function Assert-LastExitCode([string]$Step) {
    if ($LASTEXITCODE -ne 0) { throw "$Step failed with exit code $LASTEXITCODE" }
}

# Runs one command that saves evidence. A failure is only reported, so that it
# cannot hide the verdict of the run.
function Save-Log([string]$Name, [scriptblock]$Save) {
    try {
        & $Save
        if ($LASTEXITCODE -ne 0) { Write-Host "e2e: saving $Name failed with exit code $LASTEXITCODE" }
    }
    catch { Write-Host "e2e: saving $Name failed: $_" }
}

$code = 1
try {
    # Containers left by an interrupted run would still use the files in .out.
    docker @compose down -v
    Assert-LastExitCode 'docker compose down'
    if (Test-Path $out) { Remove-Item $out -Recurse -Force -ErrorAction Stop }
    New-Item -ItemType Directory $out -ErrorAction Stop | Out-Null
    $bytes = New-Object byte[] 32
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    $masterKey = -join ($bytes | ForEach-Object { $_.ToString('x2') })
    [IO.File]::WriteAllText((Join-Path $out 'master.key'), "$masterKey`n")

    docker build -t gosentra:dev $root
    Assert-LastExitCode 'docker build'
    docker @compose up -d gosentra
    Assert-LastExitCode 'starting gosentra'
    # A second process next to the running server, as for an operator. Without -T
    # the notes on stderr would end up in the output as well.
    $token = docker @compose run --rm -T gosentra token create --data-dir=/data
    Assert-LastExitCode 'gosentra token create'
    if ("$token" -cnotmatch '^[A-Za-z0-9]{32}$') { throw 'gosentra token create did not print a token alone' }
    [IO.File]::WriteAllText((Join-Path $out 'enroll.token'), "$token`n")
    docker @compose up --build -d
    Assert-LastExitCode 'docker compose up'

    $runner = docker @compose ps -a -q runner
    $gosentra = docker @compose ps -a -q gosentra
    while ((docker inspect -f '{{.State.Running}}' $runner) -eq 'true') {
        $usage = docker stats --no-stream --format '{{.MemUsage}} {{.CPUPerc}}' $gosentra
        "$(Get-Date -Format s) $usage" | Out-File (Join-Path $out 'gosentra-mem.txt') -Append -Encoding ascii
        # `docker stats` itself takes about two seconds.
        Start-Sleep -Seconds 3
    }

    # Saved before the runner is judged: `down -v` below destroys the evidence of
    # a failed run.
    docker @compose logs --no-log-prefix runner
    Save-Log 'compose.log' {
        # gosentra logs to stderr, and so does `docker compose logs` with its
        # lines. PowerShell makes error records of them; "$_" is their text.
        docker @compose logs --no-color 2>&1 | ForEach-Object { "$_" } |
            Out-File (Join-Path $out 'compose.log') -Encoding utf8
    }
    Save-Log 'ossec.log' {
        docker @compose cp agent:/var/ossec/logs/ossec.log (Join-Path $out 'ossec.log')
    }

    # The loop also ends if `docker inspect` fails, and the exit code of a
    # container that is still running reads as 0.
    $state = docker inspect -f '{{.State.Status}} {{.State.ExitCode}}' $runner
    if ("$state" -match '^exited (\d+)$') { $runnerCode = [int]$Matches[1] }
    else { throw "the runner has not finished, its state is '$state'" }

    # firewall-drop logs the address before it calls iptables, so check 4 passes
    # even if the block fails.
    $attempts = if ($runnerCode -eq 0) { 5 } else { 1 }
    do {
        $rules = @(docker @compose exec -T agent iptables -S INPUT)
        $blocked = ($rules -join "`n").Contains($blockRule)
        $attempts--
        if (-not $blocked -and $attempts -gt 0) { Start-Sleep -Seconds 2 }
    } until ($blocked -or $attempts -eq 0)
    $rules | Out-File (Join-Path $out 'iptables.txt') -Encoding ascii
    $rules
    if ($runnerCode -eq 0 -and -not $blocked) {
        throw "all four checks passed, but the agent has no iptables rule '$blockRule'"
    }
    $code = $runnerCode
}
catch {
    Write-Host "e2e: $_"
}
finally {
    docker @compose down -v
}
exit $code
