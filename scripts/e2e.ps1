# Runs the end-to-end test of tests/e2e against a real Wazuh agent. Exits with
# the runner's code, 0 if all four checks passed. Results are in tests/e2e/.out/.
#
# docker writes its progress to stderr, so only $LASTEXITCODE tells whether a
# command failed.

$root = Split-Path -Parent $PSScriptRoot
$out = Join-Path $root 'tests\e2e\.out'
$compose = 'compose', '-f', (Join-Path $root 'tests\e2e\compose.yml')

function Assert-LastExitCode([string]$Step) {
    if ($LASTEXITCODE -ne 0) { throw "$Step failed with exit code $LASTEXITCODE" }
}

$code = 1
try {
    # Containers left by an interrupted run would still use the files in .out.
    docker @compose down -v
    Assert-LastExitCode 'docker compose down'
    if (Test-Path $out) { Remove-Item $out -Recurse -Force -ErrorAction Stop }
    New-Item -ItemType Directory $out -ErrorAction Stop | Out-Null
    # The password of this throwaway setup, the same as in agent/entrypoint.sh.
    [IO.File]::WriteAllText((Join-Path $out 'enroll.pass'), "test-pass`n")

    docker build -t gosentra:dev $root
    Assert-LastExitCode 'docker build'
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

    $runnerCode = docker inspect -f '{{.State.ExitCode}}' $runner
    Assert-LastExitCode 'docker inspect'
    docker @compose logs --no-log-prefix runner
    docker @compose logs --no-color | Out-File (Join-Path $out 'compose.log') -Encoding utf8
    docker @compose cp agent:/var/ossec/logs/ossec.log (Join-Path $out 'ossec.log')
    docker @compose exec -T agent iptables -S INPUT
    $code = [int]$runnerCode
}
catch {
    Write-Host "e2e: $_"
}
finally {
    docker @compose down -v
}
exit $code
