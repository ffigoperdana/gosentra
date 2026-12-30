# Runs the end-to-end scenarios of tests/e2e against a real Wazuh agent, all at
# the same time, each in a compose project of its own. Exits 0 only if all pass.
# What a scenario leaves behind is in tests/e2e/.out/<scenario>/.
#
# docker writes its progress to stderr, so only $LASTEXITCODE tells whether a
# command failed.
param([string[]]$Scenario)

$all = 'base', 'outage', 'backpressure', 'freeze', 'offline'
# `powershell -File` passes a list as one word.
$Scenario = @($Scenario -split ',' | ForEach-Object { $_.Trim() } |
        Where-Object { $_ } | Select-Object -Unique)
if (-not $Scenario) { $Scenario = $all }
$unknown = $Scenario | Where-Object { $_ -notin $all }
if ($unknown) {
    Write-Host "e2e: no such scenario: $($unknown -join ', '). There are: $($all -join ', ')"
    exit 1
}

$root = Split-Path -Parent $PSScriptRoot
$composeFile = Join-Path $root 'tests\e2e\compose.yml'

function Assert-LastExitCode([string]$Step) {
    if ($LASTEXITCODE -ne 0) { throw "$Step failed with exit code $LASTEXITCODE" }
}

# Removes all that a scenario has in docker. Nothing in there is worth waiting
# for, the logs are saved before.
function Remove-Project([string]$Name) {
    $env:E2E_SCENARIO = $Name
    docker compose -p "gosentra-e2e-$Name" -f $composeFile down -v -t 0
}

# Runs one scenario in a job, which fails if the scenario does. A job is a process
# of its own, so its environment is as well.
$runScenario = {
    param([string]$Name, [string]$Root, [string]$ComposeFile)

    $out = Join-Path $Root "tests\e2e\.out\$Name"
    $steps = Join-Path $out 'steps'
    # -p, because COMPOSE_PROJECT_NAME would override the project.
    $compose = 'compose', '-p', "gosentra-e2e-$Name", '-f', $ComposeFile
    $env:E2E_SCENARIO = $Name
    $env:GOSENTRA_EVENT_QUEUE_BYTES = if ($Name -eq 'backpressure') { '131072' }
    $env:GOSENTRA_AGENT_IDLE_TIMEOUT = if ($Name -eq 'offline') { '30' }

    # Returns what docker prints on either stream. PowerShell makes error records
    # of the lines on stderr; "$_" is their text.
    function Invoke-Docker {
        $output = docker @args 2>&1 | ForEach-Object { "$_" }
        if ($LASTEXITCODE -ne 0) {
            throw "docker $args failed with exit code ${LASTEXITCODE}:`n$($output -join "`n")"
        }
        $output
    }

    # Runs the docker commands that the runner asks for, see `host` in
    # tests/e2e/runner/lib.sh.
    function Invoke-Request {
        foreach ($request in @(Get-ChildItem $steps -Filter '*.ask' -ErrorAction SilentlyContinue)) {
            $step = Join-Path $steps $request.BaseName
            $arguments = @(Get-Content $request.FullName -ErrorAction Stop)
            Move-Item $request.FullName "$step.args" -ErrorAction Stop
            $output = @(docker @compose @arguments 2>&1 | ForEach-Object { "$_`n" })
            $exitCode = $LASTEXITCODE
            [IO.File]::WriteAllText("$step.out", -join $output)
            [IO.File]::WriteAllText("$step.tmp", "$exitCode")
            Move-Item "$step.tmp" "$step.done" -ErrorAction Stop
        }
    }

    try {
        $bytes = New-Object byte[] 32
        [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
        $masterKey = -join ($bytes | ForEach-Object { $_.ToString('x2') })
        [IO.File]::WriteAllText((Join-Path $out 'master.key'), "$masterKey`n")

        Invoke-Docker @compose up -d gosentra | Out-Null
        # A second process next to the running server, as for an operator. The
        # token is the only such line, the others are notes.
        $token = @(Invoke-Docker @compose run --rm -T gosentra token create --data-dir=/data) -cmatch '^[A-Za-z0-9]{32}$'
        if ($token.Count -ne 1) { throw 'gosentra token create did not print a token' }
        [IO.File]::WriteAllText((Join-Path $out 'enroll.token'), "$token`n")
        Invoke-Docker @compose up -d | Out-Null

        $runner = Invoke-Docker @compose ps -a -q runner
        do {
            Start-Sleep -Milliseconds 200
            Invoke-Request
            $state = "$(Invoke-Docker inspect -f '{{.State.Status}} {{.State.ExitCode}}' $runner)"
        } while ($state -match '^running ')
        if ($state -ne 'exited 0') { throw "the runner ended as '$state'" }
    }
    finally {
        # Also after a failure, because the containers are removed next.
        docker @compose logs --no-color 2>&1 | ForEach-Object { "$_" } |
            Out-File (Join-Path $out 'compose.log') -Encoding utf8
        docker @compose cp agent:/var/ossec/logs/ossec.log (Join-Path $out 'ossec.log') 2>&1 | Out-Null
        docker @compose logs --no-color --no-log-prefix runner 2>&1 | ForEach-Object { "$_" }
    }
}

$code = 1
$jobs = @()
try {
    foreach ($name in $Scenario) {
        # Containers left by an interrupted run would still use the files in .out.
        Remove-Project $name
        Assert-LastExitCode 'docker compose down'
        $out = Join-Path $root "tests\e2e\.out\$name"
        if (Test-Path $out) { Remove-Item $out -Recurse -Force -ErrorAction Stop }
        New-Item -ItemType Directory $out -ErrorAction Stop | Out-Null
    }

    docker build -t gosentra:dev $root
    Assert-LastExitCode 'docker build'
    docker compose -p gosentra-e2e -f $composeFile build
    Assert-LastExitCode 'docker compose build'

    $jobs = @($Scenario | ForEach-Object {
            Start-Job -Name $_ -ScriptBlock $runScenario -ArgumentList $_, $root, $composeFile
        })
    $failed = @()
    foreach ($job in $jobs) {
        Wait-Job $job | Out-Null
        Write-Host "`n=== $($job.Name)"
        Receive-Job $job -ErrorAction Continue
        if ($job.State -ne 'Completed') { $failed += $job.Name }
        $took = $job.PSEndTime - $job.PSBeginTime
        Write-Host ('=== {0}: {1} after {2:N0}s' -f $job.Name, $job.State, $took.TotalSeconds)
    }
    if ($failed) { throw "failed: $($failed -join ', ')" }
    Write-Host "`ne2e: all passed: $($Scenario -join ', ')"
    $code = 0
}
catch {
    Write-Host "`ne2e: $_"
}
finally {
    # Still running only if this script was interrupted.
    $jobs | Remove-Job -Force
    foreach ($name in $Scenario) { Remove-Project $name }
    Remove-Item Env:E2E_SCENARIO
}
exit $code
