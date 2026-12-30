# Runs the end-to-end scenarios of tests/e2e against a real Wazuh agent, all at
# the same time, each in a compose project of its own. Exits 0 only if all pass.
# What a scenario leaves behind is in tests/e2e/.out/<scenario>/. After
# -TimeoutSeconds, those that still run have failed.
#
# docker writes its progress to stderr, so only $LASTEXITCODE tells whether a
# command failed. A docker command can also hang, so each one runs in a job that
# is not waited for longer than a limit.
param([string[]]$Scenario, [int]$TimeoutSeconds = 900)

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

# Prints what the job writes until it ends. Throws if it fails or takes longer
# than this many seconds.
function Complete-Job($Job, [int]$Seconds) {
    $deadline = (Get-Date).AddSeconds($Seconds)
    do {
        $ended = Wait-Job $Job -Timeout 1
        Receive-Job $Job -ErrorAction Continue
    } until ($ended -or (Get-Date) -ge $deadline)
    if (-not $ended) { throw "$($Job.Name) has not ended within $Seconds seconds" }
    if ($Job.State -ne 'Completed') { throw "$($Job.Name) failed" }
}

$runDocker = {
    param([string[]]$Arguments)
    docker @Arguments 2>&1 | ForEach-Object { "$_" }
    if ($LASTEXITCODE -ne 0) { throw "docker $Arguments failed with exit code $LASTEXITCODE" }
}

function Invoke-Build([string[]]$Arguments) {
    $job = Start-Job -Name "docker $Arguments" -ScriptBlock $runDocker -ArgumentList (, $Arguments)
    $script:jobs += $job
    Complete-Job $job 1800
}

# Removes all that the scenarios have in docker. Nothing in there is worth waiting
# for, the logs are saved before.
function Remove-Projects {
    $down = @($Scenario | ForEach-Object {
            $env:E2E_SCENARIO = $_
            $arguments = 'compose', '-p', "gosentra-e2e-$_", '-f', $composeFile, 'down', '-v', '-t', '0'
            Start-Job -Name "docker $arguments" -ScriptBlock $runDocker -ArgumentList (, $arguments)
        })
    $errors = @()
    try {
        foreach ($job in $down) {
            try { Complete-Job $job 120 } catch { $errors += "$_" }
        }
    }
    finally {
        $down | Remove-Job -Force
    }
    if ($errors) { throw ($errors -join '; ') }
}

# Runs one scenario in a job, which fails if the scenario does. A job is a process
# of its own, so its environment is as well.
$runScenario = {
    param([string]$Name, [string]$Root, [string]$ComposeFile)

    $steps = Join-Path $Root "tests\e2e\.out\$Name\steps"
    # Not in the folder that the containers can write to.
    $secrets = Join-Path $Root "tests\e2e\.out\secrets\$Name"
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
    # tests/e2e/runner/lib.sh. Only those that a scenario needs, because the
    # runner is a container and docker controls this machine.
    $allowed = 'pause', 'unpause', 'stop', 'start', 'restart', 'kill', 'logs'
    function Test-Request([string[]]$Arguments) {
        if ($Arguments[0] -cne 'exec') { return $Arguments[0] -cin $allowed }
        # Options such as --privileged come before the service. What comes after
        # it runs in the container.
        $Arguments[1] -ceq '-T' -and $Arguments[2] -cin 'agent', 'gosentra'
    }
    function Invoke-Request {
        foreach ($request in @(Get-ChildItem $steps -Filter '*.ask' -ErrorAction SilentlyContinue)) {
            $step = Join-Path $steps $request.BaseName
            $arguments = @(Get-Content $request.FullName -ErrorAction Stop)
            Move-Item $request.FullName "$step.args" -ErrorAction Stop
            if (-not (Test-Request $arguments)) {
                throw "FAIL the runner may not run: docker compose $arguments"
            }
            $output = @(docker @compose @arguments 2>&1 | ForEach-Object { "$_`n" })
            $exitCode = $LASTEXITCODE
            [IO.File]::WriteAllText("$step.out", -join $output)
            [IO.File]::WriteAllText("$step.tmp", "$exitCode")
            Move-Item "$step.tmp" "$step.done" -ErrorAction Stop
        }
    }

    $bytes = New-Object byte[] 32
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    $masterKey = -join ($bytes | ForEach-Object { $_.ToString('x2') })
    [IO.File]::WriteAllText((Join-Path $secrets 'master.key'), "$masterKey`n")

    Invoke-Docker @compose up -d gosentra | Out-Null
    # A second process next to the running server, as for an operator. The
    # token is the only such line, the others are notes.
    $token = @(Invoke-Docker @compose run --rm -T gosentra token create --data-dir=/data) -cmatch '^[A-Za-z0-9]{32}$'
    if ($token.Count -ne 1) { throw 'gosentra token create did not print a token' }
    [IO.File]::WriteAllText((Join-Path $secrets 'enroll.token'), "$token`n")
    Invoke-Docker @compose up -d | Out-Null

    $runner = Invoke-Docker @compose ps -a -q runner
    do {
        Start-Sleep -Milliseconds 200
        Invoke-Request
        $state = "$(Invoke-Docker inspect -f '{{.State.Status}} {{.State.ExitCode}}' $runner)"
    } while ($state -match '^running ')
    if ($state -ne 'exited 0') { throw "the runner ended as '$state'" }
}

# Saves the logs of a scenario, however it ended, and prints that of the runner.
$saveLogs = {
    param([string]$Name, [string]$Root, [string]$ComposeFile)

    $out = Join-Path $Root "tests\e2e\.out\$Name"
    $compose = 'compose', '-p', "gosentra-e2e-$Name", '-f', $ComposeFile
    $env:E2E_SCENARIO = $Name
    docker @compose logs --no-color --no-log-prefix runner 2>&1 | ForEach-Object { "$_" }
    docker @compose logs --no-color 2>&1 | ForEach-Object { "$_" } |
        Out-File (Join-Path $out 'compose.log') -Encoding utf8
    docker @compose cp agent:/var/ossec/logs/ossec.log (Join-Path $out 'ossec.log') 2>&1 | Out-Null
}

$code = 1
$jobs = @()
try {
    # Containers left by an interrupted run would still use the files in .out.
    Remove-Projects
    foreach ($name in $Scenario) {
        foreach ($folder in "tests\e2e\.out\$name", "tests\e2e\.out\secrets\$name") {
            $path = Join-Path $root $folder
            if (Test-Path $path) { Remove-Item $path -Recurse -Force -ErrorAction Stop }
            New-Item -ItemType Directory $path -ErrorAction Stop | Out-Null
        }
    }

    Invoke-Build 'build', '-t', 'gosentra:dev', $root
    Invoke-Build 'compose', '-p', 'gosentra-e2e', '-f', $composeFile, 'build'

    $started = Get-Date
    $running = @($Scenario | ForEach-Object {
            Start-Job -Name $_ -ScriptBlock $runScenario -ArgumentList $_, $root, $composeFile
        })
    $jobs += $running
    $failed = @()
    foreach ($job in $running) {
        $left = $TimeoutSeconds - ((Get-Date) - $started).TotalSeconds
        $ended = Wait-Job $job -Timeout ([Math]::Max(1, $left))
        # Now, because it can still end while its logs are saved.
        $passed = $ended -and $job.State -eq 'Completed'
        $end = if ($ended) { $job.PSEndTime } else { Get-Date }
        Write-Host "`n=== $($job.Name)"
        $logs = Start-Job -Name "saving the logs of $($job.Name)" -ScriptBlock $saveLogs `
            -ArgumentList $job.Name, $root, $composeFile
        $jobs += $logs
        try { Complete-Job $logs 60 }
        catch {
            Write-Host "FAIL $_"
            $passed = $false
        }
        Receive-Job $job -ErrorAction Continue
        if (-not $ended) { Write-Host "FAIL $($job.Name) has not ended within $TimeoutSeconds seconds" }
        if (-not $passed) { $failed += $job.Name }
        $verdict = if ($passed) { 'passed' } else { 'FAILED' }
        $took = $end - $job.PSBeginTime
        Write-Host ('=== {0}: {1} after {2:N0}s' -f $job.Name, $verdict, $took.TotalSeconds)
    }
    if ($failed) { throw "failed: $($failed -join ', ')" }
    Write-Host "`ne2e: all passed: $($Scenario -join ', ')"
    $code = 0
}
catch {
    Write-Host "`ne2e: $_"
}
finally {
    # Some still run if they hang or if this script was interrupted.
    $jobs | Remove-Job -Force
    try {
        Remove-Projects
    }
    catch {
        Write-Host "e2e: not everything is removed: $_"
        $code = 1
    }
    Remove-Item Env:E2E_SCENARIO
}
exit $code
