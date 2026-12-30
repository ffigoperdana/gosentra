# For e2e.ps1 and load.ps1, which load it with `. docker-jobs.ps1`.
#
# docker writes its progress to stderr, so only $LASTEXITCODE tells whether a
# command failed. A docker command can also hang, so each one runs in a job that
# is not waited for longer than a limit.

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

# Runs one docker command in a job of its own.
function Invoke-DockerJob([string[]]$Arguments, [int]$Seconds) {
    $job = Start-Job -Name "docker $Arguments" -ScriptBlock $runDocker -ArgumentList (, $Arguments)
    try { Complete-Job $job $Seconds } finally { Remove-Job $job -Force }
}
