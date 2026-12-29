#!/usr/bin/env bash
# The four checks of the end-to-end test. Exits 0 only if all of them pass.
set -euo pipefail

api=http://gosentra:8440
agent_name=e2e-agent
log_file=/var/log/test/access.log
srcip=203.0.113.7

# wait_for <seconds> <description> <command...>
wait_for() {
    local seconds=$1 description=$2
    local deadline=$((SECONDS + seconds))
    shift 2
    until "$@"; do
        if ((SECONDS >= deadline)); then
            echo "FAIL not within ${seconds}s: $description"
            exit 1
        fi
        sleep 2
    done
}

pass() {
    echo "PASS $1 $2 (at ${SECONDS}s)"
}

# Succeeds if the jq filter $1 prints `true` for the input. The exit status of
# `jq -e` does not do: jq 1.6 also reports success for empty input, which is
# what the functions below print for an agent that is not enrolled yet.
is_true() {
    [[ $(jq "$1") == true ]]
}

agent() {
    curl -fs --max-time 5 "$api/spike/agents" \
        | jq -c --arg name "$agent_name" '.[] | select(.name == $name)'
}

agent_is_connected() {
    agent | is_true '.connected == true and (.version // "" | startswith("v4.14."))'
}

log_events() {
    curl -fs --max-time 5 "$api/spike/events?mq=1&contains=$token" \
        | jq -c --arg location "$log_file" '[.[] | select(.location == $location)]'
}

log_line_arrived() {
    log_events | is_true 'length >= 1'
}

fim_rows_arrived() {
    agent | is_true '(.state_rows.fim_file // 0) >= 3'
}

response_was_run() {
    grep -qF "$srcip" /ossec-logs/active-responses.log
}

description="agent $agent_name enrolled and connected"
wait_for 120 "$description" agent_is_connected
pass 1 "$description"
agent

token="gosentra-e2e-$RANDOM"
echo "$srcip - - [29/Dec/2026:10:00:00 +0700] \"GET /$token HTTP/1.1\" 404 153 \"-\" \"e2e\"" >> "$log_file"
description="log line with $token arrived"
wait_for 60 "$description" log_line_arrived
pass 2 "$description"
log_events

description="no_data made the agent send its FIM rows"
wait_for 300 "$description" fim_rows_arrived
pass 3 "$description"
agent

description="active response firewall-drop ran for $srcip"
id=$(agent | jq -r '.id')
body=$(jq -nc --arg id "$id" --arg ip "$srcip" \
    '{agent_id: $id, command: "!firewall-drop", srcip: $ip}')
status=$(curl -s --max-time 5 -o /dev/null -w '%{http_code}' \
    -H 'Content-Type: application/json' -d "$body" "$api/spike/ar")
if [[ $status != 202 ]]; then
    echo "FAIL POST /spike/ar answered $status: $description"
    exit 1
fi
wait_for 60 "$description" response_was_run
pass 4 "$description"
cat /ossec-logs/active-responses.log
