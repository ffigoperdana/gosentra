# VictoriaLogs is down, and the event queue is so small that gosentra has to stop
# reading. The agent goes offline and holds the lines itself. It can hold 1024,
# so there are fewer than that.

source "${BASH_SOURCE[0]%/*}/lib.sh"

queue_is_full() {
    # There is room for a few lines at most.
    curl -fsS --max-time 5 "$api/metrics" \
        | awk '$1 == "gosentra_queue_bytes" { full = $2 > 131072 - 8192 } END { exit !full }'
}

# logcollector writes its state once a minute.
agent_has_read_all() {
    host exec -T agent cat /var/ossec/var/run/wazuh-logcollector.state > "$out/logcollector.state" \
        && log_target .events | grep -qx "$(wc -l < "$out/backpressure.written")"
}

# log_target <jq filter>
# What logcollector has counted for the log since its start.
log_target() {
    jq --arg log "$nginx_log" ".global.files[] | select(.location == \$log) | $1" "$out/logcollector.state"
}

wait_for_agent
tolerate_since=$(agent_disconnects)

start_outage backpressure 10 120
wait_for 60 "event queue full" queue_is_full
pass "event queue full"
# It waits 60 seconds from the last answer, which can have come just before the
# queue was full.
wait_for 120 "agent offline" agent_has_given_up
pass "agent offline"
end_outage
agent_is_connected || fail "the agent has not connected again"
pass "agent connected again"

wait_for 90 "agent has read all lines" agent_has_read_all
drops=$(log_target '.targets[] | select(.name == "agent") | .drops')
[[ $drops == 0 ]] || fail "lines dropped by the agent: $drops"
pass "no line dropped by the agent"
