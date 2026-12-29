# VictoriaLogs is down for longer than an agent waits for an answer, and the event
# queue is so small that gosentra soon has to stop reading.
#
# Fails with a stock agent: while it is offline, it holds 1024 lines and drops the
# rest itself. See section 7 of docs/protocol/wazuh-4.14.md.

source "${BASH_SOURCE[0]%/*}/lib.sh"

queue_is_full() {
    # Less than the largest event is free.
    curl -fsS --max-time 5 "$api/metrics" \
        | awk '$1 == "gosentra_queue_bytes" { full = $2 > 131072 - 65536 } END { exit !full }'
}

wait_for_agent

# Goes on for 15 seconds after the outage.
write_lines outage 4750 50 &
writer=$!
wait_for 30 "first lines stored" is_stored outage
host stop victoria-logs
stopped=$SECONDS
wait_for 60 "event queue full" queue_is_full
pass "event queue full"
sleep $((stopped + 75 - SECONDS))
host start victoria-logs
started=$SECONDS
wait "$writer"
check_lines $((started + 120 - SECONDS)) outage
