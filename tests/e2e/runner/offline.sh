# An agent falls silent, and one comes back with an old message counter, as after
# a power failure.

source "${BASH_SOURCE[0]%/*}/lib.sh"

# The status as an operator sees it, which gosentra saves every 10 seconds.
status_is() {
    local agents
    agents=$(host exec -T gosentra /gosentra agent list --data-dir=/data) || return
    [[ $agents =~ ^001\ +$agent_name\ +$1\  ]]
}

wait_for_agent
wait_for 30 "status active" status_is active

host pause agent
wait_for 60 "status disconnected" status_is disconnected
pass "status disconnected"
host unpause agent
wait_for 60 "status active again" status_is active
pass "status active again"

old_counters=$(mktemp -d)
cp -a /rids/. "$old_counters"
# Further than the few messages that may arrive in the wrong order.
write_lines before 200 50
check_lines 60 before
host kill agent
wait_for 30 "status disconnected after the hard stop" status_is disconnected
echo "message counter $(cat /rids/sender_counter), set back to $(cat "$old_counters/sender_counter")"
find /rids -mindepth 1 -delete
cp -a "$old_counters/." /rids
host start agent
wait_for 120 "agent with an old counter connected" status_is active
pass "agent with an old counter connected"
save_gosentra_log
grep -F '"message counter went back while the agent was offline"' "$out/gosentra.log" \
    || fail "the counter of the agent has not gone back"
write_lines after 50 10
check_lines 60 after
