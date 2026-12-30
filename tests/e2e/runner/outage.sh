# VictoriaLogs is down for longer than an agent waits for an answer. With the
# default size, the event queue takes all lines, so the agent does not notice.

source "${BASH_SOURCE[0]%/*}/lib.sh"

wait_for_agent
disconnects=$(agent_disconnects)

# Goes on for 15 seconds after the outage.
start_outage outage 50 95
end_outage
(($(agent_disconnects) == disconnects)) || fail "the agent has given up its connection"
pass "agent stayed connected"
