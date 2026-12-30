# gosentra hangs for longer than an agent waits for an answer, and is restarted
# while lines come in.

source "${BASH_SOURCE[0]%/*}/lib.sh"

wait_for_agent
tolerate_since=$(agent_disconnects)

# Goes on for 5 seconds after the pause.
write_lines freeze 850 10 &
writer=$!
wait_for 30 "first lines stored" is_stored freeze
host pause gosentra
sleep 75
host unpause gosentra
wait "$writer"
check_lines 120 freeze
# Otherwise this would not have been a test of the connection that is replaced.
agent_has_given_up || fail "the agent has not given up its connection"
pass "agent has given up its connection and connected again"

tolerate_since=$(agent_disconnects)
write_lines restart 300 10 &
writer=$!
wait_for 30 "first lines stored" is_stored restart
check_metrics before-restart
host restart gosentra
wait "$writer"
check_lines 120 restart

# The counters start again with the process, so its last ones are only in the log.
save_gosentra_log
first_run=$(sed '/"gosentra stopped"/q' "$out/gosentra.log")
grep -qF '"gosentra stopped"' <<< "$first_run" || fail "gosentra has not stopped by itself"
if grep -E 'dropped|lost|cut before' <<< "$first_run"; then
    fail "gosentra lost lines when it stopped"
fi
pass "no line lost when gosentra stopped"
