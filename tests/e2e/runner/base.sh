# What a stock agent does with a stock server: it enrolls, its lines arrive with
# their fields, it answers an integrity check and runs an active response.

source "${BASH_SOURCE[0]%/*}/lib.sh"

laravel_log=/var/log/test/laravel.log

fim_rows_arrived() {
    agent | is_true '(.state_rows.fim_file // 0) >= 3'
}

# firewall-drop logs the address before it calls iptables, so its log does not
# show whether the block works.
address_is_blocked() {
    host exec -T agent iptables -S INPUT | grep -qxF -- "-A INPUT -s $srcip/32 -j DROP"
}

wait_for_agent

# The agent has used the token up. A second agent gets nothing for it.
description="second use of the token refused"
if answer=$(host exec -T agent /var/ossec/bin/agent-auth -m gosentra -A e2e-second); then
    fail "agent-auth succeeded: $description"
fi
echo "$answer"
grep -qF 'Invalid password' <<< "$answer" || fail "for another reason: $description"
enrolled=$(curl -fsS --max-time 5 "$api/spike/agents" | jq -c 'map(.name)')
[[ $enrolled == "[\"$agent_name\"]" ]] || fail "enrolled are $enrolled: $description"
pass "$description"

write_lines base 20 10
check_lines 60 base
# VictoriaLogs returns every value as text.
fields='{agent_name: "'$agent_name'", location: "'$nginx_log'", source: "nginx",
    status_code: "404", src_ip: "'$srcip'", url: "/base/00001"}'
row=$(query 'url:="/base/00001"')
echo "$row"
is_true ". + $fields == ." <<< "$row" || fail "the stored line does not have the fields $fields"
pass "nginx line stored with its fields"

trace='[2026-12-29 10:00:00] production.ERROR: Payment of order 4711 failed {"exception":"[object] (RuntimeException(code: 0): Payment of order 4711 failed at /srv/shop/app/Payment.php:42)
[stacktrace]
#0 /srv/shop/app/Http/Controllers/OrderController.php(17): App\\Payment->charge()
#1 {main}
"}'
echo "$trace" >> "$laravel_log"
in_laravel_log="location:=\"$laravel_log\""
wait_for 60 "Laravel error stored" is_stored "$in_laravel_log"
rows=$(query "$in_laravel_log" | jq -sc .)
echo "$rows"
jq -e --arg trace "$trace" 'length == 1 and (.[0] | .source == "laravel" and .level == "error"
    and ._msg == $trace)' <<< "$rows" > /dev/null \
    || fail "the Laravel error is not one event with its stack trace"
pass "Laravel error with its stack trace stored as one event"

wait_for 300 "FIM rows sent because of no_data" fim_rows_arrived
pass "FIM rows sent because of no_data"
agent

body=$(agent | jq -c --arg ip "$srcip" '{agent_id: .id, command: "!firewall-drop", srcip: $ip}')
curl -fsS --max-time 5 -H 'Content-Type: application/json' -d "$body" "$api/spike/ar"
echo
wait_for 60 "$srcip blocked by the active response" address_is_blocked
pass "$srcip blocked by the active response"
cat /ossec-logs/active-responses.log
