# What the scenarios share. Each of them sources this file first. Whatever goes
# wrong, there is a line that starts with FAIL.

set -Eeuo pipefail
# So that all lines come out in their order.
exec 2>&1
trap 'echo "FAIL ${BASH_SOURCE[0]##*/}:$LINENO: $BASH_COMMAND" >&2' ERR
trap finish EXIT

api=http://gosentra:8440
logs=http://victoria-logs:9428
agent_name=e2e-agent
nginx_log=/var/log/test/nginx-access.log
srcip=203.0.113.7
out=/out
# How often the agent has given up its connection before a scenario makes it do
# so. From then on, check_lines tolerates what the agent itself loses with a
# connection. Empty: no line may be missing.
tolerate_since=

fail() {
    echo "FAIL $* (at ${SECONDS}s)" >&2
    exit 1
}

pass() {
    echo "PASS $* (at ${SECONDS}s)"
}

# wait_until <seconds> <command...>
# Fails if the command does not succeed in time.
wait_until() {
    local deadline=$((SECONDS + $1))
    shift
    until "$@"; do
        ((SECONDS < deadline)) || return 1
        sleep 1
    done
}

# wait_for <seconds> <description> <command...>
wait_for() {
    local seconds=$1 description=$2
    shift 2
    wait_until "$seconds" "$@" || fail "not within ${seconds}s: $description"
}

# Succeeds if the jq filter $1 prints `true` for the input. The exit status of
# `jq -e` does not do: jq 1.6 also reports success for empty input, which is
# what the functions below print for an agent that is not enrolled yet.
is_true() {
    [[ $(jq "$1") == true ]]
}

# host <arguments of docker compose...>
# Only scripts/e2e.ps1 can use docker. It runs the command for this project, and
# this function prints the output of the command and returns its exit code.
host() {
    local request=$out/steps/$EPOCHREALTIME
    local deadline=$((SECONDS + 120))
    echo "docker compose $* (at ${SECONDS}s)" >&2
    mkdir -p "$out/steps"
    # Renamed, so that nobody reads half a file.
    printf '%s\n' "$@" > "$request.tmp"
    mv "$request.tmp" "$request.ask"
    until [[ -e $request.done ]]; do
        ((SECONDS < deadline)) || fail "scripts/e2e.ps1 has not run: docker compose $*"
        sleep 0.2
    done
    cat "$request.out"
    return "$(< "$request.done")"
}

agent() {
    curl -fsS --max-time 5 "$api/spike/agents" \
        | jq -c --arg name "$agent_name" '.[] | select(.name == $name)'
}

agent_is_connected() {
    agent | is_true '.connected == true and (.version // "" | startswith("v4.14."))'
}

wait_for_agent() {
    wait_for 120 "agent $agent_name enrolled and connected" agent_is_connected
    pass "agent $agent_name enrolled and connected"
}

# query <LogsQL>
# The rows that VictoriaLogs finds, one JSON object per line.
query() {
    curl -fsS --max-time 10 "$logs/select/logsql/query" --data-urlencode "query=_time:1h $1"
}

is_stored() {
    [[ -n $(query "$1") ]]
}

# write_lines <prefix> <count> <per second>
# Requests for /<prefix>/00001 and so on, evenly spread. Keeps their numbers.
write_lines() {
    local prefix=$1 count=$2 rate=$3
    local start=${EPOCHREALTIME/./} i number time early
    exec 3>> "$nginx_log" 4> "$out/$prefix.written"
    for ((i = 1; i <= count; i++)); do
        printf -v number '%05d' "$i"
        printf -v time '%(%d/%b/%Y:%H:%M:%S %z)T' -1
        echo "$srcip - - [$time] \"GET /$prefix/$number HTTP/1.1\" 404 153 \"-\" \"e2e\"" >&3
        echo "$number" >&4
        early=$((start + i * 1000000 / rate - ${EPOCHREALTIME/./}))
        if ((early > 0)); then
            sleep "$((early / 1000000)).$(printf '%06d' $((early % 1000000)))"
        fi
    done
    exec 3>&- 4>&-
}

# The numbers of the stored lines of a prefix, sorted, each as often as it is
# stored.
vlogs_numbers() {
    query "url:~\"^/$1/\" | fields url" | jq -r '.url | split("/")[2]' | sort
}

vlogs_unique() {
    vlogs_numbers "$1" | uniq
}

all_stored() {
    vlogs_unique "$1" > "$out/$1.stored" \
        && comm -23 "$out/$1.written" "$out/$1.stored" > "$out/$1.missing" \
        && [[ ! -s $out/$1.missing ]]
}

# Sorted numbers as ranges, such as `00003-00017 00020`.
ranges() {
    awk '
        NR > 1 && $1 == last + 1 { last = $1; next }
        NR > 1 { print_range() }
        { first = last = $1 }
        END { if (NR) print_range() }
        function print_range() {
            if (first == last) printf "%05d ", first
            else printf "%05d-%05d ", first, last
        }'
}

# check_lines <seconds> <prefix>
# Compares the numbers that were written with those in VictoriaLogs.
check_lines() {
    local seconds=$1 prefix=$2 written distinct stored unknown missing
    written=$(wc -l < "$out/$prefix.written")
    wait_until "$seconds" all_stored "$prefix" || echo "waited ${seconds}s for all lines of $prefix"
    distinct=$(wc -l < "$out/$prefix.stored")
    stored=$(vlogs_numbers "$prefix" | wc -l)
    echo "$written lines of $prefix written, $distinct stored, $((stored - distinct)) more than once"
    unknown=$(comm -13 "$out/$prefix.written" "$out/$prefix.stored" | ranges)
    [[ -z $unknown ]] || fail "lines of $prefix were stored but not written: $unknown"
    missing=$(wc -l < "$out/$prefix.missing")
    if ((missing > 0)); then
        [[ -n $tolerate_since ]] && is_lost_by_agent "$prefix" \
            || fail "$missing of $written lines of $prefix are missing: $(ranges < "$out/$prefix.missing")"
    fi
    pass "lines of $prefix stored"
}

# How often the agent has given up its connection, by its own log.
agent_disconnects() {
    grep -c 'Setting lock' /ossec-logs/ossec.log || true
}

agent_has_given_up() {
    (($(agent_disconnects) > tolerate_since))
}

# is_lost_by_agent <prefix>
# Whether the missing lines can be those that the agent loses when it gives up a
# connection, see section 7 of docs/protocol/wazuh-4.14.md: the one that it is
# just sending, or two if gosentra has got a part of a message. That gosentra
# has read everything else, check_metrics ensures.
is_lost_by_agent() {
    local missing=$out/$1.missing disconnects truncated longest=1 range
    disconnects=$(($(agent_disconnects) - tolerate_since))
    truncated=$(curl -fsS --max-time 5 "$api/metrics" | dropped_events truncated) || return
    if ((truncated > 0)); then
        longest=2
    fi
    (($(wc -l < "$missing") <= disconnects + truncated)) || return
    for range in $(ranges < "$missing"); do
        # Of a single line, both ends are the same.
        ((10#${range#*-} - 10#${range%-*} < longest)) || return
    done
    for range in $(ranges < "$missing"); do
        echo "NOTE $range of $1 is missing, lost by the agent when it gave up a connection" \
            "(disconnects: $disconnects, of these within a message: $truncated)"
    done
}

# dropped_events <reason>
# The value of this counter in the metrics on stdin.
dropped_events() {
    awk -v name="gosentra_events_dropped_total{reason=\"$1\"}" \
        '$1 == name { value = $2 } END { if (value == "") exit 1; print value }'
}

# check_metrics <name>
# Prints and saves what the running gosentra has counted. No line may be lost.
check_metrics() {
    local file=$out/metrics-$1.txt dropped tolerated=0
    curl -fsS --max-time 5 "$api/metrics" > "$file"
    grep -E '^gosentra_events_(received|dropped)_total' "$file"
    awk '$1 == "gosentra_cgroup_memory_peak_bytes" { printf "memory peak %.1f MiB\n", $2 / 1048576 }' "$file"
    # Without a single counter, nobody would have counted.
    dropped=$(awk '/^gosentra_events_dropped_total/ { n++; sum += $2 } END { print n ? sum : "unknown" }' "$file")
    if [[ -n $tolerate_since ]]; then
        # What this stands for, check_lines has examined.
        tolerated=$(dropped_events truncated < "$file")
    fi
    [[ $dropped == "$tolerated" ]] || fail "lines dropped by gosentra: $dropped"
}

# start_outage <prefix> <per second> <seconds>
# Stops VictoriaLogs while lines are written for this long.
start_outage() {
    outage_prefix=$1
    write_lines "$1" $(($2 * $3)) "$2" &
    writer=$!
    wait_for 30 "first lines stored" is_stored "$1"
    host stop victoria-logs
    stopped=$SECONDS
}

# Starts VictoriaLogs again, not before it was down for 75 seconds. Within 120
# seconds, all lines have to be there.
end_outage() {
    local left=$((stopped + 75 - SECONDS)) started
    if ((left > 0)); then
        sleep "$left"
    fi
    host start victoria-logs
    started=$SECONDS
    wait "$writer"
    check_lines $((started + 120 - SECONDS)) "$outage_prefix"
}

# Saves the log of gosentra, over all its starts.
save_gosentra_log() {
    host logs --no-color --no-log-prefix gosentra > "$out/gosentra.log"
}

# How often the agent has connected, by its own log.
agent_connections() {
    grep -c 'Connected to the server' /ossec-logs/ossec.log
}

# Runs at the end of every scenario, also of one that has failed.
finish() {
    local status=$?
    trap - ERR
    set +e
    (check_metrics end) || status=1
    echo "$(($(agent_connections) - 1)) reconnects of the agent"
    # What the agent loses on its side, gosentra cannot count.
    grep -E 'may be lost|Partial write' /ossec-logs/ossec.log
    ((status)) || pass "scenario finished"
    exit "$status"
}
