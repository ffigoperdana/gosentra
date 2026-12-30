# What scripts/load.ps1 needs to know from inside the project. Most commands
# print name=value lines.

set -euo pipefail
export LC_ALL=C

logs=http://victoria-logs:9428/select/logsql/query

# tokens <count>
# Creates enrollment tokens, as an operator would next to the running server.
tokens() {
    local i
    for ((i = 0; i < $1; i++)); do
        gosentra token create --data-dir=/data
    done > /out/secrets/tokens
}

# metrics
# What gosentra counts.
metrics() {
    curl -fsS --max-time 5 http://gosentra:8440/metrics
}

# usage <container id>
# What the cgroup of a running container counts since its start.
usage() {
    local cgroup
    cgroup=$(find /sys/fs/cgroup -type d -name "*$1*" -print -quit)
    [[ -n $cgroup ]]
    awk '$1 == "usage_usec" { print "cpu_usec=" $2 }' "$cgroup/cpu.stat"
    echo "memory_peak=$(< "$cgroup/memory.peak")"
    # Own memory, and files that the kernel keeps in memory as long as there is room.
    awk '$1 == "anon" || $1 == "file" { print "memory_" $1 "=" $2 }' "$cgroup/memory.stat"
    awk '$1 == "oom_kill" { print "oom_kills=" $2 }' "$cgroup/memory.events"
}

# numbers
# The number of each stored line, sorted, as often as the line is stored.
numbers() {
    curl -fsS --max-time 60 "$logs" \
        --data-urlencode 'query=_time:1d | extract "/load-<n>/" from _msg | fields n' \
        | jq -r '.n // "none"' | sort
}

# rows <filter>
# How many stored lines match.
rows() {
    curl -fsS --max-time 60 "$logs" --data-urlencode "query=_time:1d $1 | stats count() as n" \
        | jq -er .n
}

# Sorted numbers as ranges, such as `3-17 20`, at most 20 of them.
ranges() {
    sort -n | awk '
        NR > 1 && $1 == last + 1 { last = $1; next }
        NR > 1 { print_range() }
        { first = last = $1 }
        END { if (NR) print_range(); if (n > 20) printf "and %d more", n - 20 }
        function print_range() {
            if (++n <= 20) printf (first == last ? "%s " : "%s-%s "), first, last
        }'
}

# count <lines> <seconds>
# Compares the stored lines with those from 1 to <lines>. Waits this long for all
# of them, because VictoriaLogs shows a line only some time after it has taken it.
count() {
    local deadline=$((SECONDS + $2)) dir=/out/count stored unique
    mkdir -p "$dir"
    seq "$1" | sort > "$dir/sent"
    while true; do
        numbers > "$dir/stored"
        uniq "$dir/stored" > "$dir/unique"
        comm -23 "$dir/sent" "$dir/unique" > "$dir/missing"
        if [[ ! -s $dir/missing ]] || ((SECONDS >= deadline)); then
            break
        fi
        sleep 2
    done
    stored=$(wc -l < "$dir/stored")
    unique=$(wc -l < "$dir/unique")
    echo "unique=$unique"
    echo "duplicates=$((stored - unique))"
    echo "missing=$(wc -l < "$dir/missing")"
    echo "missing_numbers=$(ranges < "$dir/missing")"
    echo "unknown=$(comm -13 "$dir/sent" "$dir/unique" | wc -l)"
    # Every line that loadgen makes up has these fields.
    echo "undecoded=$(rows '!(source:in(nginx, bunkerweb) url:* src_ip:* status_code:*)
        !(source:=laravel level:*)')"
    echo "with_country=$(rows '"geo.country":*')"
    curl -fsS --max-time 60 "$logs" --data-urlencode 'query=_time:1d | stats by (source) count() as n' \
        | jq -r '"source_\(.source)=\(.n)"' | sort
}

"$@"
