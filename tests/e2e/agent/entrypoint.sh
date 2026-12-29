#!/usr/bin/env bash
# Configures the stock agent for the test, starts it and follows its log.
set -euo pipefail

conf=/var/ossec/etc/ossec.conf

# edit <sed script>
# Fails if the script changes nothing, because then the stock configuration of
# this agent version is not the one expected here.
edit() {
    local before
    before=$(cat "$conf")
    sed -i "$1" "$conf"
    if [[ $(cat "$conf") == "$before" ]]; then
        echo "entrypoint: this sed script changed nothing in $conf: $1" >&2
        exit 1
    fi
}

configure() {
    # The agent sends its enrollment token as the enrollment password.
    install -m 640 -o root -g wazuh /run/enroll.token /var/ossec/etc/authd.pass

    mkdir -p /opt/fimtest
    for name in a b c; do
        echo "setting = $name" > "/opt/fimtest/$name.conf"
    done
    touch /var/log/test/nginx-access.log /var/log/test/laravel.log

    local nginx='  <localfile>\n    <log_format>syslog</log_format>\n    <location>/var/log/test/nginx-access.log</location>\n  </localfile>\n\n'
    # A new event starts with a time in brackets, so a stack trace stays with its
    # error.
    local laravel='  <localfile>\n    <log_format>multi-line-regex</log_format>\n    <multiline_regex match="start" replace="no-replace">^\\[\\d{4}-\\d{2}-\\d{2}</multiline_regex>\n    <location>/var/log/test/laravel.log</location>\n  </localfile>\n\n'
    # The Dockerfile has already set the address of the manager.
    edit '\|<directories>/bin,|d'
    edit 's|<directories>.*</directories>|<directories>/opt/fimtest</directories>|'
    edit '/<syscheck>/,/<\/syscheck>/ s|<interval>.*</interval>|<interval>10s</interval>|'
    edit "0,\\|</ossec_config>| s|</ossec_config>|${nginx}${laravel}&|"
}

# Not again when a scenario starts the container a second time.
if [[ ! -e /configured ]]; then
    configure
    touch /configured
fi

echo 'Configuration under test:'
grep -nE '<address>|<directories|<interval>10s|<multiline_regex|/var/log/test' "$conf"

/var/ossec/bin/wazuh-control start
exec tail -n +1 -F /var/ossec/logs/ossec.log
