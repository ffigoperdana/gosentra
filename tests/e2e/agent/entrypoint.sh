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

# The agent sends its enrollment token as the enrollment password.
install -m 640 -o root -g wazuh /run/enroll.token /var/ossec/etc/authd.pass

mkdir -p /opt/fimtest /var/log/test
for name in a b c; do
    echo "setting = $name" > "/opt/fimtest/$name.conf"
done
: > /var/log/test/nginx-access.log

localfile='  <localfile>\n    <log_format>syslog</log_format>\n    <location>/var/log/test/nginx-access.log</location>\n  </localfile>\n\n'
# The Dockerfile has already set the address of the manager.
edit '\|<directories>/bin,|d'
edit 's|<directories>.*</directories>|<directories>/opt/fimtest</directories>|'
edit '/<syscheck>/,/<\/syscheck>/ s|<interval>.*</interval>|<interval>10s</interval>|'
edit "0,\\|</ossec_config>| s|</ossec_config>|${localfile}&|"

echo 'Configuration under test:'
grep -nE '<address>|<directories|<interval>10s|/var/log/test' "$conf"

/var/ossec/bin/wazuh-control start
exec tail -n +1 -F /var/ossec/logs/ossec.log
