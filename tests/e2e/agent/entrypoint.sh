#!/usr/bin/env bash
# Configures the stock agent for the test, starts it and follows its log.
set -euo pipefail

conf=/var/ossec/etc/ossec.conf

# The password of this throwaway setup, the same as in scripts/e2e.ps1.
install -m 640 -o root -g wazuh /dev/null /var/ossec/etc/authd.pass
echo 'test-pass' > /var/ossec/etc/authd.pass

mkdir -p /opt/fimtest /var/log/test
for name in a b c; do
    echo "setting = $name" > "/opt/fimtest/$name.conf"
done
: > /var/log/test/access.log

localfile='  <localfile>\n    <log_format>syslog</log_format>\n    <location>/var/log/test/access.log</location>\n  </localfile>\n\n'
sed -i \
    -e 's|<address>.*</address>|<address>gosentra</address>|' \
    -e '\|<directories>/bin,|d' \
    -e 's|<directories>.*</directories>|<directories>/opt/fimtest</directories>|' \
    -e '/<syscheck>/,/<\/syscheck>/ s|<interval>.*</interval>|<interval>10s</interval>|' \
    -e "0,\\|</ossec_config>| s|</ossec_config>|${localfile}&|" \
    "$conf"

echo 'Configuration under test:'
grep -nE '<address>|<directories|<interval>10s|/var/log/test' "$conf"

/var/ossec/bin/wazuh-control start
exec tail -n +1 -F /var/ossec/logs/ossec.log
