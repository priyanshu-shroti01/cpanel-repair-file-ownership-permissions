#!/bin/bash
# Entry point inside the container: install, attack, then scan and repair.
# Usage (from the repository root):
#   docker build -t rfop-test tests/integration
#   docker run --rm -v "$PWD:/src:ro" rfop-test bash /src/tests/integration/run.sh
set -uo pipefail
T=/src/tests/integration; H=/home/alice
bash $T/setup.sh || { echo "FAIL install"; exit 1; }
{
  runuser -u alice -- bash $T/attacks.sh
  out=$(runuser -u svcacct -- bash -c 'printf "{\"items\":[]}" | sudo -n php /opt/repairfileownership/worker/repair-worker.php' 2>&1)
  grep -q 'not a cPanel account' <<<"$out" && echo "PASS non-cPanel system account refused" || echo "FAIL system account: $out"
  rm -rf $H/d2
  runuser -u alice -- php $T/harness.php
  want="alice:nobody 750|alice:nobody 750|alice:mail 750|alice:mail 640|nobody:alice 2770|nobody:alice 755"
  got=$(stat -c '%U:%G %a' $H/public_html $H/.htpasswds $H/etc $H/etc/example.com/passwd $H/lscache $H/lscache/a | paste -sd'|')
  [ "$got" = "$want" ] && echo "PASS cPanel's own owners, groups and modes left alone" || echo "FAIL cPanel layout changed: $got"
  [ "$(stat -c %a $H/public_html/cgi-bin/run.cgi)" = 755 ] && echo "PASS executable kept executable (777 -> 755)" || echo "FAIL run.cgi mode"
  grep -q 'chown user=alice path=tmp owner=' /var/log/repairfileownership/audit.log && echo "PASS audit log written" || echo "FAIL audit log"
} 2>&1 | grep -v 'unable to send audit message' | tee /tmp/results.txt
echo "---"; echo "$(grep -c '^PASS' /tmp/results.txt) passed, $(grep -c '^FAIL' /tmp/results.txt) failed"
! grep -q '^FAIL' /tmp/results.txt
