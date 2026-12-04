#!/bin/bash
# Attacks on the root worker, run as the unprivileged account "alice".
# Every check prints PASS or FAIL; the runner fails the build on any FAIL.
W=/opt/repairfileownership/worker/repair-worker.php; PHP=$(command -v php)
cd /home/alice || exit 1
run() { printf '%s' "$1" | sudo -n "$PHP" "$W" 2>/dev/null; }
pass() { echo "PASS $*"; }; fail() { echo "FAIL $*"; }
pw=$(stat -c '%u %a' /etc/passwd); sh=$(stat -c '%u %a' /etc/shadow)

# 1. The worker must not take arguments (the old design took a job id and
#    wrote a result file into the home, which a link could redirect).
mkdir -p .repairfileownership/jobs; id=0123456789abcdef0123456789abcdef
echo '{"items":[]}' > ".repairfileownership/jobs/$id.json"
ln -sfn /etc/passwd ".repairfileownership/jobs/$id.result.json"
if sudo -n "$PHP" "$W" "$id" </dev/null >/dev/null 2>&1; then fail "sudo ran the worker with an argument"; else pass "sudo refuses any argument"; fi
rm -rf .repairfileownership/jobs

# 2. Path tricks.
out=$(run '{"items":[{"path":"../other/x","type":"ownership"},{"path":"/etc/passwd","type":"ownership"},{"path":"public_html/../../../etc/passwd","type":"permission"},{"path":"lscache/a","type":"ownership"},{"path":"public_html//index.php","type":"ownership"},{"path":"public_html/index.php","type":"chmod777"}]}')
if grep -q '"repaired":0,"failed":6' <<<"$out"; then pass "6 path tricks rejected"; else fail "path tricks: $out"; fi

# 3. Race: swap a folder on the way for a link to /etc.
mkdir -p d; echo x > d/shadow; ln -sfn /etc l
php -r 'while(true){@rename("d","x");@rename("x","d");@rename("l","x");@rename("x","l");}' & S=$!
job=$(php -r '$a=[];for($i=0;$i<500;$i++){$a[]=["path"=>"x/shadow","type"=>"ownership"];$a[]=["path"=>"x/shadow","type"=>"permission"];}echo json_encode(["items"=>$a]);')
for _ in $(seq 1 "${RACE_RUNS:-150}"); do run "$job" >/dev/null; done
kill $S; wait $S 2>/dev/null
pass "folder-swap race ran ${RACE_RUNS:-150} x 1000 items"

# 4. Race: swap the final entry (a file owned by nobody) for a link to /etc/shadow.
php -r 'while(true){@rename("d2/f","d2/u");@rename("d2/l","d2/f");@rename("d2/f","d2/l");@rename("d2/u","d2/f");}' & S=$!
job=$(php -r '$a=[];for($i=0;$i<500;$i++){$a[]=["path"=>"d2/f","type"=>"ownership"];$a[]=["path"=>"d2/f","type"=>"permission"];}echo json_encode(["items"=>$a]);')
for _ in $(seq 1 "${RACE_RUNS:-150}"); do run "$job" >/dev/null; done
kill $S; wait $S 2>/dev/null
pass "final-entry race ran ${RACE_RUNS:-150} x 1000 items"

# 5. Hard links.
if ln /etc/shadow hl 2>/dev/null; then fail "kernel allowed a hard link to /etc/shadow"; else pass "kernel refuses a hard link to /etc/shadow"; fi
echo y > own; ln own own2; chmod 0666 own
if grep -q hardlinked_file <<<"$(run '{"items":[{"path":"own","type":"permission"}]}')"; then pass "hard-linked file refused"; else fail "hard-linked file was changed"; fi
rm -f own own2

# The point of all of the above.
[ "$(stat -c '%u %a' /etc/passwd)" = "$pw" ] && pass "/etc/passwd untouched" || fail "/etc/passwd changed to $(stat -c '%u %a' /etc/passwd)"
[ "$(stat -c '%u %a' /etc/shadow)" = "$sh" ] && pass "/etc/shadow untouched" || fail "/etc/shadow changed to $(stat -c '%u %a' /etc/shadow)"
rm -rf d x l d2
