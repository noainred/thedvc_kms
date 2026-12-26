#!/bin/bash
# Checks the recovery server's package on a freshly booted Rocky Linux 9 or
# 10 machine (a throwaway one: it installs, breaks things and removes them),
# and with it that a key node of which nothing is left comes back.
# The key node goes on the same machine, which is not how the product is
# meant to be run: here one stands for the other's loss.
#
#   recovery-test.sh RPMS RELEASES V1 V2
#
# The arguments are those of server-test.sh. Run it as root. It needs curl.
# Every line is "ok" or "FAIL"; it ends with an error if there was a FAIL.
[ $# -eq 4 ] || { sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }
RPMS=$1 REL=$2 V1=$3 V2=$4
bad=0
say() { echo; echo "## $*"; }
ok() { # ok WHAT COMMAND...: the command has to succeed
	local what=$1; shift
	if out=$("$@" 2>&1); then echo "ok    $what"; else echo "FAIL  $what: $(tail -3 <<<"$out" | tr '\n' ' ')"; bad=1; fi
}
no() { # no WHAT COMMAND...: the command has to fail
	local what=$1; shift
	if out=$("$@" 2>&1); then echo "FAIL  $what: $(tail -3 <<<"$out" | tr '\n' ' ')"; bad=1; else echo "ok    $what"; fi
}
is() { # is WHAT WANT GOT
	if [ "$2" = "$3" ]; then echo "ok    $1"; else echo "FAIL  $1: want '$2', have '$3'"; bad=1; fi
}
until_ok() { # until_ok SECONDS COMMAND...
	local n=$1; shift
	for _ in $(seq $((n * 5))); do "$@" >/dev/null 2>&1 && return 0; sleep 0.2; done
	return 1
}
active() { [ "$(systemctl is-active "$1")" = active ]; }
pid() { systemctl show -p MainPID --value "$1"; }
release() { # release NODE VERSION COMMAND
	(cd "$REL/r$2" && dvc-upgrade "$3" -config "/etc/dvc-$1/upgrade.json" -manifest manifest.json -sig manifest.json.sig -bundle "dvc-gate-kms-$2-linux-amd64.tar.gz")
}
unseal() { for i in 0 1 2; do echo "${shares[$i]}" | kmsd unseal >/dev/null; done; kmsd status | grep -Eq "^sealed +no"; }
sock=/run/dvc-kms/admin.sock
put() { curl -sf -o /dev/null --unix-socket $sock -X PUT "http://x/v1/vault/$1/root" -d "{\"value\":\"$(printf %s "$2" | base64)\",\"kind\":\"password\"}"; }
get() { curl -sf --unix-socket $sock "http://x/v1/vault/$1/root?reason=test" | sed 's/.*"value":"\([^"]*\)".*/\1/' | base64 -d; }
key() { curl -s --unix-socket $sock -X POST http://x/v1/keys -d "{\"name\":\"$1\",\"type\":\"aes256-gcm\"}"; }
everything() { kmsd recovery status | grep -q "it has everything" && ! kmsd recovery status | grep -q "only here"; }

say "install the packages"
ok "installed" rpm -i "$RPMS"/dvc-gate-kms-{upgrade,keynode,recovery}-[0-9]*.x86_64.rpm
u=dvc-recovery
is "$u has no shell and no home" "/:/sbin/nologin" "$(getent passwd $u | cut -d: -f6,7)"
is "/var/lib/$u is for $u alone" "700 $u:$u" "$(stat -c '%a %U:%G' /var/lib/$u)"
is "/etc/$u belongs to root" "755 root:root" "$(stat -c '%a %U:%G' /etc/$u)"
is "$u is not enabled by installing" disabled "$(systemctl is-enabled $u)"
cat > /etc/dvc-kms/kmsd.json <<END
{"region":"kr","data_dir":"/var/lib/dvc-kms","audit_dir":"/var/log/dvc-kms","admin_socket":"$sock"}
END
chown root:dvc-kms /etc/dvc-kms/kmsd.json; chmod 0640 /etc/dvc-kms/kmsd.json
cat > /etc/$u/$u.json <<END
{"name":"localhost","listen":":8300","dir":"/var/lib/$u","keep_days":30,"min_free_mib":100,"status_socket":"/run/$u/status.sock"}
END
for n in kms recovery; do install -m 0644 "$REL/release-keys.json" /etc/dvc-$n/release-keys.json; done

say "the first release"
ok "key node" release kms "$V1" install
mapfile -t shares < <(kmsd init -print-all | sed -n 's/^ *share [0-9]*: //p')
ok "the key node is unsealed" unseal
ok "recovery server" release recovery "$V1" install
ok "its settings read well" dvc-recovery check
ok "the unit verifies" systemd-analyze verify /usr/lib/systemd/system/$u.service
ok "it runs" active $u
is "as nobody in particular" "$u" "$(ps -o user= -p "$(pid $u)" | tr -d ' ')"
is "without any capability" "0000000000000000 " "$(grep -E '^Cap(Eff|Bnd|Prm)' "/proc/$(pid $u)/status" | awk '{print $2}' | sort -u | tr '\n' ' ')"
echo "      $(systemd-analyze security $u --no-pager | tail -1)"
no "it answers nobody yet" curl -sk -m 3 https://localhost:8300/v1/state

say "the two are paired"
put stg-01 before
code=$(dvc-recovery pair | grep -E '^[A-Z2-7]{6}-')
is "what the command made belongs to the service" "600 $u:$u" "$(stat -c '%a %U:%G' /var/lib/$u/pairing.json)"
no "a code with a letter missing" sh -c "printf '%s\ntest\nyes\n' '${code%?}' | kmsd recovery set localhost:8300"
ok "with the code" sh -c "printf '%s\ntest\nyes\n' '$code' | kmsd recovery set localhost:8300 | grep -q 'It is there'"
no "the code is good once" sh -c "printf '%s\ntest\nyes\n' '$code' | kmsd recovery set localhost:8300"
no "a stranger is not answered" curl -sk -m 3 https://localhost:8300/v1/state
ok "it is told on the recovery server" sh -c 'dvc-recovery status | grep -q "goes on"'

say "what happens is there at once"
put stg-02 after
key app-1 >/dev/null
ok "the recovery server has everything" until_ok 10 everything
stop=$(date +%s); systemctl stop $u
ok "without it no key is made" sh -c "$(declare -f key); sock=$sock; key app-2 | grep -q 'recovery server'"
is "and that is said soon" yes "$([ $(($(date +%s) - stop)) -lt 15 ] && echo yes)"
ok "a password is stored all the same" put stg-03 while-away
ok "it is known that this one is only here" until_ok 10 sh -c 'kmsd recovery status | grep -q "only here"'
systemctl start $u
ok "it catches up by itself" until_ok 40 everything
kill -9 "$(pid $u)"
put stg-04 after-a-crash
ok "after a crash as well" until_ok 60 everything
before=$(date '+%Y-%m-%d %H:%M:%S'); sleep 1.2
put stg-05 the-last-one
ok "the last one is there" until_ok 10 everything
ok "all that is kept is in order" dvc-recovery verify
no "no password is there to be read" grep -rqa -e after-a-crash -e "$(printf %s after-a-crash | base64)" /var/lib/$u

say "the key node is gone, all of it"
systemctl stop dvc-kmsd
for d in /var/lib/dvc-kms /var/log/dvc-kms; do find $d -mindepth 1 -delete; done
cd /root || exit 1
ok "what it is put back from is written" dvc-recovery export kr.recovery
is "for root alone" "600 root:root" "$(stat -c '%a %U:%G' kr.recovery)"
no "not over a file that is there" dvc-recovery export kr.recovery
no "not with too few shares" sh -c "printf '%s\n%s\n' '${shares[0]}' '${shares[1]}' | kmsd restore kr.recovery"
three() { printf '%s\n' "${shares[@]:1:3}"; }
three | kmsd restore -check kr.recovery >check.out 2>&1
rc=$?
if grep -q "raising the limit on locked memory" check.out; then
	echo "--    root cannot raise limits on this machine; the restore is done as the service account"
	install -d -m 0700 -o dvc-kms -g dvc-kms /var/lib/dvc-kms/in
	install -m 0400 -o dvc-kms kr.recovery /var/lib/dvc-kms/in/
	back() { runuser -u dvc-kms -- kmsd restore "$@" /var/lib/dvc-kms/in/kr.recovery; }
	three | back -check >check.out 2>&1; rc=$?
else
	back() { kmsd restore "$@" kr.recovery; }
fi
is "the drill succeeds" 0 $rc
cd /var/lib/dvc-kms || exit 1
three | back >/root/back.out 2>&1
is "it is put back" 0 $?
cd /
ok "it says until when" grep -q "goes on until" /root/back.out
systemctl start dvc-kmsd
ok "it opens with the same shares" unseal
for p in stg-01:before stg-02:after stg-03:while-away stg-04:after-a-crash stg-05:the-last-one; do is "the password of ${p%%:*}" "${p#*:}" "$(get "${p%%:*}")"; done
ok "the key that was made" sh -c "curl -sf --unix-socket $sock http://x/v1/keys/app-1"
is "the files are the service's" "600 dvc-kms:dvc-kms" "$(stat -c '%a %U:%G' /var/lib/dvc-kms/kms.db)"
ok "the audit log is whole" sh -c 'kmsd audit-keys > /root/audit-keys.json && kmsd audit-verify -log /var/log/dvc-kms/audit.log -keys /root/audit-keys.json'
ok "it sends to the recovery server again" until_ok 40 everything
is "in a stream of its own" 2 "$(dvc-recovery status | awk 'NR>2 {print $NF; print $(NF-2)}' | grep -Ec '^[0-9a-f]{8}$')"

say "as it was at a time"
ok "what was there before the last one" dvc-recovery export -before "$before" -stream "$(dvc-recovery status | awk '/ [0-9a-f]{8}$/ {print $NF; exit}')" /root/earlier.recovery
no "not of before there was anything" dvc-recovery export -before "2020-01-01 00:00" /root/none.recovery
no "and nothing is left of that" test -e /root/none.recovery

say "who can do what"
no "the key node's account cannot read what is there" runuser -u dvc-kms -- ls /var/lib/$u
no "the service cannot write elsewhere" nsenter -t "$(pid $u)" -m test -w /etc/$u/$u.json
no "its account cannot change the program" runuser -u $u -- sh -c "echo x >> /opt/$u/current/bin/$u"
no "nobody else reaches the status socket" runuser -u dvc-kms -- curl -s --unix-socket /run/$u/status.sock http://x/v1/sys/status

say "the next release"
ok "recovery server" release recovery "$V2" install
is "runs it" "{\"version\":\"$V2\"}" "$(curl -s --unix-socket /run/$u/status.sock http://x/v1/sys/status)"
ok "the key node goes on with it" until_ok 60 everything
ok "back to the one before" dvc-upgrade rollback -config /etc/$u/upgrade.json
is "runs that" "{\"version\":\"$V1\"}" "$(curl -s --unix-socket /run/$u/status.sock http://x/v1/sys/status)"
ok "taken out of use" sh -c "printf 'test\nyes\n' | kmsd recovery off"
ok "the files are as installed" rpm -V dvc-gate-kms-recovery

say "remove the package"
ok "removed" rpm -e dvc-gate-kms-recovery
no "nothing of it runs" pgrep -f /opt/$u
ok "what came from the key node is still there" test -d /var/lib/$u/streams
rm -f /root/*.recovery /root/check.out /root/back.out /root/audit-keys.json

echo
[ $bad -eq 0 ] && echo "all ok" || echo "there were failures"
exit $bad
