#!/bin/bash
# Checks three key nodes that work as one, each on a machine of its own:
# freshly booted Rocky Linux 9 or 10 (throwaway ones: it installs, cuts the
# network and kills things). It runs beside them, not on one of them.
#
#   cluster-test.sh RUN V1 V2 NAME=ADDRESS NAME=ADDRESS NAME=ADDRESS
#
# RUN is the command that runs another one on a machine as root, with @ in
# the place of the machine's name: "docker exec -i @". A machine is named as
# RUN knows it, and ADDRESS is where the others reach it. Each has the
# packages in /rpms, and in /rel what server-test.sh wants there. RUN has to
# work while the machine's network is cut.
# Every line is "ok" or "FAIL"; it ends with an error if there was a FAIL.
[ $# -eq 6 ] || { sed -n '2,14p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }
RUN=$1 V1=$2 V2=$3
declare -A at
names=()
for x in "${@:4}"; do names+=("${x%%=*}"); at[${x%%=*}]=${x#*=}; done
A=${names[0]} B=${names[1]} C=${names[2]}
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
	local end=$((SECONDS + $1)); shift
	while [ $SECONDS -le $end ]; do "$@" >/dev/null 2>&1 && return 0; sleep 0.1; done
	return 1
}
on() { local m=$1; shift; ${RUN//@/$m} "$@"; }
sock=/run/dvc-kms/admin.sock
put() { on "$1" curl -sf -m 8 -o /dev/null --unix-socket $sock -X PUT "http://x/v1/vault/$2/root" -d "{\"value\":\"$(printf %s "$3" | base64)\",\"kind\":\"password\"}"; }
get() { on "$1" curl -sf -m 8 --unix-socket $sock "http://x/v1/vault/$2/root?reason=test" | sed 's/.*"value":"\([^"]*\)".*/\1/' | base64 -d; }
key() { on "$1" curl -sf -m 8 --unix-socket $sock -o /dev/null -X POST http://x/v1/keys -d "{\"name\":\"$2\",\"type\":\"aes256-gcm\"}"; }
unseal() { local i; for i in 0 1 2; do echo "${shares[$i]}" | on "$1" kmsd unseal >/dev/null; done; on "$1" kmsd status | grep -Eq "^sealed +no"; }
sealed() { on "$1" kmsd status | grep -Eq "^sealed +yes"; }
works() { on "$1" curl -sf -m 3 -o /dev/null --unix-socket $sock http://x/v1/sys/backup; }
leader() { # leader MACHINE...: which of them does the work
	local m
	for m; do works "$m" && { echo "$m"; return 0; }; done
	return 1
}
led() { until_ok 20 leader "$@"; leader "$@"; }
well() { on "$1" kmsd cluster status | grep -q "3 of 3 are well"; }
log() { on "$1" sha256sum /var/log/dvc-kms/audit.log | cut -d' ' -f1; }
one_log() { [ "$(log $A)" = "$(log $B)" ] && [ "$(log $A)" = "$(log $C)" ]; }
cable() { on "$1" ip link set "$(on "$1" ip -o -4 addr show | grep -F " ${at[$1]}/" | awk '{print $2}')" "$2"; }
release() { # release MACHINE VERSION COMMAND
	on "$1" sh -c "cd /rel/r$2 && dvc-upgrade $3 -config /etc/dvc-kms/upgrade.json -manifest manifest.json -sig manifest.json.sig -bundle dvc-gate-kms-$2-linux-amd64.tar.gz"
}
invite() { printf 'test\nyes\n' | on "$1" kmsd cluster invite "${@:2}" | sed -n 's/^.*Code: *\(\S*\).*$/\1/p'; }
join() { local m=$1 l=$2 c=$3; shift 3; printf '%s\n' "$@" "$c" | on "$m" kmsd cluster join ${1:+-discard} "${at[$l]}:8201"; }
others() { local m; for m in "${names[@]}"; do [ "$m" = "$1" ] || echo "$m"; done; }

say "three key nodes, each with the first release"
for m in "${names[@]}"; do
	on "$m" sh -c 'rpm -i /rpms/dvc-gate-kms-upgrade-[0-9]*.x86_64.rpm /rpms/dvc-gate-kms-keynode-[0-9]*.x86_64.rpm' >/dev/null 2>&1
	on "$m" sh -c "cat > /etc/dvc-kms/kmsd.json && chown root:dvc-kms /etc/dvc-kms/kmsd.json && chmod 0640 /etc/dvc-kms/kmsd.json" <<-END
	{"region":"kr","data_dir":"/var/lib/dvc-kms","audit_dir":"/var/log/dvc-kms","admin_socket":"$sock","cluster":{"name":"$m","address":"${at[$m]}:8201"}}
	END
	on "$m" install -m 0644 /rel/release-keys.json /etc/dvc-kms/release-keys.json
	# As the README says, for one that runs firewalld.
	on "$m" systemctl start firewalld
	for x in "${names[@]}"; do
		[ "$x" = "$m" ] || on "$m" firewall-cmd -q --permanent --add-rich-rule="rule family=\"ipv4\" source address=\"${at[$x]}\" port port=\"8201\" protocol=\"tcp\" accept"
	done
	ok "$m opens 8201 to the others" on "$m" firewall-cmd --reload
	ok "$m runs $V1 on $(on "$m" sh -c '. /etc/os-release; echo $PRETTY_NAME')" release "$m" "$V1" install
done
mapfile -t shares < <(on $A kmsd init -print-all | sed -n 's/^ *share [0-9]*: //p')
is "there are five shares" 5 "${#shares[@]}"
ok "$A is unsealed" unseal $A
no "8201 is closed as long as there is no cluster" on $B curl -sk -m 3 "https://${at[$A]}:8201/"

say "they become one"
ok "$A begins" sh -c "printf 'test\nyes\n' | ${RUN//@/$A} kmsd cluster begin"
ok "$A works alone" until_ok 20 works $A
put $A before 1
no "a stranger is told nothing at 8201" on $B curl -sk -m 3 "https://${at[$A]}:8201/v1/status"
code=$(invite $A)
no "a code with a letter wrong" join $B $A "$(tr 'A-Y' 'B-Z' <<<"$code")"
ok "$B joins" join $B $A "$code"
no "the code is good once" join $C $A "$code"
ok "$C joins" join $C $A "$(invite $A)"
for m in $B $C; do
	until_ok 20 sealed $m
	ok "$m is unsealed with the shares of $A" unseal $m
done
ok "all three are well" until_ok 40 well $A
is "its key is for the service alone" "600 dvc-kms:dvc-kms" "$(on $B stat -c '%a %U:%G' /var/lib/dvc-kms/cluster.pem)"
is "so is the replicated log" "600 dvc-kms:dvc-kms" "$(on $B stat -c '%a %U:%G' /var/lib/dvc-kms/cluster.db)"
no "$B, which does not lead, takes nothing" put $B x 1
ok "one and the same audit log" until_ok 10 one_log

say "the leader's network is cut"
L=$(led "${names[@]}"); put $L cut 1
cable $L down; t0=$(date +%s%N)
mapfile -t rest < <(others $L)
N=$(led "${rest[@]}")
echo "      $N works $(((($(date +%s%N) - t0) / 1000000))) ms after $L was cut off"
is "what $L had answered is there" 1 "$(get "$N" cut)"
no "$L takes nothing alone" put $L alone 1
no "$L makes no key alone" key $L alone
ok "$N does" put $N cut 2
ok "$L says that nobody leads" sh -c "${RUN//@/$L} kmsd cluster status | grep -q 'NO KEY NODE LEADS'"
cable $L up
ok "all are well again" until_ok 60 well $N
ok "one and the same audit log" until_ok 20 one_log
is "nothing of $L alone is left" "" "$(get $N alone 2>/dev/null)"

say "the leader is killed"
L=$(led "${names[@]}"); put $L killed 1
on $L systemctl kill -s KILL dvc-kmsd; t0=$(date +%s%N)
mapfile -t rest < <(others $L)
N=$(led "${rest[@]}")
echo "      $N works $(((($(date +%s%N) - t0) / 1000000))) ms after $L was killed"
is "what it had answered is there" 1 "$(get $N killed)"
ok "$L comes back sealed" until_ok 30 sealed $L
ok "and is unsealed" unseal $L
ok "all are well" until_ok 40 well $N

say "$V2, one after the other, the leader last"
L=$(led "${names[@]}")
for m in $(others $L) $L; do
	if [ $m = $L ]; then
		ok "$L hands over" on $L kmsd cluster hand-over
	fi
	ok "$m takes $V2" release $m "$V2" install
	ok "$m comes back sealed" until_ok 30 sealed $m
	N=$(led "${names[@]}")
	put $N "up-$m" 1
	ok "$m is unsealed" unseal $m
	ok "all are well" until_ok 40 well $N
done
is "they run one version" 3 "$(on $A kmsd cluster status | grep -cE "(^| )$V2( |\$)")"
ok "one and the same audit log" until_ok 20 one_log

say "each is taken out and comes back, the one it began with too"
for M in "${names[@]}"; do
	mapfile -t rest < <(others $M)
	if [ "$(led "${names[@]}")" = $M ]; then ok "$M hands over" on $M kmsd cluster hand-over; fi
	L=$(led "${rest[@]}")
	ok "$M is taken out" sh -c "printf 'test\nyes\n' | ${RUN//@/$L} kmsd cluster remove $M"
	ok "it says so" until_ok 20 sh -c "${RUN//@/$M} kmsd cluster status | grep -q 'was taken out'"
	put $L "without-$M" 1
	no "it is not let in without giving up what it has" join $M $L "$(invite $L)"
	ok "it joins anew" join $M $L "$(invite $L)" discard test
	until_ok 20 sealed $M; ok "it is unsealed" unseal $M
	ok "all are well" until_ok 40 well $L
	no "there is one original: $M takes nothing" put $M x 1
	ok "one and the same audit log" until_ok 20 one_log
done

say "all but one are gone"
L=$(led "${names[@]}"); mapfile -t rest < <(others $L); M=${rest[0]} O=${rest[1]}
put $L last 1; until_ok 10 one_log
no "not beside one that leads" sh -c "printf 'fire\npromote\n%s\n%s\n%s\n' ${shares[2]} ${shares[3]} ${shares[4]} | ${RUN//@/$M} kmsd cluster promote"
on $L systemctl stop dvc-kmsd
cable $O down
until_ok 20 sh -c "${RUN//@/$M} kmsd cluster status | grep -q 'NO KEY NODE LEADS'"
no "$M alone does nothing" put $M x 1
no "two shares are not enough" sh -c "printf 'fire\npromote\n%s\n%s\n\n' ${shares[2]} ${shares[3]} | ${RUN//@/$M} kmsd cluster promote"
ok "$M is promoted with three" until_ok 30 sh -c "printf 'fire\npromote\n%s\n%s\n%s\n' ${shares[2]} ${shares[3]} ${shares[4]} | ${RUN//@/$M} kmsd cluster promote"
ok "it works" until_ok 20 works $M
is "it has everything" 1 "$(get $M last)"
ok "and makes keys" key $M after
cable $O up; sleep 3
no "one of before that is back does not work" works $O
ok "the new one still does" works $M
for m in $O $L; do
	on $m systemctl start dvc-kmsd
	until_ok 20 on $m kmsd status
	ok "$m joins anew" join $m $M "$(invite $M)" discard test
	until_ok 20 sealed $m; ok "it is unsealed" unseal $m
done
ok "three again" until_ok 60 well $M
ok "one and the same audit log" until_ok 20 one_log
for m in "${names[@]}"; do
	ok "the log of $m is whole" on $m kmsd audit-verify -log /var/log/dvc-kms/audit.log
	is "nothing of the shares is in what $m wrote" "" "$(on $m sh -c "grep -rls '${shares[2]}' /var/lib/dvc-kms /var/log/dvc-kms; journalctl -u dvc-kmsd --no-pager | grep -o '${shares[2]}'")"
done
echo; [ $bad = 0 ] && echo "all as it should be" || echo "there were FAILs"
exit $bad
