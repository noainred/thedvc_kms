#!/bin/bash
# Checks the gate and portal packages on a freshly booted Rocky Linux 9 or
# 10 machine (a throwaway one: it installs, breaks things and removes them).
# The key node package goes on the same machine, which is not how the
# product is meant to be run: it is here so that the others have a key node
# to ask.
#
#   nodes-test.sh RPMS RELEASES V1 V2
#
# The arguments are those of server-test.sh. Run it as root. It needs
# openssl, curl and nft. Every line is "ok" or "FAIL"; it ends with an error
# if there was a FAIL.
#
# No account is made here (that takes a mail server and a person), so the
# console's port has to stay shut to everybody from start to end.
[ $# -eq 4 ] || { sed -n '2,17p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }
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
# Whoever is not on the list gets no answer at all, not even a refusal.
shut() { curl -sk -m 1 -o /dev/null https://127.0.0.1:9444/login; [ $? -eq 28 ]; }
table() { nft list table inet dvc_gate; }
release() { # release NODE VERSION COMMAND
	(cd "$REL/r$2" && dvc-upgrade "$3" -config "/etc/dvc-$1/upgrade.json" -manifest manifest.json -sig manifest.json.sig -bundle "dvc-gate-kms-$2-linux-amd64.tar.gz")
}

say "install the packages"
ok "installed" rpm -i "$RPMS"/dvc-gate-kms-{upgrade,keynode,gate,portal}-[0-9]*.x86_64.rpm
for u in dvc-gate dvc-gate-fw dvc-portal; do
	is "$u has no shell and no home" "/:/sbin/nologin" "$(getent passwd $u | cut -d: -f6,7)"
	is "$u is in its own group only" "$u" "$(id -nG $u)"
done
for n in gate portal; do
	is "/opt/dvc-$n belongs to root" "755 root:root" "$(stat -c '%a %U:%G' /opt/dvc-$n)"
	is "/etc/dvc-$n belongs to root" "755 root:root" "$(stat -c '%a %U:%G' /etc/dvc-$n)"
done
for s in dvc-gate dvc-gate-firewall dvc-portal; do
	is "$s is not enabled by installing" disabled "$(systemctl is-enabled $s)"
done
no "the installer does not guess which node is meant" dvc-upgrade status

say "certificates and settings"
work=$(mktemp -d); cd "$work" || exit 1
openssl ecparam -name prime256v1 -genkey -noout -out ca.key
openssl req -x509 -new -key ca.key -subj /CN=test-ca -days 2 -out ca.pem 2>/dev/null
cert() { # cert NAME USAGE
	openssl ecparam -name prime256v1 -genkey -noout -out "$1.key"
	openssl req -new -key "$1.key" -subj "/CN=$1" -out "$1.csr"
	printf 'subjectAltName=DNS:%s,DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=%s\nkeyUsage=digitalSignature\n' "$1" "$2" > "$1.ext"
	openssl x509 -req -in "$1.csr" -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile "$1.ext" -out "$1.pem" 2>/dev/null
}
cert kms serverAuth; cert console serverAuth; cert portal serverAuth
cert gate-kr-01 clientAuth; cert gate-kr-01-fw clientAuth; cert portal-kr-01 clientAuth
install -m 0644 kms.pem ca.pem /etc/dvc-kms/tls/
install -m 0440 -g dvc-kms kms.key /etc/dvc-kms/tls/
install -m 0644 ca.pem console.pem gate-kr-01.pem gate-kr-01-fw.pem /etc/dvc-gate/tls/
install -m 0400 -o dvc-gate console.key gate-kr-01.key /etc/dvc-gate/tls/
install -m 0400 -o dvc-gate-fw gate-kr-01-fw.key /etc/dvc-gate/tls/
install -m 0644 ca.pem portal.pem portal-kr-01.pem /etc/dvc-portal/tls/
install -m 0400 -o dvc-portal portal.key portal-kr-01.key /etc/dvc-portal/tls/
cat > /etc/dvc-kms/kmsd.json <<EOF
{"region":"kr","data_dir":"/var/lib/dvc-kms","audit_dir":"/var/log/dvc-kms","admin_socket":"/run/dvc-kms/admin.sock","listen":"127.0.0.1:8200",
 "tls":{"cert":"/etc/dvc-kms/tls/kms.pem","key":"/etc/dvc-kms/tls/kms.key","client_ca":"/etc/dvc-kms/tls/ca.pem"},
 "clients":[
  {"name":"gate-kr-01","allow":["accounts.login","accounts.read","accounts.self","accounts.decide","accounts.manage"],"door":"console"},
  {"name":"gate-kr-01-fw","allow":["accounts.ips"]},
  {"name":"portal-kr-01","allow":["accounts.apply","accounts.login","accounts.self"],"door":"portal"}],
 "accounts":{"domains":["corp.example"]},
 "mail":{"server":"localhost:5870","tls":"starttls","ca_file":"/etc/dvc-kms/tls/ca.pem","from":"dvc-gate@corp.example","contact":"test"}}
EOF
chown root:dvc-kms /etc/dvc-kms/kmsd.json; chmod 0640 /etc/dvc-kms/kmsd.json
cat > /etc/dvc-gate/dvc-gate.json <<EOF
{"console":{"listen":":9444","tls":{"cert":"/etc/dvc-gate/tls/console.pem","key":"/etc/dvc-gate/tls/console.key"}},
 "key_api":{"address":"localhost:8200","ca":"/etc/dvc-gate/tls/ca.pem","cert":"/etc/dvc-gate/tls/gate-kr-01.pem","key":"/etc/dvc-gate/tls/gate-kr-01.key"},
 "firewall":{"cert":"/etc/dvc-gate/tls/gate-kr-01-fw.pem","key":"/etc/dvc-gate/tls/gate-kr-01-fw.key"},
 "portal_url":"https://localhost:8443","mail_domain":"corp.example","status_socket":"/run/dvc-gate/status.sock"}
EOF
cat > /etc/dvc-portal/dvc-portal.json <<EOF
{"listen":":8443","tls":{"cert":"/etc/dvc-portal/tls/portal.pem","key":"/etc/dvc-portal/tls/portal.key"},
 "key_api":{"address":"localhost:8200","ca":"/etc/dvc-portal/tls/ca.pem","cert":"/etc/dvc-portal/tls/portal-kr-01.pem","key":"/etc/dvc-portal/tls/portal-kr-01.key"},
 "login_url":"https://localhost:9443/","contact":"test","mail_domain":"corp.example","status_socket":"/run/dvc-portal/status.sock"}
EOF
for n in kms gate portal; do install -m 0644 "$REL/release-keys.json" /etc/dvc-$n/release-keys.json; done
cd /

say "the first release"
ok "key node" release kms "$V1" install
mapfile -t shares < <(kmsd init -print-all | sed -n 's/^ *share [0-9]*: //p')
for i in 0 1 2; do echo "${shares[$i]}" | kmsd unseal >/dev/null; done
ok "the key node is unsealed" sh -c 'kmsd status | grep -Eq "^sealed +no"'
ok "gate node" release gate "$V1" install
ok "portal" release portal "$V1" install
ok "the settings of the gate node read well" dvc-gate check
ok "the settings of the portal read well" dvc-portal check
for s in dvc-gate dvc-gate-firewall dvc-portal; do ok "$s: the unit verifies" systemd-analyze verify /usr/lib/systemd/system/$s.service; done
ok "enable one, get both" systemctl enable -q dvc-gate-firewall
is "the console is enabled with its firewall" enabled "$(systemctl is-enabled dvc-gate)"

say "the console's port"
for s in dvc-gate-firewall dvc-gate dvc-portal; do ok "$s runs" active $s; done
ok "the port is shut to who is not on the list" shut
ok "the table is there" table
no "nobody is on the list" sh -c 'nft list table inet dvc_gate | grep elements'
ok "the key node was asked and answered" until_ok 10 sh -c 'journalctl -u dvc-gate-firewall --no-pager | grep -q "in force"'
nft flush ruleset
ok "rules taken away come back" until_ok 8 table
ok "the port is shut after that" shut
ok "the key node wrote it down" until_ok 8 grep -q firewall /var/log/dvc-kms/audit.log
if systemctl start firewalld 2>/dev/null; then
	firewall-cmd -q --add-port=9444/tcp
	ok "a port firewalld opens is still shut" shut
	before=$(nft -a list table inet dvc_gate | sha256sum)
	firewall-cmd -q --reload; sleep 1
	is "firewalld leaves the table alone when it reloads" "$before" "$(nft -a list table inet dvc_gate | sha256sum)"
	systemctl stop firewalld
else
	echo "--    firewalld does not start here; not checked with it"
fi

say "the console and its firewall agree"
sock=/run/dvc-gate-firewall/door.sock
is "the socket is for the two of them" "660 dvc-gate-fw:dvc-gate-fw" "$(stat -c '%a %U:%G' $sock)"
door() { runuser -u "$1" ${4:+-G $4} -- curl -s -m 3 --unix-socket $sock "http://x/v1/door?port=$2&from=$3"; }
is "the port is kept, and nobody is let in" '{"kept":true,"admitted":false}' "$(door root 9444 127.0.0.1)"
is "another port is not kept" '{"kept":false,"admitted":false}' "$(door root 9445 127.0.0.1)"
no "the portal's account cannot ask" door dvc-portal 9444 127.0.0.1
no "nor the console's account outside its service" door dvc-gate 9444 127.0.0.1
is "the running console can" "1" "$(grep -E '^Groups:' "/proc/$(pid dvc-gate)/status" | tr '\t' ' ' | tr ' ' '\n' | grep -cx "$(id -g dvc-gate-fw)")"
cp -p /etc/dvc-gate/dvc-gate.json /root/dvc-gate.json
sed -i 's/":9444"/":9445"/' /etc/dvc-gate/dvc-gate.json
systemctl restart dvc-gate 2>/dev/null
no "the console alone does not move to another port" sh -c 'sleep 3; curl -sk -m 1 https://127.0.0.1:9445/login || ss -ltn | grep -q :9445'
ok "and says what to do" sh -c 'journalctl -u dvc-gate --no-pager | grep -q "systemctl restart dvc-gate-firewall"'
systemctl restart dvc-gate-firewall
ok "with the firewall started again it does" until_ok 20 active dvc-gate
is "and the new port is the one that is kept" '{"kept":true,"admitted":false}' "$(door root 9445 127.0.0.1)"
cp -p /root/dvc-gate.json /etc/dvc-gate/dvc-gate.json
systemctl restart dvc-gate-firewall
ok "and back" until_ok 20 active dvc-gate
ok "the port is shut" shut

say "when one of the two stops"
old=$(pid dvc-gate)
# Whoever clears the rules and kills what guards them in one go finds the
# port shut all the same, before the service is back.
killed=$(pid dvc-gate-firewall)
kill -STOP "$killed"; nft delete table inet dvc_gate; kill -KILL "$killed"
ok "killed, the port is shut at once" until_ok 1 table
no "that was the service coming back" [ "$(pid dvc-gate-firewall)" -gt 0 ]
ok "the firewall service comes back" until_ok 15 active dvc-gate-firewall
ok "and the console with it" until_ok 15 active dvc-gate
no "the console was started again" [ "$old" = "$(pid dvc-gate)" ]
ok "the port is shut" shut
kill -9 "$(pid dvc-gate)"
ok "the console comes back" until_ok 15 active dvc-gate
systemctl stop dvc-gate-firewall
no "without its firewall the console does not run" active dvc-gate
ok "the port stays shut" table
systemctl start dvc-gate-firewall
ok "one start brings up both" until_ok 15 active dvc-gate

say "who can do what"
for f in console.key gate-kr-01.key; do no "the firewall's account cannot read $f" runuser -u dvc-gate-fw -- cat /etc/dvc-gate/tls/$f; done
no "the console's account cannot read the firewall's key" runuser -u dvc-gate -- cat /etc/dvc-gate/tls/gate-kr-01-fw.key
no "the console's account cannot change the program" runuser -u dvc-gate -- sh -c 'echo x >> /opt/dvc-gate/current/bin/dvc-gate'
no "nobody else reaches the status socket" runuser -u dvc-portal -- curl -s --unix-socket /run/dvc-gate/status.sock http://x/v1/sys/status
caps() { grep -E '^Cap(Eff|Bnd)' "/proc/$(pid "$1")/status" | awk '{print $2}' | sort -u | tr '\n' ' '; }
is "the firewall service has CAP_NET_ADMIN and no more" "0000000000001000 " "$(caps dvc-gate-firewall)"
is "the console has CAP_IPC_LOCK and no more" "0000000000004000 " "$(caps dvc-gate)"
is "the portal has CAP_IPC_LOCK and no more" "0000000000004000 " "$(caps dvc-portal)"
for s in dvc-gate-firewall dvc-gate dvc-portal; do echo "      $(systemd-analyze security $s --no-pager | tail -1)"; done

say "the portal"
is "answers" 200 "$(curl -s --cacert "$work/ca.pem" -o /dev/null -w '%{http_code}' https://localhost:8443/signup)"
no "not with TLS 1.2" curl -s --cacert "$work/ca.pem" --tls-max 1.2 -o /dev/null https://localhost:8443/

say "the next release"
ok "gate node" release gate "$V2" install
is "runs it" "{\"version\":\"$V2\"}" "$(curl -s --unix-socket /run/dvc-gate/status.sock http://x/v1/sys/status)"
ok "the firewall service runs it too" sh -c "readlink /proc/$(pid dvc-gate-firewall)/exe | grep -q /$V2/"
ok "the port is shut" shut
ok "portal" release portal "$V2" install
no "an older one is refused" release gate "$V1" install
ok "back to the one before" dvc-upgrade rollback -config /etc/dvc-gate/upgrade.json
is "runs that" "{\"version\":\"$V1\"}" "$(curl -s --unix-socket /run/dvc-gate/status.sock http://x/v1/sys/status)"
ok "the files are as installed" rpm -V dvc-gate-kms-gate dvc-gate-kms-portal dvc-gate-kms-upgrade

say "remove the packages"
ok "removed" rpm -e dvc-gate-kms-gate dvc-gate-kms-portal
no "nothing of the gate node runs" pgrep -f /opt/dvc-gate
no "the table is gone" table
rm -f "$work"/*.key

echo
[ $bad -eq 0 ] && echo "all ok" || echo "there were failures"
exit $bad
