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
ok "installed" rpm -i "$RPMS"/dvc-gate-kms-{upgrade,keynode,gate,portal,ca-tools}-[0-9]*.x86_64.rpm
for u in dvc-gate dvc-gate-fw dvc-portal; do
	is "$u has no shell and no home" "/:/sbin/nologin" "$(getent passwd $u | cut -d: -f6,7)"
	is "$u is in its own group only" "$u" "$(id -nG $u)"
done
for n in gate portal; do
	is "/opt/dvc-$n belongs to root" "755 root:root" "$(stat -c '%a %U:%G' /opt/dvc-$n)"
	is "/etc/dvc-$n belongs to root" "755 root:root" "$(stat -c '%a %U:%G' /etc/dvc-$n)"
done
for u in dvc-gate dvc-gate-fw dvc-portal; do
	is "/var/lib/$u is for $u alone" "700 $u:$u" "$(stat -c '%a %U:%G' /var/lib/$u)"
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
# What browsers and the mail server are recognized by. The certificates of
# the nodes come from the key node.
cert console serverAuth; cert portal serverAuth
install -m 0644 ca.pem /etc/dvc-kms/tls/
install -m 0644 console.pem /etc/dvc-gate/tls/
install -m 0400 -o dvc-gate console.key /etc/dvc-gate/tls/
install -m 0644 portal.pem /etc/dvc-portal/tls/
install -m 0400 -o dvc-portal portal.key /etc/dvc-portal/tls/
cat > /etc/dvc-kms/kmsd.json <<EOF
{"region":"kr","data_dir":"/var/lib/dvc-kms","audit_dir":"/var/log/dvc-kms","admin_socket":"/run/dvc-kms/admin.sock","listen":"127.0.0.1:8200",
 "tls":{"names":["localhost","127.0.0.1"]},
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
 "key_api":{"address":"localhost:8200","identity":"/var/lib/dvc-gate/node.pem"},
 "firewall":{"identity":"/var/lib/dvc-gate-fw/node.pem"},
 "portal_url":"https://localhost:8443","mail_domain":"corp.example","status_socket":"/run/dvc-gate/status.sock"}
EOF
cat > /etc/dvc-portal/dvc-portal.json <<EOF
{"listen":":8443","tls":{"cert":"/etc/dvc-portal/tls/portal.pem","key":"/etc/dvc-portal/tls/portal.key"},
 "key_api":{"address":"localhost:8200","identity":"/var/lib/dvc-portal/node.pem"},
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

say "the nodes get their certificates"
# types ANSWER...: a person at a terminal, one answer after the other.
types() { for a in "$@"; do sleep 0.7; echo "$a"; done; sleep 0.7; }
mkdir -m 0700 /root/ca; cd /root/ca || exit 1
ok "a root CA is made" sh -c "$(declare -f types); types 'a long password' 'a long password' | script -qec 'dvc-ca init -dir root' /dev/null"
is "its key is for nobody else" 600 "$(stat -c %a root/root-ca-key.json)"
ok "the key node asks for a certificate" sh -c 'kmsd ca request > node-ca.csr'
ok "openssl finds the request in order" openssl req -in node-ca.csr -verify -noout
ok "the root CA signs it" sh -c "$(declare -f types); types yes 'a long password' | script -qec 'dvc-ca sign -dir root -request node-ca.csr' /dev/null"
ok "openssl finds the two in order" openssl verify -x509_strict -CAfile root/root-ca.crt node-ca.crt
no "before that no node gets a code" sh -c 'printf "test\nyes\n" | kmsd node enroll portal-kr-01'
ok "it is installed" sh -c 'echo yes | kmsd ca install node-ca.crt root/root-ca.crt'
code() { printf 'test\nyes\n' | kmsd node enroll "$1" | grep -E '^[A-Z2-7]{6}-'; }
no "a caller that is not listed gets no code" code gate-us-01
c=$(code gate-kr-01)
no "a code with a letter missing" sh -c "echo '${c%?}' | dvc-gate enroll"
ok "the console is enrolled" sh -c "echo '$c' | dvc-gate enroll"
no "a code is good once" sh -c "echo '$c' | dvc-portal enroll"
ok "its firewall is enrolled" sh -c "echo '$(code gate-kr-01-fw)' | dvc-gate enroll -firewall"
ok "the portal is enrolled" sh -c "echo '$(code portal-kr-01)' | dvc-portal enroll"
for u in dvc-gate dvc-gate-fw dvc-portal; do
	is "the certificate of $u is its own" "600 $u:$u" "$(stat -c '%a %U:%G' /var/lib/$u/node.pem)"
done
is "openssl finds the names in them" "CN=gate-kr-01-fw" "$(openssl x509 -in /var/lib/dvc-gate-fw/node.pem -noout -subject -nameopt RFC2253 | sed 's/^subject=//')"
ok "the services say who they are" sh -c 'dvc-gate check | grep -q "gate-kr-01-fw to the key node"'
is "the key node lists three" 3 "$(kmsd node list | grep -c ' good ')"
no "without a certificate the key node is not reached" curl -sk -m 3 https://localhost:8200/v1/sys/status
cd /

say "the console's port"
for s in dvc-gate-firewall dvc-gate dvc-portal; do ok "$s runs" active $s; done
ok "the port is shut to who is not on the list" shut
ok "the table is there" table
no "nobody is on the list" sh -c 'nft list table inet dvc_gate | grep elements'
ok "the key node was asked and answered" until_ok 20 sh -c 'journalctl -u dvc-gate-firewall --no-pager | grep -q "in force"'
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
# Whoever clears the rules and kills what guards them in one go finds the
# port shut all the same, without the service. Here nothing starts it again:
# not systemd, and not the console, which needs it.
systemctl stop dvc-gate
mkdir -p /run/systemd/system/dvc-gate-firewall.service.d
printf '[Service]\nRestart=no\n' > /run/systemd/system/dvc-gate-firewall.service.d/test.conf
systemctl daemon-reload
killed=$(pid dvc-gate-firewall)
kill -STOP "$killed"; nft delete table inet dvc_gate; kill -KILL "$killed"
ok "killed, the port is shut at once" until_ok 2 table
is "without the service" 0 "$(pid dvc-gate-firewall)"
rm -r /run/systemd/system/dvc-gate-firewall.service.d
systemctl daemon-reload
systemctl reset-failed dvc-gate-firewall
systemctl start dvc-gate
ok "started again" until_ok 15 active dvc-gate
old=$(pid dvc-gate)
kill -9 "$(pid dvc-gate-firewall)"
ok "killed, the firewall service comes back" until_ok 15 active dvc-gate-firewall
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
for f in /etc/dvc-gate/tls/console.key /var/lib/dvc-gate/node.pem; do no "the firewall's account cannot read $f" runuser -u dvc-gate-fw -- cat $f; done
no "the console's account cannot read the firewall's certificate" runuser -u dvc-gate -- cat /var/lib/dvc-gate-fw/node.pem
no "nor the running console, which has the firewall's group" runuser -u dvc-gate -G dvc-gate-fw -- cat /var/lib/dvc-gate-fw/node.pem
# As the service sees the disk, where all but a few places is read-only.
inside() { nsenter -t "$(pid "$1")" -m runuser -u "$2" -- test -w "$3"; }
ok "the console can renew its certificate" inside dvc-gate dvc-gate /var/lib/dvc-gate/node.pem
ok "so can the firewall service" inside dvc-gate-firewall dvc-gate-fw /var/lib/dvc-gate-fw/node.pem
ok "so can the portal" inside dvc-portal dvc-portal /var/lib/dvc-portal/node.pem
no "the console cannot write elsewhere" inside dvc-gate root /etc/dvc-gate/dvc-gate.json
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

say "a node is shut out"
ok "the portal is revoked" sh -c 'printf "test\n" | kmsd node revoke portal-kr-01'
ok "the key node says so" sh -c 'kmsd node list | grep -q revoked'
ok "a new code brings it back" sh -c "echo '$(code portal-kr-01)' | dvc-portal enroll"
is "the key node lists three again" 3 "$(kmsd node list | grep -c ' good ')"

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
