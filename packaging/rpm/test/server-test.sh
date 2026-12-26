#!/bin/bash
# Checks the key node package on a freshly booted Rocky Linux 9 or 10
# machine (a throwaway one: it installs, initializes and removes).
#
#   server-test.sh RPMS RELEASES V1 V2
#
# RPMS      directory with the upgrade, keynode and release-tools packages
# RELEASES  directory with release-keys.json, dvc-release.json and, for each of the two
#           versions, r<version>/manifest.json, manifest.json.sig and
#           dvc-gate-kms-<version>-linux-amd64.tar.gz, signed by the key
#           release-keys.json names. V2 is the newer version.
#
# Run it as root. It prints what it finds; read the output against
# README.md. Nothing here is for a server that holds real keys.
[ $# -eq 4 ] || { sed -n '2,14p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }
RPMS=$1 REL=$2 V1=$3 V2=$4
say() { echo; echo "## $*"; }
say "install the package"
rpm -i $RPMS/dvc-gate-kms-{upgrade,keynode}-[0-9]*.rpm && echo installed
getent passwd dvc-kms
stat -c "%a %U:%G %n" /etc/dvc-kms /etc/dvc-kms/tls /etc/dvc-kms/upgrade.json /opt/dvc-kms /var/log/dvc-upgrade /var/lib/dvc-kms /var/log/dvc-kms
echo "enabled: $(systemctl is-enabled dvc-kmsd)"
say "configure"
printf '{"region":"kr","data_dir":"/var/lib/dvc-kms","audit_dir":"/var/log/dvc-kms","admin_socket":"/run/dvc-kms/admin.sock"}\n' > /etc/dvc-kms/kmsd.json
chown root:dvc-kms /etc/dvc-kms/kmsd.json; chmod 0640 /etc/dvc-kms/kmsd.json
install -m 0644 $REL/release-keys.json /etc/dvc-kms/release-keys.json
say "a changed bundle is refused, nothing installed"
cp $REL/r$V1/dvc-gate-kms-$V1-linux-amd64.tar.gz /tmp/bad.tar.gz; printf x >> /tmp/bad.tar.gz
dvc-upgrade install -manifest $REL/r$V1/manifest.json -sig $REL/r$V1/manifest.json.sig -bundle /tmp/bad.tar.gz; echo "exit $?"
ls /opt/dvc-kms/releases 2>/dev/null | wc -l
say "first release"
cd $REL/r$V1 && dvc-upgrade install -manifest manifest.json -sig manifest.json.sig -bundle dvc-gate-kms-$V1-linux-amd64.tar.gz; echo "exit $?"
systemctl enable -q dvc-kmsd; echo "active: $(systemctl is-active dvc-kmsd) enabled: $(systemctl is-enabled dvc-kmsd)"
kmsd status
systemd-analyze verify /usr/lib/systemd/system/dvc-kmsd.service && echo "unit verifies"
say "the process"
pid=$(systemctl show -p MainPID --value dvc-kmsd)
echo "user $(ps -o user= -p $pid)"; grep -E "CapEff|CapBnd|NoNewPrivs|Seccomp:" /proc/$pid/status | tr '\n\t' '  '; echo
grep -E "core file|locked memory" /proc/$pid/limits
say "the service account cannot change the program or read the installer's log"
runuser -u dvc-kms -- sh -c 'touch /opt/dvc-kms/current/bin/kmsd.new 2>&1; echo x >> /opt/dvc-kms/current/bin/kmsd; ls /var/log/dvc-upgrade' 2>&1 | sed 's/^/  /'
say "init and unseal"
out=$(kmsd init -print-all); mapfile -t shares < <(echo "$out" | sed -n 's/^ *share [0-9]*: //p'); echo "shares made: ${#shares[@]}"
for i in 0 1 2; do echo "${shares[$i]}" | kmsd unseal >/dev/null; done
kmsd status | grep -E "initialized|sealed"
stat -c "%a %U:%G %n" /var/lib/dvc-kms/* /var/log/dvc-kms/* /run/dvc-kms/admin.sock
say "exposure"
systemd-analyze security dvc-kmsd --no-pager | tail -1
say "upgrade"
cd $REL/r$V2 && dvc-upgrade install -manifest manifest.json -sig manifest.json.sig -bundle dvc-gate-kms-$V2-linux-amd64.tar.gz; echo "exit $?"
dvc-upgrade status | head -2
kmsd status | grep -E "version|initialized|sealed|memory|core"
for i in 2 3 4; do echo "${shares[$i]}" | kmsd unseal >/dev/null; done; kmsd status | grep sealed
say "an older release is refused"
cd $REL/r$V1 && dvc-upgrade install -manifest manifest.json -sig manifest.json.sig -bundle dvc-gate-kms-$V1-linux-amd64.tar.gz; echo "exit $?"
say "rollback"
dvc-upgrade rollback; echo "exit $?"; dvc-upgrade status | head -2; kmsd status | grep -E "version|initialized"
say "package files as installed"
rpm -V dvc-gate-kms-keynode dvc-gate-kms-upgrade; echo "rpm -V exit $?"
say "signing tool package"
rpm -i $RPMS/dvc-gate-kms-release-tools-*.rpm && cd $REL && dvc-release verify -trust release-keys.json -manifest r$V2/manifest.json -bundle r$V2/dvc-gate-kms-$V2-linux-amd64.tar.gz | tail -2
say "remove the package: the keys and the audit log stay"
rpm -e dvc-gate-kms-keynode 2>&1 | sed 's/^/  /'; echo "active: $(systemctl is-active dvc-kmsd)"
ls /var/lib/dvc-kms /var/log/dvc-kms /var/log/dvc-upgrade /opt/dvc-kms 2>&1 | tr '\n' ' '; echo
