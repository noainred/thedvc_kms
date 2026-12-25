# the DVC Gate KMS: what a server needs before the first release goes in.
#
# Built by packaging/rpm/build.sh, which gives the version and makes the two
# source archives. The build needs no network: the Go modules are in the
# second archive.
#
# The programs that serve (kmsd, dvc-gate, dvc-portal, dvc-recovery) are not
# in these packages. They reach a server only through dvc-upgrade, from a signed
# release, so that the first version is checked the same way as every later
# one.

%{!?dvc_version: %{error: build this with packaging/rpm/build.sh, which sets dvc_version}}

# Go keeps its own symbol table and the binaries are built without cgo;
# there is no separate debug package.
%global debug_package %{nil}

Name:           dvc-gate-kms
Version:        %{dvc_version}
Release:        1%{?dist}
Summary:        the DVC Gate KMS
# See LICENSE: not for use or redistribution without permission. LICENSES has
# the terms of the works of others that are linked in.
License:        LicenseRef-Proprietary
URL:            https://github.com/noainred/thedvc_kms
Source0:        %{name}-%{version}.tar.gz
Source1:        %{name}-%{version}-vendor.tar.gz
# Also in Source0. Listed on their own because the scriptlets that create
# the accounts are written from them before any archive is unpacked.
Source2:        dvc-kms.sysusers
Source3:        dvc-gate.sysusers
Source4:        dvc-portal.sysusers
Source5:        dvc-recovery.sysusers

ExclusiveArch:  x86_64 aarch64
BuildRequires:  golang >= 1.26
BuildRequires:  systemd-rpm-macros

%description
Device access gateway and key management for storage and SAN switches.

%package upgrade
Summary:        the DVC Gate KMS installer of signed releases

%description upgrade
dvc-upgrade checks a signed release, installs it on this server, and goes
back to the version before if the new one does not come up. Every kind of
node needs it.

%package keynode
Summary:        the DVC Gate KMS key node: service account and service unit
Requires:       %{name}-upgrade = %{version}-%{release}
Requires:       systemd
%{?sysusers_requires_compat}
%{?systemd_requires}

%description keynode
What a key node server needs before a release is installed: the dvc-kms
service account, the dvc-kmsd service unit, and the directories with their
permissions. dvc-upgrade puts the release under /opt/dvc-kms.

The key node program is not in this package. Install it with
"dvc-upgrade install" from a signed release.

%package gate
Summary:        the DVC Gate KMS gate node: service accounts and service units
Requires:       %{name}-upgrade = %{version}-%{release}
Requires:       nftables
Requires:       systemd
%{?sysusers_requires_compat}
%{?systemd_requires}

%description gate
What a gate node server needs before a release is installed: the accounts
and units of its two services, dvc-gate (the management console) and
dvc-gate-firewall (which keeps the console's port shut to every PC the key
node does not name), and the directories with their permissions.

The gate node program is not in this package. Install it with
"dvc-upgrade install" from a signed release.

%package portal
Summary:        the DVC Gate KMS portal: service account and service unit
Requires:       %{name}-upgrade = %{version}-%{release}
Requires:       systemd
%{?sysusers_requires_compat}
%{?systemd_requires}

%description portal
What a portal server needs before a release is installed: the dvc-portal
service account and service unit, and the directories with their
permissions.

The portal program is not in this package. Install it with
"dvc-upgrade install" from a signed release.

%package recovery
Summary:        the DVC Gate KMS recovery server: service account and service unit
Requires:       %{name}-upgrade = %{version}-%{release}
Requires:       systemd
%{?sysusers_requires_compat}
%{?systemd_requires}

%description recovery
What a recovery server needs before a release is installed: the
dvc-recovery service account and service unit, and the directories with
their permissions. A recovery server keeps every change of the key node as
it happens, to put another key node together from when it is gone. It
belongs on a server of its own, away from the key node.

The program is not in this package. Install it with "dvc-upgrade install"
from a signed release.

%package release-tools
Summary:        the DVC Gate KMS release signing tool

%description release-tools
dvc-release makes a release signing key, signs a release, and writes the
trusted keys file that servers check releases against. It belongs on the
machine of whoever makes releases, not on the servers.

%package ca-tools
Summary:        the DVC Gate KMS offline root CA tool

%description ca-tools
dvc-ca makes a root CA and signs the certificate of the CA in the key node
with it. It belongs on a machine without a network that is kept locked
away, not on the servers. A company that has a CA of its own does not need
it.

%prep
%setup -q
cmp %{SOURCE2} packaging/systemd/dvc-kms.sysusers
cmp %{SOURCE3} packaging/systemd/dvc-gate.sysusers
cmp %{SOURCE4} packaging/systemd/dvc-portal.sysusers
cmp %{SOURCE5} packaging/systemd/dvc-recovery.sysusers
%setup -q -T -D -a 1

%build
export CGO_ENABLED=0 GOFLAGS="-mod=vendor -trimpath -buildvcs=false" GOTOOLCHAIN=local GOPROXY=off
go build -buildmode=pie -o _build/dvc-upgrade ./cmd/dvc-upgrade
go build -buildmode=pie -o _build/dvc-release ./cmd/dvc-release
go build -buildmode=pie -o _build/dvc-ca ./cmd/dvc-ca
scripts/licenses.sh kmsd dvc-gate dvc-portal dvc-recovery dvc-upgrade dvc-release dvc-ca > LICENSES

%check
export CGO_ENABLED=0 GOFLAGS="-mod=vendor -trimpath -buildvcs=false" GOTOOLCHAIN=local GOPROXY=off
go vet ./...
go test ./...

%install
install -D -m 0755 _build/dvc-upgrade %{buildroot}%{_sbindir}/dvc-upgrade
install -D -m 0755 _build/dvc-release %{buildroot}%{_bindir}/dvc-release
install -D -m 0755 _build/dvc-ca %{buildroot}%{_bindir}/dvc-ca
for unit in dvc-kmsd dvc-gate dvc-gate-firewall dvc-portal dvc-recovery; do
	install -D -m 0644 packaging/systemd/$unit.service %{buildroot}%{_unitdir}/$unit.service
done
install -D -m 0644 %{SOURCE2} %{buildroot}%{_sysusersdir}/dvc-kms.conf
install -D -m 0644 %{SOURCE3} %{buildroot}%{_sysusersdir}/dvc-gate.conf
install -D -m 0644 %{SOURCE4} %{buildroot}%{_sysusersdir}/dvc-portal.conf
install -D -m 0644 %{SOURCE5} %{buildroot}%{_sysusersdir}/dvc-recovery.conf
install -D -m 0644 configs/upgrade.example.json %{buildroot}%{_sysconfdir}/dvc-kms/upgrade.json
install -d -m 0750 %{buildroot}%{_sysconfdir}/dvc-kms/tls
install -d -m 0755 %{buildroot}/opt/dvc-kms
install -d -m 0700 %{buildroot}%{_localstatedir}/log/dvc-upgrade
install -d -m 0700 %{buildroot}%{_sharedstatedir}/dvc-kms
install -d -m 0700 %{buildroot}%{_sharedstatedir}/dvc-kms-backup
install -d -m 0700 %{buildroot}%{_localstatedir}/log/dvc-kms
for node in gate portal; do
	install -D -m 0644 configs/upgrade-$node.example.json %{buildroot}%{_sysconfdir}/dvc-$node/upgrade.json
	install -d -m 0755 %{buildroot}%{_sysconfdir}/dvc-$node/tls
	install -d -m 0755 %{buildroot}/opt/dvc-$node
	install -d -m 0700 %{buildroot}%{_sharedstatedir}/dvc-$node
done
install -d -m 0700 %{buildroot}%{_sharedstatedir}/dvc-gate-fw
install -D -m 0644 configs/upgrade-recovery.example.json %{buildroot}%{_sysconfdir}/dvc-recovery/upgrade.json
install -d -m 0755 %{buildroot}/opt/dvc-recovery
install -d -m 0700 %{buildroot}%{_sharedstatedir}/dvc-recovery
# The programs' own commands (init, unseal, check) are the installed
# release's, so they always match the version that is running.
ln -s /opt/dvc-kms/current/bin/kmsd %{buildroot}%{_sbindir}/kmsd
ln -s /opt/dvc-gate/current/bin/dvc-gate %{buildroot}%{_sbindir}/dvc-gate
ln -s /opt/dvc-portal/current/bin/dvc-portal %{buildroot}%{_sbindir}/dvc-portal
ln -s /opt/dvc-recovery/current/bin/dvc-recovery %{buildroot}%{_sbindir}/dvc-recovery

%pre keynode
%sysusers_create_compat %{SOURCE2}

%post keynode
%systemd_post dvc-kmsd.service

%preun keynode
%systemd_preun dvc-kmsd.service

%postun keynode
# Not the restarting form: a key node that restarts comes up sealed, and
# updating a package is no reason to seal one.
%systemd_postun dvc-kmsd.service

%pre gate
%sysusers_create_compat %{SOURCE3}

%post gate
%systemd_post dvc-gate-firewall.service dvc-gate.service

%preun gate
%systemd_preun dvc-gate-firewall.service dvc-gate.service

%postun gate
%systemd_postun dvc-gate-firewall.service dvc-gate.service
# The firewall service leaves its port shut when it stops. With the package
# gone there is nothing left to guard.
if [ $1 -eq 0 ] && [ -x /usr/sbin/nft ]; then
	/usr/sbin/nft delete table inet dvc_gate 2>/dev/null || :
fi

%pre portal
%sysusers_create_compat %{SOURCE4}

%post portal
%systemd_post dvc-portal.service

%preun portal
%systemd_preun dvc-portal.service

%postun portal
%systemd_postun dvc-portal.service

%pre recovery
%sysusers_create_compat %{SOURCE5}

%post recovery
%systemd_post dvc-recovery.service

%preun recovery
%systemd_preun dvc-recovery.service

%postun recovery
%systemd_postun dvc-recovery.service

%files upgrade
%license LICENSE LICENSES
%doc README.md
%{_sbindir}/dvc-upgrade
%dir %attr(0700,root,root) %{_localstatedir}/log/dvc-upgrade

%files keynode
%license LICENSE LICENSES
%doc configs/kmsd.example.json
%{_sbindir}/kmsd
%{_unitdir}/dvc-kmsd.service
%{_sysusersdir}/dvc-kms.conf
# Read by the service account, written by root only.
%dir %attr(0750,root,dvc-kms) %{_sysconfdir}/dvc-kms
%dir %attr(0750,root,dvc-kms) %{_sysconfdir}/dvc-kms/tls
%config(noreplace) %attr(0644,root,root) %{_sysconfdir}/dvc-kms/upgrade.json
# Releases go here. Root only: whoever can write here can replace the
# program without a signature, and dvc-upgrade refuses to run if anyone
# else can.
%dir %attr(0755,root,root) /opt/dvc-kms
# Keys and the audit log. Removing the package leaves both where they are.
%dir %attr(0700,dvc-kms,dvc-kms) %{_sharedstatedir}/dvc-kms
%dir %attr(0700,dvc-kms,dvc-kms) %{_localstatedir}/log/dvc-kms
%dir %attr(0700,dvc-kms,dvc-kms) %{_sharedstatedir}/dvc-kms-backup

%files gate
%license LICENSE LICENSES
%doc configs/dvc-gate.example.json
%{_sbindir}/dvc-gate
%{_unitdir}/dvc-gate.service
%{_unitdir}/dvc-gate-firewall.service
%{_sysusersdir}/dvc-gate.conf
# Written by root only. The two services read the same file. The private key
# of the console belongs to its account: the firewall cannot read it.
%dir %attr(0755,root,root) %{_sysconfdir}/dvc-gate
%dir %attr(0755,root,root) %{_sysconfdir}/dvc-gate/tls
%config(noreplace) %attr(0644,root,root) %{_sysconfdir}/dvc-gate/upgrade.json
%dir %attr(0755,root,root) /opt/dvc-gate
# Each service keeps the certificate the key node gives it, and its key,
# in a directory the other cannot enter.
%dir %attr(0700,dvc-gate,dvc-gate) %{_sharedstatedir}/dvc-gate
%dir %attr(0700,dvc-gate-fw,dvc-gate-fw) %{_sharedstatedir}/dvc-gate-fw

%files portal
%license LICENSE LICENSES
%doc configs/dvc-portal.example.json
%{_sbindir}/dvc-portal
%{_unitdir}/dvc-portal.service
%{_sysusersdir}/dvc-portal.conf
%dir %attr(0755,root,root) %{_sysconfdir}/dvc-portal
%dir %attr(0755,root,root) %{_sysconfdir}/dvc-portal/tls
%config(noreplace) %attr(0644,root,root) %{_sysconfdir}/dvc-portal/upgrade.json
%dir %attr(0755,root,root) /opt/dvc-portal
%dir %attr(0700,dvc-portal,dvc-portal) %{_sharedstatedir}/dvc-portal

%files recovery
%license LICENSE LICENSES
%doc configs/dvc-recovery.example.json
%{_sbindir}/dvc-recovery
%{_unitdir}/dvc-recovery.service
%{_sysusersdir}/dvc-recovery.conf
%dir %attr(0755,root,root) %{_sysconfdir}/dvc-recovery
%config(noreplace) %attr(0644,root,root) %{_sysconfdir}/dvc-recovery/upgrade.json
%dir %attr(0755,root,root) /opt/dvc-recovery
# All that came from the key node, encrypted. Removing the package leaves it
# where it is.
%dir %attr(0700,dvc-recovery,dvc-recovery) %{_sharedstatedir}/dvc-recovery

%files release-tools
%license LICENSE LICENSES
%doc configs/dvc-release.example.json
%{_bindir}/dvc-release

%files ca-tools
%license LICENSE LICENSES
%{_bindir}/dvc-ca

%changelog
