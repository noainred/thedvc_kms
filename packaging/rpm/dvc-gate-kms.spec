# the DVC Gate KMS: what a server needs before the first release goes in.
#
# Built by packaging/rpm/build.sh, which gives the version and makes the two
# source archives. The build needs no network: the Go modules are in the
# second archive.
#
# The key node program itself is not in these packages. It reaches a server
# only through dvc-upgrade, from a signed release, so that the first version
# is checked the same way as every later one.

%{!?dvc_version: %{error: build this with packaging/rpm/build.sh, which sets dvc_version}}

# Go keeps its own symbol table and the binaries are built without cgo;
# there is no separate debug package.
%global debug_package %{nil}

Name:           dvc-gate-kms
Version:        %{dvc_version}
Release:        1%{?dist}
Summary:        the DVC Gate KMS
# The repository carries no licence text yet. Not for redistribution.
License:        LicenseRef-Proprietary
URL:            https://github.com/noainred/thedvc_kms
Source0:        %{name}-%{version}.tar.gz
Source1:        %{name}-%{version}-vendor.tar.gz
# Also in Source0. Listed on its own because the scriptlet that creates the
# account is written from it before any archive is unpacked.
Source2:        dvc-kms.sysusers

ExclusiveArch:  x86_64 aarch64
BuildRequires:  golang >= 1.26
BuildRequires:  systemd-rpm-macros

%description
Device access gateway and key management for storage and SAN switches.

%package keynode
Summary:        the DVC Gate KMS key node: service account, service unit and installer
Requires:       systemd
%{?sysusers_requires_compat}
%{?systemd_requires}

%description keynode
What a key node server needs before a release is installed: the dvc-kms
service account, the dvc-kmsd service unit, the directories with their
permissions, and dvc-upgrade, which checks a signed release and installs it
under /opt/dvc-kms.

The key node program is not in this package. Install it with
"dvc-upgrade install" from a signed release.

%package release-tools
Summary:        the DVC Gate KMS release signing tool

%description release-tools
dvc-release makes a release signing key, signs a release, and writes the
trusted keys file that servers check releases against. It belongs on the
machine of whoever makes releases, not on the servers.

%prep
%setup -q
cmp %{SOURCE2} packaging/systemd/dvc-kms.sysusers
%setup -q -T -D -a 1

%build
export CGO_ENABLED=0 GOFLAGS="-mod=vendor -trimpath -buildvcs=false" GOTOOLCHAIN=local GOPROXY=off
go build -buildmode=pie -o _build/dvc-upgrade ./cmd/dvc-upgrade
go build -buildmode=pie -o _build/dvc-release ./cmd/dvc-release

%check
export CGO_ENABLED=0 GOFLAGS="-mod=vendor -trimpath -buildvcs=false" GOTOOLCHAIN=local GOPROXY=off
go vet ./...
go test ./...

%install
install -D -m 0755 _build/dvc-upgrade %{buildroot}%{_sbindir}/dvc-upgrade
install -D -m 0755 _build/dvc-release %{buildroot}%{_bindir}/dvc-release
install -D -m 0644 packaging/systemd/dvc-kmsd.service %{buildroot}%{_unitdir}/dvc-kmsd.service
install -D -m 0644 %{SOURCE2} %{buildroot}%{_sysusersdir}/dvc-kms.conf
install -D -m 0644 configs/upgrade.example.json %{buildroot}%{_sysconfdir}/dvc-kms/upgrade.json
install -d -m 0750 %{buildroot}%{_sysconfdir}/dvc-kms/tls
install -d -m 0755 %{buildroot}/opt/dvc-kms
install -d -m 0700 %{buildroot}%{_localstatedir}/log/dvc-upgrade
install -d -m 0700 %{buildroot}%{_sharedstatedir}/dvc-kms
install -d -m 0700 %{buildroot}%{_localstatedir}/log/dvc-kms
# The key node's own commands (init, unseal, status) are the installed
# release's, so they always match the version that is running.
ln -s /opt/dvc-kms/current/bin/kmsd %{buildroot}%{_sbindir}/kmsd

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

%files keynode
%doc README.md configs/kmsd.example.json
%{_sbindir}/dvc-upgrade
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
%dir %attr(0700,root,root) %{_localstatedir}/log/dvc-upgrade
# Keys and the audit log. Removing the package leaves both where they are.
%dir %attr(0700,dvc-kms,dvc-kms) %{_sharedstatedir}/dvc-kms
%dir %attr(0700,dvc-kms,dvc-kms) %{_localstatedir}/log/dvc-kms

%files release-tools
%doc configs/dvc-release.example.json
%{_bindir}/dvc-release

%changelog
