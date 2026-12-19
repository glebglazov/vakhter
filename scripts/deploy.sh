#!/bin/sh
# Upgrade gateways: build for each machine's OS/arch, install, run
# `sudo vakhter setup`, then `vakhter status`. Usage: deploy.sh GATEWAY...
# A GATEWAY is `local` or an ssh host. DRY_RUN=1 prints each command only.
set -eu

GO=${GO:-go}
# The local command is replaced where the shell finds it today, so the shims
# that point at it run the new one; with none on PATH it goes to BINDIR.
if [ -z "${LOCAL_BINDIR:-}" ]; then
	if current=$(command -v vakhter 2>/dev/null); then
		LOCAL_BINDIR=$(dirname "$current")
	else
		LOCAL_BINDIR=${BINDIR:-/usr/local/bin}
	fi
fi
REMOTE_BIN=${REMOTE_BIN:-/usr/local/bin/vakhter}
DRY_RUN=${DRY_RUN:-}
STEP=start

[ $# -gt 0 ] || { echo "deploy: no gateways given" >&2; exit 2; }

trap '[ $? -eq 0 ] || echo "deploy: FAILED at step: $STEP" >&2' EXIT

step() { STEP=$*; echo "== $STEP"; }

run() {
	if [ -n "$DRY_RUN" ]; then echo "+ $*"; else "$@"; fi
}

sha_local() {
	if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1
}

goos() { case $1 in Linux) echo linux;; Darwin) echo darwin;; *) echo "deploy: unsupported OS $1" >&2; return 1;; esac; }
goarch() { case $1 in x86_64|amd64) echo amd64;; aarch64|arm64) echo arm64;; *) echo "deploy: unsupported arch $1" >&2; return 1;; esac; }

deploy_local() {
	step "local: build"
	run "$GO" build -trimpath -o bin/vakhter ./cmd/vakhter
	step "local: install"
	run install -m 755 bin/vakhter "$LOCAL_BINDIR/vakhter"
	step "local: sudo vakhter setup"
	run sudo "$LOCAL_BINDIR/vakhter" setup
}

deploy_remote() {
	host=$1
	step "$host: detect platform"
	if [ -n "$DRY_RUN" ]; then
		echo "+ ssh $host uname -sm"
		sm=${DEPLOY_DRY_UNAME:-Linux x86_64}
	else
		sm=$(ssh "$host" uname -sm)
	fi
	os=$(goos "${sm% *}")
	arch=$(goarch "${sm#* }")
	out=bin/vakhter-$os-$arch
	tmp=vakhter-deploy-$$

	step "$host: build $os/$arch"
	if [ -n "$DRY_RUN" ]; then
		echo "+ GOOS=$os GOARCH=$arch $GO build -trimpath -o $out ./cmd/vakhter"
	else
		GOOS=$os GOARCH=$arch "$GO" build -trimpath -o "$out" ./cmd/vakhter
	fi

	step "$host: copy"
	run scp -q "$out" "$host:$tmp"

	step "$host: compare SHA-256"
	if [ -n "$DRY_RUN" ]; then
		echo "+ compare sha256 of $out with ssh $host sha256sum $tmp"
	else
		want=$(sha_local "$out")
		got=$(ssh "$host" "sha256sum $tmp" | cut -d' ' -f1)
		[ "$want" = "$got" ] || { echo "deploy: SHA-256 mismatch on $host (local $want, remote $got)" >&2; return 1; }
	fi

	step "$host: sudo install and setup"
	run ssh -t "$host" "sudo install -m 755 $tmp $REMOTE_BIN && sudo $REMOTE_BIN setup; s=\$?; rm -f $tmp; exit \$s"
}

for g in "$@"; do
	if [ "$g" = local ]; then deploy_local; else deploy_remote "$g"; fi
done

for g in "$@"; do
	step "$g: status"
	if [ "$g" = local ]; then run "$LOCAL_BINDIR/vakhter" status; else run ssh "$g" "$REMOTE_BIN status"; fi
done
echo "deploy: done"
