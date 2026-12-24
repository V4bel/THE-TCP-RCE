#!/usr/bin/env bash
set -euo pipefail
umask 077

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
# Keep generated VM boot files separate from downloaded inputs and build objects.
assets="$here/assets"
cache="$here/.cache"
work=
sudo_keepalive_pid=

fail() {
    echo "prepare: $*" >&2
    exit 1
}

cleanup() {
    local status=$?
    trap - EXIT INT TERM HUP
    set +e
    if [[ -n "$sudo_keepalive_pid" ]]; then
        kill "$sudo_keepalive_pid" 2>/dev/null
        wait "$sudo_keepalive_pid" 2>/dev/null
    fi
    if [[ -n "$work" ]]; then
        rm -rf -- "$work"
    fi
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

# Image preparation requires Linux x86-64 and sudo. Running both VMs also
# requires accessible KVM, at least 6 GiB of free RAM, disk space for two
# 4 GiB guest filesystems, and sudo for TAP/network namespace setup.
# On Ubuntu 24.04, install the host dependencies with:
#   sudo apt update
#   sudo apt install ca-certificates curl qemu-system-x86 qemu-utils \
#     iproute2 sudo util-linux mount procps e2fsprogs build-essential python3
[[ $# == 0 ]] || fail 'usage: ./prepare.sh'
[[ $(uname -s) == Linux && $(uname -m) == x86_64 ]] ||
    fail 'Linux x86_64 is required'
for command in curl sha256sum qemu-img dd \
               truncate e2fsck resize2fs debugfs gcc sudo mount \
               umount chroot stat grep python3 unshare; do
    command -v "$command" >/dev/null ||
        fail "missing command: $command (see package list in prepare.sh)"
done
[[ ! -e "$here/.run-$(id -u)/active.env" ]] ||
    fail 'stop the demo VMs before rebuilding assets'

mkdir -p -- "$cache"
work=$(mktemp -d "$here/.prepare.XXXXXXXX")
mkdir -p -- "$work/target" "$work/source" "$work/assets"
if ! sudo -n true 2>/dev/null; then sudo -v; fi
parent_pid=$BASHPID
(
    while kill -0 "$parent_pid" 2>/dev/null; do
        sleep 60
        sudo -n true || exit
    done
) &
sudo_keepalive_pid=$!

# shellcheck disable=SC1091
source "$here/lib/target.sh"
# shellcheck disable=SC1091
source "$here/lib/source.sh"
# Fetch the SHA-256-pinned Debian 9.1 (Stretch) OpenStack image, Stretch-backports 4.12.13
# kernel, and nginx packages. The PoC uses addresses from this binary kernel.
build_target "$work/target" "$cache" "$work/assets"
# Clone the prepared Debian filesystem for the source guest, replace its
# target network and service settings, and install a static PoC.
build_source "$here" "$work/source" "$work/assets"

# Verify the files needed to boot both VMs.
for name in target-demo-ready.ext4 target-vmlinuz target-initrd.img \
            source-demo-ready.ext4; do
    [[ -s "$work/assets/$name" ]] || fail "missing built asset: $name"
done

# Publish the completed boot files only after every check succeeds.
old_assets=
if [[ -e "$assets" ]]; then
    old_assets="$here/.assets-old.$$"
    [[ ! -e "$old_assets" ]] || fail "stale asset backup: $old_assets"
    mv -- "$assets" "$old_assets"
fi
if ! mv -- "$work/assets" "$assets"; then
    if [[ -n "$old_assets" ]]; then mv -- "$old_assets" "$assets"; fi
    fail 'could not install built assets'
fi
if [[ -n "$old_assets" ]]; then rm -rf -- "$old_assets"; fi
echo "prepare: ready: $assets"
