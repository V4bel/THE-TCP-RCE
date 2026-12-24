#!/usr/bin/env bash
set -euo pipefail

image=$1
work=$2
config=$3
poc=$4
mountpoint="$work/source-mount"

mkdir -p -- "$mountpoint"
mount --make-rprivate /
mount -o loop -- "$image" "$mountpoint"

cleanup() {
	local status=$?
	trap - EXIT
	if ! umount -- "$mountpoint"; then
		echo 'failed to unmount the source image cleanly' >&2
		status=1
	fi
	exit "$status"
}
trap cleanup EXIT

rm -f -- "$mountpoint/etc/systemd/network/10-target.network"
install -D -m 0644 -- "$config/10-source.network" \
	"$mountpoint/etc/systemd/network/10-source.network"
install -D -m 0755 -- "$config/source-setup.sh" \
	"$mountpoint/usr/local/sbin/poc-source-setup"
install -D -m 0644 -- "$config/source-setup.service" \
	"$mountpoint/etc/systemd/system/poc-source-setup.service"
install -D -m 0644 -- "$config/serial-getty-override.conf" \
	"$mountpoint/etc/systemd/system/serial-getty@ttyS0.service.d/override.conf"
install -D -m 0755 -- "$poc" "$mountpoint/root/poc"

ln -sfn /dev/null "$mountpoint/etc/systemd/system/nginx.service"
rm -f -- "$mountpoint/etc/systemd/system/multi-user.target.wants/nginx.service"
mkdir -p -- "$mountpoint/etc/systemd/system/multi-user.target.wants"
ln -sfn /etc/systemd/system/poc-source-setup.service \
	"$mountpoint/etc/systemd/system/multi-user.target.wants/poc-source-setup.service"
printf 'poc-source\n' >"$mountpoint/etc/hostname"
sync
