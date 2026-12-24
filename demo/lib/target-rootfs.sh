#!/usr/bin/env bash
set -euo pipefail

image=$1
work=$2
assets=$3
kernel_deb=$4
nginx_common=$5
nginx_echo=$6
nginx_light=$7
config=$8

kernel_release=4.12.0-0.bpo.2-amd64
mountpoint="$work/target-mount"
package_dir="$mountpoint/var/tmp/publish-packages"
policy="$mountpoint/usr/sbin/policy-rc.d"
policy_created=0

mkdir -p -- "$mountpoint"
mount --make-rprivate /
mount -o loop -- "$image" "$mountpoint"

cleanup() {
	local status=$?
	local cleanup_failed=0
	trap - EXIT
	set +e
	if [[ "$policy_created" == 1 ]]; then
		rm -f -- "$policy"
	fi
	umount -- "$mountpoint/sys" 2>/dev/null || cleanup_failed=1
	umount -- "$mountpoint/proc" 2>/dev/null || cleanup_failed=1
	umount -R -- "$mountpoint/dev" 2>/dev/null || cleanup_failed=1
	umount -- "$mountpoint" 2>/dev/null || cleanup_failed=1
	if [[ "$status" == 0 && "$cleanup_failed" == 1 ]]; then
		echo 'failed to unmount the target image cleanly' >&2
		status=1
	fi
	exit "$status"
}
trap cleanup EXIT

mount --rbind /dev "$mountpoint/dev"
mount --make-rslave "$mountpoint/dev"
mount -t proc proc "$mountpoint/proc"
mount -t sysfs sysfs "$mountpoint/sys"

mkdir -p -- "$package_dir"
cp -- "$kernel_deb" "$nginx_common" "$nginx_echo" "$nginx_light" "$package_dir/"

if [[ -e "$policy" ]]; then
	echo 'unexpected policy-rc.d in the official base image' >&2
	exit 1
fi
printf '#!/bin/sh\nexit 101\n' >"$policy"
chmod 755 "$policy"
policy_created=1

chroot "$mountpoint" /usr/bin/env DEBIAN_FRONTEND=noninteractive \
	/usr/bin/dpkg -i \
	/var/tmp/publish-packages/"$(basename "$kernel_deb")" \
	/var/tmp/publish-packages/"$(basename "$nginx_common")" \
	/var/tmp/publish-packages/"$(basename "$nginx_echo")" \
	/var/tmp/publish-packages/"$(basename "$nginx_light")"

if [[ -f "$mountpoint/boot/initrd.img-$kernel_release" ]]; then
	chroot "$mountpoint" /usr/sbin/update-initramfs -u -k "$kernel_release"
else
	chroot "$mountpoint" /usr/sbin/update-initramfs -c -k "$kernel_release"
fi

install -D -m 0644 -- "$config/10-target.network" \
	"$mountpoint/etc/systemd/network/10-target.network"
install -D -m 0644 -- "$config/99-disable-network-config.cfg" \
	"$mountpoint/etc/cloud/cloud.cfg.d/99-disable-network-config.cfg"
install -D -m 0644 -- "$config/interfaces" \
	"$mountpoint/etc/network/interfaces"
install -D -m 0644 -- "$config/serial-getty-override.conf" \
	"$mountpoint/etc/systemd/system/serial-getty@ttyS0.service.d/override.conf"

printf '\n' >"$mountpoint/etc/cloud/cloud-init.disabled"
ln -sfn /dev/null "$mountpoint/etc/systemd/system/networking.service"
ln -sfn /dev/null "$mountpoint/etc/systemd/system/irqbalance.service"

mkdir -p -- "$mountpoint/etc/systemd/system/multi-user.target.wants" \
	"$mountpoint/etc/systemd/system/network-online.target.wants" \
	"$mountpoint/etc/systemd/system/getty.target.wants"
ln -sfn /lib/systemd/system/systemd-networkd.service \
	"$mountpoint/etc/systemd/system/multi-user.target.wants/systemd-networkd.service"
ln -sfn /lib/systemd/system/systemd-networkd-wait-online.service \
	"$mountpoint/etc/systemd/system/network-online.target.wants/systemd-networkd-wait-online.service"
ln -sfn /lib/systemd/system/nginx.service \
	"$mountpoint/etc/systemd/system/multi-user.target.wants/nginx.service"
ln -sfn /lib/systemd/system/serial-getty@.service \
	"$mountpoint/etc/systemd/system/getty.target.wants/serial-getty@ttyS0.service"

rm -rf -- "$package_dir"
rm -f -- "$policy"
policy_created=0

install -m 0644 -- "$mountpoint/boot/vmlinuz-$kernel_release" \
	"$assets/target-vmlinuz"
install -m 0644 -- "$mountpoint/boot/initrd.img-$kernel_release" \
	"$assets/target-initrd.img"

sync
