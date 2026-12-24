#!/usr/bin/env bash

_target_fetch() {
	local url=$1 expected=$2 destination=$3 actual temp

	if [[ -f "$destination" ]]; then
		actual=$(sha256sum "$destination")
		actual=${actual%% *}
		if [[ "$actual" == "$expected" ]]; then
			return 0
		fi
		rm -f -- "$destination"
	fi
	temp=$(mktemp "${destination}.partial.XXXXXXXX")
	if ! curl --fail --location --retry 5 --retry-delay 2 \
		--connect-timeout 20 --output "$temp" "$url"; then
		rm -f -- "$temp"
		echo "download failed: $url" >&2
		return 1
	fi
	actual=$(sha256sum "$temp")
	actual=${actual%% *}
	if [[ "$actual" != "$expected" ]]; then
		rm -f -- "$temp"
		echo "SHA-256 mismatch for $url: expected $expected, got $actual" >&2
		return 1
	fi
	mv -- "$temp" "$destination"
}

_target_fsck() {
	local image=$1 status

	if e2fsck -fy "$image"; then
		return 0
	else
		status=$?
	fi
	if (( status > 1 )); then
		echo "e2fsck failed with status $status: $image" >&2
		return "$status"
	fi
	return 0
}

build_target() {
	local target_work=$1 target_cache=$2 target_assets=$3
	local target_demo target_config target_cloud target_kernel
	local target_nginx_common target_nginx_echo target_nginx_light
	local target_raw target_image actual expected

	target_demo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
	target_config="$target_demo/config/target"
	mkdir -p -- "$target_work" "$target_cache" "$target_assets"
	target_cloud="$target_cache/debian-9.1.7-20170921-openstack-amd64.qcow2"
	target_kernel="$target_cache/linux-image-4.12.0-0.bpo.2-amd64_4.12.13-1~bpo9+1_amd64.deb"
	target_nginx_common="$target_cache/nginx-common_1.10.3-1+deb9u1_all.deb"
	target_nginx_echo="$target_cache/libnginx-mod-http-echo_1.10.3-1+deb9u1_amd64.deb"
	target_nginx_light="$target_cache/nginx-light_1.10.3-1+deb9u1_amd64.deb"

	echo '[prepare] Downloading and verifying Debian 9.1.7 target inputs'
	_target_fetch \
		'https://cloud.debian.org/images/openstack/archive/9.1.7-20170921/debian-9.1.7-20170921-openstack-amd64.qcow2' \
		'6553f8e42c6b50b23702ac18884bfffbf53a83676ef819140001726e6d59ef6a' \
		"$target_cloud"
	_target_fetch \
		'https://snapshot.debian.org/archive/debian/20171001T000000Z/pool/main/l/linux/linux-image-4.12.0-0.bpo.2-amd64_4.12.13-1~bpo9+1_amd64.deb' \
		'e97dd9eacfcddaaf06b8fb0dd0ac7b483bb12a7ac3c312fa0944bca4144d76a8' \
		"$target_kernel"
	_target_fetch \
		'https://snapshot.debian.org/archive/debian/20171001T000000Z/pool/main/n/nginx/nginx-common_1.10.3-1%2Bdeb9u1_all.deb' \
		'60f22d56cbc5f0929fa7b953cc15e38a334804d761f8004650ba1a6c3372f82d' \
		"$target_nginx_common"
	_target_fetch \
		'https://snapshot.debian.org/archive/debian/20171001T000000Z/pool/main/n/nginx/libnginx-mod-http-echo_1.10.3-1%2Bdeb9u1_amd64.deb' \
		'962d27d2a9adec9a77ea9d7629ec611abf4cddf9d935ce8c6bf1ad639bdaee5c' \
		"$target_nginx_echo"
	_target_fetch \
		'https://snapshot.debian.org/archive/debian/20171001T000000Z/pool/main/n/nginx/nginx-light_1.10.3-1%2Bdeb9u1_amd64.deb' \
		'955e36e59a1b6f9e2b54d1404c1cf05490e82e5b6da5c59a49f80259a382f798' \
		"$target_nginx_light"

	echo '[prepare] Extracting the official cloud image root partition'
	target_raw="$target_work/cloud.raw"
	target_image="$target_assets/target-demo-ready.ext4"
	qemu-img convert -f qcow2 -O raw -S 4k -- "$target_cloud" "$target_raw"
	python3 - "$target_raw" <<'PY'
import os
import struct
import sys

path = sys.argv[1]
with open(path, "rb") as image:
    mbr = image.read(512)
if mbr[510:512] != b"\x55\xaa":
    raise SystemExit("official cloud image lacks an MBR")
entry = mbr[446:462]
start, size = struct.unpack_from("<II", entry, 8)
if entry[4] != 0x83 or start != 2048 or (start + size) * 512 != os.path.getsize(path):
    raise SystemExit("unexpected Debian cloud-image partition geometry")
PY
	dd if="$target_raw" of="$target_image" bs=1M skip=1 conv=sparse status=none
	[[ $(stat -c %s "$target_image") == 2146435072 ]] || {
		echo 'unexpected extracted ext4 size' >&2
		return 1
	}
	rm -f -- "$target_raw"
	truncate -s 4294967296 "$target_image"
	_target_fsck "$target_image"
	resize2fs "$target_image"

	echo '[prepare] Installing the exact Debian kernel and nginx into the target image'
	sudo -n unshare -m --propagation private -- \
		bash "$target_demo/lib/target-rootfs.sh" \
		"$target_image" "$target_work" "$target_assets" \
		"$target_kernel" "$target_nginx_common" \
		"$target_nginx_echo" "$target_nginx_light" "$target_config"
	sudo -n chown "$(id -u):$(id -g)" \
		"$target_assets/target-vmlinuz" "$target_assets/target-initrd.img"
	_target_fsck "$target_image"

	expected=1dab0aab9715f483d9b1dc8134cd831f58fdb840c23200a86627b794fed7ed82
	actual=$(sha256sum "$target_assets/target-vmlinuz")
	actual=${actual%% *}
	[[ "$actual" == "$expected" ]] || {
		echo "target vmlinuz hash mismatch: $actual" >&2
		return 1
	}
	if ! debugfs -R 'stat /pwn' "$target_image" 2>&1 |
		grep -F 'File not found by ext2_lookup' >/dev/null; then
		echo 'target seed contains /pwn or could not be inspected' >&2
		return 1
	fi
	echo '[prepare] Target image, kernel and initrd are ready'
}
