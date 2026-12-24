#!/usr/bin/env bash

build_source() {
	local demo_dir=$1 work_dir=$2 assets_dir=$3
	local source_image="$assets_dir/source-demo-ready.ext4"
	local source_poc="$work_dir/source-poc"
	local target_image="$assets_dir/target-demo-ready.ext4"

	[[ -s "$target_image" ]] || {
		echo 'source preparation: target seed is missing' >&2
		return 1
	}
	mkdir -p -- "$work_dir"
	printf 'Compiling static source PoC\n'
	gcc -static -O2 -g -Wall -Wextra -Werror -pthread \
		-o "$source_poc" "$demo_dir/../poc.c" || return 1

	printf 'Preparing separate Debian source disk\n'
	cp --reflink=auto --sparse=always -- "$target_image" "$source_image"
	sudo -n unshare -m --propagation private -- \
		bash "$demo_dir/lib/source-rootfs.sh" \
		"$source_image" "$work_dir" "$demo_dir/config/source" "$source_poc"
	_target_fsck "$source_image"
	printf 'Source disk ready\n'
}
