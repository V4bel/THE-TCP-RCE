#!/usr/bin/env bash
# Start an interactive source guest on the network owned by qemu-nginx.sh.
set -euo pipefail

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
assets="$here/assets"
run_root="$here/.run-$(id -u)"
state="$run_root/active.env"

for input in "$assets/target-vmlinuz" "$assets/target-initrd.img" \
             "$assets/source-demo-ready.ext4"; do
    [[ -s "$input" ]] || {
        echo "Missing demo asset: $input (run ./prepare.sh first)" >&2
        exit 2
    }
done

[[ -r "$state" ]] || {
    echo "Target is not running. Start ./qemu-nginx.sh in terminal 1 first." >&2
    exit 2
}
# active.env is written atomically by the target launcher into a private run dir.
# shellcheck disable=SC1090
source "$state"
: "${DEMO_SOURCE_TAP:?}" "${DEMO_TARGET_WRAPPER_PID:?}"

exec 9>"$run_root/.source.lock"
flock -n 9 || { echo 'A source QEMU is already running.' >&2; exit 2; }
kill -0 "$DEMO_TARGET_WRAPPER_PID" 2>/dev/null || {
    echo 'Target launcher is no longer running.' >&2; exit 2;
}

qemu-system-x86_64 -name debian412-demo-source -m 2048M -smp 16 \
    -accel kvm -cpu host -display none -monitor none -no-reboot \
    -netdev "tap,id=net0,ifname=$DEMO_SOURCE_TAP,script=no,downscript=no,vhost=off,queues=2" \
    -device virtio-net-pci,netdev=net0,mq=on,vectors=6,guest_csum=off,mac=52:54:00:12:34:03 \
    -drive "file=$assets/source-demo-ready.ext4,format=raw,if=virtio,snapshot=on" \
    -kernel "$assets/target-vmlinuz" -initrd "$assets/target-initrd.img" \
    -serial stdio \
    -append 'console=ttyS0 root=/dev/vda rw rootwait init=/sbin/init net.ifnames=0 loglevel=6'
