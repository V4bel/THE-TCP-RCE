#!/usr/bin/env bash
# Start the Debian/nginx demo target in this terminal. The source launcher
# attaches to the same two-link network through active.env.
set -euo pipefail
umask 077

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
assets="$here/assets"
run_root="$here/.run-$(id -u)"
target_kernel="$assets/target-vmlinuz"
target_initrd="$assets/target-initrd.img"
target_seed="$assets/target-demo-ready.ext4"
target_mac=${TARGET_MAC:-52:54:00:12:34:02}

for input in "$target_kernel" "$target_initrd" "$target_seed"; do
    [[ -s "$input" ]] || {
        echo "Missing demo asset: $input (run ./prepare.sh first)" >&2
        exit 2
    }
done
if ! sudo -n true 2>/dev/null; then sudo -v; fi
sudo_keepalive_pid=

mkdir -p -- "$run_root"
chmod 700 -- "$run_root"
exec 9>"$run_root/.target.lock"
flock -n 9 || { echo "another Debian demo target is active in $run_root" >&2; exit 2; }
active_file="$run_root/active.env"
[[ ! -e "$active_file" ]] || {
    echo "stale demo state exists: $active_file (remove it only after checking for a live target)" >&2
    exit 2
}

session_dir=$(mktemp -d "$run_root/session.XXXXXXXX")
suffix=$(printf '%05x%04x' "$$" "$RANDOM")
target_bridge="d4bt$suffix"
source_bridge="d4bs$suffix"
target_tap="d4tt$suffix"
source_tap="d4ts$suffix"
router_ns="d4rn$suffix"
host_target_veth="d4vt$suffix"
router_target_veth="d4nt$suffix"
host_source_veth="d4vs$suffix"
router_source_veth="d4ns$suffix"
state_written=0

cleanup() {
    local status=$?
    trap - EXIT INT TERM HUP
    set +e
    if [[ -n "$sudo_keepalive_pid" ]]; then
        kill "$sudo_keepalive_pid" 2>/dev/null
        wait "$sudo_keepalive_pid" 2>/dev/null
    fi
    if [[ "$state_written" == 1 ]]; then
        rm -- "$active_file"
    fi
    sudo -n ip netns del "$router_ns" 2>/dev/null
    sudo -n ip link del dev "$host_source_veth" 2>/dev/null
    sudo -n ip link del dev "$host_target_veth" 2>/dev/null
    sudo -n ip link del dev "$source_tap" 2>/dev/null
    sudo -n ip link del dev "$target_tap" 2>/dev/null
    sudo -n ip link del dev "$source_bridge" 2>/dev/null
    sudo -n ip link del dev "$target_bridge" 2>/dev/null
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP
(
    while sleep 60; do
        sudo -n true || exit
    done
) &
sudo_keepalive_pid=$!

# Each run starts from the same preconfigured interactive demo seed.
cp --reflink=auto --sparse=always -- "$target_seed" "$session_dir/target-ext4.img"

# Identical routed two-L2 layout to the canonical run.sh. The source TAP is
# created here so qemu-poc.sh can join this session without a second router.
sudo -n ip tuntap add dev "$target_tap" mode tap user "$(id -un)" multi_queue
sudo -n ip tuntap add dev "$source_tap" mode tap user "$(id -un)" multi_queue
sudo -n ip link add name "$target_bridge" type bridge
sudo -n ip link add name "$source_bridge" type bridge
sudo -n ip netns add "$router_ns"
sudo -n ip link add name "$host_target_veth" type veth peer name "$router_target_veth"
sudo -n ip link set "$router_target_veth" netns "$router_ns"
sudo -n ip link add name "$host_source_veth" type veth peer name "$router_source_veth"
sudo -n ip link set "$router_source_veth" netns "$router_ns"
sudo -n ip link set "$target_tap" master "$target_bridge"
sudo -n ip link set "$host_target_veth" master "$target_bridge"
sudo -n ip link set "$source_tap" master "$source_bridge"
sudo -n ip link set "$host_source_veth" master "$source_bridge"
for iface in "$target_bridge" "$source_bridge" "$target_tap" "$source_tap" \
             "$host_target_veth" "$host_source_veth"; do
    sudo -n ip link set "$iface" up
done
sudo -n ip -n "$router_ns" link set lo up
sudo -n ip -n "$router_ns" link set "$router_target_veth" address 52:54:00:aa:00:02
sudo -n ip -n "$router_ns" link set "$router_source_veth" address 52:54:00:aa:00:01
sudo -n ip -n "$router_ns" addr add 192.168.76.1/24 dev "$router_target_veth"
sudo -n ip -n "$router_ns" addr add 198.19.0.254/16 dev "$router_source_veth"
sudo -n ip -n "$router_ns" link set "$router_target_veth" up
sudo -n ip -n "$router_ns" link set "$router_source_veth" up
sudo -n ip -n "$router_ns" route replace 198.19.0.0/24 via 198.19.0.1 dev "$router_source_veth"
sudo -n ip netns exec "$router_ns" sysctl -qw net.ipv4.ip_forward=1

state_tmp="$run_root/.active.env.$$"
{
    printf 'DEMO_SOURCE_TAP=%q\n' "$source_tap"
    printf 'DEMO_TARGET_WRAPPER_PID=%q\n' "$$"
} >"$state_tmp"
chmod 600 -- "$state_tmp"
mv -T -- "$state_tmp" "$active_file"
state_written=1

qemu-system-x86_64 -name debian412-target-demo -m 4096M -smp 2 \
    -accel kvm -cpu host -display none -monitor none -no-reboot \
    -netdev "tap,id=net0,ifname=$target_tap,script=no,downscript=no,queues=2" \
    -device "virtio-net-pci,netdev=net0,mq=on,vectors=6,mac=$target_mac" \
    -drive "file=$session_dir/target-ext4.img,format=raw,if=virtio,cache=none" \
    -kernel "$target_kernel" -initrd "$target_initrd" \
    -serial stdio \
    -append 'console=ttyS0 root=/dev/vda rw rootwait init=/sbin/init loglevel=6'
