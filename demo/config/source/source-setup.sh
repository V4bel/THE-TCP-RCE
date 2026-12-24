#!/bin/sh
set -eu

export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

ip link show dev eth0 >/dev/null
ip -4 address show dev eth0 | grep -Fq '198.19.0.1/24'
if ip -4 address show dev eth0 | grep -Fq '198.19.0.2/'; then
	echo 'source: reserved IPv4 address is assigned' >&2
	exit 1
fi

for octet in $(seq 3 253); do
	ip address add "198.19.0.$octet/32" dev lo
done

test -x /root/poc
iptables -A OUTPUT -p tcp --tcp-flags RST RST -j DROP
iptables -S OUTPUT | grep -Fq -- '-A OUTPUT -p tcp -m tcp --tcp-flags RST RST -j DROP'

http_ok=0
for _ in 1 2 3 4 5; do
	if wget -T 5 -q -O /dev/null http://192.168.76.2/; then
		http_ok=1
		break
	fi
	sleep 1
done
if [ "$http_ok" -ne 1 ]; then
	echo 'source: target HTTP check failed' >&2
	exit 1
fi

dmesg -n 1
