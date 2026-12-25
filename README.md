# "THE TCP RCE"

![demo](assets/demo.gif)

# Abstract

This N-day exploit chain by [Hyunwoo Kim (@v4bel)](https://x.com/v4bel) combines previously patched Linux kernel bugs to achieve TCP RCE on Debian 9.1 (Stretch). It is one of several follow-ups to [NoisyTCP (CVE-2026-99288)](https://github.com/V4bel/NoisyTCP).

An IPv4 option ownership race in a TCP request socket gives two child sockets the same options object. After one child frees it, the PoC uses the other child's dangling pointer to reuse the slab slot and overwrite an RCU callback.

The PoC uses an IP-ID side channel to calculate the KASLR slide, then creates the root-owned file `/pwn` on a Debian 9.1 (Stretch) target running Nginx in its default configuration. As far as the public record shows, this is the first work to demonstrate RCE against a plain TCP listener with KASLR enabled and release a public PoC.

For the analysis method, exploitation steps, and other remotely triggered TCP bugs, see [“THE TCP RCE: The Remote Write Missing from the Patch Notes”](https://v4bel.github.io/linux/2026/12/24/the-tcp-rce.html).

> [!NOTE]
> This is not a new 0-day disclosure. These vulnerabilities are triggered against plain TCP listeners, so the exploit can be ported to other TCP services, including Apache and services running on routers, depending on the target environment. Consider checking whether any older Linux box in your organization is missing the relevant backported fixes.
> If any system still runs an EOL release whose final kernel retains both vulnerabilities, such as `Ubuntu 17.04` or `Fedora 24`, upgrade it to a newer release.

# PoC Structure

`demo/prepare.sh` downloads a Debian 9.1 (Stretch) OpenStack image (`6553f8e42c6b50b23702ac18884bfffbf53a83676ef819140001726e6d59ef6a`) and prepares the source and target server VMs for testing. The network is configured as follows:

```text
Source VM                Host router namespace             Target server VM

198.19.0.1/24 ── L2 ── 198.19.0.254 | 192.168.76.1 ── L2 ── 192.168.76.2/24
```

The target server VM boots with 2 vCPUs and a virtio-net device with 2 RX queues.

# PoC Usage

1. Clone the repository and run `prepare.sh` to set up the demo environment.

```text
# git clone https://github.com/V4bel/THE-TCP-RCE.git
# cd THE-TCP-RCE/demo
# ./prepare.sh
```

2. Boot the target server VM in terminal 1.

```text
# ./qemu-nginx.sh
```

3. Boot the source VM in terminal 2, then run the PoC inside that VM with the following arguments. The PoC takes a long time to complete because it uses an IP-ID side channel.

```text
# ./qemu-poc.sh

# ./poc eth0 198.19.0.0 192.168.76.2
```

4. After the exploit succeeds, check for the root-owned `/pwn` file in the target server VM (terminal 1).

```text
# ls -al /pwn
-r-------- 1 root root 0 Dec 24 04:52 /pwn
```

# Affected Versions

- **TCP request-option ownership race:** The `own_req` path was introduced by [`5e0724d027f0` (2015-10-23)](https://git.kernel.org/linus/5e0724d027f0548511a2165a209572d48fe7a4c8), and its `ireq->opt` ownership race was fixed by [`c92e8c02fe66` (2017-10-21)](https://git.kernel.org/linus/c92e8c02fe664155ac4234516e32544bec0f113d).
- **CVE-2019-10639:** The IP-ID kernel-address leak was introduced by [`b6a7719aedd7` (2015-03-25)](https://git.kernel.org/linus/b6a7719aedd7e5c0f2df7641aa47386111682df4), and fixed by [`355b98553789` (2019-03-28)](https://git.kernel.org/linus/355b98553789b646ed97ad801a619ff898471b92).

Most current distributions have backported fixes for both vulnerabilities. The affected ranges for major distributions are listed below. If you use an EOL release whose final kernel still contains both vulnerabilities, upgrade to a newer release.

| Distribution | TCP option ownership race: first affected | Fixed in | IP-ID leak: first affected | Fixed in |
|---|---|---|---|---|
| Alpine 3.4 (`linux-vanilla`) | `4.4.11-r0` | Still vulnerable in final EOL kernel `4.4.30-r1` | `4.4.11-r0` | Still vulnerable in final EOL kernel `4.4.30-r1` |
| Alpine 3.5 (`linux-vanilla`) | `4.4.39-r1` | Still vulnerable in final EOL kernel `4.4.59-r1` | `4.4.39-r1` | Still vulnerable in final EOL kernel `4.4.59-r1` |
| Alpine 3.6 (`linux-vanilla`) | `4.9.29-r1` | Still vulnerable in final EOL kernel `4.9.33-r0` | `4.9.29-r1` | Still vulnerable in final EOL kernel `4.9.33-r0` |
| Debian 9 | `4.9.30-2` | `4.9.65-3` (9.3 image) | `4.9.30-2` | `4.9.168-1+deb9u5` |
| Ubuntu 16.04 | `4.4.0-21.37` | `4.4.0-119.143` | `4.4.0-21.37` | `4.4.0-150.176` |
| Ubuntu 16.10 | `4.8.0-22.24` | Still vulnerable in final EOL kernel `4.8.0-59.64` | `4.8.0-22.24` | Still vulnerable in final EOL kernel `4.8.0-59.64` |
| Ubuntu 17.04 | `4.10.0-19.21` | Still vulnerable in final EOL kernel `4.10.0-42.46` | `4.10.0-19.21` | Still vulnerable in final EOL kernel `4.10.0-42.46` |
| Ubuntu 17.10 | `4.13.0-16.19` | `4.13.0-38.43` | `4.13.0-16.19` | Still vulnerable in final EOL kernel `4.13.0-46.51` |
| Ubuntu 18.04 | Already fixed at release | Initial kernel `4.15.0-20.21` | `4.15.0-20.21` | `4.15.0-60.67` |
| Linux Mint 18.2 (4.8 HWE) | `4.8.0-53.56~16.04.1` | Still vulnerable in final 4.8-branch kernel `4.8.0-58.63~16.04.1` | `4.8.0-53.56~16.04.1` | Still vulnerable in final 4.8-branch kernel `4.8.0-58.63~16.04.1` |
| Linux Mint 18.3 (4.10 HWE) | `4.10.0-38.42~16.04.1` | Still vulnerable in final 4.10-branch kernel `4.10.0-42.46~16.04.1` | `4.10.0-38.42~16.04.1` | Still vulnerable in final 4.10-branch kernel `4.10.0-42.46~16.04.1` |
| Fedora 22 | `4.4.3-201.fc22` | Still vulnerable in final EOL kernel `4.4.14-200.fc22` | `4.1.2-200.fc22` | Still vulnerable in final EOL kernel `4.4.14-200.fc22` |
| Fedora 23 | `4.4.2-301.fc23` | Still vulnerable in final EOL kernel `4.8.13-100.fc23` | `4.2.3-300.fc23` | Still vulnerable in final EOL kernel `4.8.13-100.fc23` |
| Fedora 24 | `4.5.5-300.fc24` | Still vulnerable in final EOL kernel `4.11.12-100.fc24` | `4.5.5-300.fc24` | Still vulnerable in final EOL kernel `4.11.12-100.fc24` |
| Fedora 25 | `4.8.6-300.fc25` | `4.13.15-100.fc25` | `4.8.6-300.fc25` | Still vulnerable in final EOL kernel `4.13.16-100.fc25` |
| Fedora 26 | `4.11.8-300.fc26` | `4.13.15-200.fc26` | `4.11.8-300.fc26` | Still vulnerable in final EOL kernel `4.16.11-100.fc26` |
| Fedora 27 | `4.13.9-300.fc27` | `4.13.15-300.fc27` | `4.13.9-300.fc27` | Still vulnerable in final EOL kernel `4.18.19-100.fc27` |
| Fedora 28 | Already fixed at release | Initial kernel `4.16.3-301.fc28` | `4.16.3-301.fc28` | `5.0.8-100.fc28` |
| Fedora 29 | Already fixed at release | Initial kernel `4.18.16-300.fc29` | `4.18.16-300.fc29` | `5.0.8-200.fc29` |
