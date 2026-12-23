#include "common.h"
#include "vmlinux.h"
#include "jhash.h"

#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#define APP_PORT         5000
#define MAX_CONNS        128
#define BPF_F_PSEUDO_HDR (1ULL << 4)

#define DROP             5
#define PASS             6
#define CONTINUE         7

static u16 SPORT_OFF =   0;
static u16 DPORT_OFF =   1;

unsigned int VIP_IP_KEY =      0;
unsigned int VIP_IFINDEX_KEY = 1;
unsigned int CNT_KEY =         2;

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, u32);
    __type(value, u32);
    __uint(max_entries, 3);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} lb_conf SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, u32);
    __type(value, struct ifa);
    __uint(max_entries, MAX_CONTAINER_CNT);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} pool SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, u32);
    __type(value, u32);
    __uint(max_entries, MAX_CONTAINER_CNT + 1); // +1 for VIP
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} lookup SEC(".maps");

u16 ipv4_csum(struct iphdr *ip) {
    u16 csum = bpf_csum_diff(0, 0, (u32 *) ip, sizeof(struct iphdr), 0);

    int i;
    bpf_for(i, 0, 4) {
        if (csum >> 16) {
            csum = (csum & 0xffff) + (csum >> 16);
        }
    }

    return ~csum;
}

int parse_sgmt(void *data, void *data_end, u64 *sgmt_off, u16 target_port_off) {
    struct tcphdr *tcp = data + *sgmt_off;
    if ((void *) (tcp + 1) > data_end) {
        return DROP;
    }

    if (bpf_htons(APP_PORT) != *(((u16 *) tcp) + target_port_off)) {
        return PASS;
    }

    return CONTINUE;
}

int parse_pckt(void *data, void *data_end, u64 *pckt_off, u64 *sgmt_off) {
    struct iphdr *ip = data + *pckt_off;
    if ((void *) (ip + 1) > data_end) {
        return DROP;
    }

    if (ip->protocol != IPPROTO_TCP) {
        return PASS;
    }

    *sgmt_off += *pckt_off + sizeof(struct iphdr);
    return CONTINUE;
}

int parse_frame(void *data, void *data_end, u64 *pckt_off) {
    struct ethhdr *eth = data;
    if ((void *) (eth + 1) > data_end) {
        return DROP;
    }

    if (eth->h_proto != bpf_htons(0x0800)) {
        return PASS;
    }

    *pckt_off += sizeof(struct ethhdr);
    return CONTINUE;
}

int process_pdu(void *data, void *data_end,
        u64 *pckt_off, u64 *sgmt_off, u16 target_port_off) {
    int action;

    if ((action = parse_frame(data, data_end, pckt_off)) != CONTINUE) {
        return action;
    }

    if ((action = parse_pckt(data, data_end, pckt_off, sgmt_off)) != CONTINUE) {
        return action;
    }

    if ((action = parse_sgmt(data, data_end, sgmt_off, target_port_off)) != CONTINUE) {
        return action;
    }

    return action;
}

SEC("xdp")
int xdp_ingress(struct xdp_md *ctx) {
    void *data_end = (void *) (long) ctx->data_end;
    void *data = (void *) (long) ctx->data;

    u64 pckt_off = 0, sgmt_off = 0;
    int action;

    if ((action = process_pdu(data, data_end,
                    &pckt_off, &sgmt_off, DPORT_OFF)) != CONTINUE) {
        return action == DROP ? XDP_DROP: XDP_PASS;
    }

    u32 *container_cnt = bpf_map_lookup_elem(&lb_conf, &CNT_KEY);
    if (!container_cnt || *container_cnt == 0) return XDP_DROP;

    struct ethhdr *eth = data;
    if ((void *) (eth + 1) > data_end) {
        return XDP_DROP;
    }

    struct iphdr *ip = data + pckt_off;
    if ((void *) (ip + 1) > data_end) {
        return XDP_DROP;
    }

    struct tcphdr *tcp = data + sgmt_off;
    if ((void *) (tcp + 1) > data_end) {
        return XDP_DROP;
    }

    u32 byte_arr[] = { [0] = ip->saddr, [1] = tcp->source };
    u32 idx = jhash2(byte_arr, 2, JHASH_INITVAL) % *container_cnt;

    struct ifa *backend = bpf_map_lookup_elem(&pool, &idx);
    if (!backend) return XDP_DROP;

    u32 *vip_ifindex = bpf_map_lookup_elem(&lb_conf, &VIP_IFINDEX_KEY);
    if (!vip_ifindex) return XDP_DROP;

    struct bpf_fib_lookup params = {0};
    params.family = 2;
    params.ipv4_dst = backend->ip;
    params.ifindex = *vip_ifindex;

    if (bpf_fib_lookup(ctx, &params, sizeof(params), 0) != 0) {
        return XDP_DROP;
    }

#pragma unroll
    for (int i = 0; i < 6; i++) {
        eth->h_dest[i] = params.dmac[i];
    }
    ip->daddr = params.ipv4_dst;

    ip->check = 0;
    ip->check = ipv4_csum(ip);

    return bpf_redirect(params.ifindex, 0);
}

SEC("tcx/egress")
int tc_egress(struct __sk_buff *skb) {
    void *data_end = (void *) (long) skb->data_end;
    void *data = (void *) (long) skb->data;

    u64 pckt_off = 0, sgmt_off = 0;
    int action;

    if ((action = process_pdu(data, data_end,
                    &pckt_off, &sgmt_off, SPORT_OFF)) != CONTINUE) {
        return action == PASS ? TCX_PASS : TCX_DROP;
    }

    u32 *vip_ip = bpf_map_lookup_elem(&lb_conf, &VIP_IP_KEY);
    if (!vip_ip) return TCX_PASS;

    struct iphdr *ip = data + pckt_off;
    if ((void *) (ip + 1) > data_end) {
        return TCX_DROP;
    }

    struct tcphdr *tcp = data + sgmt_off;
    if ((void *) (tcp + 1) > data_end) {
        return TCX_DROP;
    }

    u32 backend_ip = ip->saddr;
    ip->saddr = *vip_ip;

    ip->check = 0;
    ip->check = ipv4_csum(ip);

    bpf_l4_csum_replace(
            skb,
            sgmt_off + offsetof(struct tcphdr, check),
            backend_ip,
            *vip_ip,
            BPF_F_PSEUDO_HDR | sizeof(u32));

    return TCX_PASS;
}

char __license[] SEC("license") = "GPL";
