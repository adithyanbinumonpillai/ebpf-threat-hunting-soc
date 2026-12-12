#include <linux/bpf.h>
#include <linux/pkt_cls.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <bpf/bpf_helpers.h>

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 256);
    __type(key, __u32);
    __type(value, __u8);
} blocked_ips SEC(".maps");

SEC("classifier")
int block_malicious_packets(struct __sk_buff *skb)
{
    struct ethhdr eth;
    struct iphdr iph;

    if (bpf_skb_load_bytes(skb, 0, &eth, sizeof(eth)) < 0)
        return TC_ACT_OK;

    if (eth.h_proto != __constant_htons(ETH_P_IP))
        return TC_ACT_OK;

    if (bpf_skb_load_bytes(skb, sizeof(eth), &iph, sizeof(iph)) < 0)
        return TC_ACT_OK;

    __u32 destination_ip = iph.daddr;

    __u8 *blocked = bpf_map_lookup_elem(&blocked_ips, &destination_ip);

    if (blocked)
        return TC_ACT_SHOT;

    return TC_ACT_OK;
}

char LICENSE[] SEC("license") = "GPL";
