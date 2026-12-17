#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include "fixlat.h"

/* Network constants not in vmlinux.h */
#define ETH_P_IP    0x0800
#define ETH_P_8021Q  0x8100
#define ETH_P_8021AD 0x88A8

#define IPPROTO_TCP 6
#define TC_ACT_OK   0


// FIX tag delimiter
#define SOH         0x01

char LICENSE[] SEC("license") = "GPL";

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct config);
} cfg_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20); // 1Mb
} ingress_tag11_rb SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20); // 1Mb
} egress_tag11_rb SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PROG_ARRAY);
    __uint(max_entries, FIXLAT_PAYLOAD_STAGES + 1); // slot 0 unused, 1..N payload stages
    __type(key, __u32);
    __type(value, __u32);
} ingress_jump_table SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PROG_ARRAY);
    __uint(max_entries, FIXLAT_PAYLOAD_STAGES + 1); // slot 0 unused, 1..N payload stages
    __type(key, __u32);
    __type(value, __u32);
} egress_jump_table SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct fixlat_stats);
} stats_map SEC(".maps");


static __always_inline void stat_inc(__u64 *field) { (*field)++; }


#define CB_MAGIC        0
#define CB_SCAN_START   1
#define CB_TS_LO        2 // timestamp of the packet's first tag 11, 0 until one is found
#define CB_TS_HI        3
// Offset where the FIX message holding the scan position ends and the next one starts (its "8=" byte), or 0 once
// the message boundaries are unknown: the packet didn't start with a message, or a header didn't parse
#define CB_MSG_END      4
#define CB_MAGIC_MARKER 0xBEBE  
#define PER_CALL_SCAN_DEPTH 256
// A tag 11 can start at any of the PER_CALL_SCAN_DEPTH positions, so its '=' can sit 3 bytes past the last one,
// followed by the value and the closing SOH
#define CHUNK_LEN (PER_CALL_SCAN_DEPTH + 3 + FIXLAT_MAX_TAGVAL_LEN + 1)

// The scan tests 8 start positions per step with 64-bit word arithmetic (SWAR). Byte j of a u64 loaded from
// buf + i is buf[i + j] only on little-endian hosts.
_Static_assert(__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__, "the tag 11 scan assumes little-endian loads");
#define K01 0x0101010101010101ULL
#define K80 0x8080808080808080ULL
#define BCAST(c) ((__u64)(c) * K01) // byte c in all 8 lanes

// Per-CPU copy of the payload chunk being scanned. TC hooks run with bottom halves disabled, so they don't nest on a CPU.
struct chunk { __u8 b[CHUNK_LEN]; };
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct chunk);
} chunk_map SEC(".maps");

// The shortest message the header parser accepts, "8=FIX.4.4<SOH>9=1<SOH>" + 1 body byte + "10=nnn<SOH>", is 22
// bytes, so at most 12 of them start in one chunk's PER_CALL_SCAN_DEPTH positions
#define MAX_MSGS_PER_CHUNK 12
#define MAX_BODYLEN_DIGITS 7

// Length of the FIX message whose header starts at h, from BeginString through the checksum field:
// "8=FIX.x.y<SOH>9=<BodyLength><SOH>" (or "8=FIXT.1.1"), BodyLength bytes, then "10=nnn<SOH>".
// Returns 0 when the avail bytes at h hold no such header. Bytes past avail may be stale; they are read but
// never accepted, since the header's last SOH must lie below avail.
static __always_inline __u32 fix_msg_len(const __u8 *h, __u32 avail)
{
    if (*(const __u32 *)h != ('8' | '=' << 8 | 'F' << 16 | 'I' << 24) || h[4] != 'X')
        return 0;
    __u32 q = 9; // "8=FIX.4.4" puts the SOH at 9, "8=FIXT.1.1" at 10
    if (h[9] != SOH) {
        if (h[10] != SOH)
            return 0;
        q = 10;
    }
    if (h[q + 1] != '9' || h[q + 2] != '=')
        return 0;
    q += 3;
    __u32 body = 0;
    #pragma clang loop unroll(disable)
    for (int d = 0; d < MAX_BODYLEN_DIGITS; d++, q++) {
        __u32 c = h[q];
        if (c == SOH)
            break;
        c -= '0';
        if (c > 9)
            return 0;
        body = body * 10 + c;
    }
    if (h[q] != SOH || q >= avail || body == 0)
        return 0;
    return q + 1 + body + 7;
}

// Scans one chunk of the payload, copied with bpf_skb_load_bytes() so that the packet is never modified
// (pulling a cloned, non-linear TCP skb reallocates and copies it in the sender's context).
// Only called from payload tail functions (via tail calls)
static __always_inline int handle_payload_chunk(struct __sk_buff *skb, __u32 idx, void *ringbuf, void *jump_table, bool is_ingress)
{
    __u32 z = 0;
    struct fixlat_stats *st = bpf_map_lookup_elem(&stats_map, &z);

    // Verify magic marker set by header validation function
    if (skb->cb[CB_MAGIC] != CB_MAGIC_MARKER) {
        // CB buffer was clobbered, abort
        if (st) stat_inc(&st->cb_clobbered);
        return TC_ACT_OK;
    }

    __u32 base = skb->cb[CB_SCAN_START];
    __u32 len = skb->len;
    if (base >= len)
        return TC_ACT_OK; // end of packet (normal)
    __u32 last = len - base - 1; // bytes to read minus one: older verifiers can bound it from above only
    if (last >= CHUNK_LEN)
        last = CHUNK_LEN - 1;
    asm volatile("" : "+r"(last)); // keep the check below visible to the verifier
    if (last >= CHUNK_LEN)
        return TC_ACT_OK;
    __u32 n = last + 1;

    struct chunk *ch = bpf_map_lookup_elem(&chunk_map, &z);
    if (!ch)
        return TC_ACT_OK;
    __u8 *buf = ch->b;
    if (bpf_skb_load_bytes(skb, base, buf, n) != 0) {
        if (st) stat_inc(&st->payload_load_fail);
        return TC_ACT_OK;
    }

    bool found_tag11_start = false;
    __u32 i;
    __u64 hit = 0;

    // Tests the 8 start positions i..i+7 at once: byte j of z is zero only where buf[i+j..i+j+3] is <SOH>11=.
    // The loads at +1..+3 are unaligned, which the verifier allows for map values on x86 and arm64.
    // The last step can read past n into bytes left by an earlier packet; see the i >= n check below.
    #pragma clang loop unroll(disable)
    for (i = 0; i < PER_CALL_SCAN_DEPTH; i += 8) {
        if (i >= n)
            return TC_ACT_OK; // end of packet (normal)
        __u64 z = (*(__u64 *)(buf + i)     ^ BCAST(SOH))
                | (*(__u64 *)(buf + i + 1) ^ BCAST('1'))
                | (*(__u64 *)(buf + i + 2) ^ BCAST('1'))
                | (*(__u64 *)(buf + i + 3) ^ BCAST('='));
        // High bit set in each zero byte of z. A borrow can also flag bytes above a real zero, never below,
        // so the lowest flagged byte is always a true match.
        hit = (z - K01) & ~z & K80;
        if (hit)
            break;
    }

    __u32 next = base + PER_CALL_SCAN_DEPTH; // every start position below this was tested
    __u32 stop = PER_CALL_SCAN_DEPTH; // message boundaries below base + stop are followed before the next stage
    bool skip_msg = false;

    if (hit) {
        __u32 j = 0; // index of the lowest flagged byte
        if (!(hit & 0xffffffffULL)) { j = 4; hit >>= 32; }
        if (!(hit & 0xffff)) { j += 2; hit >>= 16; }
        if (!(hit & 0xff)) j += 1;
        i += j; // i points to the tag's SOH
        stop = i + 1; // up to the message that holds the tag
        i += 3; // i points to '='
        // A false match must include a byte past n; a real one in the same word would sit lower and win
        if (i >= n)
            return TC_ACT_OK; // end of packet (normal)
        found_tag11_start = true;
    }

    if (found_tag11_start) {
        struct tag11_with_timestamp req = {};
        bool found_tag11_end = false;

        #pragma clang loop unroll(disable)
        for (__u32 j = 0; j < FIXLAT_MAX_TAGVAL_LEN; j++) {
            __u32 k = i + 1 + j;
            if (k >= n || k >= CHUNK_LEN) {
                // Tag 11 value exceeded packet boundary
                if (st) stat_inc(&st->tag11_too_long);
                return TC_ACT_OK;
            }
            __u8 c = buf[k];
            if (c == SOH) { // Tag 11 ends
                req.ord_id_len = j;
                found_tag11_end = true;
                next = base + k; // the SOH may start the next tag
                break;
            }
            req.ord_id[j] = c;
        }

        if (!found_tag11_end) {
            // Tag 11 value >= FIXLAT_MAX_TAGVAL_LEN bytes without terminating SOH
            if (st) stat_inc(&st->tag11_too_long);
            return TC_ACT_OK;
        }
        if (req.ord_id_len > 0) {
            // One timestamp per packet: every tag in it arrived at the same moment, and later ones skip the helper call
            __u64 ts = ((__u64)skb->cb[CB_TS_HI] << 32) | skb->cb[CB_TS_LO];
            if (!ts) {
                ts = bpf_ktime_get_ns();
                skb->cb[CB_TS_LO] = (__u32)ts;
                skb->cb[CB_TS_HI] = (__u32)(ts >> 32);
            }
            req.timestamp_ns = ts;
            skip_msg = true;
            bpf_ringbuf_output(ringbuf, &req, sizeof(req), BPF_RB_NO_WAKEUP); // userspace busy-polls; a wakeup is an irq_work IPI on the sending CPU

            // Track successful tag 11 extraction
            if (st) {
                if (is_ingress)
                    stat_inc(&st->inbound_total);
                else
                    stat_inc(&st->outbound_total);
            }
        }
    }

    // Follow BodyLength (tag 9) from message to message, tag-less ones included, up to the message that holds the
    // tag, or past the positions scanned. msg_end < base means the boundaries are unknown. A message takes at
    // least 22 bytes, so MAX_MSGS_PER_CHUNK steps always reach stop.
    // Verifier cost: a buffer offset, and whatever it is compared with, is tracked exactly, and values that differ
    // between paths stop pruning. stop differs for each of the 256 tag positions and n for each tag value length,
    // so the offset depends on neither: each step checks one cb read of msg_end against stop and makes the offset
    // from a second read, unlinked to the first and bounded by a constant, and header bytes are bounded by len
    // rather than n (the same limit, as they end below 256 + 21 < CHUNK_LEN). Otherwise the walk is verified once
    // per path and the stage exceeds the 1M instruction limit.
    #pragma clang loop unroll(disable)
    for (int m = 0; m < MAX_MSGS_PER_CHUNK; m++) {
        __u32 msg_end = *(volatile __u32 *)&skb->cb[CB_MSG_END];
        if (msg_end < base || msg_end - base >= stop)
            break;
        msg_end = *(volatile __u32 *)&skb->cb[CB_MSG_END];
        __u32 o = msg_end - base;
        if (msg_end < base || o >= PER_CALL_SCAN_DEPTH)
            break;
        __u32 ml = fix_msg_len(buf + o, msg_end < len ? len - msg_end : 0);
        skb->cb[CB_MSG_END] = ml ? msg_end + ml : 0;
    }
    __u32 msg_end = skb->cb[CB_MSG_END];
    // Each message carries one tag 11: after taking it, skip the rest of the message unscanned
    if (skip_msg && msg_end > next)
        next = msg_end;

    if (next <= base) {
        // Insufficient forward progress - parser is stuck
        if (st) stat_inc(&st->parser_stuck);
        return TC_ACT_OK;
    }
    if (next + 6 > len)
        return TC_ACT_OK; // end of packet (normal): no room left for a tag, <SOH>11=X<SOH>
    skb->cb[CB_SCAN_START] = next;

    bpf_tail_call(skb, jump_table, idx + 1); // Tail call next chunk
    // Reached only when the tail call fails: after the last stage, with payload still unscanned
    if (st) stat_inc(&st->scan_truncated);
    return TC_ACT_OK;
}

static __always_inline int validate_and_scan(struct __sk_buff *skb, void *jump_table, bool is_ingress)
{
    __u32 z = 0;
    struct fixlat_stats *st = bpf_map_lookup_elem(&stats_map, &z);

    void *data_start = (void *)(long)skb->data;
    void *data_end   = (void *)(long)skb->data_end;

    // Parse Ethernet header
    struct ethhdr *eth = (struct ethhdr *)data_start;
    if ((void *)(eth + 1) > data_end)
        return TC_ACT_OK;

    __u16 proto = bpf_ntohs(eth->h_proto);
    void *ptr = (void *)(eth + 1);

    // Handle VLAN tag if present
    if (proto == ETH_P_8021Q || proto == ETH_P_8021AD) {
        struct vlan_hdr *vh = (struct vlan_hdr *)ptr;
        if ((void *)(vh + 1) > data_end)
            return TC_ACT_OK;
        proto = bpf_ntohs(vh->h_vlan_encapsulated_proto);
        ptr = (void *)(vh + 1);
    }

    if (proto != ETH_P_IP)
        return TC_ACT_OK;

    // Parse IP header
    struct iphdr *ip = (struct iphdr *)ptr;
    if ((void *)(ip + 1) > data_end)
        return TC_ACT_OK;

    if (ip->version != 4 || ip->protocol != IPPROTO_TCP)
        return TC_ACT_OK;

    __u32 ihl = (__u32)ip->ihl * 4;
    if (ihl < sizeof(*ip) || (void *)ip + ihl > data_end)
        return TC_ACT_OK;

    // Parse TCP header
    struct tcphdr *tcp = (struct tcphdr *)((__u8 *)ip + ihl);
    if ((void *)(tcp + 1) > data_end)
        return TC_ACT_OK;

    __u32 doff = (__u32)tcp->doff * 4;
    if (doff < sizeof(*tcp) || (void *)tcp + doff > data_end)
        return TC_ACT_OK;

    // Calculate total header length (Ethernet + IP + TCP)
    __u32 headers_len = ((__u8 *)tcp - (__u8 *)data_start) + doff;

    // Check payload size using skb->len (works even with fragmented payload)
    if (skb->len <= headers_len) {
        if (st) stat_inc(&st->payload_zero);
        return TC_ACT_OK;
    }

    __u32 payload_len = skb->len - headers_len;
    if (payload_len < 32) {
        if (st) stat_inc(&st->payload_too_small);
        return TC_ACT_OK;
    }

    // Port filtering (range-based, always enabled)
    struct config *cfg = bpf_map_lookup_elem(&cfg_map, &z);
    if (!cfg)
        return TC_ACT_OK;

    __u16 sport = bpf_ntohs(tcp->source);
    __u16 dport = bpf_ntohs(tcp->dest);

    bool in_range = false;
    if (sport >= cfg->watch_port_min && sport <= cfg->watch_port_max)
        in_range = true;
    if (dport >= cfg->watch_port_min && dport <= cfg->watch_port_max)
        in_range = true;

    if (!in_range)
        return TC_ACT_OK;

    // Payload in non-linear buffers (the norm on egress) is read with bpf_skb_load_bytes(), not pulled
    __u32 linear_len = (__u32)((__u64)data_end - (__u64)data_start);
    if (st && skb->len > linear_len) {
        if (is_ingress)
            stat_inc(&st->ingress_fragmented);
        else
            stat_inc(&st->egress_fragmented);
    }

    // Track packets that pass all filters and start scanning
    if (st) {
        if (is_ingress)
            stat_inc(&st->ingress_scan_started);
        else
            stat_inc(&st->egress_scan_started);
    }

    // Initialize scan state - start from payload, not packet start!
    // This avoids rescanning Ethernet/IP/TCP headers in tail calls
    skb->cb[CB_MAGIC]      = CB_MAGIC_MARKER;
    skb->cb[CB_SCAN_START] = headers_len;
    skb->cb[CB_TS_LO]      = 0;
    skb->cb[CB_TS_HI]      = 0;
    skb->cb[CB_MSG_END]    = headers_len; // a message is expected to start the payload

    bpf_tail_call(skb, jump_table, 1);
    return TC_ACT_OK;
}


// Entry point - validates TCP headers and initializes ingress scanning
SEC("tc")
int handle_ingress_headers(struct __sk_buff *skb)
{
    __u32 z = 0;
    struct fixlat_stats *st = bpf_map_lookup_elem(&stats_map, &z);
    if (st) stat_inc(&st->ingress_hook_called);
    return validate_and_scan(skb, &ingress_jump_table, true);
}

// Entry point - validates TCP headers and initializes egress scanning
SEC("tc")
int handle_egress_headers(struct __sk_buff *skb)
{
    __u32 z = 0;
    struct fixlat_stats *st = bpf_map_lookup_elem(&stats_map, &z);
    if (st) stat_inc(&st->egress_hook_called);
    return validate_and_scan(skb, &egress_jump_table, false);
}

// Payload stages, one ingress and one egress program each. Keep the list in step with FIXLAT_PAYLOAD_STAGES.
#define PAYLOAD_STAGE(n) \
    SEC("tc") int handle_ingress_payload_##n(struct __sk_buff *skb) \
    { return handle_payload_chunk(skb, n, &ingress_tag11_rb, &ingress_jump_table, true); } \
    SEC("tc") int handle_egress_payload_##n(struct __sk_buff *skb) \
    { return handle_payload_chunk(skb, n, &egress_tag11_rb, &egress_jump_table, false); }

_Static_assert(FIXLAT_PAYLOAD_STAGES == 16, "add or remove PAYLOAD_STAGE lines below");
PAYLOAD_STAGE(1)  PAYLOAD_STAGE(2)  PAYLOAD_STAGE(3)  PAYLOAD_STAGE(4)
PAYLOAD_STAGE(5)  PAYLOAD_STAGE(6)  PAYLOAD_STAGE(7)  PAYLOAD_STAGE(8)
PAYLOAD_STAGE(9)  PAYLOAD_STAGE(10) PAYLOAD_STAGE(11) PAYLOAD_STAGE(12)
PAYLOAD_STAGE(13) PAYLOAD_STAGE(14) PAYLOAD_STAGE(15) PAYLOAD_STAGE(16)


