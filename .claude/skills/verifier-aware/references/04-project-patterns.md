# 04 — Project patterns in `bpf/fixlat.bpf.c`

Each pattern: the shape, what the verifier knows at each step, and what stops holding if you remove or change it. These are worked examples of the reasoning in [01-mechanics.md](01-mechanics.md), not rules. Refer to code by function name; line numbers drift.

Program layout: `handle_{ingress,egress}_headers` → `validate_and_scan()` (parses Ethernet/VLAN/IPv4/TCP from the linear area, filters, seeds `skb->cb`) → `bpf_tail_call` into `handle_{ingress,egress}_payload_1..7` → each calls `handle_payload_chunk()`, which scans one chunk and tail-calls the next. Maps: `cfg_map` (array), `stats_map` and `chunk_map` (per-CPU arrays), two ring buffers, two prog arrays.

## Pattern 1: header parsing with `(p + 1) > data_end`

```c
struct ethhdr *eth = data_start;
if ((void *)(eth + 1) > data_end) return TC_ACT_OK;
...
__u32 ihl = (__u32)ip->ihl * 4;
if (ihl < sizeof(*ip) || (void *)ip + ihl > data_end) return TC_ACT_OK;
struct tcphdr *tcp = (struct tcphdr *)((__u8 *)ip + ihl);
if ((void *)(tcp + 1) > data_end) return TC_ACT_OK;
```

- `data_start` is `PTR_TO_PACKET` with range 0. The compare sets the alias group's range on the fall-through, so `eth->h_proto` (offset 12, size 2) is provable.
- `ip->ihl` is a 4-bit field, so `ihl*4` is in `[0, 60]` with the low two bits known zero. `ihl < sizeof(*ip)` removes the "ihl = 0" case the verifier can't rule out by itself; `ip + ihl > data_end` bounds the *variable* offset against the end. Both are needed: the second alone permits `tcp` to alias or precede the IP header.
- `tcp` is a new variable-offset pointer and gets its own `data_end` compare; the earlier range doesn't transfer.
- The `(void *)` casts normalize the comparison so clang emits the pointer-vs-`data_end` shape the verifier recognizes.
- `headers_len = (u8 *)tcp - (u8 *)data_start + doff` is a pointer difference, i.e. an *unbounded scalar*. That is fine because it is only stored to `cb` and re-bounded by the next program from `skb->len`; using it as an offset in this program would need a bound.
- This parser only sees the linear area. IPv6, IP options beyond what `ihl` covers, and headers in paged data are out of scope by construction.

## Pattern 2: bounding a length derived from unknowns

```c
__u32 base = skb->cb[CB_SCAN_START];        // unknown u32
__u32 len  = skb->len;                      // unknown u32
if (base >= len) return TC_ACT_OK;
__u32 last = len - base - 1;                // unknown, but non-wrapping given the check above
if (last >= CHUNK_LEN) last = CHUNK_LEN - 1;
asm volatile("" : "+r"(last));              // keep the next check from being optimized away
if (last >= CHUNK_LEN) return TC_ACT_OK;
__u32 n = last + 1;                         // verifier: n in [1, CHUNK_LEN]
```

- `base < len` relates two unknowns, which the verifier can't use to bound `len - base`. The clamp to a **constant** is what produces a bound.
- What the bytecode shows (clang 19, Dec 2026): the clamp's own branch is what bounds the register, in both the v1 and the v4 build. The `asm volatile` re-check is insurance for codegen where the clamp compares some other register than the one passed on, and it only helps if the re-check itself lands on the passed register. Under v1 it landed on a zero-extended copy (see the last point of this pattern); under v4 it lands on the passed register.
- Doing the arithmetic on `last = n - 1` rather than `n` gives the verifier an upper bound it can derive on every kernel in range (the source comment says older verifiers bound it from above only) and `n = last + 1` then has `umin = 1`, satisfying the non-zero `ARG_CONST_SIZE`.
- If this section is refactored, `verify.sh` on the **6.8** floor kernel is the only authority; newer kernels deduce more and will pass code 6.8 rejects.
- Clang can put the bound on a different register from the one it passes on. With 32-bit values and no ALU32 (`-mcpu` below v3), it zero-extends a copy for the compare (`<<32 >>32` makes a new value, not linked to the original) and passes the original, upper bits unknown, to the helper (`R4 min value is negative`). Under v1 this code verified only because the register allocator zero-extended in place before the clamp; the asm-pinned re-check landed on a copy and proved nothing. With `-mcpu=v4` the whole sequence is 32-bit ops on one register (`w8 += w1; if w8 < 0x118 ...; w9 = w8; w9 += 1; w4 = w9`), so there is no copy to lose the bound on. Doing the arithmetic in `__u64` is the alternative if the build ever drops below v3.

## Pattern 3: payload via `bpf_skb_load_bytes`, never pull

```c
struct chunk *ch = bpf_map_lookup_elem(&chunk_map, &z);
if (!ch) return TC_ACT_OK;
if (bpf_skb_load_bytes(skb, base, ch->b, n) != 0) { ...stat; return TC_ACT_OK; }
```

- Egress and GSO packets are usually non-linear: `data_end` covers only the head. `validate_and_scan` counts `skb->len > linear_len` as "fragmented" and reads the payload with the helper regardless.
- The earlier design called `bpf_skb_pull_data(skb, skb->len)`. On a cloned, non-linear TCP skb that reallocates and copies in the *sender's* context, a cost and side effect outside this program, and it invalidates packet pointers. The helper copies without touching the skb. This is the reason, not a verifier limit.
- Destination is a `PTR_TO_MAP_VALUE` of `value_size = CHUNK_LEN = 284`. The helper's size argument must be provably `≤ 284` and `≥ 1`: Pattern 2 supplies that. `CHUNK_LEN` is `PER_CALL_SCAN_DEPTH + 3 + FIXLAT_MAX_TAGVAL_LEN + 1`: a tag can start at position 255, so its `=` is at 258 and its value and closing SOH must still be inside the buffer.
- `chunk_map` is per-CPU and shared by all payload programs on that CPU. That is safe only because a TC program doesn't nest on a CPU (bottom halves are off). This is a **runtime** invariant the verifier knows nothing about; if the program were ever attached somewhere re-entrant, the buffer would be corrupted silently.
- Reads from `buf`: the scan loop's widest access is a u64 at `buf + i + 3` with `i ≤ 248` (loop condition `i < 256`, step 8), ending at byte 258, inside 284. The value loop uses `k = i + 1 + j` and checks `k >= n || k >= CHUNK_LEN` explicitly, so the bound on `k` is stated directly instead of being derived from `i` and `j`.
- The u64 loads at `buf + i + 1..3` are unaligned. The verifier checks alignment of map-value accesses only under strict alignment (`BPF_F_STRICT_ALIGNMENT`, or an arch without efficient unaligned access); x86 and arm64 have it, and the JIT emits a plain load. Write them as a plain `*(__u64 *)` cast: declaring the type `aligned(1)` makes clang split each load into 8 byte loads.
- The loads may read past `n` (the bytes actually copied) into bytes left by an earlier packet. That is memory-safe (still inside the map value) and handled logically: see Pattern 4.

## Pattern 4: bounded loops and the tail-call chain

```c
#pragma clang loop unroll(disable)
for (i = 0; i < PER_CALL_SCAN_DEPTH; i += 8) {
    if (i >= n) return TC_ACT_OK;
    __u64 z = (*(__u64 *)(buf + i) ^ BCAST(SOH)) | (*(__u64 *)(buf + i + 1) ^ BCAST('1'))
            | (*(__u64 *)(buf + i + 2) ^ BCAST('1')) | (*(__u64 *)(buf + i + 3) ^ BCAST('='));
    hit = (z - K01) & ~z & K80;
    if (hit) break;
}
```

- SWAR scan: byte j of `z` is zero only where `<SOH>11=` starts at `i + j`, and `hit` flags zero bytes. A borrow can also flag bytes above a real zero but never below, so the lowest flagged byte (found with three halving tests; BPF has no ctz) is always a real match. It measured 3× faster than the byte-at-a-time rolling window on scan-only packets and 1.5–1.75× on FIX batches (6.8, JIT, `BPF_PROG_TEST_RUN`).
- A match whose `=` lies at or past `n` is rejected. That also rejects false matches built from stale bytes past `n`: such a match contains at least one stale byte, and any real match in the same word would sit lower and be found first. Keep this check if the scan changes.
- `unroll(disable)` keeps the body once in the instruction stream so pruning works across iterations; unrolling a branchy body only multiplies what's walked. The loaded words are consumed and discarded, so they stay imprecise; `i` is the only exact value, bounded by 256. Keep it that way: using `z`, `hit` or a byte count as an index would make it precise and risk the budget.
- Chain: `validate_and_scan` stores `cb[CB_MAGIC] = 0xBEBE`, `cb[CB_SCAN_START] = headers_len`, zeroes the timestamp in `cb[CB_TS_LO]`/`cb[CB_TS_HI]`, sets `cb[CB_MSG_END] = headers_len` (a message is expected there) and tail-calls slot 1. The first chunk that finds a tag calls `bpf_ktime_get_ns()` and stores the result in `cb[CB_TS_*]`; later chunks reuse it, so all tags of a packet share one timestamp. Each chunk tests start positions `base .. base + 255` and advances `next = base + PER_CALL_SCAN_DEPTH`, or `base + k` (the SOH closing the value) after a tag, and tail-calls `idx + 1`. The u64 loads reach 3 bytes past the last start position, so no overlap between chunks is needed. Reach is `FIXLAT_PAYLOAD_STAGES` (16) × 256 bytes or one tag per stage; after a tag, the rest of its message is skipped (Pattern 4b). Fewer than 6 bytes left (`<SOH>11=X<SOH>`) ends the chain without a call. The last stage's call to slot N + 1 = `max_entries` fails and falls through, which is counted as `scan_truncated`. The kernel caps a chain at 33 tail calls, so at most 32 stages.
- `cb` read in a callee is a fresh unknown scalar; Pattern 2 re-bounds it. The magic marker is **not** a verifier requirement. It is a runtime guard against another program overwriting `cb`.
- `next <= base` ("parser stuck") guards forward progress at runtime. The verifier doesn't prove termination across tail calls; the 33-call limit does.
- The chain was born of the 5.10 floor and budget, and stays because it measured fastest: see the iterator experiment in [02-pruning-and-loops.md](02-pruning-and-loops.md).

## Pattern 4b: following BodyLength after the fan-out

After the scan and the value loop, `handle_payload_chunk` follows message boundaries: `fix_msg_len()` parses `8=FIX.x.y<SOH>9=<len><SOH>` at offset `o = msg_end - base` and advances `cb[CB_MSG_END]`, until the message that holds the tag (`stop` = its SOH + 1) or past the 256 positions scanned. After a tag, `next` jumps to that message's end. `msg_end < base` (0 after a failed parse) means the boundaries are unknown and the stage behaves as before.

- This code runs after the program's widest fan-out: 256 tag positions × up to 24 value-loop exits. Before the walk, the code after the fan-out was about 15 instructions and cost little per path; a 12-step walk with a 7-digit inner loop does not. Written as plain C it exceeded the 1M limit on 6.8.
- What kept states apart, read from the `-l 2` log (`grep '^mark_precise'`, and the states at the walk's first insn): `n`, because it is `bpf_skb_load_bytes`'s size argument (precise) and every value-loop exit `k < n` narrows it differently; and `stop` (an exact per-position constant) once compared with the offset before the access, since backtracking through a register-register jump marks both sides precise.
- The shape that verifies (430K processed instructions per stage on 6.8, against 338K without the walk): each step reads `msg_end` from `cb` twice, compares the first read with `stop`, and builds the offset from the second, which the verifier cannot link to the first and which a constant bounds (`o < 256`). Header validity is bounded by `len - msg_end` rather than `n`, so `n` is dead after the value loop. Ctx loads are fresh unknowns, so precision backtracking stops there; a stack spill would not do this, since backtracking follows spills. The `volatile` keeps clang from forwarding one load to the other or the earlier store to the load.
- Reading `msg_end` fresh each step also keeps the digit loop's exits (each with a different `q`, hence a different `ml` range) from multiplying across steps.

## Pattern 5: zero-init and `bpf_ringbuf_output`

```c
struct tag11_with_timestamp req = {};
...
bpf_ringbuf_output(ringbuf, &req, sizeof(req), BPF_RB_NO_WAKEUP);
```

- The helper reads `sizeof(req)` bytes from the stack: every byte must be initialized. `= {}` makes the whole struct known zero; the partial fill of `ord_id[]` then leaves the rest zero, which also avoids leaking stack bytes to userspace.
- `bpf_ringbuf_output` copies, so there is no reserve/submit reference to release. Switching to `reserve`/`submit` would introduce a maybe-null pointer and a ref that must be submitted or discarded on every path, including the early `return`s in the value loop.
- `BPF_RB_NO_WAKEUP` is a runtime performance choice (userspace busy-polls); it has no verifier effect.

## Pattern 6: null-checking every lookup

`st`, `cfg`, `ch` all come from lookups and are checked before use (`if (st) stat_inc(...)`). Even a per-CPU array lookup with constant key 0 returns maybe-null to the verifier. The `st` check repeats at each use rather than once because `st` is looked up before several early returns and used on later separate paths.

## Pattern 7: `__always_inline`

`handle_payload_chunk` and `validate_and_scan` are `__always_inline`, so the payload entry points (`FIXLAT_PAYLOAD_STAGES` per direction, generated by `PAYLOAD_STAGE(n)`) and two header entry points are separate programs sharing source. Each program is verified independently with its own budget, and `idx`, `ringbuf` and `jump_table` are compile-time constants in each, so the verifier sees constants rather than unknowns. A static subprogram is verified once per call-site state; a global (non-static) one once against its argument types, so it gets none of the caller's refinements. Either way it costs a real call at run time.

## Extending: questions to ask, not a checklist

- New read from the packet: what proves `range ≥ off + size` on every path to it, and is it the linear area?
- New value from `cb`, a map, or a packet byte used as offset/index/size: what constant-bounded compare or mask does the verifier see between source and use? Will clang keep it?
- New loop or branch inside a loop: does any value in it become exact (index, size, offset)? What is the processed-insn count before and after?
- New helper: does the floor kernel have it, what does its prototype require of each argument, does it invalidate packet pointers, does it return a reference?
- New state across tail calls: it is unknown to the callee; re-bound it there, and decide separately what the runtime does if it is wrong.
- After any change: `scripts/verify.sh` on the floor kernel, then newer ones.
