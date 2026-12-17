---
name: verifier-aware
description: Reason about, write, review, and debug eBPF C code from the verifier's perspective rather than the C compiler's. Use whenever working on .bpf.c files (especially bpf/fixlat.bpf.c), when getting "invalid mem access", "math between pkt pointer", "back-edge", "BPF program is too large", or any verifier rejection, when extending packet-parsing or tail-call logic, when reviewing eBPF changes for verifier-safety, or when a BPF program loads on one kernel but not another. Includes a verify.sh oracle that runs the real verifier and decodes its log.
---

# Verifier-aware BPF programming

The verifier is a sound abstract interpreter, not a linter. It symbolically executes every reachable path, tracking a *type* and a *value abstraction* per register and stack slot, and rejects any operation it cannot **prove** safe from that state. "Obviously can't happen at runtime" does not exist for it; only what the tracked state implies. So write for the state, not the C: for each value, know what the verifier knows about it at each use, and where that knowledge came from.

This skill assumes you already know the verifier's general design. It records only what is easy to get wrong, what is specific to this project, and the oracle (`scripts/verify.sh`). When this text and the kernel disagree, the kernel wins.

Applies to `bpf/fixlat.bpf.c` and any `.bpf.c`. Not relevant to `user/fixlat.c`, tests or scripts.

## What the state is, in one place

Per register/slot: `type` (scalar, `PTR_TO_*`, maybe-null), `var_off` tnum (known/unknown bits), four independent ranges (u64, s64, u32, s32), `id` (alias group), `ref_obj_id`, `precise`.

Consequences worth keeping in mind while writing:

- **Knowledge comes only from three sources**: constants, branches, and typed sources (map value size, helper return type, ctx field). Everything else is "unknown scalar". A value read from `skb->cb[]`, a map, or a packet byte is fully unknown until a branch or mask bounds it.
- **Branches are how you tell the verifier things.** A guard is not boilerplate; it is the proof. A *bound* needs a comparison against a **constant** (or a value with a known range) on the path that reaches the use.
- **Alias groups share refinement.** Copies of a pointer share an `id`, so checking one (NULL check, `p + N > data_end`) refines all of them. Anything that rebuilds a value (re-deriving it through unknown arithmetic, a reload after a helper call) gets no `id` and must be re-checked.
- **Only `+`/`-` keep a pointer a pointer.** mul/xor/shift/and turn it into a scalar. Pointer minus pointer is a scalar with no useful bound.
- **Calls clobber.** A helper call resets R1–R5 and sets R0 from the prototype; R6–R9 survive. Helpers that can change packet layout invalidate all packet pointers.
- **32- and 64-bit ranges are tracked separately, and u/s are only cross-derived when the range stays within one sign half.** A signed comparison does not bound the unsigned view. See [01-mechanics.md](references/01-mechanics.md).
- **The compiler can destroy a proof you wrote.** Clang may merge, reorder or delete a check the verifier needed. `fixlat.bpf.c` uses an empty `asm volatile("" : "+r"(x))` to pin one; confirm with `--xlated` when a check "disappears".
- **Precision drives cost.** Values the verifier must track exactly (array indexes, pointer offsets, helper sizes) defeat state pruning. A change that makes a loop counter or accumulator precise can blow the 1M-instruction budget with no other change. See [02-pruning-and-loops.md](references/02-pruning-and-loops.md).

## Project constraints (current)

- Program type TC (`SEC("tc")`), libbpf + CO-RE, `clang -Oz -target bpf -mcpu=v4 -fno-unroll-loops` (v4 needs clang 18+; it makes clang use 32-bit ALU ops and compares, so the code has no `<<32 >>32` zero-extension pairs).
- Kernel floor **6.8** since version 1.0 (Amazon Linux 2 and other 5.x kernels dropped). Verified on 6.8, 6.12, 6.14 and 7.3.9. Open-coded iterators were evaluated and rejected: they verify cheaply but scan 1.5–1.8× slower than the tail-call chain. See [02-pruning-and-loops.md](references/02-pruning-and-loops.md#kernel-floor-and-the-iterator-experiment).
- Scan structure: per direction, one header-validation entry plus 16 payload programs chained by `bpf_tail_call`, state carried in `skb->cb[]`. After a tag 11, a stage follows BodyLength (tag 9) to skip the rest of the message. The payload is read with `bpf_skb_load_bytes()` into a per-CPU map buffer; the packet is never pulled or modified.
- Idioms and the reason behind each: [04-project-patterns.md](references/04-project-patterns.md).

## How to work

### Author
Before writing a line that touches memory, a helper, or a loop, answer: what does the verifier know about each operand here, and what proves the access safe? If the answer is "the C logic guarantees it", that is not an answer; add the branch or mask that makes the guarantee visible. Reuse the shapes in `04-project-patterns.md` rather than inventing new ones, because they are already known to verify on the floor kernel. Then run `scripts/verify.sh`.

### Review
Walk the change in the verifier's voice, tracking type and bounds of each operand, not scanning for forbidden constructs:

> `base = skb->cb[1]`: unknown u32. `if (base >= len) return`: fall-through has `base < len`, but `len` is itself unknown, so `base` is still unbounded above. `last = len - base - 1`: bounded only by the clamp that follows. …

The first operand where you cannot state its bounds is where the verifier will reject. Also ask, for each new loop or branch: does this make something precise that was not before?

### Verify (ground truth)
```bash
scripts/verify.sh              # build if stale, load all programs through the real verifier
scripts/verify.sh --verbose    # full per-instruction register-state log
scripts/verify.sh --xlated     # on accept, dump post-verifier bytecode (constant-folded, dead code removed)
scripts/verify.sh --force      # rebuild even if the object is current
```
Needs `sudo` and a kernel with BPF; it checks only the running kernel, so a pass on a newer kernel says nothing about the 6.8 floor. On rejection, read the register-state lines just above the error: that is the verifier's own account. Decode the message in [03-error-decoder.md](references/03-error-decoder.md).

Always run it before calling a `.bpf.c` change done.

## References

- [01-mechanics.md](references/01-mechanics.md): bounds/tnum details, half-space rule, memory and stack rules, helper contracts, refcounts. Read for a specific instruction sequence or a type/bounds rejection.
- [02-pruning-and-loops.md](references/02-pruning-and-loops.md): pruning, precision, loop strategies, complexity, kernel-floor options. Read for "too large" or when adding iteration.
- [03-error-decoder.md](references/03-error-decoder.md): rejection message → cause → fix.
- [04-project-patterns.md](references/04-project-patterns.md): `fixlat.bpf.c` idioms and what each defends against.
