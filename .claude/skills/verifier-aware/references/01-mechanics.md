# 01 — Mechanics worth getting exactly right

Not a tour of the verifier. These are the rules that decide whether code loads, stated precisely because the intuitive version is wrong. Source of truth: `kernel/bpf/verifier.c`, `include/linux/bpf_verifier.h`, `Documentation/bpf/verifier.rst`.

## Tnums and ranges

A tnum is `(value, mask)`: mask bit 1 = unknown, value bit 1 = known-1, both 0 = known-0.

- Arithmetic with a **constant** mostly preserves precision; with an **unknown** it mostly destroys it. `x * 4` keeps the low 2 bits known-zero; `x * y` does not. Shifts by a constant shift the tnum; by a register they collapse it.
- `&` with a constant mask bounds a value *and* clears bits: `x &= 0xff` gives `umax = 0xff` without a branch. This is the second fix the "unbounded memory access" message offers.
- tnum and ranges are projected into each other after every op (`reg_bounds_sync`), so a bound in one form tightens the other. That is why `umax = 100` implies bits ≥7 are zero.
- Alignment is proved from tnum low bits. Destroy the tnum and you lose the alignment proof, not just the bound.

## Four ranges, two halves

Each scalar has u64, s64, u32 and s32 ranges. 32-bit ALU ops (`w0 = w1 + w2`) update the 32-bit ranges and zero-extend; the verifier reconciles with the 64-bit ones, not always tightly.

Unsigned and signed views are cross-derived **only while the range lies entirely in `[0, S64_MAX]` or entirely in `[S64_MIN, -1]`** (the u64 line and the s64 line coincide within each half). A range straddling the boundary refines only the side the comparison named.

Practical rules:
- An unsigned compare (`JGT`, `JLT`, …) refines u-ranges; a signed compare (`JSGT`, …) refines s-ranges. Don't assume one bounds the other. Declare indexes and lengths `__u32`/unsigned so the check you write is the one the verifier uses.
- A pointer offset needs a bound in the representation the pointer arithmetic checks (both min and max); "only signed math allowed" or "unbounded min value" in a rejection means you bounded the wrong side.
- A compare against another *unknown* register teaches the verifier almost nothing (`base < len` with both unknown leaves `base` unbounded above). Compare against a constant, or clamp.

## Branch refinement

After `if (a op b)`, each successor state gets `a` and `b` refined by the comparison or its negation; sharper when one side is constant. `==` refines strongly on the taken side and barely on the other. Comparing a maybe-null pointer with 0: the null side becomes a scalar 0 (dereferencing it reports `'scalar'`/`'inv'`/`'imm'`), the other side drops the null flag for **every alias with the same `id`**.

Refinement flows only along the path where the branch executed. A check that dominates the use on every path is a proof; a check on a sibling path is not.

## Packet pointers

`skb->data` loads as `PTR_TO_PACKET`, `skb->data_end` as `PTR_TO_PACKET_END` (compare-only). A comparison `p + N > data_end` (either operand order) sets the `range` of `p`'s alias group on the surviving side. Accesses must satisfy `off + size <= range`.

- Adding a variable offset yields a pointer with a fresh `id` and a **variable** component; it needs both its own bound and its own `data_end` check.
- Reads through a packet pointer are the *linear* part of the skb only. In TC, on a non-linear skb (common on egress, GSO, paged data), `data_end - data` is just the head. Anything beyond must come from `bpf_skb_load_bytes()` or after a pull.
- Helpers that can reallocate or shift the packet (`bpf_skb_pull_data`, `bpf_skb_change_*`, `bpf_skb_adjust_room`, `bpf_skb_store_bytes`) invalidate every packet pointer; reload `data`/`data_end` afterwards. Pulling also mutates the skb, which has side effects outside your program; see Pattern 3 in [04-project-patterns.md](04-project-patterns.md).

## Stack, initialization, spills

- Stack is `[-512, 0)` from R10, tracked per byte: never-written (reading it is rejected), spilled register (full state restored on reload), misc data, known zero.
- A helper reading memory through a pointer+size requires **every byte in range initialized**. `struct s x = {};` marks it zero; writing each field works but leaves padding uninitialized (an `invalid indirect read from stack` on structs with holes).
- Writing a smaller scalar over part of a spilled pointer destroys the spill.
- Helpers that *write* memory (`ARG_PTR_TO_UNINIT_MEM`) mark it initialized after the call. If a prototype lacks the write annotation, the verifier may fold reads of the slot to a constant: a kernel/prototype bug, but it shows up as "my value is always 0".
- Large buffers: use a per-CPU array map value. Safe from nesting only while the program cannot run re-entrantly on the same CPU (see project patterns for the TC argument).

## Map values and `PTR_TO_MEM`

A map-value pointer's size is `value_size`. Indexed access `buf[i]` needs `i`'s bounds to prove `off + i + size <= value_size`: both `umax` and a non-negative `smin` (use unsigned). Lookup returns maybe-null always, even for array maps with a constant in-range key; the verifier does not special-case it, so always null-check.

## Helper contracts

Each helper prototype fixes the types of R1–R5 and of R0. What bites:

- **`ARG_PTR_TO_MEM` + `ARG_CONST_SIZE`**: the size is the *next* argument; the verifier needs the size's bounds (`umin ≥ 1` for plain `ARG_CONST_SIZE`, `umax` within the pointee) and the pointee large enough for `umax`. A size derived from unknown arithmetic needs a clamp the verifier can see.
- **`ARG_CONST_SIZE_OR_ZERO`** accepts 0; plain `ARG_CONST_SIZE` does not (`invalid zero-sized read`).
- **Return values**: `RET_INTEGER` is an unknown scalar, so test it (`!= 0`) rather than assuming a range; maybe-null pointer returns need the null check before use.
- **Return/argument annotations differ across kernels.** A helper that exists on a newer kernel may not on the 6.8 floor, and a prototype may accept more on newer kernels. Check with `bpftool feature probe` and with `verify.sh` on the floor kernel.

## References (refcounted objects)

Acquire helpers (`bpf_sk_lookup_*`, `bpf_ringbuf_reserve`, dynptr/iterator constructors, `KF_ACQUIRE` kfuncs) allocate a `ref_obj_id` tracked independently of the registers holding it; overwriting the register does not release it. Every path to exit must release (submit/discard/release/destroy), with the exact pointer returned (zero offset). The null branch has no live reference. `bpf_ringbuf_output` (copying) needs no release, unlike `reserve`.

## kfuncs

Typed from BTF with flags (`KF_ACQUIRE`, `KF_RELEASE`, `KF_TRUSTED_ARGS`, `KF_SLEEPABLE`, `KF_RCU`, …). Availability varies per kernel and program type; this project currently uses none.

## Dead code and folding

The verifier rewrites what it proves: dead branches removed, constants folded. `--xlated` shows the result. If code you expected to run is missing, the verifier proved it unreachable from its (possibly wrong) state, or the compiler removed it before the verifier saw it.
