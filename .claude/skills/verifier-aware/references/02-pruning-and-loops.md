# 02 — Pruning, precision, loops, complexity

Read when you see `BPF program is too large`, when adding iteration, or when a small change makes verification slow.

## Why programs with loops verify at all

The verifier does DFS over paths. Without compression, `n` branches give `2^n` paths and a loop never ends. Compression is **state pruning**: at prune points (jump targets, around conditional jumps, after calls, callback/iterator boundaries) it compares the current state with states already verified safe at that instruction; if the current one is a subset, the path stops.

Two things shrink what must match:

1. **Liveness**: registers and slots not read later are ignored. A value you start using far downstream becomes live across many prune points and multiplies distinct states.
2. **Precision**: a scalar the verifier never needed *exactly* is treated as "any scalar" when comparing, so states differing only in it are equal. A scalar becomes **precise** when it is used where exactness matters (pointer offset, array index, helper size, a branch whose outcome it decides); precision is then propagated *backward* to everything that fed it, including earlier iterations.

A bounded loop verifies cheaply when its iteration-to-iteration state converges: imprecise scalars collapse, and only a few iterations are walked. It explodes when each iteration carries distinct *precise* state.

## The blowup, concretely

```c
for (i = 0; i < N; i++)
    if (match(i)) count++;          // count only compared > 0: imprecise, cheap
```
becomes expensive when you add `arr[count] = i;`: `count` is now an index, so it and every `count++` feeding it are precise, states at the loop header never match, and the verifier walks each distinct `count` history.

Fixes in order of preference: keep the precise quantity out of the loop (index by the loop counter, aggregate after); bound with a mask (`& MASK`) instead of a branch where that suffices; hoist invariant branches out of the loop; split into tail-called programs (each has its own 1M budget). Replacing `if (x > C)` with `x &= C'` helps when the branch was splitting states.

The same holds for straight-line code placed after a fan-out: every path that reaches it with a distinct precise value walks it again. A precise value can come from far away, such as a helper's size argument narrowed by later compares. Keep code after a fan-out off such values, or make it re-read them from ctx, which the verifier cannot link to the earlier copy (Pattern 4b in [04-project-patterns.md](04-project-patterns.md)).

Diagnosing: `scripts/verify.sh --verbose`; the log reports processed insns and the program (SEC) that blew up. Then ask what changed in precision, liveness or branch count inside the loop.

## Limits

| Limit | Value |
|-------|-------|
| Instructions processed per program | 1,000,000 (counts paths walked, not program text) |
| Pending-branch stack | 8,192 jumps (`The sequence of N jumps is too complex`) |
| Stack per frame | 512 B |
| Tail-call depth | 33 per packet at runtime |
| `skb->cb[]` | 20 B (5 × u32) |

Tail calls do not carry verifier state: each program re-verifies from scratch with an unknown `cb`.

## Loop constructs

| Construct | Needs kernel | Notes |
|-----------|--------------|-------|
| Full unroll (`#pragma clang loop unroll(full)`) | any | Small fixed counts only; size grows linearly. |
| Bounded `for`, `unroll(disable)` | 5.3 | Verified iteration by iteration with pruning; the default here. |
| Tail-call chain | any | Splits budget; state only through `cb`/maps. |
| `bpf_loop()` | 5.17 | Callback. Originally checked once; since ~6.9 the verifier treats it as 0..N calls and runs to a fixed point, so the body must still converge. Locals don't persist between iterations; state goes through the ctx pointer. |
| `bpf_for_each_map_elem()` | 5.13 | Map iteration. |
| Open-coded iterators: `bpf_iter_num_*`, `bpf_for()`, `bpf_repeat()` | 6.4 | Body is verified in-line; convergence still depends on precision. Every `_new` must have a matching `_destroy` on every path (the macros do it). |

`#pragma clang loop unroll(disable)` matters because clang otherwise unrolls aggressively at `-Oz`/`-O2` and the project's `-fno-unroll-loops` is a build default, not a guarantee for every loop.

## Kernel floor and the iterator experiment

Floor: 6.8 (since 1.0). `bpf_loop`, open-coded iterators and global functions are all available, but the scan stays a tail-call chain of bounded loops, because that is the fastest shape measured.

The experiment, in December 2026: a single program per direction with `bpf_for` was measured against the chain on 6.8, 6.12, 6.14 and 7.3.9, using `veristat` for verifier cost and `BPF_PROG_TEST_RUN` for run time. What it showed, and why:

- **Verifier cost stops depending on scan length.** Iterator states converge because the index is re-derived each pass from the iterator plus a range check, not carried from the previous pass as an exact value. 1 KB, 4 KB and 16 KB windows verified at identical cost. `bpf_repeat` gives no index, so any cursor is carried state and the advantage is lost.
- **Before roughly 6.17, every data-dependent branch inside an iterator body doubles the work.** States in the body are incomplete until the loop converges, and the verifier only prunes against incomplete states at the `bpf_iter_num_next` call. Two paths that rejoin in the body (e.g. after `if (match) emit()`) can't be merged, so a block of B bytes with a branch per byte costs about 2^B: 1.1K, 1.5K and 3K insns for B = 1, 2 and 4, over 1M for B = 8. 7.3.9 grew linearly (the change is believed to be the 2025 loop-handling rework; between 6.15 and 7.2 is untested). The fix that worked everywhere: no data-dependent branch in the body (record matches in a bitmask with arithmetic, then branch once per block).
- **A global (non-static, `__noinline`) function is a verification boundary.** It is verified once against its argument types ("Func#N is global and assumed valid" at call sites), not once per caller state. Moving the tag-value loop into one stopped it being re-verified at every byte position. It must re-bound every scalar argument itself, and pointer arguments arrive maybe-null.
- **Run time decided it.** The fastest iterator variant was 1.5–1.8× slower per packet than the chain built with the same `-mcpu`. The cost was per-byte arithmetic plus the iterator call, not the 7 tail calls; block size barely changed it.

Still true on any floor: precision governs cost; the `base`/`len`/`n` bounding for `bpf_skb_load_bytes` is the same proof; every map lookup needs a null check; reading beyond the linear area needs `load_bytes`.
