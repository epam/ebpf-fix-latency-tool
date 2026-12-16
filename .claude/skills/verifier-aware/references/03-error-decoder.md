# 03 — Error decoder

Message → what the verifier believed → fix. Wording varies by kernel; match on the stable part. Each entry is a *symptom of a state*; the fix is to establish the missing fact, not to silence the message.

## Reading the log

Every processed instruction is `N: (opcode) disasm`, followed (at prune points and failures) by the register state: `R3=scalar(umax=255,var_off=(0x0; 0xff))`, `R2=pkt(id=2,off=14,r=14)`, `R0=map_value(off=0,ks=4,vs=284)`. `r=` is the proven packet range; `vs` is the map value size; `id` is the alias group. The error line follows the instruction that failed; **the state line above it is the evidence.** `from X to Y:` marks the verifier switching to a pending branch.

Procedure: find the register named in the error → find its last state line → walk forward asking "what does the verifier know here?" → the first step where you disagree with the log is the gap in your model (usually a bound you thought you had).

## Memory access

- **`Rn invalid mem access 'scalar'`** (older kernels: `'inv'`; `'imm'` for a known constant): Rn is a number, not a pointer, at a load/store. Either the pointer type was destroyed upstream (mul/xor/shift, pointer-minus-pointer, a round trip through a non-spill) or you are on the NULL branch of a check (`imm0`).
- **`Rn invalid mem access 'map_value_or_null'`**: missing null check after `bpf_map_lookup_elem`. Always check, even array/per-CPU lookups with constant keys.
- **`invalid access to packet, off=X size=Y, R1(id=K,off=Z,r=W)`**: proven range `W` doesn't cover the access. Add or move the `data_end` comparison so it dominates the access *on every path*; check you compare the same alias group you read through.
- **`Rn min value is outside of the allowed memory range` / `max value …`**: pointer + variable offset can fall outside the object. For map values, bound `umax` so `off + umax + size <= value_size` and make sure `smin` is non-negative (use unsigned types).
- **`Rn unbounded memory access, use 'var &= const' or 'if (var < const)'`**: the message names the two fixes: mask, or compare against a **constant**.
- **`invalid access to packet_end`**: dereferenced `data_end`; it is compare-only.

## Pointer arithmetic

- **`math between pkt pointer and register with unbounded min value is not allowed`** / **`… unbounded register prohibited`**: the scalar added to a packet pointer lacks a bound on min and/or max. Bound it with an unsigned compare against a constant, or mask. A bound established against another unknown register does not count.
- **`pointer arithmetic on …_or_null prohibited, null-check it first`**.
- **`bitwise operator … on pointer prohibited`**, **`… uses pointer arithmetic in a non-additive way`** (wording varies): only add/sub keep a pointer a pointer.
- **`R0 leaks addr as return value`** / **`… leaks addr into map|ctx|stack`**: a pointer is being returned or stored where scalars are required (unprivileged restrictions or program-type rules).

## Stack

- **`invalid read from stack off X size Y`** / **`invalid indirect read from stack`**: bytes never written, typically a struct passed by pointer to a helper. `= {}` zeroes it; for structs with padding, zero-init the whole object, not only the fields.
- **`invalid stack off=X size=Y`**: outside `[-512, 0)`.
- **`combined stack size of N calls is too large`** / **`stack frame … exceeds`**: move buffers to a per-CPU map value.

## Helpers and arguments

- **`Rn type=X expected=Y`**: argument type mismatch; the expected type is in the helper's prototype (`net/core/filter.c`, `kernel/bpf/helpers.c`).
- **`invalid zero-sized read`** / **`R4 min value is negative, either use unsigned or 'var &= const'`** / **`R4 unbounded memory access…`** on a `ARG_CONST_SIZE`: the size argument's `umin`/`umax` aren't both provable. A size computed from unknown values (`len - base`) needs a clamp *and* non-zero lower bound visible to the verifier; see Pattern 2 in [04-project-patterns.md](04-project-patterns.md).
- **`Rn pointer type X must point to …`**, **`… must be a rdonly map`**: pointer kind not accepted by that argument.
- **`unknown func bpf_foo#N`** / **`program of this type cannot use helper bpf_foo#N`**: helper not available on this kernel or program type. This is the usual "loads on the newest kernel, not on the floor".
- **`cannot pass map_type N into func bpf_foo`**: wrong map type for the helper (e.g., `bpf_ringbuf_output` needs a ringbuf).

## References

- **`Unreleased reference id=N alloc_insn=M`**: a path reaches exit with an acquired ref alive. Release on every path including early returns. Not applicable to copying `bpf_ringbuf_output`.
- **`Rn must be referenced when passed to release function`** / **`… must have zero offset when passed to release func`**: release with the exact acquired pointer, no arithmetic.

## Complexity and loops

- **`BPF program is too large. Processed N insn`** / **`… complexity limit`**: >1M paths walked. Usually newly-precise state or a branchy loop body, not a long program. See [02-pruning-and-loops.md](02-pruning-and-loops.md).
- **`The sequence of N jumps is too complex`**: pending-branch stack exhausted; pathological branching.
- **`back-edge from insn A to B`**, **`infinite loop detected at insn N`**: a loop the verifier could not accept: no provable exit, or a loop form clang didn't emit as a bounded counter. Make the bound a constant compare on the counter, and keep `unroll(disable)` consistent with how the loop compiled.
- Programs that verify but run slowly are not a verifier question; measure.

## Alignment

- **`misaligned access off X size Y`** (and `misaligned packet access`): alignment is proved from the tnum of the address; widening or an unknown offset loses it. Use byte loads (or a packed struct) for data that may be unaligned, or restore the proof with a mask. Strictness differs by architecture and kernel config, so a pass on x86 is not proof for other targets.

## Registers

- **`Rn !read_ok`**: read of an uninitialized register, most often R1–R5 after a call (clobbered) or a path where a variable was never assigned.
- **`R10 cannot be written`** / **`frame pointer is read only`**.
- **`At program exit the register R0 has … should have been in …`**: the return value isn't a provably valid scalar for this program type.

## Structure

- **`unreachable insn N`**, **`last insn is not an exit or jmp`**, **`jump out of range`**: usually miscompilation or inline asm; inspect with `llvm-objdump -d`.
- **`invalid program type` / libbpf `section name … doesn't match`**: `SEC()` string unrecognized.
