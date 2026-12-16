#!/usr/bin/env bash
# verify.sh — Compile bpf/fixlat.bpf.o and dry-load it through the real
# eBPF verifier on the running kernel. Captures the verifier log; on
# rejection, highlights the failure context and points to the error decoder.
#
# This is the "ground truth" mode of the verifier-aware skill. The skill's
# textual model can be wrong; the kernel verifier is not — for the current
# kernel and program type, what it accepts is the definition of correct.
#
# Usage:
#   verify.sh                — quick check (build if needed, load, report)
#   verify.sh --force        — rebuild even if .bpf.o is current
#   verify.sh --xlated       — on success, dump post-verifier (xlated)
#                              bytecode (shows what survived constant-folding / DCE)
#   verify.sh --verbose      — pass -d to bpftool for full register-state log
#   verify.sh --keep         — leave pinned programs in /sys/fs/bpf for
#                              inspection (default cleans up)
#   verify.sh --help         — show this help
#
# Exit code: 0 on accept, 1 on rejection, 2 on argument/environment error.

set -uo pipefail

# Resolve project root from the script's location.
# Script lives at: <root>/.claude/skills/verifier-aware/scripts/verify.sh
# So root is 4 levels up.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/../../../.." && pwd)"

BPFOBJ="bpf/fixlat.bpf.o"
BPFSRC="bpf/fixlat.bpf.c"
PINPATH="/sys/fs/bpf/fixlat_verify_$$"
DECODER_REL=".claude/skills/verifier-aware/references/03-error-decoder.md"

# Parse flags first (so --help works without bpftool).
FORCE=0
XLATED=0
VERBOSE=0
KEEP=0
for arg in "$@"; do
    case "$arg" in
        --force)   FORCE=1 ;;
        --xlated)  XLATED=1 ;;
        --verbose) VERBOSE=1 ;;
        --keep)    KEEP=1 ;;
        --help|-h) sed -n '2,20p' "$0"; exit 0 ;;
        *) echo "error: unknown flag '$arg' (try --help)" >&2; exit 2 ;;
    esac
done

# Find bpftool the same way the Makefile does, then fall back to PATH.
if [[ -z "${BPFTOOL:-}" ]]; then
    BPFTOOL="$(find /usr/lib/linux-tools/*/bpftool 2>/dev/null | head -1 || true)"
    if [[ -z "$BPFTOOL" ]]; then
        BPFTOOL="$(command -v bpftool || true)"
    fi
fi
if [[ -z "$BPFTOOL" ]]; then
    echo "error: bpftool not found." >&2
    echo "       Verification needs to run on a host with the kernel BPF subsystem and bpftool." >&2
    echo "       Install: 'sudo apt install linux-tools-generic' (Ubuntu/Debian)" >&2
    echo "            or: 'sudo dnf install bpftool' (RHEL/Amazon Linux)" >&2
    echo "       If you're on WSL2 or a non-Linux dev box, run this on one of the tested hosts" >&2
    echo "       (Ubuntu 24.04, Amazon Linux 2023 with 6.12; kernel 6.8+)." >&2
    exit 2
fi

cd "$ROOT"

# Build if forced or stale.
if [[ $FORCE -eq 1 ]] || [[ ! -f "$BPFOBJ" ]] || [[ "$BPFSRC" -nt "$BPFOBJ" ]]; then
    echo ">> building $BPFOBJ"
    if ! make "$BPFOBJ"; then
        echo "error: make $BPFOBJ failed" >&2
        exit 2
    fi
fi

echo ">> loading $BPFOBJ via bpftool (running verifier on current kernel: $(uname -r))"

LOG="$(mktemp)"
cleanup() {
    if [[ $KEEP -eq 0 ]]; then
        sudo rm -rf "$PINPATH" 2>/dev/null || true
    fi
    rm -f "$LOG"
}
trap cleanup EXIT

# Compose bpftool flags. -d enables verbose verifier output regardless of accept/reject.
BPFTOOL_FLAGS=()
if [[ $VERBOSE -eq 1 ]]; then
    BPFTOOL_FLAGS+=("-d")
fi

sudo "$BPFTOOL" "${BPFTOOL_FLAGS[@]}" prog loadall "$BPFOBJ" "$PINPATH" type tc 2>"$LOG"
RC=$?

if [[ $RC -eq 0 ]]; then
    echo ""
    echo "✓ verifier accepted all programs in $BPFOBJ"

    if [[ $VERBOSE -eq 1 ]] && [[ -s "$LOG" ]]; then
        echo ""
        echo "==== verifier log ===="
        cat "$LOG"
    fi

    if [[ $XLATED -eq 1 ]]; then
        echo ""
        echo "==== xlated bytecode (post-verifier rewrite: constant-fold / DCE) ===="
        for f in "$PINPATH"/*; do
            [[ -e "$f" ]] || continue
            echo ""
            echo "---- $(basename "$f") ----"
            sudo "$BPFTOOL" prog dump xlated pinned "$f" 2>&1 || true
        done
    fi

    if [[ $KEEP -eq 1 ]]; then
        echo ""
        echo ">> programs left pinned at $PINPATH (inspect with: sudo bpftool prog show pinned $PINPATH/<name>)"
        # Suppress cleanup for pinned files
        trap 'rm -f "$LOG"' EXIT
    fi
    exit 0
fi

# Rejection path.
echo ""
echo "✗ verifier rejected (bpftool exit=$RC)"
echo ""
echo "==== verifier log (last 200 lines, full log in $LOG until script exits) ===="
tail -200 "$LOG"

echo ""
echo "==== diagnostic — recognized error patterns ===="
# Match common verifier error signatures. The register-state lines (R0=... R1=...)
# immediately preceding an error line are the verifier's view at failure.
grep -E -i -n \
    -e '(invalid mem access|math between|invalid access|invalid stack|misaligned)' \
    -e '(back-edge|program too large|too complex|unreachable)' \
    -e '(R[0-9]+ (!read_ok|!write_ok|invalid|leaks addr|min value|max value|unbounded|pointer))' \
    -e '(reference id|Unreleased reference|frame[0-9]+|verifier bug|fd [0-9]+ is not pointing)' \
    -e '(cannot |processed [0-9]+ insn|BPF program is too large)' \
    "$LOG" | tail -25 || echo "(no recognized error pattern matched; full log above)"

echo ""
echo "==== next steps ===="
echo "1. Read the log above. The line(s) immediately BEFORE the error show the verifier's"
echo "   register state at the failure point — that's its reasoning, in its own notation."
echo "2. Decode the message: $ROOT/$DECODER_REL"
echo "3. For full instruction-by-instruction log: rerun with --verbose"
echo "4. To inspect interactively: rerun with --keep; programs will be pinned at $PINPATH"
echo ""

exit 1
