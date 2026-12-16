# Makefile (minimal libbpf CO-RE build)

VERSION   := $(shell cat VERSION)
BPF_CLANG ?= clang
# Ubuntu's /usr/sbin/bpftool is a wrapper that needs linux-tools for the running kernel, so prefer those
BPFTOOL   ?= $(or $(shell find /usr/lib/linux-tools/*/bpftool 2>/dev/null | head -1),$(shell command -v bpftool 2>/dev/null))
CC        ?= cc
CFLAGS    ?= -O2 -g -Wall -Wextra
LDFLAGS   ?=
PKG       := $(shell pkg-config --cflags --libs libbpf 2>/dev/null)
VMLINUX   := bpf/vmlinux.h
BPFOBJ    := bpf/fixlat.bpf.o
SKEL      := bpf/fixlat.skel.h
USEROBJ   := user/ebpf-fix-latency-tool
TESTOBJ   := test/test_parser_logic
HDRTESTOBJ := test/test_hdr_histogram
PENDINGMAPTESTOBJ := test/test_pending_map
ASCIITESTOBJ := test/test_ascii_histogram

all: $(USEROBJ)

# Generate vmlinux.h if it doesn't exist
# Note: vmlinux.h is committed to repo for CI (GitHub Actions lacks BTF support)
$(VMLINUX):
	@echo "Generating vmlinux.h from /sys/kernel/btf/vmlinux..."
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $@

# Explicit target to regenerate vmlinux.h from local kernel
vmlinux-regenerate:
	@echo "Regenerating vmlinux.h from local kernel BTF..."
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $(VMLINUX)
	@echo "✓ vmlinux.h regenerated ($(shell wc -l < $(VMLINUX)) lines)"

# -mcpu=v4 (clang 18+, kernel 6.6+): 32-bit ALU/jumps drop the zero-extensions from the scan loop, plus byte swap
$(BPFOBJ): bpf/fixlat.bpf.c $(VMLINUX)
	$(BPF_CLANG) -g -Oz -target bpf -mcpu=v4 -D__TARGET_ARCH_x86 -D__BPF__  \
       -fno-unroll-loops  \
	  -I. -Ibpf -Iinclude -c $< -o $@

$(SKEL): $(BPFOBJ)
	@test -n "$(BPFTOOL)" || { echo "bpftool not found: install it or pass BPFTOOL=/path/to/bpftool"; exit 1; }
	$(BPFTOOL) gen skeleton $< > $@ || { rm -f $@; exit 1; }

$(USEROBJ): user/fixlat.c $(SKEL)
	$(CC) $(CFLAGS) -DVERSION="\"$(VERSION)\"" -Ibpf -Iinclude user/fixlat.c -o $@ $(PKG)

# Static build for distribution (bundles libbpf)
static: user/fixlat.c $(SKEL)
	$(CC) $(CFLAGS) -DVERSION="\"$(VERSION)\"" -Ibpf -Iinclude user/fixlat.c -o $(USEROBJ)-static \
		-static -lbpf -lelf -lz -lzstd

$(TESTOBJ): test/test_parser_logic.c include/fixlat.h
	$(CC) $(CFLAGS) -Iinclude test/test_parser_logic.c -o $@

$(HDRTESTOBJ): test/test_hdr_histogram.c
	$(CC) $(CFLAGS) test/test_hdr_histogram.c -o $@

$(PENDINGMAPTESTOBJ): test/test_pending_map.c include/fixlat.h
	$(CC) $(CFLAGS) -Iinclude test/test_pending_map.c -o $@

$(ASCIITESTOBJ): test/test_ascii_histogram.c
	$(CC) $(CFLAGS) test/test_ascii_histogram.c -o $@

test: $(TESTOBJ) $(HDRTESTOBJ) $(PENDINGMAPTESTOBJ) $(ASCIITESTOBJ)
	@echo "Running parser unit tests..."
	@./$(TESTOBJ)
	@echo ""
	@echo "Running HDR histogram unit tests..."
	@./$(HDRTESTOBJ)
	@echo ""
	@echo "Running pending map unit tests..."
	@./$(PENDINGMAPTESTOBJ)
	@echo ""
	@echo "Running ASCII histogram visualization test..."
	@./$(ASCIITESTOBJ)

# Tag 11 parser regression test in the running kernel (root, 6.8+); BENCH=1 also times typical payloads
bpf-test: $(BPFOBJ)
	sudo python3 test/bpf_parser_test.py --obj $(BPFOBJ) --bpftool $(BPFTOOL) $(if $(BENCH),--bench)

verify: $(BPFOBJ)
	@echo "Verifying eBPF programs..."
	@sudo $(BPFTOOL) prog loadall $(BPFOBJ) /sys/fs/bpf/fixlat_verify type tc
	@echo "✓ All programs passed eBPF verifier"
	@sudo rm -rf /sys/fs/bpf/fixlat_verify

clean:
	rm -f $(BPFOBJ) $(SKEL) $(USEROBJ) $(USEROBJ)-static $(TESTOBJ) $(HDRTESTOBJ) $(PENDINGMAPTESTOBJ) $(ASCIITESTOBJ)
	rm -f ebpf-fix-latency-tool-$(VERSION).zip ebpf-fix-latency-tool-$(VERSION)/ebpf-fix-latency-tool
	rmdir ebpf-fix-latency-tool-$(VERSION) 2>/dev/null || true

# Clean everything including committed vmlinux.h (for local development)
distclean: clean
	rm -f $(VMLINUX)

# Create distribution ZIP with version suffix
dist: static
	@echo "Creating distribution package: ebpf-fix-latency-tool-$(VERSION).zip"
	@mkdir -p ebpf-fix-latency-tool-$(VERSION)
	@cp $(USEROBJ)-static ebpf-fix-latency-tool-$(VERSION)/ebpf-fix-latency-tool
	@chmod +x ebpf-fix-latency-tool-$(VERSION)/ebpf-fix-latency-tool
	@zip -q ebpf-fix-latency-tool-$(VERSION).zip ebpf-fix-latency-tool-$(VERSION)/ebpf-fix-latency-tool
	@rm -rf ebpf-fix-latency-tool-$(VERSION)
	@echo "Created: ebpf-fix-latency-tool-$(VERSION).zip"

.PHONY: all test bpf-test verify clean distclean static dist vmlinux-regenerate
