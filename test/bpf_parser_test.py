#!/usr/bin/env python3
"""Regression test for the eBPF tag 11 parser, run in the kernel with BPF_PROG_TEST_RUN.

Loads the compiled object through bpftool (so the real verifier checks it), wires up the tail-call chain, feeds
generated Ethernet/IPv4/TCP packets through the ingress and egress entry programs and compares the tag 11 values
each one wrote to its ring buffer, in order, with the expected ones. The counters (inbound_total, outbound_total)
must agree, parser_stuck must stay 0, and scan_truncated must count exactly the packets with tags beyond the last
stage's reach. All tags of one packet must carry the same timestamp, later than the previous packet's.

A packet that starts with a FIX message is parsed message by message through BodyLength (tag 9): only the first tag 11
of each message is taken. The msg_* cases tell the two modes apart with messages carrying two tag 11 values.

With --bench it also reports the kernel's average run time per packet for a few typical payloads, JIT on.

Needs root, bpftool and a kernel the tool supports (6.8+). Usage:
    sudo python3 test/bpf_parser_test.py [--obj bpf/fixlat.bpf.o] [--bench [--repeat N]]
"""
import argparse, ctypes, json, mmap, os, platform, re, struct, subprocess, sys, tempfile

SOH = b'\x01'
MAX_TAGS = 16         # FIXLAT_PAYLOAD_STAGES: one tag per tail-call stage
MAX_TAGVAL_LEN = 24   # FIXLAT_MAX_TAGVAL_LEN: values this long or longer are dropped


def csum(b):
    if len(b) % 2:
        b += b'\0'
    s = sum(struct.unpack('!%dH' % (len(b) // 2), b))
    while s >> 16:
        s = (s & 0xffff) + (s >> 16)
    return ~s & 0xffff


def packet(payload):
    eth = b'\x02\0\0\0\0\x02' + b'\x02\0\0\0\0\x01' + b'\x08\x00'
    tcp = struct.pack('!HHIIBBHHH', 40000, 9999, 1, 1, 5 << 4, 0x18, 65535, 0, 0)
    ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 40 + len(payload), 1, 0x4000, 64, 6, 0,
                     bytes([10, 0, 0, 1]), bytes([10, 0, 0, 2]))
    ip = ip[:10] + struct.pack('!H', csum(ip)) + ip[12:]
    return eth + ip + tcp + payload


def fix(fields, begin=b'FIX.4.4', bodylen=None):
    """A FIX message with the given body fields; bodylen overrides the correct BodyLength."""
    body = SOH.join(fields) + SOH
    msg = b'8=' + begin + SOH + b'9=' + str(len(body) if bodylen is None else bodylen).encode() + SOH + body
    return msg + b'10=' + b'%03d' % (sum(msg) % 256) + SOH


def fix_msg(clordid, pad=0):
    return fix([b'35=D', b'49=CLIENT', b'56=BROKER', b'34=12', b'52=20261215-12:00:00.000',
                b'11=' + clordid.encode(), b'55=EURUSD', b'54=1', b'38=1000000', b'40=2', b'44=1.05',
                b'58=' + b'x' * pad])


def exec_report(clordid):
    """A ~320-byte ExecutionReport with tag 11 about 90 bytes in, as an OMS sends it."""
    return fix([b'35=8', b'49=BROKER', b'56=CLIENT', b'34=1234', b'52=20261215-12:00:00.123456', b'1=ACCOUNT01',
                b'6=0', b'11=' + clordid.encode(), b'14=0', b'17=EXEC000000123456', b'31=0', b'32=0',
                b'37=OID000000123456', b'38=1000000', b'39=0', b'40=2', b'44=1.05', b'54=1', b'55=EURUSD', b'59=0',
                b'60=20261215-12:00:00.123456', b'150=0', b'151=1000000', b'58=Order accepted by the venue'])


HEARTBEAT = fix([b'35=0', b'49=CLIENT', b'56=BROKER', b'34=7', b'52=20261215-12:00:00.000'])


def two_tags(a, b, **kw):
    """A message with two tag 11 values: [a] when parsed by message, [a, b] when scanned through."""
    return fix([b'35=D', b'11=' + a, b'55=EURUSD', b'11=' + b, b'58=two'], **kw)


def batch(n, pad=0):
    return b''.join(fix_msg('ORD%08d' % i, pad) for i in range(n))


def cases():
    """(name, payload, expected tag 11 values, expected tag11_too_long count, expected scan_truncated count).
    Payloads under 32 bytes are skipped by design, so pad."""
    v = b'ORD12345'
    tag = SOH + b'11=' + v + SOH
    pad = b'z' * 32
    out = []
    # Tag start (its SOH) at every payload offset around the start and the stage 1/2 and 2/3 boundaries
    for p in list(range(0, 13)) + list(range(240, 270)) + list(range(500, 524)):
        pre = b'8=FIX' + b'y' * (p - 5) if p >= 5 else b'y' * p
        out.append((f'at{p:03d}', pre + tag + b'55=X' + SOH + pad, [v]))
    # Packet ends at every byte inside <SOH>11=ORD12345<SOH>: only the complete form counts. Longest first: the
    # complete one leaves its tag in the per-CPU buffer (the next stage overwrites only byte 0), so each shorter
    # packet is followed there by the stale rest of the tag, which must not complete it. A packet that ends after
    # '=' but before the closing SOH counts as tag11_too_long; one that ends before '=' has no tag at all.
    for p in (40, 250, 253):
        for cut in range(len(tag), 0, -1):
            out.append((f'cut{p:03d}_{cut:02d}', b'8=FIX' + b'y' * (p - 5) + tag[:cut],
                        [v] if cut == len(tag) else [], int(4 <= cut < len(tag))))
    hdr = b'8=FIX.4.4' + SOH
    out += [
        ('near_111', hdr + b'111=A' + SOH + pad, []),
        ('near_1_1', hdr + b'1 1=A' + SOH + pad, []),
        ('near_11x', hdr + b'11X' + SOH + b'11' + SOH + pad, []),
        ('dbl_soh', hdr + SOH + b'11=A' + SOH + pad, [b'A']),
        ('adjacent', hdr + b'11=A' + SOH + b'11=B' + SOH + pad, [b'A', b'B']),
        ('empty_val', hdr + b'11=' + SOH + b'11=B' + SOH + pad, [b'B']),    # an empty value is not reported
        ('val_23', hdr + b'11=' + b'V' * (MAX_TAGVAL_LEN - 1) + SOH + pad, [b'V' * (MAX_TAGVAL_LEN - 1)]),
        ('val_24', hdr + b'11=' + b'V' * MAX_TAGVAL_LEN + SOH + pad, [], 1),
        ('val_soh_eq', hdr + b'11==1' + SOH + b'11=' + SOH + b'11=X' + SOH + pad, [b'=1', b'X']),
        ('high_bytes', hdr + b'\x80\xff\x00\x81' * 20 + SOH + b'11=A\xff' + SOH + pad, [b'A\xff']),
        ('zero_bytes', b'\x00' * 7 + SOH + b'11=A' + SOH + pad, [b'A']),
    ]
    # More tags than stages, close together: the first MAX_TAGS are taken and the rest counts as scan_truncated
    many = [b'T%02d' % i for i in range(MAX_TAGS + 4)]
    out.append(('many_tags', hdr + b''.join(b'11=' + t + SOH for t in many) + pad, many[:MAX_TAGS], 0, 1))
    # Exactly MAX_TAGS: nothing is lost when the payload ends with the last tag, but bytes after it go unscanned
    out.append(('max_tags', hdr + b''.join(b'11=' + t + SOH for t in many[:MAX_TAGS]), many[:MAX_TAGS]))
    out.append(('max_tags_tail', hdr + b''.join(b'11=' + t + SOH for t in many[:MAX_TAGS]) + b'55=X' + SOH,
                many[:MAX_TAGS], 0, 1))
    # Message by message
    A, B, C, D = b'A1', b'B2', b'C3', b'D4'
    hb3 = HEARTBEAT * 3
    out += [
        ('msg_first_11', two_tags(A, B), [A]),
        ('msg_fixt', two_tags(A, B, begin=b'FIXT.1.1'), [A]),
        ('msg_fix42_pair', two_tags(A, B, begin=b'FIX.4.2') + two_tags(C, D), [A, C]),
        # Messages without tag 11, alone and in runs that cross stage boundaries, keep the parse in step
        ('msg_hb_between', HEARTBEAT + two_tags(A, B) + HEARTBEAT * 2 + two_tags(C, D), [A, C]),
        ('msg_hb_run', HEARTBEAT * 20 + two_tags(A, B) + hb3 + two_tags(C, D), [A, C]),
        # Tag 11 beyond the first stage's reach, and a message whose header falls on a stage boundary
        ('msg_late_tag', fix([b'35=D', b'58=' + b'x' * 400, b'11=' + A, b'11=' + B]) + two_tags(C, D), [A, C]),
        ('msg_hdr_at_256', fix([b'35=0', b'58=' + b'x' * (256 - 14 - 5 - 4 - 2 - 7)]) + two_tags(A, B), [A]),
        # Not a message start, or a header that doesn't parse: the rest of the packet is scanned through
        ('msg_mid_start', b'58=tail of the previous message' + SOH + two_tags(A, B) + two_tags(C, D), [A, B, C, D]),
        ('msg_bad_digits', fix([b'35=D', b'11=' + A, b'11=' + B]).replace(b'9=', b'9=0x', 1) + two_tags(C, D),
         [A, B, C, D]),
        ('msg_8_digits', fix([b'35=D', b'11=' + A, b'11=' + B]).replace(b'9=', b'9=000000', 1) + two_tags(C, D),
         [A, B, C, D]),
        ('msg_fix_lower', two_tags(A, B).replace(b'FIX', b'FIx', 1) + two_tags(C, D), [A, B, C, D]),
        # BodyLength too short lands inside the message, where no header parses: scanned through from there
        ('msg_len_short', two_tags(A, B, bodylen=5) + two_tags(C, D), [A, B, C, D]),
        # BodyLength too long is trusted: the rest of the packet is skipped
        ('msg_len_long', two_tags(A, B, bodylen=5000) + two_tags(C, D), [A]),
        ('msg_cut_hdr', two_tags(A, B) + b'8=FIX.4.4' + SOH + b'9=12', [A]),
        # The rest of a message is skipped, so the next tag is near: one stage per tag even with 270 bytes between
        # tags (scanned through, that takes two). BPF_PROG_TEST_RUN takes packets up to about 3.7 KB.
        ('msg_12_execs', b''.join(exec_report('E%02d' % i) for i in range(12)), [b'E%02d' % i for i in range(12)]),
        ('msg_17_msgs', b''.join(two_tags(b'X%02d' % i, b'Y%02d' % i) for i in range(17)),
         [b'X%02d' % i for i in range(16)], 0, 1),
    ]
    out += [(n, p, e, 0, int(n == 'b_big_3500')) for n, p, e in bench_cases()]
    return [c + (0, 0)[:5 - len(c)] for c in out]


def ids(n):
    return [b'ORD%08d' % i for i in range(min(n, MAX_TAGS))]


def bench_cases():
    return [
        ('b_one_msg', batch(1), ids(1)),                                         # ~150 B
        ('b_seven_msgs', batch(7), ids(7)),                                      # ~1.1 KB
        ('b_twelve_msgs', batch(12), ids(12)),                                   # ~1.9 KB
        ('b_notag_1400', b'8=FIX.4.4' + SOH + b'58=' + b'y' * 1386 + SOH, []),  # scan cost only
        ('b_big_3500', batch(20, pad=30), ids(20)),                              # ~3.5 KB, GRO-sized, beyond 16 tags
        ('b_seven_execs', b''.join(exec_report('ORD%08d' % i) for i in range(7)), ids(7)),  # ~2.2 KB
        ('b_hb_run', HEARTBEAT * 20 + fix_msg('ORD00000000'), ids(1)),       # ~1.4 KB, mostly without tag 11
        ('b_mid_start', b'58=' + b'y' * 60 + SOH + batch(7), ids(7)),         # not at a message start
    ]


class RingBuf:
    """Minimal BPF ring buffer consumer for a pinned map (the libbpf protocol, without libbpf)."""
    BUSY, DISCARD, HDR = 1 << 31, 1 << 30, 8
    NR_BPF = {'x86_64': 321, 'aarch64': 280}

    def __init__(self, path, size):
        libc = ctypes.CDLL(None, use_errno=True)
        name = ctypes.create_string_buffer(path.encode())
        attr = ctypes.create_string_buffer(struct.pack('QII', ctypes.addressof(name), 0, 0), 128)
        fd = libc.syscall(ctypes.c_long(self.NR_BPF[platform.machine()]), ctypes.c_long(7),  # BPF_OBJ_GET
                          attr, ctypes.c_uint(128))
        if fd < 0:
            raise RuntimeError(f'BPF_OBJ_GET {path}: {os.strerror(ctypes.get_errno())}')
        page, self.size = mmap.PAGESIZE, size
        self.cons = mmap.mmap(fd, page, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE, offset=0)
        self.prod = mmap.mmap(fd, page + 2 * size, mmap.MAP_SHARED, mmap.PROT_READ, offset=page)
        self.data = page
        os.close(fd)

    def drain(self):
        """Returns the payloads of all committed records and marks them consumed."""
        out = []
        cons = struct.unpack_from('Q', self.cons, 0)[0]
        prod = struct.unpack_from('Q', self.prod, 0)[0]
        while cons < prod:
            off = self.data + (cons & (self.size - 1))
            ln = struct.unpack_from('I', self.prod, off)[0]
            if ln & self.BUSY:
                break
            n = ln & ~(self.BUSY | self.DISCARD)
            if not ln & self.DISCARD:
                out.append(bytes(self.prod[off + self.HDR:off + self.HDR + n]))
            cons += (n + self.HDR + 7) & ~7
        struct.pack_into('Q', self.cons, 0, cons)
        return out


def tag11_value(rec):
    # struct tag11_with_timestamp { u64 timestamp_ns; u8 ord_id[24]; u8 ord_id_len; }
    n = rec[8 + MAX_TAGVAL_LEN]
    return rec[8:8 + n]


def tag11_timestamp(rec):
    return struct.unpack_from('Q', rec, 0)[0]


class Bpf:
    def __init__(self, bpftool, obj):
        self.bpftool, self.obj = bpftool, obj
        self.pin = f'/sys/fs/bpf/fixlat_test_{os.getpid()}'
        self.maps = self.pin + '_maps'

    def run(self, *args):
        r = subprocess.run((self.bpftool,) + args, capture_output=True, text=True)
        if r.returncode:
            raise RuntimeError(f'bpftool {" ".join(args)}\n{r.stdout}{r.stderr}')
        return r.stdout + r.stderr

    def load(self):
        self.run('prog', 'loadall', self.obj, self.pin, 'type', 'tc', 'pinmaps', self.maps)
        # struct config { u16 watch_port_min = 1; u16 watch_port_max = 65535; }
        self.run('map', 'update', 'pinned', f'{self.maps}/cfg_map', 'key', '0', '0', '0', '0',
                 'value', '1', '0', '0xff', '0xff')
        for d in ('ingress', 'egress'):
            for i in range(1, MAX_TAGS + 1):
                self.run('map', 'update', 'pinned', f'{self.maps}/{d}_jump_table', 'key', str(i), '0', '0', '0',
                         'value', 'pinned', f'{self.pin}/handle_{d}_payload_{i}')

    def ringbuf(self, name):
        size = json.loads(self.run('-j', 'map', 'show', 'pinned', f'{self.maps}/{name}'))['max_entries']
        return RingBuf(f'{self.maps}/{name}', size)

    def stats(self):
        st = json.loads(self.run('-j', 'map', 'lookup', 'pinned', f'{self.maps}/stats_map', 'key', '0', '0', '0', '0'))
        tot = {}
        for cpu in st['formatted']['values']:
            for k, v in cpu['value'].items():
                tot[k] = tot.get(k, 0) + v
        return tot

    def prog_run(self, direction, path, repeat=1):
        out = self.run('prog', 'run', 'pinned', f'{self.pin}/handle_{direction}_headers', 'data_in', path,
                       'repeat', str(repeat))
        return int(re.search(r'duration[^:]*: (\d+)ns', out).group(1))

    def cleanup(self):
        subprocess.run(['rm', '-rf', self.pin, self.maps])


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    ap = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    ap.add_argument('--obj', default=os.path.join(here, '..', 'bpf', 'fixlat.bpf.o'))
    ap.add_argument('--bpftool', default='bpftool')
    ap.add_argument('--bench', action='store_true', help='also time typical payloads')
    # 1000 runs x 16 records (48 B each) stay inside the 1 MiB ring buffer, so every timed run does the full work
    ap.add_argument('--repeat', type=int, default=1000, help='runs per packet for --bench (default 1000)')
    a = ap.parse_args()
    if os.geteuid() != 0:
        sys.exit('needs root (BPF_PROG_TEST_RUN)')
    subprocess.run(['mount', '-t', 'bpf', 'bpf', '/sys/fs/bpf'], capture_output=True)

    bpf = Bpf(a.bpftool, a.obj)
    failed = 0
    try:
        bpf.load()
        with tempfile.TemporaryDirectory() as tmp:
            all_cases = cases()
            for direction, counter in (('ingress', 'inbound_total'), ('egress', 'outbound_total')):
                rb = bpf.ringbuf(f'{direction}_tag11_rb')
                rb.drain()
                prev = bpf.stats()
                last_ts = 0
                for name, payload, expected, too_long, truncated in all_cases:
                    path = os.path.join(tmp, name + '.bin')
                    with open(path, 'wb') as f:
                        f.write(packet(payload))
                    bpf.prog_run(direction, path)
                    recs = rb.drain()
                    got = [tag11_value(r) for r in recs]
                    stamps = {tag11_timestamp(r) for r in recs}
                    ts_ok = len(stamps) <= 1 and all(t > last_ts for t in stamps)
                    cur = bpf.stats()
                    counted = cur.get(counter, 0) - prev.get(counter, 0)
                    stuck = cur.get('parser_stuck', 0) - prev.get('parser_stuck', 0)
                    tl = cur.get('tag11_too_long', 0) - prev.get('tag11_too_long', 0)
                    tr = cur.get('scan_truncated', 0) - prev.get('scan_truncated', 0)
                    prev = cur
                    if got != expected or counted != len(expected) or stuck or tl != too_long or tr != truncated \
                            or not ts_ok:
                        failed += 1
                        print(f'FAIL {direction} {name}: expected {expected}, got {got}, {counter} +{counted},'
                              f' tag11_too_long +{tl} (expected +{too_long}), parser_stuck +{stuck},'
                              f' scan_truncated +{tr} (expected +{truncated}),'
                              f' timestamps {sorted(stamps)} (previous {last_ts})')
                    last_ts = max(stamps, default=last_ts)
            n = 2 * len(all_cases)
            print(f'{n - failed}/{n} packet runs extracted exactly the expected tag 11 values')

            if a.bench:
                print(f'\nAverage run time per packet, ingress, {a.repeat} runs each:')
                rb = bpf.ringbuf('ingress_tag11_rb')
                for name, payload, expected in bench_cases():
                    rb.drain()
                    ns = bpf.prog_run('ingress', os.path.join(tmp, name + '.bin'), a.repeat)
                    print(f'  {name[2:]:12s} {len(payload):5d} B payload  {len(expected)} tags  {ns:6d} ns')
    except RuntimeError as e:
        print(e, file=sys.stderr)
        return 2
    finally:
        bpf.cleanup()
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
