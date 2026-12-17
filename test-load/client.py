#!/usr/bin/env python3
"""FIX load client: sends NewOrderSingle messages and waits for one ExecutionReport per message.

  client.py <host> [port] [--count N] [--rate MSG_PER_SEC] [--batch K] [--summary FILE]

--batch K packs K messages into one send (one TCP segment with TCP_NODELAY), to exercise
several tag 11 per packet. --summary writes {"sent": N, "received": N, ...} as JSON on exit.
"""
import argparse
import json
import socket
import time

SOH = b"\x01"
REPLY_END = b"100=XNAS" + SOH  # last body field of every server reply


def fix(body: bytes) -> bytes:
    """Frames body fields as a FIX 4.4 message: BeginString and BodyLength first, CheckSum last."""
    msg = b"8=FIX.4.4" + SOH + b"9=" + str(len(body)).encode() + SOH + body
    return msg + b"10=%03d" % (sum(msg) % 256) + SOH


def new_order(i: int) -> bytes:
    return fix(b"49=CLIENT" + SOH +
            b"56=SERVER" + SOH +
            b"50=traderjoe" + SOH +
            b"34=" + str(i + 1).encode() + SOH +
            b"35=D" + SOH +
            b"11=" + f"{i:08d}".encode() + SOH +
            b"55=TSLA" + SOH +
            b"54=1" + SOH +         # Side=BUY
            b"38=10" + SOH +        # Quantity=10
            b"44=123.45" + SOH +    # LimitPrice=123.45
            b"1=DogeCoin" + SOH +
            b"100=XNAS" + SOH)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("host")
    ap.add_argument("port", nargs="?", type=int, default=8080)
    ap.add_argument("--count", type=int, default=500000, help="messages to send (default 500000)")
    ap.add_argument("--rate", type=float, default=100, help="messages per second (default 100)")
    ap.add_argument("--batch", type=int, default=1, help="messages per send (default 1)")
    ap.add_argument("--summary", help="write a JSON summary to this file on exit")
    ap.add_argument("--connect-timeout", type=float, default=0,
                    help="keep retrying the connection for this many seconds (default: no retry)")
    args = ap.parse_args()

    deadline = time.time() + args.connect_timeout
    while True:
        try:
            c = socket.create_connection((args.host, args.port), timeout=10)
            break
        except OSError:
            if time.time() >= deadline:
                raise
            time.sleep(0.5)
    c.settimeout(10)
    # TCP_NODELAY: each send goes out immediately (no Nagle)
    c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    print(f"Connected to {args.host}:{args.port} (TCP_NODELAY enabled)", flush=True)

    sent = received = 0
    buf = b""
    error = None
    start = time.time()
    last_print = start
    try:
        while sent < args.count:
            k = min(args.batch, args.count - sent)
            c.sendall(b"".join(new_order(sent + j) for j in range(k)))
            sent += k
            while received < sent:  # one reply per message; replies may arrive split or coalesced
                data = c.recv(65536)
                if not data:
                    raise ConnectionError("server closed the connection")
                buf += data
                n = buf.count(REPLY_END)
                if n:
                    received += n
                    buf = buf[buf.rindex(REPLY_END) + len(REPLY_END):]
            now = time.time()
            if now - last_print >= 1.0:
                print(f"[{now - start:6.1f}s] sent={sent} received={received} ({sent / (now - start):.0f} msg/s)",
                      flush=True)
                last_print = now
            # Pace against the start time, so the rate doesn't drift with send/receive time
            delay = start + sent / args.rate - time.time()
            if delay > 0:
                time.sleep(delay)
    except (OSError, ConnectionError) as e:
        error = str(e)
        print(f"ERROR: {error}", flush=True)
    finally:
        c.close()

    elapsed = time.time() - start
    summary = {"sent": sent, "received": received, "batch": args.batch, "elapsed_s": round(elapsed, 3),
               "error": error}
    print(f"Done: sent={sent} received={received} in {elapsed:.1f}s", flush=True)
    if args.summary:
        with open(args.summary, "w") as f:
            json.dump(summary, f)
    raise SystemExit(0 if error is None and received == sent == args.count else 1)


if __name__ == "__main__":
    main()
