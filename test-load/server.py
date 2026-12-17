#!/usr/bin/env python3
"""FIX echo server: answers every NewOrderSingle with an ExecutionReport carrying the same tag 11.

  server.py <host> [port]

Serves one client connection, then exits. Messages may arrive split across reads or several
per read (client --batch); each one gets its own reply.
"""
import socket, time, signal, sys

SOH = b"\x01"  # FIX field separator
MSG_END = b"100=XNAS" + SOH  # last body field of every client message; the CheckSum field after it is ignored
running = True


def fix(body: bytes) -> bytes:
    """Frames body fields as a FIX 4.4 message: BeginString and BodyLength first, CheckSum last."""
    msg = b"8=FIX.4.4" + SOH + b"9=" + str(len(body)).encode() + SOH + body
    return msg + b"10=%03d" % (sum(msg) % 256) + SOH

def handle_sigint(sig, frame):
    global running
    running = False
    print("\nStopping server...")
signal.signal(signal.SIGINT, handle_sigint)

def field(msg, tag, default=b""):
    i = msg.find(SOH + tag + b"=")
    if i < 0:
        return default
    start = i + len(tag) + 2
    return msg[start:msg.find(SOH, start)]

def main():
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <host> [port]")
        print("  Examples:")
        print(f"    {sys.argv[0]} 127.0.0.1")
        print(f"    {sys.argv[0]} 192.168.1.74 8080")
        sys.exit(1)

    host = sys.argv[1]
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 8080

    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    s.bind((host, port))
    s.listen(1)
    print(f"Server listening on {host}:{port} (TCP_NODELAY enabled)", flush=True)
    conn, addr = s.accept()
    print(f"Connection from {addr}", flush=True)
    # Enable TCP_NODELAY on connection socket - responses sent immediately (no buffering)
    conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

    msg_count = 0
    buf = b""
    last_print = time.time()
    start = last_print

    while running:
        data = conn.recv(65536)
        if not data:
            print(f"Connection closed by client after {msg_count} messages", flush=True)
            break
        buf += data
        replies = []

        while True:
            end = buf.find(MSG_END)
            if end < 0:
                break
            msg, buf = buf[:end + len(MSG_END)], buf[end + len(MSG_END):]
            msg_count += 1

            # Tag 11 (ClOrdID) and tag 34 (MsgSeqNum) go back in the ExecReport
            clid = field(msg, b"11")
            seqnum = field(msg, b"34", str(msg_count).encode())

            # Send ExecReport back with reversed sender/target and additional tags
            reply = fix(b"49=SERVER" + SOH +
                     b"56=CLIENT" + SOH +
                     b"50=traderjoe" + SOH +
                     b"34=" + seqnum + SOH +
                     b"35=8" + SOH +
                     b"11=" + clid + SOH +
                     b"55=TSLA" + SOH +
                     b"54=1" + SOH +         # Side=BUY
                     b"38=10" + SOH +        # Quantity=10
                     b"44=123.45" + SOH +    # LimitPrice=123.45
                     b"1=DogeCoin" + SOH +
                     b"100=XNAS" + SOH)
            replies.append(reply)

        # One send per read, so a batch of requests is answered by a batch of replies in one segment
        if replies:
            conn.sendall(b"".join(replies))

        now = time.time()
        if now - last_print >= 1.0:
            elapsed = now - start
            rate = msg_count / elapsed if elapsed > 0 else 0
            print(f"[{elapsed:6.1f}s] total={msg_count:,}  rate={rate:,.0f} msg/s", flush=True)
            last_print = now

    conn.close()
    s.close()

if __name__ == "__main__":
    main()
