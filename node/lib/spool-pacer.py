#!/usr/bin/env python3
"""siem-spool-pacer: the only writer of a Wazuh manager's queue spool, at a fixed number of lines per second.

Wazuh's logcollector reads a file as fast as it can (logcollector.max_lines only takes turns between files),
and the analysis engine silently drops what it cannot keep up with. So the spool must never hold more than
the manager can analyse: the local Vector consumer sends the Kafka lines to this pacer over 127.0.0.1, and
the pacer appends at most PACER_EPS lines per second. When it is full it stops reading the socket; Vector then
holds the lines in its disk buffer and stops consuming Kafka, so a backlog waits in Kafka, not in Wazuh.

The pacer also keeps the spool small: when the file is larger than SPOOL_ROTATE_MB and logcollector's saved
position (file_status.json) shows that every line was read, it empties the file. Being the only writer, it can
do that without a race. Socket buffers are kept small, so a crash of the pacer loses at most what is in
transit (about 50 KB).
"""
import json
import os
import selectors
import signal
import socket
import sys
import time

LISTEN = os.environ.get("PACER_LISTEN", "127.0.0.1:5140")
RATE = max(1, int(os.environ.get("PACER_EPS", "4500")))
OUT = os.environ.get("SPOOL_FILE", "/var/ossec/logs/siem-queue/siem-queue.log")
NAME = os.environ.get("SPOOL_NAME", OUT)          # the path as logcollector records it
STATUS = os.environ.get("STATUS", "/var/ossec/queue/logcollector/file_status.json")
ROTATE = int(os.environ.get("SPOOL_ROTATE_MB", "1024")) * 1048576
BUF = 16384


def log(msg: str) -> None:
    print(time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), msg, flush=True)


def read_position() -> int:
    try:
        with open(STATUS) as f:
            files = json.load(f).get("files", [])
    except (OSError, ValueError):
        return -1
    return next((int(x.get("offset", 0)) for x in files if x.get("path") == NAME), -1)


def main() -> int:
    host, port = LISTEN.rsplit(":", 1)
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, BUF)
    srv.bind((host, int(port)))
    srv.listen(16)
    srv.setblocking(False)
    sel = selectors.DefaultSelector()
    sel.register(srv, selectors.EVENT_READ)
    pending: dict = {}                   # connection -> (complete lines waiting, partial tail)
    fd = os.open(OUT, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o640)
    tokens, last, last_rot, written = float(RATE), time.monotonic(), 0.0, 0
    log(f"pacing {OUT} at {RATE} lines/s, listening on {LISTEN}")
    stop = []
    signal.signal(signal.SIGTERM, lambda *_: stop.append(1))
    while True:
        if stop:                                # write what was received (Vector counts it as sent), then exit
            data = b"".join(b"".join(ls) + (t + b"\n" if t else b"") for ls, t in pending.values())
            while data:
                data = data[os.write(fd, data):]
            os.fsync(fd)
            log("stopped")
            return 0
        now = time.monotonic()
        tokens = min(float(RATE), tokens + (now - last) * RATE)
        last = now
        if now - last_rot > 10:
            last_rot = now
            size = os.fstat(fd).st_size
            if size > ROTATE and read_position() >= size:
                os.ftruncate(fd, 0)
                log(f"spool emptied after logcollector read all {size // 1048576} MB")
        # write what is waiting, as far as the rate allows
        out = []
        for c in list(pending):
            lines, tail = pending[c]
            n = min(len(lines), int(tokens) - len(out))
            if n > 0:
                out += lines[:n]
                del lines[:n]
            if not lines and c.fileno() >= 0 and c not in readers:
                sel.register(c, selectors.EVENT_READ)
                readers.add(c)
        if out:
            data = b"".join(out)
            while data:
                k = os.write(fd, data)
                data = data[k:]
            tokens -= len(out)
            written += len(out)
        if tokens < 1:
            time.sleep(max(0.005, (1 - tokens) / RATE))
            continue
        for key, _ in sel.select(timeout=0.2):
            s = key.fileobj
            if s is srv:
                try:
                    c, _ = srv.accept()
                except BlockingIOError:
                    continue
                c.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, BUF)
                c.setblocking(False)
                sel.register(c, selectors.EVENT_READ)
                readers.add(c)
                pending[c] = ([], b"")
                continue
            try:
                chunk = s.recv(BUF)
            except (BlockingIOError, InterruptedError):
                continue
            except OSError:
                chunk = b""
            lines, tail = pending.get(s, ([], b""))
            if not chunk:                       # Vector closed the connection
                if tail:
                    lines.append(tail + b"\n")
                sel.unregister(s)
                readers.discard(s)
                s.close()
                if lines:
                    pending[s] = (lines, b"")   # still written at the paced rate
                else:
                    pending.pop(s, None)
                continue
            parts = (tail + chunk).split(b"\n")
            lines += [p + b"\n" for p in parts[:-1]]
            pending[s] = (lines, parts[-1])
            if lines:                           # stop reading until these are written: backpressure
                sel.unregister(s)
                readers.discard(s)
        # forget closed connections whose lines are all written
        for c in [c for c, (ls, _) in pending.items() if not ls and c.fileno() < 0]:
            pending.pop(c, None)


readers: set = set()

if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(0)
