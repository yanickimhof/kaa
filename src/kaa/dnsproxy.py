"""A small forwarding DNS server that lets Kaa see which device asks for what.

It answers nobody but clients on your own network, never blocks anything, and
keeps no cache: every packet is relayed unchanged to the upstream resolver, so
a bug here can slow DNS but cannot make it lie. Only the question is read.
"""

from __future__ import annotations

import queue
import socket
import struct
import threading
import time
from collections import deque
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor

RATE_WINDOW = 10.0
RATE_MAX = 400        # queries per client per window: protects against a runaway device


def parse_question(packet: bytes) -> tuple[str, int] | None:
    """Return (name, qtype) of the first question, or None when it is not a plain query."""
    if len(packet) < 17:
        return None
    flags, qd = struct.unpack("!2xHH", packet[:6])
    if flags & 0x8000 or qd < 1:          # a response, or no question
        return None
    labels, i = [], 12
    while True:
        if i >= len(packet):
            return None
        n = packet[i]
        if n == 0:
            i += 1
            break
        if n & 0xC0 or i + 1 + n > len(packet):   # compression has no place in a question
            return None
        labels.append(packet[i + 1:i + 1 + n].decode("ascii", "replace").lower())
        i += 1 + n
    if i + 4 > len(packet):
        return None
    qtype = struct.unpack("!H", packet[i:i + 2])[0]
    return ".".join(labels), qtype


class Proxy:
    def __init__(self, upstreams: list[str], allow: Callable[[str], bool],
                 record: Callable[[str, str, int], None]):
        self.upstreams = upstreams
        self.allow = allow
        self.record = record
        self.error: str | None = None
        self.running = False
        self._socks: list[socket.socket] = []
        self._pool = ThreadPoolExecutor(max_workers=32, thread_name_prefix="kaa-dns")
        self._hits: dict[str, deque] = {}
        self._lock = threading.Lock()

    # ---- helpers -------------------------------------------------------
    def _limited(self, client: str) -> bool:
        t = time.monotonic()
        with self._lock:
            q = self._hits.setdefault(client, deque())
            while q and t - q[0] > RATE_WINDOW:
                q.popleft()
            if len(q) >= RATE_MAX:
                return True
            q.append(t)
            return False

    def _udp_forward(self, packet: bytes) -> bytes | None:
        for up in self.upstreams:
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                    s.settimeout(2.5)
                    s.sendto(packet, (up, 53))
                    return s.recv(65535)
            except OSError:
                continue
        return None

    def _tcp_forward(self, framed: bytes) -> bytes | None:
        for up in self.upstreams:
            try:
                with socket.create_connection((up, 53), timeout=3) as s:
                    s.sendall(framed)
                    head = _read(s, 2)
                    return head + _read(s, struct.unpack("!H", head)[0])
            except OSError:
                continue
        return None

    def _observe(self, client: str, packet: bytes) -> None:
        q = parse_question(packet)
        if q:
            self.record(client, q[0], q[1])

    # ---- UDP -----------------------------------------------------------
    def _udp_handle(self, sock: socket.socket, packet: bytes, addr: tuple) -> None:
        client = addr[0]
        if not self.allow(client) or self._limited(client):
            return
        self._observe(client, packet)
        reply = self._udp_forward(packet)
        if reply:
            try:
                sock.sendto(reply, addr)
            except OSError:
                pass

    def _udp_loop(self, sock: socket.socket) -> None:
        while self.running:
            try:
                packet, addr = sock.recvfrom(4096)
            except OSError:
                break
            self._pool.submit(self._udp_handle, sock, packet, addr)

    # ---- TCP -----------------------------------------------------------
    def _tcp_handle(self, conn: socket.socket, addr: tuple) -> None:
        with conn:
            if not self.allow(addr[0]):
                return
            conn.settimeout(5)
            try:
                head = _read(conn, 2)
                body = _read(conn, struct.unpack("!H", head)[0])
                if self._limited(addr[0]):
                    return
                self._observe(addr[0], body)
                reply = self._tcp_forward(head + body)
                if reply:
                    conn.sendall(reply)
            except (OSError, struct.error):
                return

    def _tcp_loop(self, sock: socket.socket) -> None:
        while self.running:
            try:
                conn, addr = sock.accept()
            except OSError:
                break
            self._pool.submit(self._tcp_handle, conn, addr)

    # ---- lifecycle -----------------------------------------------------
    def start(self, host: str, port: int) -> None:
        try:
            u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            u.bind((host, port))
            t = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            t.bind((host, port))
            t.listen(64)
        except OSError as exc:
            self.error = f"cannot listen on {host}:{port} ({exc.strerror or exc})"
            for s in self._socks:
                s.close()
            raise
        self._socks = [u, t]
        self.running, self.error = True, None
        threading.Thread(target=self._udp_loop, args=(u,), daemon=True).start()
        threading.Thread(target=self._tcp_loop, args=(t,), daemon=True).start()

    def stop(self) -> None:
        self.running = False
        for s in self._socks:
            try:
                s.close()
            except OSError:
                pass
        self._socks = []


def _read(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise OSError("closed")
        buf += chunk
    return buf


class Recorder:
    """Collects queries from the server threads and writes them in batches."""

    def __init__(self, flush: Callable[[list[tuple]], None], every: float = 2.0):
        self.q: queue.Queue = queue.Queue(maxsize=50000)
        self.flush, self.every = flush, every
        self._stop = threading.Event()
        threading.Thread(target=self._run, daemon=True).start()

    def add(self, client: str, name: str, qtype: int) -> None:
        try:
            self.q.put_nowait((time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), client, name, qtype))
        except queue.Full:
            pass

    def _run(self) -> None:
        while not self._stop.wait(self.every):
            batch = []
            while True:
                try:
                    batch.append(self.q.get_nowait())
                except queue.Empty:
                    break
            if batch:
                self.flush(batch)

    def close(self) -> None:
        self._stop.set()
