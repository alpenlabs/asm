"""A TCP forwarder whose open connections can be made to stop delivering."""

import contextlib
import socket
import threading

import flexitest

_BUFFER_SIZE = 65536
_ACCEPT_POLL_INTERVAL = 0.2


class _Connection:
    """An accepted connection paired with its connection to the upstream."""

    def __init__(self, downstream: socket.socket, upstream: socket.socket):
        self.downstream = downstream
        self.upstream = upstream
        self.relaying = True

    def close(self) -> None:
        for sock in (self.downstream, self.upstream):
            with contextlib.suppress(OSError):
                sock.shutdown(socket.SHUT_RDWR)
            sock.close()


class TcpForwarder(flexitest.Service):
    """Relays every TCP connection made to a local port on to an upstream address.

    `drop_connections_silently` reproduces a network device that forgets a flow: the
    connections that are open stay open and carry nothing further in either direction, and
    neither end is told. Connections made afterwards are relayed.
    """

    def __init__(self, upstream: tuple[str, int]):
        self._listener = socket.create_server(("127.0.0.1", 0))
        self._listener.settimeout(_ACCEPT_POLL_INTERVAL)
        super().__init__({"port": self._listener.getsockname()[1]})

        self._upstream = upstream
        self._connections: list[_Connection] = []
        self._lock = threading.Lock()
        self._stopping = threading.Event()
        self._accept_thread: threading.Thread | None = None

    def start(self) -> None:
        if self.is_started():
            raise RuntimeError("already running")

        self._accept_thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._accept_thread.start()

    def stop(self) -> None:
        if self._accept_thread is None:
            raise RuntimeError("not running")

        self._stopping.set()
        self._accept_thread.join()
        self._accept_thread = None
        self._listener.close()

        with self._lock:
            for conn in self._connections:
                conn.close()
            self._connections.clear()

    def is_started(self) -> bool:
        return self._accept_thread is not None

    def drop_connections_silently(self) -> None:
        """Stops relaying on every open connection, without closing any of them."""
        with self._lock:
            for conn in self._connections:
                conn.relaying = False

    def _accept_loop(self) -> None:
        while not self._stopping.is_set():
            try:
                downstream, _ = self._listener.accept()
            except TimeoutError:
                continue

            try:
                upstream = socket.create_connection(self._upstream)
            except OSError:
                downstream.close()
                continue

            # An accepted socket can inherit the listener's timeout.
            downstream.settimeout(None)
            conn = _Connection(downstream, upstream)
            with self._lock:
                self._connections.append(conn)

            for src, dst in ((downstream, upstream), (upstream, downstream)):
                threading.Thread(target=self._pump, args=(conn, src, dst), daemon=True).start()

    def _pump(self, conn: _Connection, src: socket.socket, dst: socket.socket) -> None:
        with contextlib.suppress(OSError):
            while data := src.recv(_BUFFER_SIZE):
                if conn.relaying:
                    dst.sendall(data)

        conn.close()
