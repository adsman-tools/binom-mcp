"""Scoped HTTPX connection reuse with request timings and no cookie persistence."""

from contextlib import contextmanager
from http.cookiejar import CookieJar
from time import perf_counter

import httpx


class NoCookies(CookieJar):
    """The per-request client never carried cookies to a later exchange."""

    def extract_cookies(self, response, request):
        pass


def check_before_transport(request):
    check = request.extensions.pop("binom_before_send", None)
    if check is not None:
        check()


class HttpSessions:
    def __init__(self, transport, timeout, *, verify=True):
        self.transport = transport
        self.timeout = timeout
        self.verify = verify
        self.client = None
        self.before_request = None
        self.sessions = 0
        self.creation_seconds = 0.0

    def new_client(self):
        started = perf_counter()
        client = httpx.Client(
            transport=self.transport, timeout=self.timeout, trust_env=False,
            follow_redirects=False, cookies=NoCookies(), verify=self.verify,
            event_hooks={"request": [check_before_transport]},
        )
        self.sessions += 1
        self.creation_seconds += perf_counter() - started
        return client

    @contextmanager
    def pooled(self, before_request=None):
        if self.client is not None:
            raise RuntimeError("http_pool_already_open")
        with self.new_client() as client:
            self.client, self.before_request = client, before_request
            try:
                yield
            finally:
                self.client, self.before_request = None, None

    def check(self):
        if self.before_request is not None:
            self.before_request()

    @contextmanager
    def stream(self, record, method, url, *, before_send, **kwargs):
        started = perf_counter()
        event_times, seconds, counts = {}, {}, {}
        trace_seen = False

        def trace(name, _info):
            nonlocal trace_seen
            trace_seen = True
            operation, _, outcome = name.rpartition(".")
            if operation not in {"connection.connect_tcp", "connection.start_tls"}:
                return
            now = perf_counter()
            if outcome == "started":
                event_times[operation] = now
                counts[operation] = counts.get(operation, 0) + 1
            elif operation in event_times:
                seconds[operation] = seconds.get(operation, 0.) + now - event_times.pop(operation)

        # HTTPX calls the request hook after it builds the request and before transport.
        extensions = {"trace": trace, "binom_before_send": before_send}
        try:
            if self.client is not None:
                with self.client.stream(method, url, extensions=extensions, **kwargs) as response:
                    yield response
            else:
                with self.new_client() as client:
                    with client.stream(method, url, extensions=extensions, **kwargs) as response:
                        yield response
        finally:
            record["transport_timing"] = {
                "stream_seconds": round(perf_counter() - started, 6),
                "tcp_connects": counts.get("connection.connect_tcp", 0),
                "tls_handshakes": counts.get("connection.start_tls", 0),
                "tcp_seconds": round(seconds.get("connection.connect_tcp", 0.), 6),
                "tls_seconds": round(seconds.get("connection.start_tls", 0.), 6),
                "trace_supported": trace_seen,
            }
