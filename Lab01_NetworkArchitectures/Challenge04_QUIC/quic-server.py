import asyncio
import hashlib
import ssl
import threading
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from aioquic.asyncio import serve
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import HeadersReceived, DataReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ProtocolNegotiated

HOST = "0.0.0.0"
PORT = 4433
FOLDER = Path(__file__).resolve().parent
CERT = FOLDER / "server.crt"
KEY = FOLDER / "server.key"


def response_for(method, path, body, version):
    if method == "GET" and path == "/":
        return 200, b"OK"

    if method == "GET" and path == "/proto":
        return 200, version.encode("ascii")

    if method == "POST" and path == "/hash":
        result = hashlib.sha256(body).hexdigest()
        return 200, result.encode("ascii")

    return 404, b"Not Found"


class HTTPSHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def handle_request(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length) if self.command == "POST" else b""
        path = self.path.split("?", 1)[0]

        status, result = response_for(
            self.command, path, body, "HTTP/1.1"
        )

        self.send_response(status)
        self.send_header("Alt-Svc", 'h3=":4433"')
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(result)))
        self.end_headers()
        self.wfile.write(result)

    def do_GET(self):
        self.handle_request()

    def do_POST(self):
        self.handle_request()


class HTTP3Protocol(QuicConnectionProtocol):

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.http = None
        self.requests = {}

    def quic_event_received(self, event):
        if isinstance(event, ProtocolNegotiated):
            if event.alpn_protocol in H3_ALPN:
                self.http = H3Connection(self._quic)

        if self.http is None:
            return

        for item in self.http.handle_event(event):

            if isinstance(item, HeadersReceived):
                headers = dict(item.headers)

                self.requests[item.stream_id] = {
                    "method": headers.get(b":method", b"").decode("ascii"),
                    "path": headers.get(b":path", b"/").decode("utf-8").split("?", 1)[0],
                    "body": bytearray()
                }

                if item.stream_ended:
                    self.finish_request(item.stream_id)

            elif isinstance(item, DataReceived):
                request = self.requests.get(item.stream_id)

                if request is not None:
                    request["body"].extend(item.data)

                    if item.stream_ended:
                        self.finish_request(item.stream_id)

        self.transmit()

    def finish_request(self, stream_id):
        request = self.requests.pop(stream_id)

        status, result = response_for(
            request["method"],
            request["path"],
            request["body"],
            "HTTP/3"
        )

        self.http.send_headers(stream_id, [
            (b":status", str(status).encode("ascii")),
            (b"content-type", b"text/plain"),
            (b"content-length", str(len(result)).encode("ascii"))
        ])

        self.http.send_data(stream_id, result, end_stream=True)


async def main():
    if not CERT.exists() or not KEY.exists():
        raise FileNotFoundError(
            "server.crt or server.key not found"
        )

    tcp = ThreadingHTTPServer((HOST, PORT), HTTPSHandler)

    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(str(CERT), str(KEY))
    tls.set_alpn_protocols(["http/1.1"])
    tcp.socket = tls.wrap_socket(tcp.socket, server_side=True)

    threading.Thread(
        target=tcp.serve_forever,
        daemon=True
    ).start()

    print("HTTPS TCP attivo sulla porta 4433")

    config = QuicConfiguration(
        is_client=False,
        alpn_protocols=H3_ALPN
    )
    config.load_cert_chain(str(CERT), str(KEY))

    quic_server = await serve(
        HOST,
        PORT,
        configuration=config,
        create_protocol=HTTP3Protocol
    )

    print("HTTP/3 QUIC UDP attivo sulla porta 4433")

    try:
        await asyncio.Event().wait()
    finally:
        quic_server.close()
        tcp.shutdown()
        tcp.server_close()


if __name__ == "__main__":
    asyncio.run(main())
