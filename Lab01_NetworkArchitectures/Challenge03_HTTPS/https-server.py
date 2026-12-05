from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from http.cookies import SimpleCookie
from pathlib import Path
from datetime import datetime, timedelta, timezone
import json
import secrets
import ssl
import threading

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

HOST = "0.0.0.0"
BASE = Path(__file__).resolve().parent
CERT = BASE / "server.crt"
KEY = BASE / "server.key"
CA = BASE / "ca.crt"

sessions = {}
lock = threading.Lock()


def create_certificate():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "server.netsec.lab")
    ])
    now = datetime.now(timezone.utc)

    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(
            x509.SubjectAlternativeName([
                x509.DNSName("server.netsec.lab")
            ]),
            critical=False
        )
        .sign(key, hashes.SHA256())
    )

    KEY.write_bytes(key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption()
    ))
    CERT.write_bytes(cert.public_bytes(serialization.Encoding.PEM))


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def reply(self, status, body, content_type="application/json", cookie=None):
        if not isinstance(body, bytes):
            body = json.dumps(body).encode("utf-8")

        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))

        if cookie:
            self.send_header("Set-Cookie", cookie)

        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):

        if self.server.server_port == 8444:
            if self.path != "/whoami":
                self.reply(404, {"error": "Not found"})
                return

            certificate = self.connection.getpeercert()
            subject = certificate.get("subject", ())
            cn = next(
                (value for group in subject for field, value in group
                 if field == "commonName"),
                ""
            )

            self.reply(200, cn.encode("utf-8"), "text/plain")
            return

        if self.path == "/":
            self.reply(200, {"message": "HTTPS server running"})

        elif self.path == "/me":
            cookies = SimpleCookie()

            try:
                cookies.load(self.headers.get("Cookie", ""))
                token = cookies["session"].value if "session" in cookies else None
            except Exception:
                token = None

            with lock:
                user = sessions.get(token)

            if user is None:
                self.reply(401, {"error": "Unauthorized"})
            else:
                self.reply(200, {"user": user})

        else:
            self.reply(404, {"error": "Not found"})

    def do_POST(self):

        if self.server.server_port != 8443 or self.path != "/login":
            self.reply(404, {"error": "Not found"})
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))
            data = json.loads(self.rfile.read(length).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            self.reply(400, {"error": "Invalid JSON"})
            return

        if not isinstance(data, dict):
            self.reply(400, {"error": "Invalid JSON"})
            return

        user = data.get("user")

        if not isinstance(user, str) or not user or data.get("password") != "netsec":
            self.reply(401, {"error": "Unauthorized"})
            return

        token = secrets.token_urlsafe(32)

        with lock:
            sessions[token] = user

        self.reply(
            200,
            {"user": user},
            cookie=f"session={token}; Path=/; Secure; HttpOnly; SameSite=Lax"
        )

def start_server(port, client_auth=False):
    server = ThreadingHTTPServer((HOST, port), Handler)

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certfile=str(CERT), keyfile=str(KEY))

    if client_auth:
        context.load_verify_locations(cafile=str(CA))
        context.verify_mode = ssl.CERT_REQUIRED

    server.socket = context.wrap_socket(server.socket, server_side=True)
    return server


if __name__ == "__main__":
    if not CA.exists():
        raise FileNotFoundError("ca.crt not found")

    create_certificate()

    server_https = start_server(8443)
    server_mtls = start_server(8444, client_auth=True)

    threading.Thread(
        target=server_https.serve_forever,
        daemon=True
    ).start()

    print("HTTPS attivo sulla porta 8443")
    print("mTLS attivo sulla porta 8444")

    try:
        server_mtls.serve_forever()
    except KeyboardInterrupt:
        print("Server fermati")
    finally:
        server_https.shutdown()
        server_https.server_close()
        server_mtls.server_close()
