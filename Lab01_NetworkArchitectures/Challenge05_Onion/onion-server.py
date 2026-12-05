from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import subprocess
import threading
import time
import re

HOST = "0.0.0.0"
ONION_PORT = 8081
VPN_PORT = 8090

PROJECT = Path(__file__).resolve().parent
TOR_BUNDLE = Path.home() / "NetSecTorBundle"
TOR_HOME = Path.home() / "NetSecTor"

ONION_DIR = TOR_HOME / "onion_service"
DATA_DIR = TOR_HOME / "data"
AUTH_DIR = ONION_DIR / "authorized_clients"

last_token = b""
lock = threading.Lock()


class OnionHandler(BaseHTTPRequestHandler):

    def send_text(self, status, text):
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(text)))
        self.end_headers()
        self.wfile.write(text)

    def do_GET(self):
        if self.server.server_port == ONION_PORT and self.path == "/":
            self.send_text(200, b"Onion service running")

        elif self.server.server_port == VPN_PORT and self.path == "/claim":
            with lock:
                token = last_token

            self.send_text(200, token)

        else:
            self.send_text(404, b"Not found")

    def do_POST(self):
        global last_token

        if self.server.server_port != ONION_PORT or self.path != "/claim":
            self.send_text(404, b"Not found")
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length < 0 or length > 1000000:
                raise ValueError
        except ValueError:
            self.send_text(400, b"Invalid request")
            return

        token = self.rfile.read(length)

        with lock:
            last_token = token

        self.send_text(200, b"OK")


def setup_tor():
    auth_file = PROJECT / "netsec.auth"

    if not auth_file.exists():
        raise FileNotFoundError("netsec.auth not found")

    auth = auth_file.read_text(encoding="utf-8-sig").strip()

    if not re.fullmatch(r"descriptor:x25519:[A-Z2-7]{52}", auth, re.I):
        raise ValueError("Invalid netsec.auth format")

    DATA_DIR.mkdir(parents=True, exist_ok=True)
    AUTH_DIR.mkdir(parents=True, exist_ok=True)

    (AUTH_DIR / "netsec.auth").write_text(
        auth + "\n", encoding="ascii"
    )

    torrc = TOR_HOME / "torrc"

    config = (
        f'DataDirectory "{DATA_DIR.as_posix()}"\n'
        f'HiddenServiceDir "{ONION_DIR.as_posix()}"\n'
        f'HiddenServiceVersion 3\n'
        f'HiddenServicePort 80 127.0.0.1:{ONION_PORT}\n'
        f'SocksPort 0\n'
    )

    torrc.write_text(config, encoding="utf-8")

    tor_exe = next(TOR_BUNDLE.rglob("tor.exe"), None)

    if tor_exe is None:
        raise FileNotFoundError(
            "tor.exe not found"
        )

    return tor_exe, torrc


if __name__ == "__main__":
    tor_exe, torrc = setup_tor()

    onion_server = ThreadingHTTPServer(
        ("127.0.0.1", ONION_PORT), OnionHandler
    )

    vpn_server = ThreadingHTTPServer(
        (HOST, VPN_PORT), OnionHandler
    )

    threading.Thread(
        target=onion_server.serve_forever, daemon=True
    ).start()

    threading.Thread(
        target=vpn_server.serve_forever, daemon=True
    ).start()

    print("Server onion locale attivo sulla porta 8081")
    print("Server VPN attivo sulla porta 8090")

    tor_process = subprocess.Popen(
        [str(tor_exe), "-f", str(torrc)],
        cwd=str(tor_exe.parent)
    )

    hostname_file = ONION_DIR / "hostname"
    address_printed = False

    try:
        while tor_process.poll() is None:
            if hostname_file.exists() and not address_printed:
                onion_address = hostname_file.read_text().strip()
                print("\nIndirizzo onion:", onion_address)
                address_printed = True

            time.sleep(1)

        print("Tor terminato. Codice:", tor_process.returncode)

    except KeyboardInterrupt:
        print("Chiusura server")

    finally:
        if tor_process.poll() is None:
            tor_process.terminate()

        onion_server.shutdown()
        vpn_server.shutdown()

        onion_server.server_close()
        vpn_server.server_close()
