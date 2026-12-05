from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qs
import json
import threading

HOST = "0.0.0.0"
PORT = 8080

notes = {}
next_id = 1
lock = threading.Lock()


class HTTPHandler(BaseHTTPRequestHandler):

    protocol_version = "HTTP/1.1"

    def send_json(self, status, data):
        body = json.dumps(data).encode("utf-8")

        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path

        if path == "/":
            self.send_json(200, {"message": "Server running"})

        elif path == "/echo":
            params = parse_qs(
                urlsplit(self.path).query,
                keep_blank_values=True
            )

            if "msg" not in params:
                self.send_json(400, {"error": "Missing msg"})
                return

            message = params["msg"][0]
            self.send_json(200, {"msg": message})

        elif path.startswith("/notes/"):
            note_id = path.split("/")[-1]

            if not note_id.isdigit():
                self.send_json(404, {"error": "Not found"})
                return

            note_id = int(note_id)

            with lock:
                note = notes.get(note_id)

            if note is None:
                self.send_json(404, {"error": "Not found"})
            else:
                self.send_json(200, {
                    "id": note_id,
                    "text": note
                })

        else:
            self.send_json(404, {"error": "Not found"})

    def do_POST(self):
        global next_id

        path = urlsplit(self.path).path

        if path != "/notes":
            self.send_json(404, {"error": "Not found"})
            return

        content_type = self.headers.get("Content-Type", "")
        content_type = content_type.split(";")[0].strip().lower()

        if content_type != "application/json":
            self.send_json(415, {"error": "Unsupported Media Type"})
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length)
            data = json.loads(body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            self.send_json(400, {"error": "Invalid JSON"})
            return

        if not isinstance(data, dict) or not isinstance(data.get("text"), str):
            self.send_json(400, {"error": "Missing text"})
            return

        with lock:
            note_id = next_id
            next_id += 1
            notes[note_id] = data["text"]

        self.send_json(201, {"id": note_id})

    def do_DELETE(self):
        path = urlsplit(self.path).path

        if not path.startswith("/notes/"):
            self.send_json(404, {"error": "Not found"})
            return

        note_id = path.split("/")[-1]

        if not note_id.isdigit():
            self.send_json(404, {"error": "Not found"})
            return

        note_id = int(note_id)

        with lock:
            exists = note_id in notes

            if exists:
                del notes[note_id]

        if exists:
            self.send_response(204)
            self.send_header("Content-Length", "0")
            self.end_headers()
        else:
            self.send_json(404, {"error": "Not found"})

    def do_PUT(self):
        path = urlsplit(self.path).path

        if path == "/notes" or path.startswith("/notes/"):
            self.send_json(405, {"error": "Method Not Allowed"})
        else:
            self.send_json(404, {"error": "Not found"})


if __name__ == "__main__":
    server = ThreadingHTTPServer((HOST, PORT), HTTPHandler)

    print("Server HTTP in ascolto sulla porta", PORT)

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.server_close()
