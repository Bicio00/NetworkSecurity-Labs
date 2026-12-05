import socketserver
import threading

HOST = "0.0.0.0"
PORT = 9001

store = {}
lock = threading.Lock()


class TCPHandler(socketserver.StreamRequestHandler):

    def handle(self):
        while True:
            data = self.rfile.readline()

            if not data:
                break

            try:
                command = data.decode("ascii").rstrip("\r\n")
                response = self.process_command(command)
            except UnicodeDecodeError:
                response = "ERR"

            self.wfile.write((response + "\n").encode("ascii"))

    def process_command(self, command):

        if command == "PING":
            return "PONG"

        elif command.startswith("ECHO "):
            return command[5:]

        elif command.startswith("SET "):
            parts = command.split(" ", 2)

            if len(parts) != 3:
                return "ERR"

            key = parts[1]
            value = parts[2]

            if not key or not value:
                return "ERR"

            with lock:
                store[key] = value

            return "OK"

        elif command.startswith("GET "):
            key = command[4:]

            if not key or " " in key:
                return "ERR"

            with lock:
                return store.get(key, "NOT_FOUND")

        else:
            return "ERR"


class TCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":

    with TCPServer((HOST, PORT), TCPHandler) as server:
        print("Server TCP in ascolto sulla porta", PORT)

        server.serve_forever()
