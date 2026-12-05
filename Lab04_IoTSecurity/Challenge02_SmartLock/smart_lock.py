import socket
import struct
import zlib

KEY = bytes([0x07, 0x74, 0x87, 0x66, 0x25, 0x56, 0xba, 0x33, 0xf9, 0x9e, 0xdc])

COMMAND_HANDLE = 0x0043

OP_UNLOCK = 0x01

HOST = "0.0.0.0"
PORT = 9101


def xor_bytes(data, key):
    out = bytearray()
    for i in range(len(data)):
        out.append(data[i] ^ key[i % len(key)])
    return bytes(out)


def build_frame(counter, challenge):
    counter_bytes = struct.pack('<H', counter)
    plain = bytes([OP_UNLOCK]) + counter_bytes + challenge
    crc = zlib.crc32(plain) & 0xFFFFFFFF
    plain = plain + struct.pack('<I', crc)
    return xor_bytes(plain, KEY)


def main():
    counter = 900

    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((HOST, PORT))
    s.listen(5)
    print("in ascolto su", PORT)

    while True:
        conn, addr = s.accept()
        print("connessione da", addr)

        line = conn.recv(1024).decode().strip()
        print("ricevuto:", line)

        parts = line.split()
        challenge_hex = parts[2]
        challenge = bytes.fromhex(challenge_hex)

        frame = build_frame(counter, challenge)
        risposta = "WRITE 0x%04x %s\n" % (COMMAND_HANDLE, frame.hex())
        print("invio:", risposta.strip())
        conn.send(risposta.encode())

        status = conn.recv(1024).decode().strip()
        print("status:", status)

        counter = counter + 1
        conn.close()


if __name__ == '__main__':
    main()
