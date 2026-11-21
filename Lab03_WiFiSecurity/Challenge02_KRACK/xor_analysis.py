from pathlib import Path
import struct
import re

#Read the capture and the known plaintext
pcap = Path("capture-6 (2).pcap").read_bytes()
form = Path("expense-form.txt").read_bytes()


def read_packet(number):
    offset = 24

    for _ in range(number):
        length = struct.unpack_from("<I", pcap, offset + 8)[0]
        start = offset + 16
        packet = pcap[start:start + length]
        offset = start + length

    return packet


def extract_ccmp(number):
    packet = read_packet(number)

    radiotap_length = int.from_bytes(packet[2:4], "little")
    start = radiotap_length + 24

    header = packet[start:start + 8]

    #Extract the CCMP Packet Number
    pn = int.from_bytes(bytes([
        header[7], header[6], header[5],
        header[4], header[1], header[0]
    ]), "big")

    #Remove the CCMP header and the 8-byte MIC
    ciphertext = packet[start + 8:-8]

    return pn, ciphertext


#Extract the two packets with the same PN
pn290, cipher290 = extract_ccmp(290)
pn479, cipher479 = extract_ccmp(479)

print("Packet 290 PN:", pn290)
print("Packet 479 PN:", pn479)

if pn290 != pn479:
    raise ValueError("Packet Numbers do not match")


#Skip the 48-byte LLC, IP and TCP headers
payload290 = cipher290[48:]
payload479 = cipher479[48:]

if len(payload290) != len(form):
    raise ValueError("Form size does not match")


#Recover the keystream using the known plaintext
keystream = bytes(
    a ^ b for a, b in zip(payload290, form)
)

#Decrypt the second packet using the same keystream
plaintext = bytes(
    a ^ b for a, b in zip(payload479, keystream)
)

print("\nRecovered message:\n")
print(plaintext.decode("utf-8", errors="replace"))


#Search for the flag in the decrypted message
flag = re.search(rb"netsec\{[^}]+\}", plaintext)

if flag:
    print("\nFlag:", flag.group().decode())
else:
    print("\nFlag not found")