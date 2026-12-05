import subprocess
from pathlib import Path

tshark = r"C:\Program Files\Wireshark\tshark.exe"
pcap = Path(__file__).with_name("capture-6 (5).pcap")

filtro = (
    "btle.access_address == 0xe8d59fc2 "
    "&& btatt.opcode == 0x1b "
    "&& btatt.handle == 0x002e"
)

risultato = subprocess.run(
    [tshark, "-r", str(pcap), "-Y", filtro,
     "-T", "fields", "-e", "btatt.value"],
    capture_output=True,
    text=True,
    check=True
)

frammenti = {}
duplicati = 0

for riga in risultato.stdout.splitlines():
    if not riga.strip():
        continue

    dati = bytes.fromhex(riga.replace(":", ""))

    seq = int.from_bytes(dati[:2], "little")

    testo = dati[2:]

    if seq in frammenti:
        duplicati += 1
        if frammenti[seq] != testo:
            raise ValueError(f"Duplicato discordante: {seq}")

    frammenti[seq] = testo

log = b"".join(
    frammenti[seq] for seq in sorted(frammenti)
)

print("Frammenti unici:", len(frammenti))
print("Duplicati:", duplicati)
print("\nLOG RICOSTRUITO:\n")
print(log.decode("utf-8"))
