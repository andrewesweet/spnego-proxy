"""far_side.py PORT: a name server on 127.0.0.1:53 whose only service is a KDC at PORT, and three
bad ports. Prints their variables for kdc_tests.blood once it answers."""
import random
import socket
import struct
import sys
import threading
import time

SRV, A, AAAA = 33, 1, 28


def name(text):
    return b"".join(bytes([len(p)]) + p.encode() for p in text.split(".") if p) + b"\0"


def record(kind, body):
    return b"\xc0\x0c" + struct.pack(">HHIH", kind, 1, 30, len(body)) + body


def read_name(query):
    at, labels = 12, []
    while query[at]:
        labels.append(query[at + 1 : at + 1 + query[at]].decode())
        at += query[at] + 1
    return ".".join(labels), at + 5


def answer(server, query, client, port):
    asked, end = read_name(query)
    kind = struct.unpack(">H", query[end - 4 : end - 2])[0]
    if "SILENT" in asked:
        return
    records = []
    if asked.startswith("slow-"):
        time.sleep(int(asked[5:].split(".")[0]) / 1000)
    if kind == SRV and asked == "_kerberos._tcp.TEST.LOCAL":
        records = [record(SRV, struct.pack(">HHH", *r) + name("localhost")) for r in ((20, 0, port), (10, 0, dead))]
    if kind == A and (asked == "localhost" or asked.startswith("slow-")):
        records = [record(A, bytes([127, 0, 0, 1]))]
    code = 0 if records or kind == AAAA else 3
    head = query[:2] + struct.pack(">HHHHH", 0x8180 | code, 1, len(records), 0, 0)
    server.sendto(head + query[12:end] + b"".join(records), client)


def names(server, port):
    while True:
        query, client = server.recvfrom(1500)
        threading.Thread(target=answer, args=(server, query, client, port), daemon=True).start()


def drop_requests(listener):
    while True:
        c, _ = listener.accept()
        with c:
            packet(c)


def packet(c):
    head = c.recv(4, socket.MSG_WAITALL)
    return head + c.recv(struct.unpack(">I", head)[0], socket.MSG_WAITALL)


def mangle(listener, port):
    """Passes requests on to the KDC. Three of four answers come back with one to three wrong bytes."""
    luck = random.Random(5701)
    while True:
        c, _ = listener.accept()
        with c, socket.create_connection(("127.0.0.1", port)) as kdc:
            kdc.sendall(packet(c))
            reply = bytearray(packet(kdc))
            for _ in range(luck.randrange(4)):
                reply[luck.randrange(4, len(reply))] = luck.randrange(256)
            c.sendall(reply)


server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
server.bind(("127.0.0.1", 53))
unheard = socket.socket()
unheard.bind(("127.0.0.1", 0))
dead = unheard.getsockname()[1]
listener = socket.create_server(("127.0.0.1", 0))
threading.Thread(target=names, args=(server, int(sys.argv[1])), daemon=True).start()
mangling = socket.create_server(("127.0.0.1", 0))
threading.Thread(target=mangle, args=(mangling, int(sys.argv[1])), daemon=True).start()
print(f"KDC_DEAD={dead} KDC_DROPPING={listener.getsockname()[1]} KDC_MANGLING={mangling.getsockname()[1]}", flush=True)
drop_requests(listener)
