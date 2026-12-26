import socket, sys, threading
port=int(sys.argv[1])
srv=socket.socket(); srv.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
srv.bind(('127.0.0.1',port)); srv.listen(256)
def handle(c):
    try:
        while True:
            d=c.recv(65536)
            if not d: break
            c.sendall(d)
    finally:
        c.close()
while True:
    try: c,a=srv.accept()
    except Exception: break
    threading.Thread(target=handle,args=(c,),daemon=True).start()
