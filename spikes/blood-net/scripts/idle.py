import socket, sys, time, threading
port=int(sys.argv[1]); pid=int(sys.argv[2]); n=int(sys.argv[3]); timeout=float(sys.argv[4]) if len(sys.argv)>4 else 1.5
def stat():
    st=open(f'/proc/{pid}/status').read()
    rss=[l for l in st.splitlines() if l.startswith('VmRSS')][0].strip()
    thr=[l for l in st.splitlines() if l.startswith('Threads')][0].strip()
    return rss, thr
socks=[]
t0=time.time()
for i in range(n):
    socks.append(socket.create_connection(('127.0.0.1',port),timeout=5))
print('opened', n, 'in', round(time.time()-t0,2), 's')
time.sleep(1.0)
print('idle', stat())
results=[0]*n
def ping(i,s):
    try:
        s.settimeout(timeout)
        s.sendall(b'ping')
        d=b''
        while len(d)<4:
            x=s.recv(4-len(d))
            if not x: break
            d+=x
        results[i]=1 if d==b'ping' else 0
    except Exception:
        results[i]=0
t0=time.time(); ths=[]
for i,s in enumerate(socks):
    th=threading.Thread(target=ping,args=(i,s)); th.start(); ths.append(th)
    if len(ths)>=200 or i==n-1:
        for th in ths: th.join()
        ths=[]
print('replies', sum(results), '/', n, 'in', round(time.time()-t0,2), 's')
print('after', stat())
for s in socks:
    try: s.close()
    except Exception: pass
