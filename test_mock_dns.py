import socket,struct,random,threading
def nm(n): return b''.join(bytes([len(x)])+x.encode() for x in n.split('.'))+b'\0'
def serve(port,evil):
    s=socket.socket(2,2); s.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,4<<20); s.bind(('127.0.0.1',port))
    while True:
        d,a=s.recvfrom(512); i=12; l=[]
        while d[i]: l.append(d[i+1:i+1+d[i]].decode()); i+=1+d[i]
        q='.'.join(l); ips=[]; cn=None; rc=0
        if q=='real.big.example.com': ips=['10.9.9.9']
        elif q=='api.example.com': ips=['10.0.0.1']
        elif q=='www.example.com': cn,ips='lb.host.net',['9.9.9.9']
        elif q=='real.dev.example.com': ips=['10.0.0.2']
        elif q=='dev.example.com': ips=['10.0.0.3']
        elif q.endswith('.dev.example.com'): rc=3
        elif q=='1.xx.example.com': ips=['10.0.0.4']
        elif q.endswith('.1.xx.example.com'): ips=['5.5.5.5']
        elif q.endswith('.xx.example.com'): rc=3
        elif q.endswith('.test.example.com'): ips=[f'7.7.7.{random.randint(1,6)}']   # rotating IPs
        elif q.endswith('.c.example.com'): cn,ips='park.cdn.net',['8.1.1.1']
        elif q.endswith('.example.com'): ips=['6.6.6.6']
        else: rc=3
        if evil and ips: ips=[f'173.1.{random.randint(0,255)}.{random.randint(1,254)}']  # different view
        if q=='broken.example.com':
            qt=d[i+2]
            cn,ips,rc=('dead.target.net',[],0) if qt==5 else (None,[],2)
        an=[]
        if cn: an.append(b'\xc0\x0c'+struct.pack('>HHIH',5,1,60,len(nm(cn)))+nm(cn))
        for ip in ips: an.append((nm(cn) if cn else b'\xc0\x0c')+struct.pack('>HHIH',1,1,60,4)+socket.inet_aton(ip))
        s.sendto(d[:2]+struct.pack('>HHHHH',0x8180|rc,1,len(an),0,0)+d[12:i+5]+b''.join(an),a)
threading.Thread(target=serve,args=(5301,False),daemon=True).start()
serve(5302,True)
