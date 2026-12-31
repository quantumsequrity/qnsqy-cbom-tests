import base64,struct,sys
d=base64.b64decode(''.join(l.strip() for l in open(sys.argv[1]) if '---' not in l))
i=15
def st():
    global i
    n=struct.unpack('>I',d[i:i+4])[0]; v=d[i+4:i+4+n]; i+=4+n; return v
st();st();st();i+=4;st();p=st()
d=p;i=8
st();st();st();k=st().lstrip(b'\0')
print(len(k), 'top bit set' if k[0]&128 else 'top bit clear')
