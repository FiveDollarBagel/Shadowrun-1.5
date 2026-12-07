"""Read-only map label from the same native catalog used by launcher presence.
Called at final checkpoint, never per-frame. Failure affects display only.
"""
import struct

def read_map_name(mem,base):
    budget=[0]
    def read(p,n):
        budget[0]+=n
        if not 0x10000<=p<2**32 or n<=0 or n>4096 or p+n>2**32 or budget[0]>131072:raise ValueError('Map read limit')
        data=mem.read(p,n)
        if len(data)!=n:raise ValueError('Short map read')
        return data
    def u(data,offset=0):return struct.unpack_from('<I',data,offset)[0]
    def word(p):return u(read(p,4))
    def text(p,wide=False):
        step=2 if wide else 1;raw=bytearray()
        if wide and p&1:raise ValueError('Unaligned map label')
        for _ in range(260):
            piece=read(p+len(raw),step)
            if piece==bytes(step):return raw.decode('utf-16-le' if wide else 'ascii')
            raw.extend(piece)
        raise ValueError('Map text limit')
    selected=word(base+0x153f4f0);key=text(selected)
    game=word(base+0xe7905c);refs=word(game+0x24);count=word(game+0x28)
    if not 0<count<=64:raise ValueError('Map catalog limit')
    handles=read(refs,count*4);matches=[]
    for i in range(count):
        h=u(handles,i*4);slot=base+0xde8cf0+(h&65535)*8;entry=read(slot,8)
        if u(entry,4)!=h:continue
        obj=u(entry);v=read(obj,0x38)
        if u(v)!=base+0xb21a54:continue
        a,b,c=[text(u(v,o)) for o in (0x2c,0x30,0x34)]
        resource=a+':'+b+(':'+c if c.strip() else '')
        if resource!=key:continue
        label=text(u(v,0x24)^0xaaaaaaaa,True)
        if not label or len(label)>100 or any(ord(x)<32 for x in label):raise ValueError('Invalid map label')
        if read(slot,8)!=entry or read(obj,0x38)!=v:raise ValueError('Map changed')
        matches.append(label)
    if len(matches)!=1 or word(base+0x153f4f0)!=selected or text(selected)!=key or word(base+0xe7905c)!=game or word(game+0x24)!=refs or word(game+0x28)!=count or read(refs,count*4)!=handles:raise ValueError('Unstable map catalog')
    return key,matches[0]
