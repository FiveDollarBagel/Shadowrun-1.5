"""Passive Linux IPv4/UDP metadata capture, restricted to the RI3 test identity.
Never sends packets or retains packet contents, admission proofs or chat text.
"""
import collections,hashlib,socket,struct,time

def peer_id(sid,tag):
    value=0xcbf29ce484222325
    identity=sid+b'\x02'+struct.pack('<I',tag)+b'\x01'+bytes(0x80+i+(tag&31) for i in range(20))
    for byte in identity:value=((value^byte)*0x100000001b3)&0xffffffffffffffff
    return value

def decode(packet,interface,packet_type,tag,ports=(11000,11010)):
    # SOCK_DGRAM AF_PACKET starts at the IP header, without Ethernet framing.
    if interface=='lo' and packet_type!=4:return None # keep one loopback copy
    if len(packet)<28 or packet[0]>>4!=4 or packet[9]!=17:return None
    ihl=(packet[0]&15)*4;total=struct.unpack_from('>H',packet,2)[0]
    if ihl<20 or total>len(packet) or total<ihl+8:return None
    if struct.unpack_from('>H',packet,6)[0]&0x3fff:return None # fragmented
    sport,dport,length=struct.unpack_from('>HHH',packet,ihl)
    if not ({sport,dport}&({3075}|set(ports))) or length<8 or ihl+length>total:return None
    payload=packet[ihl+8:ihl+length]
    row={'interface':interface,'packet_type':packet_type,
         'source':socket.inet_ntoa(packet[12:16])+':'+str(sport),
         'destination':socket.inet_ntoa(packet[16:20])+':'+str(dport),'udp_bytes':length-8}
    if payload.startswith(b'SR76'):
        if len(payload)<44 or payload[4]!=1 or payload[42:44]!=b'\0\0':return None
        typ=payload[5];sid=payload[8:16]
        source,dest=struct.unpack_from('>QQ',payload,16)
        src_port,dst_port,seq,n=struct.unpack_from('>HHIH',payload,32)
        if n!=len(payload)-44:return None
        host=peer_id(sid,tag);clients={peer_id(sid,0x20000000):'pc',peer_id(sid,0x20000001):'laptop'}
        labels={host:'test-server',**clients}
        if typ==1:
            if source not in labels:return None
        elif typ==3:
            if host not in (source,dest):return None # exclude public-server game traffic
        else:return None
        row.update(kind='relay',frame_type=typ,session=sid.hex(),
                   source_peer='%016x'%source,destination_peer='%016x'%dest,
                   source_label=labels.get(source,'other'),destination_label=labels.get(dest,'other'),
                   logical_source_port=src_port,logical_destination_port=dst_port,sequence=seq)
        payload=payload[44:]
    elif sport not in ports and dport not in ports:return None
    else:row['kind']='direct-test-port'
    if payload.startswith(b'RHP1'):
        # Never store a fingerprint or bytes of proof/challenge/nonce/token data.
        row['control']='admission'
        if len(payload)==112:
            row['operation']=payload[5]
            row['account_id']='%016x'%struct.unpack_from('<Q',payload,96)[0]
    elif payload:
        row['payload_type']=payload[0]
        row['payload_bytes']=len(payload)
        row['payload_fingerprint']=hashlib.sha256(payload).hexdigest()[:24]
    return row

class Observer:
    def __init__(self,tag,ports=(11000,11010)):
        self.ports=tuple(ports)
        self.tag=tag;self.started=time.monotonic();self.events=collections.deque(maxlen=30000);self.prefix=[];self.prefix_limit=20000;self.event_count=0;self.controls=[]
        self.counts=collections.Counter();self.truncated=False;self.closed=False
        # ETH_P_ALL includes outgoing copies; decode filters IPv4/UDP.
        self.sock=socket.socket(socket.AF_PACKET,socket.SOCK_DGRAM,socket.htons(0x0003))
        try:
            self.sock.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,4*1024*1024)
            self.sock.setblocking(False)
        except BaseException:self.sock.close();raise
    def fileno(self):return self.sock.fileno()
    def drain(self):
        # Bound each poll so packet traffic cannot starve stop/runtime checks.
        deadline=time.monotonic()+0.025
        for _ in range(4096):
            try:packet,address=self.sock.recvfrom(65535)
            except BlockingIOError:break
            row=decode(packet,address[0],address[2],self.tag,self.ports)
            if row is not None:
                row['elapsed_ms']=round((time.monotonic()-self.started)*1000)
                self.counts[row.get('control',row['kind'])]+=1
                self.event_count+=1;row['capture_index']=self.event_count
                if len(self.prefix)<self.prefix_limit:self.prefix.append(row)
                else:
                    if len(self.events)==self.events.maxlen:self.truncated=True
                    self.events.append(row)
                if row.get('control')=='admission' and len(self.controls)<2000:self.controls.append(row)
            if time.monotonic()>=deadline:break
    def finish(self):
        if self.closed:return {'error':'observer already closed'}
        stats={}
        try:
            self.drain()
            try:
                received,dropped=struct.unpack('II',self.sock.getsockopt(263,6,8)) # SOL_PACKET/PACKET_STATISTICS
                stats={'kernel_packets':received,'kernel_drops':dropped}
            except OSError:stats={'kernel_stats_unavailable':True}
            return {'format':'RI4a-metadata-v1','owner_tag':'%08x'%self.tag,
                    'duration_ms':round((time.monotonic()-self.started)*1000),
                    'counts':dict(self.counts),'truncated':self.truncated,
                    **stats,'retention':'first-20000-and-last-30000',
                    'omitted_middle_events':self.event_count-len(self.prefix)-len(self.events),
                    'events':self.prefix+list(self.events),'admission_events':self.controls}
        finally:self.sock.close();self.closed=True
