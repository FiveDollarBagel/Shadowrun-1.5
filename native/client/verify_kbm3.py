#!/usr/bin/env python3
"""Emulate compiled production logic with explicit Windows/game API stubs.
Usage: verify_kbm3.py Shadowrun.exe candidate.dll baseline.dll probe.dll
Requires pefile, capstone, unicorn. This is NOT a Windows/gameplay test.
"""
import struct, sys, re, hashlib
from pathlib import Path
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from unicorn import Uc, UC_ARCH_X86, UC_MODE_32, UC_HOOK_CODE
from unicorn import x86_const as X

gamepath, candidatepath, baselinepath, probepath = map(Path, sys.argv[1:])
game, candidate, baseline = [pefile.PE(str(p)) for p in (gamepath,candidatepath,baselinepath)]
assert hashlib.sha256(gamepath.read_bytes()).hexdigest()=='c03c4e4e5b04ed972b013b5a124c8e37b339b5c58a1ae82ff1f2c0df95e6d567'
assert candidate.FILE_HEADER.Machine==0x14c and candidate.OPTIONAL_HEADER.Magic==0x10b
assert candidate.OPTIONAL_HEADER.DllCharacteristics&0x140==0x140
assert not hasattr(candidate,'DIRECTORY_ENTRY_IMPORT')
exports=lambda p:{(s.ordinal,s.name) for s in p.DIRECTORY_ENTRY_EXPORT.symbols}
assert exports(candidate)==exports(baseline) and len(exports(candidate))==223
gi=game.get_memory_mapped_image()
for rva,sig in [(0x3c5390,'a17c7b270183ec08'),(0x37e2a0,'83ec088b811c010000'),
                (0x3d8700,'568bf1f30f1086d00c0000'),(0x542bc0,'83ec08568bf1')]:
    assert gi[rva:rva+len(bytes.fromhex(sig))]==bytes.fromhex(sig)
print('PASS: exact supplied executable; native signatures; x86 ASLR/DEP; no imports; all 223 exports')
md=Cs(CS_ARCH_X86,CS_MODE_32)
GPR=[X.UC_X86_REG_EAX,X.UC_X86_REG_EBX,X.UC_X86_REG_ECX,X.UC_X86_REG_EDX,
     X.UC_X86_REG_ESI,X.UC_X86_REG_EDI,X.UC_X86_REG_EBP,X.UC_X86_REG_ESP,X.UC_X86_REG_EFLAGS]
SIMD=[getattr(X,f'UC_X86_REG_XMM{i}') for i in range(8)]
FP=[getattr(X,f'UC_X86_REG_FP{i}') for i in range(8)]
FPC=[X.UC_X86_REG_FPCW,X.UC_X86_REG_FPSW,X.UC_X86_REG_FPTAG,X.UC_X86_REG_MXCSR]
def u32(uc,a):return struct.unpack('<I',uc.mem_read(a,4))[0]
def w32(uc,a,v):uc.mem_write(a,struct.pack('<I',v&0xffffffff))
PE_CACHE={}
def map_pe(uc,path,base):
    if (str(path),base) not in PE_CACHE:
        p=pefile.PE(str(path));p.relocate_image(base)
        PE_CACHE[str(path),base]=(p,p.get_memory_mapped_image())
    p,image=PE_CACHE[str(path),base]
    uc.mem_map(base,(p.OPTIONAL_HEADER.SizeOfImage+4095)&~4095)
    uc.mem_write(base,image);return p,image

# Compare the actual shipping wrapper against the native displaced instructions.
checks=0
for gb,db in [(0x400000,0x10000000),(0x800000,0x18000000)]:
    cp=pefile.PE(str(candidatepath));cp.relocate_image(db);ci=cp.get_memory_mapped_image()
    wrappers=[]
    for m in re.finditer(re.escape(bytes.fromhex('9c6089e381ec1002000083e4f00fae0424dbe3fc53e8')),ci):
        ins=list(md.disasm(ci[m.start():m.start()+80],db+m.start()))
        # The new wrapper replays MOV EAX,[absolute], dereference, SUB ESP,8.
        if any(i.mnemonic=='sub' and i.op_str=='esp, 8' for i in ins):wrappers.append(ins)
    assert len(wrappers)==1,len(wrappers)
    ins=wrappers[0];start=ins[0].address
    observer=int(next(i.op_str for i in ins if i.mnemonic=='call'),16)
    global_addr=int(next(i.op_str.split('[')[1][:-1] for i in ins if i.mnemonic=='mov' and i.op_str.startswith('eax, dword ptr [')),16)
    cont_addr=int(next(i.op_str.split('[')[1][:-1] for i in ins if i.mnemonic=='jmp' and i.op_str.startswith('dword ptr [')),16)
    for flags in [0x202,0x647,0x683,0x203]:
        states=[]
        for patched in [False,True]:
            uc=Uc(UC_ARCH_X86,UC_MODE_32);map_pe(uc,gamepath,gb);map_pe(uc,candidatepath,db)
            uc.mem_map(0x20000000,0x20000);uc.mem_map(0x30000000,0x10000)
            esp=0x20018000;vals=[0xabcdef11,0x45678912,0x30001000,0x24681357,0x30005000,0x76543210,0x34567890,esp,flags]
            for r,v in zip(GPR,vals):uc.reg_write(r,v)
            for i,r in enumerate(SIMD):uc.reg_write(r,(0x1234567890abcdef<<64)|i+7)
            for i,r in enumerate(FP):uc.reg_write(r,(0x8000000000000000+i,0x3fff))
            for r,v in zip(FPC,[0x27f,0,0,0x3f80]):uc.reg_write(r,v)
            uc.mem_write(esp,struct.pack('<4I',gb+0x36db23,0,0,1))
            w32(uc,gb+0xe77b7c,0x30008000);w32(uc,global_addr,gb+0xe77b7c);w32(uc,cont_addr,gb+0x3c5398)
            hits=[]
            def intercept(u,a,size,_):
                if a==gb+0x3c5398:hits.append(a);u.emu_stop();return
                if patched and a==observer:
                    sp=u.reg_read(X.UC_X86_REG_ESP);saved=u32(u,sp+4)
                    expected=[vals[5],vals[4],vals[6],esp-4,vals[1],vals[3],vals[2],vals[0],flags]
                    assert list(struct.unpack('<9I',u.mem_read(saved,36)))==expected
                    assert not u.reg_read(X.UC_X86_REG_EFLAGS)&0x400
                    for r in (GPR[0],GPR[2],GPR[3]):u.reg_write(r,0xdeadbeef)
                    for r in SIMD:u.reg_write(r,0)
                    for r in FP:u.reg_write(r,(0,0))
                    for r,v in zip(FPC,[0x37f,0,0xffff,0x1f80]):u.reg_write(r,v)
                    u.reg_write(X.UC_X86_REG_EFLAGS,0x202)
                    u.reg_write(X.UC_X86_REG_EIP,u32(u,sp));u.reg_write(X.UC_X86_REG_ESP,sp+4)
            uc.hook_add(UC_HOOK_CODE,intercept)
            uc.emu_start(start if patched else gb+0x3c5390,0,count=1000)
            assert len(hits)==1
            states.append(([uc.reg_read(r) for r in GPR+SIMD+FP+FPC],bytes(uc.mem_read(esp,16))))
        assert states[0]==states[1],(hex(gb),flags)
        checks+=1
print(f'PASS: {checks} shipping-wrapper/native comparisons; relocation, GPR, flags/DF, x87/SSE, live stack')

class Fixture:
    def __init__(self,gb=0x400000):
        self.gb=gb;self.u=Uc(UC_ARCH_X86,UC_MODE_32)
        map_pe(self.u,gamepath,gb);self.pp,_=map_pe(self.u,probepath,0x10000000)
        self.u.mem_map(0x20000000,0x20000);self.u.mem_map(0x30000000,0x20000);self.u.mem_map(0x40000000,0x10000)
        self.stop=0x4000f000;self.keys=set();self.tick=1000;self.focus=0x1234;self.pad=[1167]*4
        self.dead=0;self.world_ok=1;self.cast_result=1;self.calls=[];self.config=b'';self.query_denied=[]
        self.apis={0x40000100:('keys',1),0x40000200:('tick',0),0x40000300:('focus',0),
                   0x40000400:('pad',2),0x40000500:('query',3),0x40000600:('config',6)}
        self.u.hook_add(UC_HOOK_CODE,self.hook)
        getaddr=0x10000000+next(s.address for s in self.pp.DIRECTORY_ENTRY_EXPORT.symbols if s.name==b'kbm2_test_address')
        self.a=[self.invoke(getaddr,[i]) for i in range(19)]
        for index,value in [(1,gb),(2,1),(3,0x40000100),(4,0x40000200),(5,0x40000300),(6,0x40000400),(7,0x40000500),(17,0x40000600)]:self.w(self.a[index],value)
        self.h=0x30001000;self.p=0x30003000;self.v=0x30005000;self.owner=0x30006000
        self.manager=0x30007000;self.ui=0x30008000;self.session=0x30009000;self.world=0x3000a000
        self.w(self.h,gb+0xb4b874);self.w(self.h+4,0x10001);self.w(self.h+0x11c,0x10002);self.w(self.h+0x690,0x10003)
        for i,obj in [(1,self.h),(2,self.p),(3,self.v),(4,self.owner)]:
            self.w(gb+0xde8cf0+i*8,obj);self.w(gb+0xde8cf4+i*8,0x10000+i)
        self.w(self.p+0x1c,0x10004);self.w(self.v+0x460,0x10001);self.byte(self.v+0x14,1)
        for offset,obj in [(0xe79680,self.manager),(0xe77b7c,self.ui),(0xe79fd8,self.session),(0xe7905c,self.world)]:self.w(gb+offset,obj)
        self.w(self.manager,gb+0xb39fc4);self.w(self.manager+0x50,self.focus);self.w(self.manager+0x30,5)
        self.w(self.manager+0x2c,0x3000b400)
        for i in range(5):
            addr=0x3000b500+i*0x100;self.w(0x3000b400+i*4,addr);self.w(addr,gb+(0xb3a02c if i==4 else 0xb3a084))
            if i==4:self.byte(addr+0x1d,1)
        self.w(0x3000b090,gb+0x1200);self.w(0x3000b0ac,gb+0x1300);self.w(self.world,0x3000b000);self.w(0x3000b0a8,gb+0x1000);self.w(0x3000b24c,gb+0x1100)
        for i in range(12):self.w(self.h+0x338+i*4,0xffffffff if i%4!=3 else 0)
        self.slots=bytes(self.u.mem_read(self.h+0x338,48))
    def w(self,a,v):w32(self.u,a,v)
    def byte(self,a,v):self.u.mem_write(a,bytes([v]))
    def ret(self,n,result):
        sp=self.u.reg_read(X.UC_X86_REG_ESP);self.u.reg_write(X.UC_X86_REG_EAX,result)
        self.u.reg_write(X.UC_X86_REG_EIP,u32(self.u,sp));self.u.reg_write(X.UC_X86_REG_ESP,sp+4+n*4)
    def hook(self,u,a,size,_):
        if a==self.stop:u.emu_stop();return
        sp=u.reg_read(X.UC_X86_REG_ESP)
        args=lambda n:[u32(u,sp+4+i*4) for i in range(n)]
        if a in self.apis:
            name,n=self.apis[a];v=args(n);result=0
            if name=='keys':result=0x8000 if v[0] in self.keys else 0
            elif name=='tick':result=self.tick
            elif name=='focus':result=self.focus
            elif name=='pad':result=self.pad[v[0]]
            elif name=='config':u.mem_write(v[3],self.config+b'\0');result=len(self.config)
            elif name=='query':
                for lo,length in [(self.gb,0x18b8000),(0x10000000,self.pp.OPTIONAL_HEADER.SizeOfImage),(0x20000000,0x20000),(0x30000000,0x20000)]:
                    if lo<=v[0]<lo+length and v[0] not in self.query_denied:
                        u.mem_write(v[1],struct.pack('<7I',lo,lo,4,length,0x1000,4,0x20000));result=28;break
            self.ret(n,result);return
        rel=a-self.gb
        if rel in (0x1200,0x1300):self.ret(0,int(rel==0x1300));return
        if rel in (0x1000,0x1100):self.ret(1,self.world_ok);return
        if rel==0x37e2a0:self.ret(0,self.dead);return
        if rel in (0x3d8700,0x542bc0):
            n=3 if rel==0x3d8700 else 1;v=args(n)
            assert u.reg_read(X.UC_X86_REG_ECX)==self.p
            if n==3:
                assert v[0]==self.owner and list(struct.unpack('<3I',u.mem_read(v[2],12)))==[0x7f7fffff]*3
            self.calls.append(('magic' if n==3 else 'throw',v[1] if n==3 else v[0]))
            self.ret(n,0xabcdee00|self.cast_result);return
    def invoke(self,address,args):
        sp=0x20018000;self.u.mem_write(sp,struct.pack('<'+'I'*(len(args)+1),self.stop,*args))
        self.u.reg_write(X.UC_X86_REG_ESP,sp);self.u.reg_write(X.UC_X86_REG_EFLAGS,0x202)
        self.u.emu_start(address,0,count=600000)
        assert self.u.reg_read(X.UC_X86_REG_EIP)==self.stop,hex(self.u.reg_read(X.UC_X86_REG_EIP))
        return self.u.reg_read(X.UC_X86_REG_EAX)
    def poll(self,keys=(),gap=16,caller=None,mouse=1):
        self.tick+=gap;self.keys=set(keys);saved=[0]*13;saved[6]=self.h;saved[9]=caller or self.gb+0x36db23;saved[12]=mouse
        self.u.mem_write(0x20001000,struct.pack('<13I',*saved));self.invoke(self.a[0],[0x20001000])
        assert bytes(self.u.mem_read(self.h+0x338,48))==self.slots,'slot records changed'
    def last(self):
        count=u32(self.u,self.a[9]);assert count
        return list(struct.unpack('<44I',self.u.mem_read(self.a[8]+((count-1)%128)*176,176)))

count=0
for gb in (0x400000,0x800000):
    # Compare the corrected scene condition with the actual retail instructions.
    for ui,root,scene,blocking,allowed in [(0,0,0,0,True),(1,0,0,0,False),
        (1,1,0,0,False),(1,1,1,0,True),(1,1,1,1,False)]:
        f=Fixture(gb);f.byte(f.ui+0x650,ui)
        f.w(gb+0xdb63d8,0x3000c000 if root else 0)
        f.w(0x3000c068,0x3000d000 if scene else 0);f.byte(0x3000d024,blocking)
        decisions=[]
        def native_gate(u,address,size,_):
            if address in (gb+0x3c53c0,gb+0x3c53c9):
                decisions.append(address==gb+0x3c53c9);u.emu_stop()
        hook=f.u.hook_add(UC_HOOK_CODE,native_gate)
        sp=0x20018000;f.u.mem_write(sp,struct.pack('<4I',f.stop,0,0,1))
        f.u.reg_write(X.UC_X86_REG_ESP,sp);f.u.reg_write(X.UC_X86_REG_ECX,f.h)
        f.u.reg_write(X.UC_X86_REG_EFLAGS,0x202)
        f.u.emu_start(gb+0x3c5390,0,count=100)
        f.u.hook_del(hook);assert decisions==[allowed]
        f.poll();assert (f.last()[3]==0)==allowed;count+=1
    for i,expected in enumerate([('magic',2),('magic',6),('magic',3),('magic',5),('magic',1),('magic',0),('throw',1),('throw',0)]):
        f=Fixture(gb);f.poll();f.poll([112+i]);assert f.calls==[expected]
        assert u32(f.u,f.h+0x688)==0x3eaaa64c
        if i<6:assert u32(f.u,f.h+0x68c)==expected[1]
        for _ in range(5):f.poll([112+i])
        assert len(f.calls)==1;count+=1
    for mutator,gate in [(lambda f:setattr(f,'focus',0),3),(lambda f:f.byte(f.ui+0x650,1),19),
        (lambda f:f.byte(f.session+0x278,1),18),(lambda f:f.byte(f.h+0x67c,1),7),
        (lambda f:f.byte(f.h+0x67d,1),7),(lambda f:f.byte(f.v+0x14,0),8),
        (lambda f:f.w(f.h+0x11c,0x20002),9),(lambda f:f.byte(f.world+0x38c,1),10),
        (lambda f:setattr(f,'world_ok',0),10),(lambda f:setattr(f,'dead',1),11),
        (lambda f:f.w(f.h+0x688,0x3f800000),14),(lambda f:f.w(0x3000b500,0xdeadbeef),4),
        (lambda f:setattr(f,'pad',[0,1167,1167,1167]),5),(lambda f:setattr(f,'pad',[5]*4),4),
        (lambda f:f.byte(0x3000b900+0x1d,0),4)]:
        f=Fixture(gb);f.poll();mutator(f);f.poll([112]);assert not f.calls;assert f.last()[3]==gate,(gate,f.last());count+=1
    f=Fixture(gb);f.poll([112]);f.poll([112]);assert not f.calls;f.poll();f.poll([112]);assert len(f.calls)==1;count+=1
    f=Fixture(gb);f.poll();f.poll([112],gap=1000);f.poll([112]);assert not f.calls;count+=1
    f=Fixture(gb);f.poll();f.poll([112,113]);assert not f.calls and f.last()[3]==13;count+=1
    f=Fixture(gb);f.poll();f.poll([112,0x12]);assert not f.calls and f.last()[3]==12;count+=1
    f=Fixture(gb);f.poll();f.poll([112],mouse=0);f.poll([112],caller=gb+0x36b1ed);assert not f.calls;count+=1
    f=Fixture(gb);f.poll();f.cast_result=0;f.poll([116]);assert f.calls==[('magic',1)] and u32(f.u,f.h+0x688)==0 and u32(f.u,f.h+0x68c)==0;count+=1
    f=Fixture(gb);f.poll();f.focus=0;f.poll([112]);f.focus=0x1234;f.poll([112]);assert not f.calls;f.poll();f.poll([112]);assert len(f.calls)==1;count+=1
    f=Fixture(gb);f.poll();f.pad[0]=0;f.poll([112]);f.pad[0]=1167;f.poll([112]);assert not f.calls;f.poll();f.poll([112]);assert len(f.calls)==1;count+=1
    f=Fixture(gb);f.poll();f.query_denied=[f.h+0x688];f.poll([112]);assert not f.calls and f.last()[3]==15;count+=1
    # Regression: UI+650 may be 1 while native mouse input is permitted.
    f=Fixture(gb);f.byte(f.ui+0x650,1);f.w(gb+0xdb63d8,0x3000c000);f.w(0x3000c068,0x3000d000)
    f.poll();f.poll([116]);assert f.calls==[('magic',1)];assert f.last()[33:36]==[1,0,0];count+=1
    # Native scene blocker must still win; releasing it must not queue a held cast.
    f=Fixture(gb);f.byte(f.ui+0x650,1);f.w(gb+0xdb63d8,0x3000c000);f.w(0x3000c068,0x3000d000)
    f.byte(0x3000d024,1);f.poll();f.poll([116]);assert not f.calls and f.last()[3]==21
    assert f.last()[4]==4 and f.last()[30:32]==[16,16] and f.last()[33:36]==[1,0,1]
    f.byte(0x3000d024,0);f.poll([116]);assert not f.calls;f.poll();f.poll([116]);assert f.calls==[('magic',1)];count+=1
    f=Fixture(gb);f.byte(f.ui+0x650,1);f.w(gb+0xdb63d8,0x3000c000);f.poll([112]);assert not f.calls and f.last()[3]==20;count+=1
    f=Fixture(gb);f.query_denied=[f.ui];f.poll([112]);assert not f.calls and f.last()[3]==16;count+=1
    f=Fixture(gb);f.query_denied=[f.session];f.poll([112]);assert not f.calls and f.last()[3]==17;count+=1
    f=Fixture(gb)
    for key in range(256):assert bool(f.invoke(f.a[18],[key]))==(key==0 or 65<=key<=90 or 48<=key<=57 or 112<=key<=119 or 122<=key<=135 or 96<=key<=105 or key in [5,6,32,9,8,45,46] or 33<=key<=40 or 186<=key<=192 or 219<=key<=222)
    for text,expected in [(b'',112),(b'0',0),(b'115',115),(b'-1',0),(b'0x70',0),(b'1000',0),(b'abc',0)]:
        f.config=text;f.u.mem_write(0x20002000,b'Teleport\0');assert f.invoke(f.a[16],[0x20002000,112])==expected
    count+=263
print(f'PASS: {count} compiled-logic scenarios/checks at preferred/relocated game bases')
print('PASS: corrected UI scene predicate agrees with retail machine code in all five branch cases at both image bases')
print('PASS: eight native dispatches/ABI, press edges, controller/error gates, focus, UI flags, wheel, death, stale handles, repeat timer, modifiers, slot preservation, config parser')
print('LIMIT: Windows startup, actual device switching, native eligibility semantics, visual behavior and multiplayer require live game testing')
