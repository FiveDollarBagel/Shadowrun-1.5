"""Author the private Host Options grid for stock and HD XUI scenes."""
from pathlib import Path
import re, struct, sys
root = Path(sys.argv[1])
source = (root/'host_assets.inc').read_text()+(root/'hd1_assets.inc').read_text()
# Field order is shared by the native editor, packet and gameplay readers.
# A gun's value is the upper base impact roll in game.data. Store hundredths
# of a hit point, except for the rocket which uses tenths to keep its full
# 0..2500 HP range representable in the 16-bit session field.
def gun(name, label, original, scale=100):
    return (name,label,original,0,10*original,scale)

fields = [
 ("Hardening","Damage protection",1,0,1,1),("Mega","Mega damage",0,0,1,1),
 ("Essence","Unlimited Essence",0,0,1,1),("Cash","Unlimited money",0,0,1,1),
 ("Ammo","Infinite ammo",0,0,1,1),("Damage","Player damage %",100,0,1000,1),
 ("Ground","Ground speed %",100,1,500,1),("Air","Air speed %",100,1,500,1),
 ("Accuracy","Accuracy %",100,1,1000,1),
 ("Elf","Elf HP",78,1,2000,1),("Dwarf","Dwarf HP",90,1,2000,1),
 ("Human","Human HP",100,1,2000,1),("Troll","Troll HP",120,1,2000,1),
 gun("Pistol","Pistol damage",1650),gun("Smg","SMG damage",909),gun("Rifle","Rifle damage",2000),
 gun("Shotgun","Shotgun damage",6500),gun("Mini","Minigun damage",1111),
 gun("Sniper","Sniper damage",5050),gun("Rocket","Rocket impact",2500,10),
 ("Minutes","Round length (min)",4,1,60,1)]
def render(b):
    chunks={}
    for i in range(4):
        t,o,z=struct.unpack_from('>4sII',b,20+i*12);chunks[t]=b[o:o+z]
    strings=[''];p=chunks[b'STRN'];i=0
    while i<len(p):
        n=struct.unpack_from('>H',p,i)[0]*2;strings.append(p[i+2:i+2+n].decode('utf-16be'));i+=2+n
    def idx(s):
        if s not in strings:
            strings.append(s);chunks[b'STRN']+=struct.pack('>H',len(s))+s.encode('utf-16be')
        return strings.index(s)
    def vec(x,y,z=0):
        i=len(chunks[b'VECT'])//12;chunks[b'VECT']+=struct.pack('>fff',x,y,z);return i
    half=vec(.5,.5,1); compact=vec(.65,.65,1)
    def label(id,s,v):
        return struct.pack('>H',idx('XuiText'))+bytes.fromhex('010009240000001f')+struct.pack('>HffII',idx(id),344.,46.,v,half)+bytes.fromhex('192b')+struct.pack('>HIfI',idx(s),0xffd8dbe1,26.,0x1014)
    def edit(id,v,up,down,precision):
        return struct.pack('>H',idx('XuiEdit'))+bytes.fromhex('01000b2c0000021f')+struct.pack('>HffIIB',idx(id),180.,36.,v,compact,1)+bytes.fromhex('1200c2')+struct.pack('>HHH',idx('Edit_SR_btn_main_small'),idx(up),idx(down))+bytes.fromhex('0905')+struct.pack('>IH',7 if precision>1 else 5,0)
    def button(id,w,h,v,up,down,title,skin="SR_spinner_settings_btn",scale=None):
        element=(bytes.fromhex('0100081c0000000f') if scale is None else bytes.fromhex('010009240000001f'))+struct.pack('>HffI',idx(id),w,h,v)
        if scale is not None:element+=struct.pack('>I',scale)
        return struct.pack('>H',idx('XuiButton'))+element+bytes.fromhex('1a01c2')+struct.pack('>HHHH',idx(skin),idx(up),idx(down),idx(title))+bytes(1)
    def small(id,v,up,down,title,scale=None):
        return button(id,184,36,v,up,down,title,'SR_btn_main_small',scale)
    def defaults_footer(up,down):
        # Video Settings' native XboxXButton: same artwork, caption, 300x40
        # bounds and XInput shortcut. This scene has no fade-in timeline.
        return (struct.pack('>H',idx('XuiButton'))+bytes.fromhex('01000b2c0000024f')
                +struct.pack('>HffIfB',idx('XboxXButton'),300.,40.,vec(227.5,555),1.,1)
                +bytes.fromhex('1a01c2')+struct.pack('>HHHH',idx('SR_X_btn_XBOX'),
                    idx(up),idx(down),idx('RESTORE TO DEFAULT'))
                +bytes.fromhex('010100005802'))
    v=bytearray(chunks[b'VECT'])
    for i,x,y in [(4,245,145),(5,257.25,143),(6,389.25,150),(7,393.25,154),(8,739,145),(9,495.5,477),(10,460,145),(11,526,145),(12,245,520)]:
        struct.pack_into('>fff',v,i*12,x,y,0.)
    chunks[b'VECT']=bytes(v)
    d=chunks[b'DATA']
    def rep(a,b):
        nonlocal d
        assert d.count(a)==1;d=d.replace(a,b)
    hdr=bytes.fromhex('010100050000000f')+struct.pack('>H',idx('XuiLabel'));rep(hdr,hdr[:7]+bytes([17+2*len(fields)])+hdr[8:])
    create='CREATE MATCH' if 'CREATE MATCH' in strings else 'APPLY'
    ids=['r'+x[0] for x in fields]
    rep(button('btn_Access',720,34,4,'btn_CreateMatch','PasswordMasked',''),small('btn_Access',4,'XboxXButton','PasswordMasked',''))
    rep(button('btn_Show',720,34,8,'PasswordMasked','btn_CreateMatch','SHOW PASSWORD'),small('btn_Show',8,'PasswordMasked',ids[0],'SHOW PASSWORD'))
    for n in ('PasswordMasked','PasswordVisible'):
        rep(struct.pack('>HffI',idx(n),355,36,11),struct.pack('>HffI',idx(n),180,36,11))
    # Hide the redundant password-entry caption when the protecting checkbox is on.
    rep(struct.pack('>HffI',idx('PasswordLabel'),275,34,10),struct.pack('>HffI',idx('PasswordLabel'),1,1,10))
    rep(struct.pack('>HffI',idx('PasswordSettingName'),360,34,5),struct.pack('>HffI',idx('PasswordSettingName'),128,34,5))
    rep(struct.pack('>HffI',idx('HostHelp'),630,80,12),struct.pack('>HffI',idx('HostHelp'),685,25,12))
    # A non-control figure, using the same solid 12-unit square path as the
    # checkbox. It starts outside the scene and is shown only over selected digits.
    marker=(struct.pack('>H',idx('XuiFigure'))+bytes.fromhex('010008240000020f')+
            struct.pack('>HffIB',idx('NumberSelection'),12,12,vec(-2000,-2000),0)+
            bytes.fromhex('110e0001020002')+struct.pack('>I',0x805d9ff4)+bytes.fromhex('0100000070'))
    controls=b''
    for i,(name,title,_,_,_,precision) in enumerate(fields):
        col,row=divmod(i,11);x=245+col*362;y=188+row*25.5
        controls+=label('l'+name,title,vec(x,y))
        up=ids[i-1] if i else 'btn_Access';down=ids[i+1] if i+1<len(ids) else 'btn_CreateMatch'
        at=vec(x+184,y)
        controls+=small(ids[i],at,up,down,'',compact) if i<5 else edit(ids[i],at,up,down,precision)
    rep(button('btn_CreateMatch',720,34,9,'btn_Show','btn_Access',create),controls+marker+small('btn_CreateMatch',9,ids[-1],'XboxXButton',create)+defaults_footer('btn_CreateMatch','btn_Access'))
    # Replace the authored startup help as well as the runtime caption.
    old=next(x for x in strings if x.startswith('Open matches') or x.startswith('Changes apply') or 'password' in x.lower() and len(x)>52)
    rep(struct.pack('>HffI',idx('HostHelp'),685,25,12)+bytes.fromhex('192b')+struct.pack('>H',idx(old)),
        struct.pack('>HffI',idx('HostHelp'),685,25,12)+bytes.fromhex('192b')+struct.pack('>H',idx('Click a number to replace it. Gun damage is in HP.')))
    chunks[b'DATA']=d
    out=bytearray(b[:68])
    for j,(tag,chunk) in enumerate(chunks.items()):
        struct.pack_into('>4sII',out,20+j*12,tag,len(out),len(chunk));out.extend(chunk)
    assert len(out)<=len(b),(len(out),len(b))
    return bytes(out).ljust(len(b),b'\0')
res=[]
for name in ['host_asset_0','host32_edit_asset','hd1_host','hd1_edit']:
    raw=bytes.fromhex(re.search(name+r'\[\]=\{(.*?)\}',source,re.S)[1].replace('0x','').replace(',',' '))
    scene=render(raw);h=2166136261
    for c in scene:h=(h^c)*16777619&0xffffffff
    res.extend([f'#define RULES_{name}_FNV 0x{h:08x}UL','static const BYTE rules_'+name+'[]={'+','.join(map(str,scene))+'};'])
(root/'host_rules_assets.inc').write_text('\n'.join(res)+'\n')
(root/'rule_fields.inc').write_text('\n'.join(f'{{L"r{n}",L"{t}",{default},{lo},{hi},{scale}}},' for n,t,default,lo,hi,scale in fields)+'\n')
