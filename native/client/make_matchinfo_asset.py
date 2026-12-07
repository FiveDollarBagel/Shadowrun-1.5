#!/usr/bin/env python3
"""Reuse KBM20's compiled native menu; no external compiler or disk game edits.

XUR5 sections and STRN entries retain their indices. Strings are rewritten and
the two reused roster labels use the same TextStyle=0 as the top-aligned native
HostHelp field. MI5 reuses two obsolete edit records as native compose buttons.
Button navigation is explicit; all VECT/CUST bytes are preserved.
"""
from pathlib import Path
import re, struct, hashlib, json
R = Path(__file__).resolve().parent
def fnv(b):
    h = 2166136261
    for c in b: h = ((h ^ c) * 16777619) & 0xffffffff
    return h
def make():
    src = (R/'host_assets.inc').read_text()
    arr = re.search(r'host_asset_0\[\]=\{(.*?)\};', src, re.S).group(1)
    b = bytes(int(x,16) for x in re.findall(r'0x([a-f0-9]{2})', arr))
    assert hashlib.sha256(b).hexdigest() == 'ab575d1a2c50dcc224d9e82994bd462cccedcc899450ceebfc856166a914b6af'
    assert b[:4] == b'XUIB' and struct.unpack_from('>I',b,8)[0] == 0
    n = struct.unpack_from('>H',b,18)[0]; assert n == 4
    sections = [struct.unpack_from('>4sII',b,20+12*i) for i in range(n)]
    swaps = {'PrivateMatch_Xbox':'Party', 'HOST OPTIONS':'MATCH INFO',
             'HostHelp':'MI_Info', 'PasswordLabel':'MI_Roster', 'PasswordSettingName':'MI_Lineage',
             'PasswordMasked':'MI_WriteAll','PasswordVisible':'MI_WriteTeam',
             'SR_spinner_settings_btn':'SR_btn_main_small',
             'PASSWORD':'',
             'Your match appears in Server Browser. Choose who can join before creating it.':'',
             'Open matches let anyone join. Password protected matches require a password.':''}
    out=bytearray(b[:68]); payload=[]; changed=[]; strings=[]; style_changes=[]; nav_changes=[]; compose_changes=[]
    for tag,off,size in sections:
        data=b[off:off+size]
        if tag == b'STRN':
            parts=[];p=0
            while p<len(data):
                length=struct.unpack_from('>H',data,p)[0];p+=2
                raw=data[p:p+length*2];p+=length*2
                s=raw.decode('utf-16be');new=swaps.get(s,s)
                strings.append(s)
                if new != s:changed.append(s)
                encoded=new.encode('utf-16be');parts.append(struct.pack('>H',len(encoded)//2)+encoded)
            assert p==len(data)
            for caption in ('WRITE ALL','WRITE TEAM'):
                strings.append(caption);encoded=caption.encode('utf-16be')
                parts.append(struct.pack('>H',len(encoded)//2)+encoded)
            data=b''.join(parts)
        elif tag == b'DATA':
            # Exact XuiText records from the fingerprinted KBM20 scene. These
            # fields carried TextStyle=0x1014 for one-line password captions;
            # their vertical centering moves headings as roster length changes.
            # Retain font, color, positions, sizes and property masks. Only the
            # final DWORD (TextStyle) is replaced with HostHelp's existing 0.
            index=lambda value: strings.index(value)+1
            for name,width,vector in [('PasswordSettingName',360.0,5),('PasswordLabel',275.0,10)]:
                record=(struct.pack('>H',index('XuiText'))+bytes.fromhex('01 00 08 1c 00 00 00 0f')
                    +struct.pack('>HffI',index(name),width,34.0,vector)+bytes.fromhex('19 2b')
                    +struct.pack('>HIfI',index('PASSWORD'),0xffa3a6b1,15.0,0x1014))
                assert data.count(record)==1,name
                at=data.index(record)+len(record)-4
                data=data[:at]+bytes(4)+data[at+4:]
                style_changes.append({'control':swaps[name],'DATA_offset':at,'old_TextStyle':0x1014,'new_TextStyle':0})
            # All three retained HOST51 controls are XuiButtons. Replace their
            # explicit up/down links to hidden password fields with visible
            # history controls / Back; native navigation and visuals stay native.
            for name,vector,up,down,new_up,new_down in [
                ('btn_Access',4,'btn_CreateMatch','PasswordMasked','PasswordVisible','btn_Show'),
                ('btn_Show',8,'PasswordMasked','btn_CreateMatch','btn_Access','btn_CreateMatch'),
                ('btn_CreateMatch',9,'btn_Show','btn_Access','XboxBackButton','XboxBackButton')]:
                record=(struct.pack('>H',index('XuiButton'))+bytes.fromhex('01 00 08 1c 00 00 00 0f')
                    +struct.pack('>HffI',index(name),720.0,34.0,vector)+bytes.fromhex('1a 01 c2')
                    +struct.pack('>HHH',index('SR_spinner_settings_btn'),index(up),index(down)))
                assert data.count(record)==1,name
                at=data.index(record)+len(record)-4
                data=data[:at]+struct.pack('>HH',index(new_up),index(new_down))+data[at+4:]
                nav_changes.append({'control':name,'DATA_offset':at,'NavUp':new_up,'NavDown':new_down})
            # Replace complete, fingerprinted XuiEdit records with the same
            # serialized XuiButton schema already used by HOST51 above.
            # IDs/position-vector slots are retained; only MI's private asset
            # changes. Runtime layout places these above the history panel.
            for name,show,password,caption,up,down in [
                ('PasswordMasked',1,index('*'),'WRITE ALL','XboxBackButton','PasswordVisible'),
                ('PasswordVisible',0,0,'WRITE TEAM','PasswordMasked','btn_Access')]:
                old=(struct.pack('>H',index('XuiEdit'))+bytes.fromhex('01 00 0a 24 00 00 02 0f')
                    +struct.pack('>HffIB',index(name),355.0,36.0,11,show)+bytes.fromhex('12 00 c2')
                    +struct.pack('>HHH',index('Edit_SR_btn_main_small'),index('btn_Access'),index('btn_Show'))
                    +bytes.fromhex('09 05')+struct.pack('>IH',32,password))
                new=(struct.pack('>H',index('XuiButton'))+bytes.fromhex('01 00 08 1c 00 00 00 0f')
                    +struct.pack('>HffI',index(name),184.0,36.0,11)+bytes.fromhex('1a 01 c2')
                    +struct.pack('>HHHH',index('SR_spinner_settings_btn'),index(up),index(down),index(caption))+b'\x00')
                assert data.count(old)==1,name
                data=data.replace(old,new)
                compose_changes.append({'control':swaps[name],'old_class':'XuiEdit','new_class':'XuiButton','NavUp':swaps.get(up,up),'NavDown':swaps.get(down,down)})
            # Match the visual's authored bounds, including the three retained
            # controls. Native SetBounds alone does not shrink skin children.
            for name,vector in [('btn_Access',4),('btn_Show',8),('btn_CreateMatch',9)]:
                old=struct.pack('>HffI',index(name),720.0,34.0,vector)
                new=struct.pack('>HffI',index(name),184.0,36.0,vector)
                assert data.count(old)==1,name
                data=data.replace(old,new)
        elif tag == b'VECT':
            # KBM32: native panel, title and Back move with the custom roster.
            # Full-screen dimming and hidden controls retain their positions.
            data=bytearray(data)
            for vector in (0,1,2):
                at=vector*12
                x=struct.unpack_from('>f',data,at)[0]
                struct.pack_into('>f',data,at,x+32.5-(28.0 if vector==2 else 0.0))
            data=bytes(data)
        payload.append((tag,data))
    assert all(s in changed for s in ('PrivateMatch_Xbox','HostHelp','PasswordLabel','PasswordSettingName'))
    for i,(tag,data) in enumerate(payload):
        struct.pack_into('>4sII',out,20+12*i,tag,len(out),len(data));out.extend(data)
    assert len(out)<=4415
    actual=len(out);out.extend(bytes(4415-len(out)));struct.pack_into('>I',out,14,len(out))
    (R/'reference-ui').mkdir(exist_ok=True)
    original_path=R/'reference-ui/party-original.xur'
    original=original_path.read_bytes() if original_path.exists() else None
    original_fnv=fnv(original) if original else int(re.search(r'MI_ASSET_ORIGINAL 0x([0-9a-f]+)',(R/'matchinfo_asset.inc').read_text()).group(1),16)
    if original:assert len(original)==4415
    (R/'reference-ui/matchinfo.xur').write_bytes(out)
    (R/'matchinfo_asset.inc').write_text('/* Generated by make_matchinfo_asset.py; KBM20 native UI. */\n'
        +f'#define MI_ASSET_SIZE {len(out)}UL\n#define MI_ASSET_ORIGINAL 0x{original_fnv:08x}UL\n#define MI_ASSET_PATCHED 0x{fnv(out):08x}UL\n'
        +'static const BYTE mi_asset[]={'+','.join(f'0x{x:02x}' for x in out)+'};\n')
    (R/'reference-ui/manifest.json').write_text(json.dumps({'original_sha256':hashlib.sha256(original).hexdigest() if original else 'Original allocation FNV retained from pinned matchinfo_asset.inc',
        'output_sha256':hashlib.sha256(out).hexdigest(),'actual_size':actual,'allocation':4415,
        'source':'Unchanged KBM20 host_asset_0; serialized native XUI controls, fonts and art',
        'unchanged_sections':['CUST'],'position_shift':{'vectors':[0,1],'x':32.5,'back_vector':2,'back_x':4.5},'changed_strings':changed,
        'DATA_changes':style_changes,'navigation_changes':nav_changes,'compose_controls':compose_changes},indent=2)+'\n')
    print('MATCH INFO native XUR:',actual,'bytes in 4415-byte original allocation')
if __name__=='__main__':make()
