#!/usr/bin/env python3
"""Preserve the retail event font's alpha atlas, lookup, bearing and advance."""
from pathlib import Path
import struct,hashlib,json
r=Path(__file__).parent;ref=r/'reference-chat-font'
b=(ref/'font.font').read_bytes();o=0xb6
v=struct.unpack_from('<5fH',b,o);o+=22
lookup=struct.unpack_from('<'+str(v[-1]+1)+'H',b,o);o+=len(lookup)*2
n=struct.unpack_from('<I',b,o)[0];o+=4
glyph=[struct.unpack_from('<7f',b,o+i*28) for i in range(n)]
tex=(ref/'font.texture-himip').read_bytes();fmt=struct.unpack_from('<I',tex)[0];w,h=struct.unpack_from('<2I',tex,24)
assert fmt==50 and len(tex)==36+w*h
hud=(ref/'biped.hud').read_bytes()
assert struct.unpack_from('<II',hud,0x2865)==(0x4111c9,186)
assert struct.unpack_from('<4I2f',hud,0x2865+8+186-24)==(0,0,21,4,3.,2.)
assert struct.unpack_from('<Q',hud,0x5fbc)[0]==0x23b658345ccc2324
out=['/* Retail univers67_17; first HUD font is selected by event-text container. */',
 f'#define CV_FONT_W {w}',f'#define CV_FONT_H {h}',f'#define CV_FONT_LINE {v[0]:.1f}f',
 'static const WORD cv_lookup[]={'+','.join(map(str,lookup))+'};',
 'static const float cv_glyph[][7]={']
out += [' {'+','.join(f'{x:.6f}f' for x in g)+'},' for g in glyph]
out+=['};','static const BYTE cv_alpha[]={']
out += [','.join(map(str,tex[i:i+64]))+',' for i in range(36,len(tex),64)]
out+=['};']
data='\n'.join(out)+'\n';(r/'chat_font.inc').write_text(data)
report={'font':'univers67_17','hud_event_block':'0x2865','font_index':0,'font_resource':'23b658345ccc2324','atlas':[w,h],
        'files':{name:hashlib.sha256((ref/name).read_bytes()).hexdigest() for name in ('font.font','font.texture-himip','biped.hud')}}
(ref/'provenance.json').write_text(json.dumps(report,indent=2)+'\n')
print('Generated original event font atlas and metrics; HUD event font mapping verified.')
