/* CI16 Match Info only, using CI9's live native font/atlas and D3D state
 * preservation. XUI retains its original text, buttons, input and lifecycle.
 * Only known noninteractive text controls have their glyph colors suppressed.
 * On failure/scene change their original colors are restored. */
#include "menu_native16.inc"
static int hf2_status_active(DWORD);
#define UI15_MAX 20
static DWORD g_ui15_owner,g_ui15_kind,g_ui15_count,g_ui15_hidden,g_ui15_failed;
typedef struct {DWORD h,colour;float x,y,w,height,size;WORD text[1024];} UI15_FIELD;
static UI15_FIELD g_ui15_fields[UI15_MAX];
static DWORD ui15_top(void){DWORD m=host_read(g_fov_base,0xdb63d8),o;
 if(!guide72_range(m,0x70,0))return 0;o=host_read(m,0x64);if(!o)o=host_read(m,0x68);
 return guide72_range(o,0x54,0)?o:0;
}
static DWORD ui15_kind(DWORD o){DWORD v;if(!o)return 0;v=host_read(o,0);
 if(g_mi_ready&&o==g_mi_owner&&v==g_fov_base+0xb0c464)return g_pm_profile?2:mi_rules_page?0:1;
 if(g_host_ready[3]&&v==g_fov_base+0xb0d17c&&hf2_status_active(o))return 3;
 return 0;
}
static void ui15_colours(int hide){DWORD i;int ok=1;
 for(i=0;i<g_ui15_count;i++){UI15_FIELD*f=&g_ui15_fields[i];if(!cd_valid(f->h))continue;
  if(!cd_property(f->h,L"TextColor",0x785d54,hide?0:f->colour))ok=0;
  if(!cd_property(f->h,L"DropShadowColor",0x785d54,hide?0:0x800f0f0fUL))ok=0;
 }
 g_ui15_hidden=hide;
 if(hide&&!ok){ui15_colours(0);g_ui15_failed=1;m109_atomic_line("CI15 text-property suppression failed; native text restored");}
}
static void ui15_add(DWORD owner,const WORD*id,float x,float y,float w,float h,float size,DWORD colour){
 UI15_FIELD*f;DWORD handle=host_bind(owner,id);if(!handle||g_ui15_count>=UI15_MAX)return;
 f=&g_ui15_fields[g_ui15_count++];f->h=handle;f->colour=colour;f->x=x;f->y=y;f->w=w;f->height=h;f->size=size;f->text[0]=0;
}
static int ui15_prepare(void){
 DWORD o=ui15_top(),kind=ui15_kind(o),i,p;
 if(o!=g_ui15_owner||kind!=g_ui15_kind){
  if(g_ui15_hidden)ui15_colours(0);g_ui15_owner=o;g_ui15_kind=kind;g_ui15_count=g_ui15_failed=0;
  if(kind==3)ui15_add(o,L"CannotFindMsg",0,0,0,0,18.666667f,0xffa3a6b1UL);
  if(kind==1||kind==2){
   ui15_add(o,L"MI_Info",180,135,470,410,14,0xffa3a6b1UL);
   ui15_add(o,L"MI_Roster",680,135,145,410,14,0xffa3a6b1UL);
   ui15_add(o,L"MI_Lineage",850,135,160,410,14,0xffa3a6b1UL);

  }
 }
 if(g_ui15_failed)return 0;
 for(i=0;i<g_ui15_count;i++){
  UI15_FIELD*f=&g_ui15_fields[i];f->text[0]=0;
  if(!cd_valid(f->h)){if(g_ui15_hidden)ui15_colours(0);return 0;}
  p=(DWORD)((CD_ONE)(ULONG_PTR)(g_fov_base+0x781a6f))(f->h);
  /* Copy until NUL, validating each word; do not require 2KB beyond a
   * short native string's allocation. No retaining native text pointers. */
  for(DWORD j=0;j<1023;j++){
   if(!p||p>0xfffffffcUL||!guide72_range(p,2,0)){f->text[j]=0;break;}
   WORD c=*(WORD*)(ULONG_PTR)p;p+=2;f->text[j]=c;if(!c)break;f->text[j+1]=0;
  }
 }
 return kind&&g_ui15_count;
}
static float ui15_text(float x,float y,const WORD*text,DWORD colour,float scale,float right){
 float start=x;for(DWORD i=0;text[i]&&i<224;i++){
  const float*g=cv_metric(text[i]);float px=x+g[5]*scale,w=g[6]*scale;
  if(px+w>right)break;
  cv_quad(px,y,w,g_cf_height*scale,colour,g[0]/g_cf_tw,g[1]/g_cf_th,g[2]/g_cf_tw,g[3]/g_cf_th);x+=g[4]*scale;
 }return x-start;
}
/* Extract one bounded native row. Keeping the original text controls alive
 * supplies the fallback if the custom renderer is unavailable. */
static void ui16_line(const WORD *src,DWORD row,WORD *out){DWORD at=0,r=0,n=0;
 while(src[at]&&r<row){if(src[at++]=='\n')r++;}
 while(src[at]&&src[at]!='\r'&&src[at]!='\n'&&n<223)out[n++]=src[at++];out[n]=0;
}
static void ui16_label(float x,float y,const WORD*t,DWORD c,float size,float right,float sx,float sy){
 ui15_text(x*sx,y*sy,t,c,size*sy/g_cf_height,right*sx);
}
#include "pm1_render.inc"
/* Native element Position +2C, Scale +38, parent element data +28.
 * Read the animated layout, rather than guessing a fixed screenshot position. */
static int hf2_status_geometry(UI15_FIELD*f){
 DWORD d=((CD_TWO)(ULONG_PTR)(g_fov_base+0x780311))(f->h,host_read(g_fov_base,0x15871c4)),p,n=0;
 float x,y,w,h,sx,sy;
 if(!guide72_range(d,0x44,0))return 0;
 x=kbm4_float(d+0x2c);y=kbm4_float(d+0x30);sx=kbm4_float(d+0x38);sy=kbm4_float(d+0x3c);
 w=kbm4_float(d+0xc)*sx;h=18.666667f;
 p=host_read(d,0x28);
 while(p&&n++<16){
  if(!guide72_range(p,0x44,0))return 0;
  sx=kbm4_float(p+0x38);sy=kbm4_float(p+0x3c);
  if(!(sx>0&&sx<=4&&sy>0&&sy<=4))return 0;
  x=kbm4_float(p+0x2c)+x*sx;y=kbm4_float(p+0x30)+y*sy;w*=sx;h*=sy;p=host_read(p,0x28);
 }
 if(p||!kbm4_finite(x)||!kbm4_finite(y)||!(x>=0&&x<1175&&y>=0&&y<660&&w>8&&w<=2350&&h>0&&h<=128))return 0;
 f->x=x;f->y=y;f->w=w;f->size=h;return 1;
}
/* HF3: called on the UI thread when a status string is first published,
 * before host_visible. Do not wait for the post-native-render HD pass to hide
 * the native glyphs. The existing draw failure paths restore native colours.
 * This is only a message transition, not a per-frame suppression retry. */
static void hf3_status_prime(DWORD o,DWORD h){
 if(!g_cd_installed||!g_cl_installed||o!=ui15_top())return;
 if(!ui15_prepare()||g_ui15_kind!=3||g_ui15_count!=1||g_ui15_fields[0].h!=h||g_ui15_hidden)return;
 if(!hf2_status_geometry(&g_ui15_fields[0]))return;
 ui15_colours(1);
}
static void ui15_geometry(float width,float height){
 float sx=width/1175.0f,sy=height/660.0f;DWORD i,n=g_mi_ping_count>16?16:g_mi_ping_count;
 WORD line[224],team[40],ping[224],route[224];
 g_cv_vertices=0;
 if(g_ui15_kind==3&&g_ui15_count==1){
  UI15_FIELD*f=&g_ui15_fields[0];
  if(f->text[0]&&hf2_status_geometry(f))ui16_label(f->x,f->y,f->text,f->colour,f->size,f->x+f->w,sx,sy);
  return;
 }
 if(g_ui15_kind==2&&g_ui15_count==3){pm_geometry(width,height);return;}if(g_ui15_kind!=1||g_ui15_count!=3)return;
 /* A quiet summary card and a compact, fixed-column roster fit all 16
  * players. Background/border quads use the existing white texture. */
 cv_box(180*sx,132*sy,750*sx,68*sy,0xd9182032UL);
 cv_box(180*sx,132*sy,3*sx,68*sy,0xff96b8d7UL);
 ui16_line(g_ui15_fields[0].text,0,line);
 ui16_label(196,143,line,0xffe1e8f0UL,16,915,sx,sy);
 ui16_line(g_ui15_fields[0].text,1,line);
 ui16_label(196,173,line,0xffaebed1UL,14,915,sx,sy);
 cv_box(180*sx,214*sy,750*sx,28*sy,0xe02b354bUL);
 ui16_label(196,220,L"PLAYER",0xffaebed1UL,12,477,sx,sy);
 ui16_label(490,220,L"TEAM",0xffaebed1UL,12,624,sx,sy);
 ui16_label(660,220,L"PING TO HOST",0xffaebed1UL,12,785,sx,sy);
 ui16_label(798,220,L"CONNECTION",0xffaebed1UL,12,920,sx,sy);
 for(i=0;i<n;i++){
  DWORD j,len=0,split=224,colour=0xffb7c2d0UL;float y=246+i*17.0f;
  cv_box(180*sx,(y-1)*sy,750*sx,17*sy,i&1?0xc21d2639UL:0xc2252f43UL);
  ui16_line(g_ui15_fields[0].text,4+i,line);
  /* Team is the last generated bracket suffix, so brackets inside a player
   * name are preserved. Roster names are bounded to 32 UTF-16 code units. */
  while(line[len])len++;
  for(j=0;j+2<len;j++)if(line[j]==' '&&line[j+1]==' '&&line[j+2]=='[')split=j;
  team[0]=0;
  if(split<224){DWORD k=0;for(j=split+3;j<len&&line[j]!=']'&&k<39;j++)team[k++]=line[j];team[k]=0;line[split]=0;}
  if(team[0]=='R')colour=0xff828cb4UL;else if(team[0]=='L')colour=0xff9a543dUL;
  ui16_label(196,y,line,0xffe1e8f0UL,13,477,sx,sy);
  ui16_label(490,y,team,colour,13,625,sx,sy);
  ui16_line(g_ui15_fields[1].text,4+i,ping);ui16_line(g_ui15_fields[2].text,4+i,route);
  cv_box(643*sx,(y+4)*sy,6*sx,6*sy,g_mi_ping_colour[i]);
  ui16_label(660,y,ping,0xffe1e8f0UL,13,785,sx,sy);
  ui16_label(798,y,route,0xffb7c2d0UL,13,920,sx,sy);
 }
 if(!n){ui16_line(g_ui15_fields[0].text,4,line);ui16_label(196,254,line[0]?line:L"Waiting for player information...",0xffb7c2d0UL,13,915,sx,sy);}
 cv_box(180*sx,524*sy,750*sx,1*sy,0x705e718fUL);
 ui16_line(g_ui15_fields[0].text,2,line);
 ui16_label(196,532,line,0xff94a3b8UL,12,515,sx,sy);
 cv_box(540*sx,536*sy,6*sx,6*sy,0xff55d487UL);
 ui16_label(554,532,L"<80 ms",0xffaebed1UL,12,645,sx,sy);
 cv_box(652*sx,536*sy,6*sx,6*sy,0xffedc655UL);
 ui16_label(666,532,L"80-149 ms",0xffaebed1UL,12,790,sx,sy);
 cv_box(800*sx,536*sy,6*sx,6*sy,0xffef7272UL);
 ui16_label(814,532,L"150+ ms",0xffaebed1UL,12,920,sx,sy);
 ui16_label(196,550,L"Ping and connection are to the match host. Grey: not measured.",0xff94a3b8UL,12,920,sx,sy);
 /* Move the completed geometry together: fonts, clipping widths, row spacing
  * and vertical placement retain their accepted appearance. */
 for(i=0;i<g_cv_vertices;i++)g_cv_vertex[i].x+=MI_CENTER_X*sx;
}
static void ui15_draw(DWORD context,float width,float height);
static void ui15_frame(void){DWORD manager,context;float w,h;
 mi_buttons_tick();ui16_native_tick(ui15_top());
 if(!g_cl_installed){if(g_ui15_hidden)ui15_colours(0);return;}
 if(!ui15_prepare())return;
 if(!cd_context(&manager,&context))goto failed;
 w=*(float*)(ULONG_PTR)(manager+0x48);h=*(float*)(ULONG_PTR)(manager+0x4c);
 if(!(w>=320&&w<=16384&&h>=200&&h<=16384))goto failed;
 ui15_draw(context,w,h);return;
failed:if(g_ui15_hidden)ui15_colours(0);
}
