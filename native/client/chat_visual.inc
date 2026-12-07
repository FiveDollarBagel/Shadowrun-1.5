/* CI9: live native event-font glyphs, presented after our native XUI pass.
 * No Present/EndScene hooks. Every changed D3D state is captured/restored.
 * The atlas is borrowed read-only from the native resource each frame.
 * Native XuiMultilineEdit still owns all editing/selection/clipboard state.
 */
/* Font data and texture now come from the live native resource. */
typedef struct {WORD text[224];DWORD prefix,colour,alpha;} CV_ROW;
typedef struct {float x,y,z,rhw;DWORD colour;float u,v;} CV_VERTEX;
typedef int (STDCALL *CV_1)(DWORD);
typedef int (STDCALL *CV_2)(DWORD,DWORD);
typedef int (STDCALL *CV_3)(DWORD,DWORD,DWORD);
typedef int (STDCALL *CV_4)(DWORD,DWORD,DWORD,DWORD);
typedef int (STDCALL *CV_5)(DWORD,DWORD,DWORD,DWORD,DWORD);
typedef int (STDCALL *CV_TEXTURE)(DWORD,DWORD,DWORD,DWORD,DWORD,DWORD,DWORD,DWORD*,DWORD);
static DWORD g_cv_device,g_cv_texture,g_cv_count,g_cv_scope,g_cv_edit,g_cv_total,g_cv_scroll;
static DWORD g_cv_caret,g_cv_sel0,g_cv_sel1,g_cv_first,g_cv_vertices,g_cv_logs;
static WORD g_cv_draft[161];static CV_ROW g_cv_rows[8];
static CV_VERTEX g_cv_vertex[32760];
static DWORD cv_method(DWORD p,DWORD slot){return *(DWORD*)(ULONG_PTR)(*(DWORD*)(ULONG_PTR)p+slot*4);}
static void cv_release(DWORD p){if(p)((CV_1)(ULONG_PTR)cv_method(p,2))(p);}
#include "chat_live_font.inc"
static const float *cv_metric(WORD c){
 static float out[7];DWORD i;const float *g;
 mem_zero(out,sizeof(out));if(!g_cf_table)return out;
 if(c==0x2019)c='\''; /* Native Font::BuildVertices apostrophe mapping. */
 i=c<=g_cf_max?((WORD*)(ULONG_PTR)g_cf_lookup)[c]:0;
 if(i>=g_cf_count)i=0;g=(float*)(ULONG_PTR)(g_cf_glyph+i*28);
 out[0]=g[0];out[1]=g[1];out[2]=g[2];out[3]=g[3];
 out[4]=(g[4]+g[6])/g_cf_ux;out[5]=g[4]/g_cf_ux;out[6]=g[5]/g_cf_ux;
 return out;
}
static float cv_advance(WORD c){return cv_metric(c)[4];}
static DWORD cv_fade(DWORD now,DWORD sent,DWORD editing){DWORD age=now-sent;if(editing||age<=8000)return 255;if(age>=10000)return 0;return (10000-age)*255/2000;}
static DWORD cv_name_colour(DWORD lobby,DWORD self,DWORD side,DWORD local){if(lobby)return 0xffffff;if(side>1&&self)side=local;return side==0?0x828cb4:side==1?0x9a543d:0xffffff;}
static DWORD cv_wrap(const WORD *text,DWORD *start,DWORD *end,float width){
 DWORD n=0,i=0,j,last;float x;
 while(text[i]&&n<16){start[n]=i;j=i;last=i;x=0;
  while(text[j]&&j<223){float a=cv_advance(text[j]);if(x+a>width&&j>i)break;x+=a;if(text[j]==' ')last=j;j++;}
  if(text[j]&&last>i)j=last;
  if(j==i)j++;end[n++]=j;i=j;while(text[i]==' ')i++;
 }
 return n;
}
static void cv_update(void){
 DWORD i,j,k,n,limit,idx,alpha,local=cn_local_side();static DWORD start[16],end[16];static WORD full[224];static CV_ROW reverse[8];
 g_cv_scope=cd_should_draw();g_cv_edit=cl_state()==2;g_cv_count=0;g_cv_total=g_cl_count;
 limit=g_cv_scope==2?4:8;
 if(g_cl_scroll>=g_cl_count)g_cl_scroll=g_cl_count?g_cl_count-1:0;
 g_cv_scroll=g_cl_scroll;
 if(local>1)for(i=g_cl_count;i;i--)if(g_cl_lines[i-1].self){local=g_cl_lines[i-1].side;break;}
 idx=g_cl_count-(g_cv_edit?g_cl_scroll:0);
 while(idx&&g_cv_count<limit){
  CL_LINE *line=&g_cl_lines[--idx];DWORD prefix,colour;
  alpha=cv_fade(pGetTickCount(),line->sent,g_cv_edit);if(!alpha)break;
  full[0]=0;if(line->team)mi_add(full,224,L"(TEAM) ");mi_add(full,224,line->name);
  prefix=0;while(full[prefix])prefix++;mi_add(full,224,L": ");mi_add(full,224,line->text);
  colour=cv_name_colour(g_cv_scope==2,line->self,line->side,local);
  n=cv_wrap(full,start,end,g_cf_wrap);
  while(n&&g_cv_count<limit){CV_ROW *row=&reverse[g_cv_count++];n--;k=0;
   for(j=start[n];j<end[n];j++)row->text[k++]=full[j];row->text[k]=0;
   row->prefix=prefix>start[n]?(prefix-start[n]<k?prefix-start[n]:k):0;row->colour=colour;row->alpha=alpha;
  }
 }
 for(i=0;i<g_cv_count;i++)g_cv_rows[i]=reverse[g_cv_count-1-i];
 g_cv_draft[0]=0;g_cv_caret=g_cv_sel0=g_cv_sel1=0;
 if(g_cv_edit&&cd_valid(g_cl_edit)){
  DWORD p=(DWORD)((CD_ONE)(ULONG_PTR)(g_fov_base+0x77b7da))(g_cl_edit),data;
  for(i=0;i<160&&guide72_range(p+i*2,2,0);i++){WORD c=*(WORD*)(ULONG_PTR)(p+i*2);if(!c)break;g_cv_draft[i]=c>=32?c:' ';}g_cv_draft[i]=0;g_cv_caret=i;
  data=((CD_TWO)(ULONG_PTR)(g_fov_base+0x780311))(g_cl_edit,cd_u32(g_fov_base,0x158866c));
  if(guide72_range(data,0xac,0)){
   g_cv_caret=cd_u32(data,0x98);g_cv_sel0=cd_u32(data,0x9c);g_cv_sel1=cd_u32(data,0xa0);
   if(g_cv_caret>i)g_cv_caret=i;if(g_cv_sel0>i)g_cv_sel0=i;if(g_cv_sel1>i)g_cv_sel1=i;
   if(g_cv_sel0>g_cv_sel1){j=g_cv_sel0;g_cv_sel0=g_cv_sel1;g_cv_sel1=j;}
  }
 }
}
static DWORD cv_device(DWORD context){
 DWORD wrapper,vt,dev;
 if(!guide72_range(context,4,0))return 0;wrapper=cd_u32(context,0);
 if(!guide72_range(wrapper,16,0))return 0;vt=cd_u32(wrapper,0);
 /* Retail XUI D3D9 adapter: BAB154 reads this+0xC then SetRenderState.
  * Reject any different provider/layout instead of guessing its device. */
 if(vt!=g_fov_base+0xbf3660||cd_u32(vt,0x30)!=g_fov_base+0x7ab154)return 0;
 dev=cd_u32(wrapper,0xc);if(!guide72_range(dev,4,0)||!guide72_range(cd_u32(dev,0),119*4,0))return 0;
 return dev;
}
static void cv_quad(float x,float y,float w,float h,DWORD colour,float u0,float v0,float u1,float v1){
 CV_VERTEX *q;if(w<=0||h<=0||g_cv_vertices+6>32760)return;g_cf_kind[g_cv_vertices/6]=1;q=g_cv_vertex+g_cv_vertices;g_cv_vertices+=6;
 x-=0.5f;y-=0.5f;
 q[0]=(CV_VERTEX){x,y,0,1,colour,u0,v0};q[1]=(CV_VERTEX){x+w,y,0,1,colour,u1,v0};q[2]=(CV_VERTEX){x,y+h,0,1,colour,u0,v1};
 q[3]=q[2];q[4]=q[1];q[5]=(CV_VERTEX){x+w,y+h,0,1,colour,u1,v1};
}
static void cv_box(float x,float y,float w,float h,DWORD colour){DWORD n=g_cv_vertices;cv_quad(x,y,w,h,colour,0.5f,0.5f,0.5f,0.5f);if(g_cv_vertices>n)g_cf_kind[n/6]=0;}
static float cv_text(float x,float y,const WORD *text,DWORD colour,DWORD prefix,DWORD prefixcolour,float scale,float right){
 DWORD i;float origin=x;scale=1.0f; /* HUD event text uses native font pixels, scale 1. */
 for(i=0;text[i]&&i<224;i++){
  const float *g=cv_metric(text[i]);float w=g[6],h=g_cf_height,px=x+g[5];
  DWORD c=i<prefix?((colour&0xff000000UL)|prefixcolour):colour;
  if(px+w>right)break;
  cv_quad(px,y,w,h,c,g[0]/g_cf_tw,g[1]/g_cf_th,g[2]/g_cf_tw,g[3]/g_cf_th);
  x+=g[4]*scale;
 }
 return x-origin;
}
static void cv_geometry(float width,float height){
 float scale=height/1080.0f,x,y,w=g_cv_scope==2?580:600,step=24,history,top,right;DWORD i,limit=g_cv_scope==2?4:8;
 if(width/1920.0f<scale)scale=width/1920.0f;
 if(g_cf_height+2>step*scale)step=(g_cf_height+2)/scale;
 w*=scale;x=g_cv_scope==2?(width-w)*0.5f-14*scale:30*scale;
 y=g_cv_scope==2?height-38*scale:height*0.76f;
 if(y+g_cf_height+8*scale>height)y=height-g_cf_height-8*scale;
 history=y-8*scale;top=history-limit*step*scale;right=x+w-24*scale;g_cv_vertices=0;
 if(g_cv_edit){
  WORD title[96];title[0]=0;mi_add(title,96,g_cl_channel?L"TEAM CHAT":L"ALL CHAT");
  mi_add(title,96,L" | Tab: All/Team | Wheel/PgUp/PgDn | Esc");
  cv_box(x-8*scale,top-g_cf_height-3*scale,w+16*scale,(limit*step+19)*scale+2*g_cf_height,0xc520252b);
  cv_box(x-2*scale,top-2*scale,w+4*scale,(limit*step+2)*scale,0x66202831);
  cv_text(x,top-g_cf_height-4*scale,title,0xffd8e2ec,0,0,scale,right+20*scale);
  cv_box(x-2*scale,y-2*scale,w+4*scale,g_cf_height+4*scale,0xd014181e);
  cv_box(x+w-10*scale,top,6*scale,limit*step*scale,0x773d4854);
  {float thumb=(g_cv_total>limit?(float)limit/g_cv_total:1)*limit*step*scale;
   float position=g_cv_total>1?(float)(g_cv_total-1-g_cv_scroll)/(g_cv_total-1):1;
   if(thumb<12*scale)thumb=12*scale;
   cv_box(x+w-10*scale,top+(limit*step*scale-thumb)*position,6*scale,thumb,0xbbadbac8);
  }
 }
 for(i=0;i<g_cv_count;i++){
  CV_ROW *row=&g_cv_rows[i];float rowy=history-(g_cv_count-i)*step*scale;
  cv_text(x,rowy,row->text,(row->alpha<<24)|0xffffff,row->prefix,row->colour,scale,right);
 }
 if(g_cv_edit){
  float textx=x+cv_text(x,y,g_cl_channel?L"Team: ":L"Say: ",0xffd8e2ec,0,0,scale,right),caret=textx,cur;
  DWORD first=0;float remaining=right-textx;
  for(i=0;i<g_cv_caret;i++)caret+=cv_advance(g_cv_draft[i]);
  while(first<g_cv_caret&&caret-textx>remaining-12*scale){caret-=cv_advance(g_cv_draft[first++]);}
  g_cv_first=first;cur=textx;
  for(i=first;g_cv_draft[i];i++){
   float advance=cv_advance(g_cv_draft[i]);
   if(cur+advance>right)break;
   if(i>=g_cv_sel0&&i<g_cv_sel1)cv_box(cur,y,advance,g_cf_height,0xb84d789e);
   cur+=advance;
  }
  cv_text(textx,y,g_cv_draft+first,0xffffffff,0,0,scale,right);
  if((pGetTickCount()/500)%2==0)cv_box(caret,y+2,1,g_cf_height-4,0xffffffff);
 }
}
#include "menu_hd15.inc"
static void cv_submit(DWORD context,float width,float height,int panel){
 DWORD dev=cv_device(context),saved=0,i,j;float layout_scale=height/1080.0f;int ok=0;
 static const DWORD states[][2]={{7,0},{14,0},{15,0},{19,5},{20,6},{22,1},{27,1},{28,0},{52,0},{137,0},{152,0},{168,15},{171,1},{174,0},{194,0},{206,0}};
 static const DWORD texture[][3]={{0,1,4},{0,2,2},{0,3,0},{0,4,4},{0,5,2},{0,6,0},{0,11,0},{0,24,0},{1,1,1}};
 static const DWORD sampler[][2]={{1,3},{2,3},{5,2},{6,2},{7,0},{11,0}};
 struct {DWORD x,y,w,h;float min,max;} viewport={0,0,(DWORD)width,(DWORD)height,0,1};
 if(!dev||((CV_1)(ULONG_PTR)cv_method(dev,3))(dev)<0||!cv_atlas(dev))goto failed;
 if(width/1920.0f<layout_scale)layout_scale=width/1920.0f;
 g_cf_wrap=(g_cv_scope==2?556:576)*layout_scale;
 if(panel)ui15_geometry(width,height);else {cv_update();cv_geometry(width,height);}if(!g_cv_vertices){if(panel&&g_ui15_hidden)ui15_colours(0);g_cv_ready=1;return;}
 if(((CV_3)(ULONG_PTR)cv_method(dev,59))(dev,1,(DWORD)(ULONG_PTR)&saved)<0||!saved){cv_release(saved);goto failed;}
 if(((CV_1)(ULONG_PTR)cv_method(saved,4))(saved)<0)goto restore;
 if(((CV_2)(ULONG_PTR)cv_method(dev,47))(dev,(DWORD)(ULONG_PTR)&viewport)<0)goto restore;
 if(((CV_2)(ULONG_PTR)cv_method(dev,92))(dev,0)<0||((CV_2)(ULONG_PTR)cv_method(dev,107))(dev,0)<0||((CV_2)(ULONG_PTR)cv_method(dev,89))(dev,0x144)<0)goto restore;
 for(i=0;i<sizeof(states)/sizeof(states[0]);i++)if(((CV_3)(ULONG_PTR)cv_method(dev,57))(dev,states[i][0],states[i][1])<0)goto restore;
 for(i=0;i<sizeof(texture)/sizeof(texture[0]);i++)if(((CV_4)(ULONG_PTR)cv_method(dev,67))(dev,texture[i][0],texture[i][1],texture[i][2])<0)goto restore;
 for(i=0;i<sizeof(sampler)/sizeof(sampler[0]);i++)if(((CV_4)(ULONG_PTR)cv_method(dev,69))(dev,0,sampler[i][0],sampler[i][1])<0)goto restore;
 if(((CV_3)(ULONG_PTR)cv_method(dev,102))(dev,0,1)<0)goto restore;
 for(i=0;i<g_cv_vertices;i=j){
  DWORD kind=g_cf_kind[i/6];j=i+6;while(j<g_cv_vertices&&g_cf_kind[j/6]==kind)j+=6;
  if(((CV_3)(ULONG_PTR)cv_method(dev,65))(dev,0,kind?g_cv_texture:g_cf_white)<0||
     ((CV_2)(ULONG_PTR)cv_method(dev,107))(dev,kind?g_cf_shader:0)<0)goto restore;
  if(((CV_5)(ULONG_PTR)cv_method(dev,83))(dev,4,(j-i)/3,(DWORD)(ULONG_PTR)(g_cv_vertex+i),sizeof(CV_VERTEX))<0)goto restore;
 }
 ok=1;
restore:
 if(((CV_1)(ULONG_PTR)cv_method(saved,5))(saved)<0)ok=0;cv_release(saved);
 if(ok){if(panel){if(!g_ui15_hidden)ui15_colours(1);}else g_cv_ready=1;return;}
failed:
 if(panel){if(g_ui15_hidden)ui15_colours(0);return;}
 g_cv_ready=0;if(cl_state()==1||cl_state()==2)__atomic_store_n(&g_cl_cancel,1,__ATOMIC_RELEASE);
 if(g_cv_logs++<4)cl_log("CI9 live-font renderer unavailable; input capture cancelled");
}

static void cv_draw(DWORD context,float width,float height){cv_submit(context,width,height,0);}
static void ui15_draw(DWORD context,float width,float height){cv_submit(context,width,height,1);}
