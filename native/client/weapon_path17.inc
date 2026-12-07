/* WD17 diagnostics only. Called under the existing drop-observer lock.
 * Keep the first eight rejected paths and the latest additional rejection.
 * Store every retained contact (up to the native observer's 16-contact bound).
 * No extra casts, allocation, file I/O, or changes to acceptance decisions.
 * Separate static storage keeps WD1_DROP and its sampling stack unchanged. */
typedef struct {
 DWORD total,kept,invalid,captured,pawn_skipped,weapon_skipped,words[16][16];
} WD17_CONTACTS;
typedef struct {
 DWORD ordinal,cast,trial,sweep_reason,overlap_reason,start[3],end[3];
 WD17_CONTACTS sweep,overlap;
} WD17_PATH;
typedef struct {DWORD serial,seen;WD17_PATH paths[9];} WD17_RECORD;
static WD17_RECORD g_wd17_paths[16];
/* Reasons mirror wd15_contacts_valid without changing its result:
 * 1 non-finite value, 2 non-unit normal, 4 invalid sweep fraction,
 * 8 initial overlap/clearance <= .025, 16 collector invalid/overflow.
 * Any retained sweep hit independently rejects the path, even reason=0. */
static DWORD wd17_reasons(WD7_COLLECTOR *c,int initial){
 DWORD i,j,reason=c->invalid?16:0;float n,d;int finite;
 for(i=0;i<c->kept&&i<16;i++){
  finite=1;for(j=0;j<8;j++)if(!wd7_finite(wd7_float(c->hits[i][j])))finite=0;
  if(!finite){reason|=1;continue;}
  n=0;for(j=4;j<7;j++)n+=wd7_float(c->hits[i][j])*wd7_float(c->hits[i][j]);
  if(n<.9f||n>1.1f)reason|=2;
  d=wd7_float(c->hits[i][7]);
  if(initial){if(d<=.025f)reason|=8;}else if(d<0||d>1)reason|=4;
 }return reason;
}
static void wd17_contacts(WD17_CONTACTS *d,WD7_COLLECTOR *c){
 DWORD i,j,root,shape;d->total=c->total;d->kept=c->kept;d->invalid=c->invalid;
 d->pawn_skipped=c->pawn_skipped;d->weapon_skipped=c->weapon_skipped;
 d->captured=c->kept<16?c->kept:16;
 for(i=0;i<d->captured;i++){
  for(j=0;j<12;j++)d->words[i][j]=c->hits[i][j];
  for(j=12;j<16;j++)d->words[i][j]=0xffffffffUL;
  root=c->hits[i][10];
  if(!guide72_range(root,0x20,0))continue;
  d->words[i][12]=kbm1_u32(root+0x1c);shape=kbm1_u32(root);
  if(!guide72_range(shape,16,0))continue;
  d->words[i][13]=kbm1_u32(shape);d->words[i][14]=kbm1_u32(shape+12);d->words[i][15]=shape;
 }
}
__declspec(noinline) static void wd17_record(WD1_DROP *r,float *tr,const float *end,
 WD7_COLLECTOR *sweep,WD7_COLLECTOR *overlap){
 DWORD a=(DWORD)(ULONG_PTR)r,b=(DWORD)(ULONG_PTR)g_wd1_drops,index,j,n;
 WD17_RECORD *record;WD17_PATH *d;
 if(a<b||a-b>=sizeof(g_wd1_drops)||(a-b)%sizeof(WD1_DROP)||!r->serial)return;
 index=(a-b)/sizeof(WD1_DROP);record=&g_wd17_paths[index];
 if(record->serial!=r->serial){record->serial=r->serial;record->seen=0;}
 n=record->seen++;d=&record->paths[n<8?n:8];
 d->ordinal=n+1;d->cast=r->wd7_sweeps-1;d->trial=r->wd15_trials;
 d->sweep_reason=wd17_reasons(sweep,0);d->overlap_reason=wd17_reasons(overlap,1);
 for(j=0;j<3;j++){d->start[j]=wd7_bits(tr[12+j]);d->end[j]=wd7_bits(end[j]);}
 wd17_contacts(&d->sweep,sweep);wd17_contacts(&d->overlap,overlap);
}
