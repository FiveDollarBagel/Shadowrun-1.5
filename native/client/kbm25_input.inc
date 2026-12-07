/* KBM27: native resolved control mode and native keyboard codes.
 * Retail 4509B0 writes profile +A3 through settings message 13; 73FF70
 * resolves this preference exactly as the retail settings getter does.
 * 6777EA..677D?? maps DI scan codes to these native key IDs.
 */
#define K25_COUNT 14
#define K25_UNBOUND 0xbaUL
#define K25_ACTION 0x100UL
static const DWORD k25_defaults[K25_COUNT][2]={
 {0x2d,0xba},{0x1b,0xba},{0x1f,0xba},{0x1c,0xba},{0xb1,0xba},{0x20,0xba},
 {0x47,0xba},{0x3b,0xba},{0x1e,0xba},{0x46,0xba},{0x1d,0xba},{0x45,0xba},{0x48,0xba},{0x51,0x8f}};
static const WORD *k25_names[K25_COUNT]={L"Tree of Life",L"Resurrect",L"Strangle",L"Gust",L"Teleport",L"Summon",L"Anti-Magic",L"Grenade",L"Smoke",L"Glider",L"Wired Reflexes",L"Smartlink",L"Enhanced Vision",L"Equip Ability"};
static DWORD g_k25_keys[K25_COUNT][2],g_k25_user=0xffffffffUL,g_k25_revision=1;
static char g_k25_path[300];
static DWORD k25_user(void){DWORD s=kbm1_u32(g_kbm1_base+0xe79fd8),u;
 if(!guide72_range(s,0x2d4,0))return 4;
 u=kbm1_u32(s+0x2d0);return u<4?u:4;
}
/* KBM27: follow the SAME resolved preference as retail 74B320 -> 73FF70.
 * The raw profile byte may be false while the native menu displays Default
 * PC because retail itself falls back when a gamepad is unavailable. Do not
 * duplicate or bypass that title-owned decision with XInput/device polling. */
static DWORD k27_mode_for_user(DWORD u){DWORD p,provider,vt,fn;
 typedef BYTE (__thiscall *NATIVE_MODE)(void*,DWORD);
 if(u>=4)return 4;
 p=kbm1_u32(g_kbm1_base+0x1553dcc+u*4);
 if(!guide72_range(p,0xb4,0))return 4;
 provider=kbm1_u32(g_kbm1_base+0x153de5c);
 if(!guide72_range(provider,4,0))return 4;
 vt=kbm1_u32(provider);if(!guide72_range(vt,0x24,0))return 4;
 fn=kbm1_u32(vt+0x20);if(!fn||!guide72_range(fn,1,0))return 4;
 return ((NATIVE_MODE)(ULONG_PTR)(g_kbm1_base+0x33ff70))((void*)(ULONG_PTR)p,u)?0:5;
}
static DWORD k25_mode(void){DWORD u=k25_user();
 if(u>=4||!kbm1_u32(g_kbm1_base+0x113cdc0+u*4))return 4;
 return k27_mode_for_user(u);
}
static void k25_setting(char *out,DWORD i,DWORD col){char a[16],*p=out;
 p=m109_cat(p,"Ability");u32dec(a,i);p=m109_cat(p,a);p=m109_cat(p,col?"Secondary":"Primary");*p=0;
}
static int k25_valid(DWORD k){return k==K25_UNBOUND||(k>=0x1b&&k<=0xa9)||(k>=0xb0&&k<=0xb9);}
static void k25_load_user(DWORD u){DWORD i,j,n,v;char sec[24]="KeyboardUser0",key[40],val[20];
 if(u>=4||u==g_k25_user)return;
 if(!g_k25_path[0]){for(i=0;i<299&&g_fov_path[i];++i)g_k25_path[i]=g_fov_path[i];g_k25_path[i]=0;
  while(i&&g_k25_path[i-1]!='\\'&&g_k25_path[i-1]!='/')--i;
  if(i)*m109_cat(g_k25_path+i,"Shadowrun_Controls.ini")=0;
 }
 sec[12]=(char)('0'+u);
 for(i=0;i<K25_COUNT;++i)for(j=0;j<2;++j){v=k25_defaults[i][j];
  if(pGetPrivateProfileStringA&&g_k25_path[0]){k25_setting(key,i,j);pGetPrivateProfileStringA(sec,key,"",val,sizeof(val),g_k25_path);
   if(val[0]){v=0;for(n=0;val[n]&&n<4;++n){if(val[n]<'0'||val[n]>'9'){v=K25_UNBOUND;break;}v=v*10+val[n]-'0';}if(!k25_valid(v))v=K25_UNBOUND;}}
  g_k25_keys[i][j]=v;
 }
 g_k25_user=u;++g_k25_revision;
}
static void k25_load(void){k25_load_user(k25_user());}
static int k25_save(DWORD keys[K25_COUNT][2]){DWORD i,j;char sec[24]="KeyboardUser0",key[40],v[20];int ok=1;
 if(g_k25_user>=4||!fov_write_ini||!g_k25_path[0])return 0;
 sec[12]=(char)('0'+g_k25_user);
 for(i=0;i<K25_COUNT;++i)for(j=0;j<2;++j){k25_setting(key,i,j);u32dec(v,keys[i][j]);if(!fov_write_ini(sec,key,v,g_k25_path))ok=0;}
 return ok;
}
static int k25_physical_down(DWORD first,DWORD second){DWORD manager,array,count,p,values;
 manager=kbm1_u32(g_kbm1_base+0xe79680);if(!guide72_range(manager,0x34,0))return 0;
 array=kbm1_u32(manager+0x2c);count=kbm1_u32(manager+0x30);
 if(!count||count>8||!guide72_range(array,count*4,0))return 0;
 /* Read the same KeyboardMouseInputController state that native menu capture
  * reads. Identity here selects keyboard key values, never the UI mode. */
 for(DWORD i=0;i<count;++i){p=kbm1_u32(array+i*4);
  if(!guide72_range(p,0x20,0)||kbm1_u32(p)!=g_kbm1_base+0xb3a02c||!*(BYTE*)(ULONG_PTR)(p+0x1d))continue;
  values=kbm1_u32(p+0xc);if(!guide72_range(values,0xba*4,0))return 0;
  if((first<K25_UNBOUND&&*(float*)(ULONG_PTR)(values+first*4)>0.5f)||
     (second<K25_UNBOUND&&*(float*)(ULONG_PTR)(values+second*4)>0.5f))return 1;
 }
 return 0;
}
static int k25_down(DWORD index){
 if(index>=K25_COUNT)return 0;k25_load();
 return k25_physical_down(g_k25_keys[index][0],g_k25_keys[index][1]);
}
static DWORD k25_primary(DWORD i){if(i>=K25_COUNT)return K25_UNBOUND;k25_load();return g_k25_keys[i][0]!=K25_UNBOUND?g_k25_keys[i][0]:g_k25_keys[i][1];}
static void k25_label(DWORD index,WORD *out){
 static WORD cache[K25_COUNT][32];static DWORD rev;DWORD i,j,s=0;
 typedef DWORD (__attribute__((thiscall)) *NAME)(void*,DWORD*,DWORD);
 typedef void (__attribute__((thiscall)) *FREE)(void*);
 if(rev!=g_k25_revision){
  for(i=0;i<K25_COUNT;++i){cache[i][0]=0;s=0;
   if(k25_primary(i)==K25_UNBOUND)continue;
   ((NAME)(ULONG_PTR)(g_kbm1_base+0x622d0))(0,&s,k25_primary(i));
   if(guide72_range(s,2,0)){for(j=0;j<31&&guide72_range(s+j*2,2,0)&&((WORD*)(ULONG_PTR)s)[j];++j)cache[i][j]=((WORD*)(ULONG_PTR)s)[j];cache[i][j]=0;}
   ((FREE)(ULONG_PTR)(g_kbm1_base+0x114f))(&s);
   /* Compact mouse labels; other names remain the game's localized strings. */
   if(k25_primary(i)>=0xb0&&k25_primary(i)<=0xb7){cache[i][0]='M';cache[i][1]=(WORD)('1'+k25_primary(i)-0xb0);cache[i][2]=0;}
  }rev=g_k25_revision;
 }
 if(index>=K25_COUNT){out[0]=0;return;}for(i=0;i<31&&cache[index][i];++i)out[i]=cache[index][i];out[i]=0;
}
