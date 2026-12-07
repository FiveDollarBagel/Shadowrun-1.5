/* PA2: enlarge the native title profile writer, retaining PA1 legacy reads.
 * Native serialization remains unchanged; its fixed 1008-byte budget was exhausted.
 * No invented completed-training flags or blanket popup suppression.
 */
#define PA1_ID 0x63e83fffUL
#define PA1_SIZE 16384UL
#define PA1_LEGACY_SIZE 1024UL
#define PA1_DISK (24UL+PA1_SIZE)
#define PA1_PATH 1024UL
typedef DWORD (STDCALL *PA1_ENV)(const WORD*,WORD*,DWORD);
typedef BOOL (STDCALL *PA1_DIR)(const WORD*,void*);
typedef DWORD (STDCALL *PA1_ATTR)(const WORD*);
typedef BOOL (STDCALL *PA1_MOVE)(const WORD*,const WORD*,DWORD);
typedef BOOL (STDCALL *PA1_DELETE)(const WORD*);
typedef BOOL (STDCALL *PA1_FLUSH)(HANDLE);
static PA1_ENV pa1_env;static PA1_DIR pa1_dir;static PA1_ATTR pa1_attr;
static PA1_MOVE pa1_move;static PA1_DELETE pa1_delete;static PA1_FLUSH pa1_flush;
static DWORD g_pa1_ready,g_pa1_tag,g_pa1_loaded,g_pa1_valid,g_pa1_saved_log,g_pa1_size;
static volatile LONG g_pa1_lock;
static BYTE g_pa1_data[PA1_SIZE];
/* Shared only while g_pa1_lock is held; avoids large x86 stack frames. */
static BYTE g_pa2_disk[PA1_DISK+1];
static WORD g_pa1_path[PA1_PATH],g_pa1_temp[PA1_PATH],g_pa1_legacy[PA1_PATH];

/* Verified immediate operands in the native profile-save constructor setup.
 * The old global 1024-byte buffer remains untouched. A DLL-owned buffer has
 * the same lifetime as the game. Install before the first profile read/save.
 */
static BYTE g_pa2_native[PA1_SIZE];
static DWORD g_pa2_install_state;
typedef BOOL (STDCALL *PA2_FLUSH_CODE)(HANDLE,const void*,DWORD);
static int pa2_install(void){
 DWORD b,old=0,tmp=0,i;BYTE *start;PA2_FLUSH_CODE flush;
 DWORD sites[5]={0x33690a,0x33690f,0x336934,0x33695c,0x336966};
 DWORD offsets[5]={1,1,1,6,6};
 DWORD values[5]={(DWORD)(ULONG_PTR)g_pa2_native,PA1_SIZE,PA1_SIZE-16,PA1_SIZE,(DWORD)(ULONG_PTR)g_pa2_native};
 BYTE expected[5][10]={{0x68},{0x68,0,4,0,0},{0x68,0xf0,3,0,0},{0xc7,0x05},{0xc7,0x05}};
 DWORD lengths[5]={5,5,5,10,10};
 if(g_pa2_install_state)return g_pa2_install_state==1;
 b=ct_title_base();if(!b||!init_kernel()||!pVirtualProtect||!pGetProcAddress)return 0;
 *(DWORD*)(expected[0]+1)=b+0x1543978;
 *(DWORD*)(expected[3]+2)=b+0x1543598;*(DWORD*)(expected[3]+6)=1024;
 *(DWORD*)(expected[4]+2)=b+0x154359c;*(DWORD*)(expected[4]+6)=b+0x1543978;
 for(i=0;i<5;i++){DWORD j;const BYTE *q=(const BYTE*)(ULONG_PTR)(b+sites[i]);if(!mh24_safe(b+sites[i],lengths[i]))return 0;for(j=0;j<lengths[i];j++)if(q[j]!=expected[i][j]){g_pa2_install_state=2;append_line("PA2 native profile writer differs; capacity patch refused");return 0;}}
 flush=(PA2_FLUSH_CODE)pGetProcAddress(find_module("kernel32.dll"),"FlushInstructionCache");if(!flush)return 0;
 start=(BYTE*)(ULONG_PTR)(b+sites[0]);
 if(!pVirtualProtect(start,0x66,0x40,&old))return 0;
 for(i=0;i<5;i++)*(volatile DWORD*)(ULONG_PTR)(b+sites[i]+offsets[i])=values[i];
 if(!flush((HANDLE)(ULONG_PTR)0xffffffffUL,start,0x66)){
  for(i=0;i<5;i++)*(volatile DWORD*)(ULONG_PTR)(b+sites[i]+offsets[i])=*(DWORD*)(expected[i]+offsets[i]);
  flush((HANDLE)(ULONG_PTR)0xffffffffUL,start,0x66);pVirtualProtect(start,0x66,old,&tmp);return 0;
 }
 pVirtualProtect(start,0x66,old,&tmp);g_pa2_install_state=1;
 append_line("PA2 native profile capacity 16384 bytes; legacy PA1 profile retained");return 1;
}

static DWORD pa1_hash(const BYTE*p,DWORD n){DWORD h=2166136261UL;while(n--)h=(h^*p++)*16777619UL;return h;}
static int pa1_load_api(void){HMODULE k;
 if(g_pa1_ready)return 1;
 if(!pGetProcAddress&&!init_kernel())return 0;k=find_module("kernel32.dll");if(!k||!pGetProcAddress)return 0;
 pa1_env=(PA1_ENV)pGetProcAddress(k,"GetEnvironmentVariableW");pa1_dir=(PA1_DIR)pGetProcAddress(k,"CreateDirectoryW");
 pa1_attr=(PA1_ATTR)pGetProcAddress(k,"GetFileAttributesW");pa1_move=(PA1_MOVE)pGetProcAddress(k,"MoveFileExW");
 pa1_delete=(PA1_DELETE)pGetProcAddress(k,"DeleteFileW");pa1_flush=(PA1_FLUSH)pGetProcAddress(k,"FlushFileBuffers");
 if(!pa1_env||!pa1_dir||!pa1_attr||!pa1_move||!pa1_delete||!pa1_flush||!pCreateFileW||!pReadFile||!pWriteFile||!pCloseHandle||!pGetLastError)return 0;
 g_pa1_ready=1;return 1;
}
static void pa1_lock(void){while(a1_cas(&g_pa1_lock,0,1)!=0){if(pSleep)pSleep(1);}}
static void pa1_unlock(void){__asm__ __volatile__("":::"memory");g_pa1_lock=0;}
static int pa1_append(WORD*p,const WORD*s){DWORD n=0,i=0;while(n<PA1_PATH&&p[n])n++;while(s[i]){if(n+1>=PA1_PATH)return 0;p[n++]=s[i++];}p[n]=0;return 1;}
static int pa1_directory(WORD*p){DWORD a=pa1_attr(p);
 if(a==0xffffffffUL){if(!pa1_dir(p,0))return 0;a=pa1_attr(p);}
 return a!=0xffffffffUL&&(a&0x10)&&!(a&0x400);
}
static int pa1_regular_or_missing(const WORD*p){DWORD a=pa1_attr(p);return a==0xffffffffUL||!(a&(0x10|0x400));}
static int pa1_path(DWORD tag){DWORD n,i;WORD name[32];static const char hex[]="0123456789abcdef";
 n=pa1_env(L"LOCALAPPDATA",g_pa1_path,PA1_PATH);
 if(n<3||n>=PA1_PATH-100||g_pa1_path[1]!=':'||(g_pa1_path[2]!='\\'&&g_pa1_path[2]!='/'))return 0;
 /* Check existing base and each component used for writes, without redirecting a linked leaf. */
 if(!pa1_directory(g_pa1_path))return 0;
 if(!pa1_append(g_pa1_path,L"\\ShadowrunRE")||!pa1_directory(g_pa1_path))return 0;
 if(!pa1_append(g_pa1_path,L"\\Profiles")||!pa1_directory(g_pa1_path))return 0;
 name[0]='\\';for(i=0;i<8;i++)name[1+i]=hex[(tag>>(28-i*4))&15];name[9]=0;
 if(!pa1_append(g_pa1_path,name)||!pa1_directory(g_pa1_path))return 0;
 for(i=0;i<PA1_PATH;i++){g_pa1_legacy[i]=g_pa1_path[i];if(!g_pa1_path[i])break;}
 if(!pa1_append(g_pa1_legacy,L"\\title-profile-pa1.bin")||!pa1_regular_or_missing(g_pa1_legacy))return 0;
 if(!pa1_append(g_pa1_path,L"\\title-profile-pa2.bin"))return 0;
 for(i=0;i<PA1_PATH;i++){g_pa1_temp[i]=g_pa1_path[i];if(!g_pa1_path[i])break;}
 return pa1_append(g_pa1_temp,L".tmp")&&pa1_regular_or_missing(g_pa1_path)&&pa1_regular_or_missing(g_pa1_temp);
}
static int pa1_begin(DWORD tag){BYTE *disk=g_pa2_disk;DWORD got=0,size,version;HANDLE f;int legacy=0;
 if(g_pa1_loaded&&g_pa1_tag==tag)return 1;
 g_pa1_loaded=0;g_pa1_valid=0;g_pa1_saved_log=0;g_pa1_size=0;g_pa1_tag=tag;
 if(!pa1_load_api()||!pa1_path(tag))return 0;
 f=pCreateFileW(g_pa1_path,0x80000000UL,1,0,3,0x80,0);
 if(f==(HANDLE)(ULONG_PTR)0xffffffffUL){
  DWORD error=pGetLastError();if(error!=2&&error!=3)return 0;
  legacy=1;f=pCreateFileW(g_pa1_legacy,0x80000000UL,1,0,3,0x80,0);
 }
 if(f!=(HANDLE)(ULONG_PTR)0xffffffffUL){
  int ok=pReadFile(f,disk,PA1_DISK+1,&got,0);pCloseHandle(f);if(!ok)return 0;
  size=legacy?PA1_LEGACY_SIZE:PA1_SIZE;version=legacy?1:2;
  if(got==24+size&&*(DWORD*)disk==0x31505253UL&&*(DWORD*)(disk+4)==version&&
    *(DWORD*)(disk+8)==tag&&*(DWORD*)(disk+12)==PA1_ID&&*(DWORD*)(disk+16)==size&&
    *(DWORD*)(disk+20)==pa1_hash(disk+24,size)){
   mem_zero(g_pa1_data,PA1_SIZE);memcpy(g_pa1_data,disk+24,size);g_pa1_valid=1;g_pa1_size=size;
   append_line(legacy?"PA2 legacy native profile restored":"PA2 expanded native profile restored");
  }else {append_line("PA2 invalid profile preserved; refusing to overwrite");return 0;}
 }else{DWORD error=pGetLastError();if(error!=2&&error!=3)return 0;}
 g_pa1_loaded=1;return 1;
}
static int pa1_write(DWORD tag,const BYTE*data){BYTE *disk=g_pa2_disk;DWORD wrote=0,i;HANDLE f;int ok;
 if(!pa2_install()||!pa1_begin(tag))return 0;
 if(g_pa1_valid&&g_pa1_size==PA1_SIZE){for(i=0;i<PA1_SIZE&&g_pa1_data[i]==data[i];i++);if(i==PA1_SIZE)return 1;}
 if(!pa1_regular_or_missing(g_pa1_path)||!pa1_regular_or_missing(g_pa1_temp))return 0;
 *(DWORD*)disk=0x31505253UL;*(DWORD*)(disk+4)=2;*(DWORD*)(disk+8)=tag;*(DWORD*)(disk+12)=PA1_ID;
 *(DWORD*)(disk+16)=PA1_SIZE;*(DWORD*)(disk+20)=pa1_hash(data,PA1_SIZE);memcpy(disk+24,data,PA1_SIZE);
 f=pCreateFileW(g_pa1_temp,0x40000000UL,0,0,2,0x80,0);if(f==(HANDLE)(ULONG_PTR)0xffffffffUL)return 0;
 ok=pWriteFile(f,disk,PA1_DISK,&wrote,0)&&wrote==PA1_DISK&&pa1_flush(f);pCloseHandle(f);
 if(ok)ok=pa1_move(g_pa1_temp,g_pa1_path,1|8); /* atomic replace + write-through */
 if(!ok){pa1_delete(g_pa1_temp);return 0;}
 memcpy(g_pa1_data,data,PA1_SIZE);g_pa1_valid=1;g_pa1_size=PA1_SIZE;
 if(!g_pa1_saved_log){g_pa1_saved_log=1;append_line("PA2 expanded native profile saved");}
 return 1;
}
/* Keep the other seven system preference values at their existing defaults. */
static DWORD pa1_read(DWORD title,DWORD user,DWORD count,const DWORD*ids,DWORD*size,void*results,void*overlapped){
 DWORD i,required,tag,extra=0;BYTE*base=(BYTE*)results;BYTE*payload;
 (void)title;(void)overlapped;
 pa1_lock();pa2_install();pa1_unlock();
 if(!size||user||count>64||(count&&!ids))return ERROR_INVALID_PARAMETER;
 for(i=0;i<count;i++)if(ids[i]==PA1_ID)extra+=PA1_SIZE;
 required=8+count*40+extra;
 if(!results||*size<required){*size=required;return 122;}
 tag=local_instance_tag();mem_zero(base,required);*(DWORD*)base=count;*(void**)(base+4)=base+8;payload=base+8+count*40;
 pa1_lock();if(extra)pa1_begin(tag);
 for(i=0;i<count;i++){BYTE*e=base+8+i*40;
  *(DWORD*)(e+4)=user;*(ULONGLONG*)(e+8)=0x5348525500000000ULL|tag;*(DWORD*)(e+16)=ids[i];e[24]=1;
  if(ids[i]==PA1_ID&&g_pa1_loaded&&g_pa1_tag==tag&&g_pa1_valid){
   *(DWORD*)e=2;e[24]=6;*(DWORD*)(e+32)=g_pa1_size;*(void**)(e+36)=payload;memcpy(payload,g_pa1_data,g_pa1_size);payload+=g_pa1_size;
  }
 }
 pa1_unlock();*size=required;return 0;
}
static DWORD pa1_store(DWORD user,DWORD count,const void*settings,void*overlapped){DWORD i,tag,status=0,found=0;const BYTE*data=0;
 if(user||count>64||(count&&!settings))return ERROR_INVALID_PARAMETER;
 for(i=0;i<count;i++){const BYTE*e=(const BYTE*)settings+i*40;
  if(*(const DWORD*)(e+16)!=PA1_ID)continue;
  if(++found>1||e[24]!=6||*(const DWORD*)(e+32)!=PA1_SIZE||!*(const BYTE*const*)(e+36))return ERROR_INVALID_PARAMETER;
  data=*(const BYTE*const*)(e+36);
 }
 if(data){tag=local_instance_tag();pa1_lock();if(!pa1_write(tag,data)){status=29;append_line("PA2 profile save failed; previous saved profile retained");}pa1_unlock();}
 if(overlapped){DWORD*p=(DWORD*)overlapped;p[0]=status;p[1]=0;p[6]=status?0x80004005UL:0;return 997;}
 return status;
}
