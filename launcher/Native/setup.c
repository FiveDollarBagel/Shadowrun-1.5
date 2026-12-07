#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <windowsx.h>
#include <commctrl.h>
#include <shlobj.h>
#include <shellapi.h>
#include <winhttp.h>
#include <bcrypt.h>
#include <stdio.h>
#include <stdint.h>
#include <wchar.h>
#include "package_manifest.h"
#include "build_info.h"
#include "permissions.h"
#define MSG_STATUS (WM_APP+1)
#define MSG_PROGRESS (WM_APP+2)
#define MSG_FINISH (WM_APP+3)
#define MSG_INSTALL (WM_APP+4)
#define MSG_META (WM_APP+5)
#define ID_PATH 101
#define ID_BROWSE 102
#define ID_INSTALL 103
#define ID_CANCEL 104
#define ID_REMOVE 105
#define ID_MINIMIZE 106
#define ID_CLOSE 107
static HWND mainwin,pathbox,browse,install,cancel,removebtn,progress,minimizebtn,closebtn;
static HINSTANCE instance;
static HBITMAP background;
static HBRUSH dark,field;
static HFONT normal,titlefont,small,systemfont;
static int progress_percent=0;
static volatile LONG64 preview_size=LOCAL_PAYLOAD_SIZE;
static UINT dpi=96;
static volatile LONG stop_requested=0,phase=0;
static int local_mode=0,remove_mode=0,done=0,close_pending=0;
static wchar_t parent[1024],root[1024],targetroot[1024],stage[MAX_PATH],exe[MAX_PATH],statusfile[MAX_PATH];
static wchar_t status[900]=L"";
static const wchar_t *regkey=L"Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\ShadowrunRELauncher";
static int scale(int n){return MulDiv(n,dpi,96);}
static void send_status(const wchar_t *s){size_t n=(wcslen(s)+1)*sizeof(wchar_t);wchar_t *copy=HeapAlloc(GetProcessHeap(),0,n);if(copy){memcpy(copy,s,n);if(!PostMessageW(mainwin,MSG_STATUS,0,(LPARAM)copy))HeapFree(GetProcessHeap(),0,copy);}}
static int cancelled(void){return InterlockedCompareExchange(&stop_requested,0,0)!=0;}
static void log_error(const wchar_t *what,DWORD code){wchar_t p[MAX_PATH],line[1024];GetTempPathW(MAX_PATH,p);wcscat(p,L"Shadowrun-Native-Setup.log");HANDLE h=CreateFileW(p,FILE_APPEND_DATA,FILE_SHARE_READ,0,OPEN_ALWAYS,FILE_ATTRIBUTE_NORMAL,0);if(h!=INVALID_HANDLE_VALUE){swprintf(line,1024,L"%ls (code %lu)\r\n",what,(unsigned long)code);DWORD n;WriteFile(h,line,(DWORD)(wcslen(line)*2),&n,0);CloseHandle(h);}}
static int fail(const wchar_t *s,DWORD code){wchar_t msg[900];swprintf(msg,900,L"%ls\nCode: %lu. You can retry. Log: %%TEMP%%\\Shadowrun-Native-Setup.log",s,(unsigned long)code);log_error(s,code);send_status(msg);return 0;}
static int normalize_root(void){
 GetWindowTextW(pathbox,parent,1024);size_t n=wcslen(parent);
 while(n>3 && (parent[n-1]=='\\'||parent[n-1]=='/'))parent[--n]=0;
 if(n<3||n>190||!((parent[0]>='A'&&parent[0]<='Z')||(parent[0]>='a'&&parent[0]<='z'))||parent[1]!=':'||parent[2]!='\\')return 0;
 for(size_t i=2;i<n;i++)if(parent[i]<32||wcschr(L"\"<>|?*:/",parent[i]))return 0;
 if(!GetFullPathNameW(parent,1024,root,0))return 0;
 wchar_t *leaf=wcsrchr(root,L'\\');if(!leaf||_wcsicmp(leaf+1,L"Shadowrun")){if(root[wcslen(root)-1]!='\\')wcscat(root,L"\\");wcscat(root,L"Shadowrun");}
 return valid_install_root(root);
}
static int registered(wchar_t *out,DWORD capacity){DWORD bytes=capacity*sizeof(wchar_t);return RegGetValueW(HKEY_CURRENT_USER,regkey,L"InstallLocation",RRF_RT_REG_SZ,0,out,&bytes)==ERROR_SUCCESS;}
static void default_parent(void){
 wchar_t p[1024];if(registered(p,1024)){wchar_t *last=wcsrchr(p,L'\\');if(last){*last=0;if(wcslen(p)==2)wcscat(p,L"\\");wcscpy(parent,p);return;}}
 if(FAILED(SHGetFolderPathW(0,CSIDL_PROGRAM_FILESX86,0,0,parent)))SHGetFolderPathW(0,CSIDL_PROGRAM_FILES,0,0,parent);
}
static int choose_folder(void){IFileDialog *dlg=0;HRESULT hr=CoCreateInstance(&CLSID_FileOpenDialog,0,CLSCTX_INPROC_SERVER,&IID_IFileDialog,(void**)&dlg);if(FAILED(hr))return 0;
 DWORD flags=0;IFileDialog_GetOptions(dlg,&flags);IFileDialog_SetOptions(dlg,flags|FOS_PICKFOLDERS|FOS_FORCEFILESYSTEM);IFileDialog_SetTitle(dlg,L"Choose the parent folder for Shadowrun");
 IShellItem *initial=0;if(SUCCEEDED(SHCreateItemFromParsingName(parent,0,&IID_IShellItem,(void**)&initial))){IFileDialog_SetFolder(dlg,initial);IShellItem_Release(initial);}
 int ok=0;if(SUCCEEDED(IFileDialog_Show(dlg,mainwin))){IShellItem *item=0;if(SUCCEEDED(IFileDialog_GetResult(dlg,&item))){PWSTR name=0;if(SUCCEEDED(IShellItem_GetDisplayName(item,SIGDN_FILESYSPATH,&name))){SetWindowTextW(pathbox,name);CoTaskMemFree(name);ok=1;}IShellItem_Release(item);}}IFileDialog_Release(dlg);return ok;
}
/* WinHTTP defaults retain certificate validation. Redirects are refused, never downgraded. */
static HINTERNET request(HINTERNET *session,HINTERNET *connection,const wchar_t *path){
 *session=WinHttpOpen(L"ShadowrunSetup/PKG5",WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,WINHTTP_NO_PROXY_NAME,WINHTTP_NO_PROXY_BYPASS,0);if(!*session)return 0;
 WinHttpSetTimeouts(*session,15000,15000,30000,30000);
 *connection=WinHttpConnect(*session,L"downloads.example.invalid",INTERNET_DEFAULT_HTTPS_PORT,0);if(!*connection)return 0;
 HINTERNET r=WinHttpOpenRequest(*connection,L"GET",path,0,WINHTTP_NO_REFERER,WINHTTP_DEFAULT_ACCEPT_TYPES,WINHTTP_FLAG_SECURE);if(!r)return 0;
 DWORD redir=WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
 if(!WinHttpSetOption(r,WINHTTP_OPTION_REDIRECT_POLICY,&redir,sizeof(redir))||!WinHttpSendRequest(r,L"Cache-Control: no-cache\r\n",(DWORD)-1,0,0,0,0)||!WinHttpReceiveResponse(r,0)){WinHttpCloseHandle(r);return 0;}
 DWORD code=0,sz=sizeof(code);if(!WinHttpQueryHeaders(r,WINHTTP_QUERY_STATUS_CODE|WINHTTP_QUERY_FLAG_NUMBER,WINHTTP_HEADER_NAME_BY_INDEX,&code,&sz,WINHTTP_NO_HEADER_INDEX)||code!=200){WinHttpCloseHandle(r);SetLastError(code?code:ERROR_INVALID_DATA);return 0;}return r;
}
static void close_http(HINTERNET r,HINTERNET c,HINTERNET s){if(r)WinHttpCloseHandle(r);if(c)WinHttpCloseHandle(c);if(s)WinHttpCloseHandle(s);}
static int get_manifest(PackageInfo *p,int quiet){HINTERNET s=0,c=0,r=request(&s,&c,L"/private-channel/launcher-current.txt");char b[129];DWORD got=0,total=0;int ok=0;
 if(!r){DWORD e=GetLastError();close_http(r,c,s);return quiet?0:fail(L"Could not check the launcher download. Use the local test command until this release is published.",e);}
 while(!cancelled()&&total<sizeof(b)){if(!WinHttpReadData(r,b+total,sizeof(b)-total,&got))break;if(!got){ok=parse_manifest(b,total,p);break;}total+=got;}
 close_http(r,c,s);if(!ok&&!cancelled()&&!quiet)fail(L"The launcher download manifest was incomplete or unsupported.",ERROR_INVALID_DATA);return ok;
}
static int hash_file(const wchar_t *path,const char *expected,uint64_t size){
 HANDLE f=CreateFileW(path,GENERIC_READ,FILE_SHARE_READ,0,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,0);if(f==INVALID_HANDLE_VALUE)return 0;
 LARGE_INTEGER length;int ok=GetFileSizeEx(f,&length)&&length.QuadPart==(LONGLONG)size;
 BCRYPT_ALG_HANDLE alg=0;BCRYPT_HASH_HANDLE hash=0;BYTE value[32],buf[65536];DWORD got;
 if(ok)ok=BCryptOpenAlgorithmProvider(&alg,BCRYPT_SHA256_ALGORITHM,0,0)>=0;
 if(ok)ok=BCryptCreateHash(alg,&hash,0,0,0,0,0)>=0;
 while(ok){if(cancelled()){ok=0;break;}if(!ReadFile(f,buf,sizeof(buf),&got,0)){ok=0;break;}if(!got)break;ok=BCryptHashData(hash,buf,got,0)>=0;}
 if(ok)ok=BCryptFinishHash(hash,value,32,0)>=0;
 if(hash)BCryptDestroyHash(hash);if(alg)BCryptCloseAlgorithmProvider(alg,0);CloseHandle(f);
 if(ok){char text[65];for(int i=0;i<32;i++)sprintf(text+i*2,"%02x",value[i]);ok=!strcmp(text,expected);}return ok;
}
static int get_payload(PackageInfo *p){
 wchar_t url[200],whash[65];MultiByteToWideChar(CP_UTF8,0,p->hash,-1,whash,65);swprintf(url,200,L"/private-channel/launcher/%ls/ShadowrunLauncher.exe",whash);
 HINTERNET s=0,c=0,r=request(&s,&c,url);if(!r){DWORD e=GetLastError();close_http(r,c,s);return fail(L"Could not download the launcher. Check your connection and retry.",e);}
 HANDLE f=CreateFileW(exe,GENERIC_WRITE,0,0,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,0);if(f==INVALID_HANDLE_VALUE){DWORD e=GetLastError();close_http(r,c,s);return fail(L"Could not create the temporary download.",e);}
 BYTE buf[65536];DWORD got=0,wrote=0;uint64_t total=0;int ok=1;ULONGLONG last_update=0;
 while(!cancelled()){
  if(!WinHttpReadData(r,buf,sizeof(buf),&got)){ok=0;break;}if(!got)break;
  if(total+got>p->size||!WriteFile(f,buf,got,&wrote,0)||wrote!=got){ok=0;break;}total+=got;ULONGLONG now=GetTickCount64();if(now-last_update>=80||total==p->size){PostMessageW(mainwin,MSG_PROGRESS,(WPARAM)total,(LPARAM)p->size);last_update=now;}
 }
 if(!FlushFileBuffers(f))ok=0;CloseHandle(f);close_http(r,c,s);
 if(cancelled())return 0;if(!ok||total!=p->size)return fail(L"The launcher download did not finish. Your existing installation has not changed.",ERROR_HANDLE_EOF);
 return 1;
}
static void cleanup(void){if(!stage[0])return;DeleteFileW(exe);DeleteFileW(statusfile);wchar_t p[MAX_PATH];swprintf(p,MAX_PATH,L"%ls\\RuntimeProbe.exe",stage);DeleteFileW(p);RemoveDirectoryW(stage);stage[0]=0;}

static int nearest_existing(const wchar_t *path,wchar_t *found){wcscpy(found,path);for(;;){DWORD a=GetFileAttributesW(found);if(a!=INVALID_FILE_ATTRIBUTES&&(a&FILE_ATTRIBUTE_DIRECTORY))return 1;wchar_t *slash=wcsrchr(found,L'\\');if(!slash)return 0;if(slash==found+2){slash[1]=0;return GetFileAttributesW(found)!=INVALID_FILE_ATTRIBUTES;}*slash=0;}}
static int disk_space(const wchar_t *path,uint64_t *free_bytes,wchar_t *volume){wchar_t found[1024];ULARGE_INTEGER free; if(!nearest_existing(path,found)||!GetDiskFreeSpaceExW(found,&free,0,0)||!GetVolumePathNameW(found,volume,MAX_PATH))return 0;*free_bytes=free.QuadPart;return 1;}
static uint64_t existing_launcher_bytes(const wchar_t *folder){wchar_t p[1024];swprintf(p,1024,L"%ls\\ShadowrunLauncher.exe",folder);WIN32_FILE_ATTRIBUTE_DATA a;if(!GetFileAttributesExW(p,GetFileExInfoStandard,&a))return 0;return ((uint64_t)a.nFileSizeHigh<<32)|a.nFileSizeLow;}
static uint64_t required_space(uint64_t payload,const wchar_t *folder){wchar_t temp[MAX_PATH],v1[MAX_PATH],v2[MAX_PATH];uint64_t a=0,b=0;GetTempPathW(MAX_PATH,temp);uint64_t target=install_work_bytes(payload,existing_launcher_bytes(folder));if(disk_space(folder,&a,v1)&&disk_space(temp,&b,v2)&&!_wcsicmp(v1,v2))target+=temp_work_bytes(payload);return target;}
static int check_space(uint64_t payload){wchar_t temp[MAX_PATH],v1[MAX_PATH],v2[MAX_PATH];uint64_t a=0,b=0;GetTempPathW(MAX_PATH,temp);if(!disk_space(targetroot,&a,v1)||!disk_space(temp,&b,v2))return fail(L"Could not check available disk space.",GetLastError());uint64_t required=required_space(payload,targetroot);if(a<required||b<temp_work_bytes(payload))return fail(L"Not enough free space for installation and temporary files. Free some space and retry.",ERROR_DISK_FULL);return 1;}
static int ensure_install_access(const wchar_t *folder){
 DWORD code=probe_install_access(folder);if(!code)return 1;
 if(code!=ERROR_ACCESS_DENIED&&code!=ERROR_PRIVILEGE_NOT_HELD)return fail(L"The installation folder could not be prepared. Choose another location.",code);
 send_status(L"Approve the Windows prompt to prepare this installation folder.");
 wchar_t self[MAX_PATH],args[1600];GetModuleFileNameW(0,self,MAX_PATH);swprintf(args,1600,L"--prepare-folder %lu \"%ls\"",(unsigned long)GetCurrentProcessId(),folder);
 SHELLEXECUTEINFOW sh={0};sh.cbSize=sizeof(sh);sh.fMask=SEE_MASK_NOCLOSEPROCESS|SEE_MASK_NOASYNC;sh.hwnd=mainwin;sh.lpVerb=L"runas";sh.lpFile=self;sh.lpParameters=args;sh.nShow=SW_HIDE;
 if(!ShellExecuteExW(&sh)){code=GetLastError();return fail(code==ERROR_CANCELLED?L"Folder permission request cancelled. Retry when ready.":L"Windows could not prepare the installation folder.",code);}
 WaitForSingleObject(sh.hProcess,INFINITE);GetExitCodeProcess(sh.hProcess,&code);CloseHandle(sh.hProcess);
 if(code)return fail(code==ERROR_ALREADY_EXISTS?L"This existing folder is protected. Choose a fresh installation location.":L"Could not prepare folder permissions. Choose another location or send the setup log.",code);
 code=probe_install_access(folder);if(code)return fail(L"This account still cannot update files in the installation folder.",code);
 log_error(L"PASS unelevated create/rename/delete checks in installation and release folders",0);return 1;
}
static DWORD WINAPI preview_worker(void *unused){(void)unused;PackageInfo p;if(get_manifest(&p,1))PostMessageW(mainwin,MSG_META,(WPARAM)p.size,0);return 0;}
static DWORD WINAPI worker(void *unused){(void)unused;HRESULT com=CoInitializeEx(0,COINIT_APARTMENTTHREADED);int success=0;PackageInfo package={0};GUID id;wchar_t guid[50],tmp[MAX_PATH];
 if(FAILED(CoCreateGuid(&id)))goto finish;StringFromGUID2(&id,guid,50);GetTempPathW(MAX_PATH,tmp);
 if(wcslen(tmp)+wcslen(guid)+20>=MAX_PATH){fail(L"The Windows temporary folder path is too long.",ERROR_FILENAME_EXCED_RANGE);goto finish;}
 swprintf(stage,MAX_PATH,L"%lsShadowrun-Setup-%ls",tmp,guid);
 if(!CreateDirectoryW(stage,0)){fail(L"Could not create a temporary installation folder.",GetLastError());goto finish;}
 swprintf(exe,MAX_PATH,L"%ls\\ShadowrunLauncher.exe",stage);swprintf(statusfile,MAX_PATH,L"%ls\\setup-status.txt",stage);
 if(local_mode){
  strcpy(package.hash,LOCAL_PAYLOAD_HASH);package.size=LOCAL_PAYLOAD_SIZE;
  wchar_t source[MAX_PATH];GetModuleFileNameW(0,source,MAX_PATH);wchar_t *slash=wcsrchr(source,L'\\');if(!slash)goto finish;wcscpy(slash+1,L"ShadowrunLauncher-Package.exe");
  send_status(L"Checking the bundled launcher for this local test…");
  if(!remove_mode&&!check_space(package.size))goto finish;
  if(!CopyFileW(source,exe,TRUE)){fail(L"Local test payload is missing. Extract the complete administrator kit.",GetLastError());goto finish;}
 }else{send_status(L"Checking the latest launcher…");if(!get_manifest(&package,0)||cancelled())goto finish;PostMessageW(mainwin,MSG_META,(WPARAM)package.size,0);if(!remove_mode&&!check_space(package.size))goto finish;send_status(L"Downloading the launcher…");if(!get_payload(&package))goto finish;}
 send_status(L"Verifying the launcher download…");if(!hash_file(exe,package.hash,package.size)){if(!cancelled())fail(L"Launcher verification failed. No installation was attempted.",ERROR_CRC);goto finish;}
 if(cancelled())goto finish;
 if(InterlockedCompareExchange(&phase,2,1)!=1)goto finish;PostMessageW(mainwin,MSG_INSTALL,0,0);
 if(!remove_mode&&!ensure_install_access(targetroot))goto finish;send_status(remove_mode?L"Opening the uninstaller…":L"Checking DirectX and installing. Accept a Windows permission prompt if one appears.");
 wchar_t command[2400];if(remove_mode)swprintf(command,2400,L"\"%ls\" --uninstall",exe);else swprintf(command,2400,L"\"%ls\" --install-to \"%ls\"",exe,targetroot);
 STARTUPINFOW si={0};PROCESS_INFORMATION pi={0};si.cb=sizeof(si);
 if(!CreateProcessW(exe,command,0,0,FALSE,0,0,stage,&si,&pi)){fail(L"Windows could not start the verified launcher installer.",GetLastError());goto finish;}
 CloseHandle(pi.hThread);WaitForSingleObject(pi.hProcess,INFINITE);DWORD result=1;GetExitCodeProcess(pi.hProcess,&result);CloseHandle(pi.hProcess);
 if(result==0){success=1;send_status(remove_mode?L"The uninstall window has opened.":L"Installation complete.");}
 else{
  wchar_t msg[850]={0};HANDLE f=CreateFileW(statusfile,GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE,0,OPEN_EXISTING,0,0);DWORD count=0;
  if(f!=INVALID_HANDLE_VALUE){ReadFile(f,msg,sizeof(msg)-2,&count,0);CloseHandle(f);}if(count>2)send_status(msg[0]==0xfeff?msg+1:msg);else fail(L"Installation did not complete. See %TEMP%\\Shadowrun-Setup-error.txt.",result);
 }
finish:
 cleanup();if(cancelled())send_status(L"Download cancelled. Your existing installation has not changed.");PostMessageW(mainwin,MSG_FINISH,success,0);if(SUCCEEDED(com))CoUninitialize();return 0;
}

static void start(int removing){if(phase)return;if(!removing&&!normalize_root()){MessageBoxW(mainwin,L"Choose a local folder for Shadowrun.",L"Installation folder",MB_OK|MB_ICONINFORMATION);return;}
 wcscpy(targetroot,root);remove_mode=removing;done=0;close_pending=0;InterlockedExchange(&stop_requested,0);InterlockedExchange(&phase,1);
 EnableWindow(browse,FALSE);ShowWindow(browse,SW_HIDE);EnableWindow(install,TRUE);SetWindowTextW(install,L"CANCEL");ShowWindow(removebtn,SW_HIDE);progress_percent=0;
 HANDLE t=CreateThread(0,0,worker,0,0,0);if(t)CloseHandle(t);else{InterlockedExchange(&phase,0);fail(L"Could not start setup.",GetLastError());PostMessageW(mainwin,MSG_FINISH,0,0);}}
static LRESULT CALLBACK button_proc(HWND w,UINT m,WPARAM wp,LPARAM lp,UINT_PTR id,DWORD_PTR data){(void)id;(void)data;if(m==WM_MOUSEMOVE){TRACKMOUSEEVENT t={sizeof(t),TME_LEAVE,w,0};TrackMouseEvent(&t);InvalidateRect(w,0,FALSE);}if(m==WM_MOUSELEAVE||m==WM_CAPTURECHANGED||m==WM_LBUTTONUP||m==WM_ENABLE)InvalidateRect(w,0,FALSE);return DefSubclassProc(w,m,wp,lp);}
static void fonts(void){
 if(normal)DeleteObject(normal);if(titlefont)DeleteObject(titlefont);if(small)DeleteObject(small);if(systemfont)DeleteObject(systemfont);
 normal=CreateFontW(-scale(14),0,0,0,FW_NORMAL,0,0,0,DEFAULT_CHARSET,0,0,CLEARTYPE_QUALITY,0,L"Segoe UI");
 small=CreateFontW(-scale(12),0,0,0,FW_NORMAL,0,0,0,DEFAULT_CHARSET,0,0,CLEARTYPE_QUALITY,0,L"Segoe UI");
 titlefont=CreateFontW(-scale(18),0,0,0,FW_SEMIBOLD,0,0,0,DEFAULT_CHARSET,0,0,CLEARTYPE_QUALITY,0,L"Segoe UI");
 systemfont=CreateFontW(-scale(22),0,0,0,FW_NORMAL,0,0,0,DEFAULT_CHARSET,0,0,CLEARTYPE_QUALITY,0,L"Segoe UI");
 HWND controls[]={browse,install,removebtn,minimizebtn,closebtn};for(int i=0;i<5;i++)SendMessageW(controls[i],WM_SETFONT,(WPARAM)normal,TRUE);
}
static void layout(void){MoveWindow(browse,scale(630),scale(198),scale(60),scale(28),TRUE);MoveWindow(install,scale(259),scale(372),scale(436),scale(48),TRUE);MoveWindow(removebtn,scale(260),scale(335),scale(220),scale(24),TRUE);MoveWindow(minimizebtn,scale(654),scale(8),scale(28),scale(28),TRUE);MoveWindow(closebtn,scale(690),scale(8),scale(28),scale(28),TRUE);}
static void label(HDC dc,const wchar_t *s,int x,int y,int w,int h,HFONT f,COLORREF color,UINT flags){RECT r={scale(x),scale(y),scale(x+w),scale(y+h)};SelectObject(dc,f);SetTextColor(dc,color);SetBkMode(dc,TRANSPARENT);DrawTextW(dc,s,-1,&r,flags|DT_NOPREFIX);}
static void paint_art(HDC dc,RECT *r,int sx,int sy,int sw,int sh){if(background){HDC src=CreateCompatibleDC(dc);HGDIOBJ old=SelectObject(src,background);SetStretchBltMode(dc,HALFTONE);StretchBlt(dc,r->left,r->top,r->right-r->left,r->bottom-r->top,src,sx,sy,sw,sh,SRCCOPY);SelectObject(src,old);DeleteDC(src);}else FillRect(dc,r,dark);}
static void repaint_panel(HWND w){RECT r={scale(258),scale(138),scale(696),scale(324)};InvalidateRect(w,&r,FALSE);}
static void poll_status(void){if(InterlockedCompareExchange(&phase,0,0)!=2||remove_mode||!statusfile[0])return;HANDLE f=CreateFileW(statusfile,GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE,0,OPEN_EXISTING,0,0);if(f==INVALID_HANDLE_VALUE)return;wchar_t s[900]={0};DWORD got=0;ReadFile(f,s,sizeof(s)-2,&got,0);CloseHandle(f);wchar_t *p=s[0]==0xfeff?s+1:s;if(got>2&&wcscmp(status,p)){wcsncpy(status,p,899);status[899]=0;repaint_panel(mainwin);}}
static LRESULT CALLBACK proc(HWND w,UINT m,WPARAM wp,LPARAM lp){
 switch(m){
 case WM_CREATE:{mainwin=w;dpi=GetDpiForWindow(w);dark=CreateSolidBrush(RGB(12,23,42));field=CreateSolidBrush(RGB(23,39,59));background=LoadBitmapW(instance,MAKEINTRESOURCEW(102));
  /* Hidden storage for the picker value; the UI shows only the final destination. */
  pathbox=CreateWindowW(L"EDIT",parent,WS_CHILD,0,0,0,0,w,(HMENU)ID_PATH,instance,0);SendMessageW(pathbox,EM_SETLIMITTEXT,190,0);
  browse=CreateWindowW(L"BUTTON",L"Change",WS_CHILD|WS_VISIBLE|WS_TABSTOP|BS_OWNERDRAW,0,0,0,0,w,(HMENU)ID_BROWSE,instance,0);
  install=CreateWindowW(L"BUTTON",L"INSTALL",WS_CHILD|WS_VISIBLE|WS_TABSTOP|BS_OWNERDRAW,0,0,0,0,w,(HMENU)ID_INSTALL,instance,0);
  removebtn=CreateWindowW(L"BUTTON",L"Uninstall existing installation",WS_CHILD|WS_TABSTOP|BS_OWNERDRAW,0,0,0,0,w,(HMENU)ID_REMOVE,instance,0);wchar_t old[1024];if(registered(old,1024))ShowWindow(removebtn,SW_SHOW);
  minimizebtn=CreateWindowW(L"BUTTON",L"−",WS_CHILD|WS_VISIBLE|WS_TABSTOP|BS_OWNERDRAW,0,0,0,0,w,(HMENU)ID_MINIMIZE,instance,0);
  closebtn=CreateWindowW(L"BUTTON",L"×",WS_CHILD|WS_VISIBLE|WS_TABSTOP|BS_OWNERDRAW,0,0,0,0,w,(HMENU)ID_CLOSE,instance,0);
  HWND buttons[]={browse,install,removebtn,minimizebtn,closebtn};for(int i=0;i<5;i++)SetWindowSubclass(buttons[i],button_proc,1,0);
  fonts();layout();SetTimer(w,1,500,0);if(!local_mode){HANDLE t=CreateThread(0,0,preview_worker,0,0,0);if(t)CloseHandle(t);}return 0;}
 case WM_ERASEBKGND:return 1;
 case WM_NCCALCSIZE:return 0;
 case WM_NCACTIVATE:return TRUE;
 case WM_NCLBUTTONDBLCLK:return 0;
 case WM_NCHITTEST:{POINT p={GET_X_LPARAM(lp),GET_Y_LPARAM(lp)};ScreenToClient(w,&p);if((p.y<scale(120)&&!(p.y<scale(45)&&p.x>=scale(645)))||p.x<scale(238))return HTCAPTION;return HTCLIENT;}
 case WM_PAINT:{PAINTSTRUCT ps;HDC dc=BeginPaint(w,&ps);RECT r;GetClientRect(w,&r);HDC mem=CreateCompatibleDC(dc);HBITMAP bmp=CreateCompatibleBitmap(dc,r.right,r.bottom),old=SelectObject(mem,bmp);paint_art(mem,&r,0,0,726,457);
  if(phase||done){
   label(mem,done?L"Installation complete":remove_mode?L"Uninstall Shadowrun":L"Installing Shadowrun",279,162,395,30,titlefont,RGB(220,229,238),DT_LEFT);
   label(mem,status,279,207,395,86,normal,RGB(190,205,220),DT_LEFT|DT_WORDBREAK);
   if(phase){RECT track={scale(279),scale(298),scale(674),scale(304)};HBRUSH b=CreateSolidBrush(RGB(36,49,64));FillRect(mem,&track,b);DeleteObject(b);track.right=track.left+scale(395)*progress_percent/100;b=CreateSolidBrush(RGB(100,147,143));FillRect(mem,&track,b);DeleteObject(b);}
  }else{
   label(mem,L"Install location",279,162,395,30,titlefont,RGB(220,229,238),DT_LEFT);
   wchar_t space[160],volume[MAX_PATH];uint64_t available=0;
   if(normalize_root()){
    label(mem,root,279,201,345,24,normal,RGB(185,198,212),DT_LEFT|DT_SINGLELINE|DT_PATH_ELLIPSIS);
    uint64_t size=(uint64_t)InterlockedCompareExchange64(&preview_size,0,0),required=required_space(size,root);
    if(disk_space(root,&available,volume))swprintf(space,160,L"%.0f MB required · %.1f GB available",(double)required/1000000.0,(double)available/1000000000.0);else wcscpy(space,L"Available space could not be checked.");
   }else wcscpy(space,L"Choose a local installation folder.");
   label(mem,space,279,239,395,24,small,RGB(165,181,198),DT_LEFT|DT_SINGLELINE|DT_END_ELLIPSIS);
   if(status[0])label(mem,status,279,271,395,42,small,RGB(205,183,163),DT_LEFT|DT_WORDBREAK|DT_END_ELLIPSIS);
  }
  BitBlt(dc,0,0,r.right,r.bottom,mem,0,0,SRCCOPY);SelectObject(mem,old);DeleteObject(bmp);DeleteDC(mem);EndPaint(w,&ps);return 0;}
 case WM_DRAWITEM:{DRAWITEMSTRUCT *d=(DRAWITEMSTRUCT*)lp;
  HDC target=d->hDC,dc=CreateCompatibleDC(target);HBITMAP surface=CreateCompatibleBitmap(target,d->rcItem.right,d->rcItem.bottom);HGDIOBJ previous=SelectObject(dc,surface);int disabled=d->itemState&ODS_DISABLED,pressed=d->itemState&ODS_SELECTED;POINT cursor;GetCursorPos(&cursor);int hot=WindowFromPoint(cursor)==d->hwndItem;
  int primary=d->CtlID==ID_INSTALL;int system=d->CtlID==ID_MINIMIZE||d->CtlID==ID_CLOSE;
  if(primary){HBRUSH b=CreateSolidBrush(disabled?RGB(24,35,49):(pressed||hot)?RGB(50,83,69):RGB(31,50,58));FillRect(dc,&d->rcItem,b);DeleteObject(b);HBRUSH edge=CreateSolidBrush(RGB(92,123,128));FrameRect(dc,&d->rcItem,edge);DeleteObject(edge);}
  else{RECT screen;GetWindowRect(d->hwndItem,&screen);POINT pt={screen.left,screen.top};ScreenToClient(w,&pt);paint_art(dc,&d->rcItem,MulDiv(pt.x,96,dpi),MulDiv(pt.y,96,dpi),MulDiv(screen.right-screen.left,96,dpi),MulDiv(screen.bottom-screen.top,96,dpi));}
  wchar_t text[100];GetWindowTextW(d->hwndItem,text,100);SetBkMode(dc,TRANSPARENT);SetTextColor(dc,disabled?RGB(110,128,146):system?(hot?RGB(225,233,242):RGB(142,154,169)):primary?RGB(220,229,238):hot?RGB(121,205,222):RGB(75,167,195));SelectObject(dc,system?systemfont:primary?titlefont:normal);DrawTextW(dc,text,-1,&d->rcItem,DT_CENTER|DT_VCENTER|DT_SINGLELINE);
  if((d->itemState&ODS_FOCUS)&&!(SendMessageW(w,WM_QUERYUISTATE,0,0)&UISF_HIDEFOCUS)){RECT f=d->rcItem;InflateRect(&f,-4,-4);DrawFocusRect(dc,&f);}BitBlt(target,0,0,d->rcItem.right,d->rcItem.bottom,dc,0,0,SRCCOPY);SelectObject(dc,previous);DeleteObject(surface);DeleteDC(dc);return TRUE;}
 case WM_COMMAND:
  if(LOWORD(wp)==IDOK){if(IsWindowEnabled(install))SendMessageW(w,WM_COMMAND,ID_INSTALL,0);return 0;}
  if(LOWORD(wp)==IDCANCEL||LOWORD(wp)==ID_CLOSE){SendMessageW(w,WM_CLOSE,0,0);return 0;}
  if(LOWORD(wp)==ID_MINIMIZE){ShowWindow(w,SW_MINIMIZE);return 0;}
  if(LOWORD(wp)==ID_PATH&&HIWORD(wp)==EN_CHANGE){InvalidateRect(w,0,FALSE);return 0;}
  if(LOWORD(wp)==ID_BROWSE){choose_folder();InvalidateRect(w,0,FALSE);return 0;}
  if(LOWORD(wp)==ID_REMOVE){start(1);return 0;}
  if(LOWORD(wp)==ID_INSTALL){
   if(phase==1){if(InterlockedCompareExchange(&phase,3,1)==1){InterlockedExchange(&stop_requested,1);EnableWindow(install,FALSE);send_status(L"Cancelling download…");}return 0;}
   if(done){if(remove_mode){DestroyWindow(w);return 0;}wchar_t p[1200];swprintf(p,1200,L"%ls\\ShadowrunLauncher.exe",targetroot);if((INT_PTR)ShellExecuteW(w,L"open",p,0,targetroot,SW_SHOWNORMAL)<=32)MessageBoxW(w,L"Could not open the launcher. Use its desktop shortcut.",L"Shadowrun",MB_OK|MB_ICONERROR);else DestroyWindow(w);}else start(0);return 0;}
  break;
 case MSG_STATUS:{wchar_t *p=(wchar_t*)lp;wcsncpy(status,p,899);status[899]=0;HeapFree(GetProcessHeap(),0,p);repaint_panel(w);return 0;}
 case MSG_PROGRESS:progress_percent=lp?(int)((uint64_t)wp*100/(uint64_t)lp):0;swprintf(status,900,L"Downloading launcher… %.1f / %.1f MB",(double)wp/1000000.0,(double)lp/1000000.0);repaint_panel(w);return 0;
 case MSG_META:InterlockedExchange64(&preview_size,(LONG64)wp);InvalidateRect(w,0,FALSE);return 0;
 case MSG_INSTALL:EnableWindow(install,FALSE);SetWindowTextW(install,L"INSTALLING…");progress_percent=100;return 0;
 case MSG_FINISH:InterlockedExchange(&phase,0);done=(int)wp;EnableWindow(install,TRUE);SetWindowTextW(install,done?(remove_mode?L"CLOSE":L"OPEN LAUNCHER"):L"RETRY");ShowWindow(browse,done?SW_HIDE:SW_SHOW);EnableWindow(browse,!done);if(!done){wchar_t old[1024];if(registered(old,1024))ShowWindow(removebtn,SW_SHOW);}if(close_pending)DestroyWindow(w);else InvalidateRect(w,0,FALSE);return 0;
 case WM_TIMER:poll_status();return 0;
 case WM_DPICHANGED:{dpi=HIWORD(wp);RECT *r=(RECT*)lp;SetWindowPos(w,0,r->left,r->top,r->right-r->left,r->bottom-r->top,SWP_NOZORDER|SWP_NOACTIVATE);fonts();layout();InvalidateRect(w,0,TRUE);return 0;}
 case WM_CLOSE:if(phase==3){close_pending=1;return 0;}if(phase==2){MessageBoxW(w,L"Please wait for installation to finish.",L"Shadowrun setup",MB_OK);return 0;}if(phase==1){if(InterlockedCompareExchange(&phase,3,1)!=1){MessageBoxW(w,L"Please wait for installation to finish.",L"Shadowrun setup",MB_OK);return 0;}close_pending=1;InterlockedExchange(&stop_requested,1);send_status(L"Cancelling download…");EnableWindow(install,FALSE);return 0;}DestroyWindow(w);return 0;
 case WM_DESTROY:KillTimer(w,1);PostQuitMessage(0);return 0;
 }return DefWindowProcW(w,m,wp,lp);
}
int WINAPI wWinMain(HINSTANCE h,HINSTANCE prev,PWSTR args,int show){(void)prev;(void)args;instance=h;

 int count=0;LPWSTR *argv=CommandLineToArgvW(GetCommandLineW(),&count);
 if(count==4&&!wcscmp(argv[1],L"--prepare-folder")){wchar_t *end=0;unsigned long pid=wcstoul(argv[2],&end,10);DWORD result=(!end||*end||!pid)?ERROR_INVALID_PARAMETER:prepare_folder_admin((DWORD)pid,argv[3]);LocalFree(argv);return (int)result;}
 if(count==2&&!wcscmp(argv[1],L"--local"))local_mode=1;else if(count>1){MessageBoxW(0,L"Unsupported setup arguments.",L"Shadowrun",MB_OK);LocalFree(argv);return 1;}LocalFree(argv);
 if(elevated_process(GetCurrentProcess())){MessageBoxW(0,L"Open setup normally, without Run as administrator. It will request permission only when needed.",L"Shadowrun setup",MB_OK|MB_ICONINFORMATION);return 1;}
 HANDLE mutex=CreateMutexW(0,FALSE,L"Local\\ShadowrunRE.NativeSetup.PKG5");if(!mutex||GetLastError()==ERROR_ALREADY_EXISTS){MessageBoxW(0,L"Shadowrun setup is already open.",L"Shadowrun",MB_OK);if(mutex)CloseHandle(mutex);return 1;}
 CoInitializeEx(0,COINIT_APARTMENTTHREADED);INITCOMMONCONTROLSEX ic={sizeof(ic),ICC_PROGRESS_CLASS};InitCommonControlsEx(&ic);default_parent();
 HRSRC fr=FindResourceW(h,MAKEINTRESOURCEW(104),RT_RCDATA);HANDLE fm=fr?LoadResource(h,fr):0;DWORD fontsCount=0;HANDLE fontMemory=fm?AddFontMemResourceEx(LockResource(fm),SizeofResource(h,fr),0,&fontsCount):0;
 WNDCLASSW wc={0};wc.lpfnWndProc=proc;wc.hInstance=h;wc.lpszClassName=L"ShadowrunNativeSetup";wc.hCursor=LoadCursorW(0,IDC_ARROW);wc.hIcon=LoadIconW(h,MAKEINTRESOURCEW(103));RegisterClassW(&wc);
 dpi=GetDpiForSystem();RECT rect={0,0,scale(726),scale(457)};DWORD style=WS_POPUP|WS_SYSMENU|WS_MINIMIZEBOX|WS_CLIPCHILDREN;RECT work;SystemParametersInfoW(SPI_GETWORKAREA,0,&work,0);int width=rect.right-rect.left,height=rect.bottom-rect.top;
 HWND w=CreateWindowExW(WS_EX_APPWINDOW,wc.lpszClassName,L"Shadowrun Setup",style,work.left+(work.right-work.left-width)/2,work.top+(work.bottom-work.top-height)/2,width,height,0,0,h,0);
 if(!w){log_error(L"Window creation failed",GetLastError());MessageBoxW(0,L"Could not open Shadowrun setup.",L"Shadowrun",MB_OK|MB_ICONERROR);return 1;}ShowWindow(w,show);UpdateWindow(w);MSG msg;while(GetMessageW(&msg,0,0,0)>0){if(!IsDialogMessageW(w,&msg)){TranslateMessage(&msg);DispatchMessageW(&msg);}}
 if(fontMemory)RemoveFontMemResourceEx(fontMemory);CoUninitialize();CloseHandle(mutex);return 0;
}
