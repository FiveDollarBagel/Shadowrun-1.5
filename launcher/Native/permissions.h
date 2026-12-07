#ifndef INSTALL_PERMISSIONS_H
#define INSTALL_PERMISSIONS_H
#include <aclapi.h>
#include "install_policy.h"
static int elevated_process(HANDLE process){HANDLE token=0;TOKEN_ELEVATION e={0};DWORD n=0;int result=0;if(OpenProcessToken(process,TOKEN_QUERY,&token)){if(GetTokenInformation(token,TokenElevation,&e,sizeof(e),&n))result=e.TokenIsElevated!=0;CloseHandle(token);}return result;}
static DWORD prepare_folder_admin(DWORD parent_id,const wchar_t *target){
 if(!valid_install_root(target)||!parent_id||parent_id==GetCurrentProcessId()||!elevated_process(GetCurrentProcess()))return ERROR_INVALID_PARAMETER;
 DWORD error=0,n=0;HANDLE parent_process=0,token=0,root_handle=INVALID_HANDLE_VALUE;HANDLE ancestors[128];int held=0;TOKEN_USER *user=0;PSECURITY_DESCRIPTOR sd=0;PACL old_acl=0,new_acl=0;wchar_t self[MAX_PATH],parent_image[MAX_PATH],canonical[1024],part[1024];
 parent_process=OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION|SYNCHRONIZE,FALSE,parent_id);if(!parent_process)return GetLastError();
 if(WaitForSingleObject(parent_process,0)!=WAIT_TIMEOUT){error=ERROR_INVALID_HANDLE;goto out;}
 GetModuleFileNameW(0,self,MAX_PATH);n=MAX_PATH;if(!QueryFullProcessImageNameW(parent_process,0,parent_image,&n)||_wcsicmp(self,parent_image)){error=ERROR_INVALID_OWNER;goto out;}
 if(elevated_process(parent_process)){error=ERROR_BAD_TOKEN_TYPE;goto out;}
 if(!OpenProcessToken(parent_process,TOKEN_QUERY,&token)){error=GetLastError();goto out;}
 GetTokenInformation(token,TokenUser,0,0,&n);if(!n){error=GetLastError();goto out;}user=HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,n);if(!user){error=ERROR_NOT_ENOUGH_MEMORY;goto out;}
 if(!GetTokenInformation(token,TokenUser,user,n,&n)||!IsValidSid(user->User.Sid)){error=ERROR_INVALID_SID;goto out;}
 if(!GetFullPathNameW(target,1024,canonical,0)||_wcsicmp(canonical,target)){error=ERROR_INVALID_NAME;goto out;}
 /* Hold existing ancestor directories without delete sharing while preparing the leaf. */
 wcscpy(part,target);size_t length=wcslen(part);
 for(size_t i=3;i<length;i++)if(part[i]==L'\\'){
  wchar_t saved=part[i];part[i]=0;
  HANDLE h=CreateFileW(part,FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE,0,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,0);part[i]=saved;
  if(h==INVALID_HANDLE_VALUE){error=GetLastError();goto out;}BY_HANDLE_FILE_INFORMATION info;
  if(!GetFileInformationByHandle(h,&info)||!(info.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)||(info.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT)){CloseHandle(h);error=ERROR_REPARSE_TAG_INVALID;goto out;}
  if(held>=128){CloseHandle(h);error=ERROR_BUFFER_OVERFLOW;goto out;}ancestors[held++]=h;
 }
 /* Never broaden ACLs on a populated/previously existing protected tree.
    Writable upgrades bypass this helper; elevated preparation creates a fresh leaf. */
 if(!CreateDirectoryW(target,0)){error=GetLastError();goto out;}
 root_handle=CreateFileW(target,READ_CONTROL|WRITE_DAC|FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE,0,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,0);
 if(root_handle==INVALID_HANDLE_VALUE){error=GetLastError();goto out;}BY_HANDLE_FILE_INFORMATION info;
 if(!GetFileInformationByHandle(root_handle,&info)||!(info.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)||(info.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT)){error=ERROR_REPARSE_TAG_INVALID;goto out;}
 error=GetSecurityInfo(root_handle,SE_FILE_OBJECT,DACL_SECURITY_INFORMATION,0,0,&old_acl,0,&sd);if(error)goto out;
 if(!old_acl){error=ERROR_INVALID_ACL;goto out;}
 EXPLICIT_ACCESSW entry={0};entry.grfAccessPermissions=FILE_GENERIC_READ|FILE_GENERIC_WRITE|FILE_GENERIC_EXECUTE|DELETE;entry.grfAccessMode=GRANT_ACCESS;entry.grfInheritance=SUB_CONTAINERS_AND_OBJECTS_INHERIT;entry.Trustee.TrusteeForm=TRUSTEE_IS_SID;entry.Trustee.TrusteeType=TRUSTEE_IS_USER;entry.Trustee.ptstrName=(LPWSTR)user->User.Sid;
 error=SetEntriesInAclW(1,&entry,old_acl,&new_acl);if(error)goto out;
 /* Only the pinned Shadowrun handle is modified. Existing ACEs remain intact. */
 error=SetSecurityInfo(root_handle,SE_FILE_OBJECT,DACL_SECURITY_INFORMATION,0,0,new_acl,0);
out:
 if(new_acl)LocalFree(new_acl);if(sd)LocalFree(sd);if(root_handle!=INVALID_HANDLE_VALUE)CloseHandle(root_handle);for(int i=held-1;i>=0;i--)CloseHandle(ancestors[i]);if(user)HeapFree(GetProcessHeap(),0,user);if(token)CloseHandle(token);if(parent_process)CloseHandle(parent_process);return error;
}
static DWORD reject_link_ancestors(const wchar_t *path){wchar_t p[1024];if(wcslen(path)>1000)return ERROR_FILENAME_EXCED_RANGE;wcscpy(p,path);for(;;){DWORD a=GetFileAttributesW(p);if(a!=INVALID_FILE_ATTRIBUTES&&(a&FILE_ATTRIBUTE_REPARSE_POINT))return ERROR_REPARSE_TAG_INVALID;wchar_t *slash=wcsrchr(p,L'\\');if(!slash||slash<=p+2)break;*slash=0;}return 0;}
static DWORD probe_directory(const wchar_t *folder){
 DWORD error=reject_link_ancestors(folder);if(error)return error;
 if(!CreateDirectoryW(folder,0)&&GetLastError()!=ERROR_ALREADY_EXISTS)return GetLastError();
 GUID id;wchar_t guid[50],a[1024],b[1024];if(FAILED(CoCreateGuid(&id)))return ERROR_GEN_FAILURE;StringFromGUID2(&id,guid,50);
 swprintf(a,1024,L"%ls\\permission-test-%ls.tmp",folder,guid);swprintf(b,1024,L"%ls\\permission-test-%ls-renamed.tmp",folder,guid);
 HANDLE f=CreateFileW(a,GENERIC_READ|GENERIC_WRITE,0,0,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,0);if(f==INVALID_HANDLE_VALUE)return GetLastError();DWORD n=0;
 if(!WriteFile(f,"Shadowrun",9,&n,0)||n!=9)error=GetLastError()?GetLastError():ERROR_WRITE_FAULT;CloseHandle(f);
 if(!error&&!MoveFileExW(a,b,0))error=GetLastError();if(!error&&!DeleteFileW(b))error=GetLastError();DeleteFileW(a);DeleteFileW(b);return error;
}
static DWORD probe_install_access(const wchar_t *target){
 DWORD e=probe_directory(target);if(e)return e;wchar_t p[1024];swprintf(p,1024,L"%ls\\release",target);
 if(GetFileAttributesW(p)!=INVALID_FILE_ATTRIBUTES)return probe_directory(p);
 // Do not create release here: that would prevent migration of an old Shadowrun game subfolder.
 GUID id;wchar_t guid[50];if(FAILED(CoCreateGuid(&id)))return ERROR_GEN_FAILURE;StringFromGUID2(&id,guid,50);
 swprintf(p,1024,L"%ls\\permission-child-%ls",target,guid);e=probe_directory(p);if(!RemoveDirectoryW(p)&&!e)e=GetLastError();return e;
}
#endif
