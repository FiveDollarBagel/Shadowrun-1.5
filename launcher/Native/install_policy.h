#ifndef INSTALL_POLICY_H
#define INSTALL_POLICY_H
#include <wchar.h>
#include <stdint.h>
#include <stddef.h>
/* Elevated work is limited to a canonical local path with a Shadowrun leaf. */
static int valid_install_root(const wchar_t *p){
 size_t n=wcslen(p);if(n<12||n>220||p[1]!=L':'||p[2]!=L'\\')return 0;
 if(!((p[0]>=L'A'&&p[0]<=L'Z')||(p[0]>=L'a'&&p[0]<=L'z')))return 0;
 size_t begin=3;for(size_t i=3;i<=n;i++){
  wchar_t c=p[i];if(i<n&&(c<32||wcschr(L"\"<>|?*:/",c)))return 0;
  if(c==L'\\'||c==0){size_t len=i-begin;if(!len||p[i-1]==L'.'||p[i-1]==L' ')return 0;
   if((len==1&&p[begin]==L'.')||(len==2&&p[begin]==L'.'&&p[begin+1]==L'.'))return 0;begin=i+1;}
 }
 const wchar_t *leaf=wcsrchr(p,L'\\');if(!leaf)return 0;
 const wchar_t expected[]=L"shadowrun";leaf++;for(int i=0;i<9;i++){wchar_t c=leaf[i];if(c>=L'A'&&c<=L'Z')c+=32;if(c!=expected[i])return 0;}return leaf[9]==0;
}
static uint64_t install_work_bytes(uint64_t package_size,uint64_t old_size){return 2*package_size+old_size+16ull*1024*1024;}
/* Space for the download, self-contained runtime extraction and optional DirectX. */
static uint64_t temp_work_bytes(uint64_t package_size){return package_size+512ull*1024*1024;}
#endif
