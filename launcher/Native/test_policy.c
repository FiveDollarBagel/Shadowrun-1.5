#include <stdio.h>
#include <assert.h>
#include "install_policy.h"
int main(void){
 const wchar_t *valid[]={L"C:\\Program Files (x86)\\Shadowrun",L"D:\\Games\\Shadowrun",L"D:\\Shadowrun",L"C:\\Users\\Operator\\Games\\shadowrun"};
 const wchar_t *bad[]={L"",L"C:",L"C:\\",L"C:\\Program Files (x86)",L"C:\\Windows",L"C:\\Games\\Other",L"C:\\Games\\Shadowrun\\release",L"C:\\Games\\Shadowrun ",L"C:\\Games\\Shadowrun.",L"C:\\Games\\..\\Shadowrun",L"C:\\Games\\.\\Shadowrun",L"C:\\Games\\\\Shadowrun",L"C:/Games/Shadowrun",L"C:\\Games:stream\\Shadowrun",L"\\\\server\\share\\Shadowrun",L"\\\\?\\C:\\Shadowrun",L"C:\\Game*\\Shadowrun",L"C:\\Game\"\\Shadowrun",L"C:\\Game?\\Shadowrun",L"C:\\Game\n\\Shadowrun",L"C:\\Games\\Shadowrun\\"};
 unsigned checks=0;for(unsigned i=0;i<sizeof(valid)/sizeof(*valid);i++){assert(valid_install_root(valid[i]));checks++;}
 for(unsigned i=0;i<sizeof(bad)/sizeof(*bad);i++){assert(!valid_install_root(bad[i]));checks++;}
 wchar_t longpath[240]=L"C:\\";for(int i=3;i<221;i++)longpath[i]=L'a';wcscpy(longpath+221,L"\\Shadowrun");assert(!valid_install_root(longpath));checks++;
 const uint64_t payload=64000000,old=67000000;
 assert(install_work_bytes(payload,old)==211777216);checks++;
 assert(install_work_bytes(payload,0)==144777216);checks++;
 assert(temp_work_bytes(payload)==600870912);checks++;
 assert(install_work_bytes(payload,old)+temp_work_bytes(payload)==812648128);checks++;
 printf("PASS %u installation path/working-space checks\n",checks);return 0;
}
