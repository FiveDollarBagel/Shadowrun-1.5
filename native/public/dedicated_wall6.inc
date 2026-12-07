/* DSG6: exact accepted GU3/WD20 gameplay code, dedicated-only activation.
 * Base/handle helpers are the existing DSG5 implementation. No client UI/auth.
 */
#define g_kbm1_base g_dsg5_base
#define kbm1_u32 dsg5_u32
#define kbm1_resolve dsg5_resolve
#define SR_COMPACT_TRACE 1
typedef struct {DWORD rva,n;BYTE bytes[12];void *wrapper;} KBM1_HOOK;
static int dsg6_prefix(const char *s,const char *p){while(*p){if(*s++!=*p++)return 0;}return 1;}
static void dsg6_wall_log(const char *s){
 /* Preserve existing server network logging; compact only these new WD lines. */
 if(dsg6_prefix(s,"WD1 DROP")||dsg6_prefix(s,"WD1 OVERFLOW")||
    dsg6_prefix(s,"WD14 INSTALLED")||dsg6_prefix(s,"WD13 SETTLE INSTALLED")||
    dsg6_prefix(s,"WD14 SLEEP INSTALLED")||dsg6_prefix(s,"WD13 DISABLED")||
    dsg6_prefix(s,"WD14 DISABLED")||dsg6_prefix(s,"WD13 ROLLBACK_WARNING"))m109_atomic_line(s);
}
#define m109_atomic_line dsg6_wall_log
#include "weapon_drop1.inc"
#undef m109_atomic_line
static DWORD g_dsg6_attempted;
static void dsg6_install(void){
 if(!g_dedicated_advert_active||!g_dsg5_base||g_dsg6_attempted)return;
 g_dsg6_attempted=1;wd1_install();
 m109_atomic_line(g_wd1_enabled&&g_wd11_ready&&g_wd13_enabled&&g_wd14_enabled?
 "DSG6 WD20 READY: Game 1.5 dedicated wall-drop and settling protection; DSG5 smoke guards retained":
 "DSG6 INCOMPLETE: wall-drop protection did not fully install");
}
static void dsg6_flush(void){if(g_dedicated_advert_active&&pGetTickCount)wd1_sample(pGetTickCount());}
