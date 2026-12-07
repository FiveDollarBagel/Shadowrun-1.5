/*
  Shadowrun (2007) headless PCCompat shim for dedicated-server use under Wine.

  Purpose:
    Shadowrun imports eight functions from PCCompat.DLL during startup. On a
    headless Wine/Xvfb host, the original Microsoft PCCompat module can stall
    before xlive.dll/network initialization while probing old WinSAT/video
    compatibility data.

  Behavior:
    - Initialization/evaluation report success (HRESULT 0 / S_OK).
    - Compatibility property getters report failure (-1), causing Shadowrun to
      keep its existing compiled/default values rather than overwriting them
      with fabricated hardware values.
    - PCC_ShowMessages reports the nonzero continue/run result via *result = 1.
    - Remaining checkpoint/options/uninitialize calls are harmless no-ops.

  This shim is intended only for the headless dedicated-server Wine copy.
  Keep the retail PCCompat.dll backed up.
*/

#ifdef _MSC_VER
#define STDCALL __stdcall
#define EXPORT __declspec(dllexport)
#else
#define STDCALL __attribute__((stdcall))
#define EXPORT __attribute__((dllexport))
#endif

typedef unsigned long DWORD;
typedef int BOOL;
typedef void* LPVOID;
typedef void* HINSTANCE;

EXPORT int STDCALL PCC_StartupCheckpoint(void)
{
    return 0;
}

EXPORT int STDCALL PCC_ShowMessages(DWORD flags, int *result)
{
    (void)flags;
    if (result)
        *result = 1;
    return 0;
}

EXPORT int STDCALL PCC_SetVinceOptions(DWORD a, DWORD b, DWORD c)
{
    (void)a; (void)b; (void)c;
    return 0;
}

EXPORT int STDCALL PCC_Initialize(LPVOID a, LPVOID b, LPVOID c,
                                  LPVOID d, LPVOID e, LPVOID f)
{
    (void)a; (void)b; (void)c; (void)d; (void)e; (void)f;
    return 0; /* S_OK; Shadowrun treats negative values as failure. */
}

EXPORT int STDCALL PCC_Uninitialize(void)
{
    return 0;
}

EXPORT int STDCALL PCC_Evaluate(void)
{
    return 0; /* S_OK; Shadowrun treats negative values as failure. */
}

EXPORT int STDCALL PCC_GetIntegerProperty(const void *name, int *value)
{
    (void)name; (void)value;
    return -1; /* Preserve Shadowrun's existing/default value. */
}

EXPORT int STDCALL PCC_GetBooleanProperty(const void *name, int *value)
{
    (void)name; (void)value;
    return -1; /* Preserve Shadowrun's existing/default value. */
}

BOOL STDCALL DllMain(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    (void)instance; (void)reason; (void)reserved;
    return 1;
}
