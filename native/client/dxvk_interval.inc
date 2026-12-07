/* Previous releases seeded a global interval of zero. The launcher preserves
 * this file (including the user's frame cap). Migrate only our original line.
 * A single two-byte write changes " 0" to "-1", preserving all file offsets. */
static int dxvk_line_equals(const char *line, DWORD length, const char *expected) {
    DWORD i = 0;
    while (i < length && expected[i] && line[i] == expected[i]) ++i;
    return i == length && !expected[i];
}

static LONG dxvk_legacy_offset(const char *data, DWORD length) {
    DWORD pos = 0;
    if (length >= 3 && (BYTE)data[0] == 0xef && (BYTE)data[1] == 0xbb && (BYTE)data[2] == 0xbf)
        pos = 3;
    int header = 1;
    while (pos < length) {
        DWORD start = pos;
        while (pos < length && data[pos] != '\n' && data[pos] != '\r') ++pos;
        DWORD count = pos - start;
        if (header) {
            if (!dxvk_line_equals(data + start, count, "# Shadowrun RE - DXVK 2.7.1")) return -1;
            header = 0;
        } else {
            DWORD first = start;
            while (first < pos && (data[first] == ' ' || data[first] == '\t')) ++first;
            if (first < pos && data[first] == '[') return -1;
            if (dxvk_line_equals(data + start, count, "d3d9.presentInterval = 0") ||
                dxvk_line_equals(data + start, count, "d3d9.presentInterval =-0"))
                return (LONG)pos - 2;
        }
        while (pos < length && (data[pos] == '\n' || data[pos] == '\r')) ++pos;
    }
    return -1;
}

static void dxvk_update_handle(HANDLE file) {
    char data[1024];
    DWORD size = 0, written = 0;
    if (!pReadFile(file, data, sizeof(data), &size, 0)) return;
    /* On a long file, inspect only complete lines in this prefix. */
    if (size == sizeof(data)) {
        while (size && data[size-1] != '\n' && data[size-1] != '\r') --size;
    }
    LONG offset = dxvk_legacy_offset(data, size);
    if (offset >= 0 && pSetFilePointer(file, offset, 0, 0) == (DWORD)offset)
        pWriteFile(file, "-1", 2, &written, 0);
}

static void dxvk_update_legacy(void) {
    typedef DWORD (STDCALL *MODULE_PATH)(HMODULE,unsigned short*,DWORD);
    unsigned short path[512];
    const char name[] = "dxvk.conf";
    if (!pGetProcAddress && !init_kernel()) return;
    HMODULE kernel = find_module("kernel32.dll");
    if (!kernel || !find_module("Shadowrun.exe") || !pCreateFileW || !pReadFile ||
        !pSetFilePointer || !pWriteFile || !pCloseHandle) return;
    MODULE_PATH get_path = (MODULE_PATH)pGetProcAddress(kernel,"GetModuleFileNameW");
    if (!get_path) return;
    DWORD end = get_path(0, path, 512);
    if (!end || end >= 512) return;
    while (end && path[end-1] != '\\' && path[end-1] != '/') --end;
    if (!end || end + sizeof(name) > 512) return;
    for (DWORD i = 0; i < sizeof(name); ++i) path[end+i] = (unsigned short)name[i];
    HANDLE file = pCreateFileW(path, 0xc0000000, 0, 0, 3, 0x80, 0);
    if (file == (HANDLE)(ULONG_PTR)-1) return;
    dxvk_update_handle(file);
    pCloseHandle(file);
}
