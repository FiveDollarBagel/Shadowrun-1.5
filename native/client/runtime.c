/* Explicit freestanding helpers: no dependency on a lost object or MSVC CRT.
   Compile with -fno-builtin. Volatile accesses also prevent loop recognition. */
typedef unsigned int size_t;
void *memset(void *destination, int value, size_t count) {
    volatile unsigned char *p = (volatile unsigned char *)destination;
    while (count--) *p++ = (unsigned char)value;
    return destination;
}
size_t strlen(const char *text) {
    const volatile char *p = (const volatile char *)text;
    size_t length = 0;
    while (p[length]) ++length;
    return length;
}
size_t wcslen(const unsigned short *text) {
    const volatile unsigned short *p = (const volatile unsigned short *)text;
    size_t length = 0;
    while (p[length]) ++length;
    return length;
}
void *memmove(void *destination, const void *source, size_t count) {
    volatile unsigned char *d = (volatile unsigned char *)destination;
    const volatile unsigned char *s = (const volatile unsigned char *)source;
    if (d < s) {
        while (count--) *d++ = *s++;
    } else if (d > s) {
        d += count; s += count;
        while (count--) *--d = *--s;
    }
    return destination;
}

/* MSVC floating point marker; arithmetic is emitted inline by clang. */
int _fltused = 0;
