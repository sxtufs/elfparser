#include "heap_sample.c"

extern unsigned long __strlen_chk(const char *s, unsigned long n);
extern char *__strchr_chk(const char *s, int c, unsigned long n);
extern char *__memmove_chk(void *dst, const void *src, unsigned long n, unsigned long dstlen);
extern unsigned long strlcpy(char *dst, const char *src, unsigned long size);
extern unsigned long strlcat(char *dst, const char *src, unsigned long size);
extern char *strdup(const char *s);
extern void *memalign(unsigned long align, unsigned long size);
extern int posix_memalign(void **out, unsigned long align, unsigned long size);
extern int sprintf(char *dst, const char *fmt, ...);
extern int pthread_mutex_lock(void *mutex);
extern int pthread_mutex_unlock(void *mutex);
extern int __android_log_print(int prio, const char *tag, const char *fmt, ...);

int emu_fortify_strings(void) {
    char buf[8];
    const char *hit;
    unsigned long n;
    n = __strlen_chk(emu_text, 8);
    hit = __strchr_chk(emu_text, 'a', 8);
    if (n != 7 || !hit || hit - emu_text != 4) {
        return -1;
    }
    n = strlcpy(buf, "hello", 8);
    if (n != 5 || buf[0] != 'h' || buf[5] != 0) {
        return -2;
    }
    n = strlcpy(buf, "hello", 4);
    if (n != 5 || buf[2] != 'l' || buf[3] != 0) {
        return -3;
    }
    n = strlcat(buf, "p!", 8);
    if (n != 5 || buf[3] != 'p' || buf[4] != '!' || buf[5] != 0) {
        return -4;
    }
    return 17;
}

int emu_memmove_chk_copy(void) {
    char src[8];
    char dst[8];
    int i;
    for (i = 0; i < 8; i++) {
        src[i] = (char)(i + 1);
    }
    __memmove_chk(dst, src, 8, 8);
    return dst[0] + dst[7];
}

int emu_strdup_copy(void) {
    char *copy = strdup(emu_text);
    if (!copy) {
        return -1;
    }
    if (copy[0] != 'e' || copy[6] != 'e' || copy[7] != 0) {
        return -2;
    }
    free(copy);
    return 8;
}

int emu_memalign_aligns(void) {
    void *out = 0;
    char *p = (char *)memalign(64, 32);
    if (!p) {
        return -1;
    }
    if (((unsigned long)p & 63UL) != 0) {
        return -2;
    }
    p[0] = 5;
    p[31] = 7;
    if (posix_memalign(&out, 128, 16) != 0) {
        return -3;
    }
    if (((unsigned long)out & 127UL) != 0) {
        return -4;
    }
    ((char *)out)[0] = 3;
    return p[0] + p[31] + ((char *)out)[0];
}

int emu_memalign_huge(void) {
    char *p = (char *)memalign(0x8000000000000000UL, 32);
    if (!p) {
        return -1;
    }
    p[0] = 1;
    return p[0];
}

int emu_sprintf_hostile_dst(void) {
    char *dst = (char *)(0UL - 8UL);
    int n = sprintf(dst, "abc");
    return n == 3 ? 3 : -1;
}

int emu_android_log_and_mutex(int x) {
    int mutex[10];
    int r1 = pthread_mutex_lock(mutex);
    int r2 = pthread_mutex_unlock(mutex);
    int logged = __android_log_print(4, "elftrace", "value %d", x);
    if (r1 != 0 || r2 != 0) {
        return -1;
    }
    if (logged <= 0) {
        return -2;
    }
    return x + 1;
}
