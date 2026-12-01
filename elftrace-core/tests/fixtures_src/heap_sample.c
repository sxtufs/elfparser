/* Fixture for tests/emulator_tests.rs: allocator imports that the emulator
 * services from its own bump heap. Built for arm64 and x86-64 by build-heap.sh;
 * keep the exported names and behaviour in step with the assertions there. */
extern void *malloc(unsigned long n);
extern void *calloc(unsigned long n, unsigned long size);
extern void *realloc(void *p, unsigned long n);
extern void free(void *p);

int emu_alloc_write(int n) {
    char *p = (char *)malloc((unsigned long)n);
    int sum;
    if (!p) {
        return -1;
    }
    p[0] = 7;
    p[n - 1] = 9;
    sum = p[0] + p[n - 1];
    free(p);
    return sum;
}

int emu_alloc_too_big(void) {
    void *p = malloc(0x40000000UL);
    return p ? 1 : 0;
}

int emu_calloc_zero(int n) {
    unsigned char *p = (unsigned char *)calloc((unsigned long)n, 1);
    if (!p) {
        return -1;
    }
    return p[0] + p[n - 1];
}

int emu_realloc_keeps(int n) {
    char *p = (char *)malloc((unsigned long)n);
    char *q;
    if (!p) {
        return -1;
    }
    p[0] = 5;
    q = (char *)realloc(p, (unsigned long)(n * 2));
    if (!q) {
        return -2;
    }
    return q[0];
}
