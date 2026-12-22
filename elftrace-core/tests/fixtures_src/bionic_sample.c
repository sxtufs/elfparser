/* Fixture for tests/emulator_tests.rs: bionic/libc stub probes and a C++
 * method without a symbol-table constructor. Built for arm64 and x86-64 by
 * build-bionic.sh; keep the exported names and answers in step with the
 * assertions there. */

struct emu_thing {
    int value;
};

/* A C++-shaped method whose class has no constructor in the symbol table:
 * construct_this falls back to a zeroed synthetic receiver in this/self. */
int emu_orphan_value(struct emu_thing *self) __asm__("_ZN9EmuOrphan5valueEv");
int emu_orphan_value(struct emu_thing *self) { return self->value; }

extern int __system_property_get(const char *name, char *value);
extern long sysconf(int name);
extern int getpid(void);
extern int gettid(void);
extern unsigned int getuid(void);
extern unsigned int geteuid(void);
extern unsigned int getgid(void);
extern unsigned int getegid(void);
extern int prctl(int option, unsigned long a2, unsigned long a3, unsigned long a4,
                 unsigned long a5);
extern int clock_gettime(int clk_id, void *tp);
extern int gettimeofday(void *tv, void *tz);
extern int pthread_mutex_init(void *m, const void *attr);
extern int pthread_mutex_lock(void *m);
extern int pthread_mutex_unlock(void *m);
extern int pthread_mutex_destroy(void *m);
extern int pthread_once(void *once, void (*init)(void));
extern int pthread_rwlock_rdlock(void *r);
extern int pthread_rwlock_wrlock(void *r);
extern int pthread_rwlock_unlock(void *r);

struct emu_timespec {
    long tv_sec;
    long tv_nsec;
};

struct emu_timeval {
    long tv_sec;
    long tv_usec;
};

int emu_prop_len(const char *name) {
    char buf[32];
    return __system_property_get(name, buf);
}

int emu_prop_first(const char *name) {
    char buf[32];
    int n = __system_property_get(name, buf);
    return n <= 0 ? 0 : (int)(unsigned char)buf[0];
}

int emu_prop_sum(const char *name) {
    char buf[32];
    int n = __system_property_get(name, buf);
    int i;
    int sum = 0;
    for (i = 0; i < n; i++) {
        sum += (unsigned char)buf[i];
    }
    return sum;
}

int emu_sysconf(int name) { return (int)sysconf(name); }

int emu_process_id(int which) {
    if (which == 0) return getpid();
    if (which == 1) return gettid();
    if (which == 2) return (int)getuid();
    if (which == 3) return (int)geteuid();
    if (which == 4) return (int)getgid();
    if (which == 5) return (int)getegid();
    return -1;
}

int emu_prctl_zero(void) { return prctl(15, 0, 0, 0, 0); }

int emu_clock_test(void) {
    struct emu_timespec ts;
    int r;
    ts.tv_sec = 0;
    ts.tv_nsec = 0;
    r = clock_gettime(0, &ts);
    return (r == 0 && ts.tv_sec == 1700000000L && ts.tv_nsec == 500000L) ? 1 : 0;
}

int emu_timeofday_test(void) {
    struct emu_timeval tv;
    int r;
    tv.tv_sec = 0;
    tv.tv_usec = 0;
    r = gettimeofday(&tv, 0);
    return (r == 0 && tv.tv_sec == 1700000000L && tv.tv_usec == 500000L) ? 1 : 0;
}

int emu_thread_stubs_zero(void) {
    char lock[64];
    int sum = 0;
    sum |= pthread_mutex_init(lock, 0);
    sum |= pthread_mutex_lock(lock);
    sum |= pthread_mutex_unlock(lock);
    sum |= pthread_mutex_destroy(lock);
    sum |= pthread_once(lock, 0);
    sum |= pthread_rwlock_rdlock(lock);
    sum |= pthread_rwlock_wrlock(lock);
    sum |= pthread_rwlock_unlock(lock);
    return sum;
}
