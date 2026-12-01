/* Guest-side JNI entry points for the emulator's dispatch tables, written the
   way real code is: a `JavaVM*`/`JNIEnv*` points at a handle whose first word
   points at the interface table, and the table holds function pointers. No libc
   and no includes, so the fixture builds for every guest with plain gcc. */

typedef int jint;
typedef void *jptr;

/* JNIInvokeInterface_ GetEnv is slot 6; JNINativeInterface_ GetVersion is slot
   4, FindClass slot 6, GetJavaVM slot 219. */
static jptr entry(jptr handle, int index) {
    return ((jptr *) *(jptr **) handle)[index];
}

/* Returns the JNI version both ways round: GetEnv(vm) -> env, GetVersion(env),
   and GetJavaVM(env) must give back the same vm. */
jint JNI_OnLoad(jptr vm, jptr reserved) {
    jint (*get_env)(jptr, jptr *, jint);
    jint (*get_version)(jptr);
    jint (*get_vm)(jptr, jptr *);
    jptr env = 0;
    jptr back = 0;

    (void)reserved;
    get_env = (jint (*)(jptr, jptr *, jint))entry(vm, 6);
    if (get_env(vm, &env, 0x00010006) != 0 || env == 0) return -1;
    get_version = (jint (*)(jptr))entry(env, 4);
    get_vm = (jint (*)(jptr, jptr *))entry(env, 219);
    if (get_vm(env, &back) != 0) return -2;
    if (back != vm) return -3;
    return get_version(env);
}

/* A Java_* native, so the emulator hands it the JNIEnv in the first argument.
   FindClass is the call the host refuses; the run must stop naming it. */
jint Java_elftrace_probe_findClass(jptr env, jptr self) {
    jptr (*find_class)(jptr, const char *);
    jptr cls;

    (void)self;
    find_class = (jptr (*)(jptr, const char *))entry(env, 6);
    cls = find_class(env, "java/lang/Object");
    return cls ? 1 : 0;
}

/* Same entry, but only the calls the host serves: version, no exception. */
jint Java_elftrace_probe_version(jptr env, jptr self) {
    jint (*get_version)(jptr);
    jint (*exception_check)(jptr);

    (void)self;
    get_version = (jint (*)(jptr))entry(env, 4);
    exception_check = (jint (*)(jptr))entry(env, 228);
    if (exception_check(env)) return -1;
    return get_version(env);
}
