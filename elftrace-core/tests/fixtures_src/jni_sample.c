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
   FindClass now succeeds: the host hands out a class handle. */
jint Java_elftrace_probe_findClass(jptr env, jptr self) {
    jptr (*find_class)(jptr, const char *);
    jptr cls;

    (void)self;
    find_class = (jptr (*)(jptr, const char *))entry(env, 6);
    cls = find_class(env, "java/lang/Object");
    return cls ? 1 : 0;
}

/* Method and field lookups plus RegisterNatives: handles, not objects, so
   none of this needs a live JVM. */
jint Java_elftrace_probe_members(jptr env, jptr self) {
    jptr (*find_class)(jptr, const char *);
    jptr (*get_method)(jptr, jptr, const char *, const char *);
    jptr (*get_field)(jptr, jptr, const char *, const char *);
    jint (*register_natives)(jptr, jptr, const void *, jint);
    static const struct {
        const char *name;
        const char *sig;
        void *fn;
    } natives[1] = {{"probe", "()V", 0}};
    jptr cls;
    jptr method;
    jptr field;

    (void)self;
    find_class = (jptr (*)(jptr, const char *))entry(env, 6);
    get_method = (jptr (*)(jptr, jptr, const char *, const char *))entry(env, 33);
    get_field = (jptr (*)(jptr, jptr, const char *, const char *))entry(env, 94);
    register_natives = (jint (*)(jptr, jptr, const void *, jint))entry(env, 215);
    cls = find_class(env, "java/lang/String");
    method = get_method(env, cls, "length", "()I");
    field = get_field(env, cls, "value", "[B");
    if (!cls || !method || !field || method == field) return -1;
    if (register_natives(env, cls, natives, 1) != 0) return -2;
    return 1;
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

/* String slots, the way a native passes a string to Java and reads one back:
   NewStringUTF (167), GetStringUTFLength (168), GetStringUTFChars (169),
   ReleaseStringUTFChars (170), GetStringLength (164). The host hands back the
   guest's own bytes, so the round trip must preserve them exactly. */
jint Java_elftrace_probe_string(jptr env, jptr self) {
    jptr (*new_string_utf)(jptr, const char *);
    jint (*utf_length)(jptr, jptr);
    const char *(*utf_chars)(jptr, jptr, unsigned char *);
    void (*release_utf)(jptr, jptr, const char *);
    jint (*length)(jptr, jptr);
    jptr str;
    unsigned char is_copy = 1;
    const char *back;
    jint n;

    (void)self;
    new_string_utf = (jptr (*)(jptr, const char *))entry(env, 167);
    utf_length = (jint (*)(jptr, jptr))entry(env, 168);
    utf_chars = (const char *(*)(jptr, jptr, unsigned char *))entry(env, 169);
    release_utf = (void (*)(jptr, jptr, const char *))entry(env, 170);
    length = (jint (*)(jptr, jptr))entry(env, 164);

    str = new_string_utf(env, "héllo");
    if (!str) return -1;
    n = utf_length(env, str);
    if (n != 6) return -2;
    if (length(env, str) != 5) return -3;
    back = utf_chars(env, str, &is_copy);
    if (!back || is_copy) return -4;
    /* Same bytes, and still readable after the release. */
    if (back[1] != (char)0xC3 || back[2] != (char)0xA9) return -5;
    release_utf(env, str, back);
    if (back[0] != 'h' || back[5] != 'o') return -6;
    return n;
}

/* A handle this run never created: the host must refuse and name the call
   instead of dereferencing it as if it owned a string. */
jint Java_elftrace_probe_bad_string(jptr env, jptr self) {
    const char *(*utf_chars)(jptr, jptr, unsigned char *);
    unsigned char is_copy = 1;
    const char *back;

    (void)self;
    utf_chars = (const char *(*)(jptr, jptr, unsigned char *))entry(env, 169);
    back = utf_chars(env, (jptr) 0x1234, &is_copy);
    return back ? 1 : 0;
}
