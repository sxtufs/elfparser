#include "jni_sample.c"

/* Critical strings (224/225) hand out UTF-16 units in the arena. Returns 5
   when the code units of "héllo" match and the release slot answered. */
jint Java_elftrace_probe_critical_string(jptr env, jptr self) {
    jptr (*new_string_utf)(jptr, const char *);
    const unsigned short *(*get_critical)(jptr, jptr, unsigned char *);
    void (*release_critical)(jptr, jptr, const unsigned short *);
    jptr str;
    unsigned char is_copy = 0;
    const unsigned short *chars;

    (void)self;
    new_string_utf = (jptr (*)(jptr, const char *))entry(env, 167);
    get_critical = (const unsigned short *(*)(jptr, jptr, unsigned char *))entry(env, 224);
    release_critical =
        (void (*)(jptr, jptr, const unsigned short *))entry(env, 225);
    str = new_string_utf(env, "h\xc3\xa9llo");
    if (!str) return -1;
    chars = get_critical(env, str, &is_copy);
    if (!chars) return -2;
    if (!is_copy) return -3;
    if (chars[0] != 'h' || chars[1] != 0x00e9 || chars[2] != 'l' ||
        chars[4] != 'o' || chars[5] != 0) {
        return -4;
    }
    release_critical(env, str, chars);
    return 5;
}

/* ThrowNew (14) raises a pending exception that ExceptionCheck (228) and
   ExceptionOccurred (15) report until ExceptionClear (17) drops it. */
jint Java_elftrace_probe_throw_new(jptr env, jptr self) {
    jptr (*find_class)(jptr, const char *);
    jptr (*new_string_utf)(jptr, const char *);
    jint (*throw_new)(jptr, jptr, jptr);
    jint (*exception_check)(jptr);
    jptr (*exception_occurred)(jptr);
    jint (*exception_clear)(jptr);
    jptr cls;
    jptr msg;
    jptr pending;

    (void)self;
    find_class = (jptr (*)(jptr, const char *))entry(env, 6);
    new_string_utf = (jptr (*)(jptr, const char *))entry(env, 167);
    throw_new = (jint (*)(jptr, jptr, jptr))entry(env, 14);
    exception_check = (jint (*)(jptr))entry(env, 228);
    exception_occurred = (jptr (*)(jptr))entry(env, 15);
    exception_clear = (jint (*)(jptr))entry(env, 17);
    cls = find_class(env, "java/lang/IllegalStateException");
    msg = new_string_utf(env, "boom");
    if (!cls || !msg) return -1;
    if (throw_new(env, cls, msg) != 0) return -2;
    if (exception_check(env) != 1) return -3;
    pending = exception_occurred(env);
    if (!pending) return -4;
    if (exception_clear(env) != 0) return -5;
    if (exception_check(env) != 0) return -6;
    if (exception_occurred(env) != 0) return -7;
    return 1;
}

/* CallIntMethod(49) String.length and CallBooleanMethod(37) String.equals. */
jint Java_elftrace_probe_string_calls(jptr env, jptr self) {
    jptr (*find_class)(jptr, const char *);
    jptr (*new_string_utf)(jptr, const char *);
    jptr (*get_method)(jptr, jptr, const char *, const char *);
    jint (*call_int)(jptr, jptr, jptr);
    jint (*call_bool)(jptr, jptr, jptr, jptr);
    jptr cls;
    jptr a;
    jptr b;
    jptr c;
    jptr length;
    jptr equals;

    (void)self;
    find_class = (jptr (*)(jptr, const char *))entry(env, 6);
    new_string_utf = (jptr (*)(jptr, const char *))entry(env, 167);
    get_method = (jptr (*)(jptr, jptr, const char *, const char *))entry(env, 33);
    call_int = (jint (*)(jptr, jptr, jptr))entry(env, 49);
    call_bool = (jint (*)(jptr, jptr, jptr, jptr))entry(env, 37);
    cls = find_class(env, "java/lang/String");
    a = new_string_utf(env, "hello");
    b = new_string_utf(env, "hello");
    c = new_string_utf(env, "world");
    if (!cls || !a || !b || !c) return -1;
    length = get_method(env, cls, "length", "()I");
    equals = get_method(env, cls, "equals", "(Ljava/lang/Object;)Z");
    if (!length || !equals) return -2;
    if (call_int(env, a, length) != 5) return -3;
    if (call_bool(env, a, equals, b) != 1) return -4;
    if (call_bool(env, a, equals, c) != 0) return -5;
    return 2;
}

/* GetIntField(100) on a field the run has no value for answers 0 and says so. */
jint Java_elftrace_probe_int_field(jptr env, jptr self) {
    jptr (*find_class)(jptr, const char *);
    jptr (*alloc_object)(jptr, jptr);
    jptr (*get_field)(jptr, jptr, const char *, const char *);
    jint (*get_int_field)(jptr, jptr, jptr);
    jptr cls;
    jptr obj;
    jptr field;

    (void)self;
    find_class = (jptr (*)(jptr, const char *))entry(env, 6);
    alloc_object = (jptr (*)(jptr, jptr))entry(env, 27);
    get_field = (jptr (*)(jptr, jptr, const char *, const char *))entry(env, 94);
    get_int_field = (jint (*)(jptr, jptr, jptr))entry(env, 100);
    cls = find_class(env, "android/os/Bundle");
    if (!cls) return -1;
    obj = alloc_object(env, cls);
    if (!obj) return -2;
    field = get_field(env, cls, "count", "I");
    if (!field) return -3;
    return get_int_field(env, obj, field);
}

/* A void method this run does not answer: refused by name, not run as a no-op. */
jptr Java_elftrace_probe_void_call(jptr env, jptr self, jptr object) {
    jptr (*object_class)(jptr, jptr);
    jptr (*get_method)(jptr, jptr, const char *, const char *);
    void (*call_void)(jptr, jptr, jptr);
    jptr cls;
    jptr method;

    (void)self;
    object_class = (jptr (*)(jptr, jptr))entry(env, 31);
    get_method = (jptr (*)(jptr, jptr, const char *, const char *))entry(env, 33);
    call_void = (void (*)(jptr, jptr, jptr))entry(env, 61);
    cls = object_class(env, object);
    method = get_method(env, cls, "notifyAll", "()V");
    if (!method) return 0;
    call_void(env, object, method);
    return (jptr)1;
}
