// JNI glue between com.polemarxos.aspida.engine.Native and the Go engine.
#include <jni.h>
#include <pthread.h>
#include <stdlib.h>
#include "_cgo_export.h"

static JavaVM *g_vm;
static jclass g_cls;
static jmethodID g_uid_of;
static pthread_key_t g_key;

static void detach_thread(void *unused) {
    (void)unused;
    if (g_vm) (*g_vm)->DetachCurrentThread(g_vm);
}

JNIEXPORT jint JNI_OnLoad(JavaVM *vm, void *reserved) {
    (void)reserved;
    JNIEnv *env;
    g_vm = vm;
    if ((*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6) != JNI_OK) return -1;
    jclass c = (*env)->FindClass(env, "com/polemarxos/aspida/engine/Native");
    if (!c) return -1;
    g_cls = (*env)->NewGlobalRef(env, c);
    g_uid_of = (*env)->GetStaticMethodID(env, g_cls, "uidOf", "(I[BI[BI)I");
    if (!g_uid_of) return -1;
    pthread_key_create(&g_key, detach_thread);
    return JNI_VERSION_1_6;
}

// Called from Go threads: asks Android which app owns a connection.
int aspida_uid_of(int proto, void *src, int srclen, int sport, void *dst, int dstlen, int dport) {
    JNIEnv *env;
    if (!g_vm) return -1;
    jint st = (*g_vm)->GetEnv(g_vm, (void **)&env, JNI_VERSION_1_6);
    if (st == JNI_EDETACHED) {
        if ((*g_vm)->AttachCurrentThreadAsDaemon(g_vm, &env, NULL) != JNI_OK) return -1;
        pthread_setspecific(g_key, env); // detached when the thread ends
    } else if (st != JNI_OK) {
        return -1;
    }
    jbyteArray s = (*env)->NewByteArray(env, srclen);
    jbyteArray d = (*env)->NewByteArray(env, dstlen);
    if (!s || !d) {
        (*env)->ExceptionClear(env);
        return -1;
    }
    (*env)->SetByteArrayRegion(env, s, 0, srclen, (const jbyte *)src);
    (*env)->SetByteArrayRegion(env, d, 0, dstlen, (const jbyte *)dst);
    jint uid = (*env)->CallStaticIntMethod(env, g_cls, g_uid_of, proto, s, sport, d, dport);
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        uid = -1;
    }
    (*env)->DeleteLocalRef(env, s);
    (*env)->DeleteLocalRef(env, d);
    return uid;
}

static jstring take_string(JNIEnv *env, char *s) {
    jstring r = (*env)->NewStringUTF(env, s ? s : "");
    free(s);
    return r;
}

#define UTF(js) ((js) ? (*env)->GetStringUTFChars(env, js, NULL) : NULL)
#define UNUTF(js, c) do { if (c) (*env)->ReleaseStringUTFChars(env, js, c); } while (0)

JNIEXPORT jstring JNICALL
Java_com_polemarxos_aspida_engine_Native_start(JNIEnv *env, jclass c, jint fd, jint mtu, jstring wg, jboolean v6) {
    (void)c;
    const char *w = UTF(wg);
    char *r = aspidaStart(fd, mtu, (char *)(w ? w : ""), v6 ? 1 : 0);
    UNUTF(wg, w);
    return take_string(env, r);
}

JNIEXPORT void JNICALL
Java_com_polemarxos_aspida_engine_Native_stop(JNIEnv *env, jclass c) {
    (void)env; (void)c;
    aspidaStop();
}

JNIEXPORT jstring JNICALL
Java_com_polemarxos_aspida_engine_Native_setOptions(JNIEnv *env, jclass c, jstring js) {
    (void)c;
    const char *s = UTF(js);
    char *r = aspidaSetOptions((char *)(s ? s : "{}"));
    UNUTF(js, s);
    return take_string(env, r);
}

JNIEXPORT jstring JNICALL
Java_com_polemarxos_aspida_engine_Native_setRules(JNIEnv *env, jclass c, jstring js) {
    (void)c;
    const char *s = UTF(js);
    char *r = aspidaSetRules((char *)(s ? s : "{}"));
    UNUTF(js, s);
    return take_string(env, r);
}

JNIEXPORT jstring JNICALL
Java_com_polemarxos_aspida_engine_Native_setRoutes(JNIEnv *env, jclass c, jstring js) {
    (void)c;
    const char *s = UTF(js);
    char *r = aspidaSetRoutes((char *)(s ? s : "{}"));
    UNUTF(js, s);
    return take_string(env, r);
}

JNIEXPORT jint JNICALL
Java_com_polemarxos_aspida_engine_Native_loadBlocklist(JNIEnv *env, jclass c, jstring js) {
    (void)c;
    const char *s = UTF(js);
    int n = aspidaLoadBlocklist((char *)(s ? s : "{}"));
    UNUTF(js, s);
    return n;
}

JNIEXPORT jint JNICALL
Java_com_polemarxos_aspida_engine_Native_countList(JNIEnv *env, jclass c, jstring path) {
    (void)c;
    const char *s = UTF(path);
    int n = aspidaCountList((char *)(s ? s : ""));
    UNUTF(path, s);
    return n;
}

JNIEXPORT void JNICALL
Java_com_polemarxos_aspida_engine_Native_setWifi(JNIEnv *env, jclass c, jboolean wifi) {
    (void)env; (void)c;
    aspidaSetWifi(wifi ? 1 : 0);
}

JNIEXPORT jstring JNICALL
Java_com_polemarxos_aspida_engine_Native_events(JNIEnv *env, jclass c, jlong since) {
    (void)c;
    return take_string(env, aspidaEvents(since));
}

JNIEXPORT jstring JNICALL
Java_com_polemarxos_aspida_engine_Native_stats(JNIEnv *env, jclass c) {
    (void)c;
    return take_string(env, aspidaStats());
}

JNIEXPORT void JNICALL
Java_com_polemarxos_aspida_engine_Native_clearLog(JNIEnv *env, jclass c) {
    (void)env; (void)c;
    aspidaClearLog();
}

JNIEXPORT void JNICALL
Java_com_polemarxos_aspida_engine_Native_resetStats(JNIEnv *env, jclass c) {
    (void)env; (void)c;
    aspidaResetStats();
}

JNIEXPORT jboolean JNICALL
Java_com_polemarxos_aspida_engine_Native_restoreStats(JNIEnv *env, jclass c, jstring js) {
    (void)c;
    const char *s = UTF(js);
    int ok = aspidaRestoreStats((char *)(s ? s : "{}"));
    UNUTF(js, s);
    return ok ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jstring JNICALL
Java_com_polemarxos_aspida_engine_Native_wgStatus(JNIEnv *env, jclass c) {
    (void)c;
    return take_string(env, aspidaWgStatus());
}

JNIEXPORT jboolean JNICALL
Java_com_polemarxos_aspida_engine_Native_wgNewPort(JNIEnv *env, jclass c) {
    (void)env; (void)c;
    return aspidaWgNewPort() ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jboolean JNICALL
Java_com_polemarxos_aspida_engine_Native_isBlocked(JNIEnv *env, jclass c, jstring name) {
    (void)c;
    const char *s = UTF(name);
    int r = aspidaIsBlocked((char *)(s ? s : ""));
    UNUTF(name, s);
    return r ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jstring JNICALL
Java_com_polemarxos_aspida_engine_Native_diagnostics(JNIEnv *env, jclass c) {
    (void)c;
    return take_string(env, aspidaDiagnostics());
}

JNIEXPORT jstring JNICALL
Java_com_polemarxos_aspida_engine_Native_newCA(JNIEnv *env, jclass c) {
    (void)c;
    return take_string(env, aspidaNewCA());
}

JNIEXPORT jstring JNICALL
Java_com_polemarxos_aspida_engine_Native_setHTTPS(JNIEnv *env, jclass c, jstring js) {
    (void)c;
    const char *s = UTF(js);
    char *r = aspidaSetHTTPS((char *)(s ? s : "{}"));
    UNUTF(js, s);
    return take_string(env, r);
}

JNIEXPORT jstring JNICALL
Java_com_polemarxos_aspida_engine_Native_httpsStatus(JNIEnv *env, jclass c) {
    (void)c;
    return take_string(env, aspidaHTTPSStatus());
}
