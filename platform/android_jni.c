#include <jni.h>
#include "common.h"
#include "client.h"
#include "control.h"

#ifdef __cplusplus
extern "C" {
#endif

JNIEXPORT jobjectArray JNICALL
Java_com_yellowhat_yellowlayer_AwgVpnService_nativePrepareTunnel(
        JNIEnv *env,
        jobject thiz,
        jstring jBundle)
{
    (void)thiz;

    if (!jBundle)
        return NULL;

    const char *bundle =
            (*env)->GetStringUTFChars(env, jBundle, NULL);

    if (!bundle)
        return NULL;

    struct AndroidTunnelConfig cfg = {0};

    int rc = client_prepare_android(bundle, &cfg);

    (*env)->ReleaseStringUTFChars(env, jBundle, bundle);

    if (rc != 0)
        return NULL;

    jclass strCls =
            (*env)->FindClass(env, "java/lang/String");

    if (!strCls)
        return NULL;

    jobjectArray res =
            (*env)->NewObjectArray(env, 2, strCls, NULL);

    if (!res)
        return NULL;

    jstring sIp =
            (*env)->NewStringUTF(env, cfg.assigned_ip);

    if (!sIp)
        return NULL;

    jstring sCfg =
            (*env)->NewStringUTF(env, cfg.uapi_config);

    if (!sCfg)
        return NULL;

    (*env)->SetObjectArrayElement(env, res, 0, sIp);
    (*env)->SetObjectArrayElement(env, res, 1, sCfg);

    (*env)->DeleteLocalRef(env, sIp);
    (*env)->DeleteLocalRef(env, sCfg);
    (*env)->DeleteLocalRef(env, strCls);

    return res;
}

JNIEXPORT void JNICALL
Java_com_yellowhat_yellowlayer_AwgVpnService_nativeDisconnect(
        JNIEnv *env,
        jobject thiz)
{
    (void)env;
    (void)thiz;

    control_send_disconnect("10.8.0.1", CONTROL_PORT);
}

#ifdef __cplusplus
}
#endif
