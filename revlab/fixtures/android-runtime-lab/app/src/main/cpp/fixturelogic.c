#include <jni.h>
JNIEXPORT jint JNICALL Java_io_artex_revlab_fixture_FixtureNative_scoreDelta(JNIEnv *env, jclass cls, jint event) {
    (void)env;
    (void)cls;
    return event == 1 ? 10 : 0;
}
