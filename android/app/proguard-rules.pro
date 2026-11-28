# Preserve JNI bridge entrypoints into liblindrop_ffi.so
-keep class io.github.indrawan007.lindrop.core.LinDropNative {
    native <methods>;
}
