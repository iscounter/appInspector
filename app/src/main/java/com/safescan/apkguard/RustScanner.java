package com.safescan.apkguard;

import org.json.JSONObject;

import java.io.File;

/** JNI bridge for the Rust archive scanner. Kotlin provides a safe DEX-aware fallback. */
public final class RustScanner {
    private static final boolean LOADED;

    static {
        boolean loaded;
        try {
            System.loadLibrary("safeapk_rust");
            loaded = true;
        } catch (UnsatisfiedLinkError | SecurityException error) {
            loaded = false;
        }
        LOADED = loaded;
    }

    private RustScanner() { }

    public static native String scanApk(String path);

    public static boolean isLoaded() {
        return LOADED;
    }

    /** Returns the native scan result; null makes the caller use the Kotlin fallback. */
    public static JSONObject scanDetailed(File apk) {
        if (!LOADED || apk == null || !apk.isFile() || !apk.canRead()) {
            return null;
        }
        try {
            JSONObject json = new JSONObject(scanApk(apk.getAbsolutePath()));
            if (json.has("error") && !json.isNull("error")) {
                return null;
            }
            return json;
        } catch (Exception | LinkageError error) {
            return null;
        }
    }
}
