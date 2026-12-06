package com.safescan.apkguard;

import org.json.JSONObject;

import java.io.File;

/** JNI bridge for the Rust archive scanner; Kotlin analysis remains the safe fallback. */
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

    public static String scanSummary(File apk) {
        if (!LOADED) {
            return "NATIVE ENGINE: Rust library is not packaged in this build. Kotlin static analysis is active.";
        }
        try {
            JSONObject json = new JSONObject(scanApk(apk.getAbsolutePath()));
            String error = json.optString("error", "");
            if (!error.isBlank() && !"null".equals(error)) {
                return "NATIVE ENGINE: Rust scan could not complete: " + error;
            }
            return "NATIVE ENGINE: Rust archive scanner active\n"
                    + "Archive entries: " + json.optInt("archive_entries") + "\n"
                    + "Scanned bytes: " + json.optLong("scanned_bytes") + "\n"
                    + "Truncated entries: " + json.optInt("truncated_entries") + "\n"
                    + "URLs: " + length(json, "urls") + "\n"
                    + "Masked secret indicators: " + length(json, "secret_patterns_masked") + "\n"
                    + "Telegram ID-like indicators: " + length(json, "telegram_ids_masked") + "\n"
                    + "Code indicators: " + length(json, "code_indicators") + "\n"
                    + "Firebase hosts: " + length(json, "firebase_hosts") + "\n"
                    + "Upload-like paths: " + length(json, "upload_paths") + "\n"
                    + "Relevant files: " + length(json, "relevant_files");
        } catch (Exception error) {
            return "NATIVE ENGINE: Rust scanner error (" + error.getClass().getSimpleName()
                    + "); Kotlin static analysis remains available.";
        }
    }

    private static int length(JSONObject json, String key) {
        return json.optJSONArray(key) == null ? 0 : json.optJSONArray(key).length();
    }
}
