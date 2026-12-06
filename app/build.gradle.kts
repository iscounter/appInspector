plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.safescan.apkguard"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.safescan.apkguard"
        minSdk = 23
        targetSdk = 35
        versionCode = 3
        versionName = "2.2.0"
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    signingConfigs {
        create("release") {
            val keystorePath = System.getenv("ANDROID_SIGNING_KEYSTORE_PATH")
            val storePass = System.getenv("ANDROID_SIGNING_STORE_PASSWORD")
            val alias = System.getenv("ANDROID_SIGNING_KEY_ALIAS")
            val keyPass = System.getenv("ANDROID_SIGNING_KEY_PASSWORD")
            if (!keystorePath.isNullOrBlank() && !storePass.isNullOrBlank() &&
                !alias.isNullOrBlank() && !keyPass.isNullOrBlank()) {
                storeFile = file(keystorePath)
                storePassword = storePass
                keyAlias = alias
                keyPassword = keyPass
            }
        }
    }

    buildTypes {
        getByName("release") {
            isMinifyEnabled = false
            val signingReady = listOf(
                "ANDROID_SIGNING_KEYSTORE_PATH",
                "ANDROID_SIGNING_STORE_PASSWORD",
                "ANDROID_SIGNING_KEY_ALIAS",
                "ANDROID_SIGNING_KEY_PASSWORD"
            ).all { !System.getenv(it).isNullOrBlank() }
            if (signingReady) {
                signingConfig = signingConfigs.getByName("release")
            }
        }
    }
}
