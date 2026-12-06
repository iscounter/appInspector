plugins {
    id("com.android.application") version "9.5.3" apply false
    // AGP 9.0+ supplies Kotlin for Android modules; the Compose compiler plugin
    // pins/aligns the Kotlin Gradle Plugin version without applying kotlin-android twice.
    id("org.jetbrains.kotlin.plugin.compose") version "2.4.21" apply false
}
