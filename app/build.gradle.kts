plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.uefn1.youtubeautoscroll"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.uefn1.youtubeautoscroll"
        minSdk = 23
        targetSdk = 35
        versionCode = 1
        versionName = "1.0"
    }
}
