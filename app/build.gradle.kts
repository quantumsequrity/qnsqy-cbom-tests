plugins {
    id("com.android.application") version "9.5.3"
}

android {
    namespace = "tls.probe"
    compileSdk = 37

    defaultConfig {
        minSdk = 26
        targetSdk = providers.gradleProperty("target").getOrElse("36").toInt()
        versionCode = 1
        versionName = "1"
    }
}

dependencies {
    implementation("com.squareup.okhttp3:okhttp:5.5.1")
    implementation("org.conscrypt:conscrypt-android:2.10.0")
}
