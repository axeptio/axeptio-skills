plugins {
    id("org.jetbrains.kotlin.android") version "1.9.24"
}
android {
    compileSdk = 34
    defaultConfig {
        minSdk = 24
        resourceConfigurations += listOf("en")
    }
    compileOptions { targetCompatibility = JavaVersion.VERSION_17 }
}
dependencies {
    implementation("io.axeptio:sdk:1.+")
    implementation("com.google.firebase:firebase-analytics:22.1.0")
}
