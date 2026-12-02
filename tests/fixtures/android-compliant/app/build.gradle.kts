android {
    compileSdk = 36
    defaultConfig {
        minSdk = 33
        buildConfigField("String", "AXEPTIO_TOKEN", "\"${project.findProperty("axeptioToken") ?: ""}\"")
    }
}
kotlin { jvmToolchain(21) }
dependencies {
    implementation(libs.axeptio.sdk)
    implementation(libs.firebase.analytics)
}
