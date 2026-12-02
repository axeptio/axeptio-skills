dependencyResolutionManagement {
    repositories {
        google()
        mavenCentral()
        maven { url = uri("https://raw.githubusercontent.com/axeptio/native-android-sdk/master/maven") }
    }
}
include(":app")
