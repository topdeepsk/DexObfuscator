dependencies {
    implementation(project(":dex-core"))
    implementation(project(":dex-frontend"))
    implementation(project(":dex-ir"))
    implementation(project(":dex-analysis"))
    implementation(project(":dex-transform"))
    implementation(project(":dex-backend"))
    implementation(project(":dex-verifier"))
    implementation(project(":dex-cli"))
    implementation("com.android.tools.smali:smali-dexlib2:3.0.10")
    testRuntimeOnly("ch.qos.logback:logback-classic:1.5.12")
}
