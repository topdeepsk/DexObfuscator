plugins {
    application
}

dependencies {
    implementation(project(":dex-core"))
    implementation(project(":dex-frontend"))
    implementation(project(":dex-ir"))
    implementation(project(":dex-analysis"))
    implementation(project(":dex-transform"))
    implementation(project(":dex-backend"))
    implementation(project(":dex-verifier"))
    implementation("info.picocli:picocli:4.7.6")
    runtimeOnly("ch.qos.logback:logback-classic:1.5.12")
}

application {
    mainClass.set("io.github.topdeepsk.dexobfuscator.cli.DexObfuscatorCli")
}

tasks.register<Jar>("fatJar") {
    group = "build"
    description = "构建独立可执行 Fat JAR：DexObfuscator.jar"
    archiveFileName.set("DexObfuscator.jar")
    duplicatesStrategy = DuplicatesStrategy.EXCLUDE
    manifest {
        attributes["Main-Class"] = "io.github.topdeepsk.dexobfuscator.cli.DexObfuscatorCli"
    }
    from(sourceSets.main.get().output)
    dependsOn(configurations.runtimeClasspath)
    from({
        configurations.runtimeClasspath.get()
            .filter { it.name.endsWith(".jar") }
            .map { zipTree(it) }
    })
    exclude("META-INF/*.SF", "META-INF/*.DSA", "META-INF/*.RSA", "META-INF/MANIFEST.MF")
}

tasks.named("build") {
    dependsOn("fatJar")
}
