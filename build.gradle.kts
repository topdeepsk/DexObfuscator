plugins {
    java
}

allprojects {
    group = "io.github.topdeepsk.dexobfuscator"
    version = "1.0.0"

    repositories {
        google()
        mavenCentral()
    }
}

subprojects {
    apply(plugin = "java-library")

    java {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    tasks.withType<JavaCompile>().configureEach {
        options.encoding = "UTF-8"
        options.release.set(17)
        options.compilerArgs.addAll(listOf("-Xlint:unchecked", "-Xlint:deprecation"))
    }

    tasks.withType<Javadoc>().configureEach {
        options.encoding = "UTF-8"
    }

    tasks.withType<Test>().configureEach {
        useJUnitPlatform()
        systemProperty("file.encoding", "UTF-8")
        testLogging {
            events("passed", "skipped", "failed")
            showStandardStreams = false
        }
    }

    dependencies {
        val junitVersion = "5.11.4"
        add("testImplementation", "org.junit.jupiter:junit-jupiter:$junitVersion")
        add("testRuntimeOnly", "org.junit.platform:junit-platform-launcher")
    }
}
