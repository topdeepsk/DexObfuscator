package io.github.topdeepsk.dexobfuscator.frontend;

import io.github.topdeepsk.dexobfuscator.core.config.ObfuscationConfig;

import java.util.List;
import java.util.Set;

/**
 * 作用域过滤器，依据配置中的包名/类名/方法签名黑白名单与 @Keep/@Obfuscate 注解决定是否参与混淆变换。
 */
public final class ScopeFilter {

    private static final List<String> DEFAULT_SYSTEM_PREFIXES = List.of(
            "android.", "androidx.", "java.", "javax.", "kotlin.", "kotlinx.",
            "dalvik.", "sun.", "com.sun.", "org.intellij.", "org.jetbrains."
    );

    private final ObfuscationConfig.FilterConfig config;

    public ScopeFilter(ObfuscationConfig.FilterConfig config) {
        this.config = config == null ? ObfuscationConfig.FilterConfig.defaultConfig() : config;
    }

    /**
     * 判断指定类是否允许参与混淆。
     *
     * @param classInfo 类元信息
     * @return 若允许参与混淆返回 true
     */
    public boolean shouldProcessClass(DexClassInfo classInfo) {
        if (classInfo == null) {
            return false;
        }
        // @Keep 注解拥有最高排除优先级
        if (hasAnyAnnotation(classInfo.getAnnotationTypes(), config.getKeepAnnotations())) {
            return false;
        }
        // @Obfuscate 注解显式强制包含
        if (hasAnyAnnotation(classInfo.getAnnotationTypes(), config.getObfuscateAnnotations())) {
            return true;
        }

        String javaName = classInfo.getJavaName();
        String descriptor = classInfo.getType();

        // 系统包默认排除
        if (config.isDefaultExcludeSystemPackages() && matchesAnyPrefix(javaName, DEFAULT_SYSTEM_PREFIXES)) {
            return false;
        }
        if (matchesAnyPrefix(javaName, config.getExcludePackages())
                || matchesExactOrWildcard(javaName, config.getExcludeClasses())
                || matchesExactOrWildcard(descriptor, config.getExcludeClasses())) {
            return false;
        }

        boolean hasIncludes = !config.getIncludePackages().isEmpty() || !config.getIncludeClasses().isEmpty();
        if (!hasIncludes) {
            return true;
        }
        return matchesAnyPrefix(javaName, config.getIncludePackages())
                || matchesExactOrWildcard(javaName, config.getIncludeClasses())
                || matchesExactOrWildcard(descriptor, config.getIncludeClasses());
    }

    /**
     * 判断指定方法是否允许参与混淆。
     *
     * @param classInfo  所属类元信息
     * @param methodInfo 方法元信息
     * @return 若允许参与混淆返回 true
     */
    public boolean shouldProcessMethod(DexClassInfo classInfo, DexMethodInfo methodInfo) {
        if (classInfo == null || methodInfo == null) {
            return false;
        }
        if (methodInfo.isNative() || methodInfo.isAbstract() || !methodInfo.hasImplementation()) {
            return false;
        }
        if (hasAnyAnnotation(methodInfo.getAnnotationTypes(), config.getKeepAnnotations())) {
            return false;
        }
        if (hasAnyAnnotation(methodInfo.getAnnotationTypes(), config.getObfuscateAnnotations())) {
            return true;
        }
        if (!shouldProcessClass(classInfo)) {
            return false;
        }

        String signature = methodInfo.getSignature();
        String shortName = classInfo.getJavaName() + "#" + methodInfo.getName();
        if (matchesExactOrWildcard(signature, config.getExcludeMethods())
                || matchesExactOrWildcard(shortName, config.getExcludeMethods())) {
            return false;
        }
        if (!config.getIncludeMethods().isEmpty()) {
            return matchesExactOrWildcard(signature, config.getIncludeMethods())
                    || matchesExactOrWildcard(shortName, config.getIncludeMethods());
        }
        return true;
    }

    private static boolean hasAnyAnnotation(Set<String> present, List<String> targets) {
        if (present == null || present.isEmpty() || targets == null || targets.isEmpty()) {
            return false;
        }
        for (String target : targets) {
            if (present.contains(target)) {
                return true;
            }
        }
        return false;
    }

    private static boolean matchesAnyPrefix(String value, List<String> prefixes) {
        if (prefixes == null || prefixes.isEmpty()) {
            return false;
        }
        for (String prefix : prefixes) {
            if (prefix != null && !prefix.isEmpty() && value.startsWith(prefix)) {
                return true;
            }
        }
        return false;
    }

    private static boolean matchesExactOrWildcard(String value, List<String> patterns) {
        if (patterns == null || patterns.isEmpty()) {
            return false;
        }
        for (String pattern : patterns) {
            if (pattern == null || pattern.isEmpty()) {
                continue;
            }
            if (pattern.equals(value)) {
                return true;
            }
            if (pattern.endsWith("*")) {
                String prefix = pattern.substring(0, pattern.length() - 1);
                if (value.startsWith(prefix)) {
                    return true;
                }
            }
        }
        return false;
    }
}
