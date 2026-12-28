package io.github.topdeepsk.dexobfuscator.core.config;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.JsonSyntaxException;
import io.github.topdeepsk.dexobfuscator.core.exception.ConfigException;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * JSON 配置文件加载与序列化器，自动补全缺省值并校验配置合法性。
 */
public final class ObfuscationConfigLoader {

    private static final Gson GSON = new GsonBuilder().setPrettyPrinting().disableHtmlEscaping().create();

    private ObfuscationConfigLoader() {
    }

    /**
     * 从 JSON 文件加载混淆配置。
     *
     * @param configFile 配置文件路径
     * @return 不可变混淆配置对象
     */
    public static ObfuscationConfig load(Path configFile) {
        if (configFile == null || !Files.exists(configFile)) {
            throw new ConfigException("配置文件不存在：" + configFile);
        }
        try {
            String json = Files.readString(configFile, StandardCharsets.UTF_8);
            return fromJson(json);
        } catch (IOException ex) {
            throw new ConfigException("读取配置文件失败：" + configFile + "，原因：" + ex.getMessage(), ex);
        }
    }

    /**
     * 从 JSON 字符串解析不可变混淆配置，对未显式给出的字段安全应用默认值。
     *
     * @param json JSON 文本
     * @return 不可变配置对象
     */
    public static ObfuscationConfig fromJson(String json) {
        if (json == null || json.isBlank()) {
            throw new ConfigException("配置 JSON 内容不能为空");
        }
        try {
            JsonElement rootElement = JsonParser.parseString(json);
            if (!rootElement.isJsonObject()) {
                throw new ConfigException("配置根节点必须是 JSON 对象");
            }
            JsonObject root = rootElement.getAsJsonObject();
            ObfuscationConfig defaults = ObfuscationConfig.defaultConfig();
            ObfuscationConfig.Builder builder = defaults.toBuilder();

            if (hasNonNull(root, "inputPath")) {
                builder.inputPath(root.get("inputPath").getAsString());
            }
            if (hasNonNull(root, "outputPath")) {
                builder.outputPath(root.get("outputPath").getAsString());
            }
            if (hasNonNull(root, "androidJarPath")) {
                builder.androidJarPath(root.get("androidJarPath").getAsString());
            }
            if (hasNonNull(root, "reportDir")) {
                builder.reportDir(root.get("reportDir").getAsString());
            }
            if (hasNonNull(root, "minSdk")) {
                int minSdk = root.get("minSdk").getAsInt();
                if (minSdk < 21) {
                    throw new ConfigException("minSdk 必须大于或等于 21（Android 5.0），当前值为：" + minSdk);
                }
                builder.minSdk(minSdk);
            }
            if (hasNonNull(root, "strictMode")) {
                builder.strictMode(root.get("strictMode").getAsBoolean());
            }
            if (hasNonNull(root, "verifyOutput")) {
                builder.verifyOutput(root.get("verifyOutput").getAsBoolean());
            }
            if (hasNonNull(root, "preserveDebugInfo")) {
                builder.preserveDebugInfo(root.get("preserveDebugInfo").getAsBoolean());
            }
            if (hasNonNull(root, "dryRun")) {
                builder.dryRun(root.get("dryRun").getAsBoolean());
            }
            if (hasNonNull(root, "seed")) {
                builder.seed(root.get("seed").getAsLong());
            }
            if (hasNonNull(root, "registerAllocationMode")) {
                String mode = root.get("registerAllocationMode").getAsString().trim().toUpperCase();
                try {
                    builder.registerAllocationMode(ObfuscationConfig.RegisterAllocationMode.valueOf(mode));
                } catch (IllegalArgumentException ex) {
                    throw new ConfigException("未知的寄存器分配模式：" + mode);
                }
            }
            if (hasObject(root, "filter")) {
                builder.filter(parseFilter(root.getAsJsonObject("filter"), defaults.getFilter()));
            }
            if (hasObject(root, "analysis")) {
                builder.analysis(parseAnalysis(root.getAsJsonObject("analysis"), defaults.getAnalysis()));
            }
            if (hasObject(root, "passes")) {
                builder.passes(parsePasses(root.getAsJsonObject("passes"), defaults.getPasses()));
            }
            if (hasObject(root, "multiDex")) {
                builder.multiDex(parseMultiDex(root.getAsJsonObject("multiDex"), defaults.getMultiDex()));
            }
            if (hasObject(root, "report")) {
                builder.report(parseReport(root.getAsJsonObject("report"), defaults.getReport()));
            }
            return builder.build();
        } catch (JsonSyntaxException ex) {
            throw new ConfigException("配置文件 JSON 语法错误：" + ex.getMessage(), ex);
        }
    }

    /**
     * 将配置序列化为格式化的 JSON 文本。
     *
     * @param config 配置对象
     * @return JSON 文本
     */
    public static String toJson(ObfuscationConfig config) {
        return GSON.toJson(config);
    }

    private static ObfuscationConfig.FilterConfig parseFilter(
            JsonObject obj,
            ObfuscationConfig.FilterConfig def
    ) {
        return new ObfuscationConfig.FilterConfig(
                readStringList(obj, "includePackages", def.getIncludePackages()),
                readStringList(obj, "excludePackages", def.getExcludePackages()),
                readStringList(obj, "includeClasses", def.getIncludeClasses()),
                readStringList(obj, "excludeClasses", def.getExcludeClasses()),
                readStringList(obj, "includeMethods", def.getIncludeMethods()),
                readStringList(obj, "excludeMethods", def.getExcludeMethods()),
                readStringList(obj, "keepAnnotations", def.getKeepAnnotations()),
                readStringList(obj, "obfuscateAnnotations", def.getObfuscateAnnotations()),
                readBool(obj, "defaultExcludeSystemPackages", def.isDefaultExcludeSystemPackages())
        );
    }

    private static ObfuscationConfig.AnalysisConfig parseAnalysis(
            JsonObject obj,
            ObfuscationConfig.AnalysisConfig def
    ) {
        return new ObfuscationConfig.AnalysisConfig(
                readBool(obj, "enableTypeAnalysis", def.isEnableTypeAnalysis()),
                readBool(obj, "enableSsa", def.isEnableSsa()),
                readBool(obj, "enableCallGraph", def.isEnableCallGraph()),
                readInt(obj, "maxHotLoopDepthForHeavyObfuscation", def.getMaxHotLoopDepthForHeavyObfuscation())
        );
    }

    private static ObfuscationConfig.PassesConfig parsePasses(
            JsonObject obj,
            ObfuscationConfig.PassesConfig def
    ) {
        return new ObfuscationConfig.PassesConfig(
                parsePassOption(obj, "methodSplitting", def.getMethodSplitting()),
                parsePassOption(obj, "methodMerging", def.getMethodMerging()),
                parsePassOption(obj, "methodCallObfuscation", def.getMethodCallObfuscation()),
                parsePassOption(obj, "dataFlowObfuscation", def.getDataFlowObfuscation()),
                parsePassOption(obj, "mbaObfuscation", def.getMbaObfuscation()),
                parsePassOption(obj, "instructionSubstitution", def.getInstructionSubstitution()),
                parsePassOption(obj, "opaquePredicate", def.getOpaquePredicate()),
                parsePassOption(obj, "controlFlowFlattening", def.getControlFlowFlattening()),
                parsePassOption(obj, "exceptionControlFlow", def.getExceptionControlFlow()),
                parsePassOption(obj, "registerObfuscation", def.getRegisterObfuscation())
        );
    }

    private static ObfuscationConfig.PassOption parsePassOption(
            JsonObject parent,
            String key,
            ObfuscationConfig.PassOption def
    ) {
        if (!hasObject(parent, key)) {
            return def;
        }
        JsonObject obj = parent.getAsJsonObject(key);
        Map<String, String> extras = new LinkedHashMap<>(def.getExtras());
        if (hasObject(obj, "extras")) {
            for (Map.Entry<String, JsonElement> entry : obj.getAsJsonObject("extras").entrySet()) {
                if (!entry.getValue().isJsonNull()) {
                    extras.put(entry.getKey(), entry.getValue().getAsString());
                }
            }
        }
        return new ObfuscationConfig.PassOption(
                readBool(obj, "enabled", def.isEnabled()),
                readDouble(obj, "probability", def.getProbability()),
                readInt(obj, "intensity", def.getIntensity()),
                readString(obj, "mode", def.getMode()),
                extras
        );
    }

    private static ObfuscationConfig.MultiDexConfig parseMultiDex(
            JsonObject obj,
            ObfuscationConfig.MultiDexConfig def
    ) {
        return new ObfuscationConfig.MultiDexConfig(
                readBool(obj, "enabled", def.isEnabled()),
                readInt(obj, "maxMethodIds", def.getMaxMethodIds()),
                readInt(obj, "maxFieldIds", def.getMaxFieldIds()),
                readInt(obj, "maxTypeIds", def.getMaxTypeIds()),
                readInt(obj, "maxStringIds", def.getMaxStringIds()),
                readStringList(obj, "mainDexKeepClasses", def.getMainDexKeepClasses())
        );
    }

    private static ObfuscationConfig.ReportConfig parseReport(
            JsonObject obj,
            ObfuscationConfig.ReportConfig def
    ) {
        return new ObfuscationConfig.ReportConfig(
                readBool(obj, "generateJson", def.isGenerateJson()),
                readBool(obj, "generateText", def.isGenerateText()),
                readBool(obj, "generateCoverage", def.isGenerateCoverage()),
                readBool(obj, "generateErrorLog", def.isGenerateErrorLog())
        );
    }

    private static boolean hasNonNull(JsonObject obj, String key) {
        return obj.has(key) && !obj.get(key).isJsonNull();
    }

    private static boolean hasObject(JsonObject obj, String key) {
        return hasNonNull(obj, key) && obj.get(key).isJsonObject();
    }

    private static boolean readBool(JsonObject obj, String key, boolean def) {
        return hasNonNull(obj, key) ? obj.get(key).getAsBoolean() : def;
    }

    private static int readInt(JsonObject obj, String key, int def) {
        return hasNonNull(obj, key) ? obj.get(key).getAsInt() : def;
    }

    private static double readDouble(JsonObject obj, String key, double def) {
        return hasNonNull(obj, key) ? obj.get(key).getAsDouble() : def;
    }

    private static String readString(JsonObject obj, String key, String def) {
        return hasNonNull(obj, key) ? obj.get(key).getAsString() : def;
    }

    private static List<String> readStringList(JsonObject obj, String key, List<String> def) {
        if (!hasNonNull(obj, key) || !obj.get(key).isJsonArray()) {
            return def;
        }
        List<String> list = new ArrayList<>();
        for (JsonElement elem : obj.getAsJsonArray(key)) {
            if (!elem.isJsonNull()) {
                list.add(elem.getAsString());
            }
        }
        return list;
    }
}
