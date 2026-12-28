package io.github.topdeepsk.dexobfuscator.frontend;

import io.github.topdeepsk.dexobfuscator.core.diagnostic.DiagnosticCollector;
import io.github.topdeepsk.dexobfuscator.core.exception.DexObfuscatorException;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * 单 DEX 与 MultiDex 目录统一加载器，自动识别 classes.dex、classes2.dex... 并按自然顺序加载。
 */
public final class MultiDexLoader {

    private static final Pattern CLASSES_DEX_PATTERN = Pattern.compile("^classes(\\d*)\\.dex$", Pattern.CASE_INSENSITIVE);

    private MultiDexLoader() {
    }

    /**
     * 加载单个 DEX 文件或包含多个 DEX 文件的目录。
     *
     * @param inputPath   输入文件或目录路径
     * @param diagnostics 诊断收集器（可空）
     * @return 应用程序只读 DEX 视图
     */
    public static DexApplication load(Path inputPath, DiagnosticCollector diagnostics) {
        if (inputPath == null || !Files.exists(inputPath)) {
            throw new DexObfuscatorException("FRONT_INPUT_MISSING", "输入路径不存在：" + inputPath);
        }
        if (Files.isRegularFile(inputPath)) {
            return DexLoader.loadSingle(inputPath, diagnostics);
        }
        if (!Files.isDirectory(inputPath)) {
            throw new DexObfuscatorException("FRONT_INPUT_INVALID", "输入路径既不是普通文件也不是目录：" + inputPath);
        }

        List<Path> dexFiles = new ArrayList<>();
        try (Stream<Path> stream = Files.list(inputPath)) {
            stream.filter(Files::isRegularFile)
                    .filter(p -> p.getFileName().toString().toLowerCase().endsWith(".dex"))
                    .forEach(dexFiles::add);
        } catch (IOException ex) {
            throw new DexObfuscatorException("FRONT_DIR_SCAN", "扫描 MultiDex 目录失败：" + inputPath + "，原因：" + ex.getMessage(), ex);
        }

        if (dexFiles.isEmpty()) {
            throw new DexObfuscatorException("FRONT_NO_DEX_FOUND", "目录中未发现任何 .dex 文件：" + inputPath);
        }

        dexFiles.sort(Comparator.comparingInt(MultiDexLoader::dexOrderKey)
                .thenComparing(p -> p.getFileName().toString()));

        List<DexUnit> units = new ArrayList<>(dexFiles.size());
        for (Path dexFile : dexFiles) {
            units.add(DexLoader.loadUnit(dexFile, dexFile.getFileName().toString(), diagnostics));
        }
        return new DexApplication(inputPath, units.size() > 1, units);
    }

    private static int dexOrderKey(Path path) {
        String name = path.getFileName().toString();
        Matcher matcher = CLASSES_DEX_PATTERN.matcher(name);
        if (!matcher.matches()) {
            return Integer.MAX_VALUE;
        }
        String digits = matcher.group(1);
        if (digits == null || digits.isEmpty()) {
            return 1;
        }
        try {
            return Integer.parseInt(digits);
        } catch (NumberFormatException ex) {
            return Integer.MAX_VALUE - 1;
        }
    }
}
