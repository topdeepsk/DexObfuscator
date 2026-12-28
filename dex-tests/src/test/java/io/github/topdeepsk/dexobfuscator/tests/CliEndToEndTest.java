package io.github.topdeepsk.dexobfuscator.tests;

import io.github.topdeepsk.dexobfuscator.cli.DexObfuscatorCli;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * CLI 8 大子命令端到端测试：验证中文报告输出、正常返回码 0 与异常输入非零退出码。
 */
final class CliEndToEndTest {

    @Test
    void testAllEightCliSubcommandsEndToEnd(@TempDir Path tempDir) throws Exception {
        Path inputDex = TestDexFactory.createComprehensive50ScenarioDex(tempDir.resolve("cli_in.dex"));
        Path roundtripDex = tempDir.resolve("cli_rt.dex");
        Path obfDex = tempDir.resolve("cli_obf.dex");
        Path reportDir = tempDir.resolve("reports");
        Path irDump = tempDir.resolve("dump_ir.txt");
        Path cfgDump = tempDir.resolve("dump_cfg.dot");
        Path ssaDump = tempDir.resolve("dump_ssa.txt");

        assertEquals(0, DexObfuscatorCli.execute("list-passes"));
        assertEquals(0, DexObfuscatorCli.execute("analyze", "-i", inputDex.toString()));
        assertEquals(0, DexObfuscatorCli.execute("verify", "-i", inputDex.toString()));
        assertEquals(0, DexObfuscatorCli.execute("roundtrip", "-i", inputDex.toString(), "-o", roundtripDex.toString()));
        assertTrue(Files.exists(roundtripDex));

        assertEquals(0, DexObfuscatorCli.execute(
                "obfuscate",
                "-i", inputDex.toString(),
                "-o", obfDex.toString(),
                "-r", reportDir.toString(),
                "--seed", "20261228"
        ));
        assertTrue(Files.exists(obfDex));
        assertTrue(Files.exists(reportDir.resolve("report.json")));
        assertTrue(Files.exists(reportDir.resolve("report.txt")));
        assertTrue(Files.exists(reportDir.resolve("errors.log")));
        assertTrue(Files.exists(reportDir.resolve("coverage.json")));

        String reportTxt = Files.readString(reportDir.resolve("report.txt"), StandardCharsets.UTF_8);
        assertTrue(reportTxt.contains("DexObfuscator 混淆执行报告"), "报告正文应为简体中文");
        assertTrue(reportTxt.contains("ART 真机校验状态：未执行"), "报告必须明确区分静态验证与 ART 真机校验");

        // 测试别名 transform + dry-run
        assertEquals(0, DexObfuscatorCli.execute(
                "transform",
                "-i", inputDex.toString(),
                "-o", tempDir.resolve("unused.dex").toString(),
                "--dry-run"
        ));

        assertEquals(0, DexObfuscatorCli.execute("dump-ir", "-i", inputDex.toString(), "--method", "calcInt", "-o", irDump.toString()));
        assertTrue(Files.readString(irDump, StandardCharsets.UTF_8).contains("calcInt"));

        assertEquals(0, DexObfuscatorCli.execute("dump-cfg", "-i", inputDex.toString(), "--method", "branchPhi", "--dot", "-o", cfgDump.toString()));
        assertTrue(Files.readString(cfgDump, StandardCharsets.UTF_8).contains("digraph"));

        assertEquals(0, DexObfuscatorCli.execute("dump-ssa", "-i", inputDex.toString(), "--method", "branchPhi", "-o", ssaDump.toString()));
        assertTrue(Files.readString(ssaDump, StandardCharsets.UTF_8).contains("SSA 视图"));

        // 异常路径必须返回非零退出码
        assertNotEquals(0, DexObfuscatorCli.execute("verify", "-i", tempDir.resolve("not_exists.dex").toString()));
    }
}
