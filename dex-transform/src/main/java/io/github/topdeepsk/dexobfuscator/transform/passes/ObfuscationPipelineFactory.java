package io.github.topdeepsk.dexobfuscator.transform.passes;

import io.github.topdeepsk.dexobfuscator.transform.framework.MethodSandboxValidator;
import io.github.topdeepsk.dexobfuscator.transform.framework.Pass;
import io.github.topdeepsk.dexobfuscator.transform.framework.PassManager;

import java.util.List;

/**
 * 混淆流水线工厂：按严格依赖顺序组装全部 9 大语义保持混淆 Pass（含拆分/合并共 10 个实现类），
 * 固定确保 RegisterObfuscationPass 在流水线最后执行。
 */
public final class ObfuscationPipelineFactory {

    private ObfuscationPipelineFactory() {
    }

    /**
     * 按标准依赖顺序创建全部混淆 Pass 实例列表。
     */
    public static List<Pass> createAllPasses() {
        return List.of(
                new MethodSplittingPass(),
                new MethodMergingPass(),
                new MethodCallObfuscationPass(),
                new DataFlowObfuscationPass(),
                new MbaObfuscationPass(),
                new InstructionSubstitutionPass(),
                new OpaquePredicatePass(),
                new ControlFlowFlatteningPass(),
                new ExceptionControlFlowPass(),
                new RegisterObfuscationPass()
        );
    }

    /**
     * 创建已注册全部 9 大混淆 Pass 的 PassManager，并注入方法级沙箱验证器（如 IRVerifier::verifyMethod）。
     */
    public static PassManager createDefaultPipeline(MethodSandboxValidator validator) {
        PassManager manager = new PassManager(validator);
        for (Pass pass : createAllPasses()) {
            manager.addPass(pass);
        }
        return manager;
    }
}
