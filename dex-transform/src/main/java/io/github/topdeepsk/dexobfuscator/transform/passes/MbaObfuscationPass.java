package io.github.topdeepsk.dexobfuscator.transform.passes;

import com.android.tools.smali.dexlib2.Opcode;
import io.github.topdeepsk.dexobfuscator.analysis.loop.LoopNestTree;
import io.github.topdeepsk.dexobfuscator.analysis.type.TypeAnalysisResult;
import io.github.topdeepsk.dexobfuscator.core.config.ObfuscationConfig;
import io.github.topdeepsk.dexobfuscator.core.random.DeterministicRandom;
import io.github.topdeepsk.dexobfuscator.ir.model.BasicBlock;
import io.github.topdeepsk.dexobfuscator.ir.model.ClassIR;
import io.github.topdeepsk.dexobfuscator.ir.model.InstructionIR;
import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;
import io.github.topdeepsk.dexobfuscator.transform.framework.MethodPass;
import io.github.topdeepsk.dexobfuscator.transform.framework.PassConfiguration;
import io.github.topdeepsk.dexobfuscator.transform.framework.PassContext;
import io.github.topdeepsk.dexobfuscator.transform.framework.PassResult;
import io.github.topdeepsk.dexobfuscator.transform.framework.PreservedAnalyses;
import io.github.topdeepsk.dexobfuscator.transform.primitives.MbaEngine;

import java.util.ArrayList;
import java.util.List;

/**
 * 混合布尔算术（MBA）混淆 Pass（MbaObfuscationPass）：
 * 仅作用于 TypeAnalysisResult 严格确认为纯 int / long 的 ADD / SUB / XOR / AND / OR 指令，
 * 并结合 LoopAnalyzer 对超过热点循环嵌套深度阈值的代码块自动降级或跳过。
 */
public final class MbaObfuscationPass implements MethodPass {

    public static final String NAME = "mba-obfuscation";

    @Override
    public String getName() {
        return NAME;
    }

    @Override
    public String getDescription() {
        return "基于模 2^32 / 2^64 混合布尔算术恒等式展开纯整型与长整型算术/位运算指令";
    }

    @Override
    public PassConfiguration getConfiguration(ObfuscationConfig config) {
        return new PassConfiguration(config.getPasses().getMbaObfuscation());
    }

    @Override
    public PassResult runOnMethod(ClassIR classIR, MethodIR methodIR, PassContext context) {
        PassConfiguration cfg = getConfiguration(context.getConfig());
        DeterministicRandom rng = context.deriveRandom(NAME, methodIR.getSignature());
        TypeAnalysisResult typeRes = context.getAnalysisManager().getTypeAnalysis(methodIR);
        LoopNestTree loopTree = context.getAnalysisManager().getLoopNestTree(methodIR);
        int maxHotDepth = context.getConfig().getAnalysis().getMaxHotLoopDepthForHeavyObfuscation();

        int transformed = 0;
        for (BasicBlock block : methodIR.getBasicBlocks()) {
            int loopDepth = loopTree.getLoopDepth(block.getId());
            if (loopDepth > maxHotDepth + 1) {
                continue; // 极深热点循环直接跳过以保护运行时性能
            }
            int effectiveDepth = loopDepth > maxHotDepth ? 1 : cfg.getIntensity();

            List<InstructionIR> instrs = block.getInstructions();
            List<InstructionIR> rewritten = new ArrayList<>(instrs.size() * 2);

            for (int i = 0; i < instrs.size(); i++) {
                InstructionIR instr = instrs.get(i);
                Opcode op = instr.getOpcode();

                MbaEngine.BinaryOp intOp = MbaEngine.mapInt32Opcode(op);
                if (intOp != null && rng.chance(cfg.getProbability())) {
                    int dst;
                    int x;
                    int y;
                    if (instr.getRegisters().size() == 2) {
                        dst = instr.getRegisters().get(0);
                        x = dst;
                        y = instr.getRegisters().get(1);
                    } else if (instr.getRegisters().size() == 3) {
                        dst = instr.getRegisters().get(0);
                        x = instr.getRegisters().get(1);
                        y = instr.getRegisters().get(2);
                    } else {
                        rewritten.add(instr);
                        continue;
                    }
                    if (typeRes.isStrictlyIntBefore(block.getId(), i, x)
                            && typeRes.isStrictlyIntBefore(block.getId(), i, y)) {
                        rewritten.addAll(MbaEngine.expandInt32(methodIR, intOp, dst, x, y, effectiveDepth, rng));
                        transformed++;
                        continue;
                    }
                }

                MbaEngine.BinaryOp longOp = MbaEngine.mapLong64Opcode(op);
                if (longOp != null && rng.chance(cfg.getProbability())) {
                    int dst;
                    int x;
                    int y;
                    if (instr.getRegisters().size() == 2) {
                        dst = instr.getRegisters().get(0);
                        x = dst;
                        y = instr.getRegisters().get(1);
                    } else if (instr.getRegisters().size() == 3) {
                        dst = instr.getRegisters().get(0);
                        x = instr.getRegisters().get(1);
                        y = instr.getRegisters().get(2);
                    } else {
                        rewritten.add(instr);
                        continue;
                    }
                    if (typeRes.isStrictlyLongBefore(block.getId(), i, x)
                            && typeRes.isStrictlyLongBefore(block.getId(), i, y)) {
                        rewritten.addAll(MbaEngine.expandLong64(methodIR, longOp, dst, x, y, effectiveDepth, rng));
                        transformed++;
                        continue;
                    }
                }

                rewritten.add(instr);
            }

            if (rewritten.size() != instrs.size()) {
                instrs.clear();
                instrs.addAll(rewritten);
            }
        }

        if (transformed == 0) {
            return PassResult.unchanged("未发现满足严格整型/长整型约束的 MBA 目标指令");
        }
        return PassResult.changed(transformed, PreservedAnalyses.preserveControlFlow(), "成功展开 " + transformed + " 条 MBA 指令");
    }
}
