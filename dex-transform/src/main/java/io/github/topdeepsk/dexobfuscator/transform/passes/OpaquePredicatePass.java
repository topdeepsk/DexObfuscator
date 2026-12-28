package io.github.topdeepsk.dexobfuscator.transform.passes;

import com.android.tools.smali.dexlib2.Opcode;
import com.android.tools.smali.dexlib2.iface.reference.FieldReference;
import io.github.topdeepsk.dexobfuscator.analysis.loop.LoopNestTree;
import io.github.topdeepsk.dexobfuscator.analysis.type.TypeAnalysisResult;
import io.github.topdeepsk.dexobfuscator.analysis.type.TypeEnvironment;
import io.github.topdeepsk.dexobfuscator.analysis.type.TypeState;
import io.github.topdeepsk.dexobfuscator.core.config.ObfuscationConfig;
import io.github.topdeepsk.dexobfuscator.core.random.DeterministicRandom;
import io.github.topdeepsk.dexobfuscator.ir.model.BasicBlock;
import io.github.topdeepsk.dexobfuscator.ir.model.ClassIR;
import io.github.topdeepsk.dexobfuscator.ir.model.InstructionIR;
import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;
import io.github.topdeepsk.dexobfuscator.ir.model.TryRegion;
import io.github.topdeepsk.dexobfuscator.transform.framework.MethodPass;
import io.github.topdeepsk.dexobfuscator.transform.framework.PassConfiguration;
import io.github.topdeepsk.dexobfuscator.transform.framework.PassContext;
import io.github.topdeepsk.dexobfuscator.transform.framework.PassResult;
import io.github.topdeepsk.dexobfuscator.transform.framework.PreservedAnalyses;
import io.github.topdeepsk.dexobfuscator.transform.primitives.OpaquePredicateGen;
import io.github.topdeepsk.dexobfuscator.transform.synth.SyntheticInjector;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * 阶段 9 Pass 6：不透明谓词混淆（OpaquePredicatePass）。
 * 在安全基本块中注入恒真/恒假不透明谓词，不可达假分支指向寄存器与类型均合法的虚假干扰块，
 * 并在干扰块末尾跳回真实后继块，确保 ART 验证器与 CFG 完整性检查全部通过。
 */
public final class OpaquePredicatePass implements MethodPass {

    public static final String PASS_NAME = "opaque-predicate";

    @Override
    public String getName() {
        return PASS_NAME;
    }

    @Override
    public String getDescription() {
        return "不透明谓词注入：插入溢出安全数学恒真/恒假分支与类型合法的虚假干扰块";
    }

    @Override
    public PassConfiguration getConfiguration(ObfuscationConfig config) {
        return new PassConfiguration(config.getPasses().getOpaquePredicate());
    }

    @Override
    public PassResult runOnMethod(ClassIR classIR, MethodIR method, PassContext context) {
        ObfuscationConfig.PassOption opt = context.getConfig().getPasses().getOpaquePredicate();
        DeterministicRandom rng = context.deriveRandom(PASS_NAME, method.getSignature());

        // 避免在 <init> 中拆分未初始化区段，保护构造方法安全
        if (method.isConstructor()) {
            return PassResult.unchanged();
        }

        LoopNestTree loops = context.getAnalysisManager().getLoopNestTree(method);
        TypeAnalysisResult typeRes = context.getAnalysisManager().getTypeAnalysis(method);
        int maxDepth = context.getConfig().getAnalysis().getMaxHotLoopDepthForHeavyObfuscation();
        int maxInjections = Math.max(1, opt.getIntensity() * 3);

        Set<Integer> tryBlocks = collectTryBlockIds(method);
        FieldReference stateField = context.getSyntheticInjector().ensureOpaqueStateField();
        FieldReference sinkField = context.getSyntheticInjector().ensureOpaqueSinkField();

        // 复制快照避免遍历时修改 blocks 列表
        List<BasicBlock> snapshot = new ArrayList<>(method.getBasicBlocks());
        int injected = 0;

        for (BasicBlock block : snapshot) {
            if (injected >= maxInjections) {
                break;
            }
            if (block.isCatchHandler()) {
                continue;
            }
            if (loops.getLoopDepth(block.getId()) > maxDepth) {
                continue;
            }
            int safeStart = block.getSafeInsertStartIndex();
            List<InstructionIR> instrs = block.getInstructions();
            if (instrs.size() - safeStart < 2) {
                continue;
            }
            if (!rng.chance(opt.getProbability())) {
                continue;
            }

            // 选取块内安全切分点（位于 safeStart 与最后一条指令之间）
            int splitIdx = safeStart + Math.max(1, (instrs.size() - safeStart) / 2);
            if (splitIdx >= instrs.size()) {
                continue;
            }

            // 仅选用入口必已初始化的纯 int 参数寄存器作为种子；否则传 -1 使用合成静态字段，避免读取仅在部分路径定义的寄存器触发 ART Undefined 错误
            int seedReg = findStrictIntParamRegister(method, typeRes.getPreInstructionTypes(block.getId(), splitIdx));

            // 构造真实后继块 realContBlock 与虚假干扰块 decoyBlock
            BasicBlock realCont = method.createBasicBlock();
            List<InstructionIR> tail = new ArrayList<>(instrs.subList(splitIdx, instrs.size()));
            instrs.subList(splitIdx, instrs.size()).clear();
            realCont.getInstructions().addAll(tail);

            // 若原块处于 TryRegion 内，将 realCont 同步登记到原 TryRegion 保护集合，保证异常语义 100% 等价
            if (tryBlocks.contains(block.getId())) {
                for (TryRegion tr : method.getTryRegions()) {
                    if (tr.getProtectedBlockIds().contains(block.getId())) {
                        tr.getProtectedBlockIds().add(realCont.getId());
                    }
                }
                tryBlocks.add(realCont.getId());
            }

            BasicBlock decoy = method.createBasicBlock();
            populateTypeSafeDecoy(method, decoy, realCont.getId(), stateField, sinkField, context, rng);

            boolean useAlwaysTrue = rng.nextBoolean();
            if (useAlwaysTrue) {
                // 恒真分支：永远跳转到 realCont；fall-through 指向 decoy（不可达但类型合法）
                List<InstructionIR> pred = OpaquePredicateGen.emitOpaqueBranch(
                        method, seedReg, stateField, true, realCont.getId(), rng
                );
                instrs.addAll(pred);
                // 物理布局：[block, decoy, realCont, 原 nextBlock]，同时保持 block->decoy 直落与 realCont->nextBlock 直落
                insertBlockAfter(method, block, decoy);
                insertBlockAfter(method, decoy, realCont);
            } else {
                // 恒假分支：永远不跳转到 decoy，顺序 fall-through 到 realCont
                List<InstructionIR> pred = OpaquePredicateGen.emitOpaqueBranch(
                        method, seedReg, stateField, false, decoy.getId(), rng
                );
                instrs.addAll(pred);
                insertBlockAfter(method, block, realCont);
            }

            injected++;
        }

        if (injected == 0) {
            return PassResult.unchanged();
        }
        method.invalidateCfg();
        return PassResult.changed(injected, PreservedAnalyses.none(),
                "注入 " + injected + " 处不透明谓词与合法虚假干扰块");
    }

    private void populateTypeSafeDecoy(
            MethodIR method,
            BasicBlock decoy,
            int returnBlockId,
            FieldReference stateField,
            FieldReference sinkField,
            PassContext context,
            DeterministicRandom rng
    ) {
        // 仅使用新分配的局部基本整型临时寄存器，写入全局 SINK 并向 StateHub 随机字段写入匹配假分支的诱饵值
        int r1 = method.allocateVirtualRegister(false);
        int r2 = method.allocateVirtualRegister(false);
        decoy.addInstruction(InstructionIR.withReference(Opcode.SGET, stateField, r1));
        decoy.addInstruction(InstructionIR.constInt(r2, rng.nextInt() | 1));
        decoy.addInstruction(InstructionIR.simple(Opcode.XOR_INT, r1, r1, r2));
        decoy.addInstruction(InstructionIR.simple(Opcode.MUL_INT, r1, r1, r2));
        decoy.addInstruction(InstructionIR.simple(Opcode.ADD_INT, r1, r1, r2));
        decoy.addInstruction(InstructionIR.withReference(Opcode.SPUT, sinkField, r1));
        SyntheticInjector.StateFieldSpec decoySpec = context.getSyntheticInjector().pickRandomStateField(rng);
        decoy.addInstruction(InstructionIR.constInt(r2, decoySpec.pickFakeValue(rng)));
        decoy.addInstruction(InstructionIR.withReference(Opcode.SPUT, decoySpec.field(), r2));
        decoy.addInstruction(InstructionIR.gotoBlock(returnBlockId));
    }

    private void insertBlockAfter(MethodIR method, BasicBlock anchor, BasicBlock toMove) {
        List<BasicBlock> blocks = method.getBasicBlocks();
        blocks.remove(toMove);
        int idx = blocks.indexOf(anchor);
        if (idx >= 0 && idx + 1 <= blocks.size()) {
            blocks.add(idx + 1, toMove);
        } else {
            blocks.add(toMove);
        }
    }

    private int findStrictIntParamRegister(MethodIR method, TypeEnvironment env) {
        if (env == null) {
            return -1;
        }
        Set<Integer> writtenRegs = new HashSet<>();
        for (BasicBlock b : method.getBasicBlocks()) {
            for (InstructionIR ins : b.getInstructions()) {
                if (ins.getOpcodeInfo().setsRegisterA() && !ins.getRegisters().isEmpty()) {
                    writtenRegs.add(ins.getRegisters().get(0));
                }
                if (ins.hasFusedMoveResult()) {
                    writtenRegs.add(ins.getFusedMoveResult().getResultRegister());
                }
            }
        }
        for (int r : method.getParameterRegisters()) {
            if (!writtenRegs.contains(r) && r >= 0 && r < env.size()) {
                TypeState st = env.get(r);
                if (st != null && st.isStrictlyPrimitiveInt()) {
                    return r;
                }
            }
        }
        return -1;
    }

    private Set<Integer> collectTryBlockIds(MethodIR method) {
        Set<Integer> ids = new HashSet<>();
        for (TryRegion tr : method.getTryRegions()) {
            ids.addAll(tr.getProtectedBlockIds());
        }
        return ids;
    }
}
