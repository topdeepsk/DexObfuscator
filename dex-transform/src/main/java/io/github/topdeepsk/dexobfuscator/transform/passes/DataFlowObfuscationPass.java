package io.github.topdeepsk.dexobfuscator.transform.passes;

import com.android.tools.smali.dexlib2.Opcode;
import com.android.tools.smali.dexlib2.iface.reference.MethodReference;
import com.android.tools.smali.dexlib2.iface.reference.StringReference;
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableStringReference;
import io.github.topdeepsk.dexobfuscator.analysis.dataflow.DefUseAnalysis;
import io.github.topdeepsk.dexobfuscator.analysis.dataflow.ReachingDefinitions;
import io.github.topdeepsk.dexobfuscator.analysis.type.TypeAnalysisResult;
import io.github.topdeepsk.dexobfuscator.core.config.ObfuscationConfig;
import io.github.topdeepsk.dexobfuscator.core.random.DeterministicRandom;
import io.github.topdeepsk.dexobfuscator.ir.model.BasicBlock;
import io.github.topdeepsk.dexobfuscator.ir.model.ClassIR;
import io.github.topdeepsk.dexobfuscator.ir.model.FusedInvoke;
import io.github.topdeepsk.dexobfuscator.ir.model.InstructionIR;
import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;
import io.github.topdeepsk.dexobfuscator.ir.semantics.InstructionCategory;
import io.github.topdeepsk.dexobfuscator.transform.framework.MethodPass;
import io.github.topdeepsk.dexobfuscator.transform.framework.PassConfiguration;
import io.github.topdeepsk.dexobfuscator.transform.framework.PassContext;
import io.github.topdeepsk.dexobfuscator.transform.framework.PassResult;
import io.github.topdeepsk.dexobfuscator.transform.framework.PreservedAnalyses;
import io.github.topdeepsk.dexobfuscator.transform.primitives.AffineCodec;
import io.github.topdeepsk.dexobfuscator.transform.primitives.CryptoPrimitives;
import io.github.topdeepsk.dexobfuscator.transform.synth.SyntheticInjector;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;

/**
 * 数据流混淆 Pass（DataFlowObfuscationPass）：
 * 1. 字符串常量加密：将 const-string 替换为滚动异或密文 + 运行时解密调用；
 * 2. 整型/长整型常量拆分：基于 TypeAnalysis 严格排除 ZERO/NULL 后，将非零 int 与 long 常量拆分为等价算术/异或组合；
 * 3. 局部闭合纯 int 变量仿射编码：基于 DefUseAnalysis 与 TypeAnalysis，对单块内局部闭合纯整型定值-使用对施加仿射编解码。
 */
public final class DataFlowObfuscationPass implements MethodPass {

    public static final String NAME = "data-flow-obfuscation";

    @Override
    public String getName() {
        return NAME;
    }

    @Override
    public String getDescription() {
        return "执行字符串运行时加密、整型/长整型常量拆分及局部纯整型变量仿射编码";
    }

    @Override
    public PassConfiguration getConfiguration(ObfuscationConfig config) {
        return new PassConfiguration(config.getPasses().getDataFlowObfuscation());
    }

    @Override
    public PassResult runOnMethod(ClassIR classIR, MethodIR methodIR, PassContext context) {
        PassConfiguration cfg = getConfiguration(context.getConfig());
        DeterministicRandom rng = context.deriveRandom(NAME, methodIR.getSignature());
        TypeAnalysisResult typeRes = context.getAnalysisManager().getTypeAnalysis(methodIR);
        DefUseAnalysis defUse = context.getAnalysisManager().getDefUse(methodIR);

        int transformed = 0;

        // 1. 先执行局部闭合纯 int 变量仿射编码（在修改指令下标前采集一次即可）
        transformed += applyLocalAffineEncoding(methodIR, typeRes, defUse, cfg, rng);

        // 2. 执行字符串加密与整型/长整型常量拆分
        TypeAnalysisResult freshTypes = transformed > 0
                ? context.getAnalysisManager().getTypeAnalyzer().analyzeOnIR(methodIR)
                : typeRes;
        DefUseAnalysis freshDefUse = transformed > 0
                ? DefUseAnalysis.build(methodIR)
                : defUse;
        java.util.Map<Long, ReachingDefinitions.DefinitionSite> defIndex = new java.util.HashMap<>();
        for (ReachingDefinitions.DefinitionSite d : freshDefUse.getReachingDefinitions().getDefinitions()) {
            if (d.blockId() >= 0) {
                defIndex.put((((long) d.blockId()) << 32) | (d.instructionIndex() & 0xFFFFFFFFL), d);
            }
        }

        for (BasicBlock block : methodIR.getBasicBlocks()) {
            List<InstructionIR> instrs = block.getInstructions();
            List<InstructionIR> rewritten = new ArrayList<>(instrs.size() * 2);

            for (int i = 0; i < instrs.size(); i++) {
                InstructionIR instr = instrs.get(i);
                Opcode op = instr.getOpcode();

                // (a) 字符串加密：高强度模式下优先路由至 StringRouter（内部亦走 StringVault），其余全部直连 StringVault（零 const-string）
                if (!context.isSyntheticSelfObfuscationMode()
                        && (op == Opcode.CONST_STRING || op == Opcode.CONST_STRING_JUMBO)
                        && instr.getReference() instanceof StringReference sr
                        && !sr.getString().isEmpty()
                        && rng.chance(cfg.getProbability())) {
                    int dstReg = instr.getRegisters().get(0);
                    SyntheticInjector.IndirectCallPlan strPlan = cfg.getIntensity() >= 2
                            ? context.getSyntheticInjector().registerIndirectStringConstant(sr.getString(), rng)
                            : null;
                    if (strPlan != null) {
                        int vState = methodIR.allocateVirtualRegister(false);
                        for (SyntheticInjector.StateFieldSpec spec : strPlan.requiredWrites()) {
                            rewritten.add(InstructionIR.constInt(vState, spec.trueValue()));
                            rewritten.add(InstructionIR.withReference(Opcode.SPUT, spec.field(), vState));
                        }
                        InstructionIR call = InstructionIR.withReference(Opcode.INVOKE_STATIC, strPlan.method());
                        call.setFusedMoveResult(new FusedInvoke(Opcode.MOVE_RESULT_OBJECT, dstReg, -1));
                        rewritten.add(call);
                    } else {
                        SyntheticInjector.VaultCallPlan vaultPlan = cfg.getIntensity() >= 2
                                ? context.getSyntheticInjector().registerVaultString(sr.getString(), rng)
                                : null;
                        if (vaultPlan != null) {
                            int vState = methodIR.allocateVirtualRegister(false);
                            for (SyntheticInjector.StateFieldSpec spec : vaultPlan.requiredWrites()) {
                                rewritten.add(InstructionIR.constInt(vState, spec.trueValue()));
                                rewritten.add(InstructionIR.withReference(Opcode.SPUT, spec.field(), vState));
                            }
                            int[] args = vaultPlan.argValues();
                            int[] argRegs = new int[args.length];
                            for (int k = 0; k < args.length; k++) {
                                argRegs[k] = methodIR.allocateVirtualRegister(false);
                                rewritten.add(InstructionIR.constInt(argRegs[k], args[k]));
                            }
                            InstructionIR call = InstructionIR.withReference(
                                    Opcode.INVOKE_STATIC, vaultPlan.method(), argRegs
                            );
                            call.setFusedMoveResult(new FusedInvoke(Opcode.MOVE_RESULT_OBJECT, dstReg, -1));
                            rewritten.add(call);
                        } else {
                            int key = rng.nextInt();
                            String encrypted = CryptoPrimitives.encryptString(sr.getString(), key);
                            int rEnc = methodIR.allocateVirtualRegister(false);
                            int rKey = methodIR.allocateVirtualRegister(false);
                            MethodReference decryptRef = context.getSyntheticInjector().ensureStringDecryptor();

                            rewritten.add(InstructionIR.withReference(
                                    Opcode.CONST_STRING, new ImmutableStringReference(encrypted), rEnc
                            ));
                            rewritten.add(InstructionIR.constInt(rKey, key));
                            InstructionIR call = InstructionIR.withReference(Opcode.INVOKE_STATIC, decryptRef, rEnc, rKey);
                            call.setFusedMoveResult(new FusedInvoke(Opcode.MOVE_RESULT_OBJECT, dstReg, -1));
                            rewritten.add(call);
                        }
                    }
                    transformed++;
                    continue;
                }

                // (b) 32 位非零纯整型常量拆分：高强度模式下优先路由至跨类状态决策树 ConstRouter，其余采用算术/异或拆分
                if ((op == Opcode.CONST_4 || op == Opcode.CONST_16 || op == Opcode.CONST)
                        && instr.getNarrowLiteral() != 0
                        && freshTypes.isStrictlyIntAfter(block.getId(), i, instr.getRegisters().get(0))
                        && isAllUsesStrictlyInt32(methodIR, freshDefUse, defIndex, block.getId(), i, instr.getRegisters().get(0))
                        && rng.chance(cfg.getProbability())) {
                    int dst = instr.getRegisters().get(0);
                    int val = instr.getNarrowLiteral();
                    SyntheticInjector.IndirectCallPlan intPlan = (!context.isSyntheticSelfObfuscationMode() && cfg.getIntensity() >= 2)
                            ? context.getSyntheticInjector().registerIndirectIntConstant(val, rng)
                            : null;
                    if (intPlan != null) {
                        int vState = methodIR.allocateVirtualRegister(false);
                        for (SyntheticInjector.StateFieldSpec spec : intPlan.requiredWrites()) {
                            rewritten.add(InstructionIR.constInt(vState, spec.trueValue()));
                            rewritten.add(InstructionIR.withReference(Opcode.SPUT, spec.field(), vState));
                        }
                        InstructionIR call = InstructionIR.withReference(Opcode.INVOKE_STATIC, intPlan.method());
                        call.setFusedMoveResult(new FusedInvoke(Opcode.MOVE_RESULT, dst, -1));
                        rewritten.add(call);
                    } else {
                        int mask = rng.nextInt();
                        if (mask == 0) {
                            mask = 0x5A3C96E1;
                        }
                        int t1 = methodIR.allocateVirtualRegister(false);
                        int t2 = methodIR.allocateVirtualRegister(false);
                        if (rng.nextBoolean()) {
                            // val = (val ^ mask) ^ mask
                            rewritten.add(InstructionIR.constInt(t1, val ^ mask));
                            rewritten.add(InstructionIR.constInt(t2, mask));
                            rewritten.add(InstructionIR.simple(Opcode.XOR_INT, dst, t1, t2));
                        } else {
                            // val = (val - mask) + mask
                            rewritten.add(InstructionIR.constInt(t1, val - mask));
                            rewritten.add(InstructionIR.constInt(t2, mask));
                            rewritten.add(InstructionIR.simple(Opcode.ADD_INT, dst, t1, t2));
                        }
                    }
                    transformed++;
                    continue;
                }

                // (c) 64 位长整型常量拆分（严格避开 double 常量，仅当所有使用点均明确消费 64 位 long 时拆分）
                if ((op == Opcode.CONST_WIDE_16 || op == Opcode.CONST_WIDE_32 || op == Opcode.CONST_WIDE)
                        && instr.getWideLiteral() != 0L
                        && isAllUsesStrictlyLong64(methodIR, freshDefUse, defIndex, block.getId(), i, instr.getRegisters().get(0))
                        && rng.chance(cfg.getProbability())) {
                    int dst = instr.getRegisters().get(0);
                    long val = instr.getWideLiteral();
                    long mask = rng.nextLong();
                    if (mask == 0L) {
                        mask = 0x13579BDF2468ACE1L;
                    }
                    int t1 = methodIR.allocateVirtualRegister(true);
                    int t2 = methodIR.allocateVirtualRegister(true);
                    rewritten.add(InstructionIR.constWide(t1, val ^ mask));
                    rewritten.add(InstructionIR.constWide(t2, mask));
                    rewritten.add(InstructionIR.simple(Opcode.XOR_LONG, dst, t1, t2));
                    transformed++;
                    continue;
                }

                rewritten.add(instr);
            }

            if (rewritten.size() != instrs.size()) {
                instrs.clear();
                instrs.addAll(rewritten);
            }
        }

        if (transformed == 0) {
            return PassResult.unchanged("未命中可变换的数据流目标");
        }
        return PassResult.changed(transformed, PreservedAnalyses.preserveControlFlow(), "完成 " + transformed + " 处数据流混淆");
    }

    /**
     * 对单基本块内闭合的纯整型局部变量（恰好 1 个定值与 1 个同块消费点）施加仿射编解码。
     */
    private int applyLocalAffineEncoding(
            MethodIR methodIR,
            TypeAnalysisResult typeRes,
            DefUseAnalysis defUse,
            PassConfiguration cfg,
            DeterministicRandom rng
    ) {
        int count = 0;
        for (ReachingDefinitions.DefinitionSite def : defUse.getReachingDefinitions().getDefinitions()) {
            if (def.blockId() < 0 || methodIR.isParameterRegister(def.register()) || methodIR.getWideRegisters().contains(def.register())) {
                continue;
            }
            Set<DefUseAnalysis.UseSite> uses = defUse.getUses(def);
            if (uses.size() != 1) {
                continue;
            }
            DefUseAnalysis.UseSite use = uses.iterator().next();
            if (use.blockId() != def.blockId() || use.instructionIndex() <= def.instructionIndex()) {
                continue;
            }
            // 确保该 UseSite 仅由当前 def 唯一到达
            if (defUse.getDefinitionsForUse(use).size() != 1) {
                continue;
            }
            if (!typeRes.isStrictlyIntAfter(def.blockId(), def.instructionIndex(), def.register())
                    || !typeRes.isStrictlyIntBefore(use.blockId(), use.instructionIndex(), use.register())) {
                continue;
            }
            BasicBlock block = methodIR.getBlockById(def.blockId());
            if (block == null || def.instructionIndex() >= block.getInstructions().size()
                    || use.instructionIndex() >= block.getInstructions().size()) {
                continue;
            }
            InstructionIR defInstr = block.getInstructions().get(def.instructionIndex());
            InstructionIR useInstr = block.getInstructions().get(use.instructionIndex());
            if (defInstr.hasFusedMoveResult() || useInstr.isRange()
                    || defInstr.getOpcodeInfo().getCategory() == InstructionCategory.INVOKE
                    || useInstr.getOpcode() == Opcode.MOVE_EXCEPTION
                    || !isStrictlyInt32Use(useInstr, def.register(), methodIR)) {
                continue;
            }
            if (!rng.chance(cfg.getProbability() * 0.5)) {
                continue;
            }

            // 在定值指令后插入仿射编码，在使用指令前插入仿射解码，全程语义严格等价
            int reg = def.register();
            int a = rng.nextOddMultiplier32();
            int b = rng.nextInt();
            List<InstructionIR> decodeSeq = AffineCodec.emitDecodeInt32(methodIR, reg, reg, a, b);
            List<InstructionIR> encodeSeq = AffineCodec.emitEncodeInt32(methodIR, reg, reg, a, b);

            block.getInstructions().addAll(use.instructionIndex(), decodeSeq);
            block.getInstructions().addAll(def.instructionIndex() + 1, encodeSeq);
            count++;
            break; // 每方法一次保守施加，防止后续下标漂移
        }
        return count;
    }

    private boolean isAllUsesStrictlyInt32(
            MethodIR methodIR,
            DefUseAnalysis defUse,
            java.util.Map<Long, ReachingDefinitions.DefinitionSite> defIndex,
            int blockId,
            int instrIdx,
            int reg) {
        ReachingDefinitions.DefinitionSite def = defIndex.get((((long) blockId) << 32) | (instrIdx & 0xFFFFFFFFL));
        if (def == null || def.register() != reg) {
            return false;
        }
        Set<DefUseAnalysis.UseSite> uses = defUse.getUses(def);
        if (uses.isEmpty()) {
            return false;
        }
        for (DefUseAnalysis.UseSite use : uses) {
            BasicBlock b = methodIR.getBlockById(use.blockId());
            if (b == null || use.instructionIndex() >= b.getInstructions().size()) {
                return false;
            }
            InstructionIR useInstr = b.getInstructions().get(use.instructionIndex());
            if (!isStrictlyInt32Use(useInstr, reg, methodIR)) {
                return false;
            }
        }
        return true;
    }

    private boolean isAllUsesStrictlyLong64(
            MethodIR methodIR,
            DefUseAnalysis defUse,
            java.util.Map<Long, ReachingDefinitions.DefinitionSite> defIndex,
            int blockId,
            int instrIdx,
            int reg) {
        ReachingDefinitions.DefinitionSite def = defIndex.get((((long) blockId) << 32) | (instrIdx & 0xFFFFFFFFL));
        if (def == null || def.register() != reg) {
            return false;
        }
        Set<DefUseAnalysis.UseSite> uses = defUse.getUses(def);
        if (uses.isEmpty()) {
            return false;
        }
        for (DefUseAnalysis.UseSite use : uses) {
            BasicBlock b = methodIR.getBlockById(use.blockId());
            if (b == null || use.instructionIndex() >= b.getInstructions().size()) {
                return false;
            }
            InstructionIR useInstr = b.getInstructions().get(use.instructionIndex());
            if (!isStrictlyLong64Use(useInstr, reg, methodIR)) {
                return false;
            }
        }
        return true;
    }

    private boolean isStrictlyInt32Use(InstructionIR instr, int reg, MethodIR methodIR) {
        Opcode op = instr.getOpcode();
        String n = op.name;
        if (n.contains("-int") || n.startsWith("int-to-") || op == Opcode.PACKED_SWITCH || op == Opcode.SPARSE_SWITCH) {
            return true;
        }
        if (op == Opcode.IF_LT || op == Opcode.IF_GE || op == Opcode.IF_GT || op == Opcode.IF_LE
                || op == Opcode.IF_LTZ || op == Opcode.IF_GEZ || op == Opcode.IF_GTZ || op == Opcode.IF_LEZ) {
            return true;
        }
        if (op == Opcode.NEW_ARRAY && instr.getRegisters().size() >= 2 && instr.getRegisters().get(1) == reg) {
            return true;
        }
        if ((n.startsWith("aget") || n.startsWith("aput"))
                && instr.getRegisters().size() >= 3 && instr.getRegisters().get(2) == reg) {
            return true;
        }
        if (op == Opcode.RETURN) {
            String ret = methodIR.getReturnType();
            return "I".equals(ret) || "Z".equals(ret) || "B".equals(ret) || "S".equals(ret) || "C".equals(ret);
        }
        if (instr.getOpcodeInfo().getCategory() == InstructionCategory.INVOKE
                && instr.getReference() instanceof MethodReference mr && !instr.isRange()) {
            List<Integer> regs = instr.getRegisters();
            int slot = (op == Opcode.INVOKE_STATIC || op == Opcode.INVOKE_CUSTOM) ? 0 : 1;
            if (slot == 1 && !regs.isEmpty() && regs.get(0) == reg) {
                return false; // 不可作 receiver
            }
            boolean matched = false;
            for (CharSequence p : mr.getParameterTypes()) {
                String desc = p.toString();
                boolean wide = "J".equals(desc) || "D".equals(desc);
                if (slot < regs.size() && regs.get(slot) == reg) {
                    if (!("I".equals(desc) || "Z".equals(desc) || "B".equals(desc)
                            || "S".equals(desc) || "C".equals(desc))) {
                        return false;
                    }
                    matched = true;
                }
                slot += wide ? 2 : 1;
            }
            return matched;
        }
        return false;
    }

    private boolean isStrictlyLong64Use(InstructionIR instr, int reg, MethodIR methodIR) {
        Opcode op = instr.getOpcode();
        String n = op.name;
        if (n.contains("-long") || n.startsWith("long-to-") || op == Opcode.CMP_LONG) {
            return true;
        }
        if (op == Opcode.RETURN_WIDE) {
            return "J".equals(methodIR.getReturnType());
        }
        if (instr.getOpcodeInfo().getCategory() == InstructionCategory.INVOKE
                && instr.getReference() instanceof MethodReference mr && !instr.isRange()) {
            List<Integer> regs = instr.getRegisters();
            int slot = (op == Opcode.INVOKE_STATIC || op == Opcode.INVOKE_CUSTOM) ? 0 : 1;
            boolean matched = false;
            for (CharSequence p : mr.getParameterTypes()) {
                String desc = p.toString();
                boolean wide = "J".equals(desc) || "D".equals(desc);
                if (slot < regs.size() && regs.get(slot) == reg) {
                    if (!"J".equals(desc)) {
                        return false;
                    }
                    matched = true;
                }
                slot += wide ? 2 : 1;
            }
            return matched;
        }
        return false;
    }
}
