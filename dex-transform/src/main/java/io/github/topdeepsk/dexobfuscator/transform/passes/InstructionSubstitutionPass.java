package io.github.topdeepsk.dexobfuscator.transform.passes;

import com.android.tools.smali.dexlib2.Opcode;
import io.github.topdeepsk.dexobfuscator.analysis.type.TypeAnalysisResult;
import io.github.topdeepsk.dexobfuscator.analysis.type.TypeEnvironment;
import io.github.topdeepsk.dexobfuscator.analysis.type.TypeState;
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

import java.util.ArrayList;
import java.util.List;

/**
 * 阶段 9 Pass 5：指令等价替换混淆（InstructionSubstitutionPass）。
 * 对经过严格类型验证的纯整型/长整型算术与位运算指令进行语义等价窥孔替换，
 * 严禁将可能作为 NULL 引用使用的 const 0 改写为整型运算。
 */
public final class InstructionSubstitutionPass implements MethodPass {

    public static final String PASS_NAME = "instruction-substitution";

    @Override
    public String getName() {
        return PASS_NAME;
    }

    @Override
    public String getDescription() {
        return "指令等价替换：对严格确认的基本整型/长整型算术与位运算执行类型安全窥孔替换";
    }

    @Override
    public PassConfiguration getConfiguration(ObfuscationConfig config) {
        return new PassConfiguration(config.getPasses().getInstructionSubstitution());
    }

    @Override
    public PassResult runOnMethod(ClassIR classIR, MethodIR method, PassContext context) {
        ObfuscationConfig.PassOption opt = context.getConfig().getPasses().getInstructionSubstitution();
        DeterministicRandom rng = context.deriveRandom(PASS_NAME, method.getSignature());
        TypeAnalysisResult typeRes = context.getAnalysisManager().getTypeAnalysis(method);

        int substituted = 0;
        for (BasicBlock block : method.getBasicBlocks()) {
            List<InstructionIR> oldList = new ArrayList<>(block.getInstructions());
            List<InstructionIR> newList = new ArrayList<>(oldList.size() + 8);
            boolean blockModified = false;

            for (int idx = 0; idx < oldList.size(); idx++) {
                InstructionIR instr = oldList.get(idx);
                TypeEnvironment pre = typeRes.getPreInstructionTypes(block.getId(), idx);
                if (pre == null || !rng.chance(opt.getProbability())) {
                    newList.add(instr);
                    continue;
                }

                List<InstructionIR> replacement = trySubstitute(method, instr, pre, rng);
                if (replacement != null && !replacement.isEmpty()) {
                    newList.addAll(replacement);
                    substituted++;
                    blockModified = true;
                } else {
                    newList.add(instr);
                }
            }

            if (blockModified) {
                block.getInstructions().clear();
                block.getInstructions().addAll(newList);
            }
        }

        if (substituted == 0) {
            return PassResult.unchanged();
        }
        return PassResult.changed(substituted, PreservedAnalyses.preserveControlFlow(),
                "完成指令等价替换，共替换 " + substituted + " 条指令");
    }

    private List<InstructionIR> trySubstitute(
            MethodIR method,
            InstructionIR instr,
            TypeEnvironment pre,
            DeterministicRandom rng
    ) {
        Opcode op = instr.getOpcode();
        List<Integer> regList = instr.getRegisters();
        int[] regs = new int[regList.size()];
        for (int i = 0; i < regList.size(); i++) {
            regs[i] = regList.get(i);
        }

        // 严禁触碰 const 0（可能表示 ZERO/NULL）
        if (op == Opcode.CONST_4 || op == Opcode.CONST_16 || op == Opcode.CONST || op == Opcode.CONST_HIGH16) {
            return null;
        }

        switch (op) {
            case ADD_INT, ADD_INT_2ADDR -> {
                int dst = regs[0];
                int lhs = op == Opcode.ADD_INT ? regs[1] : regs[0];
                int rhs = op == Opcode.ADD_INT ? regs[2] : regs[1];
                if (!isStrictInt(pre, lhs) || !isStrictInt(pre, rhs)) {
                    return null;
                }
                int variant = rng.nextInt(3);
                if (variant == 0) {
                    // a + b == a - (-b)
                    int tmp = method.allocateVirtualRegister(false);
                    return List.of(
                            InstructionIR.simple(Opcode.NEG_INT, tmp, rhs),
                            InstructionIR.simple(Opcode.SUB_INT, dst, lhs, tmp)
                    );
                } else if (variant == 1) {
                    // a + b == -((-a) - b)
                    int t1 = method.allocateVirtualRegister(false);
                    int t2 = method.allocateVirtualRegister(false);
                    return List.of(
                            InstructionIR.simple(Opcode.NEG_INT, t1, lhs),
                            InstructionIR.simple(Opcode.SUB_INT, t2, t1, rhs),
                            InstructionIR.simple(Opcode.NEG_INT, dst, t2)
                    );
                } else {
                    // a + b == (a + k) + (b - k)
                    int k = rng.nextInt();
                    int rK = method.allocateVirtualRegister(false);
                    int t1 = method.allocateVirtualRegister(false);
                    int t2 = method.allocateVirtualRegister(false);
                    return List.of(
                            InstructionIR.constInt(rK, k),
                            InstructionIR.simple(Opcode.ADD_INT, t1, lhs, rK),
                            InstructionIR.simple(Opcode.SUB_INT, t2, rhs, rK),
                            InstructionIR.simple(Opcode.ADD_INT, dst, t1, t2)
                    );
                }
            }
            case SUB_INT, SUB_INT_2ADDR -> {
                int dst = regs[0];
                int lhs = op == Opcode.SUB_INT ? regs[1] : regs[0];
                int rhs = op == Opcode.SUB_INT ? regs[2] : regs[1];
                if (!isStrictInt(pre, lhs) || !isStrictInt(pre, rhs)) {
                    return null;
                }
                if (rng.nextBoolean()) {
                    // a - b == a + (-b)
                    int tmp = method.allocateVirtualRegister(false);
                    return List.of(
                            InstructionIR.simple(Opcode.NEG_INT, tmp, rhs),
                            InstructionIR.simple(Opcode.ADD_INT, dst, lhs, tmp)
                    );
                } else {
                    // a - b == ~(~a + b)（因为 ~a = -a - 1，~a + b = b - a - 1，取反得 a - b）
                    int t1 = method.allocateVirtualRegister(false);
                    int t2 = method.allocateVirtualRegister(false);
                    return List.of(
                            InstructionIR.simple(Opcode.NOT_INT, t1, lhs),
                            InstructionIR.simple(Opcode.ADD_INT, t2, t1, rhs),
                            InstructionIR.simple(Opcode.NOT_INT, dst, t2)
                    );
                }
            }
            case XOR_INT, XOR_INT_2ADDR -> {
                int dst = regs[0];
                int lhs = op == Opcode.XOR_INT ? regs[1] : regs[0];
                int rhs = op == Opcode.XOR_INT ? regs[2] : regs[1];
                if (!isStrictInt(pre, lhs) || !isStrictInt(pre, rhs)) {
                    return null;
                }
                // a ^ b == (~a & b) | (a & ~b)
                int na = method.allocateVirtualRegister(false);
                int nb = method.allocateVirtualRegister(false);
                int t1 = method.allocateVirtualRegister(false);
                int t2 = method.allocateVirtualRegister(false);
                return List.of(
                        InstructionIR.simple(Opcode.NOT_INT, na, lhs),
                        InstructionIR.simple(Opcode.AND_INT, t1, na, rhs),
                        InstructionIR.simple(Opcode.NOT_INT, nb, rhs),
                        InstructionIR.simple(Opcode.AND_INT, t2, lhs, nb),
                        InstructionIR.simple(Opcode.OR_INT, dst, t1, t2)
                );
            }
            case AND_INT, AND_INT_2ADDR -> {
                int dst = regs[0];
                int lhs = op == Opcode.AND_INT ? regs[1] : regs[0];
                int rhs = op == Opcode.AND_INT ? regs[2] : regs[1];
                if (!isStrictInt(pre, lhs) || !isStrictInt(pre, rhs)) {
                    return null;
                }
                // De Morgan: a & b == ~(~a | ~b)
                int na = method.allocateVirtualRegister(false);
                int nb = method.allocateVirtualRegister(false);
                int or = method.allocateVirtualRegister(false);
                return List.of(
                        InstructionIR.simple(Opcode.NOT_INT, na, lhs),
                        InstructionIR.simple(Opcode.NOT_INT, nb, rhs),
                        InstructionIR.simple(Opcode.OR_INT, or, na, nb),
                        InstructionIR.simple(Opcode.NOT_INT, dst, or)
                );
            }
            case OR_INT, OR_INT_2ADDR -> {
                int dst = regs[0];
                int lhs = op == Opcode.OR_INT ? regs[1] : regs[0];
                int rhs = op == Opcode.OR_INT ? regs[2] : regs[1];
                if (!isStrictInt(pre, lhs) || !isStrictInt(pre, rhs)) {
                    return null;
                }
                // De Morgan: a | b == ~(~a & ~b)
                int na = method.allocateVirtualRegister(false);
                int nb = method.allocateVirtualRegister(false);
                int and = method.allocateVirtualRegister(false);
                return List.of(
                        InstructionIR.simple(Opcode.NOT_INT, na, lhs),
                        InstructionIR.simple(Opcode.NOT_INT, nb, rhs),
                        InstructionIR.simple(Opcode.AND_INT, and, na, nb),
                        InstructionIR.simple(Opcode.NOT_INT, dst, and)
                );
            }
            case NEG_INT -> {
                int dst = regs[0];
                int src = regs[1];
                if (!isStrictInt(pre, src)) {
                    return null;
                }
                // -a == (~a) + 1
                int notA = method.allocateVirtualRegister(false);
                int one = method.allocateVirtualRegister(false);
                return List.of(
                        InstructionIR.simple(Opcode.NOT_INT, notA, src),
                        InstructionIR.constInt(one, 1),
                        InstructionIR.simple(Opcode.ADD_INT, dst, notA, one)
                );
            }
            case ADD_INT_LIT8, ADD_INT_LIT16 -> {
                int dst = regs[0];
                int src = regs[1];
                int lit = instr.getNarrowLiteral();
                if (!isStrictInt(pre, src) || lit == 0) {
                    return null;
                }
                // a + lit == a - (-lit)
                int rNeg = method.allocateVirtualRegister(false);
                return List.of(
                        InstructionIR.constInt(rNeg, -lit),
                        InstructionIR.simple(Opcode.SUB_INT, dst, src, rNeg)
                );
            }
            case ADD_LONG, ADD_LONG_2ADDR -> {
                int dst = regs[0];
                int lhs = op == Opcode.ADD_LONG ? regs[1] : regs[0];
                int rhs = op == Opcode.ADD_LONG ? regs[2] : regs[1];
                if (!isStrictLong(pre, lhs) || !isStrictLong(pre, rhs)) {
                    return null;
                }
                int tmp = method.allocateVirtualRegister(true);
                return List.of(
                        InstructionIR.simple(Opcode.NEG_LONG, tmp, rhs),
                        InstructionIR.simple(Opcode.SUB_LONG, dst, lhs, tmp)
                );
            }
            case SUB_LONG, SUB_LONG_2ADDR -> {
                int dst = regs[0];
                int lhs = op == Opcode.SUB_LONG ? regs[1] : regs[0];
                int rhs = op == Opcode.SUB_LONG ? regs[2] : regs[1];
                if (!isStrictLong(pre, lhs) || !isStrictLong(pre, rhs)) {
                    return null;
                }
                int tmp = method.allocateVirtualRegister(true);
                return List.of(
                        InstructionIR.simple(Opcode.NEG_LONG, tmp, rhs),
                        InstructionIR.simple(Opcode.ADD_LONG, dst, lhs, tmp)
                );
            }
            default -> {
                return null;
            }
        }
    }

    private boolean isStrictInt(TypeEnvironment env, int reg) {
        TypeState st = env.get(reg);
        return st != null && st.isStrictlyPrimitiveInt();
    }

    private boolean isStrictLong(TypeEnvironment env, int reg) {
        TypeState st = env.get(reg);
        return st != null && st.isStrictlyPrimitiveLong();
    }
}
