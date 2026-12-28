package io.github.topdeepsk.dexobfuscator.transform.primitives;

import com.android.tools.smali.dexlib2.Opcode;
import com.android.tools.smali.dexlib2.iface.reference.FieldReference;
import io.github.topdeepsk.dexobfuscator.core.random.DeterministicRandom;
import io.github.topdeepsk.dexobfuscator.ir.model.InstructionIR;
import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;

import java.util.ArrayList;
import java.util.List;

/**
 * 不透明谓词生成器：
 * 1. 模 2^32 / 模 2^64 溢出安全数学恒真与恒假谓词（不因整数溢出失效）；
 * 2. 基于合成静态常量字段（clinit 运行时初始化）的动态谓词，防止静态分析器常量折叠。
 */
public final class OpaquePredicateGen {

    private OpaquePredicateGen() {
    }

    /**
     * 纯 Java 验证 32 位数学恒真谓词变体（对任意 32 位 int 严格返回 true）。
     */
    public static boolean evalAlwaysTrueInt32(int variant, int x) {
        return switch (Math.floorMod(variant, 5)) {
            case 0 -> ((x * (x + 1)) & 1) == 0;
            case 1 -> ((x | ~x) + 1) == 0;
            case 2 -> (((x & 1) ^ ((x * x) & 1)) == 0);
            case 3 -> {
                int k = 0x5A3C96F1;
                yield (((x ^ k) + ((x & k) + (x & k))) - (x + k)) == 0;
            }
            default -> (x ^ x) == 0;
        };
    }

    /**
     * 纯 Java 验证 64 位数学恒真谓词（对任意 64 位 long 严格返回 true）。
     */
    public static boolean evalAlwaysTrueLong64(long x) {
        return ((x * (x + 1L)) & 1L) == 0L;
    }

    /**
     * 生成判定结果为恒真（alwaysTrue=true）或恒假（alwaysTrue=false）的条件跳转指令序列。
     * 当 alwaysTrue=true 时，条件永远成立并跳转到 targetBlockId；
     * 当 alwaysTrue=false 时，条件永远不成立（绝不会跳转到 targetBlockId，顺序 fall-through）。
     *
     * @param method           目标方法 IR
     * @param seedReg          可选的纯整型种子寄存器（若 < 0 则使用动态静态字段或局部随机种子）
     * @param opaqueStateField 可选的合成静态偶数状态字段（可为 null）
     * @param alwaysTrue       true 生成恒真跳转，false 生成恒假跳转
     * @param targetBlockId    跳转目标基本块 ID
     * @param rng              确定性随机源
     * @return 指令序列（最后一条为条件分支指令）
     */
    public static List<InstructionIR> emitOpaqueBranch(
            MethodIR method,
            int seedReg,
            FieldReference opaqueStateField,
            boolean alwaysTrue,
            int targetBlockId,
            DeterministicRandom rng
    ) {
        List<InstructionIR> out = new ArrayList<>();
        int rVal = method.allocateVirtualRegister(false);
        int rTmp = method.allocateVirtualRegister(false);
        int rOne = method.allocateVirtualRegister(false);

        // 优先使用合成静态字段或外部提供的纯 int 寄存器作为不透明输入源
        int inputReg;
        if (opaqueStateField != null && (seedReg < 0 || rng.chance(0.5))) {
            inputReg = method.allocateVirtualRegister(false);
            out.add(InstructionIR.withReference(Opcode.SGET, opaqueStateField, inputReg));
        } else if (seedReg >= 0) {
            inputReg = seedReg;
        } else {
            inputReg = method.allocateVirtualRegister(false);
            out.add(InstructionIR.constInt(inputReg, rng.nextInt()));
        }

        int variant = rng.nextInt(5);
        if (variant == 0) {
            // 恒等式：((x * (x + 1)) & 1) == 0（模 2^32 严格溢出安全）
            out.add(InstructionIR.constInt(rOne, 1));
            out.add(InstructionIR.simple(Opcode.ADD_INT, rTmp, inputReg, rOne));
            out.add(InstructionIR.simple(Opcode.MUL_INT, rVal, inputReg, rTmp));
            out.add(InstructionIR.simple(Opcode.AND_INT, rVal, rVal, rOne));
        } else if (variant == 1) {
            // 恒等式：((x | ~x) + 1) == 0（模 2^32 严格溢出安全）
            out.add(InstructionIR.simple(Opcode.NOT_INT, rTmp, inputReg));
            out.add(InstructionIR.simple(Opcode.OR_INT, rVal, inputReg, rTmp));
            out.add(InstructionIR.constInt(rOne, 1));
            out.add(InstructionIR.simple(Opcode.ADD_INT, rVal, rVal, rOne));
        } else if (variant == 2) {
            // 恒等式：((x & 1) ^ ((x * x) & 1)) == 0（奇偶性守恒）
            out.add(InstructionIR.constInt(rOne, 1));
            out.add(InstructionIR.simple(Opcode.AND_INT, rTmp, inputReg, rOne));
            out.add(InstructionIR.simple(Opcode.MUL_INT, rVal, inputReg, inputReg));
            out.add(InstructionIR.simple(Opcode.AND_INT, rVal, rVal, rOne));
            out.add(InstructionIR.simple(Opcode.XOR_INT, rVal, rVal, rTmp));
        } else if (variant == 3) {
            // MBA 恒等式：((x ^ k) + 2*(x & k)) - (x + k) == 0（模 2^32 严格成立，阻断常规反编译简化）
            int k = rng.nextInt() | 1;
            int rK = method.allocateVirtualRegister(false);
            out.add(InstructionIR.constInt(rK, k));
            out.add(InstructionIR.simple(Opcode.XOR_INT, rTmp, inputReg, rK));
            out.add(InstructionIR.simple(Opcode.AND_INT, rOne, inputReg, rK));
            out.add(InstructionIR.simple(Opcode.ADD_INT, rOne, rOne, rOne));
            out.add(InstructionIR.simple(Opcode.ADD_INT, rVal, rTmp, rOne));
            out.add(InstructionIR.simple(Opcode.ADD_INT, rTmp, inputReg, rK));
            out.add(InstructionIR.simple(Opcode.SUB_INT, rVal, rVal, rTmp));
        } else {
            // 动态耦合恒等式：((x * (x + 1)) | S0) & 1 == 0（S0 在 clinit 中运行时初始化为偶数，无法静态折叠）
            out.add(InstructionIR.constInt(rOne, 1));
            out.add(InstructionIR.simple(Opcode.ADD_INT, rTmp, inputReg, rOne));
            out.add(InstructionIR.simple(Opcode.MUL_INT, rVal, inputReg, rTmp));
            if (opaqueStateField != null) {
                out.add(InstructionIR.withReference(Opcode.SGET, opaqueStateField, rTmp));
                out.add(InstructionIR.simple(Opcode.OR_INT, rVal, rVal, rTmp));
            }
            out.add(InstructionIR.simple(Opcode.AND_INT, rVal, rVal, rOne));
        }

        // 上述 rVal 恒为 0：IF_EQZ 恒跳转，IF_NEZ 恒不跳转
        Opcode branchOp = alwaysTrue ? Opcode.IF_EQZ : Opcode.IF_NEZ;
        out.add(InstructionIR.branchIf(branchOp, targetBlockId, rVal));
        return out;
    }
}
