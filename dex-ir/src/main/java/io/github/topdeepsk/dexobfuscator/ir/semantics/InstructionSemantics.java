package io.github.topdeepsk.dexobfuscator.ir.semantics;

import com.android.tools.smali.dexlib2.Opcode;
import com.android.tools.smali.dexlib2.iface.instruction.FiveRegisterInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.Instruction;
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.RegisterRangeInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.ThreeRegisterInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.TwoRegisterInstruction;
import com.android.tools.smali.dexlib2.iface.reference.MethodReference;
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction;
import io.github.topdeepsk.dexobfuscator.core.util.DexTypeUtils;
import io.github.topdeepsk.dexobfuscator.ir.semantics.RegisterAccess.AccessKind;
import io.github.topdeepsk.dexobfuscator.ir.semantics.RegisterAccess.ValueCategory;

import java.util.ArrayList;
import java.util.List;

/**
 * 统一 Dalvik 指令寄存器读写语义解析器，供活性分析、Def-Use、SSA、验证器与混淆 Pass 共同使用。
 */
public final class InstructionSemantics {

    private InstructionSemantics() {
    }

    /**
     * 提取任意 dexlib2 指令的完整寄存器读写访问列表。
     *
     * @param instruction dexlib2 指令
     * @return 寄存器访问列表
     */
    public static List<RegisterAccess> analyzeDexlibInstruction(Instruction instruction) {
        if (instruction == null) {
            return List.of();
        }
        Opcode opcode = instruction.getOpcode();
        OpcodeInfo info = InstructionClassifier.classify(opcode);
        List<Integer> regs = new ArrayList<>();
        boolean isRange = false;
        int rangeStart = 0;
        int rangeCount = 0;
        MethodReference methodRef = null;
        if (instruction instanceof ReferenceInstruction refInstr && refInstr.getReference() instanceof MethodReference mr) {
            methodRef = mr;
        }
        if (instruction instanceof RegisterRangeInstruction rangeInstr) {
            isRange = true;
            rangeStart = rangeInstr.getStartRegister();
            rangeCount = rangeInstr.getRegisterCount();
        } else if (instruction instanceof FiveRegisterInstruction five) {
            int count = five.getRegisterCount();
            if (count > 0) regs.add(five.getRegisterC());
            if (count > 1) regs.add(five.getRegisterD());
            if (count > 2) regs.add(five.getRegisterE());
            if (count > 3) regs.add(five.getRegisterF());
            if (count > 4) regs.add(five.getRegisterG());
        } else if (instruction instanceof ThreeRegisterInstruction three) {
            regs.add(three.getRegisterA());
            regs.add(three.getRegisterB());
            regs.add(three.getRegisterC());
        } else if (instruction instanceof TwoRegisterInstruction two) {
            regs.add(two.getRegisterA());
            regs.add(two.getRegisterB());
        } else if (instruction instanceof OneRegisterInstruction one) {
            regs.add(one.getRegisterA());
        }
        return analyzeOperands(info, regs, isRange, rangeStart, rangeCount, methodRef);
    }

    /**
     * 基于 OpcodeInfo 与操作数列表计算精确的寄存器读写集合。
     *
     * @param info       Opcode 语义描述
     * @param registers  显式寄存器列表（非 range 时）
     * @param isRange    是否为 /range 格式
     * @param rangeStart 起始寄存器（仅 /range 时）
     * @param rangeCount 寄存器个数（仅 /range 时）
     * @param methodRef  若为 invoke 指令，提供被调方法引用以精确识别宽参数对（可空）
     * @return 寄存器读写访问列表
     */
    public static List<RegisterAccess> analyzeOperands(
            OpcodeInfo info,
            List<Integer> registers,
            boolean isRange,
            int rangeStart,
            int rangeCount,
            MethodReference methodRef
    ) {
        List<RegisterAccess> result = new ArrayList<>();
        Opcode opcode = info.getOpcode();
        if (opcode == null || info.getCategory() == InstructionCategory.NOP
                || info.getCategory() == InstructionCategory.PAYLOAD
                || info.getCategory() == InstructionCategory.GOTO) {
            return result;
        }

        // 处理 invoke-* 与 filled-new-array* 多寄存器读取
        if (info.getCategory() == InstructionCategory.INVOKE || info.getCategory() == InstructionCategory.FILLED_NEW_ARRAY) {
            List<Integer> argRegs = new ArrayList<>();
            if (isRange) {
                for (int i = 0; i < rangeCount; i++) {
                    argRegs.add(rangeStart + i);
                }
            } else {
                argRegs.addAll(registers);
            }
            if (methodRef != null && info.getCategory() == InstructionCategory.INVOKE) {
                boolean isStatic = opcode == Opcode.INVOKE_STATIC || opcode == Opcode.INVOKE_STATIC_RANGE
                        || opcode == Opcode.INVOKE_CUSTOM || opcode == Opcode.INVOKE_CUSTOM_RANGE;
                int cursor = 0;
                if (!isStatic && cursor < argRegs.size()) {
                    result.add(new RegisterAccess(argRegs.get(cursor++), AccessKind.READ, false, ValueCategory.REFERENCE));
                }
                for (CharSequence paramCs : methodRef.getParameterTypes()) {
                    if (cursor >= argRegs.size()) {
                        break;
                    }
                    String p = paramCs.toString();
                    boolean wide = DexTypeUtils.isWideType(p);
                    ValueCategory cat = wide ? ValueCategory.WIDE
                            : (DexTypeUtils.isReferenceType(p) ? ValueCategory.REFERENCE : ValueCategory.INT_OR_FLOAT);
                    result.add(new RegisterAccess(argRegs.get(cursor), AccessKind.READ, wide, cat));
                    cursor += wide ? 2 : 1;
                }
                while (cursor < argRegs.size()) {
                    result.add(new RegisterAccess(argRegs.get(cursor++), AccessKind.READ, false, ValueCategory.UNKNOWN));
                }
            } else {
                for (int reg : argRegs) {
                    result.add(new RegisterAccess(reg, AccessKind.READ, false, ValueCategory.UNKNOWN));
                }
            }
            return result;
        }

        if (registers == null || registers.isEmpty()) {
            return result;
        }

        // 先加入所有读取（注意 2addr 与 if-*、iput/aput 等指令）
        if (info.readsRegisterA()) {
            result.add(new RegisterAccess(registers.get(0), AccessKind.READ, info.isRegisterAWide(), inferCategory(opcode, 0, info.isRegisterAWide())));
        }
        if (registers.size() >= 2) {
            result.add(new RegisterAccess(registers.get(1), AccessKind.READ, info.isRegisterBWide(), inferCategory(opcode, 1, info.isRegisterBWide())));
        }
        if (registers.size() >= 3) {
            result.add(new RegisterAccess(registers.get(2), AccessKind.READ, info.isRegisterCWide(), inferCategory(opcode, 2, info.isRegisterCWide())));
        }
        // 最后加入写入（确保同指令先读后写语义准确）
        if (info.setsRegisterA()) {
            result.add(new RegisterAccess(registers.get(0), AccessKind.WRITE, info.isRegisterAWide(), inferCategory(opcode, 0, info.isRegisterAWide())));
        }
        return result;
    }

    private static ValueCategory inferCategory(Opcode opcode, int operandIndex, boolean wide) {
        if (wide) {
            return ValueCategory.WIDE;
        }
        String n = opcode.name;
        if (n.contains("-object") || n.startsWith("const-string") || n.startsWith("const-class")
                || opcode == Opcode.NEW_INSTANCE || opcode == Opcode.NEW_ARRAY
                || opcode == Opcode.CHECK_CAST || opcode == Opcode.MOVE_EXCEPTION
                || opcode == Opcode.THROW || opcode == Opcode.MONITOR_ENTER || opcode == Opcode.MONITOR_EXIT) {
            return ValueCategory.REFERENCE;
        }
        if (operandIndex == 1 && (n.startsWith("iget") || n.startsWith("iput") || n.startsWith("aget") || n.startsWith("aput")
                || opcode == Opcode.ARRAY_LENGTH || opcode == Opcode.INSTANCE_OF)) {
            return ValueCategory.REFERENCE;
        }
        if (opcode == Opcode.CONST_4 || opcode == Opcode.CONST_16 || opcode == Opcode.CONST) {
            return ValueCategory.ZERO_OR_NULL;
        }
        return ValueCategory.INT_OR_FLOAT;
    }
}
