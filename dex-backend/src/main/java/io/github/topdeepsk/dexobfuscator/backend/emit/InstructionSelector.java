package io.github.topdeepsk.dexobfuscator.backend.emit;

import com.android.tools.smali.dexlib2.Format;
import com.android.tools.smali.dexlib2.Opcode;
import com.android.tools.smali.dexlib2.builder.BuilderInstruction;
import com.android.tools.smali.dexlib2.builder.Label;
import com.android.tools.smali.dexlib2.builder.MethodImplementationBuilder;
import com.android.tools.smali.dexlib2.builder.instruction.*;
import io.github.topdeepsk.dexobfuscator.core.exception.DexObfuscatorException;
import io.github.topdeepsk.dexobfuscator.ir.model.FusedInvoke;
import io.github.topdeepsk.dexobfuscator.ir.model.InstructionIR;

import java.util.ArrayList;
import java.util.List;
import java.util.function.IntFunction;

/**
 * 指令选择器：将合法化后的 InstructionIR（含 FusedInvoke）精确转换为 dexlib2 BuilderInstruction 序列。
 */
public final class InstructionSelector {

    private InstructionSelector() {
    }

    /**
     * 将单条 InstructionIR 发射为 1~2 条 dexlib2 BuilderInstruction（若含 FusedInvoke 则紧接发射 move-result*）。
     */
    public static List<BuilderInstruction> select(
            InstructionIR instr,
            MethodImplementationBuilder builder,
            PayloadLayout payloadLayout,
            IntFunction<Label> blockLabelResolver
    ) {
        List<BuilderInstruction> out = new ArrayList<>(2);
        Opcode op = instr.getOpcode();
        Format fmt = op.format;
        List<Integer> regs = instr.getRegisters();

        BuilderInstruction main = switch (fmt) {
            case Format10x -> new BuilderInstruction10x(op);
            case Format10t -> new BuilderInstruction10t(op, blockLabelResolver.apply(instr.getBranchTargetBlockId()));
            case Format11n -> new BuilderInstruction11n(op, reg(regs, 0), instr.getNarrowLiteral());
            case Format11x -> new BuilderInstruction11x(op, reg(regs, 0));
            case Format12x -> new BuilderInstruction12x(op, reg(regs, 0), reg(regs, 1));
            case Format20t -> new BuilderInstruction20t(op, blockLabelResolver.apply(instr.getBranchTargetBlockId()));
            case Format21c -> new BuilderInstruction21c(op, reg(regs, 0), instr.getReference());
            case Format21ih -> new BuilderInstruction21ih(op, reg(regs, 0), instr.getNarrowLiteral());
            case Format21lh -> new BuilderInstruction21lh(op, reg(regs, 0), instr.getWideLiteral());
            case Format21s -> new BuilderInstruction21s(op, reg(regs, 0), instr.getNarrowLiteral());
            case Format21t -> new BuilderInstruction21t(op, reg(regs, 0), blockLabelResolver.apply(instr.getBranchTargetBlockId()));
            case Format22b -> new BuilderInstruction22b(op, reg(regs, 0), reg(regs, 1), instr.getNarrowLiteral());
            case Format22c -> new BuilderInstruction22c(op, reg(regs, 0), reg(regs, 1), instr.getReference());
            case Format22s -> new BuilderInstruction22s(op, reg(regs, 0), reg(regs, 1), instr.getNarrowLiteral());
            case Format22t -> new BuilderInstruction22t(op, reg(regs, 0), reg(regs, 1), blockLabelResolver.apply(instr.getBranchTargetBlockId()));
            case Format22x -> new BuilderInstruction22x(op, reg(regs, 0), reg(regs, 1));
            case Format23x -> new BuilderInstruction23x(op, reg(regs, 0), reg(regs, 1), reg(regs, 2));
            case Format30t -> new BuilderInstruction30t(op, blockLabelResolver.apply(instr.getBranchTargetBlockId()));
            case Format31c -> new BuilderInstruction31c(op, reg(regs, 0), instr.getReference());
            case Format31i -> new BuilderInstruction31i(op, reg(regs, 0), instr.getNarrowLiteral());
            case Format31t -> {
                Label payloadLabel;
                if (op == Opcode.PACKED_SWITCH) {
                    payloadLabel = payloadLayout.registerPackedSwitch(builder, instr.getSwitchCases(), blockLabelResolver);
                } else if (op == Opcode.SPARSE_SWITCH) {
                    payloadLabel = payloadLayout.registerSparseSwitch(builder, instr.getSwitchCases(), blockLabelResolver);
                } else if (op == Opcode.FILL_ARRAY_DATA) {
                    payloadLabel = payloadLayout.registerArrayPayload(builder, instr.getArrayPayload());
                } else {
                    throw new DexObfuscatorException("BACK_FMT31T", "不支持的 Format31t 指令：" + op.name);
                }
                yield new BuilderInstruction31t(op, reg(regs, 0), payloadLabel);
            }
            case Format32x -> new BuilderInstruction32x(op, reg(regs, 0), reg(regs, 1));
            case Format35c -> new BuilderInstruction35c(
                    op,
                    regs.size(),
                    regOrZero(regs, 0),
                    regOrZero(regs, 1),
                    regOrZero(regs, 2),
                    regOrZero(regs, 3),
                    regOrZero(regs, 4),
                    instr.getReference()
            );
            case Format3rc -> new BuilderInstruction3rc(op, instr.getRangeStart(), instr.getRangeCount(), instr.getReference());
            case Format45cc -> new BuilderInstruction45cc(
                    op,
                    regs.size(),
                    regOrZero(regs, 0),
                    regOrZero(regs, 1),
                    regOrZero(regs, 2),
                    regOrZero(regs, 3),
                    regOrZero(regs, 4),
                    instr.getReference(),
                    instr.getReference2()
            );
            case Format4rcc -> new BuilderInstruction4rcc(
                    op, instr.getRangeStart(), instr.getRangeCount(), instr.getReference(), instr.getReference2()
            );
            case Format51l -> new BuilderInstruction51l(op, reg(regs, 0), instr.getWideLiteral());
            default -> throw new DexObfuscatorException("BACK_UNSUPPORTED_FMT", "不支持发射的指令格式：" + fmt + " (" + op.name + ")");
        };

        out.add(main);
        // 紧随 invoke-* / filled-new-array* 原子发射绑定的 move-result*
        if (instr.hasFusedMoveResult()) {
            FusedInvoke fused = instr.getFusedMoveResult();
            out.add(new BuilderInstruction11x(fused.getMoveResultOpcode(), fused.getResultRegister()));
        }
        return out;
    }

    private static int reg(List<Integer> regs, int index) {
        if (index >= regs.size()) {
            throw new DexObfuscatorException("BACK_MISSING_REG", "指令缺少第 " + index + " 个寄存器操作数");
        }
        return regs.get(index);
    }

    private static int regOrZero(List<Integer> regs, int index) {
        return index < regs.size() ? regs.get(index) : 0;
    }
}
