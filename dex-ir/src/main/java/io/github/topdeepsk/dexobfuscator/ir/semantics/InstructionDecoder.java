package io.github.topdeepsk.dexobfuscator.ir.semantics;

import com.android.tools.smali.dexlib2.Opcode;
import com.android.tools.smali.dexlib2.iface.instruction.DualReferenceInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.FiveRegisterInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.Instruction;
import com.android.tools.smali.dexlib2.iface.instruction.NarrowLiteralInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.RegisterRangeInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.ThreeRegisterInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.TwoRegisterInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.WideLiteralInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.formats.ArrayPayload;
import com.android.tools.smali.dexlib2.iface.instruction.SwitchElement;
import com.android.tools.smali.dexlib2.iface.instruction.SwitchPayload;
import io.github.topdeepsk.dexobfuscator.ir.model.ArrayPayloadData;
import io.github.topdeepsk.dexobfuscator.ir.model.InstructionIR;
import io.github.topdeepsk.dexobfuscator.ir.model.SwitchCaseEntry;

import java.util.Map;

/**
 * 将 dexlib2 底层 Instruction 解码为低级 IR 节点（InstructionIR），
 * 同时将 switch 与 fill-array-data 的 Payload 绑定到引用指令并彻底隔离出可执行基本块。
 */
public final class InstructionDecoder {

    private InstructionDecoder() {
    }

    /**
     * 解码单条可执行 dexlib2 指令。
     *
     * @param instruction   dexlib2 原始指令
     * @param codeOffset    该指令在方法代码中的 code unit 偏移
     * @param irId          分配的 IR 节点 ID
     * @param offsetToBlock codeOffset 到目标基本块 ID 的映射
     * @param payloadsByOff 偏移到 Payload 指令的映射
     * @return 解码后的 InstructionIR
     */
    public static InstructionIR decode(
            Instruction instruction,
            int codeOffset,
            int irId,
            Map<Integer, Integer> offsetToBlock,
            Map<Integer, Instruction> payloadsByOff
    ) {
        Opcode opcode = instruction.getOpcode();
        InstructionIR ir = new InstructionIR(irId, codeOffset, opcode);

        if (instruction instanceof RegisterRangeInstruction rangeInstr) {
            ir.setRange(true);
            ir.setRangeStart(rangeInstr.getStartRegister());
            ir.setRangeCount(rangeInstr.getRegisterCount());
        } else if (instruction instanceof FiveRegisterInstruction five) {
            int count = five.getRegisterCount();
            if (count > 0) ir.getRegisters().add(five.getRegisterC());
            if (count > 1) ir.getRegisters().add(five.getRegisterD());
            if (count > 2) ir.getRegisters().add(five.getRegisterE());
            if (count > 3) ir.getRegisters().add(five.getRegisterF());
            if (count > 4) ir.getRegisters().add(five.getRegisterG());
        } else if (instruction instanceof ThreeRegisterInstruction three) {
            ir.getRegisters().add(three.getRegisterA());
            ir.getRegisters().add(three.getRegisterB());
            ir.getRegisters().add(three.getRegisterC());
        } else if (instruction instanceof TwoRegisterInstruction two) {
            ir.getRegisters().add(two.getRegisterA());
            ir.getRegisters().add(two.getRegisterB());
        } else if (instruction instanceof OneRegisterInstruction one) {
            ir.getRegisters().add(one.getRegisterA());
        }

        if (instruction instanceof WideLiteralInstruction wideLit) {
            ir.setWideLiteral(wideLit.getWideLiteral());
            ir.setNarrowLiteral((int) wideLit.getWideLiteral());
        } else if (instruction instanceof NarrowLiteralInstruction narrowLit) {
            ir.setNarrowLiteral(narrowLit.getNarrowLiteral());
            ir.setWideLiteral(narrowLit.getNarrowLiteral());
        }

        if (instruction instanceof ReferenceInstruction refInstr) {
            ir.setReference(refInstr.getReference());
        }
        if (instruction instanceof DualReferenceInstruction dualRef) {
            ir.setReference2(dualRef.getReference2());
        }

        // 处理分支目标、switch Payload 与 array-data Payload
        if (instruction instanceof com.android.tools.smali.dexlib2.iface.instruction.OffsetInstruction offsetInstr) {
            int targetOffset = codeOffset + offsetInstr.getCodeOffset();
            if (opcode == Opcode.PACKED_SWITCH || opcode == Opcode.SPARSE_SWITCH) {
                Instruction payload = payloadsByOff.get(targetOffset);
                if (payload instanceof SwitchPayload switchPayload) {
                    // Dalvik 硬性语义：SwitchElement 的偏移以 switch 指令自身地址为基准，绝非 Payload 地址
                    for (SwitchElement elem : switchPayload.getSwitchElements()) {
                        int caseTargetOffset = codeOffset + elem.getOffset();
                        Integer targetBlockId = offsetToBlock.get(caseTargetOffset);
                        if (targetBlockId != null) {
                            ir.getSwitchCases().add(new SwitchCaseEntry(elem.getKey(), targetBlockId));
                        }
                    }
                }
            } else if (opcode == Opcode.FILL_ARRAY_DATA) {
                Instruction payload = payloadsByOff.get(targetOffset);
                if (payload instanceof ArrayPayload arrayPayload) {
                    ir.setArrayPayload(new ArrayPayloadData(
                            arrayPayload.getElementWidth(),
                            arrayPayload.getArrayElements()
                    ));
                }
            } else {
                Integer targetBlockId = offsetToBlock.get(targetOffset);
                if (targetBlockId != null) {
                    ir.setBranchTargetBlockId(targetBlockId);
                }
            }
        }
        return ir;
    }
}
