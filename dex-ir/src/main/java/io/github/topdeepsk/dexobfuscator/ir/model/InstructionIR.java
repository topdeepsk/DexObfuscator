package io.github.topdeepsk.dexobfuscator.ir.model;

import com.android.tools.smali.dexlib2.Opcode;
import com.android.tools.smali.dexlib2.iface.reference.MethodReference;
import com.android.tools.smali.dexlib2.iface.reference.Reference;
import io.github.topdeepsk.dexobfuscator.ir.semantics.InstructionClassifier;
import io.github.topdeepsk.dexobfuscator.ir.semantics.InstructionSemantics;
import io.github.topdeepsk.dexobfuscator.ir.semantics.OpcodeInfo;
import io.github.topdeepsk.dexobfuscator.ir.semantics.RegisterAccess;

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * 低级 Dalvik 指令 IR 节点，完整保真寄存器操作数、字面量、符号引用、分支目标、Payload 及 FusedInvoke 绑定对。
 */
public final class InstructionIR {

    private int id;
    private int originalCodeOffset;
    private Opcode opcode;
    private final List<Integer> registers;
    private boolean range;
    private int rangeStart;
    private int rangeCount;
    private int narrowLiteral;
    private long wideLiteral;
    private Reference reference;
    private Reference reference2;
    private int branchTargetBlockId = -1;
    private final List<SwitchCaseEntry> switchCases;
    private ArrayPayloadData arrayPayload;
    private FusedInvoke fusedMoveResult;

    public InstructionIR(int id, int originalCodeOffset, Opcode opcode) {
        this.id = id;
        this.originalCodeOffset = originalCodeOffset;
        this.opcode = Objects.requireNonNull(opcode, "指令 Opcode 不能为空");
        this.registers = new ArrayList<>();
        this.switchCases = new ArrayList<>();
    }

    /**
     * 快捷构造普通非 range 指令。
     */
    public static InstructionIR simple(Opcode opcode, int... regs) {
        InstructionIR ir = new InstructionIR(-1, -1, opcode);
        for (int r : regs) {
            ir.registers.add(r);
        }
        return ir;
    }

    public static InstructionIR constInt(int reg, int value) {
        Opcode op;
        if (value >= -8 && value <= 7 && reg <= 15) {
            op = Opcode.CONST_4;
        } else if (value >= Short.MIN_VALUE && value <= Short.MAX_VALUE) {
            op = Opcode.CONST_16;
        } else {
            op = Opcode.CONST;
        }
        InstructionIR ir = new InstructionIR(-1, -1, op);
        ir.registers.add(reg);
        ir.narrowLiteral = value;
        ir.wideLiteral = value;
        return ir;
    }

    public static InstructionIR constWide(int reg, long value) {
        Opcode op;
        if (value >= Short.MIN_VALUE && value <= Short.MAX_VALUE) {
            op = Opcode.CONST_WIDE_16;
        } else if (value >= Integer.MIN_VALUE && value <= Integer.MAX_VALUE) {
            op = Opcode.CONST_WIDE_32;
        } else {
            op = Opcode.CONST_WIDE;
        }
        InstructionIR ir = new InstructionIR(-1, -1, op);
        ir.registers.add(reg);
        ir.wideLiteral = value;
        ir.narrowLiteral = (int) value;
        return ir;
    }

    public static InstructionIR gotoBlock(int targetBlockId) {
        InstructionIR ir = new InstructionIR(-1, -1, Opcode.GOTO);
        ir.branchTargetBlockId = targetBlockId;
        return ir;
    }

    public static InstructionIR branchIf(Opcode ifOpcode, int targetBlockId, int... regs) {
        InstructionIR ir = new InstructionIR(-1, -1, ifOpcode);
        for (int r : regs) {
            ir.registers.add(r);
        }
        ir.branchTargetBlockId = targetBlockId;
        return ir;
    }

    public static InstructionIR withReference(Opcode opcode, Reference reference, int... regs) {
        InstructionIR ir = new InstructionIR(-1, -1, opcode);
        for (int r : regs) {
            ir.registers.add(r);
        }
        ir.reference = reference;
        return ir;
    }

    public int getId() {
        return id;
    }

    public void setId(int id) {
        this.id = id;
    }

    public int getOriginalCodeOffset() {
        return originalCodeOffset;
    }

    public void setOriginalCodeOffset(int originalCodeOffset) {
        this.originalCodeOffset = originalCodeOffset;
    }

    public Opcode getOpcode() {
        return opcode;
    }

    public void setOpcode(Opcode opcode) {
        this.opcode = Objects.requireNonNull(opcode, "指令 Opcode 不能为空");
    }

    public OpcodeInfo getOpcodeInfo() {
        return InstructionClassifier.classify(opcode);
    }

    public List<Integer> getRegisters() {
        return registers;
    }

    public boolean isRange() {
        return range;
    }

    public void setRange(boolean range) {
        this.range = range;
    }

    public int getRangeStart() {
        return rangeStart;
    }

    public void setRangeStart(int rangeStart) {
        this.rangeStart = rangeStart;
    }

    public int getRangeCount() {
        return rangeCount;
    }

    public void setRangeCount(int rangeCount) {
        this.rangeCount = rangeCount;
    }

    public int getNarrowLiteral() {
        return narrowLiteral;
    }

    public void setNarrowLiteral(int narrowLiteral) {
        this.narrowLiteral = narrowLiteral;
    }

    public long getWideLiteral() {
        return wideLiteral;
    }

    public void setWideLiteral(long wideLiteral) {
        this.wideLiteral = wideLiteral;
    }

    public Reference getReference() {
        return reference;
    }

    public void setReference(Reference reference) {
        this.reference = reference;
    }

    public Reference getReference2() {
        return reference2;
    }

    public void setReference2(Reference reference2) {
        this.reference2 = reference2;
    }

    public int getBranchTargetBlockId() {
        return branchTargetBlockId;
    }

    public void setBranchTargetBlockId(int branchTargetBlockId) {
        this.branchTargetBlockId = branchTargetBlockId;
    }

    public List<SwitchCaseEntry> getSwitchCases() {
        return switchCases;
    }

    public ArrayPayloadData getArrayPayload() {
        return arrayPayload;
    }

    public void setArrayPayload(ArrayPayloadData arrayPayload) {
        this.arrayPayload = arrayPayload;
    }

    public FusedInvoke getFusedMoveResult() {
        return fusedMoveResult;
    }

    public void setFusedMoveResult(FusedInvoke fusedMoveResult) {
        this.fusedMoveResult = fusedMoveResult;
    }

    public boolean hasFusedMoveResult() {
        return fusedMoveResult != null;
    }

    /**
     * 获取当前指令（含 FusedInvoke 绑定的 move-result*）的全部寄存器读写访问语义。
     *
     * @return 寄存器读写访问列表
     */
    public List<RegisterAccess> getRegisterAccesses() {
        MethodReference mr = (reference instanceof MethodReference m) ? m : null;
        List<RegisterAccess> accesses = new ArrayList<>(
                InstructionSemantics.analyzeOperands(getOpcodeInfo(), registers, range, rangeStart, rangeCount, mr)
        );
        if (fusedMoveResult != null) {
            RegisterAccess.ValueCategory cat = fusedMoveResult.isWideResult()
                    ? RegisterAccess.ValueCategory.WIDE
                    : (fusedMoveResult.getMoveResultOpcode() == Opcode.MOVE_RESULT_OBJECT
                    ? RegisterAccess.ValueCategory.REFERENCE : RegisterAccess.ValueCategory.INT_OR_FLOAT);
            accesses.add(new RegisterAccess(
                    fusedMoveResult.getResultRegister(),
                    RegisterAccess.AccessKind.WRITE,
                    fusedMoveResult.isWideResult(),
                    cat
            ));
        }
        return accesses;
    }

    /**
     * 执行深拷贝，供方法级 Pass 沙箱回滚使用。
     *
     * @return 独立深拷贝实例
     */
    public InstructionIR deepCopy() {
        InstructionIR copy = new InstructionIR(this.id, this.originalCodeOffset, this.opcode);
        copy.registers.addAll(this.registers);
        copy.range = this.range;
        copy.rangeStart = this.rangeStart;
        copy.rangeCount = this.rangeCount;
        copy.narrowLiteral = this.narrowLiteral;
        copy.wideLiteral = this.wideLiteral;
        copy.reference = this.reference;
        copy.reference2 = this.reference2;
        copy.branchTargetBlockId = this.branchTargetBlockId;
        for (SwitchCaseEntry entry : this.switchCases) {
            copy.switchCases.add(entry.deepCopy());
        }
        if (this.arrayPayload != null) {
            copy.arrayPayload = this.arrayPayload.deepCopy();
        }
        if (this.fusedMoveResult != null) {
            copy.fusedMoveResult = this.fusedMoveResult.deepCopy();
        }
        return copy;
    }

    /**
     * 格式化为人类可读的 IR 指令文本。
     *
     * @return 可读文本
     */
    public String toReadableString() {
        StringBuilder sb = new StringBuilder();
        sb.append(opcode.name);
        if (range) {
            sb.append(" {v").append(rangeStart).append("..v").append(rangeStart + Math.max(0, rangeCount - 1)).append('}');
        } else if (!registers.isEmpty()) {
            sb.append(' ');
            for (int i = 0; i < registers.size(); i++) {
                if (i > 0) sb.append(", ");
                sb.append('v').append(registers.get(i));
            }
        }
        if (opcode.name.contains("const") && !opcode.name.contains("string") && !opcode.name.contains("class")) {
            if (opcode.name.contains("wide")) {
                sb.append(", #").append(wideLiteral);
            } else {
                sb.append(", #").append(narrowLiteral);
            }
        } else if (opcode.name.contains("/lit")) {
            sb.append(", #").append(narrowLiteral);
        }
        if (reference != null) {
            sb.append(", ").append(reference);
        }
        if (branchTargetBlockId >= 0) {
            sb.append(" -> BB").append(branchTargetBlockId);
        }
        if (!switchCases.isEmpty()) {
            sb.append(" switch[");
            for (int i = 0; i < switchCases.size(); i++) {
                if (i > 0) sb.append(", ");
                SwitchCaseEntry e = switchCases.get(i);
                sb.append(e.getKey()).append("->BB").append(e.getTargetBlockId());
            }
            sb.append(']');
        }
        if (fusedMoveResult != null) {
            sb.append(" ; [FUSED ").append(fusedMoveResult).append(']');
        }
        return sb.toString();
    }

    @Override
    public String toString() {
        return toReadableString();
    }
}
