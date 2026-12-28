package io.github.topdeepsk.dexobfuscator.ir.model;

import com.android.tools.smali.dexlib2.Opcode;

import java.util.ArrayList;
import java.util.List;

/**
 * 基本块模型（BasicBlock），由有序的可执行 InstructionIR 组成，绝不包含 Payload 数据节点。
 */
public final class BasicBlock {

    private final int id;
    private int originalStartOffset;
    private final List<InstructionIR> instructions;
    private boolean entry;
    private boolean catchHandler;
    private boolean reachable = true;

    public BasicBlock(int id, int originalStartOffset) {
        this.id = id;
        this.originalStartOffset = originalStartOffset;
        this.instructions = new ArrayList<>();
    }

    public int getId() {
        return id;
    }

    public int getOriginalStartOffset() {
        return originalStartOffset;
    }

    public void setOriginalStartOffset(int originalStartOffset) {
        this.originalStartOffset = originalStartOffset;
    }

    public List<InstructionIR> getInstructions() {
        return instructions;
    }

    public void addInstruction(InstructionIR instruction) {
        this.instructions.add(instruction);
    }

    public InstructionIR getFirstInstruction() {
        return instructions.isEmpty() ? null : instructions.get(0);
    }

    public InstructionIR getLastInstruction() {
        return instructions.isEmpty() ? null : instructions.get(instructions.size() - 1);
    }

    public boolean isEmpty() {
        return instructions.isEmpty();
    }

    public boolean isEntry() {
        return entry;
    }

    public void setEntry(boolean entry) {
        this.entry = entry;
    }

    public boolean isCatchHandler() {
        return catchHandler;
    }

    public void setCatchHandler(boolean catchHandler) {
        this.catchHandler = catchHandler;
    }

    public boolean isReachable() {
        return reachable;
    }

    public void setReachable(boolean reachable) {
        this.reachable = reachable;
    }

    /**
     * 判断当前基本块首条指令是否为 move-exception。
     *
     * @return 若首指令为 move-exception 返回 true
     */
    public boolean startsWithMoveException() {
        return !instructions.isEmpty() && instructions.get(0).getOpcode() == Opcode.MOVE_EXCEPTION;
    }

    /**
     * 计算可在块内安全插入指令的起始下标：若块首为 move-exception，则插桩点强制跳过该首指令。
     *
     * @return 安全插入下标
     */
    public int getSafeInsertStartIndex() {
        return startsWithMoveException() ? 1 : 0;
    }

    public BasicBlock deepCopy() {
        BasicBlock copy = new BasicBlock(this.id, this.originalStartOffset);
        copy.entry = this.entry;
        copy.catchHandler = this.catchHandler;
        copy.reachable = this.reachable;
        for (InstructionIR instr : this.instructions) {
            copy.instructions.add(instr.deepCopy());
        }
        return copy;
    }

    @Override
    public String toString() {
        return "BB" + id + (entry ? "(入口)" : "") + (catchHandler ? "(异常入口)" : "");
    }
}
