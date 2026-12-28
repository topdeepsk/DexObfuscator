package io.github.topdeepsk.dexobfuscator.ir.model;

import com.android.tools.smali.dexlib2.Opcode;

import java.util.Objects;

/**
 * 受保护的 invoke-* / filled-new-array* 与紧随 move-result* 原子绑定模型。
 * 将 move-result* 绑定在调用指令内部，从数据结构上杜绝在二者之间插入指令、标签或 TryRegion 边界。
 */
public final class FusedInvoke {

    private Opcode moveResultOpcode;
    private int resultRegister;
    private int originalMoveResultOffset;

    public FusedInvoke(Opcode moveResultOpcode, int resultRegister, int originalMoveResultOffset) {
        this.moveResultOpcode = Objects.requireNonNull(moveResultOpcode, "move-result Opcode 不能为空");
        this.resultRegister = resultRegister;
        this.originalMoveResultOffset = originalMoveResultOffset;
    }

    public Opcode getMoveResultOpcode() {
        return moveResultOpcode;
    }

    public void setMoveResultOpcode(Opcode moveResultOpcode) {
        this.moveResultOpcode = Objects.requireNonNull(moveResultOpcode, "move-result Opcode 不能为空");
    }

    public int getResultRegister() {
        return resultRegister;
    }

    public void setResultRegister(int resultRegister) {
        this.resultRegister = resultRegister;
    }

    public int getOriginalMoveResultOffset() {
        return originalMoveResultOffset;
    }

    public boolean isWideResult() {
        return moveResultOpcode == Opcode.MOVE_RESULT_WIDE;
    }

    public FusedInvoke deepCopy() {
        return new FusedInvoke(moveResultOpcode, resultRegister, originalMoveResultOffset);
    }

    @Override
    public String toString() {
        return moveResultOpcode.name + " v" + resultRegister;
    }
}
