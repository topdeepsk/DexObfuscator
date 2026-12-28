package io.github.topdeepsk.dexobfuscator.ir.semantics;

/**
 * Dalvik 指令控制流与副作用语义标志集。
 */
public final class InstructionEffect {

    private final boolean canThrow;
    private final boolean canContinue;
    private final boolean isBranch;
    private final boolean isTerminator;
    private final boolean setsResult;
    private final boolean readsResult;
    private final boolean readsException;
    private final boolean modifiesHeap;
    private final boolean readsHeap;
    private final boolean isMonitor;
    private final boolean isInvoke;

    public InstructionEffect(
            boolean canThrow,
            boolean canContinue,
            boolean isBranch,
            boolean isTerminator,
            boolean setsResult,
            boolean readsResult,
            boolean readsException,
            boolean modifiesHeap,
            boolean readsHeap,
            boolean isMonitor,
            boolean isInvoke
    ) {
        this.canThrow = canThrow;
        this.canContinue = canContinue;
        this.isBranch = isBranch;
        this.isTerminator = isTerminator;
        this.setsResult = setsResult;
        this.readsResult = readsResult;
        this.readsException = readsException;
        this.modifiesHeap = modifiesHeap;
        this.readsHeap = readsHeap;
        this.isMonitor = isMonitor;
        this.isInvoke = isInvoke;
    }

    public boolean canThrow() {
        return canThrow;
    }

    public boolean canContinue() {
        return canContinue;
    }

    public boolean isBranch() {
        return isBranch;
    }

    public boolean isTerminator() {
        return isTerminator;
    }

    public boolean setsResult() {
        return setsResult;
    }

    public boolean readsResult() {
        return readsResult;
    }

    public boolean readsException() {
        return readsException;
    }

    public boolean modifiesHeap() {
        return modifiesHeap;
    }

    public boolean readsHeap() {
        return readsHeap;
    }

    public boolean isMonitor() {
        return isMonitor;
    }

    public boolean isInvoke() {
        return isInvoke;
    }
}
