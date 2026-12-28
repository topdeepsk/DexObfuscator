package io.github.topdeepsk.dexobfuscator.ir.model;

/**
 * 异常处理器映射项：exceptionType 为 null 表示 catch-all 处理器。
 */
public final class CatchHandler {

    private final String exceptionType;
    private int handlerBlockId;

    public CatchHandler(String exceptionType, int handlerBlockId) {
        this.exceptionType = exceptionType;
        this.handlerBlockId = handlerBlockId;
    }

    public String getExceptionType() {
        return exceptionType;
    }

    public boolean isCatchAll() {
        return exceptionType == null;
    }

    public int getHandlerBlockId() {
        return handlerBlockId;
    }

    public void setHandlerBlockId(int handlerBlockId) {
        this.handlerBlockId = handlerBlockId;
    }

    public CatchHandler deepCopy() {
        return new CatchHandler(exceptionType, handlerBlockId);
    }

    @Override
    public String toString() {
        return (isCatchAll() ? "<catch-all>" : exceptionType) + " -> BB" + handlerBlockId;
    }
}
