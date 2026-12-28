package io.github.topdeepsk.dexobfuscator.core.exception;

/**
 * 字节码或 IR 变换异常，触发方法级沙箱回滚或任务中止。
 */
public class TransformException extends DexObfuscatorException {

    public TransformException(String chineseMessage) {
        super("XFORM_ERR", chineseMessage);
    }

    public TransformException(String chineseMessage, Throwable cause) {
        super("XFORM_ERR", chineseMessage, cause);
    }
}
