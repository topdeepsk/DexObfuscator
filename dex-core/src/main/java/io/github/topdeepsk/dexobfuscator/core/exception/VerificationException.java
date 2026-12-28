package io.github.topdeepsk.dexobfuscator.core.exception;

/**
 * 静态验证失败异常，用于阻断损坏的 DEX 产物写出。
 */
public class VerificationException extends DexObfuscatorException {

    public VerificationException(String chineseMessage) {
        super("VERIFY_ERR", chineseMessage);
    }

    public VerificationException(String chineseMessage, Throwable cause) {
        super("VERIFY_ERR", chineseMessage, cause);
    }
}
