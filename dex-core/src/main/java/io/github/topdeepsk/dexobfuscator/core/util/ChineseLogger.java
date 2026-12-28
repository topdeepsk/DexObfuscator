package io.github.topdeepsk.dexobfuscator.core.util;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * 简体中文日志工具封装，统一格式化各阶段日志输出。
 */
public final class ChineseLogger {

    private final Logger logger;

    private ChineseLogger(Class<?> owner) {
        this.logger = LoggerFactory.getLogger(owner);
    }

    public static ChineseLogger of(Class<?> owner) {
        return new ChineseLogger(owner);
    }

    public void info(String message, Object... args) {
        logger.info(message, args);
    }

    public void warn(String message, Object... args) {
        logger.warn(message, args);
    }

    public void error(String message, Object... args) {
        logger.error(message, args);
    }

    public void error(String message, Throwable throwable) {
        logger.error(message, throwable);
    }

    public void debug(String message, Object... args) {
        logger.debug(message, args);
    }
}
