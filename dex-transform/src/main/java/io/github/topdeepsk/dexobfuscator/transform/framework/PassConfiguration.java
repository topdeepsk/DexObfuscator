package io.github.topdeepsk.dexobfuscator.transform.framework;

import io.github.topdeepsk.dexobfuscator.core.config.ObfuscationConfig;

import java.util.Map;

/**
 * 单个 Pass 的只读运行参数视图，统一封装启用开关、触发概率、强度等级与模式字段。
 */
public final class PassConfiguration {

    private final boolean enabled;
    private final double probability;
    private final int intensity;
    private final String mode;
    private final Map<String, String> extras;

    public PassConfiguration(ObfuscationConfig.PassOption option) {
        ObfuscationConfig.PassOption opt = option == null ? ObfuscationConfig.PassOption.disabled() : option;
        this.enabled = opt.isEnabled();
        this.probability = opt.getProbability();
        this.intensity = opt.getIntensity();
        this.mode = opt.getMode();
        this.extras = opt.getExtras();
    }

    public boolean isEnabled() {
        return enabled;
    }

    public double getProbability() {
        return probability;
    }

    public int getIntensity() {
        return intensity;
    }

    public String getMode() {
        return mode;
    }

    public Map<String, String> getExtras() {
        return extras;
    }
}
