package io.github.topdeepsk.dexobfuscator.frontend;

import com.android.tools.smali.dexlib2.Opcodes;

/**
 * DEX 文件版本与 Android API 兼容性信息，记录原始 DEX 版本及高版本指令占用情况。
 */
public final class DexVersionInfo {

    private final int dexVersion;
    private final int apiLevel;
    private final boolean hasInvokeCustom;
    private final boolean hasInvokePolymorphic;
    private final boolean hasMethodHandles;

    public DexVersionInfo(
            int dexVersion,
            int apiLevel,
            boolean hasInvokeCustom,
            boolean hasInvokePolymorphic,
            boolean hasMethodHandles
    ) {
        this.dexVersion = dexVersion;
        this.apiLevel = apiLevel;
        this.hasInvokeCustom = hasInvokeCustom;
        this.hasInvokePolymorphic = hasInvokePolymorphic;
        this.hasMethodHandles = hasMethodHandles;
    }

    public int getDexVersion() {
        return dexVersion;
    }

    public int getApiLevel() {
        return apiLevel;
    }

    public boolean hasInvokeCustom() {
        return hasInvokeCustom;
    }

    public boolean hasInvokePolymorphic() {
        return hasInvokePolymorphic;
    }

    public boolean hasMethodHandles() {
        return hasMethodHandles;
    }

    /**
     * 计算当前 DEX 字节码实际要求的最低 Android API 等级，绝不非法降级高版本指令。
     *
     * @param configuredMinSdk 用户配置的最低 SDK 版本
     * @return 安全的目标 API 等级
     */
    public int resolveEffectiveApiLevel(int configuredMinSdk) {
        int required = Math.max(21, configuredMinSdk);
        if (hasInvokeCustom || hasInvokePolymorphic || hasMethodHandles || dexVersion >= 38) {
            required = Math.max(required, 26);
        }
        if (dexVersion >= 39) {
            required = Math.max(required, 28);
        }
        if (dexVersion >= 40) {
            required = Math.max(required, 30);
        }
        return Math.max(required, Math.max(21, apiLevel));
    }

    /**
     * 生成与目标版本对应的 dexlib2 Opcodes 实例。
     *
     * @param configuredMinSdk 用户配置的 minSdk
     * @return 对应的 Opcodes 对象
     */
    public Opcodes toOpcodes(int configuredMinSdk) {
        int effectiveApi = resolveEffectiveApiLevel(configuredMinSdk);
        return Opcodes.forApi(effectiveApi);
    }

    public String formatSummary() {
        return String.format(
                "DEX 版本=0%d, API=%d, invoke-custom=%s, invoke-polymorphic=%s",
                dexVersion, apiLevel, hasInvokeCustom, hasInvokePolymorphic
        );
    }
}
