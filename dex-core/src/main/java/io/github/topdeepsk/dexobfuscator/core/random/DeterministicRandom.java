package io.github.topdeepsk.dexobfuscator.core.random;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;

/**
 * 确定性伪随机数生成器（基于 SplitMix64），确保在相同配置与随机种子下生成完全一致的输出。
 * 支持按作用域派生独立子随机流，避免不同类或方法的遍历顺序相互干扰。
 */
public final class DeterministicRandom {

    private final long initialSeed;
    private long state;

    /**
     * 使用显式种子初始化随机源。
     *
     * @param seed 随机种子
     */
    public DeterministicRandom(long seed) {
        this.initialSeed = seed;
        this.state = seed;
    }

    public long getInitialSeed() {
        return initialSeed;
    }

    /**
     * 基于当前初始种子与作用域键（如 Pass 名称 + 方法签名）派生独立的确定性子随机源。
     *
     * @param scopeKey 作用域标识
     * @return 新的确定性随机源
     */
    public DeterministicRandom derive(String scopeKey) {
        Objects.requireNonNull(scopeKey, "随机源作用域标识不能为空");
        long hash = mix64(initialSeed ^ 0x9E3779B97F4A7C15L);
        byte[] bytes = scopeKey.getBytes(StandardCharsets.UTF_8);
        for (byte b : bytes) {
            hash ^= (b & 0xFFL);
            hash *= 0x100000001B3L;
            hash = mix64(hash);
        }
        return new DeterministicRandom(hash);
    }

    /**
     * 生成下一个 64 位长整型随机数。
     *
     * @return 64 位随机数
     */
    public long nextLong() {
        state += 0x9E3779B97F4A7C15L;
        return mix64(state);
    }

    /**
     * 生成下一个 32 位整型随机数。
     *
     * @return 32 位随机数
     */
    public int nextInt() {
        return (int) (nextLong() >>> 32);
    }

    /**
     * 生成区间 [0, bound) 内的均匀分布随机整数。
     *
     * @param bound 上界（必须大于 0）
     * @return 随机整数
     */
    public int nextInt(int bound) {
        if (bound <= 0) {
            throw new IllegalArgumentException("随机上界必须大于 0，当前值为：" + bound);
        }
        long r = nextLong() >>> 1;
        return (int) (r % bound);
    }

    /**
     * 生成区间 [minInclusive, maxInclusive] 内的随机整数。
     *
     * @param minInclusive 最小包含值
     * @param maxInclusive 最大包含值
     * @return 随机整数
     */
    public int nextIntBetween(int minInclusive, int maxInclusive) {
        if (minInclusive > maxInclusive) {
            throw new IllegalArgumentException("随机区间非法：下界 " + minInclusive + " 大于上界 " + maxInclusive);
        }
        long span = (long) maxInclusive - (long) minInclusive + 1L;
        long offset = (nextLong() >>> 1) % span;
        return (int) (minInclusive + offset);
    }

    /**
     * 生成区间 [0.0, 1.0) 内的双精度浮点数。
     *
     * @return 随机浮点数
     */
    public double nextDouble() {
        return (nextLong() >>> 11) * 0x1.0p-53;
    }

    /**
     * 生成随机布尔值。
     *
     * @return 随机布尔值
     */
    public boolean nextBoolean() {
        return (nextLong() & 1L) != 0L;
    }

    /**
     * 按给定概率返回是否命中。
     *
     * @param probability 命中概率，范围 [0.0, 1.0]
     * @return 命中返回 true
     */
    public boolean chance(double probability) {
        if (probability <= 0.0) {
            return false;
        }
        if (probability >= 1.0) {
            return true;
        }
        return nextDouble() < probability;
    }

    /**
     * 生成奇数乘数（常用于模 2^32 仿射编码，确保与 2^32 互素）。
     *
     * @return 非 1 的 32 位奇数
     */
    public int nextOddMultiplier32() {
        int candidate = nextInt() | 1;
        if (candidate == 1 || candidate == -1) {
            candidate = 0x5BD1E995;
        }
        return candidate;
    }

    /**
     * 生成 64 位奇数乘数（用于模 2^64 仿射编码）。
     *
     * @return 非 1 的 64 位奇数
     */
    public long nextOddMultiplier64() {
        long candidate = nextLong() | 1L;
        if (candidate == 1L || candidate == -1L) {
            candidate = 0x9E3779B97F4A7C15L;
        }
        return candidate;
    }

    /**
     * 原地执行 Fisher-Yates 确定性洗牌。
     *
     * @param list 待洗牌的可变列表
     * @param <T>  元素类型
     */
    public <T> void shuffle(List<T> list) {
        for (int i = list.size() - 1; i > 0; i--) {
            int j = nextInt(i + 1);
            Collections.swap(list, i, j);
        }
    }

    /**
     * 返回洗牌后的新列表副本，不修改原始列表。
     *
     * @param source 原始列表
     * @param <T>    元素类型
     * @return 洗牌后的新列表
     */
    public <T> List<T> shuffledCopy(List<T> source) {
        List<T> copy = new ArrayList<>(source);
        shuffle(copy);
        return copy;
    }

    /**
     * 从非空列表中确定性随机挑选一个元素。
     *
     * @param list 非空列表
     * @param <T>  元素类型
     * @return 选中元素
     */
    public <T> T pick(List<T> list) {
        if (list == null || list.isEmpty()) {
            throw new IllegalArgumentException("无法从空列表中随机挑选元素");
        }
        return list.get(nextInt(list.size()));
    }

    private static long mix64(long z) {
        z = (z ^ (z >>> 30)) * 0xBF58476D1CE4E5B9L;
        z = (z ^ (z >>> 27)) * 0x94D049BB133111EBL;
        return z ^ (z >>> 31);
    }
}
