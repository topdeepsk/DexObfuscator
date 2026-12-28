package io.github.topdeepsk.dexobfuscator.ir.model;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * 异常保护区（TryRegion），以受保护基本块集合与有序 CatchHandler 列表表示，
 * 确保任意基本块重排后仍能精确还原并合并连续的 TryBlock。
 */
public final class TryRegion {

    private final Set<Integer> protectedBlockIds;
    private final List<CatchHandler> handlers;

    public TryRegion(Set<Integer> protectedBlockIds, List<CatchHandler> handlers) {
        this.protectedBlockIds = new LinkedHashSet<>(protectedBlockIds);
        this.handlers = new ArrayList<>(handlers);
    }

    public Set<Integer> getProtectedBlockIds() {
        return protectedBlockIds;
    }

    public List<CatchHandler> getHandlers() {
        return handlers;
    }

    public boolean protectsBlock(int blockId) {
        return protectedBlockIds.contains(blockId);
    }

    public TryRegion deepCopy() {
        List<CatchHandler> copiedHandlers = new ArrayList<>(handlers.size());
        for (CatchHandler h : handlers) {
            copiedHandlers.add(h.deepCopy());
        }
        return new TryRegion(protectedBlockIds, copiedHandlers);
    }
}
