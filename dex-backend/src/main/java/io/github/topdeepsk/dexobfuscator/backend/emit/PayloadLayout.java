package io.github.topdeepsk.dexobfuscator.backend.emit;

import com.android.tools.smali.dexlib2.builder.BuilderInstruction;
import com.android.tools.smali.dexlib2.builder.Label;
import com.android.tools.smali.dexlib2.builder.MethodImplementationBuilder;
import com.android.tools.smali.dexlib2.builder.SwitchLabelElement;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderArrayPayload;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderPackedSwitchPayload;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderSparseSwitchPayload;
import io.github.topdeepsk.dexobfuscator.ir.model.ArrayPayloadData;
import io.github.topdeepsk.dexobfuscator.ir.model.SwitchCaseEntry;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.function.IntFunction;

/**
 * Payload 布局管理器：收集方法内的所有 switch / array-data Payload，
 * 严格隔离在可执行基本块之外，统一于方法代码末尾按 4 字节对齐发射。
 */
public final class PayloadLayout {

    private final List<PendingPayload> pending = new ArrayList<>();
    private int counter = 0;

    /**
     * 注册一个 packed-switch Payload 并返回其延迟绑定标签。
     */
    public Label registerPackedSwitch(
            MethodImplementationBuilder builder,
            List<SwitchCaseEntry> cases,
            IntFunction<Label> blockLabelResolver
    ) {
        String labelName = "__payload_packed_" + (counter++);
        Label label = builder.getLabel(labelName);
        List<SwitchCaseEntry> sorted = new ArrayList<>(cases);
        sorted.sort(Comparator.comparingInt(SwitchCaseEntry::getKey));

        int firstKey = sorted.isEmpty() ? 0 : sorted.get(0).getKey();
        List<Label> targets = new ArrayList<>(sorted.size());
        for (SwitchCaseEntry entry : sorted) {
            targets.add(blockLabelResolver.apply(entry.getTargetBlockId()));
        }
        pending.add(new PendingPayload(labelName, new BuilderPackedSwitchPayload(firstKey, targets)));
        return label;
    }

    /**
     * 注册一个 sparse-switch Payload 并返回其延迟绑定标签（自动按键升序排序，满足 Dalvik 二分查找不变量）。
     */
    public Label registerSparseSwitch(
            MethodImplementationBuilder builder,
            List<SwitchCaseEntry> cases,
            IntFunction<Label> blockLabelResolver
    ) {
        String labelName = "__payload_sparse_" + (counter++);
        Label label = builder.getLabel(labelName);
        List<SwitchCaseEntry> sorted = new ArrayList<>(cases);
        sorted.sort(Comparator.comparingInt(SwitchCaseEntry::getKey));

        List<SwitchLabelElement> elements = new ArrayList<>(sorted.size());
        for (SwitchCaseEntry entry : sorted) {
            elements.add(new SwitchLabelElement(entry.getKey(), blockLabelResolver.apply(entry.getTargetBlockId())));
        }
        pending.add(new PendingPayload(labelName, new BuilderSparseSwitchPayload(elements)));
        return label;
    }

    /**
     * 注册一个 fill-array-data Payload 并返回其延迟绑定标签。
     */
    public Label registerArrayPayload(MethodImplementationBuilder builder, ArrayPayloadData data) {
        String labelName = "__payload_array_" + (counter++);
        Label label = builder.getLabel(labelName);
        pending.add(new PendingPayload(labelName, new BuilderArrayPayload(data.getElementWidth(), new ArrayList<>(data.getElements()))));
        return label;
    }

    /**
     * 在方法所有可执行基本块发射完毕后，统一于末尾发射所有 Payload（dexlib2 自动在奇数偏移插入 nop 实现 4 字节对齐）。
     */
    public void emitAllAtTail(MethodImplementationBuilder builder) {
        for (PendingPayload p : pending) {
            builder.addLabel(p.labelName);
            builder.addInstruction(p.payloadInstruction);
        }
    }

    private record PendingPayload(String labelName, BuilderInstruction payloadInstruction) {
    }
}
