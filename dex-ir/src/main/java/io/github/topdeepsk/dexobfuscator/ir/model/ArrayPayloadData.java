package io.github.topdeepsk.dexobfuscator.ir.model;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * fill-array-data-payload 的结构化数据模型，与可执行基本块完全隔离，由后端统一在方法末尾 4 字节对齐发射。
 */
public final class ArrayPayloadData {

    private final int elementWidth;
    private final List<Number> elements;

    public ArrayPayloadData(int elementWidth, List<Number> elements) {
        this.elementWidth = elementWidth;
        this.elements = Collections.unmodifiableList(new ArrayList<>(elements));
    }

    public int getElementWidth() {
        return elementWidth;
    }

    public List<Number> getElements() {
        return elements;
    }

    public ArrayPayloadData deepCopy() {
        return new ArrayPayloadData(elementWidth, elements);
    }
}
