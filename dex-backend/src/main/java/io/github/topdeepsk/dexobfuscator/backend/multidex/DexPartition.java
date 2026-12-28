package io.github.topdeepsk.dexobfuscator.backend.multidex;

import com.android.tools.smali.dexlib2.iface.ClassDef;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * 单个输出 DEX 分区（例如 classes.dex、classes2.dex）。
 */
public final class DexPartition {

    private final int index;
    private final String fileName;
    private final List<ClassDef> classes;
    private final DexReferenceCounter.ReferenceFootprint footprint;

    public DexPartition(int index) {
        this.index = index;
        this.fileName = (index == 1) ? "classes.dex" : ("classes" + index + ".dex");
        this.classes = new ArrayList<>();
        this.footprint = new DexReferenceCounter.ReferenceFootprint();
    }

    public int getIndex() {
        return index;
    }

    public String getFileName() {
        return fileName;
    }

    public List<ClassDef> getClasses() {
        return Collections.unmodifiableList(classes);
    }

    public DexReferenceCounter.ReferenceFootprint getFootprint() {
        return footprint;
    }

    public void addClass(ClassDef classDef, DexReferenceCounter.ReferenceFootprint classFootprint) {
        this.classes.add(classDef);
        this.footprint.mergeFrom(classFootprint);
    }
}
