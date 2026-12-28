package io.github.topdeepsk.dexobfuscator.ir;

import com.android.tools.smali.dexlib2.Opcode;
import com.android.tools.smali.dexlib2.iface.ExceptionHandler;
import com.android.tools.smali.dexlib2.iface.Field;
import com.android.tools.smali.dexlib2.iface.Method;
import com.android.tools.smali.dexlib2.iface.MethodImplementation;
import com.android.tools.smali.dexlib2.iface.TryBlock;
import com.android.tools.smali.dexlib2.iface.debug.DebugItem;
import com.android.tools.smali.dexlib2.iface.debug.LineNumber;
import com.android.tools.smali.dexlib2.iface.instruction.Instruction;
import com.android.tools.smali.dexlib2.iface.instruction.OffsetInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.SwitchElement;
import com.android.tools.smali.dexlib2.iface.instruction.SwitchPayload;
import io.github.topdeepsk.dexobfuscator.core.diagnostic.DiagnosticCollector;
import io.github.topdeepsk.dexobfuscator.frontend.DexApplication;
import io.github.topdeepsk.dexobfuscator.frontend.DexClassInfo;
import io.github.topdeepsk.dexobfuscator.frontend.DexFieldInfo;
import io.github.topdeepsk.dexobfuscator.frontend.DexMethodInfo;
import io.github.topdeepsk.dexobfuscator.frontend.ScopeFilter;
import io.github.topdeepsk.dexobfuscator.ir.cfg.ControlFlowGraph;
import io.github.topdeepsk.dexobfuscator.ir.cfg.ControlFlowGraphBuilder;
import io.github.topdeepsk.dexobfuscator.ir.model.ApplicationIR;
import io.github.topdeepsk.dexobfuscator.ir.model.BasicBlock;
import io.github.topdeepsk.dexobfuscator.ir.model.CatchHandler;
import io.github.topdeepsk.dexobfuscator.ir.model.ClassIR;
import io.github.topdeepsk.dexobfuscator.ir.model.DebugPosition;
import io.github.topdeepsk.dexobfuscator.ir.model.FusedInvoke;
import io.github.topdeepsk.dexobfuscator.ir.model.InstructionIR;
import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;
import io.github.topdeepsk.dexobfuscator.ir.model.TryRegion;
import io.github.topdeepsk.dexobfuscator.ir.semantics.InstructionCategory;
import io.github.topdeepsk.dexobfuscator.ir.semantics.InstructionClassifier;
import io.github.topdeepsk.dexobfuscator.ir.semantics.InstructionDecoder;
import io.github.topdeepsk.dexobfuscator.ir.semantics.OpcodeInfo;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/**
 * 将前端 DexApplication 提升（Lift）为完整的自定义低级 IR（ApplicationIR / ClassIR / MethodIR）及 CFG。
 * 自动执行 Leader 切分、Payload 隔离、FusedInvoke 原子绑定与 TryRegion 映射。
 */
public final class IRBuilder {

    private IRBuilder() {
    }

    /**
     * 将整个 DexApplication 提升为 ApplicationIR。
     *
     * @param app         前端只读应用视图
     * @param diagnostics 诊断收集器（可空）
     * @return 构建完成的 ApplicationIR
     */
    public static ApplicationIR build(DexApplication app, DiagnosticCollector diagnostics) {
        return build(app, null, diagnostics);
    }

    /**
     * 按作用域过滤器选择性提升 ApplicationIR：
     * 命中过滤器的目标类完整提升全部方法 IR；未命中的第三方/系统类仅构建轻量类壳（保留 rawClassDef 与继承元数据），
     * 从而在大型 MultiDex APK 上大幅降低内存占用与构建耗时，并在后端零损耗透传。
     *
     * @param app         前端只读应用视图
     * @param scopeFilter 作用域过滤器（为 null 时全量提升所有类）
     * @param diagnostics 诊断收集器（可空）
     * @return 构建完成的 ApplicationIR
     */
    public static ApplicationIR build(DexApplication app, ScopeFilter scopeFilter, DiagnosticCollector diagnostics) {
        ApplicationIR appIR = new ApplicationIR(app, app.getMergedVersionInfo());
        for (DexClassInfo clsInfo : app.getAllClasses()) {
            if (scopeFilter == null || scopeFilter.shouldProcessClass(clsInfo)) {
                appIR.addClass(buildClass(clsInfo, diagnostics));
            } else {
                appIR.addClass(buildStubClass(clsInfo));
            }
        }
        return appIR;
    }

    private static ClassIR buildStubClass(DexClassInfo clsInfo) {
        List<Field> fields = new ArrayList<>();
        for (DexFieldInfo fi : clsInfo.getFields()) {
            fields.add(fi.getRawField());
        }
        return new ClassIR(
                clsInfo.getType(),
                clsInfo.getAccessFlags(),
                clsInfo.getSuperclass(),
                clsInfo.getInterfaces(),
                clsInfo.getSourceFile(),
                clsInfo.getRawClassDef().getAnnotations(),
                fields,
                clsInfo.getRawClassDef()
        );
    }

    /**
     * 将单个类提升为 ClassIR。
     *
     * @param clsInfo     类元信息
     * @param diagnostics 诊断收集器（可空）
     * @return ClassIR
     */
    public static ClassIR buildClass(DexClassInfo clsInfo, DiagnosticCollector diagnostics) {
        List<Field> fields = new ArrayList<>();
        for (DexFieldInfo fi : clsInfo.getFields()) {
            fields.add(fi.getRawField());
        }
        ClassIR classIR = new ClassIR(
                clsInfo.getType(),
                clsInfo.getAccessFlags(),
                clsInfo.getSuperclass(),
                clsInfo.getInterfaces(),
                clsInfo.getSourceFile(),
                clsInfo.getRawClassDef().getAnnotations(),
                fields,
                clsInfo.getRawClassDef()
        );
        for (DexMethodInfo methodInfo : clsInfo.getAllMethods()) {
            classIR.getMethods().add(buildMethod(methodInfo, clsInfo.getSourceFile(), diagnostics));
        }
        return classIR;
    }

    /**
     * 将单个方法提升为 MethodIR 并构建其 CFG。
     *
     * @param methodInfo  方法元信息
     * @param sourceFile  源码文件名（可空）
     * @param diagnostics 诊断收集器（可空）
     * @return MethodIR
     */
    public static MethodIR buildMethod(DexMethodInfo methodInfo, String sourceFile, DiagnosticCollector diagnostics) {
        Method raw = methodInfo.getRawMethod();
        MethodImplementation impl = methodInfo.getImplementation();
        MethodIR methodIR = new MethodIR(
                methodInfo.getDefiningClass(),
                methodInfo.getName(),
                methodInfo.getParameterTypes(),
                raw.getParameters(),
                methodInfo.getReturnType(),
                methodInfo.getAccessFlags(),
                raw.getAnnotations(),
                raw,
                impl != null ? impl.getRegisterCount() : 0,
                methodInfo.getParameterRegisterCount()
        );
        if (impl == null) {
            return methodIR;
        }

        // 第一遍：收集所有指令及其偏移，分离可执行指令与 Payload 伪指令
        List<OffsetEntry> execEntries = new ArrayList<>();
        Map<Integer, Instruction> payloadsByOffset = new LinkedHashMap<>();
        int offset = 0;
        for (Instruction instr : impl.getInstructions()) {
            Opcode op = instr.getOpcode();
            if (op == Opcode.PACKED_SWITCH_PAYLOAD || op == Opcode.SPARSE_SWITCH_PAYLOAD || op == Opcode.ARRAY_PAYLOAD) {
                payloadsByOffset.put(offset, instr);
            } else {
                execEntries.add(new OffsetEntry(offset, instr));
            }
            offset += instr.getCodeUnits();
        }
        if (execEntries.isEmpty()) {
            return methodIR;
        }

        // 收集所有合法可执行指令偏移集合，用于精确切分 Leader
        Set<Integer> validExecOffsets = new LinkedHashSet<>();
        for (OffsetEntry entry : execEntries) {
            validExecOffsets.add(entry.offset);
        }

        TreeSet<Integer> leaders = new TreeSet<>();
        leaders.add(execEntries.get(0).offset);

        // 根据分支、switch、终结指令切分 Leader
        for (int i = 0; i < execEntries.size(); i++) {
            OffsetEntry entry = execEntries.get(i);
            Instruction instr = entry.instruction;
            Opcode op = instr.getOpcode();
            OpcodeInfo info = InstructionClassifier.classify(op);

            if (!info.isSupported() && diagnostics != null) {
                diagnostics.warning("IR", "UNKNOWN_OPCODE", "遇到未知或私有优化 Opcode：" + op.name + "，采取保守策略处理",
                        methodInfo.getDefiningClass(), methodInfo.getSignature());
            }

            if (instr instanceof OffsetInstruction offInstr) {
                int target = entry.offset + offInstr.getCodeOffset();
                if (op == Opcode.PACKED_SWITCH || op == Opcode.SPARSE_SWITCH) {
                    Instruction payload = payloadsByOffset.get(target);
                    if (payload instanceof SwitchPayload sp) {
                        for (SwitchElement se : sp.getSwitchElements()) {
                            int caseTarget = entry.offset + se.getOffset();
                            if (validExecOffsets.contains(caseTarget)) {
                                leaders.add(caseTarget);
                            }
                        }
                    }
                    if (i + 1 < execEntries.size()) {
                        leaders.add(execEntries.get(i + 1).offset);
                    }
                } else if (op != Opcode.FILL_ARRAY_DATA) {
                    if (validExecOffsets.contains(target)) {
                        leaders.add(target);
                    }
                    if (i + 1 < execEntries.size()) {
                        leaders.add(execEntries.get(i + 1).offset);
                    }
                }
            } else if (info.getEffect().isTerminator()) {
                if (i + 1 < execEntries.size()) {
                    leaders.add(execEntries.get(i + 1).offset);
                }
            }
        }

        // 根据 TryBlock 边界与 CatchHandler 入口切分 Leader，确保每个基本块对 TryRegion 具有完整归属
        Set<Integer> catchHandlerOffsets = new LinkedHashSet<>();
        for (TryBlock<? extends ExceptionHandler> tb : impl.getTryBlocks()) {
            int startOff = tb.getStartCodeAddress();
            int endOff = startOff + tb.getCodeUnitCount();
            if (validExecOffsets.contains(startOff)) {
                leaders.add(startOff);
            }
            if (validExecOffsets.contains(endOff)) {
                leaders.add(endOff);
            }
            for (ExceptionHandler eh : tb.getExceptionHandlers()) {
                int handlerOff = eh.getHandlerCodeAddress();
                if (validExecOffsets.contains(handlerOff)) {
                    leaders.add(handlerOff);
                    catchHandlerOffsets.add(handlerOff);
                }
            }
        }

        // 切分基本块并建立 offset -> blockId 映射
        Map<Integer, Integer> offsetToBlockId = new LinkedHashMap<>();
        List<List<OffsetEntry>> blockEntryLists = new ArrayList<>();
        List<BasicBlock> blocks = new ArrayList<>();
        int currentBlockIdx = -1;

        for (OffsetEntry entry : execEntries) {
            if (leaders.contains(entry.offset) || currentBlockIdx < 0) {
                BasicBlock block = methodIR.createBasicBlock();
                block.setOriginalStartOffset(entry.offset);
                if (blocks.isEmpty()) {
                    block.setEntry(true);
                }
                if (catchHandlerOffsets.contains(entry.offset)) {
                    block.setCatchHandler(true);
                }
                blocks.add(block);
                blockEntryLists.add(new ArrayList<>());
                currentBlockIdx = blocks.size() - 1;
            }
            offsetToBlockId.put(entry.offset, blocks.get(currentBlockIdx).getId());
            blockEntryLists.get(currentBlockIdx).add(entry);
        }

        // 解码各基本块指令并执行 FusedInvoke 原子绑定（invoke-* / filled-new-array* + 紧随 move-result*）
        Map<Integer, int[]> offsetToLocation = new LinkedHashMap<>();
        for (int bIdx = 0; bIdx < blocks.size(); bIdx++) {
            BasicBlock block = blocks.get(bIdx);
            List<OffsetEntry> entries = blockEntryLists.get(bIdx);
            for (int i = 0; i < entries.size(); i++) {
                OffsetEntry entry = entries.get(i);
                InstructionIR ir = InstructionDecoder.decode(
                        entry.instruction,
                        entry.offset,
                        methodIR.allocateInstructionId(),
                        offsetToBlockId,
                        payloadsByOffset
                );

                // 检查是否紧随 move-result*，若在同一基本块中立即融合为 FusedInvoke
                OpcodeInfo info = ir.getOpcodeInfo();
                if (info.getEffect().setsResult() && i + 1 < entries.size()) {
                    OffsetEntry nextEntry = entries.get(i + 1);
                    InstructionCategory nextCat = InstructionClassifier.classify(nextEntry.instruction.getOpcode()).getCategory();
                    if (nextCat == InstructionCategory.MOVE_RESULT && nextEntry.instruction instanceof OneRegisterInstruction oneReg) {
                        ir.setFusedMoveResult(new FusedInvoke(
                                nextEntry.instruction.getOpcode(),
                                oneReg.getRegisterA(),
                                nextEntry.offset
                        ));
                        i++; // 消费紧随的 move-result*，使其无法与 invoke 脱离
                    }
                }
                int instrIndex = block.getInstructions().size();
                block.addInstruction(ir);
                offsetToLocation.put(entry.offset, new int[]{block.getId(), instrIndex});
            }
        }

        // 映射 TryRegion
        for (TryBlock<? extends ExceptionHandler> tb : impl.getTryBlocks()) {
            int startOff = tb.getStartCodeAddress();
            int endOff = startOff + tb.getCodeUnitCount();
            Set<Integer> protectedIds = new LinkedHashSet<>();
            for (int bIdx = 0; bIdx < blocks.size(); bIdx++) {
                BasicBlock block = blocks.get(bIdx);
                int bStart = block.getOriginalStartOffset();
                if (bStart >= startOff && bStart < endOff) {
                    protectedIds.add(block.getId());
                }
            }
            List<CatchHandler> handlers = new ArrayList<>();
            for (ExceptionHandler eh : tb.getExceptionHandlers()) {
                Integer handlerBlockId = offsetToBlockId.get(eh.getHandlerCodeAddress());
                if (handlerBlockId != null) {
                    handlers.add(new CatchHandler(eh.getExceptionType(), handlerBlockId));
                }
            }
            if (!protectedIds.isEmpty() && !handlers.isEmpty()) {
                methodIR.getTryRegions().add(new TryRegion(protectedIds, handlers));
            }
        }

        // 收集调试行号信息
        for (DebugItem item : impl.getDebugItems()) {
            if (item instanceof LineNumber ln) {
                int[] loc = offsetToLocation.get(ln.getCodeAddress());
                if (loc != null) {
                    methodIR.getDebugPositions().add(new DebugPosition(loc[0], loc[1], ln.getLineNumber(), sourceFile));
                }
            }
        }

        ControlFlowGraph cfg = ControlFlowGraphBuilder.buildFromBlocks(methodIR);
        methodIR.setCfg(cfg);
        return methodIR;
    }

    private record OffsetEntry(int offset, Instruction instruction) {
    }
}
