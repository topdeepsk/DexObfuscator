package io.github.topdeepsk.dexobfuscator.analysis.exception;

import com.android.tools.smali.dexlib2.Opcode;
import com.android.tools.smali.dexlib2.iface.reference.MethodReference;
import io.github.topdeepsk.dexobfuscator.ir.cfg.ControlFlowGraph;
import io.github.topdeepsk.dexobfuscator.ir.model.BasicBlock;
import io.github.topdeepsk.dexobfuscator.ir.model.CatchHandler;
import io.github.topdeepsk.dexobfuscator.ir.model.InstructionIR;
import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;
import io.github.topdeepsk.dexobfuscator.ir.model.TryRegion;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 异常结构与构造方法未初始化区段分析器：
 * 1. 分析每个基本块所属的 TryRegion 与有序 CatchHandler 链；
 * 2. 校验 catch-all 顺序与 move-exception 首指令不变量；
 * 3. 识别构造方法 &lt;init&gt; 完成 super.&lt;init&gt; / this.&lt;init&gt; 前的受保护未初始化基本块。
 */
public final class ExceptionAnalyzer {

    private ExceptionAnalyzer() {
    }

    /**
     * 异常分析结果模型。
     */
    public static final class ExceptionAnalysisResult {
        private final Map<Integer, List<TryRegion>> blockTryRegions;
        private final Set<Integer> catchHandlerBlockIds;
        private final Set<Integer> uninitializedConstructorBlocks;
        private final List<String> structuralIssues;

        public ExceptionAnalysisResult(
                Map<Integer, List<TryRegion>> blockTryRegions,
                Set<Integer> catchHandlerBlockIds,
                Set<Integer> uninitializedConstructorBlocks,
                List<String> structuralIssues
        ) {
            this.blockTryRegions = Collections.unmodifiableMap(blockTryRegions);
            this.catchHandlerBlockIds = Collections.unmodifiableSet(catchHandlerBlockIds);
            this.uninitializedConstructorBlocks = Collections.unmodifiableSet(uninitializedConstructorBlocks);
            this.structuralIssues = Collections.unmodifiableList(structuralIssues);
        }

        public List<TryRegion> getTryRegionsForBlock(int blockId) {
            return blockTryRegions.getOrDefault(blockId, List.of());
        }

        public boolean isBlockProtectedByTry(int blockId) {
            return !getTryRegionsForBlock(blockId).isEmpty();
        }

        public Set<Integer> getCatchHandlerBlockIds() {
            return catchHandlerBlockIds;
        }

        public Set<Integer> getUninitializedConstructorBlocks() {
            return uninitializedConstructorBlocks;
        }

        public boolean isInUninitializedConstructorPrefix(int blockId) {
            return uninitializedConstructorBlocks.contains(blockId);
        }

        public List<String> getStructuralIssues() {
            return structuralIssues;
        }

        public boolean isValid() {
            return structuralIssues.isEmpty();
        }
    }

    /**
     * 对目标方法执行异常表与构造方法初始化区段分析。
     *
     * @param method 目标方法 IR
     * @return 异常分析结果
     */
    public static ExceptionAnalysisResult analyze(MethodIR method) {
        Map<Integer, List<TryRegion>> blockTryMap = new LinkedHashMap<>();
        Set<Integer> handlerBlocks = new LinkedHashSet<>();
        List<String> issues = new ArrayList<>();

        for (BasicBlock block : method.getBasicBlocks()) {
            blockTryMap.put(block.getId(), new ArrayList<>());
        }

        for (int idx = 0; idx < method.getTryRegions().size(); idx++) {
            TryRegion tr = method.getTryRegions().get(idx);
            for (int pid : tr.getProtectedBlockIds()) {
                List<TryRegion> list = blockTryMap.get(pid);
                if (list != null) {
                    list.add(tr);
                } else {
                    issues.add("TryRegion#" + idx + " 引用了不存在的受保护块 BB" + pid);
                }
            }
            boolean seenCatchAll = false;
            Set<String> seenTypes = new LinkedHashSet<>();
            for (CatchHandler ch : tr.getHandlers()) {
                handlerBlocks.add(ch.getHandlerBlockId());
                if (seenCatchAll) {
                    issues.add("TryRegion#" + idx + " 在 catch-all 之后仍存在不可达的异常处理器：" + ch);
                }
                if (ch.isCatchAll()) {
                    seenCatchAll = true;
                } else if (!seenTypes.add(ch.getExceptionType())) {
                    issues.add("TryRegion#" + idx + " 存在重复捕获类型：" + ch.getExceptionType());
                }
                BasicBlock hb = method.getBlockById(ch.getHandlerBlockId());
                if (hb == null) {
                    issues.add("CatchHandler 目标基本块不存在：BB" + ch.getHandlerBlockId());
                }
            }
        }

        for (BasicBlock block : method.getBasicBlocks()) {
            for (int i = 0; i < block.getInstructions().size(); i++) {
                InstructionIR instr = block.getInstructions().get(i);
                if (instr.getOpcode() == Opcode.MOVE_EXCEPTION) {
                    if (i != 0) {
                        issues.add("基本块 BB" + block.getId() + " 中的 move-exception 不在首条指令位置");
                    }
                    if (!handlerBlocks.contains(block.getId()) && !block.isCatchHandler()) {
                        issues.add("基本块 BB" + block.getId() + " 包含 move-exception 但不是任何 TryRegion 的异常处理器入口");
                    }
                }
            }
        }

        Set<Integer> uninitCtorBlocks = computeUninitializedConstructorBlocks(method);
        return new ExceptionAnalysisResult(blockTryMap, handlerBlocks, uninitCtorBlocks, issues);
    }

    /**
     * 识别构造方法 &lt;init&gt; 中从入口到完成对 this 调用 super.&lt;init&gt; 或 this.&lt;init&gt; 前涉及的全部基本块。
     */
    private static Set<Integer> computeUninitializedConstructorBlocks(MethodIR method) {
        if (!method.isConstructor() || !method.hasImplementation()) {
            return Set.of();
        }
        ControlFlowGraph cfg = method.getOrBuildCfg();
        if (cfg == null) {
            return Set.of();
        }
        int thisReg = method.getParameterRegisters().isEmpty() ? -1 : method.getParameterRegisters().get(0);
        Set<Integer> uninitBlocks = new LinkedHashSet<>();
        List<Integer> rpo = cfg.computeReversePostOrder();
        boolean initializedOnAllPaths = false;

        for (int blockId : rpo) {
            if (initializedOnAllPaths) {
                break;
            }
            BasicBlock block = cfg.getBlock(blockId);
            if (block == null) {
                continue;
            }
            uninitBlocks.add(blockId);
            for (InstructionIR instr : block.getInstructions()) {
                if ((instr.getOpcode() == Opcode.INVOKE_DIRECT || instr.getOpcode() == Opcode.INVOKE_DIRECT_RANGE)
                        && instr.getReference() instanceof MethodReference mr
                        && "<init>".equals(mr.getName())) {
                    int receiver = instr.isRange() ? instr.getRangeStart()
                            : (instr.getRegisters().isEmpty() ? -1 : instr.getRegisters().get(0));
                    if (receiver == thisReg) {
                        // 当前块本身包含初始化调用，仍保守标记为受保护块；若为入口线性块则其后块不再属于未初始化前缀
                        if (cfg.getPredecessorIds(blockId).size() <= 1 && blockId == cfg.getEntryBlockId()) {
                            initializedOnAllPaths = true;
                        }
                        break;
                    }
                }
            }
        }
        return uninitBlocks;
    }
}
