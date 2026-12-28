package io.github.topdeepsk.dexobfuscator.ir.cfg;

import com.android.tools.smali.dexlib2.Opcode;
import io.github.topdeepsk.dexobfuscator.ir.cfg.ControlFlowEdge.EdgeType;
import io.github.topdeepsk.dexobfuscator.ir.model.BasicBlock;
import io.github.topdeepsk.dexobfuscator.ir.model.CatchHandler;
import io.github.topdeepsk.dexobfuscator.ir.model.InstructionIR;
import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;
import io.github.topdeepsk.dexobfuscator.ir.model.SwitchCaseEntry;
import io.github.topdeepsk.dexobfuscator.ir.model.TryRegion;
import io.github.topdeepsk.dexobfuscator.ir.semantics.InstructionCategory;
import io.github.topdeepsk.dexobfuscator.ir.semantics.OpcodeInfo;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * 控制流图构建器，基于 MethodIR 的基本块、分支目标与 TryRegion 构建完整 CFG（含正常边与异常边）。
 */
public final class ControlFlowGraphBuilder {

    private ControlFlowGraphBuilder() {
    }

    /**
     * 基于方法已切分的基本块与异常保护区构建 ControlFlowGraph。
     *
     * @param method 目标方法 IR
     * @return 构建完成的控制流图
     */
    public static ControlFlowGraph buildFromBlocks(MethodIR method) {
        List<BasicBlock> blocks = method.getBasicBlocks();
        if (blocks.isEmpty()) {
            return new ControlFlowGraph(-1, List.of(), List.of(), Set.of());
        }

        int entryId = blocks.get(0).getId();
        for (BasicBlock b : blocks) {
            if (b.isEntry()) {
                entryId = b.getId();
                break;
            }
        }

        List<ControlFlowEdge> edges = new ArrayList<>();
        Set<Integer> exits = new LinkedHashSet<>();

        for (int i = 0; i < blocks.size(); i++) {
            BasicBlock block = blocks.get(i);
            BasicBlock nextBlock = (i + 1 < blocks.size()) ? blocks.get(i + 1) : null;
            InstructionIR last = block.getLastInstruction();

            if (last == null) {
                if (nextBlock != null) {
                    edges.add(new ControlFlowEdge(block.getId(), nextBlock.getId(), EdgeType.FALL_THROUGH, "直落"));
                } else {
                    exits.add(block.getId());
                }
            } else {
                OpcodeInfo info = last.getOpcodeInfo();
                InstructionCategory cat = info.getCategory();
                if (cat == InstructionCategory.GOTO) {
                    if (last.getBranchTargetBlockId() >= 0) {
                        edges.add(new ControlFlowEdge(block.getId(), last.getBranchTargetBlockId(), EdgeType.GOTO, "无条件跳转"));
                    }
                } else if (cat == InstructionCategory.CONDITIONAL_BRANCH) {
                    if (last.getBranchTargetBlockId() >= 0) {
                        edges.add(new ControlFlowEdge(block.getId(), last.getBranchTargetBlockId(), EdgeType.IF_TRUE, "条件为真"));
                    }
                    if (nextBlock != null) {
                        edges.add(new ControlFlowEdge(block.getId(), nextBlock.getId(), EdgeType.IF_FALSE, "条件为假"));
                    }
                } else if (cat == InstructionCategory.SWITCH) {
                    for (SwitchCaseEntry sc : last.getSwitchCases()) {
                        edges.add(new ControlFlowEdge(block.getId(), sc.getTargetBlockId(), EdgeType.SWITCH_CASE, "case " + sc.getKey()));
                    }
                    if (nextBlock != null) {
                        edges.add(new ControlFlowEdge(block.getId(), nextBlock.getId(), EdgeType.SWITCH_DEFAULT, "default"));
                    }
                } else if (cat == InstructionCategory.RETURN) {
                    exits.add(block.getId());
                } else if (cat == InstructionCategory.THROW) {
                    // 若存在匹配的 TryRegion 则由下方异常边连出；同时视为潜在异常出口
                    if (!hasTryProtection(method, block.getId())) {
                        exits.add(block.getId());
                    }
                } else {
                    if (nextBlock != null) {
                        edges.add(new ControlFlowEdge(block.getId(), nextBlock.getId(), EdgeType.FALL_THROUGH, "顺序执行"));
                    } else {
                        exits.add(block.getId());
                    }
                }
            }

            // 扫描块内可能抛出异常的指令并连接对应 TryRegion 的 CatchHandler
            if (blockCanThrow(block)) {
                Set<Integer> addedHandlers = new LinkedHashSet<>();
                for (TryRegion tr : method.getTryRegions()) {
                    if (tr.protectsBlock(block.getId())) {
                        for (CatchHandler ch : tr.getHandlers()) {
                            if (addedHandlers.add(ch.getHandlerBlockId())) {
                                String label = ch.isCatchAll() ? "catch-all" : ch.getExceptionType();
                                edges.add(new ControlFlowEdge(block.getId(), ch.getHandlerBlockId(), EdgeType.EXCEPTION, label));
                            }
                        }
                    }
                }
            }
        }

        return new ControlFlowGraph(entryId, blocks, edges, exits);
    }

    private static boolean blockCanThrow(BasicBlock block) {
        for (InstructionIR instr : block.getInstructions()) {
            Opcode op = instr.getOpcode();
            if (op == Opcode.THROW || instr.getOpcodeInfo().getEffect().canThrow()) {
                return true;
            }
        }
        return false;
    }

    private static boolean hasTryProtection(MethodIR method, int blockId) {
        for (TryRegion tr : method.getTryRegions()) {
            if (tr.protectsBlock(blockId) && !tr.getHandlers().isEmpty()) {
                return true;
            }
        }
        return false;
    }
}
