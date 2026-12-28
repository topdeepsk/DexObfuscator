package io.github.topdeepsk.dexobfuscator.ir.cfg;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import io.github.topdeepsk.dexobfuscator.ir.model.BasicBlock;
import io.github.topdeepsk.dexobfuscator.ir.model.InstructionIR;
import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 控制流图导出器，支持导出标准 Graphviz DOT 与结构化 JSON 格式。
 */
public final class CFGExporter {

    private static final Gson GSON = new GsonBuilder().setPrettyPrinting().disableHtmlEscaping().create();

    private CFGExporter() {
    }

    /**
     * 将方法控制流图导出为 Graphviz DOT 文本。
     *
     * @param method 方法 IR
     * @return DOT 图描述
     */
    public static String toDot(MethodIR method) {
        ControlFlowGraph cfg = method.getOrBuildCfg();
        StringBuilder sb = new StringBuilder();
        sb.append("digraph \"").append(escapeDot(method.getSignature())).append("\" {\n");
        sb.append("  node [shape=box, fontname=\"Consolas\"];\n");
        if (cfg != null) {
            for (BasicBlock block : cfg.getBlocks()) {
                StringBuilder label = new StringBuilder();
                label.append("BB").append(block.getId());
                if (block.isEntry()) label.append(" [入口]");
                if (block.isCatchHandler()) label.append(" [异常入口]");
                if (!block.isReachable()) label.append(" [不可达]");
                label.append("\\l");
                for (InstructionIR instr : block.getInstructions()) {
                    label.append(escapeDot(instr.toReadableString())).append("\\l");
                }
                sb.append("  BB").append(block.getId())
                        .append(" [label=\"").append(label).append("\"");
                if (!block.isReachable()) {
                    sb.append(", style=dashed, color=gray");
                } else if (block.isCatchHandler()) {
                    sb.append(", color=red");
                }
                sb.append("];\n");
            }
            for (ControlFlowEdge edge : cfg.getAllEdges()) {
                sb.append("  BB").append(edge.getSourceBlockId())
                        .append(" -> BB").append(edge.getTargetBlockId())
                        .append(" [label=\"").append(escapeDot(edge.getType().name()
                                + (edge.getLabel().isEmpty() ? "" : ": " + edge.getLabel()))).append("\"");
                if (edge.isExceptionEdge()) {
                    sb.append(", style=dashed, color=red");
                }
                sb.append("];\n");
            }
        }
        sb.append("}\n");
        return sb.toString();
    }

    /**
     * 将方法控制流图导出为结构化 JSON 文本。
     *
     * @param method 方法 IR
     * @return JSON 文本
     */
    public static String toJson(MethodIR method) {
        ControlFlowGraph cfg = method.getOrBuildCfg();
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("methodSignature", method.getSignature());
        root.put("registerCount", method.getRegisterCount());
        root.put("parameterRegisterCount", method.getParameterRegisterCount());
        root.put("entryBlockId", cfg == null ? -1 : cfg.getEntryBlockId());

        List<Map<String, Object>> blockNodes = new ArrayList<>();
        if (cfg != null) {
            for (BasicBlock b : cfg.getBlocks()) {
                Map<String, Object> node = new LinkedHashMap<>();
                node.put("id", b.getId());
                node.put("entry", b.isEntry());
                node.put("catchHandler", b.isCatchHandler());
                node.put("reachable", b.isReachable());
                List<String> instrTexts = new ArrayList<>();
                for (InstructionIR instr : b.getInstructions()) {
                    instrTexts.add(instr.toReadableString());
                }
                node.put("instructions", instrTexts);
                blockNodes.add(node);
            }
        }
        root.put("blocks", blockNodes);

        List<Map<String, Object>> edgeNodes = new ArrayList<>();
        if (cfg != null) {
            for (ControlFlowEdge e : cfg.getAllEdges()) {
                Map<String, Object> edgeMap = new LinkedHashMap<>();
                edgeMap.put("source", e.getSourceBlockId());
                edgeMap.put("target", e.getTargetBlockId());
                edgeMap.put("type", e.getType().name());
                edgeMap.put("label", e.getLabel());
                edgeNodes.add(edgeMap);
            }
        }
        root.put("edges", edgeNodes);
        return GSON.toJson(root);
    }

    private static String escapeDot(String text) {
        return text.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n");
    }
}
