package io.github.topdeepsk.dexobfuscator.ir.semantics;

import com.android.tools.smali.dexlib2.Opcode;

import java.util.Collections;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 全量 Dalvik Opcode 语义分类器，精确区分寄存器读写方向、宽类型及异常/控制流副作用，
 * 绝不错误假设首操作数寄存器总是写入目标。
 */
public final class InstructionClassifier {

    private static final Map<Opcode, OpcodeInfo> TABLE = buildTable();

    private InstructionClassifier() {
    }

    /**
     * 查询指定 Opcode 的完整语义信息。
     *
     * @param opcode Dalvik Opcode
     * @return OpcodeInfo（对未知或优化私有指令返回保守安全描述）
     */
    public static OpcodeInfo classify(Opcode opcode) {
        if (opcode == null) {
            return unknownInfo(null);
        }
        OpcodeInfo info = TABLE.get(opcode);
        return info != null ? info : unknownInfo(opcode);
    }

    /**
     * 获取全量标准 Opcode 的语义映射表。
     *
     * @return 不可变映射表
     */
    public static Map<Opcode, OpcodeInfo> getAllOpcodeInfos() {
        return TABLE;
    }

    /**
     * 生成标准 Opcode 覆盖率报告摘要。
     *
     * @return 覆盖率数据对象
     */
    public static OpcodeCoverageReport generateStandardCoverageReport() {
        int totalStandard = 0;
        int supportedStandard = 0;
        Map<String, Integer> categoryCounts = new LinkedHashMap<>();
        for (Opcode op : Opcode.values()) {
            if (op.odexOnly()) {
                continue;
            }
            totalStandard++;
            OpcodeInfo info = classify(op);
            if (info.isSupported()) {
                supportedStandard++;
            }
            categoryCounts.merge(info.getCategory().name(), 1, Integer::sum);
        }
        return new OpcodeCoverageReport(totalStandard, supportedStandard, categoryCounts);
    }

    /**
     * Opcode 覆盖率统计报告模型。
     */
    public static final class OpcodeCoverageReport {
        private final int totalStandardOpcodes;
        private final int supportedStandardOpcodes;
        private final Map<String, Integer> categoryDistribution;

        public OpcodeCoverageReport(int totalStandardOpcodes, int supportedStandardOpcodes, Map<String, Integer> categoryDistribution) {
            this.totalStandardOpcodes = totalStandardOpcodes;
            this.supportedStandardOpcodes = supportedStandardOpcodes;
            this.categoryDistribution = Collections.unmodifiableMap(categoryDistribution);
        }

        public int getTotalStandardOpcodes() {
            return totalStandardOpcodes;
        }

        public int getSupportedStandardOpcodes() {
            return supportedStandardOpcodes;
        }

        public double getCoveragePercent() {
            return totalStandardOpcodes == 0 ? 100.0 : (supportedStandardOpcodes * 100.0) / totalStandardOpcodes;
        }

        public Map<String, Integer> getCategoryDistribution() {
            return categoryDistribution;
        }
    }

    private static Map<Opcode, OpcodeInfo> buildTable() {
        EnumMap<Opcode, OpcodeInfo> map = new EnumMap<>(Opcode.class);
        for (Opcode op : Opcode.values()) {
            map.put(op, buildInfo(op));
        }
        return Collections.unmodifiableMap(map);
    }

    private static OpcodeInfo buildInfo(Opcode op) {
        if (op.odexOnly()) {
            return unknownInfo(op);
        }
        InstructionFormatInfo fmt = InstructionFormatInfo.fromFormat(op.format);
        boolean canThrow = op.canThrow();
        boolean canContinue = op.canContinue();
        boolean setsResult = op.setsResult();
        boolean setsRegA = op.setsRegister();
        boolean wideA = op.setsWideRegister();

        InstructionCategory category = determineCategory(op);
        boolean readsRegA = determineReadsRegisterA(op, category);
        boolean wideB = determineRegisterBWide(op, category);
        boolean wideC = determineRegisterCWide(op, category);

        boolean isBranch = category == InstructionCategory.GOTO
                || category == InstructionCategory.CONDITIONAL_BRANCH
                || category == InstructionCategory.SWITCH;
        boolean isTerminator = isBranch
                || category == InstructionCategory.RETURN
                || category == InstructionCategory.THROW;
        boolean readsResult = category == InstructionCategory.MOVE_RESULT;
        boolean readsException = category == InstructionCategory.MOVE_EXCEPTION;
        boolean modifiesHeap = category == InstructionCategory.ARRAY_PUT
                || category == InstructionCategory.INSTANCE_PUT
                || category == InstructionCategory.STATIC_PUT
                || category == InstructionCategory.FILL_ARRAY_DATA
                || category == InstructionCategory.INVOKE;
        boolean readsHeap = category == InstructionCategory.ARRAY_GET
                || category == InstructionCategory.INSTANCE_GET
                || category == InstructionCategory.STATIC_GET
                || category == InstructionCategory.ARRAY_LENGTH
                || category == InstructionCategory.INVOKE;
        boolean isMonitor = category == InstructionCategory.MONITOR;
        boolean isInvoke = category == InstructionCategory.INVOKE || category == InstructionCategory.FILLED_NEW_ARRAY;

        // 修正宽读取指令（如 return-wide / aput-wide / iput-wide / sput-wide / move-wide）
        if (op == Opcode.RETURN_WIDE || op == Opcode.APUT_WIDE || op == Opcode.IPUT_WIDE || op == Opcode.SPUT_WIDE) {
            wideA = true;
        }
        if (category == InstructionCategory.BINARY_OP_2ADDR && isLongOrDoubleOp(op)) {
            wideA = true;
            wideB = true;
        }
        if (op == Opcode.SHL_LONG_2ADDR || op == Opcode.SHR_LONG_2ADDR || op == Opcode.USHR_LONG_2ADDR) {
            wideA = true;
            wideB = false;
        }

        InstructionEffect effect = new InstructionEffect(
                canThrow, canContinue, isBranch, isTerminator,
                setsResult, readsResult, readsException,
                modifiesHeap, readsHeap, isMonitor, isInvoke
        );
        boolean supported = category != InstructionCategory.UNKNOWN;
        return new OpcodeInfo(op, category, fmt, effect, setsRegA, readsRegA, wideA, wideB, wideC, supported);
    }

    private static InstructionCategory determineCategory(Opcode op) {
        String name = op.name;
        if (op == Opcode.NOP) {
            return InstructionCategory.NOP;
        }
        if (op == Opcode.PACKED_SWITCH_PAYLOAD || op == Opcode.SPARSE_SWITCH_PAYLOAD || op == Opcode.ARRAY_PAYLOAD) {
            return InstructionCategory.PAYLOAD;
        }
        if (name.startsWith("move-result")) {
            return InstructionCategory.MOVE_RESULT;
        }
        if (op == Opcode.MOVE_EXCEPTION) {
            return InstructionCategory.MOVE_EXCEPTION;
        }
        if (name.startsWith("move")) {
            return InstructionCategory.MOVE;
        }
        if (name.startsWith("return")) {
            return InstructionCategory.RETURN;
        }
        if (name.startsWith("const")) {
            return InstructionCategory.CONST;
        }
        if (name.startsWith("monitor-")) {
            return InstructionCategory.MONITOR;
        }
        if (op == Opcode.CHECK_CAST) {
            return InstructionCategory.CHECK_CAST;
        }
        if (op == Opcode.INSTANCE_OF) {
            return InstructionCategory.INSTANCE_OF;
        }
        if (op == Opcode.ARRAY_LENGTH) {
            return InstructionCategory.ARRAY_LENGTH;
        }
        if (op == Opcode.NEW_INSTANCE) {
            return InstructionCategory.NEW_INSTANCE;
        }
        if (op == Opcode.NEW_ARRAY) {
            return InstructionCategory.NEW_ARRAY;
        }
        if (name.startsWith("filled-new-array")) {
            return InstructionCategory.FILLED_NEW_ARRAY;
        }
        if (op == Opcode.FILL_ARRAY_DATA) {
            return InstructionCategory.FILL_ARRAY_DATA;
        }
        if (op == Opcode.THROW) {
            return InstructionCategory.THROW;
        }
        if (name.startsWith("goto")) {
            return InstructionCategory.GOTO;
        }
        if (op == Opcode.PACKED_SWITCH || op == Opcode.SPARSE_SWITCH) {
            return InstructionCategory.SWITCH;
        }
        if (name.startsWith("cmp")) {
            return InstructionCategory.COMPARE;
        }
        if (name.startsWith("if-")) {
            return InstructionCategory.CONDITIONAL_BRANCH;
        }
        if (name.startsWith("aget")) {
            return InstructionCategory.ARRAY_GET;
        }
        if (name.startsWith("aput")) {
            return InstructionCategory.ARRAY_PUT;
        }
        if (name.startsWith("iget")) {
            return InstructionCategory.INSTANCE_GET;
        }
        if (name.startsWith("iput")) {
            return InstructionCategory.INSTANCE_PUT;
        }
        if (name.startsWith("sget")) {
            return InstructionCategory.STATIC_GET;
        }
        if (name.startsWith("sput")) {
            return InstructionCategory.STATIC_PUT;
        }
        if (name.startsWith("invoke-")) {
            return InstructionCategory.INVOKE;
        }
        if (name.endsWith("/2addr")) {
            return InstructionCategory.BINARY_OP_2ADDR;
        }
        if (name.contains("/lit")) {
            return InstructionCategory.BINARY_OP_LIT;
        }
        if (name.startsWith("neg-") || name.startsWith("not-") || name.contains("-to-")) {
            return InstructionCategory.UNARY_OP;
        }
        if (name.startsWith("add-") || name.startsWith("sub-") || name.startsWith("mul-")
                || name.startsWith("div-") || name.startsWith("rem-") || name.startsWith("and-")
                || name.startsWith("or-") || name.startsWith("xor-") || name.startsWith("shl-")
                || name.startsWith("shr-") || name.startsWith("ushr-")) {
            return InstructionCategory.BINARY_OP;
        }
        return InstructionCategory.UNKNOWN;
    }

    private static boolean determineReadsRegisterA(Opcode op, InstructionCategory category) {
        return switch (category) {
            case BINARY_OP_2ADDR, RETURN, MONITOR, CHECK_CAST, FILL_ARRAY_DATA,
                    THROW, SWITCH, CONDITIONAL_BRANCH, ARRAY_PUT, INSTANCE_PUT,
                    STATIC_PUT, INVOKE, FILLED_NEW_ARRAY -> op != Opcode.RETURN_VOID;
            default -> false;
        };
    }

    private static boolean determineRegisterBWide(Opcode op, InstructionCategory category) {
        if (op == Opcode.MOVE_WIDE || op == Opcode.MOVE_WIDE_FROM16 || op == Opcode.MOVE_WIDE_16) {
            return true;
        }
        if (op == Opcode.CMP_LONG || op == Opcode.CMPL_DOUBLE || op == Opcode.CMPG_DOUBLE) {
            return true;
        }
        if (category == InstructionCategory.UNARY_OP) {
            String n = op.name;
            return n.startsWith("neg-long") || n.startsWith("not-long") || n.startsWith("neg-double")
                    || n.startsWith("long-to-") || n.startsWith("double-to-");
        }
        if (category == InstructionCategory.BINARY_OP) {
            return isLongOrDoubleOp(op);
        }
        return false;
    }

    private static boolean determineRegisterCWide(Opcode op, InstructionCategory category) {
        if (op == Opcode.CMP_LONG || op == Opcode.CMPL_DOUBLE || op == Opcode.CMPG_DOUBLE) {
            return true;
        }
        if (category == InstructionCategory.BINARY_OP) {
            if (op == Opcode.SHL_LONG || op == Opcode.SHR_LONG || op == Opcode.USHR_LONG) {
                return false;
            }
            return isLongOrDoubleOp(op);
        }
        return false;
    }

    private static boolean isLongOrDoubleOp(Opcode op) {
        String n = op.name;
        return n.contains("-long") || n.contains("-double");
    }

    private static OpcodeInfo unknownInfo(Opcode op) {
        InstructionEffect conservative = new InstructionEffect(
                true, true, false, false, false, false, false, true, true, false, false
        );
        return new OpcodeInfo(
                op,
                InstructionCategory.UNKNOWN,
                InstructionFormatInfo.fromFormat(op == null ? null : op.format),
                conservative,
                false,
                false,
                false,
                false,
                false,
                false
        );
    }
}
