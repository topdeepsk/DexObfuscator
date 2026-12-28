package io.github.topdeepsk.dexobfuscator.analysis.type;

import com.android.tools.smali.dexlib2.Opcode;
import com.android.tools.smali.dexlib2.analysis.AnalyzedInstruction;
import com.android.tools.smali.dexlib2.analysis.ClassPath;
import com.android.tools.smali.dexlib2.analysis.ClassProvider;
import com.android.tools.smali.dexlib2.analysis.DexClassProvider;
import com.android.tools.smali.dexlib2.analysis.MethodAnalyzer;
import com.android.tools.smali.dexlib2.analysis.RegisterType;
import com.android.tools.smali.dexlib2.iface.reference.FieldReference;
import com.android.tools.smali.dexlib2.iface.reference.MethodReference;
import com.android.tools.smali.dexlib2.iface.reference.TypeReference;
import io.github.topdeepsk.dexobfuscator.analysis.dataflow.DataFlowProblem;
import io.github.topdeepsk.dexobfuscator.analysis.dataflow.DataFlowSolver;
import io.github.topdeepsk.dexobfuscator.core.util.DexTypeUtils;
import io.github.topdeepsk.dexobfuscator.frontend.DexApplication;
import io.github.topdeepsk.dexobfuscator.frontend.DexClassInfo;
import io.github.topdeepsk.dexobfuscator.frontend.DexUnit;
import io.github.topdeepsk.dexobfuscator.ir.cfg.ControlFlowGraph;
import io.github.topdeepsk.dexobfuscator.ir.model.BasicBlock;
import io.github.topdeepsk.dexobfuscator.ir.model.CatchHandler;
import io.github.topdeepsk.dexobfuscator.ir.model.FusedInvoke;
import io.github.topdeepsk.dexobfuscator.ir.model.InstructionIR;
import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;
import io.github.topdeepsk.dexobfuscator.ir.model.TryRegion;
import io.github.topdeepsk.dexobfuscator.ir.semantics.InstructionCategory;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Dalvik 类型分析引擎：
 * 1. 优先复用并封装 Google smali-dexlib2 内置的 ClassPath / MethodAnalyzer / RegisterType 获取精确原始字节码类型；
 * 2. 同时提供基于自定义 IR 与 CFG 的通用不动点类型推理，在 IR 被混淆 Pass 改写后无需回写 DEX 即可实时重算精确类型状态。
 */
public final class TypeAnalyzer {

    private final ClassPath dexlibClassPath;
    private final TypeMerger typeMerger;

    public TypeAnalyzer(DexApplication app) {
        this.dexlibClassPath = buildClassPath(app);
        Map<String, String> superMap = new LinkedHashMap<>();
        if (app != null) {
            for (DexClassInfo cls : app.getAllClasses()) {
                if (cls.getSuperclass() != null) {
                    superMap.put(cls.getType(), cls.getSuperclass());
                }
            }
        }
        this.typeMerger = new TypeMerger(superMap);
    }

    /**
     * 使用 dexlib2 MethodAnalyzer 对未修改的原始方法执行类型分析，并与 IR 指令对齐；
     * 若方法已被 IR 修改或无原始 Method 备份，自动回退至基于 CFG 的 IR 不动点类型分析。
     *
     * @param method           目标方法 IR
     * @param preferDexlib2    是否优先使用 dexlib2 原始分析结果（仅在未改写 IR 时有效）
     * @return 方法类型分析结果
     */
    public TypeAnalysisResult analyze(MethodIR method, boolean preferDexlib2) {
        if (!method.hasImplementation()) {
            return new TypeAnalysisResult(false, Map.of(), Map.of(), Map.of(), Map.of(), false);
        }
        if (preferDexlib2 && dexlibClassPath != null && method.getRawMethod() != null
                && method.getRawMethod().getImplementation() != null) {
            TypeAnalysisResult dexlibResult = tryAnalyzeWithDexlib2(method);
            if (dexlibResult != null) {
                return dexlibResult;
            }
        }
        return analyzeOnIR(method);
    }

    /**
     * 直接对（可能已被 Pass 改写的）MethodIR 执行 CFG 不动点类型推理。
     *
     * @param method 目标方法 IR
     * @return 类型分析结果
     */
    public TypeAnalysisResult analyzeOnIR(MethodIR method) {
        ControlFlowGraph cfg = method.getOrBuildCfg();
        int regSpace = method.getTotalVirtualRegisterSpace();
        Map<Integer, String> catchExceptionTypes = collectCatchHandlerTypes(method);

        DataFlowProblem<TypeEnvironment> problem = new DataFlowProblem<>() {
            @Override
            public Direction getDirection() {
                return Direction.FORWARD;
            }

            @Override
            public TypeEnvironment createBoundaryValue() {
                return buildEntryEnvironment(method, regSpace);
            }

            @Override
            public TypeEnvironment createInitialValue() {
                return new TypeEnvironment(regSpace);
            }

            @Override
            public TypeEnvironment meet(TypeEnvironment left, TypeEnvironment right) {
                return left.merge(right, typeMerger);
            }

            @Override
            public TypeEnvironment transfer(BasicBlock block, TypeEnvironment input) {
                TypeEnvironment env = input.copy();
                String excType = catchExceptionTypes.get(block.getId());
                for (InstructionIR instr : block.getInstructions()) {
                    applyTransfer(instr, env, excType);
                }
                return env;
            }
        };

        DataFlowSolver.DataFlowResult<TypeEnvironment> solved = DataFlowSolver.solve(cfg, problem);
        Map<String, TypeEnvironment> preMap = new LinkedHashMap<>();
        Map<String, TypeEnvironment> postMap = new LinkedHashMap<>();
        boolean hasConflicts = false;

        for (BasicBlock block : method.getBasicBlocks()) {
            TypeEnvironment env = solved.getIn(block.getId());
            env = env == null ? new TypeEnvironment(regSpace) : env.copy();
            String excType = catchExceptionTypes.get(block.getId());
            for (int i = 0; i < block.getInstructions().size(); i++) {
                InstructionIR instr = block.getInstructions().get(i);
                String key = TypeAnalysisResult.instructionKey(block.getId(), i);
                preMap.put(key, env.copy());
                applyTransfer(instr, env, excType);
                postMap.put(key, env.copy());
                for (int r = 0; r < env.size(); r++) {
                    if (env.get(r).isConflict()) {
                        hasConflicts = true;
                    }
                }
            }
        }

        return new TypeAnalysisResult(false, solved.getInStates(), solved.getOutStates(), preMap, postMap, hasConflicts);
    }

    private TypeAnalysisResult tryAnalyzeWithDexlib2(MethodIR method) {
        try {
            MethodAnalyzer analyzer = new MethodAnalyzer(dexlibClassPath, method.getRawMethod(), null, false);
            if (analyzer.getAnalysisException() != null) {
                return null;
            }
            Map<Integer, AnalyzedInstruction> byOffset = new LinkedHashMap<>();
            for (AnalyzedInstruction ai : analyzer.getAnalyzedInstructions()) {
                int addr = analyzer.getInstructionAddress(ai);
                byOffset.put(addr, ai);
            }

            int regSpace = method.getTotalVirtualRegisterSpace();
            Map<Integer, TypeEnvironment> blockIn = new LinkedHashMap<>();
            Map<Integer, TypeEnvironment> blockOut = new LinkedHashMap<>();
            Map<String, TypeEnvironment> preMap = new LinkedHashMap<>();
            Map<String, TypeEnvironment> postMap = new LinkedHashMap<>();
            boolean hasConflicts = false;

            for (BasicBlock block : method.getBasicBlocks()) {
                TypeEnvironment firstPre = null;
                TypeEnvironment lastPost = null;
                for (int i = 0; i < block.getInstructions().size(); i++) {
                    InstructionIR instr = block.getInstructions().get(i);
                    AnalyzedInstruction ai = byOffset.get(instr.getOriginalCodeOffset());
                    if (ai == null) {
                        return null;
                    }
                    TypeEnvironment pre = convertEnvironment(ai, true, regSpace);
                    AnalyzedInstruction postAi = ai;
                    if (instr.hasFusedMoveResult()) {
                        AnalyzedInstruction fusedAi = byOffset.get(instr.getFusedMoveResult().getOriginalMoveResultOffset());
                        if (fusedAi != null) {
                            postAi = fusedAi;
                        }
                    }
                    TypeEnvironment post = convertEnvironment(postAi, false, regSpace);
                    String key = TypeAnalysisResult.instructionKey(block.getId(), i);
                    preMap.put(key, pre);
                    postMap.put(key, post);
                    if (firstPre == null) firstPre = pre;
                    lastPost = post;
                    for (int r = 0; r < post.size(); r++) {
                        if (post.get(r).isConflict()) hasConflicts = true;
                    }
                }
                blockIn.put(block.getId(), firstPre == null ? new TypeEnvironment(regSpace) : firstPre);
                blockOut.put(block.getId(), lastPost == null ? new TypeEnvironment(regSpace) : lastPost);
            }
            return new TypeAnalysisResult(true, blockIn, blockOut, preMap, postMap, hasConflicts);
        } catch (RuntimeException ex) {
            return null;
        }
    }

    private TypeEnvironment convertEnvironment(AnalyzedInstruction ai, boolean pre, int regSpace) {
        TypeEnvironment env = new TypeEnvironment(regSpace);
        int count = Math.min(regSpace, ai.getRegisterCount());
        for (int r = 0; r < count; r++) {
            RegisterType rt = pre ? ai.getPreInstructionRegisterType(r) : ai.getPostInstructionRegisterType(r);
            env.set(r, convertRegisterType(rt));
        }
        return env;
    }

    private TypeState convertRegisterType(RegisterType rt) {
        if (rt == null) {
            return TypeState.UNKNOWN;
        }
        String typeDesc = rt.type == null ? "Ljava/lang/Object;" : rt.type.getType();
        return switch (rt.category) {
            case RegisterType.UNKNOWN, RegisterType.UNINIT -> TypeState.UNKNOWN;
            case RegisterType.NULL -> TypeState.ZERO;
            case RegisterType.ONE, RegisterType.BOOLEAN -> TypeState.BOOLEAN;
            case RegisterType.BYTE, RegisterType.POS_BYTE -> TypeState.BYTE;
            case RegisterType.CHAR -> TypeState.CHAR;
            case RegisterType.SHORT, RegisterType.POS_SHORT -> TypeState.SHORT;
            case RegisterType.INTEGER -> TypeState.INT;
            case RegisterType.FLOAT -> TypeState.FLOAT;
            case RegisterType.LONG_LO -> TypeState.LONG;
            case RegisterType.LONG_HI -> TypeState.LONG_HI;
            case RegisterType.DOUBLE_LO -> TypeState.DOUBLE;
            case RegisterType.DOUBLE_HI -> TypeState.DOUBLE_HI;
            case RegisterType.REFERENCE -> TypeState.reference(typeDesc);
            case RegisterType.UNINIT_REF -> TypeState.uninitializedRef(typeDesc);
            case RegisterType.UNINIT_THIS -> TypeState.uninitializedThis(typeDesc);
            case RegisterType.CONFLICTED -> TypeState.CONFLICT;
            default -> TypeState.UNKNOWN;
        };
    }

    private static ClassPath buildClassPath(DexApplication app) {
        if (app == null || app.getUnits().isEmpty()) {
            return null;
        }
        List<ClassProvider> providers = new ArrayList<>();
        for (DexUnit unit : app.getUnits()) {
            if (unit.getRawDexFile() != null) {
                providers.add(new DexClassProvider(unit.getRawDexFile()));
            }
        }
        if (providers.isEmpty()) {
            return null;
        }
        return new ClassPath(providers, false, ClassPath.NOT_ART);
    }

    private static TypeEnvironment buildEntryEnvironment(MethodIR method, int regSpace) {
        TypeEnvironment env = new TypeEnvironment(regSpace);
        List<Integer> paramRegs = method.getParameterRegisters();
        int cursor = 0;
        if (!method.isStatic() && cursor < paramRegs.size()) {
            int thisReg = paramRegs.get(cursor++);
            if (method.isConstructor()) {
                env.set(thisReg, TypeState.uninitializedThis(method.getDefiningClass()));
            } else {
                env.set(thisReg, TypeState.reference(method.getDefiningClass()));
            }
        }
        for (String paramType : method.getParameterTypes()) {
            if (cursor >= paramRegs.size()) {
                break;
            }
            int reg = paramRegs.get(cursor);
            TypeState state = TypeState.fromDescriptor(paramType);
            if (DexTypeUtils.isWideType(paramType)) {
                env.setWide(reg, state);
                cursor += 2;
            } else {
                env.set(reg, state);
                cursor += 1;
            }
        }
        return env;
    }

    private static Map<Integer, String> collectCatchHandlerTypes(MethodIR method) {
        Map<Integer, String> result = new LinkedHashMap<>();
        for (TryRegion tr : method.getTryRegions()) {
            for (CatchHandler ch : tr.getHandlers()) {
                String type = ch.isCatchAll() ? "Ljava/lang/Throwable;" : ch.getExceptionType();
                result.merge(ch.getHandlerBlockId(), type, (oldT, newT) -> oldT.equals(newT) ? oldT : "Ljava/lang/Throwable;");
            }
        }
        return result;
    }

    private void applyTransfer(InstructionIR instr, TypeEnvironment env, String catchExceptionType) {
        Opcode op = instr.getOpcode();
        InstructionCategory cat = instr.getOpcodeInfo().getCategory();
        List<Integer> regs = instr.getRegisters();

        switch (cat) {
            case MOVE -> {
                if (regs.size() >= 2) {
                    int dst = regs.get(0);
                    int src = regs.get(1);
                    if (op.name.startsWith("move-wide")) {
                        env.setWide(dst, env.get(src));
                    } else {
                        env.set(dst, env.get(src));
                    }
                }
            }
            case MOVE_EXCEPTION -> {
                if (!regs.isEmpty()) {
                    env.set(regs.get(0), TypeState.reference(catchExceptionType == null ? "Ljava/lang/Throwable;" : catchExceptionType));
                }
            }
            case CONST -> {
                if (!regs.isEmpty()) {
                    int dst = regs.get(0);
                    if (op == Opcode.CONST_STRING || op == Opcode.CONST_STRING_JUMBO) {
                        env.set(dst, TypeState.reference("Ljava/lang/String;"));
                    } else if (op == Opcode.CONST_CLASS) {
                        env.set(dst, TypeState.reference("Ljava/lang/Class;"));
                    } else if (op.name.startsWith("const-wide")) {
                        env.setWide(dst, TypeState.LONG);
                    } else {
                        // 关键不变量：字面量 0 在 Dalvik 中同时可作 0/false/null，严格标记为 ZERO！
                        if (instr.getNarrowLiteral() == 0 && op != Opcode.CONST_HIGH16) {
                            env.set(dst, TypeState.ZERO);
                        } else if (instr.getNarrowLiteral() == 1) {
                            env.set(dst, TypeState.BOOLEAN);
                        } else {
                            env.set(dst, TypeState.INT);
                        }
                    }
                }
            }
            case NEW_INSTANCE -> {
                if (!regs.isEmpty() && instr.getReference() instanceof TypeReference tr) {
                    env.set(regs.get(0), TypeState.uninitializedRef(tr.getType()));
                }
            }
            case NEW_ARRAY -> {
                if (!regs.isEmpty() && instr.getReference() instanceof TypeReference tr) {
                    env.set(regs.get(0), TypeState.reference(tr.getType()));
                }
            }
            case CHECK_CAST -> {
                if (!regs.isEmpty() && instr.getReference() instanceof TypeReference tr) {
                    env.set(regs.get(0), TypeState.reference(tr.getType()));
                }
            }
            case INSTANCE_OF, ARRAY_LENGTH, COMPARE -> {
                if (!regs.isEmpty()) {
                    env.set(regs.get(0), TypeState.INT);
                }
            }
            case ARRAY_GET -> {
                if (!regs.isEmpty()) {
                    int dst = regs.get(0);
                    String arrDesc = null;
                    if (regs.size() >= 2) {
                        TypeState arrSt = env.get(regs.get(1));
                        if (arrSt != null) {
                            arrDesc = arrSt.getReferenceDescriptor();
                        }
                    }
                    if (op == Opcode.AGET_WIDE) {
                        env.setWide(dst, "[D".equals(arrDesc) ? TypeState.DOUBLE : TypeState.LONG);
                    } else if (op == Opcode.AGET_OBJECT) {
                        if (arrDesc != null && arrDesc.startsWith("[") && arrDesc.length() > 1) {
                            env.set(dst, TypeState.fromDescriptor(arrDesc.substring(1)));
                        } else {
                            env.set(dst, TypeState.OBJECT);
                        }
                    } else if (op == Opcode.AGET_BOOLEAN) env.set(dst, TypeState.BOOLEAN);
                    else if (op == Opcode.AGET_BYTE) env.set(dst, TypeState.BYTE);
                    else if (op == Opcode.AGET_CHAR) env.set(dst, TypeState.CHAR);
                    else if (op == Opcode.AGET_SHORT) env.set(dst, TypeState.SHORT);
                    else env.set(dst, "[F".equals(arrDesc) ? TypeState.FLOAT : TypeState.INT);
                }
            }
            case INSTANCE_GET, STATIC_GET -> {
                if (!regs.isEmpty()) {
                    int dst = regs.get(0);
                    String desc = (instr.getReference() instanceof FieldReference fr) ? fr.getType() : null;
                    TypeState ts = desc != null ? TypeState.fromDescriptor(desc)
                            : (op.name.contains("wide") ? TypeState.LONG : (op.name.contains("object") ? TypeState.OBJECT : TypeState.INT));
                    if (ts.isWideLow()) env.setWide(dst, ts);
                    else env.set(dst, ts);
                }
            }
            case UNARY_OP, BINARY_OP, BINARY_OP_2ADDR, BINARY_OP_LIT -> {
                if (!regs.isEmpty()) {
                    int dst = regs.get(0);
                    TypeState outType = inferArithmeticResultType(op);
                    if (outType.isWideLow()) env.setWide(dst, outType);
                    else env.set(dst, outType);
                }
            }
            case INVOKE, FILLED_NEW_ARRAY -> {
                // 处理构造方法 <init> 初始化完成后的未初始化引用转正
                if (instr.getReference() instanceof MethodReference mr && "<init>".equals(mr.getName())) {
                    int receiver = instr.isRange() ? instr.getRangeStart() : (regs.isEmpty() ? -1 : regs.get(0));
                    if (receiver >= 0 && env.get(receiver).isUninitialized()) {
                        String initType = env.get(receiver).getReferenceDescriptor();
                        TypeState initialized = TypeState.reference(initType);
                        for (int r = 0; r < env.size(); r++) {
                            if (env.get(r).equals(env.get(receiver))) {
                                env.set(r, initialized);
                            }
                        }
                    }
                }
                if (instr.hasFusedMoveResult()) {
                    FusedInvoke fused = instr.getFusedMoveResult();
                    int resReg = fused.getResultRegister();
                    TypeState retType;
                    if (instr.getReference() instanceof MethodReference mr) {
                        retType = TypeState.fromDescriptor(mr.getReturnType());
                    } else if (instr.getReference() instanceof TypeReference tr) {
                        retType = TypeState.reference(tr.getType());
                    } else if (fused.isWideResult()) {
                        retType = TypeState.LONG;
                    } else if (fused.getMoveResultOpcode() == Opcode.MOVE_RESULT_OBJECT) {
                        retType = TypeState.OBJECT;
                    } else {
                        retType = TypeState.INT;
                    }
                    if (retType.isWideLow()) env.setWide(resReg, retType);
                    else env.set(resReg, retType);
                }
            }
            default -> {
                // 分支、写入堆、返回、monitor、throw 不修改目标寄存器类型
            }
        }
    }

    private static TypeState inferArithmeticResultType(Opcode op) {
        String n = op.name;
        if (n.endsWith("-to-long") || (n.contains("-long") && !n.startsWith("long-to-"))) {
            return TypeState.LONG;
        }
        if (n.endsWith("-to-double") || (n.contains("-double") && !n.startsWith("double-to-"))) {
            return TypeState.DOUBLE;
        }
        if (n.endsWith("-to-float") || (n.contains("-float") && !n.startsWith("float-to-"))) {
            return TypeState.FLOAT;
        }
        if (n.endsWith("-to-byte")) return TypeState.BYTE;
        if (n.endsWith("-to-char")) return TypeState.CHAR;
        if (n.endsWith("-to-short")) return TypeState.SHORT;
        return TypeState.INT;
    }
}
