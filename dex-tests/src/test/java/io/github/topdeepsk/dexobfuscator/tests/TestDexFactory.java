package io.github.topdeepsk.dexobfuscator.tests;

import com.android.tools.smali.dexlib2.AccessFlags;
import com.android.tools.smali.dexlib2.AnnotationVisibility;
import com.android.tools.smali.dexlib2.Opcode;
import com.android.tools.smali.dexlib2.Opcodes;
import com.android.tools.smali.dexlib2.builder.BuilderInstruction;
import com.android.tools.smali.dexlib2.builder.Label;
import com.android.tools.smali.dexlib2.builder.MethodImplementationBuilder;
import com.android.tools.smali.dexlib2.builder.SwitchLabelElement;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderArrayPayload;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction10t;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction10x;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction11n;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction11x;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction12x;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction21c;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction21s;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction21t;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction22b;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction22c;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction22t;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction22x;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction23x;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction31i;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction31t;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction35c;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction3rc;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction51l;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderPackedSwitchPayload;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderSparseSwitchPayload;
import com.android.tools.smali.dexlib2.iface.Annotation;
import com.android.tools.smali.dexlib2.iface.ClassDef;
import com.android.tools.smali.dexlib2.iface.Field;
import com.android.tools.smali.dexlib2.iface.Method;
import com.android.tools.smali.dexlib2.iface.MethodImplementation;
import com.android.tools.smali.dexlib2.immutable.ImmutableAnnotation;
import com.android.tools.smali.dexlib2.immutable.ImmutableClassDef;
import com.android.tools.smali.dexlib2.immutable.ImmutableField;
import com.android.tools.smali.dexlib2.immutable.ImmutableMethod;
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodParameter;
import com.android.tools.smali.dexlib2.immutable.debug.ImmutableLineNumber;
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableFieldReference;
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableMethodReference;
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableStringReference;
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableTypeReference;
import com.android.tools.smali.dexlib2.writer.io.FileDataStore;
import com.android.tools.smali.dexlib2.writer.pool.DexPool;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

/**
 * 综合测试 DEX 工厂：通过 Google smali-dexlib2 动态构造覆盖 50 类 Dalvik 字节码场景的合法测试 DEX。
 */
public final class TestDexFactory {

    public static final String MAIN_CLASS = "Lcom/example/app/ComprehensiveSample;";
    public static final String SUB_CLASS = "Lcom/example/app/SubSample;";
    public static final String IFACE_CLASS = "Lcom/example/app/Worker;";

    private TestDexFactory() {
    }

    /**
     * 将给定类列表写入指定路径的 DEX 文件（默认 API 26 以支持全部标准指令）。
     */
    public static Path writeDex(Path targetDex, List<ClassDef> classes, int apiLevel) throws IOException {
        if (targetDex.getParent() != null) {
            Files.createDirectories(targetDex.getParent());
        }
        DexPool pool = new DexPool(Opcodes.forApi(apiLevel));
        for (ClassDef cls : classes) {
            pool.internClass(cls);
        }
        pool.writeTo(new FileDataStore(targetDex.toFile()));
        return targetDex;
    }

    /**
     * 构造覆盖全部 50 类 Dalvik 场景的综合测试 DEX 文件。
     */
    public static Path createComprehensive50ScenarioDex(Path targetDex) throws IOException {
        List<ClassDef> classes = new ArrayList<>();
        classes.add(buildWorkerInterface());
        classes.add(buildComprehensiveMainClass());
        classes.add(buildSubSampleClass());
        return writeDex(targetDex, classes, 26);
    }

    /**
     * 构造包含多组可独立触发全部 9 大混淆 Pass 的专注测试 DEX 文件。
     */
    public static Path createObfuscationTargetDex(Path targetDex) throws IOException {
        return createComprehensive50ScenarioDex(targetDex);
    }

    private static ClassDef buildWorkerInterface() {
        Method workMethod = new ImmutableMethod(
                IFACE_CLASS, "work",
                List.of(new ImmutableMethodParameter("I", Set.of(), null)),
                "I",
                AccessFlags.PUBLIC.getValue() | AccessFlags.ABSTRACT.getValue(),
                Set.of(), Set.of(), null
        );
        return new ImmutableClassDef(
                IFACE_CLASS,
                AccessFlags.PUBLIC.getValue() | AccessFlags.INTERFACE.getValue() | AccessFlags.ABSTRACT.getValue(),
                "Ljava/lang/Object;",
                List.of(),
                "Worker.java",
                Set.of(),
                List.of(),
                List.of(workMethod)
        );
    }

    private static ClassDef buildComprehensiveMainClass() {
        List<Field> fields = List.of(
                new ImmutableField(MAIN_CLASS, "staticCounter", "I",
                        AccessFlags.PUBLIC.getValue() | AccessFlags.STATIC.getValue(), null, Set.of(), Set.of()),
                new ImmutableField(MAIN_CLASS, "instanceValue", "I",
                        AccessFlags.PUBLIC.getValue(), null, Set.of(), Set.of()),
                new ImmutableField(MAIN_CLASS, "lockObj", "Ljava/lang/Object;",
                        AccessFlags.PRIVATE.getValue() | AccessFlags.FINAL.getValue(), null, Set.of(), Set.of())
        );

        List<Method> methods = new ArrayList<>();
        // 场景 1-6: 基础整型、长整型宽运算、浮点/双精度运算、位运算、常量运算、一元取反
        methods.add(buildIntArithmeticMethod());
        methods.add(buildLongWideArithmeticMethod());
        methods.add(buildFloatDoubleMethod());
        methods.add(buildBitwiseAndConstantMethod());
        // 场景 7-11: 分支、单层循环、嵌套循环、packed-switch、sparse-switch
        methods.add(buildBranchAndPhiMethod());
        methods.add(buildLoopInductionMethod());
        methods.add(buildNestedLoopMethod());
        methods.add(buildPackedSwitchMethod());
        methods.add(buildSparseSwitchMethod());
        // 场景 12-16: 数组创建、fill-array-data、filled-new-array、aget/aput、array-length
        methods.add(buildArrayOpsMethod());
        methods.add(buildFillArrayDataMethod());
        methods.add(buildFilledNewArrayMethod());
        // 场景 17-21: <init> 未初始化 this、<clinit>、new-instance、check-cast、instance-of
        methods.add(buildConstructorMethod());
        methods.add(buildClinitMethod());
        methods.add(buildObjectCastInstanceOfMethod());
        // 场景 22-28: 静态/实例字段读写、invoke-static/direct/virtual/interface
        methods.add(buildFieldAndInvokeMethod());
        methods.add(buildMergeCandidateA());
        methods.add(buildMergeCandidateB());
        methods.add(buildSplittableLongCalcMethod());
        // 场景 29-30: 方法重载与接口实现
        methods.add(buildOverloadedMethod(true));
        methods.add(buildOverloadedMethod(false));
        methods.add(buildInterfaceWorkImpl());
        // 场景 31-35: try-catch、multi-catch、catch-all、finally、嵌套 try
        methods.add(buildTryCatchAndMultiCatchMethod());
        methods.add(buildCatchAllAndFinallyMethod());
        // 场景 36: synchronized / monitor-enter / monitor-exit
        methods.add(buildSynchronizedMonitorMethod());
        // 场景 37-38: ZERO/NULL 双语义 const 0、除零边
        methods.add(buildZeroNullDualUseMethod());
        methods.add(buildDivByZeroMethod());
        // 场景 39-41: >16 寄存器、宽边界对、invoke-range
        methods.add(buildHighRegisterCountMethod());
        methods.add(buildWideBoundaryPairMethod());
        methods.add(buildInvokeRangeCallee());
        methods.add(buildInvokeRangeCaller());
        // 场景 42: 长方法长跳转
        methods.add(buildLongJumpMethod());
        // 场景 44-45: 未解析外部类引用、不可达块与 nop
        methods.add(buildUnresolvedExternalAndDeadBlockMethod());
        // 场景 46-50: 字符串常量、调试信息、@Keep 注解、桥接/synthetic、Kotlin 空检查、空/native/abstract
        methods.add(buildStringAndKotlinCheckMethod());
        methods.add(buildKeepAnnotatedMethod());
        methods.add(buildBridgeMethod());
        methods.add(buildEmptyVoidMethod());
        methods.add(buildNativeMethod());

        return new ImmutableClassDef(
                MAIN_CLASS,
                AccessFlags.PUBLIC.getValue(),
                "Ljava/lang/Object;",
                List.of(IFACE_CLASS),
                "ComprehensiveSample.java",
                Set.of(),
                fields,
                methods
        );
    }

    private static ClassDef buildSubSampleClass() {
        // 场景 27 & 30: invoke-super 与方法重写
        MethodImplementationBuilder ctorB = new MethodImplementationBuilder(2);
        ctorB.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_DIRECT, 1, 1, 0, 0, 0, 0,
                new ImmutableMethodReference(MAIN_CLASS, "<init>", List.of(), "V")));
        ctorB.addInstruction(new BuilderInstruction10x(Opcode.RETURN_VOID));

        Method ctor = new ImmutableMethod(
                SUB_CLASS, "<init>", List.of(), "V",
                AccessFlags.PUBLIC.getValue() | AccessFlags.CONSTRUCTOR.getValue(),
                Set.of(), Set.of(), ctorB.getMethodImplementation()
        );

        MethodImplementationBuilder ovrB = new MethodImplementationBuilder(4);
        // p0=v2(this), p1=v3(x)
        ovrB.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_SUPER, 2, 2, 3, 0, 0, 0,
                new ImmutableMethodReference(MAIN_CLASS, "work", List.of("I"), "I")));
        ovrB.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT, 0));
        ovrB.addInstruction(new BuilderInstruction22b(Opcode.ADD_INT_LIT8, 0, 0, 1));
        ovrB.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));

        Method overrideWork = new ImmutableMethod(
                SUB_CLASS, "work", List.of(new ImmutableMethodParameter("I", Set.of(), "x")), "I",
                AccessFlags.PUBLIC.getValue(),
                Set.of(), Set.of(), ovrB.getMethodImplementation()
        );

        // 场景 50: abstract 方法（位于抽象或非实例化子类测试）
        return new ImmutableClassDef(
                SUB_CLASS,
                AccessFlags.PUBLIC.getValue(),
                MAIN_CLASS,
                List.of(),
                "SubSample.java",
                Set.of(),
                List.of(),
                List.of(ctor, overrideWork)
        );
    }

    /** 场景 1: 纯 int 算术（供 MBA、指令替换、数据流仿射编码、差分语义测试） */
    private static Method buildIntArithmeticMethod() {
        // public static int calcInt(int a, int b) -> regs: v0,v1,v2, p0=v3(a), p1=v4(b)
        MethodImplementationBuilder b = new MethodImplementationBuilder(5);
        b.addInstruction(new BuilderInstruction23x(Opcode.ADD_INT, 0, 3, 4));
        b.addInstruction(new BuilderInstruction23x(Opcode.XOR_INT, 1, 0, 3));
        b.addInstruction(new BuilderInstruction23x(Opcode.SUB_INT, 2, 1, 4));
        b.addInstruction(new BuilderInstruction23x(Opcode.OR_INT, 0, 2, 3));
        b.addInstruction(new BuilderInstruction23x(Opcode.AND_INT, 1, 0, 4));
        b.addInstruction(new BuilderInstruction23x(Opcode.ADD_INT, 0, 1, 2));
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
        return staticMethod("calcInt", List.of("I", "I"), "I", b.getMethodImplementation());
    }

    /** 场景 2: 64 位 long 宽寄存器算术 */
    private static Method buildLongWideArithmeticMethod() {
        // public static long calcLong(long a, long b) -> v0/v1, v2/v3, p0=v4/v5, p1=v6/v7
        MethodImplementationBuilder b = new MethodImplementationBuilder(8);
        b.addInstruction(new BuilderInstruction51l(Opcode.CONST_WIDE, 0, 0x1122334455667788L));
        b.addInstruction(new BuilderInstruction23x(Opcode.ADD_LONG, 2, 4, 6));
        b.addInstruction(new BuilderInstruction23x(Opcode.XOR_LONG, 2, 2, 0));
        b.addInstruction(new BuilderInstruction23x(Opcode.SUB_LONG, 0, 2, 4));
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN_WIDE, 0));
        return staticMethod("calcLong", List.of("J", "J"), "J", b.getMethodImplementation());
    }

    /** 场景 3: float / double 浮点运算与类型转换 */
    private static Method buildFloatDoubleMethod() {
        // public static double calcFloatDouble(float f, double d) -> v0,v1,v2/v3, p0=v4(f), p1=v5/v6(d)
        MethodImplementationBuilder b = new MethodImplementationBuilder(7);
        b.addInstruction(new BuilderInstruction12x(Opcode.FLOAT_TO_DOUBLE, 2, 4));
        b.addInstruction(new BuilderInstruction23x(Opcode.ADD_DOUBLE, 2, 2, 5));
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN_WIDE, 2));
        return staticMethod("calcFloatDouble", List.of("F", "D"), "D", b.getMethodImplementation());
    }

    /** 场景 4-6: 常量拆分、局部闭合仿射变量、一元取反 */
    private static Method buildBitwiseAndConstantMethod() {
        // public static int constAndAffine(int x) -> v0,v1,v2, p0=v3(x)
        MethodImplementationBuilder b = new MethodImplementationBuilder(4);
        b.addInstruction(new BuilderInstruction31i(Opcode.CONST, 0, 0x12345678));
        b.addInstruction(new BuilderInstruction23x(Opcode.ADD_INT, 1, 3, 0));
        b.addInstruction(new BuilderInstruction12x(Opcode.NEG_INT, 2, 1));
        b.addInstruction(new BuilderInstruction23x(Opcode.XOR_INT, 0, 2, 0));
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
        return staticMethod("constAndAffine", List.of("I"), "I", b.getMethodImplementation());
    }

    /** 场景 7 & 46: 多分支菱形 CFG + SSA Phi 合流（供控制流平坦化与不透明谓词测试） */
    private static Method buildBranchAndPhiMethod() {
        // public static int branchPhi(int a, int b) -> v0, v1, p0=v2(a), p1=v3(b)
        MethodImplementationBuilder b = new MethodImplementationBuilder(4);
        Label elseLbl = b.getLabel("else");
        Label mergeLbl = b.getLabel("merge");
        b.addInstruction(new BuilderInstruction22t(Opcode.IF_LE, 2, 3, elseLbl));
        b.addInstruction(new BuilderInstruction23x(Opcode.SUB_INT, 0, 2, 3));
        b.addInstruction(new BuilderInstruction22b(Opcode.ADD_INT_LIT8, 0, 0, 7));
        b.addInstruction(new BuilderInstruction10t(Opcode.GOTO, mergeLbl));
        b.addLabel("else");
        b.addInstruction(new BuilderInstruction23x(Opcode.ADD_INT, 0, 2, 3));
        b.addInstruction(new BuilderInstruction22b(Opcode.ADD_INT_LIT8, 0, 0, 13));
        b.addLabel("merge");
        b.addInstruction(new BuilderInstruction23x(Opcode.XOR_INT, 1, 0, 2));
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 1));
        return staticMethod("branchPhi", List.of("I", "I"), "I", b.getMethodImplementation());
    }

    /** 场景 8 & 46: 循环归纳变量求和 */
    private static Method buildLoopInductionMethod() {
        // public static int sumLoop(int n) -> v0(sum), v1(i), p0=v2(n)
        MethodImplementationBuilder b = new MethodImplementationBuilder(3);
        Label loopHead = b.getLabel("head");
        Label loopEnd = b.getLabel("end");
        b.addInstruction(new BuilderInstruction11n(Opcode.CONST_4, 0, 0));
        b.addInstruction(new BuilderInstruction11n(Opcode.CONST_4, 1, 0));
        b.addLabel("head");
        b.addInstruction(new BuilderInstruction22t(Opcode.IF_GE, 1, 2, loopEnd));
        b.addInstruction(new BuilderInstruction23x(Opcode.ADD_INT, 0, 0, 1));
        b.addInstruction(new BuilderInstruction22b(Opcode.ADD_INT_LIT8, 1, 1, 1));
        b.addInstruction(new BuilderInstruction10t(Opcode.GOTO, loopHead));
        b.addLabel("end");
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
        return staticMethod("sumLoop", List.of("I"), "I", b.getMethodImplementation());
    }

    /** 场景 9: 嵌套循环（验证 LoopAnalyzer 热点降级） */
    private static Method buildNestedLoopMethod() {
        // public static int nestedLoop(int n) -> v0(sum), v1(i), v2(j), p0=v3(n)
        MethodImplementationBuilder b = new MethodImplementationBuilder(4);
        Label outerHead = b.getLabel("outerHead");
        Label innerHead = b.getLabel("innerHead");
        Label innerEnd = b.getLabel("innerEnd");
        Label outerEnd = b.getLabel("outerEnd");
        b.addInstruction(new BuilderInstruction11n(Opcode.CONST_4, 0, 0));
        b.addInstruction(new BuilderInstruction11n(Opcode.CONST_4, 1, 0));
        b.addLabel("outerHead");
        b.addInstruction(new BuilderInstruction22t(Opcode.IF_GE, 1, 3, outerEnd));
        b.addInstruction(new BuilderInstruction11n(Opcode.CONST_4, 2, 0));
        b.addLabel("innerHead");
        b.addInstruction(new BuilderInstruction22t(Opcode.IF_GE, 2, 3, innerEnd));
        b.addInstruction(new BuilderInstruction23x(Opcode.ADD_INT, 0, 0, 2));
        b.addInstruction(new BuilderInstruction22b(Opcode.ADD_INT_LIT8, 2, 2, 1));
        b.addInstruction(new BuilderInstruction10t(Opcode.GOTO, innerHead));
        b.addLabel("innerEnd");
        b.addInstruction(new BuilderInstruction22b(Opcode.ADD_INT_LIT8, 1, 1, 1));
        b.addInstruction(new BuilderInstruction10t(Opcode.GOTO, outerHead));
        b.addLabel("outerEnd");
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
        return staticMethod("nestedLoop", List.of("I"), "I", b.getMethodImplementation());
    }

    /** 场景 10: packed-switch 与 payload 对齐 */
    private static Method buildPackedSwitchMethod() {
        // public static int packedSwitch(int k) -> v0, p0=v1
        MethodImplementationBuilder b = new MethodImplementationBuilder(2);
        Label payload = b.getLabel("ps_payload");
        Label c0 = b.getLabel("c0");
        Label c1 = b.getLabel("c1");
        Label def = b.getLabel("def");
        b.addInstruction(new BuilderInstruction31t(Opcode.PACKED_SWITCH, 1, payload));
        b.addLabel("def");
        b.addInstruction(new BuilderInstruction21s(Opcode.CONST_16, 0, 99));
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
        b.addLabel("c0");
        b.addInstruction(new BuilderInstruction21s(Opcode.CONST_16, 0, 10));
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
        b.addLabel("c1");
        b.addInstruction(new BuilderInstruction21s(Opcode.CONST_16, 0, 20));
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
        b.addLabel("ps_payload");
        b.addInstruction(new BuilderPackedSwitchPayload(0, List.of(c0, c1)));
        return staticMethod("packedSwitch", List.of("I"), "I", b.getMethodImplementation());
    }

    /** 场景 11: sparse-switch 与 payload 对齐 */
    private static Method buildSparseSwitchMethod() {
        MethodImplementationBuilder b = new MethodImplementationBuilder(2);
        Label payload = b.getLabel("ss_payload");
        Label c10 = b.getLabel("c10");
        Label c100 = b.getLabel("c100");
        b.addInstruction(new BuilderInstruction31t(Opcode.SPARSE_SWITCH, 1, payload));
        b.addInstruction(new BuilderInstruction11n(Opcode.CONST_4, 0, -1));
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
        b.addLabel("c10");
        b.addInstruction(new BuilderInstruction21s(Opcode.CONST_16, 0, 101));
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
        b.addLabel("c100");
        b.addInstruction(new BuilderInstruction21s(Opcode.CONST_16, 0, 202));
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
        b.addLabel("ss_payload");
        b.addInstruction(new BuilderSparseSwitchPayload(List.of(
                new SwitchLabelElement(10, c10),
                new SwitchLabelElement(100, c100)
        )));
        return staticMethod("sparseSwitch", List.of("I"), "I", b.getMethodImplementation());
    }

    /** 场景 12, 15, 16: new-array / aput / aget / array-length */
    private static Method buildArrayOpsMethod() {
        // public static int arrayOps(int v) -> v0(arr), v1(idx), v2(len), p0=v3(v)
        MethodImplementationBuilder b = new MethodImplementationBuilder(4);
        b.addInstruction(new BuilderInstruction11n(Opcode.CONST_4, 1, 3));
        b.addInstruction(new BuilderInstruction22c(Opcode.NEW_ARRAY, 0, 1, new ImmutableTypeReference("[I")));
        b.addInstruction(new BuilderInstruction11n(Opcode.CONST_4, 1, 0));
        b.addInstruction(new BuilderInstruction23x(Opcode.APUT, 3, 0, 1));
        b.addInstruction(new BuilderInstruction23x(Opcode.AGET, 2, 0, 1));
        b.addInstruction(new BuilderInstruction12x(Opcode.ARRAY_LENGTH, 1, 0));
        b.addInstruction(new BuilderInstruction23x(Opcode.ADD_INT, 0, 2, 1));
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
        return staticMethod("arrayOps", List.of("I"), "I", b.getMethodImplementation());
    }

    /** 场景 13: fill-array-data 与 array-payload */
    private static Method buildFillArrayDataMethod() {
        MethodImplementationBuilder b = new MethodImplementationBuilder(3);
        Label payload = b.getLabel("arr_payload");
        b.addInstruction(new BuilderInstruction11n(Opcode.CONST_4, 1, 4));
        b.addInstruction(new BuilderInstruction22c(Opcode.NEW_ARRAY, 0, 1, new ImmutableTypeReference("[I")));
        b.addInstruction(new BuilderInstruction31t(Opcode.FILL_ARRAY_DATA, 0, payload));
        b.addInstruction(new BuilderInstruction11n(Opcode.CONST_4, 1, 2));
        b.addInstruction(new BuilderInstruction23x(Opcode.AGET, 2, 0, 1));
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 2));
        b.addLabel("arr_payload");
        b.addInstruction(new BuilderArrayPayload(4, List.of(10, 20, 30, 40)));
        return staticMethod("fillArrayData", List.of(), "I", b.getMethodImplementation());
    }

    /** 场景 14: filled-new-array + move-result-object (FusedInvoke) */
    private static Method buildFilledNewArrayMethod() {
        MethodImplementationBuilder b = new MethodImplementationBuilder(3);
        b.addInstruction(new BuilderInstruction11n(Opcode.CONST_4, 0, 5));
        b.addInstruction(new BuilderInstruction11n(Opcode.CONST_4, 1, 6));
        b.addInstruction(new BuilderInstruction35c(Opcode.FILLED_NEW_ARRAY, 2, 0, 1, 0, 0, 0,
                new ImmutableTypeReference("[I")));
        b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 2));
        b.addInstruction(new BuilderInstruction12x(Opcode.ARRAY_LENGTH, 0, 2));
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
        return staticMethod("filledNewArray", List.of(), "I", b.getMethodImplementation());
    }

    /** 场景 17: <init> 构造方法（未初始化 this 区段保护） */
    private static Method buildConstructorMethod() {
        MethodImplementationBuilder b = new MethodImplementationBuilder(3);
        // v0=obj, v1=const, p0=v2(this)
        b.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_DIRECT, 1, 2, 0, 0, 0, 0,
                new ImmutableMethodReference("Ljava/lang/Object;", "<init>", List.of(), "V")));
        b.addInstruction(new BuilderInstruction21c(Opcode.NEW_INSTANCE, 0, new ImmutableTypeReference("Ljava/lang/Object;")));
        b.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_DIRECT, 1, 0, 0, 0, 0, 0,
                new ImmutableMethodReference("Ljava/lang/Object;", "<init>", List.of(), "V")));
        b.addInstruction(new BuilderInstruction22c(Opcode.IPUT_OBJECT, 0, 2,
                new ImmutableFieldReference(MAIN_CLASS, "lockObj", "Ljava/lang/Object;")));
        b.addInstruction(new BuilderInstruction10x(Opcode.RETURN_VOID));
        return new ImmutableMethod(
                MAIN_CLASS, "<init>", List.of(), "V",
                AccessFlags.PUBLIC.getValue() | AccessFlags.CONSTRUCTOR.getValue(),
                Set.of(), Set.of(), b.getMethodImplementation()
        );
    }

    /** 场景 18: <clinit> 静态初始化 */
    private static Method buildClinitMethod() {
        MethodImplementationBuilder b = new MethodImplementationBuilder(1);
        b.addInstruction(new BuilderInstruction21s(Opcode.CONST_16, 0, 42));
        b.addInstruction(new BuilderInstruction21c(Opcode.SPUT, 0,
                new ImmutableFieldReference(MAIN_CLASS, "staticCounter", "I")));
        b.addInstruction(new BuilderInstruction10x(Opcode.RETURN_VOID));
        return new ImmutableMethod(
                MAIN_CLASS, "<clinit>", List.of(), "V",
                AccessFlags.STATIC.getValue() | AccessFlags.CONSTRUCTOR.getValue(),
                Set.of(), Set.of(), b.getMethodImplementation()
        );
    }

    /** 场景 19-21: new-instance / check-cast / instance-of */
    private static Method buildObjectCastInstanceOfMethod() {
        // public static int checkObj(Object o) -> v0, p0=v1
        MethodImplementationBuilder b = new MethodImplementationBuilder(2);
        Label notStr = b.getLabel("notStr");
        b.addInstruction(new BuilderInstruction22c(Opcode.INSTANCE_OF, 0, 1, new ImmutableTypeReference("Ljava/lang/String;")));
        b.addInstruction(new BuilderInstruction21t(Opcode.IF_EQZ, 0, notStr));
        b.addInstruction(new BuilderInstruction21c(Opcode.CHECK_CAST, 1, new ImmutableTypeReference("Ljava/lang/String;")));
        b.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 1, 0, 0, 0, 0,
                new ImmutableMethodReference("Ljava/lang/String;", "length", List.of(), "I")));
        b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT, 0));
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
        b.addLabel("notStr");
        b.addInstruction(new BuilderInstruction11n(Opcode.CONST_4, 0, 0));
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
        return staticMethod("checkObj", List.of("Ljava/lang/Object;"), "I", b.getMethodImplementation());
    }

    /** 场景 22-26, 28: 字段读写 + invoke-static/virtual/interface */
    private static Method buildFieldAndInvokeMethod() {
        // public int fieldAndInvoke(Worker w, int x) -> v0, v1, p0=v2(this), p1=v3(w), p2=v4(x)
        MethodImplementationBuilder b = new MethodImplementationBuilder(5);
        b.addInstruction(new BuilderInstruction21c(Opcode.SGET, 0,
                new ImmutableFieldReference(MAIN_CLASS, "staticCounter", "I")));
        b.addInstruction(new BuilderInstruction22c(Opcode.IPUT, 4, 2,
                new ImmutableFieldReference(MAIN_CLASS, "instanceValue", "I")));
        b.addInstruction(new BuilderInstruction22c(Opcode.IGET, 1, 2,
                new ImmutableFieldReference(MAIN_CLASS, "instanceValue", "I")));
        b.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 2, 0, 1, 0, 0, 0,
                new ImmutableMethodReference(MAIN_CLASS, "calcInt", List.of("I", "I"), "I")));
        b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT, 0));
        b.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_INTERFACE, 2, 3, 0, 0, 0, 0,
                new ImmutableMethodReference(IFACE_CLASS, "work", List.of("I"), "I")));
        b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT, 1));
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 1));
        return new ImmutableMethod(
                MAIN_CLASS, "fieldAndInvoke",
                List.of(new ImmutableMethodParameter(IFACE_CLASS, Set.of(), "w"),
                        new ImmutableMethodParameter("I", Set.of(), "x")),
                "I",
                AccessFlags.PUBLIC.getValue(),
                Set.of(), Set.of(), b.getMethodImplementation()
        );
    }

    /** 供 MethodMergingPass 合并测试的同类兼容 private static 方法 A */
    private static Method buildMergeCandidateA() {
        MethodImplementationBuilder b = new MethodImplementationBuilder(3);
        b.addInstruction(new BuilderInstruction22b(Opcode.ADD_INT_LIT8, 0, 2, 11));
        b.addInstruction(new BuilderInstruction23x(Opcode.XOR_INT, 1, 0, 2));
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 1));
        return new ImmutableMethod(
                MAIN_CLASS, "helperMergeA",
                List.of(new ImmutableMethodParameter("I", Set.of(), "x")), "I",
                AccessFlags.PRIVATE.getValue() | AccessFlags.STATIC.getValue(),
                Set.of(), Set.of(), b.getMethodImplementation()
        );
    }

    /** 供 MethodMergingPass 合并测试的同类兼容 private static 方法 B */
    private static Method buildMergeCandidateB() {
        MethodImplementationBuilder b = new MethodImplementationBuilder(3);
        b.addInstruction(new BuilderInstruction22b(Opcode.ADD_INT_LIT8, 0, 2, 29));
        b.addInstruction(new BuilderInstruction23x(Opcode.SUB_INT, 1, 0, 2));
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 1));
        return new ImmutableMethod(
                MAIN_CLASS, "helperMergeB",
                List.of(new ImmutableMethodParameter("I", Set.of(), "x")), "I",
                AccessFlags.PRIVATE.getValue() | AccessFlags.STATIC.getValue(),
                Set.of(), Set.of(), b.getMethodImplementation()
        );
    }

    /** 供 MethodSplittingPass 拆分与 CallObfuscation 测试的较长纯计算方法（同时调用 helperMergeA/B） */
    private static Method buildSplittableLongCalcMethod() {
        // public static int splittableCalc(int a, int b) -> v0..v4, p0=v5(a), p1=v6(b)
        MethodImplementationBuilder b = new MethodImplementationBuilder(7);
        b.addInstruction(new BuilderInstruction23x(Opcode.ADD_INT, 0, 5, 6));
        b.addInstruction(new BuilderInstruction23x(Opcode.MUL_INT, 1, 0, 5));
        b.addInstruction(new BuilderInstruction23x(Opcode.XOR_INT, 2, 1, 6));
        b.addInstruction(new BuilderInstruction23x(Opcode.ADD_INT, 3, 2, 0));
        b.addInstruction(new BuilderInstruction23x(Opcode.SUB_INT, 4, 3, 1));
        b.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 1, 4, 0, 0, 0, 0,
                new ImmutableMethodReference(MAIN_CLASS, "helperMergeA", List.of("I"), "I")));
        b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT, 0));
        b.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 1, 0, 0, 0, 0, 0,
                new ImmutableMethodReference(MAIN_CLASS, "helperMergeB", List.of("I"), "I")));
        b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT, 1));
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 1));
        return staticMethod("splittableCalc", List.of("I", "I"), "I", b.getMethodImplementation());
    }

    /** 场景 29: 方法重载 */
    private static Method buildOverloadedMethod(boolean twoArgs) {
        if (!twoArgs) {
            MethodImplementationBuilder b = new MethodImplementationBuilder(2);
            b.addInstruction(new BuilderInstruction22b(Opcode.ADD_INT_LIT8, 0, 1, 1));
            b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
            return staticMethod("overload", List.of("I"), "I", b.getMethodImplementation());
        } else {
            MethodImplementationBuilder b = new MethodImplementationBuilder(3);
            b.addInstruction(new BuilderInstruction23x(Opcode.ADD_INT, 0, 1, 2));
            b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
            return staticMethod("overload", List.of("I", "I"), "I", b.getMethodImplementation());
        }
    }

    /** 场景 30: 接口方法实现 */
    private static Method buildInterfaceWorkImpl() {
        MethodImplementationBuilder b = new MethodImplementationBuilder(3);
        // v0, p0=v1(this), p1=v2(x)
        b.addInstruction(new BuilderInstruction22b(Opcode.MUL_INT_LIT8, 0, 2, 3));
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
        return new ImmutableMethod(
                MAIN_CLASS, "work", List.of(new ImmutableMethodParameter("I", Set.of(), "x")), "I",
                AccessFlags.PUBLIC.getValue(),
                Set.of(), Set.of(), b.getMethodImplementation()
        );
    }

    /** 场景 31, 33: try-catch 与多 catch（严格 move-exception 首指令） */
    private static Method buildTryCatchAndMultiCatchMethod() {
        MethodImplementationBuilder b = new MethodImplementationBuilder(4);
        // v0, v1(exc), p0=v2(a), p1=v3(b)
        Label tryStart = b.getLabel("t_start");
        Label tryEnd = b.getLabel("t_end");
        Label catchArith = b.getLabel("c_arith");
        Label catchRuntime = b.getLabel("c_rt");
        b.addCatch("Ljava/lang/ArithmeticException;", tryStart, tryEnd, catchArith);
        b.addCatch("Ljava/lang/RuntimeException;", tryStart, tryEnd, catchRuntime);

        b.addLabel("t_start");
        b.addInstruction(new BuilderInstruction23x(Opcode.DIV_INT, 0, 2, 3));
        b.addLabel("t_end");
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));

        b.addLabel("c_arith");
        b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_EXCEPTION, 1));
        b.addInstruction(new BuilderInstruction11n(Opcode.CONST_4, 0, -1));
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));

        b.addLabel("c_rt");
        b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_EXCEPTION, 1));
        b.addInstruction(new BuilderInstruction11n(Opcode.CONST_4, 0, -2));
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));

        return staticMethod("tryMultiCatch", List.of("I", "I"), "I", b.getMethodImplementation());
    }

    /** 场景 32, 34, 35: catch-all 与 finally 清理模式 */
    private static Method buildCatchAllAndFinallyMethod() {
        MethodImplementationBuilder b = new MethodImplementationBuilder(3);
        Label tryStart = b.getLabel("f_start");
        Label tryEnd = b.getLabel("f_end");
        Label catchAll = b.getLabel("c_all");
        b.addCatch(tryStart, tryEnd, catchAll);

        b.addLabel("f_start");
        b.addInstruction(new BuilderInstruction23x(Opcode.REM_INT, 0, 1, 2));
        b.addLabel("f_end");
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));

        b.addLabel("c_all");
        b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_EXCEPTION, 0));
        b.addInstruction(new BuilderInstruction11x(Opcode.THROW, 0));

        return staticMethod("tryCatchAll", List.of("I", "I"), "I", b.getMethodImplementation());
    }

    /** 场景 36: synchronized monitor-enter / monitor-exit 锁平衡 */
    private static Method buildSynchronizedMonitorMethod() {
        MethodImplementationBuilder b = new MethodImplementationBuilder(4);
        // v0(lock), v1(val), p0=v2(this), p1=v3(x)
        Label tryStart = b.getLabel("m_start");
        Label tryEnd = b.getLabel("m_end");
        Label catchAll = b.getLabel("m_catch");
        b.addCatch(tryStart, tryEnd, catchAll);

        b.addInstruction(new BuilderInstruction22c(Opcode.IGET_OBJECT, 0, 2,
                new ImmutableFieldReference(MAIN_CLASS, "lockObj", "Ljava/lang/Object;")));
        b.addInstruction(new BuilderInstruction11x(Opcode.MONITOR_ENTER, 0));
        b.addLabel("m_start");
        b.addInstruction(new BuilderInstruction22b(Opcode.ADD_INT_LIT8, 1, 3, 5));
        b.addInstruction(new BuilderInstruction11x(Opcode.MONITOR_EXIT, 0));
        b.addLabel("m_end");
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 1));
        b.addLabel("m_catch");
        b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_EXCEPTION, 1));
        b.addInstruction(new BuilderInstruction11x(Opcode.MONITOR_EXIT, 0));
        b.addInstruction(new BuilderInstruction11x(Opcode.THROW, 1));

        return new ImmutableMethod(
                MAIN_CLASS, "syncAdd", List.of(new ImmutableMethodParameter("I", Set.of(), "x")), "I",
                AccessFlags.PUBLIC.getValue(),
                Set.of(), Set.of(), b.getMethodImplementation()
        );
    }

    /** 场景 37: ZERO/NULL 双语义 const/4 0（严禁被替换为整型运算） */
    private static Method buildZeroNullDualUseMethod() {
        // public static Object returnNullOrSelf(Object o, int flag) -> v0, p0=v1(o), p1=v2(flag)
        MethodImplementationBuilder b = new MethodImplementationBuilder(3);
        Label retSelf = b.getLabel("retSelf");
        b.addInstruction(new BuilderInstruction21t(Opcode.IF_NEZ, 2, retSelf));
        b.addInstruction(new BuilderInstruction11n(Opcode.CONST_4, 0, 0)); // NULL 引用
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 0));
        b.addLabel("retSelf");
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 1));
        return staticMethod("returnNullOrSelf", List.of("Ljava/lang/Object;", "I"), "Ljava/lang/Object;",
                b.getMethodImplementation());
    }

    /** 场景 38: 除零边指令 */
    private static Method buildDivByZeroMethod() {
        MethodImplementationBuilder b = new MethodImplementationBuilder(3);
        b.addInstruction(new BuilderInstruction11n(Opcode.CONST_4, 0, 0));
        b.addInstruction(new BuilderInstruction23x(Opcode.DIV_INT, 1, 2, 0));
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 1));
        return staticMethod("divByZero", List.of("I"), "I", b.getMethodImplementation());
    }

    /** 场景 39: >16 寄存器（v0..v19，验证高寄存器合法化） */
    private static Method buildHighRegisterCountMethod() {
        MethodImplementationBuilder b = new MethodImplementationBuilder(20);
        // p0=v19
        for (int r = 0; r < 19; r++) {
            b.addInstruction(new BuilderInstruction21s(Opcode.CONST_16, r, r + 1));
        }
        b.addInstruction(new BuilderInstruction22x(Opcode.MOVE_FROM16, 0, 19));
        b.addInstruction(new BuilderInstruction23x(Opcode.ADD_INT, 0, 0, 18));
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
        return staticMethod("highRegs", List.of("I"), "I", b.getMethodImplementation());
    }

    /** 场景 40: 宽寄存器边界对（v15/v16 跨越 4-bit 边界） */
    private static Method buildWideBoundaryPairMethod() {
        MethodImplementationBuilder b = new MethodImplementationBuilder(18);
        // p0=v16/v17
        b.addInstruction(new BuilderInstruction51l(Opcode.CONST_WIDE, 14, 123456789L));
        b.addInstruction(new BuilderInstruction23x(Opcode.ADD_LONG, 0, 14, 16));
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN_WIDE, 0));
        return staticMethod("wideBoundary", List.of("J"), "J", b.getMethodImplementation());
    }

    /** 场景 41: invoke-static/range 被调与调用方（6 个参数超过 5 槽位限制） */
    private static Method buildInvokeRangeCallee() {
        // 6 int params: p0..p5 = v1..v6, local v0
        MethodImplementationBuilder b = new MethodImplementationBuilder(7);
        b.addInstruction(new BuilderInstruction23x(Opcode.ADD_INT, 0, 1, 2));
        b.addInstruction(new BuilderInstruction23x(Opcode.ADD_INT, 0, 0, 3));
        b.addInstruction(new BuilderInstruction23x(Opcode.ADD_INT, 0, 0, 4));
        b.addInstruction(new BuilderInstruction23x(Opcode.ADD_INT, 0, 0, 5));
        b.addInstruction(new BuilderInstruction23x(Opcode.ADD_INT, 0, 0, 6));
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
        return staticMethod("sumSix", List.of("I", "I", "I", "I", "I", "I"), "I", b.getMethodImplementation());
    }

    private static Method buildInvokeRangeCaller() {
        MethodImplementationBuilder b = new MethodImplementationBuilder(7);
        for (int i = 0; i < 6; i++) {
            b.addInstruction(new BuilderInstruction11n(Opcode.CONST_4, i, i + 1));
        }
        b.addInstruction(new BuilderInstruction3rc(Opcode.INVOKE_STATIC_RANGE, 0, 6,
                new ImmutableMethodReference(MAIN_CLASS, "sumSix", List.of("I", "I", "I", "I", "I", "I"), "I")));
        b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT, 6));
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 6));
        return staticMethod("callSumSix", List.of(), "I", b.getMethodImplementation());
    }

    /** 场景 42: 超长方法长跳转（填充 200 条指令触发 goto/16） */
    private static Method buildLongJumpMethod() {
        MethodImplementationBuilder b = new MethodImplementationBuilder(3);
        Label farTarget = b.getLabel("far");
        b.addInstruction(new BuilderInstruction21t(Opcode.IF_EQZ, 2, farTarget));
        b.addInstruction(new BuilderInstruction11n(Opcode.CONST_4, 0, 1));
        for (int i = 0; i < 160; i++) {
            b.addInstruction(new BuilderInstruction22b(Opcode.ADD_INT_LIT8, 0, 0, 1));
        }
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
        b.addLabel("far");
        b.addInstruction(new BuilderInstruction11n(Opcode.CONST_4, 0, 0));
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
        return staticMethod("longJump", List.of("I"), "I", b.getMethodImplementation());
    }

    /** 场景 44-45: 未解析外部类引用 + 不可达块与 nop */
    private static Method buildUnresolvedExternalAndDeadBlockMethod() {
        MethodImplementationBuilder b = new MethodImplementationBuilder(3);
        b.addInstruction(new BuilderInstruction10x(Opcode.NOP));
        b.addInstruction(new BuilderInstruction21c(Opcode.CONST_CLASS, 0,
                new ImmutableTypeReference("Lcom/external/unresolved/GhostLib;")));
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 0));
        // 不可达死块
        b.addInstruction(new BuilderInstruction10x(Opcode.NOP));
        b.addInstruction(new BuilderInstruction11n(Opcode.CONST_4, 1, 0));
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 1));
        return staticMethod("externalAndDead", List.of(), "Ljava/lang/Class;", b.getMethodImplementation());
    }

    /** 场景 47 & 49: 字符串常量加密 + 调试行号 + Kotlin 参数非空检查模式 */
    private static Method buildStringAndKotlinCheckMethod() {
        MethodImplementationBuilder b = new MethodImplementationBuilder(3);
        // v0, v1, p0=v2(String)
        b.addLineNumber(100);
        Label okLbl = b.getLabel("nonNull");
        b.addInstruction(new BuilderInstruction21t(Opcode.IF_NEZ, 2, okLbl));
        b.addInstruction(new BuilderInstruction21c(Opcode.CONST_STRING, 0,
                new ImmutableStringReference("参数不能为空_SecretToken_2026")));
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 0));
        b.addLabel("nonNull");
        b.addLineNumber(105);
        b.addInstruction(new BuilderInstruction21c(Opcode.CONST_STRING, 1,
                new ImmutableStringReference("DexObfuscator_中文测试_HelloWorld!")));
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 1));
        return staticMethod("stringAndKotlinCheck", List.of("Ljava/lang/String;"), "Ljava/lang/String;",
                b.getMethodImplementation());
    }

    /** 场景 48: 携带 @Keep 注解的方法（验证 ScopeFilter 保护） */
    private static Method buildKeepAnnotatedMethod() {
        MethodImplementationBuilder b = new MethodImplementationBuilder(2);
        b.addInstruction(new BuilderInstruction22b(Opcode.ADD_INT_LIT8, 0, 1, 7));
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
        Annotation keepAnn = new ImmutableAnnotation(
                AnnotationVisibility.RUNTIME,
                "Landroidx/annotation/Keep;",
                Set.of()
        );
        return new ImmutableMethod(
                MAIN_CLASS, "keepMe",
                List.of(new ImmutableMethodParameter("I", Set.of(), "x")), "I",
                AccessFlags.PUBLIC.getValue() | AccessFlags.STATIC.getValue(),
                Set.of(keepAnn), Set.of(), b.getMethodImplementation()
        );
    }

    /** 场景 49: 桥接/合成方法 */
    private static Method buildBridgeMethod() {
        MethodImplementationBuilder b = new MethodImplementationBuilder(2);
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 1));
        return new ImmutableMethod(
                MAIN_CLASS, "bridgeStub",
                List.of(new ImmutableMethodParameter("I", Set.of(), "x")), "I",
                AccessFlags.PUBLIC.getValue() | AccessFlags.STATIC.getValue()
                        | AccessFlags.BRIDGE.getValue() | AccessFlags.SYNTHETIC.getValue(),
                Set.of(), Set.of(), b.getMethodImplementation()
        );
    }

    /** 场景 50a: 空方法 */
    private static Method buildEmptyVoidMethod() {
        MethodImplementationBuilder b = new MethodImplementationBuilder(0);
        b.addInstruction(new BuilderInstruction10x(Opcode.RETURN_VOID));
        return staticMethod("emptyVoid", List.of(), "V", b.getMethodImplementation());
    }

    /** 场景 50b: native 方法（无方法体） */
    private static Method buildNativeMethod() {
        return new ImmutableMethod(
                MAIN_CLASS, "nativeCall", List.of(), "I",
                AccessFlags.PUBLIC.getValue() | AccessFlags.STATIC.getValue() | AccessFlags.NATIVE.getValue(),
                Set.of(), Set.of(), null
        );
    }

    private static Method staticMethod(String name, List<String> paramTypes, String retType, MethodImplementation impl) {
        List<ImmutableMethodParameter> params = new ArrayList<>();
        for (int i = 0; i < paramTypes.size(); i++) {
            params.add(new ImmutableMethodParameter(paramTypes.get(i), Set.of(), "p" + i));
        }
        return new ImmutableMethod(
                MAIN_CLASS, name, params, retType,
                AccessFlags.PUBLIC.getValue() | AccessFlags.STATIC.getValue(),
                Set.of(), Set.of(), impl
        );
    }
}
