package io.github.topdeepsk.dexobfuscator.transform.synth;

import com.android.tools.smali.dexlib2.AccessFlags;
import com.android.tools.smali.dexlib2.MethodHandleType;
import com.android.tools.smali.dexlib2.Opcode;
import com.android.tools.smali.dexlib2.iface.Field;
import com.android.tools.smali.dexlib2.iface.reference.CallSiteReference;
import com.android.tools.smali.dexlib2.iface.reference.FieldReference;
import com.android.tools.smali.dexlib2.iface.reference.MethodReference;
import com.android.tools.smali.dexlib2.immutable.ImmutableField;
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableCallSiteReference;
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableFieldReference;
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableMethodHandleReference;
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableMethodProtoReference;
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableMethodReference;
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableStringReference;
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableTypeReference;
import com.android.tools.smali.dexlib2.immutable.value.ImmutableStringEncodedValue;
import io.github.topdeepsk.dexobfuscator.core.config.ObfuscationConfig;
import io.github.topdeepsk.dexobfuscator.core.random.DeterministicRandom;
import io.github.topdeepsk.dexobfuscator.core.util.DexTypeUtils;
import io.github.topdeepsk.dexobfuscator.ir.model.ApplicationIR;
import io.github.topdeepsk.dexobfuscator.ir.model.BasicBlock;
import io.github.topdeepsk.dexobfuscator.ir.model.ClassIR;
import io.github.topdeepsk.dexobfuscator.ir.model.FusedInvoke;
import io.github.topdeepsk.dexobfuscator.ir.model.InstructionIR;
import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;
import io.github.topdeepsk.dexobfuscator.transform.primitives.CryptoPrimitives;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 合成代码注入器：
 * 按需幂等向 ApplicationIR 注入运行时辅助类与方法，所有生成类均标记 synthetic=true（不参与二次混淆），
 * 包括：
 * 1. 字符串运行时解密类（API 21+ 兼容，零外部依赖）；
 * 2. 无栈追踪自定义单例异常类（重写 fillInStackTrace() 直接返回 this）；
 * 3. 不透明谓词运行时静态状态类（clinit 动态计算赋值）；
 * 4. 中心跳板分发类（支持静态/实例方法转发）；
 * 5. 加密反射代理类；
 * 6. minSdk >= 26 时的 BootstrapMethod / CallSite 引导支持。
 */
public final class SyntheticInjector {

    public static final String SYNTH_PACKAGE = "Lio/github/topdeepsk/dexobfuscator/synth/";

    private final ApplicationIR application;
    private final ObfuscationConfig config;
    private final DeterministicRandom random;

    private MethodReference stringDecryptMethod;
    private String stacklessExceptionType;
    private FieldReference stacklessExceptionInstanceField;
    private FieldReference opaqueStateField;
    private FieldReference opaqueSinkField;
    private ClassIR trampolineClass;
    private final Map<String, MethodReference> trampolineCache = new LinkedHashMap<>();
    private final Map<String, IndirectCallPlan> gatedTrampolineCache = new LinkedHashMap<>();
    private final List<StateFieldSpec> stateFieldSpecs = new ArrayList<>();
    private final Map<Integer, IndirectCallPlan> indirectIntCache = new LinkedHashMap<>();
    private final Map<String, IndirectCallPlan> indirectStringCache = new LinkedHashMap<>();
    private final List<ClassIR> constRouterClasses = new ArrayList<>();
    private final List<ClassIR> stringRouterClasses = new ArrayList<>();
    private static final int STATE_FIELD_COUNT = 24;
    private static final int MAX_INDIRECT_INT_METHODS = 1024;
    private static final int MAX_INDIRECT_STRING_METHODS = 1024;
    private static final int MAX_METHODS_PER_ROUTER_CLASS = 256;
    private MethodReference reflectionProxyMethod;
    private MethodReference bootstrapMethodRef;
    private int callSiteCounter = 0;

    /**
     * 跨类状态路由字段规格：
     * 全局所有真实可达路径只允许写入唯一的 trueValue（保证 JMM 下绝对线程安全与可重入），
     * 而 <clinit> 与全应用不可达假分支均写入 fakeValue1 / fakeValue2 误导静态分析。
     */
    public record StateFieldSpec(FieldReference field, int trueValue, int fakeValue1, int fakeValue2) {
        public int pickFakeValue(DeterministicRandom rng) {
            return rng.nextBoolean() ? fakeValue1 : fakeValue2;
        }
    }

    /**
     * 跨类间接调用方案：调用前需依次将 requiredWrites 中的每个静态字段置为对应 trueValue，再调用 method。
     */
    public record IndirectCallPlan(MethodReference method, List<StateFieldSpec> requiredWrites) {
    }

    public SyntheticInjector(ApplicationIR application, ObfuscationConfig config, DeterministicRandom random) {
        this.application = application;
        this.config = config;
        this.random = random;
    }

    /**
     * 按需注入字符串运行时解密类并返回解密方法引用：
     * public static String d(String encoded, int key)
     */
    public MethodReference ensureStringDecryptor() {
        if (stringDecryptMethod != null) {
            return stringDecryptMethod;
        }
        String classType = SYNTH_PACKAGE + "StringDecryptor;";
        ClassIR cls = findOrCreateSyntheticClass(classType, "Ljava/lang/Object;");

        // public static String d(String p0, int p1)
        // 局部变量：v0=char[], v1=len, v2=i, v3=charVal, v4=mask, v5=step(31)/const, p0=v6(encoded), p1=v7(key)
        List<String> paramTypes = List.of("Ljava/lang/String;", "I");
        MethodIR decrypt = new MethodIR(
                classType, "d", paramTypes, List.of(), "Ljava/lang/String;",
                AccessFlags.PUBLIC.getValue() | AccessFlags.STATIC.getValue(),
                Set.of(), null, 8, 2
        );

        int vChars = 0;
        int vLen = 1;
        int vIdx = 2;
        int vCurChar = 3;
        int vMask = 4;
        int vConst = 5;
        int pStr = 6;
        int pKey = 7;

        BasicBlock bbEntry = decrypt.createBasicBlock();
        bbEntry.setEntry(true);
        BasicBlock bbLoopCond = decrypt.createBasicBlock();
        BasicBlock bbLoopBody = decrypt.createBasicBlock();
        BasicBlock bbExit = decrypt.createBasicBlock();

        // bbEntry:
        // char[] v0 = pStr.toCharArray();
        InstructionIR toCharArray = InstructionIR.withReference(
                Opcode.INVOKE_VIRTUAL,
                new ImmutableMethodReference("Ljava/lang/String;", "toCharArray", List.of(), "[C"),
                pStr
        );
        toCharArray.setFusedMoveResult(new FusedInvoke(Opcode.MOVE_RESULT_OBJECT, vChars, -1));
        bbEntry.addInstruction(toCharArray);
        bbEntry.addInstruction(InstructionIR.simple(Opcode.ARRAY_LENGTH, vLen, vChars));
        bbEntry.addInstruction(InstructionIR.constInt(vIdx, 0));
        bbEntry.addInstruction(InstructionIR.gotoBlock(bbLoopCond.getId()));

        // bbLoopCond: if (vIdx >= vLen) goto bbExit
        bbLoopCond.addInstruction(InstructionIR.branchIf(Opcode.IF_GE, bbExit.getId(), vIdx, vLen));

        // bbLoopBody:
        // vCurChar = vChars[vIdx]
        bbLoopBody.addInstruction(InstructionIR.simple(Opcode.AGET_CHAR, vCurChar, vChars, vIdx));
        // vMask = (pKey + vIdx * 31) & 0x7F
        bbLoopBody.addInstruction(InstructionIR.constInt(vConst, CryptoPrimitives.ROLLING_STEP));
        bbLoopBody.addInstruction(InstructionIR.simple(Opcode.MUL_INT, vMask, vIdx, vConst));
        bbLoopBody.addInstruction(InstructionIR.simple(Opcode.ADD_INT, vMask, pKey, vMask));
        bbLoopBody.addInstruction(InstructionIR.constInt(vConst, 0x7F));
        bbLoopBody.addInstruction(InstructionIR.simple(Opcode.AND_INT, vMask, vMask, vConst));
        // vCurChar = (char)(vCurChar ^ vMask)
        bbLoopBody.addInstruction(InstructionIR.simple(Opcode.XOR_INT, vCurChar, vCurChar, vMask));
        bbLoopBody.addInstruction(InstructionIR.simple(Opcode.INT_TO_CHAR, vCurChar, vCurChar));
        bbLoopBody.addInstruction(InstructionIR.simple(Opcode.APUT_CHAR, vCurChar, vChars, vIdx));
        // vIdx = vIdx + 1
        bbLoopBody.addInstruction(InstructionIR.constInt(vConst, 1));
        bbLoopBody.addInstruction(InstructionIR.simple(Opcode.ADD_INT, vIdx, vIdx, vConst));
        bbLoopBody.addInstruction(InstructionIR.gotoBlock(bbLoopCond.getId()));

        // bbExit: return new String(vChars)
        bbExit.addInstruction(InstructionIR.withReference(
                Opcode.NEW_INSTANCE, new ImmutableTypeReference("Ljava/lang/String;"), vCurChar
        ));
        bbExit.addInstruction(InstructionIR.withReference(
                Opcode.INVOKE_DIRECT,
                new ImmutableMethodReference("Ljava/lang/String;", "<init>", List.of("[C"), "V"),
                vCurChar, vChars
        ));
        bbExit.addInstruction(InstructionIR.simple(Opcode.RETURN_OBJECT, vCurChar));

        cls.getMethods().add(decrypt);
        stringDecryptMethod = new ImmutableMethodReference(classType, "d", paramTypes, "Ljava/lang/String;");
        return stringDecryptMethod;
    }

    /**
     * 按需注入无栈追踪自定义单例异常类（继承 RuntimeException，重写 fillInStackTrace() 返回 this）。
     */
    public FieldReference ensureStacklessException() {
        if (stacklessExceptionInstanceField != null) {
            return stacklessExceptionInstanceField;
        }
        String classType = SYNTH_PACKAGE + "ControlFlowSignal;";
        ClassIR cls = findOrCreateSyntheticClass(classType, "Ljava/lang/RuntimeException;");

        Field instanceField = new ImmutableField(
                classType, "INSTANCE", classType,
                AccessFlags.PUBLIC.getValue() | AccessFlags.STATIC.getValue() | AccessFlags.FINAL.getValue(),
                null, Set.of(), Set.of()
        );
        cls.getFields().add(instanceField);
        FieldReference fieldRef = new ImmutableFieldReference(classType, "INSTANCE", classType);

        // <init>()V -> super.<init>()
        MethodIR ctor = new MethodIR(
                classType, "<init>", List.of(), List.of(), "V",
                AccessFlags.PUBLIC.getValue() | AccessFlags.CONSTRUCTOR.getValue(),
                Set.of(), null, 1, 1
        );
        BasicBlock ctorBb = ctor.createBasicBlock();
        ctorBb.setEntry(true);
        ctorBb.addInstruction(InstructionIR.withReference(
                Opcode.INVOKE_DIRECT,
                new ImmutableMethodReference("Ljava/lang/RuntimeException;", "<init>", List.of(), "V"),
                0
        ));
        ctorBb.addInstruction(InstructionIR.simple(Opcode.RETURN_VOID));
        cls.getMethods().add(ctor);

        // fillInStackTrace()Ljava/lang/Throwable; -> return this（消除栈追踪分配开销）
        MethodIR fill = new MethodIR(
                classType, "fillInStackTrace", List.of(), List.of(), "Ljava/lang/Throwable;",
                AccessFlags.PUBLIC.getValue(),
                Set.of(), null, 1, 1
        );
        BasicBlock fillBb = fill.createBasicBlock();
        fillBb.setEntry(true);
        fillBb.addInstruction(InstructionIR.simple(Opcode.RETURN_OBJECT, 0));
        cls.getMethods().add(fill);

        // <clinit>()V -> INSTANCE = new ControlFlowSignal()
        MethodIR clinit = new MethodIR(
                classType, "<clinit>", List.of(), List.of(), "V",
                AccessFlags.STATIC.getValue() | AccessFlags.CONSTRUCTOR.getValue(),
                Set.of(), null, 1, 0
        );
        BasicBlock clinitBb = clinit.createBasicBlock();
        clinitBb.setEntry(true);
        clinitBb.addInstruction(InstructionIR.withReference(Opcode.NEW_INSTANCE, new ImmutableTypeReference(classType), 0));
        clinitBb.addInstruction(InstructionIR.withReference(
                Opcode.INVOKE_DIRECT,
                new ImmutableMethodReference(classType, "<init>", List.of(), "V"),
                0
        ));
        clinitBb.addInstruction(InstructionIR.withReference(Opcode.SPUT_OBJECT, fieldRef, 0));
        clinitBb.addInstruction(InstructionIR.simple(Opcode.RETURN_VOID));
        cls.getMethods().add(clinit);

        stacklessExceptionType = classType;
        stacklessExceptionInstanceField = fieldRef;
        return stacklessExceptionInstanceField;
    }

    public String getStacklessExceptionType() {
        ensureStacklessException();
        return stacklessExceptionType;
    }

    /**
     * 按需注入运行时动态初始化的不透明谓词静态整型字段（其值为运行时计算的偶数）。
     */
    public FieldReference ensureOpaqueStateField() {
        if (opaqueStateField != null) {
            return opaqueStateField;
        }
        String classType = SYNTH_PACKAGE + "OpaqueRuntimeState;";
        ClassIR cls = findOrCreateSyntheticClass(classType, "Ljava/lang/Object;");

        Field stateField = new ImmutableField(
                classType, "S0", "I",
                AccessFlags.PUBLIC.getValue() | AccessFlags.STATIC.getValue(),
                null, Set.of(), Set.of()
        );
        cls.getFields().add(stateField);
        FieldReference fieldRef = new ImmutableFieldReference(classType, "S0", "I");

        Field sinkField = new ImmutableField(
                classType, "SINK", "I",
                AccessFlags.PUBLIC.getValue() | AccessFlags.STATIC.getValue(),
                null, Set.of(), Set.of()
        );
        cls.getFields().add(sinkField);
        opaqueSinkField = new ImmutableFieldReference(classType, "SINK", "I");

        // <clinit>()V: int a = rand1; int b = a + 1; S0 = a * b; （必为偶数）
        MethodIR clinit = new MethodIR(
                classType, "<clinit>", List.of(), List.of(), "V",
                AccessFlags.STATIC.getValue() | AccessFlags.CONSTRUCTOR.getValue(),
                Set.of(), null, 3, 0
        );
        BasicBlock bb = clinit.createBasicBlock();
        bb.setEntry(true);
        int seedVal = random.nextInt();
        bb.addInstruction(InstructionIR.constInt(0, seedVal));
        bb.addInstruction(InstructionIR.constInt(1, 1));
        bb.addInstruction(InstructionIR.simple(Opcode.ADD_INT, 2, 0, 1));
        bb.addInstruction(InstructionIR.simple(Opcode.MUL_INT, 0, 0, 2));
        bb.addInstruction(InstructionIR.withReference(Opcode.SPUT, fieldRef, 0));
        bb.addInstruction(InstructionIR.simple(Opcode.RETURN_VOID));
        cls.getMethods().add(clinit);

        opaqueStateField = fieldRef;
        return opaqueStateField;
    }

    /**
     * 按需返回不可被死代码消除（DCE）的合成静态副作用写入槽字段 OpaqueRuntimeState.SINK。
     */
    public FieldReference ensureOpaqueSinkField() {
        ensureOpaqueStateField();
        return opaqueSinkField;
    }

    /**
     * 在中心跳板分发类中为指定调用目标注册一个静态转发跳板方法，并返回该跳板方法引用。
     *
     * @param target       目标方法引用
     * @param invokeOpcode 原始调用 Opcode（INVOKE_STATIC / INVOKE_VIRTUAL / INVOKE_INTERFACE 等）
     * @return 跳板方法引用
     */
    public MethodReference registerTrampoline(MethodReference target, Opcode invokeOpcode) {
        boolean isStatic = invokeOpcode == Opcode.INVOKE_STATIC || invokeOpcode == Opcode.INVOKE_STATIC_RANGE;
        String cacheKey = invokeOpcode.name + "|" + target.getDefiningClass() + "->" + target.getName()
                + target.getParameterTypes() + target.getReturnType();
        if (trampolineCache.containsKey(cacheKey)) {
            return trampolineCache.get(cacheKey);
        }

        if (trampolineClass == null) {
            trampolineClass = findOrCreateSyntheticClass(SYNTH_PACKAGE + "CallTrampoline;", "Ljava/lang/Object;");
        }

        List<String> trampolineParams = new ArrayList<>();
        if (!isStatic) {
            trampolineParams.add(target.getDefiningClass());
        }
        for (CharSequence cs : target.getParameterTypes()) {
            trampolineParams.add(cs.toString());
        }
        String retType = target.getReturnType();
        int insSize = DexTypeUtils.calculateParameterRegisterCount(true, trampolineParams);
        int localRegs = "V".equals(retType) ? 0 : (DexTypeUtils.isWideType(retType) ? 2 : 1);
        int totalRegs = localRegs + insSize;
        String trampolineName = "t_" + trampolineCache.size();

        MethodIR m = new MethodIR(
                trampolineClass.getType(), trampolineName, trampolineParams, List.of(), retType,
                AccessFlags.PUBLIC.getValue() | AccessFlags.STATIC.getValue(),
                Set.of(), null, totalRegs, insSize
        );
        BasicBlock bb = m.createBasicBlock();
        bb.setEntry(true);

        // 构造转发调用指令（参数超过 5 槽位时自动采用 range 形式）
        Opcode forwardOp = chooseForwardOpcode(invokeOpcode, insSize > 5);
        InstructionIR call;
        if (forwardOp.name.endsWith("/range")) {
            call = new InstructionIR(-1, -1, forwardOp);
            call.setReference(target);
            call.setRange(true);
            call.setRangeStart(localRegs);
            call.setRangeCount(insSize);
        } else {
            int[] argRegs = new int[insSize];
            for (int i = 0; i < insSize; i++) {
                argRegs[i] = localRegs + i;
            }
            call = InstructionIR.withReference(forwardOp, target, argRegs);
        }

        if ("V".equals(retType)) {
            bb.addInstruction(call);
            bb.addInstruction(InstructionIR.simple(Opcode.RETURN_VOID));
        } else if (DexTypeUtils.isWideType(retType)) {
            call.setFusedMoveResult(new FusedInvoke(Opcode.MOVE_RESULT_WIDE, 0, -1));
            bb.addInstruction(call);
            bb.addInstruction(InstructionIR.simple(Opcode.RETURN_WIDE, 0));
        } else if (DexTypeUtils.isReferenceType(retType)) {
            call.setFusedMoveResult(new FusedInvoke(Opcode.MOVE_RESULT_OBJECT, 0, -1));
            bb.addInstruction(call);
            bb.addInstruction(InstructionIR.simple(Opcode.RETURN_OBJECT, 0));
        } else {
            call.setFusedMoveResult(new FusedInvoke(Opcode.MOVE_RESULT, 0, -1));
            bb.addInstruction(call);
            bb.addInstruction(InstructionIR.simple(Opcode.RETURN, 0));
        }

        trampolineClass.getMethods().add(m);
        MethodReference ref = new ImmutableMethodReference(
                trampolineClass.getType(), trampolineName, trampolineParams, retType
        );
        trampolineCache.put(cacheKey, ref);
        return ref;
    }

    /**
     * 按需注入加密反射代理类，支持按加密类名与加密方法名运行时解密并反射调用零参静态/实例方法。
     * public static Object invoke(String encClass, String encMethod, int key, Object receiver)
     */
    public MethodReference ensureReflectionProxy() {
        if (reflectionProxyMethod != null) {
            return reflectionProxyMethod;
        }
        MethodReference decryptRef = ensureStringDecryptor();
        String classType = SYNTH_PACKAGE + "ReflectProxy;";
        ClassIR cls = findOrCreateSyntheticClass(classType, "Ljava/lang/Object;");

        List<String> paramTypes = List.of("Ljava/lang/String;", "Ljava/lang/String;", "I", "Ljava/lang/Object;");
        // v0=clsName, v1=methodName, v2=Class, v3=Method, v4=emptyClassArray, v5=emptyObjArray, p0=v6..p3=v9
        MethodIR proxy = new MethodIR(
                classType, "invoke", paramTypes, List.of(), "Ljava/lang/Object;",
                AccessFlags.PUBLIC.getValue() | AccessFlags.STATIC.getValue(),
                Set.of(), null, 10, 4
        );
        BasicBlock bb = proxy.createBasicBlock();
        bb.setEntry(true);

        // v0 = StringDecryptor.d(p0, p2)
        InstructionIR decCls = InstructionIR.withReference(Opcode.INVOKE_STATIC, decryptRef, 6, 8);
        decCls.setFusedMoveResult(new FusedInvoke(Opcode.MOVE_RESULT_OBJECT, 0, -1));
        bb.addInstruction(decCls);

        // v1 = StringDecryptor.d(p1, p2)
        InstructionIR decMethod = InstructionIR.withReference(Opcode.INVOKE_STATIC, decryptRef, 7, 8);
        decMethod.setFusedMoveResult(new FusedInvoke(Opcode.MOVE_RESULT_OBJECT, 1, -1));
        bb.addInstruction(decMethod);

        // v2 = Class.forName(v0)
        InstructionIR forName = InstructionIR.withReference(
                Opcode.INVOKE_STATIC,
                new ImmutableMethodReference("Ljava/lang/Class;", "forName", List.of("Ljava/lang/String;"), "Ljava/lang/Class;"),
                0
        );
        forName.setFusedMoveResult(new FusedInvoke(Opcode.MOVE_RESULT_OBJECT, 2, -1));
        bb.addInstruction(forName);

        // v4 = new Class[0]
        bb.addInstruction(InstructionIR.constInt(5, 0));
        bb.addInstruction(InstructionIR.withReference(Opcode.NEW_ARRAY, new ImmutableTypeReference("[Ljava/lang/Class;"), 4, 5));

        // v3 = v2.getDeclaredMethod(v1, v4)
        InstructionIR getMethod = InstructionIR.withReference(
                Opcode.INVOKE_VIRTUAL,
                new ImmutableMethodReference("Ljava/lang/Class;", "getDeclaredMethod",
                        List.of("Ljava/lang/String;", "[Ljava/lang/Class;"), "Ljava/lang/reflect/Method;"),
                2, 1, 4
        );
        getMethod.setFusedMoveResult(new FusedInvoke(Opcode.MOVE_RESULT_OBJECT, 3, -1));
        bb.addInstruction(getMethod);

        // v3.setAccessible(true)
        bb.addInstruction(InstructionIR.constInt(5, 1));
        bb.addInstruction(InstructionIR.withReference(
                Opcode.INVOKE_VIRTUAL,
                new ImmutableMethodReference("Ljava/lang/reflect/Method;", "setAccessible", List.of("Z"), "V"),
                3, 5
        ));

        // v5 = new Object[0]
        bb.addInstruction(InstructionIR.constInt(4, 0));
        bb.addInstruction(InstructionIR.withReference(Opcode.NEW_ARRAY, new ImmutableTypeReference("[Ljava/lang/Object;"), 5, 4));

        // v0 = v3.invoke(p3, v5)
        InstructionIR invoke = InstructionIR.withReference(
                Opcode.INVOKE_VIRTUAL,
                new ImmutableMethodReference("Ljava/lang/reflect/Method;", "invoke",
                        List.of("Ljava/lang/Object;", "[Ljava/lang/Object;"), "Ljava/lang/Object;"),
                3, 9, 5
        );
        invoke.setFusedMoveResult(new FusedInvoke(Opcode.MOVE_RESULT_OBJECT, 0, -1));
        bb.addInstruction(invoke);
        bb.addInstruction(InstructionIR.simple(Opcode.RETURN_OBJECT, 0));

        cls.getMethods().add(proxy);
        reflectionProxyMethod = new ImmutableMethodReference(classType, "invoke", paramTypes, "Ljava/lang/Object;");
        return reflectionProxyMethod;
    }

    /**
     * 仅在 minSdk >= 26 时可用：注入 invoke-custom 的 BootstrapMethod 类并构造 CallSiteReference。
     */
    public CallSiteReference createBootstrapCallSite(MethodReference target, boolean isStatic) {
        if (config.getMinSdk() < 26) {
            throw new IllegalStateException("invoke-custom 仅在 minSdk >= 26 时受支持，当前 minSdk=" + config.getMinSdk());
        }
        MethodReference bsm = ensureBootstrapDispatcher();
        List<String> callParams = new ArrayList<>();
        if (!isStatic) {
            callParams.add(target.getDefiningClass());
        }
        for (CharSequence cs : target.getParameterTypes()) {
            callParams.add(cs.toString());
        }
        ImmutableMethodProtoReference proto = new ImmutableMethodProtoReference(callParams, target.getReturnType());
        ImmutableMethodHandleReference handle = new ImmutableMethodHandleReference(
                MethodHandleType.INVOKE_STATIC, bsm
        );
        String callSiteName = "cs_" + (callSiteCounter++);
        return new ImmutableCallSiteReference(
                callSiteName,
                handle,
                target.getName(),
                proto,
                List.of(
                        new ImmutableStringEncodedValue(DexTypeUtils.descriptorToJavaName(target.getDefiningClass())),
                        new ImmutableStringEncodedValue(target.getName())
                )
        );
    }

    private MethodReference ensureBootstrapDispatcher() {
        if (bootstrapMethodRef != null) {
            return bootstrapMethodRef;
        }
        String classType = SYNTH_PACKAGE + "CallSiteBootstrap;";
        ClassIR cls = findOrCreateSyntheticClass(classType, "Ljava/lang/Object;");
        List<String> params = List.of(
                "Ljava/lang/invoke/MethodHandles$Lookup;",
                "Ljava/lang/String;",
                "Ljava/lang/invoke/MethodType;",
                "Ljava/lang/String;",
                "Ljava/lang/String;"
        );
        // p0=lookup(v3), p1=name(v4), p2=methodType(v5), p3=className(v6), p4=methodName(v7)
        MethodIR bsm = new MethodIR(
                classType, "bootstrap", params, List.of(), "Ljava/lang/invoke/CallSite;",
                AccessFlags.PUBLIC.getValue() | AccessFlags.STATIC.getValue(),
                Set.of(), null, 8, 5
        );
        BasicBlock bb = bsm.createBasicBlock();
        bb.setEntry(true);

        // v0 = Class.forName(p3)
        InstructionIR forName = InstructionIR.withReference(
                Opcode.INVOKE_STATIC,
                new ImmutableMethodReference("Ljava/lang/Class;", "forName", List.of("Ljava/lang/String;"), "Ljava/lang/Class;"),
                6
        );
        forName.setFusedMoveResult(new FusedInvoke(Opcode.MOVE_RESULT_OBJECT, 0, -1));
        bb.addInstruction(forName);

        // v1 = lookup.findStatic(v0, p4, p2)
        InstructionIR findStatic = InstructionIR.withReference(
                Opcode.INVOKE_VIRTUAL,
                new ImmutableMethodReference(
                        "Ljava/lang/invoke/MethodHandles$Lookup;", "findStatic",
                        List.of("Ljava/lang/Class;", "Ljava/lang/String;", "Ljava/lang/invoke/MethodType;"),
                        "Ljava/lang/invoke/MethodHandle;"
                ),
                3, 0, 7, 5
        );
        findStatic.setFusedMoveResult(new FusedInvoke(Opcode.MOVE_RESULT_OBJECT, 1, -1));
        bb.addInstruction(findStatic);

        // v2 = new ConstantCallSite(v1)
        bb.addInstruction(InstructionIR.withReference(
                Opcode.NEW_INSTANCE, new ImmutableTypeReference("Ljava/lang/invoke/ConstantCallSite;"), 2
        ));
        bb.addInstruction(InstructionIR.withReference(
                Opcode.INVOKE_DIRECT,
                new ImmutableMethodReference("Ljava/lang/invoke/ConstantCallSite;", "<init>",
                        List.of("Ljava/lang/invoke/MethodHandle;"), "V"),
                2, 1
        ));
        bb.addInstruction(InstructionIR.simple(Opcode.RETURN_OBJECT, 2));

        cls.getMethods().add(bsm);
        bootstrapMethodRef = new ImmutableMethodReference(classType, "bootstrap", params, "Ljava/lang/invoke/CallSite;");
        return bootstrapMethodRef;
    }

    /**
     * 按需注入跨类状态字段池类 StateHub（含 24 个静态 int 字段 r0..r23）。
     * 每个字段在全局真实路径上绑定唯一不变量 trueValue，在 <clinit> 中刻意初始化为假分支值 fakeValue1，
     * 并在全应用不可达假分支中被随机写入 fakeValue1/fakeValue2，彻底破坏跨类常量传播。
     */
    public List<StateFieldSpec> ensureStateHub() {
        if (!stateFieldSpecs.isEmpty()) {
            return stateFieldSpecs;
        }
        String classType = SYNTH_PACKAGE + "StateHub;";
        ClassIR cls = findOrCreateSyntheticClass(classType, "Ljava/lang/Object;");

        MethodIR clinit = new MethodIR(
                classType, "<clinit>", List.of(), List.of(), "V",
                AccessFlags.STATIC.getValue() | AccessFlags.CONSTRUCTOR.getValue(),
                Set.of(), null, 1, 0
        );
        BasicBlock bb = clinit.createBasicBlock();
        bb.setEntry(true);

        for (int i = 0; i < STATE_FIELD_COUNT; i++) {
            String fieldName = "r" + i;
            cls.getFields().add(new ImmutableField(
                    classType, fieldName, "I",
                    AccessFlags.PUBLIC.getValue() | AccessFlags.STATIC.getValue(),
                    null, Set.of(), Set.of()
            ));
            FieldReference fieldRef = new ImmutableFieldReference(classType, fieldName, "I");
            int trueVal = nonZeroRandom(random);
            int fake1 = distinctRandom(random, trueVal, 0);
            int fake2 = distinctRandom(random, trueVal, fake1);
            StateFieldSpec spec = new StateFieldSpec(fieldRef, trueVal, fake1, fake2);
            stateFieldSpecs.add(spec);

            // 在 <clinit> 中刻意写入假值 fake1，误导仅检查静态初始化器的逆向分析
            bb.addInstruction(InstructionIR.constInt(0, fake1));
            bb.addInstruction(InstructionIR.withReference(Opcode.SPUT, fieldRef, 0));
        }
        bb.addInstruction(InstructionIR.simple(Opcode.RETURN_VOID));
        cls.getMethods().add(clinit);
        return stateFieldSpecs;
    }

    /**
     * 随机选取 1 个状态字段规格，供不可达假分支执行诱饵写入污染。
     */
    public StateFieldSpec pickRandomStateField(DeterministicRandom rng) {
        List<StateFieldSpec> specs = ensureStateHub();
        return specs.get(rng.nextInt(specs.size()));
    }

    /**
     * 随机选取 count 个互不相同的状态字段规格，供跨类间接路由决策树使用。
     */
    public List<StateFieldSpec> pickDistinctStateFields(int count, DeterministicRandom rng) {
        List<StateFieldSpec> specs = ensureStateHub();
        int n = Math.min(count, specs.size());
        List<StateFieldSpec> picked = new ArrayList<>(n);
        java.util.Set<Integer> used = new java.util.HashSet<>();
        while (picked.size() < n) {
            int idx = rng.nextInt(specs.size());
            if (used.add(idx)) {
                picked.add(specs.get(idx));
            }
        }
        return picked;
    }

    /**
     * 为指定 32 位整型常量注册跨类状态决策树路由方法（0 参数，3 层嵌套 if/else if/else）。
     * 按常量值自动去重；超过方法数上限时返回 null 以便回退到常规常量拆分。
     */
    public IndirectCallPlan registerIndirectIntConstant(int realValue, DeterministicRandom rng) {
        IndirectCallPlan existing = indirectIntCache.get(realValue);
        if (existing != null) {
            return existing;
        }
        if (indirectIntCache.size() >= MAX_INDIRECT_INT_METHODS) {
            return null;
        }
        List<StateFieldSpec> fields = pickDistinctStateFields(3, rng);
        StateFieldSpec fA = fields.get(0);
        StateFieldSpec fB = fields.get(1);
        StateFieldSpec fC = fields.get(2);

        int idx = indirectIntCache.size();
        ClassIR routerCls = getOrCreateRouterClass(constRouterClasses, "ConstRouter", idx);
        String methodName = "c_" + idx;
        MethodIR m = new MethodIR(
                routerCls.getType(), methodName, List.of(), List.of(), "I",
                AccessFlags.PUBLIC.getValue() | AccessFlags.STATIC.getValue(),
                Set.of(), null, 2, 0
        );

        BasicBlock bbCheckA = m.createBasicBlock();
        bbCheckA.setEntry(true);
        BasicBlock bbCheckB = m.createBasicBlock();
        BasicBlock bbCheckC = m.createBasicBlock();
        BasicBlock bbRealRet = m.createBasicBlock();
        BasicBlock bbCheckCFake = m.createBasicBlock();
        BasicBlock bbFakeRetC1 = m.createBasicBlock();
        BasicBlock bbFakeRetC2 = m.createBasicBlock();
        BasicBlock bbCheckBFake = m.createBasicBlock();
        BasicBlock bbFakeRetB1 = m.createBasicBlock();
        BasicBlock bbFakeRetB2 = m.createBasicBlock();
        BasicBlock bbFakeRetA = m.createBasicBlock();

        // if (rA == trueA) -> bbCheckB else -> bbFakeRetA
        bbCheckA.addInstruction(InstructionIR.withReference(Opcode.SGET, fA.field(), 0));
        bbCheckA.addInstruction(InstructionIR.constInt(1, fA.trueValue()));
        bbCheckA.addInstruction(InstructionIR.branchIf(Opcode.IF_NE, bbFakeRetA.getId(), 0, 1));

        // if (rB == trueB) -> bbCheckC else -> bbCheckBFake
        bbCheckB.addInstruction(InstructionIR.withReference(Opcode.SGET, fB.field(), 0));
        bbCheckB.addInstruction(InstructionIR.constInt(1, fB.trueValue()));
        bbCheckB.addInstruction(InstructionIR.branchIf(Opcode.IF_NE, bbCheckBFake.getId(), 0, 1));

        // if (rC == trueC) -> bbRealRet else -> bbCheckCFake
        bbCheckC.addInstruction(InstructionIR.withReference(Opcode.SGET, fC.field(), 0));
        bbCheckC.addInstruction(InstructionIR.constInt(1, fC.trueValue()));
        bbCheckC.addInstruction(InstructionIR.branchIf(Opcode.IF_NE, bbCheckCFake.getId(), 0, 1));

        // 真实返回分支
        bbRealRet.addInstruction(InstructionIR.constInt(0, realValue));
        bbRealRet.addInstruction(InstructionIR.simple(Opcode.RETURN, 0));

        // else if (rC == fakeC1) -> bbFakeRetC1 else -> bbFakeRetC2
        bbCheckCFake.addInstruction(InstructionIR.constInt(1, fC.fakeValue1()));
        bbCheckCFake.addInstruction(InstructionIR.branchIf(Opcode.IF_NE, bbFakeRetC2.getId(), 0, 1));

        bbFakeRetC1.addInstruction(InstructionIR.constInt(0, distinctRandom(rng, realValue, 0)));
        bbFakeRetC1.addInstruction(InstructionIR.simple(Opcode.RETURN, 0));

        bbFakeRetC2.addInstruction(InstructionIR.constInt(0, distinctRandom(rng, realValue, 1)));
        bbFakeRetC2.addInstruction(InstructionIR.simple(Opcode.RETURN, 0));

        // else if (rB == fakeB1) -> bbFakeRetB1 else -> bbFakeRetB2
        bbCheckBFake.addInstruction(InstructionIR.constInt(1, fB.fakeValue1()));
        bbCheckBFake.addInstruction(InstructionIR.branchIf(Opcode.IF_NE, bbFakeRetB2.getId(), 0, 1));

        bbFakeRetB1.addInstruction(InstructionIR.constInt(0, distinctRandom(rng, realValue, 2)));
        bbFakeRetB1.addInstruction(InstructionIR.simple(Opcode.RETURN, 0));

        bbFakeRetB2.addInstruction(InstructionIR.constInt(0, distinctRandom(rng, realValue, 3)));
        bbFakeRetB2.addInstruction(InstructionIR.simple(Opcode.RETURN, 0));

        // 最外层 else
        bbFakeRetA.addInstruction(InstructionIR.constInt(0, distinctRandom(rng, realValue, 4)));
        bbFakeRetA.addInstruction(InstructionIR.simple(Opcode.RETURN, 0));

        routerCls.getMethods().add(m);
        MethodReference ref = new ImmutableMethodReference(routerCls.getType(), methodName, List.of(), "I");
        IndirectCallPlan plan = new IndirectCallPlan(ref, List.copyOf(fields));
        indirectIntCache.put(realValue, plan);
        return plan;
    }

    /**
     * 为指定字符串常量注册跨类状态决策树解密路由方法（0 参数，3 层嵌套 if/else if/else）。
     * 真实分支与假分支均调用 StringDecryptor.d(...) 返回密文解密结果，按明文自动去重。
     */
    public IndirectCallPlan registerIndirectStringConstant(String plainString, DeterministicRandom rng) {
        IndirectCallPlan existing = indirectStringCache.get(plainString);
        if (existing != null) {
            return existing;
        }
        if (indirectStringCache.size() >= MAX_INDIRECT_STRING_METHODS) {
            return null;
        }
        MethodReference decryptRef = ensureStringDecryptor();
        FieldReference sinkField = ensureOpaqueSinkField();
        List<StateFieldSpec> fields = pickDistinctStateFields(3, rng);
        StateFieldSpec fA = fields.get(0);
        StateFieldSpec fB = fields.get(1);
        StateFieldSpec fC = fields.get(2);

        int idx = indirectStringCache.size();
        ClassIR routerCls = getOrCreateRouterClass(stringRouterClasses, "StringRouter", idx);
        String methodName = "s_" + idx;
        MethodIR m = new MethodIR(
                routerCls.getType(), methodName, List.of(), List.of(), "Ljava/lang/String;",
                AccessFlags.PUBLIC.getValue() | AccessFlags.STATIC.getValue(),
                Set.of(), null, 3, 0
        );

        BasicBlock bbCheckA = m.createBasicBlock();
        bbCheckA.setEntry(true);
        BasicBlock bbCheckB = m.createBasicBlock();
        BasicBlock bbCheckC = m.createBasicBlock();
        BasicBlock bbRealRet = m.createBasicBlock();
        BasicBlock bbCheckCFake = m.createBasicBlock();
        BasicBlock bbFakeRetC1 = m.createBasicBlock();
        BasicBlock bbFakeRetC2 = m.createBasicBlock();
        BasicBlock bbFakeRetB = m.createBasicBlock();
        BasicBlock bbFakeRetA = m.createBasicBlock();

        bbCheckA.addInstruction(InstructionIR.withReference(Opcode.SGET, fA.field(), 0));
        bbCheckA.addInstruction(InstructionIR.constInt(1, fA.trueValue()));
        bbCheckA.addInstruction(InstructionIR.branchIf(Opcode.IF_NE, bbFakeRetA.getId(), 0, 1));

        bbCheckB.addInstruction(InstructionIR.withReference(Opcode.SGET, fB.field(), 0));
        bbCheckB.addInstruction(InstructionIR.constInt(1, fB.trueValue()));
        bbCheckB.addInstruction(InstructionIR.branchIf(Opcode.IF_NE, bbFakeRetB.getId(), 0, 1));

        bbCheckC.addInstruction(InstructionIR.withReference(Opcode.SGET, fC.field(), 0));
        bbCheckC.addInstruction(InstructionIR.constInt(1, fC.trueValue()));
        bbCheckC.addInstruction(InstructionIR.branchIf(Opcode.IF_NE, bbCheckCFake.getId(), 0, 1));

        // 真实分支：解密明文并返回
        emitDecryptStringReturn(bbRealRet, decryptRef, plainString, rng);

        // else if (rC == fakeC1)
        bbCheckCFake.addInstruction(InstructionIR.constInt(1, fC.fakeValue1()));
        bbCheckCFake.addInstruction(InstructionIR.branchIf(Opcode.IF_NE, bbFakeRetC2.getId(), 0, 1));

        emitDecoyStringReturn(bbFakeRetC1, decryptRef, sinkField, plainString.length(), rng);
        emitDecoyStringReturn(bbFakeRetC2, decryptRef, sinkField, plainString.length(), rng);
        emitDecoyStringReturn(bbFakeRetB, decryptRef, sinkField, plainString.length(), rng);
        emitDecoyStringReturn(bbFakeRetA, decryptRef, sinkField, plainString.length(), rng);

        routerCls.getMethods().add(m);
        MethodReference ref = new ImmutableMethodReference(
                routerCls.getType(), methodName, List.of(), "Ljava/lang/String;"
        );
        IndirectCallPlan plan = new IndirectCallPlan(ref, List.copyOf(fields));
        indirectStringCache.put(plainString, plan);
        return plan;
    }

    /**
     * 注册带跨类状态门控的跳板分发方法：
     * 仅当 2 个 StateHub 字段均等于约定真值时才转发到真实目标方法，
     * 假分支写入 OpaqueRuntimeState.SINK 副作用并返回类型安全默认值。
     */
    public IndirectCallPlan registerStateGatedTrampoline(
            MethodReference target,
            Opcode invokeOpcode,
            DeterministicRandom rng
    ) {
        boolean isStatic = invokeOpcode == Opcode.INVOKE_STATIC || invokeOpcode == Opcode.INVOKE_STATIC_RANGE;
        String cacheKey = "gated|" + invokeOpcode.name + "|" + target.getDefiningClass() + "->" + target.getName()
                + target.getParameterTypes() + target.getReturnType();
        IndirectCallPlan cached = gatedTrampolineCache.get(cacheKey);
        if (cached != null) {
            return cached;
        }

        if (trampolineClass == null) {
            trampolineClass = findOrCreateSyntheticClass(SYNTH_PACKAGE + "CallTrampoline;", "Ljava/lang/Object;");
        }
        List<StateFieldSpec> fields = pickDistinctStateFields(2, rng);
        StateFieldSpec fA = fields.get(0);
        StateFieldSpec fB = fields.get(1);
        FieldReference sinkField = ensureOpaqueSinkField();

        List<String> trampolineParams = new ArrayList<>();
        if (!isStatic) {
            trampolineParams.add(target.getDefiningClass());
        }
        for (CharSequence cs : target.getParameterTypes()) {
            trampolineParams.add(cs.toString());
        }
        String retType = target.getReturnType();
        int insSize = DexTypeUtils.calculateParameterRegisterCount(true, trampolineParams);
        // 固定预留 2 个局部槽（v0, v1），既可用于状态校验又可承接 32/64 位返回值
        int localRegs = 2;
        int totalRegs = localRegs + insSize;
        String trampolineName = "gt_" + gatedTrampolineCache.size();

        MethodIR m = new MethodIR(
                trampolineClass.getType(), trampolineName, trampolineParams, List.of(), retType,
                AccessFlags.PUBLIC.getValue() | AccessFlags.STATIC.getValue(),
                Set.of(), null, totalRegs, insSize
        );

        BasicBlock bbCheckA = m.createBasicBlock();
        bbCheckA.setEntry(true);
        BasicBlock bbCheckB = m.createBasicBlock();
        BasicBlock bbRealCall = m.createBasicBlock();
        BasicBlock bbFakeBranch1 = m.createBasicBlock();
        BasicBlock bbFakeBranch2 = m.createBasicBlock();

        // if (rA == trueA) -> bbCheckB else -> bbFakeBranch1
        bbCheckA.addInstruction(InstructionIR.withReference(Opcode.SGET, fA.field(), 0));
        bbCheckA.addInstruction(InstructionIR.constInt(1, fA.trueValue()));
        bbCheckA.addInstruction(InstructionIR.branchIf(Opcode.IF_NE, bbFakeBranch1.getId(), 0, 1));

        // if (rB == trueB) -> bbRealCall else -> bbFakeBranch2
        bbCheckB.addInstruction(InstructionIR.withReference(Opcode.SGET, fB.field(), 0));
        bbCheckB.addInstruction(InstructionIR.constInt(1, fB.trueValue()));
        bbCheckB.addInstruction(InstructionIR.branchIf(Opcode.IF_NE, bbFakeBranch2.getId(), 0, 1));

        // 真实调用转发分支（任意参数槽 >= 16 或参数 > 5 槽时自动切换 range）
        boolean needRange = insSize > 5 || totalRegs > 16;
        Opcode forwardOp = chooseForwardOpcode(invokeOpcode, needRange);
        InstructionIR call;
        if (forwardOp.name.endsWith("/range")) {
            call = new InstructionIR(-1, -1, forwardOp);
            call.setReference(target);
            call.setRange(true);
            call.setRangeStart(localRegs);
            call.setRangeCount(insSize);
        } else {
            int[] argRegs = new int[insSize];
            for (int i = 0; i < insSize; i++) {
                argRegs[i] = localRegs + i;
            }
            call = InstructionIR.withReference(forwardOp, target, argRegs);
        }

        if ("V".equals(retType)) {
            bbRealCall.addInstruction(call);
            bbRealCall.addInstruction(InstructionIR.simple(Opcode.RETURN_VOID));
        } else if (DexTypeUtils.isWideType(retType)) {
            call.setFusedMoveResult(new FusedInvoke(Opcode.MOVE_RESULT_WIDE, 0, -1));
            bbRealCall.addInstruction(call);
            bbRealCall.addInstruction(InstructionIR.simple(Opcode.RETURN_WIDE, 0));
        } else if (DexTypeUtils.isReferenceType(retType)) {
            call.setFusedMoveResult(new FusedInvoke(Opcode.MOVE_RESULT_OBJECT, 0, -1));
            bbRealCall.addInstruction(call);
            bbRealCall.addInstruction(InstructionIR.simple(Opcode.RETURN_OBJECT, 0));
        } else {
            call.setFusedMoveResult(new FusedInvoke(Opcode.MOVE_RESULT, 0, -1));
            bbRealCall.addInstruction(call);
            bbRealCall.addInstruction(InstructionIR.simple(Opcode.RETURN, 0));
        }

        // 假分支 1 / 2：写入 SINK 副作用并污染另一状态字段，返回类型安全默认值
        emitTrampolineDecoyReturn(bbFakeBranch1, sinkField, fB, retType, rng);
        emitTrampolineDecoyReturn(bbFakeBranch2, sinkField, fA, retType, rng);

        trampolineClass.getMethods().add(m);
        MethodReference ref = new ImmutableMethodReference(
                trampolineClass.getType(), trampolineName, trampolineParams, retType
        );
        IndirectCallPlan plan = new IndirectCallPlan(ref, List.copyOf(fields));
        gatedTrampolineCache.put(cacheKey, plan);
        return plan;
    }

    private ClassIR getOrCreateRouterClass(List<ClassIR> pool, String prefix, int methodIndex) {
        int bucket = methodIndex / MAX_METHODS_PER_ROUTER_CLASS;
        while (pool.size() <= bucket) {
            String classType = SYNTH_PACKAGE + prefix + pool.size() + ";";
            pool.add(findOrCreateSyntheticClass(classType, "Ljava/lang/Object;"));
        }
        return pool.get(bucket);
    }

    private void emitDecryptStringReturn(BasicBlock bb, MethodReference decryptRef, String plain, DeterministicRandom rng) {
        int key = rng.nextInt();
        String enc = CryptoPrimitives.encryptString(plain, key);
        bb.addInstruction(InstructionIR.withReference(Opcode.CONST_STRING, new ImmutableStringReference(enc), 0));
        bb.addInstruction(InstructionIR.constInt(1, key));
        InstructionIR call = InstructionIR.withReference(Opcode.INVOKE_STATIC, decryptRef, 0, 1);
        call.setFusedMoveResult(new FusedInvoke(Opcode.MOVE_RESULT_OBJECT, 2, -1));
        bb.addInstruction(call);
        bb.addInstruction(InstructionIR.simple(Opcode.RETURN_OBJECT, 2));
    }

    private void emitDecoyStringReturn(
            BasicBlock bb,
            MethodReference decryptRef,
            FieldReference sinkField,
            int targetLen,
            DeterministicRandom rng
    ) {
        int len = Math.max(2, Math.min(12, targetLen));
        StringBuilder sb = new StringBuilder(len);
        for (int i = 0; i < len; i++) {
            sb.append((char) ('a' + rng.nextInt(26)));
        }
        bb.addInstruction(InstructionIR.constInt(0, rng.nextInt()));
        bb.addInstruction(InstructionIR.withReference(Opcode.SPUT, sinkField, 0));
        emitDecryptStringReturn(bb, decryptRef, sb.toString(), rng);
    }

    private void emitTrampolineDecoyReturn(
            BasicBlock bb,
            FieldReference sinkField,
            StateFieldSpec decoyField,
            String retType,
            DeterministicRandom rng
    ) {
        bb.addInstruction(InstructionIR.constInt(0, decoyField.pickFakeValue(rng)));
        bb.addInstruction(InstructionIR.withReference(Opcode.SPUT, sinkField, 0));
        if ("V".equals(retType)) {
            bb.addInstruction(InstructionIR.simple(Opcode.RETURN_VOID));
        } else if (DexTypeUtils.isWideType(retType)) {
            bb.addInstruction(InstructionIR.constWide(0, 0L));
            bb.addInstruction(InstructionIR.simple(Opcode.RETURN_WIDE, 0));
        } else if (DexTypeUtils.isReferenceType(retType)) {
            bb.addInstruction(InstructionIR.constInt(0, 0));
            bb.addInstruction(InstructionIR.simple(Opcode.RETURN_OBJECT, 0));
        } else {
            bb.addInstruction(InstructionIR.constInt(0, 0));
            bb.addInstruction(InstructionIR.simple(Opcode.RETURN, 0));
        }
    }

    private static int nonZeroRandom(DeterministicRandom rng) {
        int v = rng.nextInt();
        return v == 0 ? 0x3A5C7E91 : v;
    }

    private static int distinctRandom(DeterministicRandom rng, int avoid1, int avoid2) {
        int v;
        do {
            v = rng.nextInt();
        } while (v == avoid1 || v == avoid2 || v == 0);
        return v;
    }

    private ClassIR findOrCreateSyntheticClass(String classType, String superclass) {
        ClassIR existing = application.findClass(classType);
        if (existing != null) {
            return existing;
        }
        ClassIR created = new ClassIR(
                classType,
                AccessFlags.PUBLIC.getValue() | AccessFlags.FINAL.getValue() | AccessFlags.SYNTHETIC.getValue(),
                superclass,
                List.of(),
                null,
                Set.of(),
                new ArrayList<>(),
                null
        );
        created.setSynthetic(true);
        application.addClass(created);
        return created;
    }

    private static Opcode chooseForwardOpcode(Opcode original, boolean useRange) {
        return switch (original) {
            case INVOKE_STATIC, INVOKE_STATIC_RANGE -> useRange ? Opcode.INVOKE_STATIC_RANGE : Opcode.INVOKE_STATIC;
            case INVOKE_INTERFACE, INVOKE_INTERFACE_RANGE -> useRange ? Opcode.INVOKE_INTERFACE_RANGE : Opcode.INVOKE_INTERFACE;
            case INVOKE_DIRECT, INVOKE_DIRECT_RANGE -> useRange ? Opcode.INVOKE_DIRECT_RANGE : Opcode.INVOKE_DIRECT;
            default -> useRange ? Opcode.INVOKE_VIRTUAL_RANGE : Opcode.INVOKE_VIRTUAL;
        };
    }
}
