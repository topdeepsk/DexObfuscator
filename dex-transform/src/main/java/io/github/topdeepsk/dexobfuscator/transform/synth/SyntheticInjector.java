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
import io.github.topdeepsk.dexobfuscator.ir.model.ArrayPayloadData;
import io.github.topdeepsk.dexobfuscator.ir.model.BasicBlock;
import io.github.topdeepsk.dexobfuscator.ir.model.ClassIR;
import io.github.topdeepsk.dexobfuscator.ir.model.FusedInvoke;
import io.github.topdeepsk.dexobfuscator.ir.model.InstructionIR;
import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;
import io.github.topdeepsk.dexobfuscator.transform.primitives.CryptoPrimitives;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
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

    private static final Set<String> JAVA_KEYWORDS = Set.of(
            "abstract", "assert", "boolean", "break", "byte", "case", "catch", "char", "class", "const",
            "continue", "default", "do", "double", "else", "enum", "extends", "final", "finally", "float",
            "for", "goto", "if", "implements", "import", "instanceof", "int", "interface", "long", "native",
            "new", "package", "private", "protected", "public", "return", "short", "static", "strictfp",
            "super", "switch", "synchronized", "this", "throw", "throws", "transient", "try", "void",
            "volatile", "while", "true", "false", "null", "var", "yield", "record", "sealed", "permits"
    );

    private static final Set<String> RESERVED_TOP_PACKAGES = Set.of(
            "java", "javax", "android", "androidx", "kotlin", "kotlinx", "dalvik", "sun", "com", "org", "io", "net"
    );

    private final ApplicationIR application;
    private final ObfuscationConfig config;
    private final DeterministicRandom random;
    private final String synthPackagePrefix;
    private final Set<String> usedClassNames = new HashSet<>();
    private final Map<String, Set<String>> usedMemberNamesByClass = new HashMap<>();

    private MethodReference stringDecryptMethod;
    private String stacklessExceptionType;
    private FieldReference stacklessExceptionInstanceField;
    private String opaqueStateClassType;
    private FieldReference opaqueStateField;
    private FieldReference opaqueSinkField;
    private String stateHubClassType;
    private ClassIR trampolineClass;
    private final Map<String, MethodReference> trampolineCache = new LinkedHashMap<>();
    private final Map<String, IndirectCallPlan> gatedTrampolineCache = new LinkedHashMap<>();
    private final Map<String, IndirectCallPlan> relayTrampolineCache = new LinkedHashMap<>();
    private final List<ClassIR> callRelayClasses = new ArrayList<>();
    private int relayMethodCounter = 0;
    private static final int MAX_METHODS_PER_RELAY_CLASS = 1024;
    private final List<StateFieldSpec> stateFieldSpecs = new ArrayList<>();
    private final Map<Integer, IndirectCallPlan> indirectIntCache = new LinkedHashMap<>();
    private final Map<String, IndirectCallPlan> indirectStringCache = new LinkedHashMap<>();
    /** 合并整型与字符串常量路由类池，最大化触发 DEX 同参数列表不同返回类型重载 */
    private final List<ClassIR> sharedRouterClasses = new ArrayList<>();
    /** DEX 返回类型重载池：按 classKey|paramTypes 复用同名方法于不同 returnType（DEX/ART 合法，Java 源码非法） */
    private final Map<String, List<OverloadBucket>> overloadBucketsByClassAndParams = new HashMap<>();

    private static final class OverloadBucket {
        final String name;
        final Set<String> usedReturnTypes = new HashSet<>();

        OverloadBucket(String name) {
            this.name = name;
        }
    }
    private final List<VaultShard> vaultShards = new ArrayList<>();
    private final Map<String, VaultEntry> vaultStringCache = new LinkedHashMap<>();
    private static final int STATE_FIELD_COUNT = 24;
    private static final int MAX_INDIRECT_INT_METHODS = 1024;
    private static final int MAX_INDIRECT_STRING_METHODS = 1024;
    private static final int MAX_METHODS_PER_ROUTER_CLASS = 256;
    private static final int MAX_VAULT_SHARD_CHARS = 16000;
    private MethodReference reflectionProxyMethod;
    private MethodReference bootstrapMethodRef;
    private int callSiteCounter = 0;

    /**
     * StringVault 跨类密文池调用方案：
     * 调用前先写入 requiredWrites 中的 StateHub 真值字段，再传入全整型参数 argValues 调用 method，彻底消除 const-string。
     */
    public record VaultCallPlan(MethodReference method, List<StateFieldSpec> requiredWrites, int[] argValues) {
    }

    private record VaultMethodSpec(
            int variant,
            MethodReference method,
            StateFieldSpec offField,
            StateFieldSpec lenField,
            StateFieldSpec keyField,
            int guardConst
    ) {
    }

    private record VaultEntry(VaultShard shard, int variant, int off, int len, int key, int salt, int slotId) {
    }

    private static final class VaultShard {
        final ClassIR cls;
        final FieldReference dataField;
        final FieldReference cacheField;
        final List<Number> elements = new ArrayList<>();
        final InstructionIR sizeConstInstr;
        final InstructionIR fillArrayInstr;
        final InstructionIR cacheSizeConstInstr;
        final List<VaultMethodSpec> variants = new ArrayList<>();
        int entryCount = 0;

        VaultShard(
                ClassIR cls,
                FieldReference dataField,
                FieldReference cacheField,
                InstructionIR sizeConstInstr,
                InstructionIR fillArrayInstr,
                InstructionIR cacheSizeConstInstr
        ) {
            this.cls = cls;
            this.dataField = dataField;
            this.cacheField = cacheField;
            this.sizeConstInstr = sizeConstInstr;
            this.fillArrayInstr = fillArrayInstr;
            this.cacheSizeConstInstr = cacheSizeConstInstr;
        }
    }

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
        this.synthPackagePrefix = generateRandomPackagePrefix();
    }

    /**
     * 返回本次混淆运行确定性随机生成的合成类 DEX 包前缀（如 {@code Lvkp/qzm/}）。
     */
    public String getSyntheticPackagePrefix() {
        return synthPackagePrefix;
    }

    /**
     * 判断指定类是否为合成基础设施类（异常信号类、不透明状态类、跨类状态池类），
     * 这些类在合成类自混淆阶段跳过以避免类初始化死锁或递归自抛。
     */
    public boolean isSyntheticInfrastructureClass(String classType) {
        if (classType == null) {
            return false;
        }
        return classType.equals(stacklessExceptionType)
                || classType.equals(opaqueStateClassType)
                || classType.equals(stateHubClassType);
    }

    /**
     * 按需注入字符串运行时解密类并返回解密方法引用：
     * public static String d(String encoded, int key)
     */
    public MethodReference ensureStringDecryptor() {
        if (stringDecryptMethod != null) {
            return stringDecryptMethod;
        }
        String classType = nextRandomClassType();
        ClassIR cls = findOrCreateSyntheticClass(classType, "Ljava/lang/Object;");

        // public static String <rand>(String p0, int p1)
        // 局部变量：v0=char[], v1=len, v2=i, v3=charVal, v4=mask, v5=step(31)/const, p0=v6(encoded), p1=v7(key)
        List<String> paramTypes = List.of("Ljava/lang/String;", "I");
        String methodName = nextRandomMemberName(classType);
        MethodIR decrypt = new MethodIR(
                classType, methodName, paramTypes, List.of(), "Ljava/lang/String;",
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
        stringDecryptMethod = new ImmutableMethodReference(classType, methodName, paramTypes, "Ljava/lang/String;");
        return stringDecryptMethod;
    }

    /**
     * 按需注入无栈追踪自定义单例异常类（继承 RuntimeException，重写 fillInStackTrace() 返回 this）。
     */
    public FieldReference ensureStacklessException() {
        if (stacklessExceptionInstanceField != null) {
            return stacklessExceptionInstanceField;
        }
        String classType = nextRandomClassType();
        ClassIR cls = findOrCreateSyntheticClass(classType, "Ljava/lang/RuntimeException;");

        String instanceFieldName = nextRandomMemberName(classType);
        Field instanceField = new ImmutableField(
                classType, instanceFieldName, classType,
                AccessFlags.PUBLIC.getValue() | AccessFlags.STATIC.getValue() | AccessFlags.FINAL.getValue(),
                null, Set.of(), Set.of()
        );
        cls.getFields().add(instanceField);
        FieldReference fieldRef = new ImmutableFieldReference(classType, instanceFieldName, classType);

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
        String classType = nextRandomClassType();
        opaqueStateClassType = classType;
        ClassIR cls = findOrCreateSyntheticClass(classType, "Ljava/lang/Object;");

        String stateFieldName = nextRandomMemberName(classType);
        Field stateField = new ImmutableField(
                classType, stateFieldName, "I",
                AccessFlags.PUBLIC.getValue() | AccessFlags.STATIC.getValue(),
                null, Set.of(), Set.of()
        );
        cls.getFields().add(stateField);
        FieldReference fieldRef = new ImmutableFieldReference(classType, stateFieldName, "I");

        String sinkFieldName = nextRandomMemberName(classType);
        Field sinkField = new ImmutableField(
                classType, sinkFieldName, "I",
                AccessFlags.PUBLIC.getValue() | AccessFlags.STATIC.getValue(),
                null, Set.of(), Set.of()
        );
        cls.getFields().add(sinkField);
        opaqueSinkField = new ImmutableFieldReference(classType, sinkFieldName, "I");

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
            trampolineClass = findOrCreateSyntheticClass(nextRandomClassType(), "Ljava/lang/Object;");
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
        String trampolineName = nextOverloadedMethodName(trampolineClass.getType(), trampolineParams, retType);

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
        String classType = nextRandomClassType();
        ClassIR cls = findOrCreateSyntheticClass(classType, "Ljava/lang/Object;");

        List<String> paramTypes = List.of("Ljava/lang/String;", "Ljava/lang/String;", "I", "Ljava/lang/Object;");
        String proxyMethodName = nextRandomMemberName(classType);
        // v0=clsName, v1=methodName, v2=Class, v3=Method, v4=emptyClassArray, v5=emptyObjArray, p0=v6..p3=v9
        MethodIR proxy = new MethodIR(
                classType, proxyMethodName, paramTypes, List.of(), "Ljava/lang/Object;",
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
        reflectionProxyMethod = new ImmutableMethodReference(classType, proxyMethodName, paramTypes, "Ljava/lang/Object;");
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
        String callSiteName = nextRandomMemberName("$callsite");
        callSiteCounter++;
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
        String classType = nextRandomClassType();
        ClassIR cls = findOrCreateSyntheticClass(classType, "Ljava/lang/Object;");
        List<String> params = List.of(
                "Ljava/lang/invoke/MethodHandles$Lookup;",
                "Ljava/lang/String;",
                "Ljava/lang/invoke/MethodType;",
                "Ljava/lang/String;",
                "Ljava/lang/String;"
        );
        String bsmMethodName = nextRandomMemberName(classType);
        // p0=lookup(v3), p1=name(v4), p2=methodType(v5), p3=className(v6), p4=methodName(v7)
        MethodIR bsm = new MethodIR(
                classType, bsmMethodName, params, List.of(), "Ljava/lang/invoke/CallSite;",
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
        bootstrapMethodRef = new ImmutableMethodReference(classType, bsmMethodName, params, "Ljava/lang/invoke/CallSite;");
        return bootstrapMethodRef;
    }

    /**
     * 按需注入跨类状态字段池类（含 24 个随机命名的静态 int 字段）。
     * 每个字段在全局真实路径上绑定唯一不变量 trueValue，在 <clinit> 中刻意初始化为假分支值 fakeValue1，
     * 并在全应用不可达假分支中被随机写入 fakeValue1/fakeValue2，彻底破坏跨类常量传播。
     */
    public List<StateFieldSpec> ensureStateHub() {
        if (!stateFieldSpecs.isEmpty()) {
            return stateFieldSpecs;
        }
        String classType = nextRandomClassType();
        stateHubClassType = classType;
        ClassIR cls = findOrCreateSyntheticClass(classType, "Ljava/lang/Object;");

        MethodIR clinit = new MethodIR(
                classType, "<clinit>", List.of(), List.of(), "V",
                AccessFlags.STATIC.getValue() | AccessFlags.CONSTRUCTOR.getValue(),
                Set.of(), null, 1, 0
        );
        BasicBlock bb = clinit.createBasicBlock();
        bb.setEntry(true);

        for (int i = 0; i < STATE_FIELD_COUNT; i++) {
            String fieldName = nextRandomMemberName(classType);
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
        ClassIR routerCls = getOrCreateRouterClass(sharedRouterClasses, idx);
        String methodName = nextOverloadedMethodName(routerCls.getType(), List.of(), "I");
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
        ClassIR routerCls = getOrCreateRouterClass(sharedRouterClasses, idx);
        String methodName = nextOverloadedMethodName(routerCls.getType(), List.of(), "Ljava/lang/String;");
        MethodIR m = new MethodIR(
                routerCls.getType(), methodName, List.of(), List.of(), "Ljava/lang/String;",
                AccessFlags.PUBLIC.getValue() | AccessFlags.STATIC.getValue(),
                Set.of(), null, 6, 0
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
            trampolineClass = findOrCreateSyntheticClass(nextRandomClassType(), "Ljava/lang/Object;");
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
        String trampolineName = nextOverloadedMethodName(trampolineClass.getType(), trampolineParams, retType);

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

    /**
     * 生成多层跨类状态门控接力跳板链（depth = 2 或 3）：
     * 调用点 -> CallRelayA.rl_* -> [CallRelayB.rl_*] -> CallTrampoline.gt_* -> 真实目标方法。
     * 每一跳位于不同的合成中转类、校验独立的一组 StateHub 字段，并在转发前写入下一跳所需的 StateHub 真值。
     */
    public IndirectCallPlan registerMultiLayerTrampoline(
            MethodReference target,
            Opcode invokeOpcode,
            int depth,
            DeterministicRandom rng
    ) {
        int clampedDepth = Math.max(1, Math.min(3, depth));
        if (clampedDepth == 1) {
            return registerStateGatedTrampoline(target, invokeOpcode, rng);
        }
        String cacheKey = "relay|" + clampedDepth + "|" + invokeOpcode.name + "|" + target.getDefiningClass()
                + "->" + target.getName() + target.getParameterTypes() + target.getReturnType();
        IndirectCallPlan cached = relayTrampolineCache.get(cacheKey);
        if (cached != null) {
            return cached;
        }

        IndirectCallPlan current = registerStateGatedTrampoline(target, invokeOpcode, rng);
        FieldReference sinkField = ensureOpaqueSinkField();
        List<String> paramTypes = new ArrayList<>();
        for (CharSequence cs : current.method().getParameterTypes()) {
            paramTypes.add(cs.toString());
        }
        String retType = current.method().getReturnType();
        int insSize = DexTypeUtils.calculateParameterRegisterCount(true, paramTypes);
        int localRegs = 2;
        int totalRegs = localRegs + insSize;

        String prevClassType = current.method().getDefiningClass();
        for (int hop = 1; hop < clampedDepth; hop++) {
            ClassIR relayCls = pickRelayClass(prevClassType);
            prevClassType = relayCls.getType();
            List<StateFieldSpec> gateFields = pickDistinctStateFieldsExcluding(2, current.requiredWrites(), rng);
            StateFieldSpec fA = gateFields.get(0);
            StateFieldSpec fB = gateFields.get(1);
            String relayName = nextOverloadedMethodName(relayCls.getType(), paramTypes, retType);
            relayMethodCounter++;

            MethodIR m = new MethodIR(
                    relayCls.getType(), relayName, paramTypes, List.of(), retType,
                    AccessFlags.PUBLIC.getValue() | AccessFlags.STATIC.getValue(),
                    Set.of(), null, totalRegs, insSize
            );
            BasicBlock bbCheckA = m.createBasicBlock();
            bbCheckA.setEntry(true);
            BasicBlock bbCheckB = m.createBasicBlock();
            BasicBlock bbForward = m.createBasicBlock();
            BasicBlock bbFake1 = m.createBasicBlock();
            BasicBlock bbFake2 = m.createBasicBlock();

            bbCheckA.addInstruction(InstructionIR.withReference(Opcode.SGET, fA.field(), 0));
            bbCheckA.addInstruction(InstructionIR.constInt(1, fA.trueValue()));
            bbCheckA.addInstruction(InstructionIR.branchIf(Opcode.IF_NE, bbFake1.getId(), 0, 1));

            bbCheckB.addInstruction(InstructionIR.withReference(Opcode.SGET, fB.field(), 0));
            bbCheckB.addInstruction(InstructionIR.constInt(1, fB.trueValue()));
            bbCheckB.addInstruction(InstructionIR.branchIf(Opcode.IF_NE, bbFake2.getId(), 0, 1));

            // 写入下一跳所需的 StateHub 真值后静态转发到下一层跳板
            for (StateFieldSpec nextSpec : current.requiredWrites()) {
                bbForward.addInstruction(InstructionIR.constInt(0, nextSpec.trueValue()));
                bbForward.addInstruction(InstructionIR.withReference(Opcode.SPUT, nextSpec.field(), 0));
            }
            boolean needRange = insSize > 5 || totalRegs > 16;
            InstructionIR call;
            if (needRange) {
                call = new InstructionIR(-1, -1, Opcode.INVOKE_STATIC_RANGE);
                call.setReference(current.method());
                call.setRange(true);
                call.setRangeStart(localRegs);
                call.setRangeCount(insSize);
            } else {
                int[] argRegs = new int[insSize];
                for (int k = 0; k < insSize; k++) {
                    argRegs[k] = localRegs + k;
                }
                call = InstructionIR.withReference(Opcode.INVOKE_STATIC, current.method(), argRegs);
            }
            if ("V".equals(retType)) {
                bbForward.addInstruction(call);
                bbForward.addInstruction(InstructionIR.simple(Opcode.RETURN_VOID));
            } else if (DexTypeUtils.isWideType(retType)) {
                call.setFusedMoveResult(new FusedInvoke(Opcode.MOVE_RESULT_WIDE, 0, -1));
                bbForward.addInstruction(call);
                bbForward.addInstruction(InstructionIR.simple(Opcode.RETURN_WIDE, 0));
            } else if (DexTypeUtils.isReferenceType(retType)) {
                call.setFusedMoveResult(new FusedInvoke(Opcode.MOVE_RESULT_OBJECT, 0, -1));
                bbForward.addInstruction(call);
                bbForward.addInstruction(InstructionIR.simple(Opcode.RETURN_OBJECT, 0));
            } else {
                call.setFusedMoveResult(new FusedInvoke(Opcode.MOVE_RESULT, 0, -1));
                bbForward.addInstruction(call);
                bbForward.addInstruction(InstructionIR.simple(Opcode.RETURN, 0));
            }

            emitTrampolineDecoyReturn(bbFake1, sinkField, fB, retType, rng);
            emitTrampolineDecoyReturn(bbFake2, sinkField, fA, retType, rng);

            relayCls.getMethods().add(m);
            MethodReference relayRef = new ImmutableMethodReference(relayCls.getType(), relayName, paramTypes, retType);
            current = new IndirectCallPlan(relayRef, List.copyOf(gateFields));
        }

        relayTrampolineCache.put(cacheKey, current);
        return current;
    }

    private ClassIR pickRelayClass(String avoidClassType) {
        // 维持至少 4 个轮转中转类，相邻两跳绝不落在同一类，且每类方法数受 MAX_METHODS_PER_RELAY_CLASS 约束
        int minPool = 4;
        while (callRelayClasses.size() < minPool) {
            String t = nextRandomClassType();
            callRelayClasses.add(findOrCreateSyntheticClass(t, "Ljava/lang/Object;"));
        }
        int start = relayMethodCounter % callRelayClasses.size();
        for (int offset = 0; offset < callRelayClasses.size(); offset++) {
            ClassIR candidate = callRelayClasses.get((start + offset) % callRelayClasses.size());
            if (!candidate.getType().equals(avoidClassType)
                    && candidate.getMethods().size() < MAX_METHODS_PER_RELAY_CLASS) {
                return candidate;
            }
        }
        String t = nextRandomClassType();
        ClassIR created = findOrCreateSyntheticClass(t, "Ljava/lang/Object;");
        callRelayClasses.add(created);
        return created;
    }

    private List<StateFieldSpec> pickDistinctStateFieldsExcluding(
            int count,
            List<StateFieldSpec> excluded,
            DeterministicRandom rng
    ) {
        List<StateFieldSpec> pool = new ArrayList<>(ensureStateHub());
        pool.removeAll(excluded);
        if (pool.size() < count) {
            return pickDistinctStateFields(count, rng);
        }
        List<StateFieldSpec> picked = new ArrayList<>(count);
        for (int i = 0; i < count; i++) {
            int idx = rng.nextInt(pool.size());
            picked.add(pool.remove(idx));
        }
        return picked;
    }

    private ClassIR getOrCreateRouterClass(List<ClassIR> pool, int methodIndex) {
        int bucket = methodIndex / MAX_METHODS_PER_ROUTER_CLASS;
        while (pool.size() <= bucket) {
            String classType = nextRandomClassType();
            pool.add(findOrCreateSyntheticClass(classType, "Ljava/lang/Object;"));
        }
        return pool.get(bucket);
    }

    private void emitDecryptStringReturn(BasicBlock bb, MethodReference decryptRef, String plain, DeterministicRandom rng) {
        VaultCallPlan vp = registerVaultString(plain, rng);
        if (vp != null) {
            for (StateFieldSpec spec : vp.requiredWrites()) {
                bb.addInstruction(InstructionIR.constInt(0, spec.trueValue()));
                bb.addInstruction(InstructionIR.withReference(Opcode.SPUT, spec.field(), 0));
            }
            int[] args = vp.argValues();
            int[] argRegs = new int[args.length];
            for (int k = 0; k < args.length; k++) {
                bb.addInstruction(InstructionIR.constInt(k, args[k]));
                argRegs[k] = k;
            }
            InstructionIR call = InstructionIR.withReference(Opcode.INVOKE_STATIC, vp.method(), argRegs);
            call.setFusedMoveResult(new FusedInvoke(Opcode.MOVE_RESULT_OBJECT, 5, -1));
            bb.addInstruction(call);
            bb.addInstruction(InstructionIR.simple(Opcode.RETURN_OBJECT, 5));
            return;
        }
        int key = rng.nextInt();
        String enc = CryptoPrimitives.encryptString(plain, key);
        bb.addInstruction(InstructionIR.withReference(Opcode.CONST_STRING, new ImmutableStringReference(enc), 0));
        bb.addInstruction(InstructionIR.constInt(1, key));
        InstructionIR call = InstructionIR.withReference(Opcode.INVOKE_STATIC, decryptRef, 0, 1);
        call.setFusedMoveResult(new FusedInvoke(Opcode.MOVE_RESULT_OBJECT, 2, -1));
        bb.addInstruction(call);
        bb.addInstruction(InstructionIR.simple(Opcode.RETURN_OBJECT, 2));
    }

    /**
     * 将明文字符串加密写入全局分片 StringVault 密文短整型数组池，返回全整型参数 + StateHub 强耦合调用方案。
     * DEX 字符串池中不留任何密文 const-string，且脱离调用点单独模拟执行会因 StateHub 假值输出乱码。
     */
    public VaultCallPlan registerVaultString(String plainString, DeterministicRandom rng) {
        if (plainString == null || plainString.isEmpty() || plainString.length() > 4096) {
            return null;
        }
        VaultEntry entry = vaultStringCache.get(plainString);
        if (entry == null) {
            VaultShard shard = getOrCreateVaultShard(plainString.length(), rng);
            int variant = rng.nextInt(4);
            int key = rng.nextInt();
            int salt = rng.nextInt();
            int off = shard.elements.size();
            short[] enc = CryptoPrimitives.encryptVaultChars(plainString, variant, key, salt);
            for (short s : enc) {
                shard.elements.add(s);
            }
            // 在相邻字符串间混入 1~3 个随机诱饵短整型，打乱密文边界
            int pad = 1 + rng.nextInt(3);
            for (int p = 0; p < pad; p++) {
                shard.elements.add((short) rng.nextInt());
            }
            int slotId = shard.entryCount++;
            entry = new VaultEntry(shard, variant, off, plainString.length(), key, salt, slotId);
            vaultStringCache.put(plainString, entry);
        }

        VaultMethodSpec spec = entry.shard.variants.get(entry.variant);
        // 高 18 位写入基于 StateHub(fKey ^ fLen) 与分片秘钥常量派生的防投毒校验标签，低 14 位存真实偏移
        int guard = (((spec.keyField.trueValue() ^ spec.lenField.trueValue()) >>> 14) ^ spec.guardConst) & 0x3FFFF;
        int packedOff = (guard << 14) | (entry.off & 0x3FFF);
        // 高 13 位存懒缓存槽位 slotId（0..7999），低 13 位存真实长度（1..4096）
        int packedLen = (entry.slotId << 13) | (entry.len & 0x1FFF);
        int encOff = packedOff ^ spec.offField.trueValue();
        int encLen = packedLen ^ spec.lenField.trueValue();
        int encKey = entry.key ^ spec.keyField.trueValue();
        int[] argValues = switch (entry.variant) {
            case 0 -> new int[]{encOff, encLen, encKey};
            case 1 -> new int[]{encKey, encOff, encLen};
            case 2 -> new int[]{encLen, encKey, encOff, entry.salt};
            default -> new int[]{entry.salt, encOff, encKey, encLen};
        };
        return new VaultCallPlan(
                spec.method,
                List.of(spec.offField, spec.lenField, spec.keyField),
                argValues
        );
    }

    /**
     * 在全部混淆 Pass 结束后统一回填各 StringVault 分片类的 <clinit> 数组长度、CACHE 容量与 fill-array-data 负载。
     */
    public void finalizeSyntheticPayloads() {
        for (VaultShard shard : vaultShards) {
            // 末尾追加 16 个随机诱饵短整型
            for (int p = 0; p < 16; p++) {
                shard.elements.add((short) random.nextInt());
            }
            shard.sizeConstInstr.setNarrowLiteral(shard.elements.size());
            shard.fillArrayInstr.setArrayPayload(new ArrayPayloadData(2, shard.elements));
            shard.cacheSizeConstInstr.setNarrowLiteral(Math.max(1, shard.entryCount));
        }
    }

    private VaultShard getOrCreateVaultShard(int neededChars, DeterministicRandom rng) {
        if (!vaultShards.isEmpty()) {
            VaultShard last = vaultShards.get(vaultShards.size() - 1);
            if (last.elements.size() + neededChars + 32 <= MAX_VAULT_SHARD_CHARS && last.entryCount < 8000) {
                return last;
            }
        }
        String classType = nextRandomClassType();
        ClassIR cls = findOrCreateSyntheticClass(classType, "Ljava/lang/Object;");

        String dataFieldName = nextRandomMemberName(classType);
        cls.getFields().add(new ImmutableField(
                classType, dataFieldName, "[S",
                AccessFlags.PUBLIC.getValue() | AccessFlags.STATIC.getValue() | AccessFlags.FINAL.getValue(),
                null, Set.of(), Set.of()
        ));
        FieldReference dataField = new ImmutableFieldReference(classType, dataFieldName, "[S");

        String cacheFieldName = nextRandomMemberName(classType);
        cls.getFields().add(new ImmutableField(
                classType, cacheFieldName, "[Ljava/lang/String;",
                AccessFlags.PRIVATE.getValue() | AccessFlags.STATIC.getValue() | AccessFlags.FINAL.getValue(),
                null, Set.of(), Set.of()
        ));
        FieldReference cacheField = new ImmutableFieldReference(classType, cacheFieldName, "[Ljava/lang/String;");

        // <clinit>()V: DATA = new short[N]; fill-array-data; CACHE = new String[M];
        MethodIR clinit = new MethodIR(
                classType, "<clinit>", List.of(), List.of(), "V",
                AccessFlags.STATIC.getValue() | AccessFlags.CONSTRUCTOR.getValue(),
                Set.of(), null, 2, 0
        );
        BasicBlock bb = clinit.createBasicBlock();
        bb.setEntry(true);
        InstructionIR sizeConst = InstructionIR.constInt(0, 64);
        InstructionIR newArr = InstructionIR.withReference(Opcode.NEW_ARRAY, new ImmutableTypeReference("[S"), 1, 0);
        InstructionIR fillArr = InstructionIR.simple(Opcode.FILL_ARRAY_DATA, 1);
        bb.addInstruction(sizeConst);
        bb.addInstruction(newArr);
        bb.addInstruction(fillArr);
        bb.addInstruction(InstructionIR.withReference(Opcode.SPUT_OBJECT, dataField, 1));
        InstructionIR cacheSizeConst = InstructionIR.constInt(0, 1);
        InstructionIR newCacheArr = InstructionIR.withReference(
                Opcode.NEW_ARRAY, new ImmutableTypeReference("[Ljava/lang/String;"), 1, 0
        );
        bb.addInstruction(cacheSizeConst);
        bb.addInstruction(newCacheArr);
        bb.addInstruction(InstructionIR.withReference(Opcode.SPUT_OBJECT, cacheField, 1));
        bb.addInstruction(InstructionIR.simple(Opcode.RETURN_VOID));
        cls.getMethods().add(clinit);

        VaultShard shard = new VaultShard(cls, dataField, cacheField, sizeConst, fillArr, cacheSizeConst);
        // 头部填充 64 个随机诱饵短整型，确保所有真实偏移均非 0
        for (int i = 0; i < 64; i++) {
            shard.elements.add((short) rng.nextInt());
        }
        // 为该分片生成 4 套异构流密码 + 不同参数排列 + 防投毒懒缓存的解密方法（a/b/c/d）
        for (int v = 0; v < 4; v++) {
            shard.variants.add(buildVaultDecryptMethod(cls, dataField, cacheField, v, rng));
        }
        vaultShards.add(shard);
        return shard;
    }

    private VaultMethodSpec buildVaultDecryptMethod(
            ClassIR cls,
            FieldReference dataField,
            FieldReference cacheField,
            int variant,
            DeterministicRandom rng
    ) {
        List<StateFieldSpec> fields = pickDistinctStateFields(3, rng);
        StateFieldSpec fOff = fields.get(0);
        StateFieldSpec fLen = fields.get(1);
        StateFieldSpec fKey = fields.get(2);
        int guardConst = nonZeroRandom(rng) & 0x3FFFF;

        String methodName = nextRandomMemberName(cls.getType());
        List<String> paramTypes = (variant < 2)
                ? List.of("I", "I", "I")
                : List.of("I", "I", "I", "I");
        int insSize = paramTypes.size();
        // 局部寄存器 v0..v11（12 个槽位，均 < 16），参数紧随其后 v12..v14 或 v12..v15（亦均 < 16）
        int localRegs = 12;
        int totalRegs = localRegs + insSize;
        MethodIR m = new MethodIR(
                cls.getType(), methodName, paramTypes, List.of(), "Ljava/lang/String;",
                AccessFlags.PUBLIC.getValue() | AccessFlags.STATIC.getValue(),
                Set.of(), null, totalRegs, insSize
        );

        int p0 = localRegs;
        int p1 = localRegs + 1;
        int p2 = localRegs + 2;
        int p3 = localRegs + 3;
        int pOff = switch (variant) { case 0 -> p0; case 1 -> p1; case 2 -> p2; default -> p1; };
        int pLen = switch (variant) { case 0 -> p1; case 1 -> p2; case 2 -> p0; default -> p3; };
        int pKey = switch (variant) { case 0 -> p2; case 1 -> p0; case 2 -> p1; default -> p2; };
        int pSalt = switch (variant) { case 2 -> p3; case 3 -> p0; default -> -1; };

        int vData = 0;   // short[] DATA
        int vCache = 1;  // String[] CACHE
        int vOff = 2;    // rawOff -> 解码后偏移
        int vLen = 3;    // rawLen -> 解码后长度
        int vKey = 4;    // 密钥流状态 s
        int vSlot = 5;   // 已通过防投毒校验的缓存槽位（无效时恒为 -1）
        int vOut = 6;    // char[] 输出缓冲区
        int vIdx = 7;    // 循环下标 i
        int vRaw = 8;    // 缓存命中 String / DATA[off+i] / 解密后 intern String
        int vT1 = 9;     // 临时寄存器 1
        int vT2 = 10;    // 临时寄存器 2
        int vT3 = 11;    // 临时寄存器 3

        BasicBlock bbEntry = m.createBasicBlock();
        bbEntry.setEntry(true);
        BasicBlock bbCacheCheck = m.createBasicBlock();
        BasicBlock bbCacheProbe = m.createBasicBlock();
        BasicBlock bbCacheHit = m.createBasicBlock();
        BasicBlock bbDecrypt = m.createBasicBlock();
        BasicBlock bbClamp = m.createBasicBlock();
        BasicBlock bbAlloc = m.createBasicBlock();
        BasicBlock bbLoopCond = m.createBasicBlock();
        BasicBlock bbLoopBody = m.createBasicBlock();
        BasicBlock bbExit = m.createBasicBlock();
        BasicBlock bbCacheStore = m.createBasicBlock();
        BasicBlock bbRet = m.createBasicBlock();

        // bbEntry: 读取 StateHub 并校验 18 位防投毒标签（假 StateHub 值直接跳 bbDecrypt，禁止读写 CACHE）
        bbEntry.addInstruction(InstructionIR.constInt(vSlot, -1));
        bbEntry.addInstruction(InstructionIR.withReference(Opcode.SGET_OBJECT, cacheField, vCache));
        bbEntry.addInstruction(InstructionIR.withReference(Opcode.SGET, fOff.field(), vT1));
        bbEntry.addInstruction(InstructionIR.simple(Opcode.XOR_INT, vOff, pOff, vT1));
        bbEntry.addInstruction(InstructionIR.withReference(Opcode.SGET, fLen.field(), vT2));
        bbEntry.addInstruction(InstructionIR.simple(Opcode.XOR_INT, vLen, pLen, vT2));
        bbEntry.addInstruction(InstructionIR.withReference(Opcode.SGET, fKey.field(), vT3));
        bbEntry.addInstruction(InstructionIR.simple(Opcode.XOR_INT, vKey, pKey, vT3));

        // expectedTag = (((sKey ^ sLen) >>> 14) ^ guardConst) & 0x3FFFF; actualTag = rawOff >>> 14
        bbEntry.addInstruction(InstructionIR.simple(Opcode.XOR_INT, vT2, vT3, vT2));
        bbEntry.addInstruction(InstructionIR.constInt(vT1, 14));
        bbEntry.addInstruction(InstructionIR.simple(Opcode.USHR_INT, vT2, vT2, vT1));
        bbEntry.addInstruction(InstructionIR.constInt(vT3, guardConst));
        bbEntry.addInstruction(InstructionIR.simple(Opcode.XOR_INT, vT2, vT2, vT3));
        bbEntry.addInstruction(InstructionIR.constInt(vT3, 0x3FFFF));
        bbEntry.addInstruction(InstructionIR.simple(Opcode.AND_INT, vT2, vT2, vT3));
        bbEntry.addInstruction(InstructionIR.simple(Opcode.USHR_INT, vT3, vOff, vT1));
        bbEntry.addInstruction(InstructionIR.branchIf(Opcode.IF_NE, bbDecrypt.getId(), vT3, vT2));

        // bbCacheCheck: 提取 slot = rawLen >>> 13 并检查边界
        bbCacheCheck.addInstruction(InstructionIR.constInt(vT1, 13));
        bbCacheCheck.addInstruction(InstructionIR.simple(Opcode.USHR_INT, vT2, vLen, vT1));
        bbCacheCheck.addInstruction(InstructionIR.simple(Opcode.ARRAY_LENGTH, vT3, vCache));
        bbCacheCheck.addInstruction(InstructionIR.branchIf(Opcode.IF_GE, bbDecrypt.getId(), vT2, vT3));

        // bbCacheProbe: 命中有效槽位时尝试 O(1) 返回缓存的 intern 字符串
        bbCacheProbe.addInstruction(InstructionIR.simple(Opcode.MOVE, vSlot, vT2));
        bbCacheProbe.addInstruction(InstructionIR.simple(Opcode.AGET_OBJECT, vRaw, vCache, vSlot));
        bbCacheProbe.addInstruction(InstructionIR.branchIf(Opcode.IF_EQZ, bbDecrypt.getId(), vRaw));

        // bbCacheHit: O(1) 热路径直接返回
        bbCacheHit.addInstruction(InstructionIR.simple(Opcode.RETURN_OBJECT, vRaw));

        // bbDecrypt: 读取 DATA 并对偏移/长度做无异常安全归一化
        bbDecrypt.addInstruction(InstructionIR.withReference(Opcode.SGET_OBJECT, dataField, vData));
        bbDecrypt.addInstruction(InstructionIR.simple(Opcode.ARRAY_LENGTH, vT1, vData));
        bbDecrypt.addInstruction(InstructionIR.constInt(vT2, 0x3FFF));
        bbDecrypt.addInstruction(InstructionIR.simple(Opcode.AND_INT, vOff, vOff, vT2));
        bbDecrypt.addInstruction(InstructionIR.simple(Opcode.REM_INT, vOff, vOff, vT1));
        bbDecrypt.addInstruction(InstructionIR.constInt(vT2, 0x1FFF));
        bbDecrypt.addInstruction(InstructionIR.simple(Opcode.AND_INT, vLen, vLen, vT2));
        bbDecrypt.addInstruction(InstructionIR.simple(Opcode.SUB_INT, vT1, vT1, vOff));
        bbDecrypt.addInstruction(InstructionIR.branchIf(Opcode.IF_LE, bbAlloc.getId(), vLen, vT1));

        // bbClamp: vLen = vT1 (total - off)
        bbClamp.addInstruction(InstructionIR.simple(Opcode.MOVE, vLen, vT1));

        // bbAlloc: 分配 char[vLen] 并初始化循环计数器
        bbAlloc.addInstruction(InstructionIR.withReference(Opcode.NEW_ARRAY, new ImmutableTypeReference("[C"), vOut, vLen));
        bbAlloc.addInstruction(InstructionIR.constInt(vIdx, 0));
        bbAlloc.addInstruction(InstructionIR.gotoBlock(bbLoopCond.getId()));

        // bbLoopCond: if (vIdx >= vLen) goto bbExit
        bbLoopCond.addInstruction(InstructionIR.branchIf(Opcode.IF_GE, bbExit.getId(), vIdx, vLen));

        // bbLoopBody: 读取 DATA[vOff + vIdx] 并执行对应变体流密码解密
        bbLoopBody.addInstruction(InstructionIR.simple(Opcode.ADD_INT, vT1, vOff, vIdx));
        bbLoopBody.addInstruction(InstructionIR.simple(Opcode.AGET_SHORT, vRaw, vData, vT1));

        switch (variant) {
            case 0 -> {
                // s = s * 1664525 + 1013904223; dec = (raw ^ (s >>> 16) ^ (i * 37)) & 0xFFFF
                bbLoopBody.addInstruction(InstructionIR.constInt(vT1, 1664525));
                bbLoopBody.addInstruction(InstructionIR.simple(Opcode.MUL_INT, vKey, vKey, vT1));
                bbLoopBody.addInstruction(InstructionIR.constInt(vT1, 1013904223));
                bbLoopBody.addInstruction(InstructionIR.simple(Opcode.ADD_INT, vKey, vKey, vT1));

                bbLoopBody.addInstruction(InstructionIR.constInt(vT1, 16));
                bbLoopBody.addInstruction(InstructionIR.simple(Opcode.USHR_INT, vT2, vKey, vT1));
                bbLoopBody.addInstruction(InstructionIR.constInt(vT1, 37));
                bbLoopBody.addInstruction(InstructionIR.simple(Opcode.MUL_INT, vT3, vIdx, vT1));
                bbLoopBody.addInstruction(InstructionIR.simple(Opcode.XOR_INT, vRaw, vRaw, vT2));
                bbLoopBody.addInstruction(InstructionIR.simple(Opcode.XOR_INT, vRaw, vRaw, vT3));
            }
            case 1 -> {
                // s = s * 1103515245 + 12345; dec = ((raw - (s >>> 15)) ^ (s & 0xFFFF)) & 0xFFFF
                bbLoopBody.addInstruction(InstructionIR.constInt(vT1, 1103515245));
                bbLoopBody.addInstruction(InstructionIR.simple(Opcode.MUL_INT, vKey, vKey, vT1));
                bbLoopBody.addInstruction(InstructionIR.constInt(vT1, 12345));
                bbLoopBody.addInstruction(InstructionIR.simple(Opcode.ADD_INT, vKey, vKey, vT1));

                bbLoopBody.addInstruction(InstructionIR.constInt(vT1, 15));
                bbLoopBody.addInstruction(InstructionIR.simple(Opcode.USHR_INT, vT2, vKey, vT1));
                bbLoopBody.addInstruction(InstructionIR.simple(Opcode.SUB_INT, vRaw, vRaw, vT2));
                bbLoopBody.addInstruction(InstructionIR.constInt(vT1, 0xFFFF));
                bbLoopBody.addInstruction(InstructionIR.simple(Opcode.AND_INT, vT2, vKey, vT1));
                bbLoopBody.addInstruction(InstructionIR.simple(Opcode.XOR_INT, vRaw, vRaw, vT2));
            }
            case 2 -> {
                // s = (s ^ salt) * 214013 + 2531011; dec = (raw ^ ((s >>> 16) + i * 53)) & 0xFFFF
                bbLoopBody.addInstruction(InstructionIR.simple(Opcode.XOR_INT, vKey, vKey, pSalt));
                bbLoopBody.addInstruction(InstructionIR.constInt(vT1, 214013));
                bbLoopBody.addInstruction(InstructionIR.simple(Opcode.MUL_INT, vKey, vKey, vT1));
                bbLoopBody.addInstruction(InstructionIR.constInt(vT1, 2531011));
                bbLoopBody.addInstruction(InstructionIR.simple(Opcode.ADD_INT, vKey, vKey, vT1));

                bbLoopBody.addInstruction(InstructionIR.constInt(vT1, 16));
                bbLoopBody.addInstruction(InstructionIR.simple(Opcode.USHR_INT, vT2, vKey, vT1));
                bbLoopBody.addInstruction(InstructionIR.constInt(vT1, 53));
                bbLoopBody.addInstruction(InstructionIR.simple(Opcode.MUL_INT, vT3, vIdx, vT1));
                bbLoopBody.addInstruction(InstructionIR.simple(Opcode.ADD_INT, vT2, vT2, vT3));
                bbLoopBody.addInstruction(InstructionIR.simple(Opcode.XOR_INT, vRaw, vRaw, vT2));
            }
            default -> {
                // s = (s + salt) * 69069 + 1; dec = ((raw ^ (s >>> 16)) - (s & 0xFF)) & 0xFFFF
                bbLoopBody.addInstruction(InstructionIR.simple(Opcode.ADD_INT, vKey, vKey, pSalt));
                bbLoopBody.addInstruction(InstructionIR.constInt(vT1, 69069));
                bbLoopBody.addInstruction(InstructionIR.simple(Opcode.MUL_INT, vKey, vKey, vT1));
                bbLoopBody.addInstruction(InstructionIR.constInt(vT1, 1));
                bbLoopBody.addInstruction(InstructionIR.simple(Opcode.ADD_INT, vKey, vKey, vT1));

                bbLoopBody.addInstruction(InstructionIR.constInt(vT1, 16));
                bbLoopBody.addInstruction(InstructionIR.simple(Opcode.USHR_INT, vT2, vKey, vT1));
                bbLoopBody.addInstruction(InstructionIR.simple(Opcode.XOR_INT, vRaw, vRaw, vT2));
                bbLoopBody.addInstruction(InstructionIR.constInt(vT1, 0xFF));
                bbLoopBody.addInstruction(InstructionIR.simple(Opcode.AND_INT, vT2, vKey, vT1));
                bbLoopBody.addInstruction(InstructionIR.simple(Opcode.SUB_INT, vRaw, vRaw, vT2));
            }
        }

        bbLoopBody.addInstruction(InstructionIR.simple(Opcode.INT_TO_CHAR, vRaw, vRaw));
        bbLoopBody.addInstruction(InstructionIR.simple(Opcode.APUT_CHAR, vRaw, vOut, vIdx));
        bbLoopBody.addInstruction(InstructionIR.constInt(vT1, 1));
        bbLoopBody.addInstruction(InstructionIR.simple(Opcode.ADD_INT, vIdx, vIdx, vT1));
        bbLoopBody.addInstruction(InstructionIR.gotoBlock(bbLoopCond.getId()));

        // bbExit: 构造并 intern 字符串以 100% 保持 const-string 全局引用等价语义；仅校验通过时写回 CACHE
        bbExit.addInstruction(InstructionIR.withReference(
                Opcode.NEW_INSTANCE, new ImmutableTypeReference("Ljava/lang/String;"), vRaw
        ));
        bbExit.addInstruction(InstructionIR.withReference(
                Opcode.INVOKE_DIRECT,
                new ImmutableMethodReference("Ljava/lang/String;", "<init>", List.of("[C"), "V"),
                vRaw, vOut
        ));
        InstructionIR internCall = InstructionIR.withReference(
                Opcode.INVOKE_VIRTUAL,
                new ImmutableMethodReference("Ljava/lang/String;", "intern", List.of(), "Ljava/lang/String;"),
                vRaw
        );
        internCall.setFusedMoveResult(new FusedInvoke(Opcode.MOVE_RESULT_OBJECT, vRaw, -1));
        bbExit.addInstruction(internCall);
        bbExit.addInstruction(InstructionIR.branchIf(Opcode.IF_LTZ, bbRet.getId(), vSlot));

        // bbCacheStore: 回填懒缓存槽位（防投毒保护下仅真路径可达）
        bbCacheStore.addInstruction(InstructionIR.simple(Opcode.APUT_OBJECT, vRaw, vCache, vSlot));

        // bbRet: 返回 intern 后的字符串引用
        bbRet.addInstruction(InstructionIR.simple(Opcode.RETURN_OBJECT, vRaw));

        cls.getMethods().add(m);
        MethodReference ref = new ImmutableMethodReference(cls.getType(), methodName, paramTypes, "Ljava/lang/String;");
        return new VaultMethodSpec(variant, ref, fOff, fLen, fKey, guardConst);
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

    private String generateRandomPackagePrefix() {
        String seg1;
        do {
            seg1 = randomLowerSegment(3 + random.nextInt(3));
        } while (JAVA_KEYWORDS.contains(seg1) || RESERVED_TOP_PACKAGES.contains(seg1));
        String seg2;
        do {
            seg2 = randomLowerSegment(3 + random.nextInt(3));
        } while (JAVA_KEYWORDS.contains(seg2) || seg2.equals(seg1));
        return "L" + seg1 + "/" + seg2 + "/";
    }

    private String nextRandomClassType() {
        final String upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
        final String alnum = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        while (true) {
            int len = 3 + random.nextInt(4);
            StringBuilder sb = new StringBuilder(len);
            sb.append(upper.charAt(random.nextInt(upper.length())));
            for (int i = 1; i < len; i++) {
                sb.append(alnum.charAt(random.nextInt(alnum.length())));
            }
            String simpleName = sb.toString();
            if (JAVA_KEYWORDS.contains(simpleName)) {
                continue;
            }
            String descriptor = synthPackagePrefix + simpleName + ";";
            if (usedClassNames.add(descriptor) && application.findClass(descriptor) == null) {
                return descriptor;
            }
        }
    }

    private String nextRandomMemberName(String classKey) {
        final String lower = "abcdefghijklmnopqrstuvwxyz";
        final String alnum = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        Set<String> used = usedMemberNamesByClass.computeIfAbsent(classKey, k -> new HashSet<>());
        while (true) {
            int len = 3 + random.nextInt(3);
            StringBuilder sb = new StringBuilder(len);
            sb.append(lower.charAt(random.nextInt(lower.length())));
            for (int i = 1; i < len; i++) {
                sb.append(alnum.charAt(random.nextInt(alnum.length())));
            }
            String name = sb.toString();
            if (JAVA_KEYWORDS.contains(name) || "fillInStackTrace".equals(name)) {
                continue;
            }
            if (used.add(name)) {
                return name;
            }
        }
    }

    /**
     * DEX 返回类型重载分配器：
     * 在同一类内，对于相同参数列表 (paramTypes) 但不同返回类型 (returnType) 的方法优先复用完全相同的方法名。
     * DEX 字节码与 ART 运行时 100% 合法，但合法 Java 源码语法不允许仅靠返回类型区分重载，可有效干扰反编译输出。
     */
    private String nextOverloadedMethodName(String classKey, List<String> paramTypes, String returnType) {
        String key = classKey + "|" + String.join(",", paramTypes);
        List<OverloadBucket> buckets = overloadBucketsByClassAndParams.computeIfAbsent(key, k -> new ArrayList<>());
        for (OverloadBucket bucket : buckets) {
            if (!bucket.usedReturnTypes.contains(returnType)) {
                bucket.usedReturnTypes.add(returnType);
                return bucket.name;
            }
        }
        String freshName = nextRandomMemberName(classKey);
        OverloadBucket created = new OverloadBucket(freshName);
        created.usedReturnTypes.add(returnType);
        buckets.add(created);
        return freshName;
    }

    private String randomLowerSegment(int length) {
        StringBuilder sb = new StringBuilder(length);
        for (int i = 0; i < length; i++) {
            sb.append((char) ('a' + random.nextInt(26)));
        }
        return sb.toString();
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
