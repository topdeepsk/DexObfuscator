package io.github.topdeepsk.dexobfuscator.analysis.dataflow;

import com.android.tools.smali.dexlib2.Opcode;
import io.github.topdeepsk.dexobfuscator.ir.cfg.ControlFlowGraph;
import io.github.topdeepsk.dexobfuscator.ir.model.BasicBlock;
import io.github.topdeepsk.dexobfuscator.ir.model.InstructionIR;
import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;
import io.github.topdeepsk.dexobfuscator.ir.semantics.RegisterAccess;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * 稀疏/格常量传播分析器（UNDEF < CONST(v) < NAC），用于追踪整型常量传播并在混淆前识别常量槽位。
 */
public final class ConstantPropagation {

    /** 常量格值 */
    public static final class ConstValue {
        public enum State {
            UNDEF,
            CONSTANT,
            NAC
        }

        public static final ConstValue UNDEF = new ConstValue(State.UNDEF, 0L);
        public static final ConstValue NAC = new ConstValue(State.NAC, 0L);

        private final State state;
        private final long value;

        private ConstValue(State state, long value) {
            this.state = state;
            this.value = value;
        }

        public static ConstValue of(long value) {
            return new ConstValue(State.CONSTANT, value);
        }

        public State getState() {
            return state;
        }

        public boolean isConstant() {
            return state == State.CONSTANT;
        }

        public long getValue() {
            return value;
        }

        public static ConstValue meet(ConstValue a, ConstValue b) {
            if (a == null || a.state == State.UNDEF) return b == null ? UNDEF : b;
            if (b == null || b.state == State.UNDEF) return a;
            if (a.state == State.NAC || b.state == State.NAC) return NAC;
            return a.value == b.value ? a : NAC;
        }

        @Override
        public boolean equals(Object o) {
            if (this == o) return true;
            if (!(o instanceof ConstValue other)) return false;
            return state == other.state && (state != State.CONSTANT || value == other.value);
        }

        @Override
        public int hashCode() {
            return Objects.hash(state, state == State.CONSTANT ? value : 0L);
        }
    }

    private final Map<Integer, Map<Integer, ConstValue>> blockInConstants;

    private ConstantPropagation(Map<Integer, Map<Integer, ConstValue>> blockInConstants) {
        this.blockInConstants = Collections.unmodifiableMap(blockInConstants);
    }

    public static ConstantPropagation analyze(MethodIR method) {
        if (!method.hasImplementation()) {
            return new ConstantPropagation(Map.of());
        }
        ControlFlowGraph cfg = method.getOrBuildCfg();

        DataFlowProblem<Map<Integer, ConstValue>> problem = new DataFlowProblem<>() {
            @Override
            public Direction getDirection() {
                return Direction.FORWARD;
            }

            @Override
            public Map<Integer, ConstValue> createBoundaryValue() {
                Map<Integer, ConstValue> init = new LinkedHashMap<>();
                for (int p : method.getParameterRegisters()) {
                    init.put(p, ConstValue.NAC);
                }
                return init;
            }

            @Override
            public Map<Integer, ConstValue> createInitialValue() {
                return new LinkedHashMap<>();
            }

            @Override
            public Map<Integer, ConstValue> meet(Map<Integer, ConstValue> left, Map<Integer, ConstValue> right) {
                Map<Integer, ConstValue> merged = new LinkedHashMap<>(left);
                for (Map.Entry<Integer, ConstValue> e : right.entrySet()) {
                    merged.put(e.getKey(), ConstValue.meet(merged.get(e.getKey()), e.getValue()));
                }
                return merged;
            }

            @Override
            public Map<Integer, ConstValue> transfer(BasicBlock block, Map<Integer, ConstValue> input) {
                Map<Integer, ConstValue> state = new LinkedHashMap<>(input);
                for (InstructionIR instr : block.getInstructions()) {
                    applyInstruction(instr, state);
                }
                return state;
            }
        };

        DataFlowSolver.DataFlowResult<Map<Integer, ConstValue>> solved = DataFlowSolver.solve(cfg, problem);
        return new ConstantPropagation(solved.getInStates());
    }

    private static void applyInstruction(InstructionIR instr, Map<Integer, ConstValue> state) {
        Opcode op = instr.getOpcode();
        List<Integer> regs = instr.getRegisters();
        if (op == Opcode.CONST_4 || op == Opcode.CONST_16 || op == Opcode.CONST || op == Opcode.CONST_HIGH16) {
            if (!regs.isEmpty()) {
                state.put(regs.get(0), ConstValue.of(instr.getNarrowLiteral()));
            }
            return;
        }
        if (op == Opcode.CONST_WIDE_16 || op == Opcode.CONST_WIDE_32 || op == Opcode.CONST_WIDE || op == Opcode.CONST_WIDE_HIGH16) {
            if (!regs.isEmpty()) {
                state.put(regs.get(0), ConstValue.of(instr.getWideLiteral()));
            }
            return;
        }
        if ((op == Opcode.MOVE || op == Opcode.MOVE_FROM16 || op == Opcode.MOVE_16) && regs.size() >= 2) {
            state.put(regs.get(0), state.getOrDefault(regs.get(1), ConstValue.NAC));
            return;
        }
        if (op == Opcode.ADD_INT && regs.size() >= 3) {
            ConstValue b = state.getOrDefault(regs.get(1), ConstValue.NAC);
            ConstValue c = state.getOrDefault(regs.get(2), ConstValue.NAC);
            state.put(regs.get(0), (b.isConstant() && c.isConstant())
                    ? ConstValue.of((int) b.getValue() + (int) c.getValue()) : ConstValue.NAC);
            return;
        }
        if (op == Opcode.SUB_INT && regs.size() >= 3) {
            ConstValue b = state.getOrDefault(regs.get(1), ConstValue.NAC);
            ConstValue c = state.getOrDefault(regs.get(2), ConstValue.NAC);
            state.put(regs.get(0), (b.isConstant() && c.isConstant())
                    ? ConstValue.of((int) b.getValue() - (int) c.getValue()) : ConstValue.NAC);
            return;
        }
        for (RegisterAccess acc : instr.getRegisterAccesses()) {
            if (acc.isWrite()) {
                state.put(acc.getRegister(), ConstValue.NAC);
            }
        }
    }

    public ConstValue getConstantAtBlockEntry(int blockId, int register) {
        return blockInConstants.getOrDefault(blockId, Map.of()).getOrDefault(register, ConstValue.UNDEF);
    }
}
