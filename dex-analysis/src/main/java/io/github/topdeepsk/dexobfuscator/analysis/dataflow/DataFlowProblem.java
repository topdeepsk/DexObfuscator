package io.github.topdeepsk.dexobfuscator.analysis.dataflow;

import io.github.topdeepsk.dexobfuscator.ir.model.BasicBlock;

/**
 * 通用数据流分析问题定义接口，支持正向与反向不动点求解。
 *
 * @param <T> 格元素（数据流事实）类型，必须正确实现 equals/hashCode
 */
public interface DataFlowProblem<T> {

    /** 数据流传播方向 */
    enum Direction {
        FORWARD,
        BACKWARD
    }

    /**
     * 返回分析方向（FORWARD 或 BACKWARD）。
     */
    Direction getDirection();

    /**
     * 是否沿异常控制流边传播数据流事实。
     */
    default boolean includeExceptionEdges() {
        return true;
    }

    /**
     * 创建入口（正向）或出口（反向）的边界初始值。
     */
    T createBoundaryValue();

    /**
     * 创建其余基本块的默认初始格底值（Bottom / Top）。
     */
    T createInitialValue();

    /**
     * 格汇合算子（Meet / Join）：合并两个状态返回新状态，不得破坏入参原对象。
     */
    T meet(T left, T right);

    /**
     * 基本块级传递函数：根据块输入状态计算块输出状态。
     */
    T transfer(BasicBlock block, T input);
}
