"""Convert an unchanged source return rating to the native integer-second tier.

Normal branch: seconds = 25 - rating * 11/500. Quantize to the nearest
second because WARP_TIME uses the integer CSV reader (55A610 -> B081E0).
This does not use PR38's inaccurate fitted display formula or TIME上限.

2026-12-06 【全版本通用数据规范】紧急返回性能（归投）= 整数秒阶梯
---------------------------------------------------------------
rating P 不是自由整数，而是 WARP_TIME 整数秒 W 的离散映射（前身 11-17
六点定案，docs/agent-results/2026-11-17-return-perf-final-law.json）：
    P = int(|1137 - 45.4545 * W|)      45.4545 = 500/11
    W = round(25 - P * 11/500)         本模块 timing() 即此式
两式互逆，步进 ≈45.45 rating/秒。左支 W=0..25 为官方有效域（重建日服
帰投表）：W5→909 / W7→818 / W10→682 / W11→636 / W12→591 / W14→500 /
W17→364 / W19→273 / W24→45 / W25→0。阶梯上值可达、阶间不可达（666/777
不可达）；W>25 是 V 形折返缠绕区（W42→772、W56→1408），面板假上升而
实际回归=W 秒，禁用于快速归投。玩家经验 T(帧)=1500-k*P(k=1.3~1.4) 与
此同源（k=(1500-600)/682=1.3196）。
- rating 0..1136 为正常分支上限（1136/1137 即阶梯顶），越界抛错。
- 11-18 起原始 source_row rating 不变、全机型通用该换算（解除 GM 限制）。
- 强化层 msma_buildup._derived_return 的 1136/1137、20/4 常数同源；
  当前强化只改 rating 面板值，不改实际返回秒数（local_battle 读原始 rating）。
- 详见 docs/紧急返回性能-基础值探究简报-2026-12-06.md。
"""
from dataclasses import dataclass
from fractions import Fraction


@dataclass(frozen=True)
class Timing:
    performance: int
    unquantized_seconds: Fraction
    seconds: int

    @property
    def milliseconds(self):
        return self.seconds * 1000


def timing(performance):
    if type(performance) is not int or not 0 <= performance <= 1136:
        raise ValueError('return performance must be an integer in normal branch 0..1136')
    exact = Fraction(25) - Fraction(11, 500) * performance
    rounded = exact + Fraction(1, 2)
    return Timing(performance, exact, rounded.numerator // rounded.denominator)
