"""Shared weapon/unit master-ticket policy and native transport identity.

Stack rules approved for EQP-07.02 on 2026-11-28. Player storage keeps
the existing ID; only native protocol/table projections use the wire ID.
"""
import math

MASTER_TICKET = 80200001
NATIVE_MASTER_TICKET = 690102010
MASTER_MAX_QUANTITY = 5
# 叠券步长 S = 数值运营单一旋钮（EQP-07.02：每追加一张大成功 +S、100 封顶、
# 先扣失败率、不足再扣成功率；武器/机体共用）。改这里同时驱动：
#   服务端结算 ticket_odds -> stacked_odds；
#   客户端显示（启动链 tools/stack_bonus_patch.py --wait-apply 自动同步
#   0x855F1A~68 四个立即数为 S/2S/3S/4S）；
#   测试期望（test_enhancement_tickets 参考实现、test_master_ticket_stacking_native）。
# 运营 SOP：docs/强化券数据结构规范-2026-11-30.md §8.3。
# 2026-11-30: 5% 配对实验已实机验收（预览=结算），按指示恢复原版 8。
MASTER_EXTRA_GREAT_POINTS = 8


def stored_ticket(item):
    return MASTER_TICKET if item == NATIVE_MASTER_TICKET else item


def native_ticket(item):
    return NATIVE_MASTER_TICKET if item == MASTER_TICKET else item


def validate_quantity(ticket, quantity):
    maximum = MASTER_MAX_QUANTITY if stored_ticket(ticket) == MASTER_TICKET else 1
    if type(quantity) is not int or not 1 <= quantity <= maximum:
        raise ValueError('invalid enhancement ticket quantity')


def stacked_odds(ticket, quantity, odds):
    """Return (failure, success, great), expressed in percentage points.

    The first ticket preserves the caller's base policy. Each extra master
    ticket transfers up to eight points, failure first, then success.
    This function is independent of weapon/machine growth and fee policies.
    """
    validate_quantity(ticket, quantity)
    fail, success, great = odds
    if (any(not math.isfinite(x) or x < 0 for x in odds)
            or not math.isclose(fail + success + great, 100, abs_tol=1e-8)):
        raise ValueError('enhancement probabilities must be nonnegative and sum to 100')
    if stored_ticket(ticket) != MASTER_TICKET or quantity == 1:
        return fail, success, great
    gain = min(100 - great, (quantity - 1) * MASTER_EXTRA_GREAT_POINTS)
    taken = min(fail, gain)
    fail -= taken
    success -= gain - taken
    return fail, success, great + gain
