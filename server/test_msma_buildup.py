"""2026-11-25 MSMA (机体) buildup protocol tests - 0x9883 -> 0xD8E2 (32B layout).

2026-12-05 装甲公式实机定案（四锚点全命中，结合 235 tile 公式）：
- max_up = base//33、cap = (base×115)//100（**不带 −1**，15:17 远端实测定案）。
- 官方锚点：陆战 3410/103/3920、京宝梵 3620/109/(面板4162)、自由 3740/113/4300、
  交叉锚点 3335/101/3835（15:17 新增，三项公式零误差命中；18:20 实机全中，公式固定）。
- 面板 4162 = base + 客户端绿满 floor(1000×s_body≈0.542)=542；服务端 cap 4163
  是结算层 room 543，两层值不同——尾部 +1 错位（渲染+18/实际+17）为官方行为。
- U=1000 满级正确触发 MAX（实测面板锁定 4162）；旧 U=1002 已作废。
- 旧式 round((base+1019)/43)+38×max_up+6 全面作废。
- 自由 base 3840→3740（旧口径错）；京宝梵新增装甲标定；吉姆Ⅱ仿真=京宝梵数值（装甲/速度/容量/蓄力四项 12-05 标定通过并固化）。
- 22:54 搭载量三机标定：京宝梵 1790/81/2327、自由 1900/86/2470、陆战背包 1220/55/1585；max_up=base//22、tile 用 m=30/hi=15（P=450）。
- 23:22 训练机搭载按同公式还原 990/45/1287（up_scale=(1000,297)）；吉姆Ⅱ仿真四项标定固化。
2026-12-01 有状态实装 + 双标定交叉验证（历史）：
- 反推落地（实装测试机）：吉姆Ⅱ(800645) 3245→99/3768、吉姆训练机(800658) 12-06 按 m=15 实际 s_body=0.507 对齐为 3380/102/3887（up_scale=(1000,507)；旧 103/3921/(1000,541) 是 m=16 遗留）；12-05 曾临时改 3335/101/3835 做交叉锚点实机全中，18:20 已还原 base。
- 首版错键 800042（名称比对 sheet 行号）由自由敢达交叉验证抓出并修正。
2026-12-01 21:30 弹窗公式定案后（累计语义修复）：单抽恢复武器同款宽浮动
TIER_GAIN_FRACTIONS × max_up，up_param = round(累计 × 2.2)（客户端 ×5/11 还原）。
增量抽取打桩取各档位下界：陆战(max_up 103) fail 5 / success 41 / great 88；
吉姆Ⅱ装甲(99) great 84；吉姆Ⅱ速度(32) great 27；自由(113) great 96。
"""
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import fake_auth
import msma_buildup
import weapon_buildup
from player_store import SQLiteHangarStore

GREATEST = 80400001
CAL_UNIT = 800886                      # 陆战型敢达（标定锚点 1）
FREEDOM = 800855                       # 自由敢达（标定锚点 2）
JIM2 = 800645                          # 吉姆Ⅱ（反推落地）
UNIQID = 0x2AFA89C79349E2F7
FREEDOM_UNIQID = 0x2AFA89C79349E301
JIM2_UNIQID = 0x2AFA89C79349E465


class MsmaBuildupTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / 'players.sqlite'
        self.store = SQLiteHangarStore(self.path, [], None)
        for account, pilot in (('alpha', 1),):
            self.store.replace_units(account, pilot, [
                {'uniqid': UNIQID, 'msma_id': CAL_UNIT, 'blueprint_grade': 'silver',
                 'weapons': [{'item_id': 777101}],
                 'equipped_weapons': [777101, 0, 0]},
                {'uniqid': FREEDOM_UNIQID, 'msma_id': FREEDOM, 'blueprint_grade': 'silver',
                 'weapons': [{'item_id': 777101}],
                 'equipped_weapons': [777101, 0, 0]},
                {'uniqid': JIM2_UNIQID, 'msma_id': JIM2, 'blueprint_grade': 'silver',
                 'weapons': [{'item_id': 777101}],
                 'equipped_weapons': [777101, 0, 0]}])
        patcher = patch.object(fake_auth, 'WEAPON_BUILDUP', True, create=True)
        patcher.start()
        self.addCleanup(patcher.stop)
        patcher = patch.object(fake_auth, 'HANGAR_STORE', self.store, create=True)
        patcher.start()
        self.addCleanup(patcher.stop)
        # 增量抽取确定性：取各档位下界（武器同款宽浮动 TIER_GAIN_FRACTIONS × max_up）
        patcher = patch.object(
            msma_buildup, '_draw_increment',
            lambda max_up, tier: max(int(weapon_buildup.TIER_GAIN_FRACTIONS[tier][0]
                                         * max_up + 0.5), 1))
        patcher.start()
        self.addCleanup(patcher.stop)
        # up_param 注入器隔离：标定文件存在于仓库时，测试走真实结算值
        patcher = patch.object(
            msma_buildup, 'OVERRIDE_FILE',
            str(Path(self.temp.name) / 'no_such_override.txt'))
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(patch.stopall)

    def request(self, ticket=GREATEST, usenum=1, ptarget=0, uniqid=UNIQID):
        return struct.pack('<QIHH', uniqid, ticket, usenum, ptarget)

    def tickets(self, account='alpha', pilot=1):
        return dict((item, qty) for _, item, qty
                    in self.store.weapon_tickets(account, pilot))

    def state(self, account='alpha', pilot=1, uniqid=UNIQID):
        return self.store.msma_buildup_state(account, pilot, uniqid)

    def assert_body32(self, body, result, uniqid, ticket, usenum, buildup_cnt,
                      workres=None, up_param=0):
        self.assertEqual(len(body), 32)
        (r, u, t, n, w, c, pidx, upp, npc) = struct.unpack('<iQIHIHHHI', body)
        self.assertEqual(r, result)
        self.assertEqual(u, uniqid)
        self.assertEqual(t, ticket)
        self.assertEqual(n, usenum)
        expect_w = workres if workres is not None else (1 if result == 0 else 0)
        self.assertEqual(w, expect_w)                    # §3.1; FORCE_GREATEST=2 (round 6)
        self.assertEqual(c, buildup_cnt)
        self.assertEqual(upp, up_param)                  # 累计×2.2（弹窗还原单抽增量）
        self.assertEqual(npc, 1 if result == 0 else 0)

    def test_opcode_mapping(self):
        self.assertEqual(msma_buildup.RESULT_OPS.get(0x9883), 0xD8E2)
        self.assertEqual(msma_buildup.RESET_OPS.get(0x34F7), 0x838B)

    def test_reset_replies_26b_with_uniqid(self):
        (op, body), = fake_auth.hall_replies(
            0x34F7, struct.pack('<Q', UNIQID), 'alpha', 1)
        self.assertEqual(op, 0x838B)
        self.assertEqual(len(body), 26)
        (r, u) = struct.unpack_from('<iQ', body)
        self.assertEqual(r, 0)
        self.assertEqual(u, UNIQID)
        params = struct.unpack_from('<7H', body, 12)
        self.assertEqual(params, (0,) * 7)                 # zeroed after reset

    def test_reset_missing_session_rejects(self):
        (op, body), = fake_auth.hall_replies(
            0x34F7, struct.pack('<Q', UNIQID), '', 1)
        self.assertEqual(op, 0x838B)
        self.assertEqual(struct.unpack_from('<i', body)[0], -1)

    def test_valid_request_consumes_tickets_and_replies_32b(self):
        self.store.grant_weapon_ticket('alpha', 1, GREATEST, 500)
        replies = fake_auth.hall_replies(0x9883, self.request(), 'alpha', 1)
        self.assertEqual(replies[0][0], 0xD8E2)
        self.assert_body32(replies[0][1], 0, UNIQID, GREATEST, 1,
                           buildup_cnt=1, workres=2, up_param=181)  # ceil(88×37/18)
        # 余额推送紧随（0xD563 双栏，balance=499）；0x02EE 刷新保持关闭（P1 嫌疑）
        self.assertEqual(len(replies), 3)
        for op, body in replies[1:]:
            self.assertEqual(op, 0xD563)
            entry, balance = struct.unpack('<QH', body)
            self.assertEqual(balance, 499)
        self.assertEqual(self.tickets()[GREATEST], 499)
        self.assertEqual(self.state().get(0), (1, 88))     # count=1 / gained=88

    def test_reply_covers_all_used_tickets(self):
        # 多张叠加仅大师券可用（共享契约：其他券一次一张）→ 用 80200001 usenum=3
        self.store.grant_weapon_ticket('alpha', 1, 80200001, 3)
        replies = fake_auth.hall_replies(
            0x9883, self.request(ticket=80200001, usenum=3), 'alpha', 1)
        self.assert_body32(replies[0][1], 0, UNIQID, 80200001, 3,
                           buildup_cnt=1, workres=1, up_param=181)  # 一次叠券一次计数
        self.assertEqual(self.tickets().get(80200001, 0), 0)
        self.assertEqual(self.state().get(0), (1, 88))

    def test_insufficient_stack_rejects_32b(self):
        self.store.grant_weapon_ticket('alpha', 1, GREATEST, 1)
        replies = fake_auth.hall_replies(
            0x9883, self.request(usenum=3), 'alpha', 1)
        self.assertEqual(replies[0][0], 0xD8E2)
        self.assert_body32(replies[0][1], -1, UNIQID, GREATEST, 3, buildup_cnt=0)
        self.assertEqual(len(replies), 1)                                # no push on failure
        self.assertEqual(self.tickets()[GREATEST], 1)                    # untouched
        self.assertEqual(self.state().get(0), None)                      # 状态未建

    def test_cap_truncation_at_room_tail(self):
        self.store.grant_weapon_ticket('alpha', 1, GREATEST, 500)
        self.store.save_msma_buildup('alpha', 1, UNIQID, 0, 4, 505)  # room 510 尾部
        replies = fake_auth.hall_replies(0x9883, self.request(), 'alpha', 1)
        self.assert_body32(replies[0][1], 0, UNIQID, GREATEST, 1,
                           buildup_cnt=5, workres=2, up_param=1049)  # ceil(510×37/18)
        self.assertEqual(self.state().get(0), (5, 510))              # 恰好封顶（min(88,5)）

    def test_count_limit_rejects(self):
        """图纸等级计数上限（2026-12-02 负责人口径）：银图 20 / 金图 30。"""
        self.store.grant_weapon_ticket('alpha', 1, GREATEST, 500)
        self.store.save_msma_buildup('alpha', 1, UNIQID, 0, 20, 0)   # silver=20 满
        replies = fake_auth.hall_replies(0x9883, self.request(), 'alpha', 1)
        self.assert_body32(replies[0][1], -1, UNIQID, GREATEST, 1, buildup_cnt=0)
        self.assertEqual(self.tickets()[GREATEST], 500)              # 不扣券
        # 金图 30 上限：同 count=20 不拒（grade=gold 放行）
        self.store.replace_units('alpha', 1, [
            {'uniqid': UNIQID, 'msma_id': CAL_UNIT, 'blueprint_grade': 'gold',
             'weapons': [{'item_id': 777101}],
             'equipped_weapons': [777101, 0, 0]}])
        replies = fake_auth.hall_replies(0x9883, self.request(), 'alpha', 1)
        self.assert_body32(replies[0][1], 0, UNIQID, GREATEST, 1,
                           buildup_cnt=21, workres=2,
                           up_param=181)          # gold 20+1 放行（缺省 37/18 换算）

    def test_shared_count_pool_across_targets(self):
        """六属性共享计数池（2026-12-02 负责人定案）：装甲+6、速度+6 → 计数条
        12/20（不是每属性独立 20）；跨属性播种满银图 20 → 拒绝且不扣券。"""
        self.store.grant_weapon_ticket('alpha', 1, GREATEST, 500)
        self.store.save_msma_buildup('alpha', 1, JIM2_UNIQID, 0, 6, 300)  # 装甲 6 次
        self.store.save_msma_buildup('alpha', 1, JIM2_UNIQID, 1, 6, 150)  # 速度 6 次
        replies = fake_auth.hall_replies(
            0x9883, self.request(uniqid=JIM2_UNIQID, ptarget=2), 'alpha', 1)
        # 共享池 12 → 容量首抽 buildup_cnt = 13（下发全机总数）
        self.assert_body32(replies[0][1], 0, JIM2_UNIQID, GREATEST, 1,
                           buildup_cnt=13, workres=2, up_param=174)  # ceil(36×1000/207)，great下界36
        # 行存语义 = 本属性累计（容量 0+1=1），非全机总数 13——Σ 双计防护
        self.assertEqual(self.state(uniqid=JIM2_UNIQID).get(2), (1, 36))
        self.store.save_msma_buildup('alpha', 1, JIM2_UNIQID, 2, 8, 400)  # 容量 +8 → 共享 20
        replies = fake_auth.hall_replies(
            0x9883, self.request(uniqid=JIM2_UNIQID, ptarget=3), 'alpha', 1)
        self.assert_body32(replies[0][1], -1, JIM2_UNIQID, GREATEST, 1, buildup_cnt=0)
        self.assertEqual(self.tickets()[GREATEST], 499)               # 拒绝不扣券
        self.store.save_msma_buildup('alpha', 1, UNIQID, 0, 30, 0)   # gold=30 满
        replies = fake_auth.hall_replies(0x9883, self.request(), 'alpha', 1)
        self.assert_body32(replies[0][1], -1, UNIQID, GREATEST, 1, buildup_cnt=0)

    def test_unknown_model_rejects_without_consume(self):
        self.store = SQLiteHangarStore(Path(self.temp.name) / 'p2.sqlite', [], None)
        self.store.replace_units('alpha', 1, [
            {'uniqid': UNIQID, 'msma_id': 1,
             'weapons': [{'item_id': 777101}],
             'equipped_weapons': [777101, 0, 0]}])
        fake_auth.HANGAR_STORE = self.store   # 覆盖 setUp 的 patch，指向未标定机型库
        self.store.grant_weapon_ticket('alpha', 1, GREATEST, 500)
        replies = fake_auth.hall_replies(0x9883, self.request(), 'alpha', 1)
        self.assert_body32(replies[0][1], -1, UNIQID, GREATEST, 1, buildup_cnt=0)
        self.assertEqual(self.tickets()[GREATEST], 500)

    def test_unknown_ticket_rejects(self):
        replies = fake_auth.hall_replies(
            0x9883, self.request(ticket=89999999), 'alpha', 1)
        self.assert_body32(replies[0][1], -1, UNIQID, 89999999, 1, buildup_cnt=0)

    def test_bad_usenum_rejects(self):
        replies = fake_auth.hall_replies(0x9883, self.request(usenum=0), 'alpha', 1)
        self.assert_body32(replies[0][1], -1, UNIQID, GREATEST, 0, buildup_cnt=0)
        replies = fake_auth.hall_replies(0x9883, self.request(usenum=6), 'alpha', 1)
        self.assert_body32(replies[0][1], -1, UNIQID, GREATEST, 6, buildup_cnt=0)

    def test_missing_session_rejects(self):
        self.store.grant_weapon_ticket('alpha', 1, GREATEST, 500)
        replies = fake_auth.hall_replies(0x9883, self.request(), '', 1)
        self.assert_body32(replies[0][1], -1, UNIQID, GREATEST, 1, buildup_cnt=0)
        self.assertEqual(self.tickets()[GREATEST], 500)                  # untouched

    def test_master_alias_normalizes_and_echoes_wire_id(self):
        self.store.grant_weapon_ticket('alpha', 1, 80200001, 10)
        with patch.object(msma_buildup.random, 'random', return_value=0.0):  # 掷中 great
            replies = fake_auth.hall_replies(
                0x9883, self.request(ticket=690102010), 'alpha', 1)
        op, body = replies[0]
        r, u, t, n, w, c, pidx, upp, npc = struct.unpack('<iQIHIHHHI', body)
        self.assertEqual(op, 0xD8E2)
        self.assertEqual(r, 0)
        self.assertEqual(t, 690102010)              # 回显 wire id
        self.assertEqual(self.tickets().get(80200001), 9)   # 存储扣 80200001
        self.assertEqual(self.state().get(0), (1, 88))      # master ticket 掷 great 档
        self.assertEqual(w, 1)                              # 非 FORCE_GREATEST

    # ---- 2026-12-01 双标定交叉验证 + 反推落地 ----

    def test_derivation_formula_reproduces_both_anchors(self):
        """反推公式必须精确复刻四个 base/max_up/cap 锚点——交叉验证的成立条件。
        2026-12-05 实测定案：陆战 3410/103/3921、京宝梵 3620/109/4163、
        自由 3740/113/4301，新增交叉锚点 3335/101/3835（15:17 负责人标定，
        max_up/cap/tile=round(base×300/9900)=101 三项均零误差命中）。
        cap = floor(base×1.15) 不带 −1；面板 4162=base+绿满542 属客户端显示层，
        与服务端 cap 4163 分属两层，实机已验证面板锁定 4162 + MAX 正常。"""
        for base, max_up, cap in ((3410, 103, 3921), (3620, 109, 4163),
                                  (3740, 113, 4301), (3335, 101, 3835)):
            d = msma_buildup._derived_armor(base)
            self.assertEqual((d['base'], d['max_up'], d['cap']), (base, max_up, cap))
            self.assertEqual(d['origin'], 'derived')
        # 交叉锚点 tile 最大提升渲染 = 101，与标定精确一致
        self.assertEqual(int(3335 * 15 * 20 / 9900 + 0.5), 101)

    def test_payload_calibration_anchors(self):
        """2026-12-05 22:54 负责人搭载量三机标定：京宝梵/自由/陆战背包。
        max_up = base//22、tile = round(base×30×15/9900) 与标定全等；
        cap = floor(base×1.3)（1220 取官方面板 1585，公式 1586 差 1 同装甲口径）。"""
        for unit, base, max_up, cap in (
                (800595, 1790, 81, 2327),
                (800855, 1900, 86, 2470),
                (801223, 1220, 55, 1585)):
            d = msma_buildup.CALIBRATIONS[unit][4]
            self.assertEqual((d['base'], d['max_up'], d['cap']), (base, max_up, cap))
            self.assertEqual(d['origin'], 'calibrated')
            self.assertEqual(d['up_scale'], (1000, cap - base))
            self.assertEqual(base // 22, max_up)
            self.assertEqual(int(base * 30 * 15 / 9900 + 0.5), max_up)
        # 吉姆Ⅱ仿真 p4 = 京宝梵标定值，四项仿真固化后保留
        d = msma_buildup.CALIBRATIONS[JIM2][4]
        self.assertEqual((d['base'], d['max_up'], d['cap']), (1790, 81, 2327))
        # 训练机 2026-12-05 23:22 按同一公式还原（旧 derived 990/57/2172 作废）
        d = msma_buildup.CALIBRATIONS[800658][4]
        self.assertEqual((d['base'], d['max_up'], d['cap']), (990, 45, 1287))
        self.assertEqual(d['up_scale'], (1000, 297))
        self.assertEqual(d['origin'], 'formula-anchored')
        self.assertEqual(msma_buildup.BUILDUP_DRAW_RANGES[2][4], (18, 15))

    def test_return_performance_calibration_anchors(self):
        """2026-12-06 13:3x 负责人紧急返回性能三机标定：京宝梵/自由/陆战背包。
        与其余五系反向：base 越大 max_up/room 越小（返回时间越短越强）。
        max_up = ceil((1136−base)/20)（1136=return_performance rating 上限）、
        room = floor((1137−base)/4)、cap = base+room，三锚点精确命中。"""
        import math
        for unit, base, max_up, cap in (
                (800595, 682, 23, 795),
                (800855, 273, 44, 489),
                (801223, 500, 32, 659)):
            d = msma_buildup.CALIBRATIONS[unit][5]
            self.assertEqual((d['base'], d['max_up'], d['cap']), (base, max_up, cap))
            self.assertEqual(d['origin'], 'calibrated')
            self.assertEqual(d['up_scale'], (1000, cap - base))
            self.assertEqual(math.ceil((1136 - base) / 20), max_up)
            self.assertEqual((1137 - base) // 4, cap - base)
            # 2026-12-06 21:0x tile 渲染修复：反向系 tile=round(E×m×hi/9900)，
            # E=1137−base 为客户端有效基值（剩余 rating 空间）。三机 E=455/864/637
            # 与 (1136−base) 给同值故当时未区分；训练机 E=228 才暴露真口径
            # （旧式给 11、实测 12）→ 统一用 E。默认行 m_归投=25、GREATEST hi=20
            # → P=500，五机 tile 精确 = max_up。
            hi = msma_buildup.BUILDUP_DRAW_RANGES[2][5][1]
            self.assertEqual(hi, 20)
            self.assertEqual(int((1137 - base) * 25 * hi / 9900 + 0.5), max_up)
            # 绿满恒等：s_body = m×E/100000、绿满 = floor(1000×s) = floor(E/4) = room
            self.assertEqual(int(1000 * 25 * (1137 - base) / 100000), cap - base)
        # 2026-12-06 21:2x 训练机 p5 修复：旧 909/34/1298(derived) 继承 body
        # (1000,541) → 审计单发 29~34、客户端却只显示 +3（tile=12）。
        # 按同公式重标 909/12/966/(1000,57)，五机统一。
        d = msma_buildup.CALIBRATIONS[800658][5]
        self.assertEqual((d['base'], d['max_up'], d['cap']), (909, 12, 966))
        self.assertEqual(d['origin'], 'formula-anchored')
        self.assertEqual(d['up_scale'], (1000, 57))
        self.assertEqual(math.ceil((1136 - 909) / 20), 12)
        self.assertEqual((1137 - 909) // 4, 57)
        self.assertEqual(int((1137 - 909) * 25 * 20 / 9900 + 0.5), 12)  # 实测 tile=12
        # 派生函数对新 base 亦成立
        for base in (100, 300, 636, 900, 1136):
            d = msma_buildup._derived_return(base)
            self.assertEqual(d['max_up'], math.ceil((1136 - base) / 20))
            self.assertEqual(d['cap'] - base, (1137 - base) // 4)
            self.assertEqual(d['up_scale'], (1000, d['cap'] - base))

    def test_derived_jim_calibrations_landed(self):
        """吉姆系落地值：吉姆Ⅱ 装甲=京宝梵 3620/109/4163；吉姆训练机
        3380/102/3887 + (1000,507)（12-06 按实际 s_body=0.507 对齐；
        旧 103/3921/(1000,541) 是 m=16 遗留）。"""
        d = msma_buildup.CALIBRATIONS[JIM2][0]
        # 吉姆Ⅱ装甲 = 京宝梵 3620/109/4163（2026-12-05 实机定案公式值，
        # 客户端面板锁定 4162=base+绿满542，MAX 正常）
        self.assertEqual((d['base'], d['max_up'], d['cap']), (3620, 109, 4163))
        d2 = msma_buildup.CALIBRATIONS[800658][0]
        # 12-06 10:58 审计对齐：m=15 → s_body=0.507，旧 103/3921/(1000,541)
        # 是 m=16 遗留；改按定案公式 102/3887、room507、up_scale=(1000,507)。
        self.assertEqual((d2['base'], d2['max_up'], d2['cap']), (3380, 102, 3887))
        self.assertEqual(d2['origin'], 'formula-anchored')
        self.assertEqual(d2['up_scale'], (1000, 507))
        self.assertEqual(round(3380 * 15 * 20 / 9900), 102)   # tile=max_up
        # 2026-12-01 五属性 tile 对齐落地：六 pidx 全标定（归投用独立系数 1.5e-3）
        for unit, expect in (
                (JIM2, ((1238, 37, 1423), (1380, 42, 1587), (320, 10, 368),
                        (1790, 81, 2327), (682, 23, 795))),
                # 训练机 p5 2026-12-06 21:2x 按 §14.4 公式修复：
                # 旧 909/34/1298(derived) 继承 body(1000,541)，客户端 tile=12 却
                # 单发只显示 +3；改 909/12/966/(1000,57) 后 tile=12=max_up、绿满57=room。
                (800658, ((904, 28, 1039), (1380, 42, 1587), (250, 8, 287),
                          (990, 45, 1287), (909, 12, 966)))):
            for pidx, triple in enumerate(expect, start=1):
                d = msma_buildup.CALIBRATIONS[unit][pidx]
                self.assertEqual((d['base'], d['max_up'], d['cap']), triple)

    def test_derived_jim2_speed_stat_works(self):
        """用户实测场景回归：吉姆Ⅱ 速度强化（ptarget=1）§8.20 京宝梵仿真期数值。
        max_up=37 → stub great 下界 int(0.85×37+0.5)=31；
        up=ceil(31×1000/185)=168（per-property up_scale (1000,185) 试验形态）。"""
        self.store.grant_weapon_ticket('alpha', 1, GREATEST, 500)
        replies = fake_auth.hall_replies(
            0x9883, self.request(uniqid=JIM2_UNIQID, ptarget=1), 'alpha', 1)
        self.assert_body32(replies[0][1], 0, JIM2_UNIQID, GREATEST, 1,
                           buildup_cnt=1, workres=2, up_param=168)
        self.assertEqual(self.state(uniqid=JIM2_UNIQID).get(1), (1, 31))

    def test_freedom_great_walk_caps_in_five_draws(self):
        """自由敢达 room 560（2026-12-05 新标定 base3740/cap4300）：
        6 发大成功触顶——5×96=480 < 560，第 6 发 576 截断 80。stub 取档位下界
        int(0.85×113+0.5)=96；up_param = ceil(累计×37/18)
        = 198/395/592/790/987/1152（末发累计 560，ceil(560×37/18)=1152）。"""
        self.store.grant_weapon_ticket('alpha', 1, GREATEST, 500)
        ups = []
        for _ in range(6):
            replies = fake_auth.hall_replies(
                0x9883, self.request(uniqid=FREEDOM_UNIQID), 'alpha', 1)
            ups.append(struct.unpack('<iQIHIHHHI', replies[0][1])[7])
        self.assertEqual(ups, [198, 395, 592, 790, 987, 1152])
        self.assertEqual(self.state(uniqid=FREEDOM_UNIQID).get(0), (6, 560))
        replies = fake_auth.hall_replies(
            0x9883, self.request(uniqid=FREEDOM_UNIQID), 'alpha', 1)
        self.assert_body32(replies[0][1], -1, FREEDOM_UNIQID, GREATEST, 1, buildup_cnt=0)
        self.assertEqual(self.tickets()[GREATEST], 494)    # 触顶拒绝不扣券（500−6）

    def test_freedom_payload_calibrated_p5_success(self):
        """自由敢达已标定 pidx4 搭载 1900/86/2470（up_scale=(1000,570)，
        FORCE great 下界 73 → up_param=129）与 pidx5 紧急返回性能
        273/44/489（2026-12-06 标定，up_scale=(1000,216)，great 下界 37
        → up_param=172）。两属性均成功扣券。"""
        self.store.grant_weapon_ticket('alpha', 1, GREATEST, 500)
        replies = fake_auth.hall_replies(
            0x9883, self.request(uniqid=FREEDOM_UNIQID, ptarget=4), 'alpha', 1)
        self.assert_body32(replies[0][1], 0, FREEDOM_UNIQID, GREATEST, 1,
                           buildup_cnt=1, workres=2, up_param=129)
        self.assertEqual(self.tickets()[GREATEST], 499)
        replies = fake_auth.hall_replies(
            0x9883, self.request(uniqid=FREEDOM_UNIQID, ptarget=5), 'alpha', 1)
        self.assert_body32(replies[0][1], 0, FREEDOM_UNIQID, GREATEST, 1,
                           buildup_cnt=2, workres=2, up_param=172)
        self.assertEqual(self.tickets()[GREATEST], 498)

    def test_derived_jim2_reply_uses_derived_bounds(self):
        """吉姆Ⅱ装甲 = 京宝梵仿真 3620/109/4163（2026-12-05 实机定案公式值）：
        stub great 下界 int(0.85×109+0.5)=93；
        up_scale=(1000,543) → up=ceil(93×1000/543)=172（分母=room，速度系同款；
        满级 up=1000=U（实机定案）→ MAX 与 room 满同点；服务端 cap 4163
        与客户端面板 4162 的 1 点差是显示层官方行为）；FORCE 券 tier 恒 great。"""
        self.store.grant_weapon_ticket('alpha', 1, GREATEST, 500)
        replies = fake_auth.hall_replies(
            0x9883, self.request(uniqid=JIM2_UNIQID), 'alpha', 1)
        self.assert_body32(replies[0][1], 0, JIM2_UNIQID, GREATEST, 1,
                           buildup_cnt=1, workres=2, up_param=172)  # ceil(93×1000/543)
        # U=1000 试验：满级 up_param 必须精确 1000（原 1002 基线见 .bak-1002）
        self.assertEqual(msma_buildup._up_param(543, (1000, 543)), 1000)
        self.assertEqual(self.state(uniqid=JIM2_UNIQID).get(0), (1, 93))


if __name__ == '__main__':
    unittest.main()
