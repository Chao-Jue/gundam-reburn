"""MSMA (机体) buildup protocol - 2026-11-25 probe-driven implementation.

Wire evidence (fake_auth.log 14:51:56 / 15:08:59):
  CS 0x9883 send_msma_buildup, payload 16 bytes = <QIHH>
      uniqid (msma unit), ticket (mechanic ticket item id), usenum, ptarget
  SC 0xD8E2 recv_msma_buildup_r, handler gate 0xFE=254 bytes CAP (variable-length
      bodies are valid). Parser dump labels in order: result / uniqid_ms /
      ticket_id / usenum / workres / buildup_cnt / param_idx (+ up_param,
      mech_npcpict tail per upstream contract §3.1).

Calibration round 2 (2026-11-25, after the silent-drop round):
  body = 32 bytes <I Q I H I H H H I>
      result(4) / uniqid_ms(8) / ticket_id(4) / usenum(2) / workres(4,
      MUST be 1 on success - writing 0 keeps the panel frozen per upstream
      contract §3.1) / buildup_cnt(2) / param_idx(2) / up_param(2) /
      mech_npcpict(4).

2026-12-01 装甲强化落地（负责人标定：陆战型敢达 基础3410 / 单次最大103 / 上限3920）
---------------------------------------------------------------------------
- 应答从"静态标定回包"升级为**有状态实装**：per (pilot, uniqid, pidx) 持久化
  count/gained（player_store.unit_buildup，user_version=4）。
- 增量 = BUILDUP_DRAW_RANGES 档位范围均匀抽取（2026-12-01 晚刻度对齐，见下）；
  超出剩余空间按尾部截断（room = cap - base）。
- 概率与武器共用同一契约：weapon_buildup.ticket_odds（mechanic_ticket.csv 行 +
  十段进度再分配 + stacked_odds 叠加），进度 = gained/room——与客户端面板
  0 进度 90/5/5 预览同源（候选模型，见交接文档 §8）。
- 刣扣减与余额推送与武器共用（spend_weapon_ticket + 0xD563/0x8CB2）；
  0x02EE 刷新仍默认关闭（round-2 P1 崩溃嫌疑）。
- 计数语义按 EQP-07.02：一次叠券只加一次计数、扣 N 张。
- 未标定的 (msma, pidx) 一律拒绝（result=-1，不扣券）——不猜测数值（EQP-07.03）。

2026-12-01 19:30 单抽刻度对齐（官方 BUILDUP 行 = 真实单抽定义）
---------------------------------------------------------------------------
- 实测：重置后两发装甲（FORCE 券，动画均大成功）服务器结算和=183（great 档
  84~99 两发），客户端却显示 +45 / 个位数——显示与结算差 ~5× 刻度。
- 三重证据指向官方单抽=小数值：①客户端本地骰实测 18~19/个位数量级（骰子边界=
  喂表 BUILDUP 行）②计数条 /30 与 room 523÷18.5≈28 抽触顶互证 ③235 官方
  BUILDUP_GREATEST=(18,19) 原始值。
- 旧模型（TIER_GAIN_FRACTIONS×max_up，6 抽触顶）源自把 tile"单次最大提升 103"
  误当单抽上限——tile 实为装饰性预览（base×m×C），非结算参数。
- 服务端单抽改为 BUILDUP_DRAW_RANGES（unit_development 生成器引用同一常量构表
  → 喂表与服务端永远同源）；计数上限 silver 20→30（客户端 /30 口径）。
- 遗留：结果弹窗的精确渲染公式（首次 +45 = up_param 90 附近值的何种变换）需
  0xD8E2 消费点反汇编（VA 0xACC9D9 路线）定案；刻度对齐后该差异降为演出层细节。

2026-12-01 21:30 弹窗公式定案 + 修复实装（负责人浮动假说合成，§8.4 模型更正）
---------------------------------------------------------------------------
- 黑盒矩阵（注入器 V=0/10/30 序列）与官方权威截图合成：客户端把 up_param 当
  **累计强化总量**（非单次增量），结果弹窗 = (服务器累计 − 客户端已应用量折算回
  服务器单位) × 5/11 的确定性换算（观察者结构，7/7 历史观测拟合，含 99×5/11=45.0
  与 22×5/11=10.0 两次整除命中）。×5/11 = 表单位→面板单位换算（斜率约束
  [0.4545, 0.4646)，最佳 5/11）。负责人浮动假说成立：+45 即服务端顶格 roll
  99（=max_up 85~100% 顶部，武器同款）× 5/11。此前 "+0" 根因 = 服务端误发单次
  增量（客户端眼里第二次"累计"没涨 → 差值 0）。
- 修复三件套：①单抽恢复武器同款 TIER_GAIN_FRACTIONS × max_up 宽浮动（负责人
  标定语义"单次最大提升"= 面板口径，约 5~6 发大成功触顶）②up_param 改发
  round(累计 × 2.2)（=11/5，客户端 ×5/11 还原后弹窗 = 真实单抽增量）③stderr
  审计日志 [msma] up_param=... 每发可对账。BUILDUP_* 喂表行保留（角色 = 弹窗
  通路开关：全零时客户端恒 +0，11-25 与本轮双实证）。±1 取整摆动容差（负责人许可）。
- 遗留：tile"单次最大提升"（base×m×C，吉姆Ⅱ=93）与弹窗上限 99 的 −6 口径差
  （可调喂表 DEFAULT 行 m 对齐，待修复验证后处理）；客户端 prev 精确机制
  （floor(2.2×green) / 2×green / V_prev）不影响本修复——三者在累计发送下收敛同值。

2026-12-05 15:17 U 定案 + 实机验收（负责人远端实测，试验转正）
---------------------------------------------------------------
- up_scale 分子 1002 → 1000 **定案**：全文件 41 处生效；备份
  `server/msma_buildup.py.bak-1002-20261205` 保留回滚路径。
- 实机证据（京宝梵/吉姆Ⅱ 装甲 3620）：满级面板锁定 4162，MAX 正确点亮；
  尾部当前 4145(绿字 525=gained)、最大提升渲染 +18(=room 543−525)、
  实际大成功 +17(客户端绿满 floor(1000×s_body)=542 钳制)——+1 错位与
  权威客户端标定一致，属官方行为不修。
- 由此确认：服务端 cap=(base×115)//100 **不带 −1 正确**（3620→4163/room
  543）；客户端面板上限 4162 = base + 绿满 542（s_body≈0.542），两者是
  不同层的值，不应让服务端 cap 去匹配面板显示。U=1002 时代绿满 544
  才是被迫去 −1 的错因，现随 U=1000 消失。
- 15:17 新锚点交叉比对：基础值 3335 → max_up 101 / cap 3835 / tile 101，
  三项全被公式精确命中（零误差），U=1000 定案获独立佐证。
- 18:20 负责人远端实机验收（训练机 800658）：基础值 3335 / 最大提升 101 /
  强化上限 3835 **三项全中**。装甲公式由此固定，不再调整；随后按负责人
  指令把训练机数值还原为 3380（公式本身与四锚点断言保持不变）。

2026-12-06 11:2x 【重要数据链路】结算真值 ≡ 面板上限（开箱即用条件）
---------------------------------------------------------------
- 实测反推：逐机烘焙系数 k_body = base/100000（客户端由下发的 MAX_HP 派生，
  非独立常数）——京宝梵 0.03621/训练机 0.03380/3335临时 0.03333 三锚点吻合。
- 恒等式（m=15/hi=20/U=1000）：s_body = base×0.00015；
  绿满 = floor(1000×s_body) = floor(base×0.15) = room = cap−base。
  ∴ 面板上限 = base+绿满 = cap = 服务端结算真值（严格恒等，非近似）。
- 开箱即用锁死参数：m=15、hi=20、U=1000、cap=(base×115)//100 不带−1、
  up_scale=(1000,room) per-entry。只要 m/U 不动，新机体按公式配 base/cap/room
  即自动对齐，无需逐机验证 s_body。仅 ±1 残留=3410/3740 官方 cap 取公式−1
  + 尾部渲染错位，均官方行为。详见 docs/机体强化-装甲部分落盘总结.md §13。

2026-12-06 12:3x 五系统一广义恒等式（§14）
---------------------------------------------------------------
- 四系 cap = base+floor(base×0.15) 与装甲 (base×115)//100 数学等价；
  广义式：绿满=floor(base×m/100)=room → 面板上限=cap 结算真值。
- 各系 m/hi/cap系数：装甲/速度/容量/蓄力 = 15/20/1.15（room=floor(base×0.15)）；
  搭载 = 30/15/1.30（room=floor(base×0.30)）；
  归投 = 反向系 max_up=ceil((1136−base)/20)、room=floor((1137−base)/4)
  （base 越大越弱，12-06 三机标定）。
- max_up：装甲 base//33、速度 round((base+70)/35)、容量 round((base+1140)/60)、
  蓄力 round(base×15×20/9900)、搭载 base//22。
- 实测钉死取整方向：速度训练机绿满 135=floor(904×0.15)（round 版 136 排除）、
  容量训练机绿满 207=floor(1380×0.15)（k=0.1493 候选排除）。
- ±1 偏差清单（9 项，全为官方 cap 取公式−1、room 比绿满少 1，不修）：
  陆战装甲/容量、陆战背包装甲/容量/搭载、京宝梵容量、自由装甲/容量/蓄力。
  速度系五机零偏差。归投 p5 12-06 三机已标定，吉姆Ⅱ 682/795 仿真直用京宝梵值；
  训练机 909/34/1298 历史 derived 占位于 21:2x 按同公式修复为 909/12/966。
- 详见 docs/机体强化-装甲部分落盘总结.md §14。

2026-12-06 22:3x 六项公式正式定案（负责人验收：训练机归投修复正确）
---------------------------------------------------------------
全机六项按统一固定公式核对完毕；六项均可做成"数据固定形式"——只要锁死
m/hi/U/cap 系数与 k_body 派生关系，新机按 base 配 cap/room 即开箱即用。

【六系公式总表】b=该属性基础值、U=1000、tile=round(有效基值×m×hi/9900)：
  p0 装甲   max=b//33              cap=(b×115)//100   m15/hi20/P300
  p1 速度   max=round((b+70)/35)   cap=b+(b×15)//100  m15/hi20/P300
  p2 容量   max=round((b+1140)/60) cap=b+(b×15)//100  m15/hi20/P300
  p3 蓄力   max=round(b×300/9900)  cap=b+(b×15)//100  m15/hi20/P300
  p4 搭载   max=b//22              cap=(b×13)//10     m30/hi15/P450
  p5 归投   max=ceil((1136−b)/20)  cap=b+((1137−b)//4) m25/hi20/P500
            有效基值 E=1137−b；tile/绿满用 E，max_up 必须保留 1136−b
            （b=1136 时 E=1，用 E 会错给 1 而非 0）。

【数据固定形式（六系统一恒等式）】
  k_body = 有效基值/100000（p0~p4 为 base 由 MAX_HP 派生；p5 为 E 由 rating 派生）
  s_body = m×k_body；绿满 = floor(U×s_body) = floor(base×m/100)[p5 为 floor(E/4)]
  room = cap−base；绿满 ≡ room → 面板上限 = cap = 服务端结算真值（严格恒等）
  up_scale=(1000,room) per-entry；U=1000 为 MAX 阈值。
  新机 SOP：按上表算 max_up/cap/room，配 up_scale=(1000,room)，喂表 m/hi 不动即开箱即用。

【全机六项核对结论（2026-12-06 22:3x）】
- 已标定槽位：结算真值/room/max_up 全部命中固定公式；未标定槽位
  （京宝梵速度、陆战/陆战背包搭载与归投）维持 result=-1 不扣券。
- ±1 偏差全部为官方读数口径，不修：
  ① cap 取公式−1（9 项）：陆战装甲/容量、陆战背包装甲/容量/搭载、京宝梵容量、
     自由装甲/容量/蓄力——room 比绿满少 1、面板上限比 cap 少 1；
  ② tile 与 max_up 差 1（3 处）：京宝梵/吉姆Ⅱ 装甲 110 vs 109、吉姆Ⅱ 速度
     38 vs 37、训练机速度 27 vs 28（round vs floor 渲染差）；
  ③ 自由蓄力 340 实装 max_up=11/cap=390（读数口径，公式给 10/391）。
- 训练机 p5 修复后六项全等（tile=max_up、绿满=room、面板=cap），作为
  数据固定形式的完整验证样本。
- 下方注释中残留的 1002 表述一律指 12-05 之前的历史记录，不是生效值。
"""
import os
import random
import sqlite3
import struct
import sys

import enhancement_tickets
import weapon_buildup

REQUEST = struct.Struct('<QIHH')          # uniqid, ticket, usenum, ptarget
REQUEST_RESET = struct.Struct('<Q')       # uniqid
RESULT_OPS = {0x9883: 0xD8E2}             # CS send_msma_buildup -> SC recv_msma_buildup_r
RESET_OPS = {0x34F7: 0x838B}              # CS send_msma_buildup_reset -> SC recv_msma_buildup_reset_r
MAX_USENUM = 5                            # user-reported stack cap for MSMA buildup
PTARGET_MAX = 5                           # armored/speed/boost/charge/payload/return

# Ticket stacks usable on MSMA buildup mirror the weapon catalogue entries.
MSMA_TICKETS = frozenset((80100001, 80200001, 80300001, 80400001,
                          80900001, 81000001))

# 装甲反推公式（2026-12-05 实机定案，四个官方锚点全命中，结合 235 tile 公式）：
#   max_up = floor(base / 33)            —— 3410→103 / 3620→109 / 3740→113 / 3335→101 ✓
#   cap    = floor(base × 1.15)          —— 3410→3921 / 3620→4163 / 3740→4301 / 3335→3835 ✓
#   tile   = round(base × 15 × 20 / 9900)—— 3335→101 ✓（标定最大提升，零误差）
# 12-05 15:17 远端实测：3620 机满级面板锁定 4162、MAX 正常、尾部 +1 错位与官方
# 一致。面板 4162 = base + 客户端绿满 floor(1000×s_body≈0.542)=542；服务端 cap
# 4163/room 543 是正确的**结算层**值——服务端 cap 与客户端面板上限分属两层，
# 不能互换（U=1002 时代绿满 544 才逼出去 −1，随 U=1000 定案该补丁作废）。
# 3335/101/3835 交叉锚点三项公式零误差命中，18:20 实机全中，公式固定。
# 陆战/自由 CALIBRATIONS 保留官方 3920/4300（面板口径，未受本次影响）。
# 旧式 round((base+1019)/43)+38×max_up+6 全面作废。
# max_up 与 235 tile 公式同源：floor(base×15×20/9900) == base//33（m=15/hi=20
# 喂表口径）。
def _derived_armor(base):
    """由装甲基值反推 max_up/cap（origin=derived，与负责人标定区分）。"""
    max_up = base // 33
    return {'base': base, 'max_up': max_up, 'cap': (base * 115) // 100,
            'origin': 'derived'}


# 最高速度系公式（2026-12-02 15:22 双官方锚点拟合 + 19:39 训练机实测钉死尾数）：
#   max_up = round((base + 70) / 35)   —— 947→29 ✓ / 1228→37 ✓（等价 round(base/35)+2，
#                                          截距恰为 2.0 整；斜率 1/35 vs 装甲 1/43）
#   cap    = base + floor(base × 0.15) —— 1089 ✓ / 1412 ✓ / 1265 ✓ / 904→1039 ✓
#                                          （cap≈base×1.15 强比例，floor 而非 round——
#                                          训练机实测绿满 135=room 钉死 0.6 尾数取整方向；
#                                          round 版曾给 1040/room136 vs 客户端满位 135 差 1。
#                                          与装甲 cap=38×max_up+6 线性 max_up 形态**不同构**）
def _derived_speed(base):
    """由最高速度基值反推 max_up/cap（速度系公式，origin=formula-anchored）。"""
    max_up = int((base + 70) / 35 + 0.5)
    return {'base': base, 'max_up': max_up, 'cap': base + int(base * 0.15),
            'origin': 'formula-anchored'}


# 喷射容量系公式（2026-12-02 22:07 双锚点拟合 + 22:31 负责人 ±1 容忍裁决定案）：
#   max_up = round((base + 1140) / 60)  —— 1400→42 ✓ / 1340→41 ✓（=round(base/60)+19；
#                                          斜率 1/60 vs 装甲 1/43、速度 1/35）
#   cap    = base + floor(base × 0.15)  —— 与速度系同款 0.15！双锚点读数 1609/1540
#                                          比公式值 1610/1541 各差 1 = 客户端读数
#                                          ±1 容忍（负责人裁决，历史同款现象）；
#                                          **双机绿满实测独立钉死**：吉姆Ⅱ绿满 159 =
#                                          floor(1060×0.15)、训练机绿满 207 =
#                                          floor(1380×0.15)——MAX 锁定实况强于面板读数。
#                                          （中间候选 k=0.1493 曾拟合双锚点，被绿满
#                                          实测排除；wiki 训练机 1586 亦 ±1 内。）
def _derived_capacity(base):
    """由喷射容量基值反推 max_up/cap（容量系公式，origin=formula-anchored）。"""
    max_up = int((base + 1140) / 60 + 0.5)
    return {'base': base, 'max_up': max_up, 'cap': base + int(base * 0.15),
            'origin': 'formula-anchored'}


# 喷射蓄力系公式（2026-12-03 11:37 三官方锚点拟合，负责人标定）：
#   max_up = round(base × 15 × 20 / 9900)（tile 曲线，hi_蓄力=20 官方）
#            —— 250→8 ✓ / 320→10 ✓ / 吉姆Ⅱ 210→6 ✓；自由 340→10 vs 官方 11 ±1容忍
#   cap    = base + floor(base × 0.15)   —— 287 ✓ / 368 ✓ / 自由 391 vs 390 ±1容忍
#                                          （340×0.15=51.0 边界点）；**三系统一**：
#                                          速度/容量/蓄力 cap 同 0.15、tile 杠杆同 hi=20
#                                          （装甲 hi=19 因 m=16 不同）。
#   max_up 以官方 tile 读数为权威（tile=max_up 恒等），tile 公式即权威曲线。
def _derived_charge(base):
    """由喷射蓄力基值反推 max_up/cap（蓄力系公式，origin=formula-anchored）。"""
    max_up = int(base * 15 * 20 / 9900 + 0.5)
    return {'base': base, 'max_up': max_up, 'cap': base + int(base * 0.15),
            'origin': 'formula-anchored'}


# 紧急返回性能系公式（2026-12-06 13:3x 三官方锚点拟合，负责人标定）：
#   max_up = ceil((1136 − base) / 20)     —— 682→23 ✓ / 273→44 ✓ / 500→32 ✓
#   room   = floor((1137 − base) / 4)     —— 682→113 / 273→216 / 500→159
#   cap    = base + room                  —— 795 / 489 / 659 ✓
# 1136 = return_performance.timing() 正常分支 rating 上限（0..1136）；
# 与其他五系不同，本系 base 越大 max_up/room **越小**（返回时间越短越强，
# 强化空间反而小），符合"紧急返回"物理语义。WARP_TIME 秒数 =
# round(25 − base×11/500)，仅供客户端表显示，强化基值仍用 rating 本身。
def _derived_return(base):
    """由紧急返回性能 rating 反推 max_up/cap（origin=formula-anchored）。"""
    import math
    max_up = math.ceil((1136 - base) / 20)
    room = (1137 - base) // 4
    return {'base': base, 'max_up': max_up, 'cap': base + room,
            'origin': 'formula-anchored', 'up_scale': (1000, room)}


# 2026-12-01 标定表：负责人逐项提供，缺项拒绝（不猜测数值，EQP-07.03）。
# msma_id 口径 = 800000(ALIAS_BASE) + reference_unit.source_row_id（机体数据 sheet 行，
# catalog_units.load_profiles 的 ident 规则；吉姆Ⅱ=800645 实证）。注意不是"名称比对"
# sheet 的行号——首版 800042 即错键（该行号下无 reference_unit 行，永远无法匹配），
# 由自由敢达交叉验证抓出（2026-12-01）。
# pidx: 0装甲 / 1最高速度 / 2喷射容量 / 3喷射蓄力 / 4搭载量 / 5紧急返回性能
# （A4-规则映射表_1759.xlsx 机体字段映射 sheet，12 帧双样本互锤）。
# 两台标定锚点机（陆战/自由）未实装，仅作公式基准；实装测试用反推落地的吉姆系
# （基值取目录口径=服务器实喂值，面板显示与模型自洽）。目录装甲与标定基值的
# 版本口径差异（3575/3845 vs 3410/3840）见交接文档 §8.1。
CALIBRATIONS = {
    # —— 负责人标定锚点（未实装，公式基准）——
    # 2026-12-02 速度系标定（pidx1）：陆战(背包) 947/29/1089（官方截图 base/tile 双闭环
    # + 负责人 cap）、自由 1228/37/1412（负责人）——双锚点拟合 §速度公式。
    # up_scale = (1000, room) 官方形态（up满=U → MAX 与满同点，红线恒满足）。
    # 2026-12-03 容量系标定（pidx2）：京宝梵(800595) 1380/42/1586 官方截图——
    # **与训练机同 base 1380 必同参数硬约束**，权威推翻我方 max_up 48 顶格
    # （§8.18.4 作废）并钉死官方 hi_容量=20（四机 tile 全吻合）。
    800595: {'name': '京宝梵',
             # 2026-12-05 负责人装甲标定：base3620/max109/cap4163（公式值）
             # room = 4163−3620 = 543，up_scale 定案形态 (1000, 543)
             # （与吉姆Ⅱ同 base 3620 必同参数硬约束；15:17 实测面板锁定 4162
             # =base+绿满542，MAX 正常；尾部+1错位=官方行为）。
             0: {'base': 3620, 'max_up': 109, 'cap': 4163, 'origin': 'calibrated',
                 'up_scale': (1000, 543)},
             2: {'base': 1380, 'max_up': 42, 'cap': 1586, 'origin': 'calibrated',
                 'up_scale': (1000, 206)},
             3: {'base': 320, 'max_up': 10, 'cap': 368, 'origin': 'calibrated',
                 'up_scale': (1000, 48)},
             # 2026-12-05 22:54 负责人搭载量标定：1790 / 81 / 2327。
             # max_up = 1790//22 = 81（tile 亦 = round(1790×30×15/9900)=81）；
             # cap = floor(1790×1.3)=2327，room=537 → up_scale=(1000,537)。
             4: {'base': 1790, 'max_up': 81, 'cap': 2327, 'origin': 'calibrated',
                 'up_scale': (1000, 537)},
             # 2026-12-06 13:3x 负责人紧急返回性能标定：682 / 23 / 795。
             # max_up=ceil((1136−682)/20)=23、room=floor((1137−682)/4)=113、
             # cap=682+113=795 → up_scale=(1000,113)。
             5: {'base': 682, 'max_up': 23, 'cap': 795, 'origin': 'calibrated',
                 'up_scale': (1000, 113)}},
    800886: {'name': '陆战型敢达',
             0: {'base': 3410, 'max_up': 103, 'cap': 3920, 'origin': 'calibrated'},
             1: dict(_derived_speed(947), origin='calibrated',
                     up_scale=(1000, 142)),
             2: {'base': 1400, 'max_up': 42, 'cap': 1609, 'origin': 'calibrated',
                 'up_scale': (1000, 209)},   # 读数 1609；公式值 1610 差1=±1容忍
                                              # （自由机绿满实测200=room200零缝隙§8.18.1）
             3: {'base': 250, 'max_up': 8, 'cap': 287, 'origin': 'calibrated',
                 'up_scale': (1000, 37)}},
    800855: {'name': '自由敢达',
             # 2026-12-05 负责人权威修正：装甲 base 3840→3740（旧口径错），
             # max_up 113/cap 4300 不变（新公式 floor(3740/33)=113、
             # floor(3740×1.15)−1=4300 精确复刻；旧 base 3840 下新公式给 116/4415）。
             0: {'base': 3740, 'max_up': 113, 'cap': 4300, 'origin': 'calibrated'},
             1: dict(_derived_speed(1228), origin='calibrated',
                     up_scale=(1000, 184)),
             2: {'base': 1340, 'max_up': 41, 'cap': 1540, 'origin': 'calibrated',
                 'up_scale': (1000, 200)},   # 读数 1540；绿满实测200=room零缝隙
                                              # （公式值 1541 差1=±1容忍 §8.18.1）
             3: {'base': 340, 'max_up': 11, 'cap': 390, 'origin': 'calibrated',
                 'up_scale': (1000, 50)},   # 读数口径（公式 10/391 ±1容忍 §8.19）
             # 2026-12-05 22:54 负责人搭载量标定：1900 / 86 / 2470。
             # max_up = 1900//22 = 86（tile round(1900×30×15/9900)=86）；
             # cap = floor(1900×1.3)=2470，room=570 → up_scale=(1000,570)。
             4: {'base': 1900, 'max_up': 86, 'cap': 2470, 'origin': 'calibrated',
                 'up_scale': (1000, 570)},
             # 2026-12-06 13:3x 负责人紧急返回性能标定：273 / 44 / 489。
             # max_up=ceil((1136−273)/20)=44、room=floor((1137−273)/4)=216、
             # cap=273+216=489 → up_scale=(1000,216)。
             5: {'base': 273, 'max_up': 44, 'cap': 489, 'origin': 'calibrated',
                 'up_scale': (1000, 216)},
             },
    # 2026-12-01 官方客户端截图反推（陆战型敢达(装备背包)，官方权威）：
    # 装甲 current 3456 − accumulated 46 = base 3410，tile 单次最大 103，cap 3920
    # 与 800886 标定一致（两变体面板同值；负责人原标定可能实读自本变体）。
    # 另收录官方五属性单次最大（速度29/容量42/蓄力8/搭载量55/归投32）——
    # base 已反推（1400/1220/500 精确闭合）；搭载量 cap 2026-12-05 22:54
    # 负责人标定为 1585（max_up 55），已落位 p4；归投 12-06 标定 500/32/659 落位 p5。
    801223: {'name': '陆战型敢达（装备背包）',
             0: {'base': 3410, 'max_up': 103, 'cap': 3920, 'origin': 'calibrated'},
             1: dict(_derived_speed(947), origin='calibrated',
                     up_scale=(1000, 142)),
             2: {'base': 1400, 'max_up': 42, 'cap': 1609, 'origin': 'calibrated',
                 'up_scale': (1000, 209)},   # 读数 1609；公式值 1610 差1=±1容忍
                                              # （自由机绿满实测200=room200零缝隙§8.18.1）
             3: {'base': 250, 'max_up': 8, 'cap': 287, 'origin': 'calibrated',
                 'up_scale': (1000, 37)},
             # 2026-12-05 22:54 负责人搭载量标定：1220 / 55 / 1585。
             # max_up = 1220//22 = 55（tile round(1220×30×15/9900)=55）；
             # cap 取官方面板 1585（公式 floor(1220×1.3)=1586 差 1，同装甲
             # 陆战 3920/自由 4300 的官方口径），room=365 → up_scale=(1000,365)。
             4: {'base': 1220, 'max_up': 55, 'cap': 1585, 'origin': 'calibrated',
                 'up_scale': (1000, 365)},
             # 2026-12-06 13:3x 负责人紧急返回性能标定：500 / 32 / 659。
             # max_up=ceil((1136−500)/20)=32、room=floor((1137−500)/4)=159、
             # cap=500+159=659 → up_scale=(1000,159)。
             5: {'base': 500, 'max_up': 32, 'cap': 659, 'origin': 'calibrated',
                 'up_scale': (1000, 159)}},
    # —— 反推落地（实装测试机）——
    # 2026-12-01 定案哲学：max_up = 客户端 tile"单次最大提升"显示值（负责人标定
    # 口径——陆战敢达的 103 即官方 tile 读数），弹窗/掷骰永不超 tile。
    # cap = 客户端烘焙上限（实测：吉姆Ⅱ装甲绿色 491 处客户端自行 MAX——其内部
    # 5.0.33 时代值，与烘焙 base 层同源；公式 38×max_up+6 仅对官方锚点标定值成立，
    # 吉姆系实测 3736 ≠ 38×99+6，故以实测为准）。origin 标记数据来源。
    800645: {'name': '吉姆Ⅱ',
             # 【§8.20 京宝梵数值仿真 → 2026-12-05 实机标定通过并固化】
             # 负责人指令把吉姆Ⅱ六属性覆盖为京宝梵同款做客户端渲染比对；
             # 装甲/最高速度/喷射容量/喷射蓄力四项已实机通过标定，**固化保留**，
             # 原吉姆Ⅱ标定存档于 .bak-1002-20261205 / §8.20 存档块。
             # 搭载量(4)/归投(5)仍为仿真直用，搭载量自 22:54 起进入三机标定。
             # up_scale = (1000, 523)【§8.15.2 历史 body 缺省；当前 p0~p5 均有
             # entry 级 (1000, room) 覆盖，body 值不再参与本机体换算】
             # 形态 = up满 = ceil(room×num/den) = 1000 = U（实机定案）→ room 满；客户端 MAX 阈值已确认为 1000
             # **同点**，尾部渲染差恒 ±1 = 官方同级（官方自由敢达实锤：渲染 81 /
             # 实发 +80 / 4300=cap 精确，官方末发同为钳制直跳 + 渲染 ±1 浮动）。
             # 实测对账（2026-12-02 验证轮）：绿 445/渲染 74/弹窗 58/终态绿 520
             # MAX 锁——模型预测 total 447→506、绿偏差 −2~−3、锁定 520 全部 ±1 闭合。
             # 已知代价（官方同级）：绿显示 ≈ 真实×0.9948 偏差 0→−3（锁定 520 ≠
             # 真实 523；装甲强化面板满态 3765，重登同步服务器真值 3768 差 3）。
             # A 方案存档：up_scale=(52, 27)（绿恒等逐位、MAX 绿 523=room 已实测，
             # 但尾部渲染少报 3~4 + 慢抽提前锁 520~522 风险——§8.15 三修法证明
             # 不可兼得，缝隙换位置）。回滚 = 恢复 (52,27) + 测试期望 162。
            'up_scale': (1000, 523),
             # §8.12 裁决=方案X（公式语义）：max_up=99/cap=3768 由配数公式
            # round((base+1019)/43) / 38×max_up+6 从双官方锚点外推（与陆战 103/3920、
            # 自由 113/4300 同链）。行为验证：room 523 ∈ MAX 精确窗口 [488, 586]
            # → MAX 绿 = 3768 精确。tile 对齐：喂表默认行装甲 m 15→16（tile≈99）。
             # 【§8.20 仿真→12-05 实机标定通过，固化】装甲 = 京宝梵基值 3620。
             # 2026-12-05 实机定案公式：max_up = 3620//33 = 109、
             # cap = floor(3620×1.15) = 4163（room 543，不带 −1）；旧仿真 108/4110
             # 用作废的 round((b+1019)/43) 公式。
             # up_scale 分母 = **room = 543**（速度系同款 D=room 形态）。
             # 【12-05 上限演进史·已收口】s_body 由喂表 m 经 §8.14 双因子 s=m×k 决定：
             # ① m=13（为 tile 109）→ s=0.470 → 绿满 471 → 面板上限 4091（少 71）；
             # ② m=15/hi=20 回基准 → U=1002 时绿满 544 → 面板 4164（多2）→ 曾误裁决
             #    去 −1 追面板；③ U=1000 定案后绿满 542 → 面板锁定官方 4162、
             #    MAX 正常、尾部渲染+18/实际+17 的 +1 错位与官方一致——服务端 cap
             #    4163 不动，去 −1 补丁作废。11:xx D=471 补偿亦作废。
             0: {'base': 3620, 'max_up': 109, 'cap': 4163, 'origin': 'formula-anchored',
                 'up_scale': (1000, 543)},
             # 速度系公式落位（2026-12-02 15:22 §8.17）：1100→33/1265（双锚点公式
             # 外推），up_scale=(1000,165) 试验形态 per-property 覆盖（up满=1000=U(试验)，
             # MAX 与满同点）。tile 杠杆：喂表 GREATEST 速度列 hi 19→20 → tile 33
             # = max_up 顶格恒等。绿显示 s_bake_速度 未实测 → 首发对账校准
             # （训练机流程复用）；绿恒等预期 s≈165/1000=0.1650。
             # 【§8.20 仿真→12-05 实机标定通过，固化】速度 = 1238 × 标准速度公式：
             # max_up = round((1238+70)/35) = 37、cap = 1238+floor(185.7) = 1423（room 185）
             # ——cap 与京宝梵官方标定精确一致 ✓
             1: {'base': 1238, 'max_up': 37, 'cap': 1423, 'origin': 'formula-anchored',
                 'up_scale': (1000, 185)},
             # 容量系公式落位（§8.18 + §8.18.1 负责人 ±1 容忍裁决）：1060→
             # max_up **32**（tile 口径，§8.18.5 京宝梵权威标定推翻公式外推 37——
             # 1060 在锚点区间 [1340,1400] 外 280，1/60 斜率外推过冲不可靠；
             # 5.0.33 官方截图容量 tile 31/32 佐证）/**1219**（room 159 = 绿满实测
             # 159 零缝隙），up_scale=(1000,159) 官方形态。
             # tile 杠杆回官方 hi_容量=20（§8.18.5 四机 tile 全吻合）→ tile 32 =
             # max_up 顶格恢复。旧 derived 31/1184、公式外推 37 存档。
             # 【§8.20 仿真→12-05 实机标定通过，固化】容量 = 1380 × 标准容量公式：
             # max_up = round((1380+1140)/60) = 42、cap = 1380+floor(207) = 1587（room 207）
             # （京宝梵标定 1586，±1 容忍）
             2: {'base': 1380, 'max_up': 42, 'cap': 1587, 'origin': 'formula-anchored',
                 'up_scale': (1000, 207)},
             # 蓄力系公式落位（§8.19）：210→6/**241**（room 31；max_up 6 官方 tile
             # 权威），up_scale=(1000,31) 官方形态。旧 derived 234 存档。
             # tile 杠杆：GREATEST 蓄力列 hi 19→20 → 渲染 ceil(210×15×20/9900) = 7
             # = max_up 6 + 渲染余量 1（官方同款缝隙；§8.19.3 两假说 hi 全扫描证明
             # 吉姆Ⅱ渲染 6 与训练机 tile ≥ 8 互斥——tile ∝ base 线性锁死）。
             # §8.19.4 max_up 7（渲染对齐）已回滚 2026-12-03 14:49 裁决：
             # "maxup=6 比较合适"——渲染 7 为预告宽松余量，弹窗 5~6 ≤ 7 不破。
             # 【§8.20 仿真→12-05 实机标定通过，固化】蓄力 = 320 × 标准蓄力公式：
             # max_up = round(320×15×20/9900) = 10、cap = 320+48 = 368（room 48）
             # ——与京宝梵官方标定全等 ✓
             3: {'base': 320, 'max_up': 10, 'cap': 368, 'origin': 'formula-anchored',
                 'up_scale': (1000, 48)},
             # 【§8.20 仿真】搭载 → 京宝梵 1790/81/2327（搭载系未探究，标定直用）
             4: {'base': 1790, 'max_up': 81, 'cap': 2327, 'origin': 'calibrated',
                 'up_scale': (1000, 537)},
             # 【§8.20 仿真】归投 → 京宝梵 682/23/795（归投系未探究，标定直用）
             5: {'base': 682, 'max_up': 23, 'cap': 795, 'origin': 'calibrated',
                 'up_scale': (1000, 113)}},
    800658: {'name': '吉姆训练机',
             # body 级 up_scale=(1000,541) 是 §8.16 在 **m=16** 时代的绿满校准
             # （当时 s_body≈0.5408），12-05 装甲喂表 m 回基准 15 后 s_body
             # 实为 **0.507**（10:58 五发审计反推：up_param 185/376/538/727/910
             # ↔ 客户端绿累计 93/190/272/368/461，比值恒 0.507），旧 541 已失效。
             # 修复：p0 改按定案公式 max_up=3380//33=102、
             # cap=(3380×115)//100=3887、room=507、up_scale=(1000,507)，
             # tile=round(3380×15×20/9900)=102=max_up 恒等，绿满=507=room。
             # 旧 103/3921（green-full-aligned）是 m=16 遗留，作废。
             # 15:52~18:20 的 3335/101/3835 交叉锚点实机全中已验证公式，
             # 18:20 还原 base=3380，但当时漏改 s_body 对应的 up_scale/cap。
            'up_scale': (1000, 541),
             0: {'base': 3380, 'max_up': 102, 'cap': 3887,
                 'origin': 'formula-anchored', 'up_scale': (1000, 507)},
             # 速度系公式落位（§8.17 同批 + §8.17.1 验收修正）：904→28/**1039**
             # （floor 版公式；实测绿满 135=room，round 版 1040 的 136 已修正），
             # up_scale=(1000,135) 官方形态。
             1: dict(_derived_speed(904), up_scale=(1000, 135)),
             # 容量系公式落位（§8.18 + §8.18.1）：1380→42/**1587**
             # （room 207 = 绿满实测 207 零缝隙；wiki 1586 亦 ±1 内），up_scale=(1000,207)。
             # 注意：§8.16.5 时代旧满点 146 作废；现 total 206 < room 207，再强化
             # 1 发（钳 1）触顶。
             # §8.18.4 负责人终裁**选项C：max_up 48**（= tile 48 顶格，tile=max_up
             # 恒等语义在训练机满足；绿Δ漂移+1 时弹窗 49 > 48 破1 已知接受
             # ~25% 发次——负责人知情选择；公式值 42 存档）。
             # cap/room/up_scale/MAX 全不变（max_up 不参与那些链路）。
             # great = 41~48。
             2: {'base': 1380, 'max_up': 42, 'cap': 1587, 'origin': 'formula-anchored',
                 'up_scale': (1000, 207)},
             # §8.18.4 选项C(max_up 48) **作废**——§8.18.5 京宝梵(800595, 同base 1380)
             # 权威标定 max_up=42/cap=1586：同base必同参数硬约束，48 违官方。
             # tile 杠杆同步回官方 hi_容量=20（陆战42/自由41/训练机42/京宝梵42
             # 四机全吻合；hi=23 为吉姆II 37 顶格的人为偏离被推翻）。
             # §8.18.3 选项B(47) 同作废。great 回 36~42。
             # 蓄力系公式落位（§8.19 同批）：250→**7**/**287**（room 37），
             # up_scale=(1000,37) 官方形态。
             # §8.19.6 max_up 7（渲染对齐）已还原公式值 **8**（§8.20 仿真期
             # "还原标准统一强化公式"指令 2026-12-03 20:1x）；
             # 旧满点 22 作废（room 37 未满）。wiki 287 佐证。
             3: dict(_derived_charge(250), up_scale=(1000, 37)),
             # 搭载量 2026-12-05 23:22 按三机标定固化公式还原：
             # max_up = 990//22 = 45；cap = floor(990×1.3) = 1287（room 297）；
             # tile = round(990×30×15/9900) = 45 = max_up 恒等。
             # up_scale=(1000,297) 官方形态；旧 derived 990/57/2172 作废。
             4: {'base': 990, 'max_up': 45, 'cap': 1287, 'origin': 'formula-anchored',
                 'up_scale': (1000, 297)},
             # p5 归投（2026-12-06 21:2x 修复）：旧 909/34/1298 origin='derived'
             # 是历史占位，继承 body up_scale=(1000,541) → 服务端每发实发
             # 29~34（审计实测 34/29/34/34/33），但客户端 tile=12、有效基值
             # E=1137−909=228 → s_body=25×228/100000=0.057、单次绿显示仅
             # +3/+3/+4/+3/+3（负责人实测），显示与结算彻底脱节。
             # 按 §14.4 公式重标为 _derived_return(909)：
             #   max_up = ceil((1136−909)/20) = 12
             #   room   = (1137−909)//4 = 57
             #   cap    = 909 + 57 = 966、up_scale=(1000,57) entry 级
             # tile = round(228×25×20/9900) = 12 = max_up；绿满 = floor(1000×0.057)
             # = 57 = room → 面板上限 = cap 结算真值。
             5: {'base': 909, 'max_up': 12, 'cap': 966,
                 'origin': 'formula-anchored', 'up_scale': (1000, 57)}},
}


# ==================================================================
# 【§8.20 存档】吉姆Ⅱ原标定（京宝梵数值仿真前的原值，实验后还原）
# ==================================================================
# JIM2_ORIGINAL = {
#     'up_scale': (1000, 523),   # 装甲（body 级缺省）
#     0: {'base': 3245, 'max_up': 99, 'cap': 3768, 'origin': 'formula-anchored',
#         'up_scale': (1000, 523)},
#     1: {'base': 1100, 'max_up': 33, 'cap': 1265, 'origin': 'formula-anchored',
#         'up_scale': (1000, 165)},
#     2: {'base': 1060, 'max_up': 32, 'cap': 1219, 'origin': 'tile-aligned',
#         'up_scale': (1000, 159)},
#     3: {'base': 210, 'max_up': 7, 'cap': 241, 'origin': 'tile-aligned',
#         'up_scale': (1000, 31)},
#     4: {'base': 1450, 'max_up': 83, 'cap': 3160, 'origin': 'derived'},
#     5: {'base': 636, 'max_up': 24, 'cap': 918, 'origin': 'derived'},
# }
# 【§8.19.6 蓄力 hi 实验】BUILDUP_GREATEST 蓄力列 hi：官方表 19 → 我方 20 →
# 渲染 ceil 假说下吉姆Ⅱ 7/训练机 8（实测 7 ✓）——hi=20 保持。
# ==================================================================

# 计数上限（2026-12-02 负责人权威口径）：**金图 30 次 / 银图 20 次**，一次叠券
# 只计一次（EQP-07.02）。勘误 2026-12-01 "silver 对齐 30"——当时客户端计数条 /30
# 实测未区分图纸等级。grade 取 blueprint_grade（'silver'/'gold'，rental/None 按
# silver 兜底）。
BUILDUP_COUNT_LIMITS = {'silver': 20, 'gold': 30}

# 黑盒标定注入文件（见 _upparam_override 文档串）
OVERRIDE_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                             'msma_upparam_override.txt')


# 单抽增量刻度（2026-12-01 21:30 定案）：服务端恢复武器同款宽浮动
# TIER_GAIN_FRACTIONS × max_up（负责人标定语义："单次最大提升"= 面板口径，
# 大成功在 [85%,100%]×max_up 顶部随机分配，约 5~6 发大成功触顶）。
# BUILDUP_DRAW_RANGES 仅保留作喂表行值（235 官方原始值）：实测证明其角色是
# **结果弹窗通路开关**（全零时客户端恒显示 +0，11-25 与 2026-12-01 双重实证），
# 不是服务端单抽边界。unit_development 生成器引用本常量构表，喂表保持官方值。
BUILDUP_DRAW_RANGES = {
    # tier 0=fail / 1=success / 2=great；元组序 = pidx 0装甲/1速度/2容量/3蓄力/4搭载量/5归投
    0: ((1, 3), (1, 1), (1, 3), (1, 3), (1, 1), (1, 3)),    # BUILDUP_FAIL（235 官方行）
    1: ((12, 15),) * 6,                                     # BUILDUP_SUCCESS
    # GREATEST 速度列 hi 19→20（2026-12-02 §8.17）：C 杠杆 → 吉姆Ⅱ速度 tile 32→33
    # = 公式 max_up 顶格恒等（官方语义 tile=max_up）；其余属性列保持 235 官方值。
    # 喂表行角色 = 弹窗通路开关（非服务端单抽边界），hi 变化仅影响 tile 显示。
    # 容量列 hi 回官方 **20**（§8.18.5 京宝梵权威标定推翻 hi=23）：陆战 tile 42/
    # 自由 41/训练机 42/京宝梵 42 四机全吻合官方读数；hi=23 为吉姆II 37 顶格的
    # 人为偏离（吉姆II max_up 已回 tile 口径 32 = hi 20 顶格）。弹窗 ≤ 42 ≤ 42 ✓。
    # 蓄力列 hi 19→20（§8.19 官方双机佐证：吉姆Ⅱ 6/陆战 8）→ 蓄力 tile = max_up
    # 顶格；速度/容量/蓄力三列 hi=20 统一（装甲 19 因 m=16）。
    # 蓄力列 hi=**20**（§8.20.1 渲染黑盒终案 2026-12-03 20:5x）：
    # 【客户端本地计算实锤】面板"最大提升" = round(base × m × hi / 9900)，京宝梵
    # 仿真四属性同态四点全拟合（装甲 111=round(111.16)/(16,19)、速度 38=round(37.52)、
    # 容量 42=round(41.82)、蓄力 9=round(8.73)/(15,18 旧态)）——round 口径唯一全中
    # （ceil 被装甲 112≠111 出局、floor 被速度 37≠38 出局）。§8.19.5 ceil 定案勘误：
    # 旧采点"ceil 7"实为当时 m_蓄力=16 的 round 输出（210×16×20/9900=6.79→7）。
    # hi=20 全机官方读数吻合：陆战 round(250×15×20/9900)=8 ✓、训练机 8 ✓、
    # 京宝梵(320) 10 ✓、吉姆Ⅱ仿真(320) 10 = 标定 ✓、吉姆Ⅱ原(210) 6 ✓、
    # 自由 round(10.30)=10 vs 11 ±1 容忍。
    # 装甲列 hi=20（2026-12-05 回基准 P=m×hi=15×20=300）：12-05 上午曾改
    # hi=23 配 m=13(P=299) 追求 tile 109，但 m 降 13 使 §8.14 双因子 s_body
    # =m×k 掉到 0.470 → 绿满 471 → 面板上限 4091（官方 4162，负责人实测）。
    # m=15 回基准 + U=1000 定案后：tile=round(base×300/9900)=110（109 差 1，
    # ±1 容忍），绿满 542 → 面板锁定官方 4162、MAX 正常；服务端 cap 4163/room
    # 543 为结算层真值，尾部 +1 错位（渲染+18/实际+17）是官方行为不修。
    # hi 只驱动 tile/s_body，up_param 分母 37/18 为硬编码（UP_NUM/UP_DEN）。
    # 搭载列 hi 19→15（2026-12-05 22:54 三机标定）：默认行 m_搭载=30，
    # P=m×hi=450 → tile=round(base×450/9900)=1790→81 / 1900→86 / 1220→55，
    # 与负责人「最大提升」三项标定零误差；原 hi=19 给 103/109/66 破显示。
    # 归投列 hi 19→20（2026-12-06 21:0x 负责人实测修复）：p5 反向系，
    # tile=round((1136−base)×m×hi/9900)，默认行 m_归投=25。
    # 旧 hi=19(P=475) → 682 显示 22（负责人实测吉姆II），权威标定 23；
    # hi=20(P=500) → 682→23 / 273→44 / 500→32 三机精确命中 max_up。
    # 注意 base 用 (1136−rating) 而非 rating 本身——反向系物理语义。
    2: ((18, 20), (18, 20), (18, 20), (18, 20), (18, 15), (18, 20)),
    # 【C 探针已恢复 2026-12-01 23:35】探针值 (10,40) 实证：C(tile 渲染常数)=hi/10000
    # 喂表驱动（hi 18→40 → tile 93→195 全 6 属性精确）；s_body 烘焙不随喂表
    # （弹窗 97 = floor(200×18/37) 不变）。详见交接文档 §8.10。
}

# up_param 换算（2026-12-01 21:45 审计日志定案）：客户端 绿色 = floor(up_param × s)，
# 弹窗 = 绿色相邻差值——s ∈ [0.486352, 0.486773)（5 发整除约束联立解），最佳候选
# 18/37 = BUILDUP_GREATEST_lo/(lo+hi)（喂表依赖假说，待探针验证）。故服务端按
# 累计 × 37/18 整数上取整下发 → 绿色 = 服务器累计逐位相等 → 弹窗 = 真实单抽增量。
# 首版 2.2 系数偏大 7%（2.2×0.4865=1.07，绿色超速增长 → 弹窗 97 变 104~105 破 tile）。
UP_NUM = 37
UP_DEN = 18


def _up_param(total, scale=(UP_NUM, UP_DEN)):
    """累计强化总量 → 下发 up_param。scale = (num, den) = 1/s_body（body 级
    换算系数，§8.14：s_body = 喂表默认行 m × 逐机烘焙 k_body，喂表 m 变化时
    须同步更新；整数上取整保证 floor(up × den/num) = total 恒等）。"""
    num, den = scale
    return (total * num + den - 1) // den


def _draw_increment(max_up, tier):
    """单抽增量 = 武器同款档位比例 × max_up 整数点均匀抽取（浮动设计：
    fail 5~15% / success 40~55% / great 85~100%，锚点 = 负责人标定单次最大提升）。"""
    low, high = weapon_buildup.TIER_GAIN_FRACTIONS[tier]
    lo = max(int(low * max_up + 0.5), 1)
    hi = max(int(high * max_up + 0.5), lo)
    return random.randint(lo, hi)


def _calibration_for(store, account, pilot_id, uniqid, pidx):
    """按 uniqid 定位机体 msma_id 并取标定；未持有/未标定 → ValueError（不扣券）。
    up_scale 换算系数解析序（§8.17 per-property 升级）：
    entry 级覆盖（速度等 room≠装甲的属性）→ body 级缺省（装甲 (1000,523)）→
    全局缺省 (37,18)。room 各属性不同，试验形态 up满=U=1000 要求
    up_scale=(1000, room) **逐属性独立**——body 级单值只对装甲正确。"""
    unit = next((u for u in store.units(account, pilot_id)
                 if u.get('uniqid') == int(uniqid)), None)
    if unit is None:
        raise ValueError('msma buildup unit not found')
    body = CALIBRATIONS.get(unit['msma_id'], {})
    entry = body.get(pidx)
    if entry is None:
        raise ValueError('msma buildup target not calibrated (msma %s pidx %d)'
                         % (unit['msma_id'], pidx))
    scale = entry.get('up_scale') or body.get('up_scale') or (UP_NUM, UP_DEN)
    return dict(entry, grade=unit.get('blueprint_grade'), up_scale=scale)


_OVERRIDE = {'tokens': (), 'idx': 0, 'mtime': None}


def _upparam_override():
    """黑盒标定注入器（2026-12-01，内存探针安全替代）。

    内存探针（tools/msma_d8e2_probe.py，code-cave hook 0xD8E2 分支）实测触发客户端
    崩溃（首次强化能活过、随后崩）——改用零接触方案：服务端完全控制 up_param 下发值，
    黑盒映射客户端结果弹窗的渲染函数。落库仍用真实增量，两边数据独立可对账。

    文件 `server/msma_upparam_override.txt` 支持两种形态：
    - 单个整数：每个成功结算的 0x9883 应答都下发该值；
    - 空白分隔的整数序列：按请求顺序依次消费（2026-12-01 黑盒矩阵批测用，
      负责人连点无需中途改文件）；耗尽后停在最后一个值；文件删除/清空 = 正常结算值。
    文件改动（mtime 变化）即重载序列并从头消费，无需重启 AUTH。"""
    try:
        mtime = os.path.getmtime(OVERRIDE_FILE)
    except OSError:
        _OVERRIDE['tokens'] = ()
        return None
    st = _OVERRIDE
    if st['mtime'] != mtime:
        try:
            with open(OVERRIDE_FILE, 'rb') as fh:
                st['tokens'] = tuple(int(t) for t in fh.read().split())
        except (OSError, ValueError):
            st['tokens'] = ()
        st['idx'] = 0
        st['mtime'] = mtime
    if not st['tokens']:
        return None
    idx = min(st['idx'], len(st['tokens']) - 1)
    st['idx'] += 1
    return st['tokens'][idx]


def reply(store, op, request, account, pilot_id, item_init_body=None,
          *, refresh_inventory=False):
    """0x9883 -> 0xD8E2：有状态实装（2026-12-01）。

    流程：校验 → 标定/上限检查 → 共用概率掷档 → 增量抽取（尾部截断）→
    扣券（武器同台账）→ 状态落库 → 余额推送。失败路径保持 32B 形状
    result=-1，不扣券、不动状态。"""
    opcode = RESULT_OPS[op]
    if len(request) != REQUEST.size:
        return [(opcode, _body(-1, 0, 0, 0, 0, 0))]
    uniqid, ticket, usenum, ptarget = REQUEST.unpack(request)
    echo_ticket = ticket                       # EQP-07.02: echo the wire id back
    ticket = enhancement_tickets.stored_ticket(ticket)   # 690102010 -> 80200001
    result = -1
    buildup_cnt = 0
    increment = 0
    total = 0
    tickets = ()
    updates = []
    try:
        if not account or pilot_id is None:
            raise ValueError('missing pilot session')
        if ticket not in MSMA_TICKETS:
            raise ValueError('unknown msma buildup ticket')
        if not 1 <= usenum <= MAX_USENUM:
            raise ValueError('invalid usenum')
        if not 0 <= ptarget <= PTARGET_MAX:
            raise ValueError('invalid ptarget')
        entry = _calibration_for(store, account, pilot_id, uniqid, ptarget)
        # 计数为**六属性共享池**（2026-12-02 负责人定案：装甲+6次、速度+6次 →
        # 计数条 12/20——不是每属性独立 20/30）；gained 仍逐属性独立。
        # 存储与下发分离（§8.16.3 修正）：行内存"本属性累计次数"（增量 +1），
        # buildup_cnt 下发"全机共享总数"——把总数写回行内会 Σ 双计致计数膨胀
        # （实测：速度行 6→12→18 每发吞掉全机总量）。
        state = store.msma_buildup_state(account, pilot_id, uniqid)
        state_count, state_gained = state.get(ptarget, (0, 0))
        shared_count = sum(count for count, _ in state.values())
        room = entry['cap'] - entry['base']
        limit = BUILDUP_COUNT_LIMITS.get(entry['grade'], BUILDUP_COUNT_LIMITS['silver'])
        if shared_count >= limit:
            raise ValueError('msma buildup count limit reached')
        if state_gained >= room:
            raise ValueError('msma buildup cap reached')
        fail, success, great = weapon_buildup.ticket_odds(
            ticket, state_gained, room, usenum)
        tier = 2 if great == 100 else 1 if success == 100 else None
        if tier is None:
            roll = random.random() * 100
            tier = 2 if roll < great else 1 if roll < great + success else 0
        increment = min(_draw_increment(entry['max_up'], tier), room - state_gained)
        balance = store.spend_weapon_ticket(account, pilot_id, ticket, usenum)
        updates = weapon_buildup.inventory_updates(ticket, balance)
        buildup_cnt = shared_count + 1           # 下发：计数条 = 全机共享总次数（EQP-07.02 一次叠券计一次）
        total = state_gained + increment
        store.save_msma_buildup(account, pilot_id, uniqid, ptarget,
                                state_count + 1, total)   # 行存：本属性累计次数（增量 +1）
        result = 0
        tickets = store.weapon_tickets(account, pilot_id)
    except (ValueError, OSError, sqlite3.Error) as exc:
        result = -1
        increment = 0
        total = 0
        # 失败路径同样留痕（诊断盲区修复 2026-12-02）：cap reached / count limit /
        # not calibrated / 协议形状错误各有原文，error 1 不再是无因黑盒。
        print('[msma] reject: %s' % exc, file=sys.stderr, flush=True)
    override = _upparam_override() if result == 0 else None
    if override is not None:
        up_value = override                      # 黑盒标定注入（落库仍是真实增量）
    elif result == 0:
        up_value = _up_param(total, entry['up_scale'])   # per-body 换算，弹窗=真实单抽增量
    else:
        up_value = 0
    if result == 0:
        # 线上审计：每发记录下发值与真实增量，弹窗对账零猜测
        print('[msma] up_param=%d real_inc=%d count=%d gained=%d pidx=%d'
              % (up_value, increment, buildup_cnt, total, ptarget),
              file=sys.stderr, flush=True)
    replies = [(opcode, _body(result, uniqid, echo_ticket, usenum,
                              buildup_cnt, ptarget, up_value))]
    if result == 0 and updates:
        replies.extend(updates)
    if result == 0 and refresh_inventory and item_init_body is not None:
        # push even when the stack ran dry so the client clears its display
        replies.append((0x02EE, item_init_body(tickets)))
    return replies


def _body(result, uniqid, ticket, usenum, buildup_cnt, pidx, up_param,
          workres_ticket=None):
    """32-byte <iQIHHIHHI> per upstream contract §3.1. workres must be 1 on
    success (0 freezes the panel); failure keeps the same shape with
    result=-1 so the client has a deterministic error path. up_param 语义
    （2026-12-01 弹窗公式定案）= **累计强化总量 × 2.2**——客户端按 Δ×5/11 还原
    为单抽增量显示；0 值失败路径安全（round-2 实证）。"""
    workres_ticket = ticket if workres_ticket is None else workres_ticket
    workres = (2 if workres_ticket == 80400001 else 1) if result == 0 else 0
    g = max(up_param, 0) if result == 0 else 0
    npc = 1 if result == 0 else 0
    return struct.pack('<iQIHIHHHI',
                       result, uniqid, ticket, max(usenum, 0), workres,
                       min(buildup_cnt, 0xFFFF), min(pidx, 0xFFFF),
                       g, npc)


def reply_reset(store, op, request, account, pilot_id):
    """2026-11-25: MSMA buildup reset - 0x34F7 -> 0x838B.

    Wire evidence: CS payload 10 bytes = <Q uniqid> (fake_auth.log 20:02:27,
    20:03:19, user's 机体强化重置 click). Parser VA 0xAB9D4B reads a stream of
    int4(id) + u64(uniqid_ms) + 14-byte up_param[7] u16 block = exactly 26
    bytes, matching its vt[0x78](0x1A=26) allocation. 2026-12-01: 同步清空
    unit_buildup 状态；券退款未实装（交接文档 §4）。"""
    opcode = RESET_OPS[op]
    if len(request) != REQUEST_RESET.size:
        return [(opcode, struct.pack('<i', -1) + bytes(21))]
    (uniqid,) = REQUEST_RESET.unpack(request)
    result = -1
    try:
        if not account or pilot_id is None:
            raise ValueError('missing pilot session')
        store.clear_msma_buildup(account, pilot_id, uniqid)
        result = 0
    except (ValueError, OSError, sqlite3.Error):
        pass
    body = struct.pack('<iQ7H', result, uniqid, 0, 0, 0, 0, 0, 0, 0)
    return [(opcode, body)]
