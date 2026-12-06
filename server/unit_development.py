"""Native direct/confirmed development and runtime-backed client table projections."""
import csv
import io
import sqlite3
import struct
import runtime_data
import enhancement_tickets
import msma_buildup

REQUEST = struct.Struct('<IIH')
RESULT_OPS = {0x6921: 0x129c, 0xb567: 0xa34a, 0xff05: 0x55c6}
OPS = frozenset((*RESULT_OPS, 0x96ac))


def reply(store, config, make_unit, serialize_unit, op, body, account, pilot, *, inventory_updates=None,
          operation_id=None):
    if op == 0x96ac:
        if not account or len(body) != 8:
            return []
        sort, order = struct.unpack('<II', body)
        return [(0x91c0, struct.pack('<IIII', 0, 0, sort, order))]
    response = RESULT_OPS[op]
    failure = struct.pack('<II', 1, 0) if op == 0x6921 else struct.pack('<IQII', 1, 0, 0, 0)
    try:
        if not account or not pilot or len(body) != REQUEST.size:
            raise ValueError('verified pilot and exact development request required')
        plan, ticket, quantity = REQUEST.unpack(body)
        ticket = enhancement_tickets.stored_ticket(ticket)
        request = (plan, ticket, quantity)
        recipe = config.recipes.get(plan)
        policy = recipe['tickets'].get(ticket) if recipe else None
        if recipe is None or not recipe['enabled'] or policy is None or quantity != policy['quantity']:
            raise ValueError('unknown recipe or invalid ticket quantity')
        if op == 0x6921:
            # Estimate does not consume inventory or allocate a unit.
            total=store.development_estimate(account,pilot,request,recipe)
            return [(response, struct.pack('<II', 0, total))]
        return store.develop_unit(account, pilot, request, recipe, make_unit, serialize_unit,
                                  inventory_updates=inventory_updates, operation_id=operation_id,
                                  response_op=response,purchase_materials=op==0xff05)
    except (ValueError, OSError, sqlite3.Error, struct.error):
        return [(response, failure)]


def inventory_body(base, extra, *, native_tickets=False):
    """Append real development holdings to their own group; never truncate."""
    offset, groups = 32, []
    for _ in range(4):
        count = struct.unpack_from('<I', base, offset)[0]
        offset += 4
        group = [struct.unpack_from('<QIIIH', base, offset+i*22) for i in range(count)]
        offset += count*22
        groups.append(group)
    if offset+16 != len(base):
        raise ValueError('unsupported item inventory layout')
    indices = {'main': 0, 'consume': 1, 'plan': 3}
    for category, uid, item, quantity in extra:
        if native_tickets:
            item = enhancement_tickets.native_ticket(item)
        group = groups[indices[category]]
        previous = next((entry for entry in group if entry[1] == item), None)
        if previous is not None:
            if previous[-1] != quantity:
                raise ValueError('two balances for one inventory item')
            continue
        group.append((uid, item, 0, 0, quantity))
    if any(len(group) > 100 for group in groups):
        raise ValueError('development inventory exceeds native 100-item group limit')
    out = bytearray(base[:32])
    for group in groups:
        out.extend(struct.pack('<I', len(group)))
        for entry in group:
            out.extend(struct.pack('<QIIIH', *entry))
    # Native plan sort type0 is invalid; type2 is the verified experimental policy.
    out.extend(struct.pack('<IIII', 2, 0, 0, 0))
    return bytes(out)


def _csv(rows):
    output = io.StringIO(newline='')
    csv.writer(output, lineterminator='\r\n').writerows(rows)
    return output.getvalue().encode('utf-8')


def table_body(name, body, config, profiles=None, *, native_tickets=False):
    return runtime_data.unit_client_variants.project_table(
        name, _table_body(name,body,config,native_tickets=native_tickets), profiles)


def _table_body(name, body, config, *, native_tickets=False):
    if not config.recipes:
        return body
    enabled = [r for r in config.recipes.values() if r['enabled']]
    if name == 'item/item.csv':
        original = list(csv.reader((body or b'').decode('utf-8-sig').splitlines()))
        keys = {int(row[0]): row for row in original if row and row[0].isdigit()}
        for item, definition in config.items.items():
            if native_tickets:
                item = enhancement_tickets.native_ticket(item)
            if item in keys:
                if len(keys[item]) < 5 or keys[item][4] != definition['client_type']:
                    raise ValueError(f'conflicting development item definition: {item}')
                continue
            original.append([item, definition['icon_resource_id'], definition['name'],
                             definition['name'], definition['client_type'], definition['max_stack'], 0, 0])
        return _csv(original)
    if name == 'item/msma_plan.csv':
        rows = []
        for recipe in enabled:
            row = [0] * 52
            row[0], row[2], row[5] = recipe['plan_id'], recipe['category'], runtime_data.unit_client_variants.client_id(
                recipe['output_msma_id'],recipe['blueprint_grade'])
            if len(recipe['materials']) > 6:
                raise ValueError('native development material display supports six entries')
            for (item, quantity), (i, q) in zip(sorted(recipe['materials'].items()),
                                              ((13,15),(16,18),(19,21),(22,24),(25,27),(28,30))):
                row[i], row[q] = item, quantity
            rows.append(row)
        return _csv(sorted(rows, key=lambda row: row[0]))
    if name == 'develop/mechanic_msma.csv':
        # Protocol parameter positions are shared; recipes provide every item/quantity.
        # 2026-12-01: BUILDUP_* 行补喂（11-25 P1「增益 +0」根因）——客户端的强化增量是
        # 本地掷骰（0xD8E2.up_param 仅作 MAX 钳制，round 3~7 实测），骰子边界来自本表
        # BUILDUP_FAIL/SUCCESS/GREATEST 三行；此前全零 → 本地骰恒 0 → 面板 +0。
        # 默认行与三行边界值逐字节取自 235 官方表（develop_mechanic_msma.csv）。
        # 2026-12-01 晚：刻度定案=原始点数（实机 18~19/个位数 + 计数条 /30 + 235 官方行
        # 三重印证）；BUILDUP 三行改由 msma_buildup.BUILDUP_DRAW_RANGES 构建——
        # 单一数据源，喂表与服务端单抽永远同刻度。
        # 默认行 m（每属性第二个值）= tile 渲染乘数（C 探针 §8.10 实证）。
        # 2026-12-02 §8.12 裁决 X：装甲 m 15→16 → 吉姆Ⅱ装甲 tile ≈ 99 = 公式 max_up
        # （官方面板"最大提升"=设计 max_up 恒等语义链）；训练机装甲 tile 97→103≈102 同步对齐。
        # 默认行 (m 每属性第二个值) = [装甲16, 速度15, 容量15, 蓄力15, 搭载30, 归投25]
        # 2026-12-03 §8.19.5 渲染黑盒定案 = **ceil(base×m×hi/9900)**（三配置 8 采点
        # 全拟合：A(15,20)→7/8、B(15,18)→6/7、C(16,19)→7/8；ceil = "不显示小数"
        # 向上取整机制）。
        # 2026-12-03 §8.19.6 蓄力渲染对齐定案（负责人确认）：全局行 (m=**15**,
        # hi=20) 保锚点（陆战 ceil(7.58)=8 ✓官方、京宝梵 ceil(9.70)=10 ✓、自由
        # ceil(10.30)=10±1 官方 11）+ **吉姆Ⅱ/训练机逐机覆盖行**（m_蓄力=13，
        # 235 官方表 token=1124102 逐机覆盖先例）——双机蓄力 tile = max_up 顶格：
        # 吉姆Ⅱ ceil(210×13×20/9900)=6、训练机 ceil(250×13×20/9900)=7
        # （渲染=max_up 整数自洽）。逐机行其余列复制默认行（仅蓄力 m 覆盖）。
        # 2026-12-05 装甲回基准 m=15/hi=20（P=300）——12-05 上午曾为把 tile
        # 110 微调到 109 改成 m=13/hi=23(P=299)，但 §8.14 双因子模型
        # s_body = m × k_body（m 严格正比 s_body）：m 15→13 使客户端 s_body
        # 从 0.541 掉到 0.470，绿满 floor(1002×0.470)=471 → 面板上限 3620+471
        # =4091，比官方 4162 少 71（负责人 12-05 实测）。up_scale=(1002,542)
        # 的前置即 s=room/U=0.541 → m 必须=15；m=13 破坏该前提。
        # tile=round(3620×300/9900)=110（109 差 1，官方 ±1 容忍内）。
        # 喂表只进 tile 渲染 + s_body；结算链/up_param(37,18) 不读 m/hi。
        rows = [[0, 10, 15, 10, 15, 10, 15, 10, 15, 10, 30, 10, 25]]
        # 逐机覆盖行已取消（§8.20 仿真期恢复全局统一 m=15/hi=20——2026-12-03
        # 负责人指令"取消分段"；§8.19.6 逐机行方案存档于 git 历史，蓄力 tile
        # 双顶格机制验证保留结论：m 覆盖影响 tile 可行）
        rows += [['BUILDUP_' + tier_name,
                  *(v for pair in ranges for v in pair)]
                 for tier_name, ranges in (('FAIL', msma_buildup.BUILDUP_DRAW_RANGES[0]),
                                           ('SUCCESS', msma_buildup.BUILDUP_DRAW_RANGES[1]),
                                           ('GREATEST', msma_buildup.BUILDUP_DRAW_RANGES[2]))]
        rows += [[token] + [0] * 12 for token in ('DEVELOP_FAIL', 'DEVELOP_SUCCESS', 'DEVELOP_GREATEST')]
        by_output = {}
        for recipe in enabled:
            materials = sorted(recipe['materials'].items())
            output=runtime_data.unit_client_variants.client_id(recipe['output_msma_id'],recipe['blueprint_grade'])
            previous = by_output.setdefault(output, materials)
            if previous != materials:
                raise ValueError('native output-level material rows conflict across recipes')
        rows.extend([[ident, *(v for item, quantity in materials for v in (item, quantity))]
                     for ident, materials in sorted(by_output.items())])
        return _csv(rows)
    return body
