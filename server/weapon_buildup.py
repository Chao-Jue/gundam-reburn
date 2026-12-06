"""C3-0 catalog weapon reinforcement for the local SQLite service."""
import csv
from codecs import BOM_UTF8
import io
import math
import random
import sqlite3
import struct
import weapon_enhancement_policy
import enhancement_tickets

# Item IDs from PR #5, bound by the native develop_ config registry.
TICKET_DEFINITIONS = {
    80100001: ('强化券', 'gp_mechanic_ticket_id'),
    80200001: ('大师级强化券', 'cp_mechanic_ticket_id'),
    80300001: ('成功券', 'cp_mechanic_ticket_success_id'),
    80400001: ('大成功强化券', 'cp_mechanic_ticket_greatest_id'),
    80900001: ('武器强化券', 'weapon_mechanic_ticket_id'),
    81000001: ('武器强化券·金', 'weapon_mechanic_ticket_greatest_id'),
}
NORMAL_WEAPON_TICKET = 80900001
GOLD_WEAPON_TICKET = 81000001
WEAPON_TICKETS = frozenset(TICKET_DEFINITIONS)
# PR #27 §7 uses the archived C4 normal curve at 0%, 10%, …, 100%
# of the selected attribute's cap. Each row is (failure, success, great).
NORMAL_TICKET_ODDS = (
    (0, 60, 40), (0, 64, 36), (4, 64, 32), (16, 56, 28),
    (28, 48, 24), (40, 40, 20), (52, 32, 16), (64, 24, 12),
    (74, 16, 10), (80, 10, 10), (80, 10, 10),
)
TIER_GAIN_FRACTIONS = ((.05, .15), (.40, .55), (.85, 1.0))
MAIN_ITEM_UID_MASK = 0x0100000000000000
REQUEST = struct.Struct('<QIIHH')
RESULT_OPS = {0x5FAB: 0x0876, 0x6199: 0xDE68, 0xF7BD: 0x9932}
MAX_COUNT = 10
# Protocol parameter -> (catalog attribute, calibrated rise rate, cap ratio, cap overrides).
PARAMETERS = weapon_enhancement_policy.CurrentParameters()
# Native mechanic pair order is read from the same runtime policy.


def max_rise(stat, rate):
    return math.trunc(stat * rate * .01 + .4) + 1


def probability_rows():
    """Supply the base odds and ticket modifiers consumed by client 5.0.0.33."""
    # Each context has adjacent (failure, success, great) columns. The client
    # looks up INITIAL_ODDS and the selected item ID, then applies its own modifiers.
    # The client moves negative failure into success and applies its own
    # 10%-step progress modifiers before displaying the three percentages.
    yield ['INITIAL_ODDS', *((-20, 70, 30) * 3), 'NONE']
    standard = (0, 10, 10)
    rows = (
        (80100001, standard, 'NONE'),
        # Archived master starts at 90% great. The native preview keeps 5% in
        # each other tier on the non-guaranteed route.
        (80200001, (25, -65, 60), 'NONE'),
        (80300001, standard, 'FORCE_SUCCESS'),
        (80400001, standard, 'FORCE_GREATEST'),
        (NORMAL_WEAPON_TICKET, standard, 'BUILDUPWEAPON'),
        (GOLD_WEAPON_TICKET, standard, 'BUILDUPWEAPON_FGREATEST'),
    )
    for item, modifiers, bonus_type in rows:
        yield [item, *(modifiers * 3), bonus_type]


def table_body(name, body):
    """Replace only the C3-0 tables and add missing weapon-ticket definitions."""
    if name in ('autoexec.cfg', 'autoexec_sv.cfg') and body:
        # Native 5.0.0.33 registry binds four fixed slots at 0x00..0x0C
        # and the two weapon-specific slots at 0x20/0x24.
        keys = {f'develop_{key}'.encode(): str(item).encode()
                for item, (_, key) in TICKET_DEFINITIONS.items()}
        keys[b'develop_cp_mechanic_ticket_id'] = str(enhancement_tickets.NATIVE_MASTER_TICKET).encode()
        prefix = BOM_UTF8 if body.startswith(BOM_UTF8) else b''
        lines = [line for line in body[len(prefix):].splitlines(keepends=True)
                 if line.split(b',', 1)[0].strip() not in keys]
        base = b''.join(lines)
        if base and not base.endswith((b'\r', b'\n')):
            base += b'\r\n'
        return prefix + base + b''.join(key + b',' + value + b',\r\n' for key, value in keys.items())
    if name == 'develop/mechanic_ticket.csv':
        rows = list(probability_rows())
        rows += [[enhancement_tickets.NATIVE_MASTER_TICKET, *row[1:]] for row in rows
                 if row[0] == enhancement_tickets.MASTER_TICKET]
    elif name == 'develop/mechanic_weapon.csv':
        policy=weapon_enhancement_policy.current()
        rates = [(policy.parameters[param].native_preview_rate or policy.parameters[param].rise_rate) if param is not None else 0
                 for param in weapon_enhancement_policy.current().mechanic_pair_order]
        rows = [[f'BUILDUP_{tier}', *(value for rate in rates for value in (0, rate))]
                for tier in ('FAIL', 'SUCCESS', 'GREATEST')]
    elif name == 'develop/buildup_weapon.csv' and body:
        rows = []
        for row in csv.reader(body.decode('utf-8').splitlines()):
            if row and row[0].isdigit():
                row[1:11] = ['10' if value == '1' else value for value in row[1:11]]
                rows.append(row)
    elif name == 'item/item.csv':
        body = body or b''
        existing = {row[0]: row for row in csv.reader(body.decode('utf-8-sig').splitlines())
                    if row and row[0].isdigit()}
        rows = [[item, item, label, label, 'MECHANIC_TICKET', 999, item // 100000 - 800, 0]
                for item, (label, _) in TICKET_DEFINITIONS.items() if str(item) not in existing]
        alias = enhancement_tickets.NATIVE_MASTER_TICKET
        master = str(enhancement_tickets.MASTER_TICKET)
        if master in existing:
            master_row = existing[master]
        else:
            master_row = next(row for row in rows if row[0] == enhancement_tickets.MASTER_TICKET)
        for row in (master_row, existing.get(str(alias), master_row)):
            if len(row) < 8 or row[4] != 'MECHANIC_TICKET':
                raise ValueError('conflicting master ticket item definition')
        if str(alias) not in existing:
            rows.append([alias, *master_row[1:]])
        return body.rstrip(b'\r\n') + (b'\r\n' if body else b'') + _csv(rows)
    else:
        return body
    return _csv(rows)


def _csv(rows):
    output = io.StringIO(newline='')
    writer = csv.writer(output, lineterminator='\r\n')
    for row in rows:
        values = list(row)
        while values and values[-1] == '':
            values.pop()
        writer.writerow([*values, ''])  # Native table loaders require the tail comma.
    return output.getvalue().encode('utf-8')


def normal_ticket_odds(current, capacity):
    progress = min(10.0, max(0, current) * 10 / capacity)
    step = min(int(progress), len(NORMAL_TICKET_ODDS) - 2)
    fraction = progress - step
    return tuple(low + (high - low) * fraction for low, high in
                 zip(NORMAL_TICKET_ODDS[step], NORMAL_TICKET_ODDS[step + 1]))


def ticket_odds(ticket, current, capacity, quantity=1):
    """Consume the same existing ticket rows as the client; no new odds data."""
    ticket = enhancement_tickets.stored_ticket(ticket)
    enhancement_tickets.validate_quantity(ticket, quantity)
    if ticket == NORMAL_WEAPON_TICKET:
        return normal_ticket_odds(current, capacity)
    rows={row[0]:row[1:] for row in probability_rows()}
    if ticket not in WEAPON_TICKETS:raise ValueError('unsupported enhancement ticket')
    kind=rows[ticket][9]
    if kind in ('FORCE_GREATEST','BUILDUPWEAPON_FGREATEST'):return (0,0,100)
    if kind=='FORCE_SUCCESS':return (0,100,0)
    if kind!='NONE':raise ValueError('unsupported enhancement ticket policy')
    # 772890 and 84EEA0: ordinary mechanic tickets use ten progress steps,
    # then redistribute probability twice (zero bounds, then five bounds).
    step=min(10,max(0,int(current*10/capacity)))
    initial=rows['INITIAL_ODDS']
    fail=initial[0]+rows[ticket][0]+12*step
    success=initial[1]+rows[ticket][1]-8*step
    great=initial[2]+rows[ticket][2]-4*step
    for minimum in (0,5):
        if great<minimum:
            transfer=min(fail,minimum-great);great+=transfer;fail-=transfer
            if great<minimum:
                transfer=min(success,minimum-great);great+=transfer;success-=transfer
        if success<minimum:
            transfer=min(fail,minimum-success);success+=transfer;fail-=transfer
        if fail<0:success+=fail;fail=0
        limit=100-2*minimum
        if fail>limit:success+=fail-limit;fail=limit
    return enhancement_tickets.stacked_odds(ticket, quantity, (fail,success,great))


def enhance(weapon, attributes, param, *, ticket=GOLD_WEAPON_TICKET, quantity=1):
    """Mutate a locked weapon payload with one calibrated weapon-ticket roll."""
    ticket = enhancement_tickets.stored_ticket(ticket)
    enhancement_tickets.validate_quantity(ticket, quantity)
    if param not in PARAMETERS:
        raise ValueError('unsupported weapon enhancement parameter')
    if ticket not in WEAPON_TICKETS:
        raise ValueError('unsupported weapon enhancement ticket')
    attr, rate, ratio, overrides = PARAMETERS[param]
    # Native POWER also represents recovery on repair guns and repair pods.
    # The download tables already use 回复力 for that same parameter slot.
    attr = weapon_enhancement_policy.attribute_for(param, attributes)
    try:
        base = float(attributes[attr])
        # 2026-11-21: the raw wiki crawl pads special-ratio columns with null
        # on non-special rows (11127 payloads). A present-but-null key must
        # fall through to the default ratio - float(None) used to abort the
        # whole enhancement with "no valid enhancement data".
        ratio = float(next((attributes[key] for key in overrides
                            if attributes.get(key) not in (None, '')), ratio))
    except (KeyError, TypeError, ValueError) as error:
        raise ValueError('weapon has no valid enhancement data') from error
    if not math.isfinite(base) or not math.isfinite(ratio) or base <= 0 or ratio <= 0:
        raise ValueError('weapon has no enhancement capacity')
    policy = weapon_enhancement_policy.current().parameters[param]
    limits = weapon_enhancement_policy.limits(attributes,param)
    capacity = limits.capacity
    count = weapon.get('buildup_count', 0)
    values = weapon.get('buildup_values', [0] * 10)
    pools = weapon.setdefault('buildup_pools', {})
    key = str(param)
    current = limits.pool(pools[key],values[param]if 'buildup_values'in weapon else None) if key in pools else round(capacity * values[param] / 1000)
    if count >= MAX_COUNT or current >= capacity:
        raise ValueError('weapon enhancement limit reached')
    fail, success, great = ticket_odds(ticket, current, capacity, quantity)
    tier = 2 if great == 100 else 1 if success == 100 else None
    if tier is None:
        roll = random.random() * 100
        tier = 2 if roll < great else 1 if roll < great + success else 0
    if capacity<=0:raise ValueError('weapon has no enhancement capacity')
    # 2026-11-19 merge: the reload stat is RELOAD seconds (10 - base/100),
    # not the panel divided by the gain divisor. Machine-calibrated rate 600
    # gives limit = max_rise(1.4, 600) * 100 = 900 per-mille per great roll,
    # matching the wiki trajectory 860 -> 868 -> 876 -> 884 -> 888 over four
    # great successes (capacity 2800; RELOAD floor 1.12s caps at 888).
    limit = limits.increment
    # 2026-11-21: integer point-gradient draw (user design). Each tier picks
    # a whole panel-point count uniformly from [round(low*N), round(high*N)]
    # where N = limit points, so the rendered result always equals the drawn
    # number: a great success on an 820 weapon draws 10/11/12 and the panel
    # shows exactly +10/+11/+12 - no fractional rounding artifacts. The
    # minimum fail draw stays >= 1 point (pool still advances, matching the
    # wiki "displayed +0 but still increasing" note).
    points = limit // 100
    low, high = TIER_GAIN_FRACTIONS[tier]
    lo = max(int(low * points + 0.5), 1)
    hi = max(int(high * points + 0.5), lo)
    increment = min(random.randint(lo, hi) * 100, capacity - current)
    pools[key] = current + increment
    values[param] = pools[key] * 1000 // capacity
    weapon['buildup_values'] = values
    weapon['buildup_count'] = count + 1
    kind=next(row[-1] for row in probability_rows() if row[0]==ticket)
    counter={'FORCE_SUCCESS':'ticket_success','FORCE_GREATEST':'ticket_greatest'}.get(kind)
    if counter:
        used=weapon.get(counter,0)
        if type(used)is not int or not 0<=used<255:raise ValueError('invalid forced ticket counter')
        weapon[counter]=used+1
    return tier, count + 1, values[param]


def ticket_stack_id(item):
    item = enhancement_tickets.stored_ticket(item)
    return 0x5000000000000000 + item // 100000 - 800


def inventory_updates(ticket, balance):
    uid = ticket_stack_id(ticket)
    ids = (uid, uid | MAIN_ITEM_UID_MASK)
    if balance == 0:
        return [(0x8CB2, struct.pack('<Q', entry)) for entry in ids]
    return [(0xD563, struct.pack('<QH', entry, balance)) for entry in ids]


def reply(store, op, request, account, pilot_id, definition_for_item):
    if op == 0x8DEB:
        # AE3EF0 allocates 14 bytes including opcode; body is <QI>, not20B.
        result, uniqid, item = -1, 0, 0
        if len(request) == 12:
            uniqid, item = struct.unpack('<QI', request)
            try:
                store.reset_weapon_enhancement(account, pilot_id, uniqid, item)
                result = 0
            except (ValueError, OSError, sqlite3.Error):
                pass
        return [(0x00F0, struct.pack('<iQI', result, uniqid, item))]
    opcode = RESULT_OPS[op]
    if len(request) != REQUEST.size:
        return [(opcode, struct.pack('<iI', -1, 0) if op == 0xF7BD else
                 struct.pack('<i', -1) + bytes(32))]
    uniqid, item, ticket, count, param = REQUEST.unpack(request)
    ticket = enhancement_tickets.stored_ticket(ticket)
    result, tier, used, value = -1, 0, 0, 0
    updates = []
    try:
        enhancement_tickets.validate_quantity(ticket, count)
        if not account or not pilot_id or ticket not in WEAPON_TICKETS or param not in PARAMETERS:
            raise ValueError('invalid weapon enhancement request')
        if op == 0x5FAB:
            definition = definition_for_item(item)
            if definition is None or definition.get('item_id') != item:
                raise ValueError('unknown weapon definition')
            attrs = definition['attributes']
            policy=weapon_enhancement_policy.current().parameters[param]
            if policy.actions and definition.get('action') not in policy.actions:
                raise ValueError('unsupported enhancement action')
            (tier, used, value), balance = store.reinforce_weapon(
                account, pilot_id, uniqid, item, ticket, count,
                lambda weapon: enhance(weapon, attrs, param, ticket=ticket, quantity=count))
            updates = inventory_updates(ticket, balance)
        else:
            used, value = store.weapon_enhancement(account, pilot_id, uniqid, item, ticket, param,
                                                   check_stock=op == 0xF7BD, quantity=count)
        result = 0
    except (ValueError, OSError, sqlite3.Error):
        pass
    if op == 0xF7BD:
        return [(opcode, struct.pack('<iI', result, 0))]
    body = struct.pack('<i', result) + request + struct.pack('<IHHI', tier, used, value, 0)
    return [(opcode, body), *updates]
