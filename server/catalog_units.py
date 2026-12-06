"""Database projections using local msma aliases, distinct from model/wiki IDs.

800000 + source_row_id is this server's explicit alias namespace. Original
movement curves and weapon associations are not inferred from model IDs.
"""
from collections import Counter
import json
import secrets
import math
import re
import runtime_data
import return_performance
from weapon_eligibility import granted_weapons, is_gold_only

ALIAS_BASE = 800000
PLACEHOLDER_ITEM_BASE = 10000000


# Stable saved keys from the retired loadout overlay. Each range binds source
# rows to the old per-unit slot numbering, without supplying equipment data.
_LEGACY_WEAPON_KEYS = {
    (unit, source): f'catalog:{unit}:{first_index + source - first}'
    for unit, first, last, first_index in (
        (800610, 2173, 2189, 0),
        (800610, 2193, 2200, 17),
        (800645, 2718, 2737, 0),
        (800940, 7694, 7715, 0),
    )
    for source in range(first, last + 1)
}


def load_profiles(db):
    if not db.execute("SELECT 1 FROM sqlite_master WHERE name='source_row'").fetchone():
        return {}  # Older/minimal catalogs have no unit performance payloads.
    result = {}
    ambiguous = set()
    roles = {'强袭': 'ASSAULT_A', '重击': 'ASSAULT_B', '支援': 'SUPPORT',
             '狙击': 'SNIPE', '炮击': 'CANNON'}
    for source, name, model, cost, role, payload in db.execute('''
            SELECT u.source_row_id,r.name_cn,r.model_id,r.cost,u.role,s.payload
            FROM roster_name r JOIN reference_unit u ON u.display_name=r.name_cn
            JOIN source_row s ON s.id=u.source_row_id'''):
        if model in (101010101, 121011101):
            continue  # Existing explicit GM/Zaku aliases remain stable.
        if type(model) is not int or model <= 0 or role not in roles:
            continue
        stats = json.loads(payload)
        p = dict(name=name, model_id=model, cost=cost, role=roles[role],
                 hp=stats.get('装甲'), speed=stats.get('最高速度'),
                 capacity=stats.get('推进器容量'), cooling=stats.get('推进器冷却力'),
                 payload=stats.get('机载量'), time=stats.get('TIME'),
                 return_performance=stats.get('紧急返回性能'), faction=stats.get('势力'))
        if any(type(p[k]) is not int or not 0 < p[k] <= 65535
               for k in ('cost', 'hp', 'speed', 'capacity', 'cooling', 'payload', 'time')):
            continue  # Missing data is not replaced with another unit's stats.
        if not name or any(c in name for c in ',\r\n\0') or type(source) is not int or source <= 0:
            continue
        ident = ALIAS_BASE + source
        if ident in ambiguous:
            continue
        if ident in result and result[ident] != p:
            del result[ident]
            ambiguous.add(ident)
            continue  # Do not overwrite a conflicting model mapping.
        result[ident] = p
    return result


def weapon_resource_rows(db, ident, wiki_page):
    """Resolve a reviewed Wiki page against the unit's source equipment rows."""
    names = {name for name, in db.execute('''
        SELECT display_name FROM reference_equipment WHERE unit_row_id=? AND kind='weapon'
    ''', (ident - ALIAS_BASE,))}
    for row in db.execute('''
        SELECT wiki_row,weapon_name,model_key,model_path,hangar_icon,attributes_json
        FROM weapon_resource WHERE wiki_page=? ORDER BY wiki_row
    ''', (wiki_page,)):
        if row[1] not in names:
            raise ValueError(f'catalog unit {ident} has no equipment association for {wiki_page} row {row[0]}')
        yield row


def equipment_rows(db):
    if not db.execute("SELECT 1 FROM sqlite_master WHERE name='source_row'").fetchone():
        return []
    return db.execute('''
        SELECT e.source_row_id,e.unit_row_id,e.display_name,s.payload
        FROM reference_equipment e LEFT JOIN source_row s ON s.id=e.source_row_id
        WHERE e.kind='weapon' ORDER BY e.source_row_id
    ''').fetchall()


def deployable_resources(db):
    appearances = runtime_data.deployable_appearances()
    if not appearances:
        return {}
    placeholders = ','.join('?' for _ in appearances)
    rows = db.execute(f"""
        SELECT e.source_row_id, w.client_id, w.attributes_json
        FROM reference_equipment e JOIN weapon_resource w
          ON w.wiki_page = '高达OL' || e.unit_name AND w.weapon_name = e.display_name
        WHERE e.kind = 'weapon' AND w.client_id IN ({placeholders})
        GROUP BY e.source_row_id, w.client_id, w.attributes_json
    """, tuple(f'{resource:010d}' for resource in appearances))
    resources = {}
    ambiguous = set()
    for source, resource, attributes in rows:
        if source in resources:
            ambiguous.add(source)
        resources[source] = (int(resource), json.loads(attributes))
    return {source: entry for source, entry in resources.items() if source not in ambiguous}


def weapon_icon_resources(db):
    """Use the catalog's existing exact owner/name association, not ID prefixes."""
    matches = {}
    for source, path in db.execute('''
        SELECT e.source_row_id,w.hangar_icon FROM reference_equipment e
        JOIN weapon_resource w ON w.wiki_page='高达OL'||e.unit_name
            AND w.weapon_name=e.display_name
        WHERE e.kind='weapon' AND w.hangar_icon IS NOT NULL'''):
        matches.setdefault(source,set()).add(path)
    result = {}
    for source, paths in matches.items():
        if len(paths)!=1:
            raise ValueError(f'ambiguous catalog weapon icon for source {source}')
        path = next(iter(paths))
        match = re.fullmatch(r'interface/icon/item/s/s([0-9]{8})\.dds',path,re.ASCII)
        # Device ten-digit icons use the existing bullet/item alias path, not
        # the ordinary WEAPON eight-digit formatter.
        if match:
            result[source] = int(match[1])
    return result


def weapon_runtime_attributes(db):
    """Read approved behavior contracts through the existing exact association.

    Source rows still own the historical panel projection. These independent
    JSON objects are server configuration, not another copy of the panel.
    """
    fields=('combat','projectile','projectile_fallback_key','charge','support_profile','behavior_family')
    result={}
    for source,raw in db.execute("""SELECT e.source_row_id,w.attributes_json
            FROM reference_equipment e JOIN weapon_resource w
            ON w.wiki_page='高达OL'||e.unit_name AND w.weapon_name=e.display_name
            WHERE e.kind='weapon'"""):
        attrs=json.loads(raw)
        own={field:attrs[field]for field in fields if field in attrs}
        if source in result and result[source]!=own:raise ValueError('ambiguous catalog behavior configuration')
        result[source]=own
    return result


def add_unadapted_weapons(rows, profiles, source_aliases, pod_resources, icon_resources=None, runtime_attributes=None):
    """Project every associated source weapon without inventing combat behavior."""
    sources = {ident - ALIAS_BASE: ident for ident in profiles if ident > ALIAS_BASE}
    sources.update(source_aliases)
    adapted = {ident: Counter(w['name'] for w in profile.get('weapons', ()))
               for ident, profile in profiles.items()}
    for source_id, owner, name, payload in rows:
        ident = sources.get(owner)
        if ident is None:
            continue
        if adapted[ident][name]:
            adapted[ident][name] -= 1
            continue
        attributes = json.loads(payload) if payload else {}
        attributes.update((runtime_attributes or {}).get(source_id,{}))
        weapons = profiles[ident].setdefault('weapons', [])
        resource, supplemental = pod_resources.get(source_id, (None, {}))
        appearance = runtime_data.deployable_appearances()[resource] if resource is not None else None
        is_radar = appearance is not None and appearance.category == 'RADAR'
        for field in ('弹数', '回复力', '运行时间', '效果范围'):
            if attributes.get(field) in (None, '') and field in supplemental:
                attributes[field] = supplemental[field]
        weapon = placeholder_weapon(
            item_id=PLACEHOLDER_ITEM_BASE + source_id, msma_id=ident,
            catalog_key=f'catalog-source:{source_id}', db_index=len(weapons), name=name,
            attributes=attributes,
            repair_pod_model=None if is_radar else resource,
        )
        if is_radar and weapon['category'] == 'RADAR':
            weapon.update(radar_model=resource, resource=appearance.held,
                          no_model=False, action='DEPLOY_ARMS', motion_class='SETUP')
        elif source_id in (icon_resources or {}):
            weapon['resource'] = icon_resources[source_id]
        if alias := _LEGACY_WEAPON_KEYS.get((ident, source_id)):
            weapon['legacy_catalog_key'] = alias
        weapons.append(weapon)


def panel_attributes(attributes):
    """Keep supported source numbers without guessing ranges, formulas or NULLs."""
    result = dict(attributes)
    diagnostics = {}
    integer_fields = {'重量', '威力', '回复力', '集弹性能', '锁定', '倒地值',
                      '运行时间', '效果时间', '装填性能', '耐久值'}
    for field in integer_fields | {'射程距离', '效果范围', '连射速度'}:
        if field not in attributes:
            continue
        raw = attributes[field]
        text = str(raw).strip()
        valid = type(raw) in (int, float) or (isinstance(raw, str) and
                    re.fullmatch(r'[0-9]+(?:\.[0-9]+)?', text, re.ASCII))
        number = float(raw) if valid else float('nan')
        if (not math.isfinite(number) or not 0 <= number <= 2147483647 or
                (field in integer_fields and not number.is_integer())):
            result.pop(field, None)
            if raw not in (None, ''):
                diagnostics[field] = raw
        else:
            result[field] = int(number) if number.is_integer() else number
    if '弹数' in attributes:
        ammo = str(attributes['弹数']).split('/')
        if len(ammo) == 2 and all(re.fullmatch(r'[0-9]+', v, re.ASCII)
                and int(v) <= 2147483647 for v in ammo):
            result['弹数'] = '/'.join(str(int(v)) for v in ammo)
        else:
            result.pop('弹数', None)
            if attributes['弹数'] not in (None, ''):
                diagnostics['弹数'] = attributes['弹数']
    return result, diagnostics


def placeholder_weapon(*, attributes, repair_pod_model=None, **identity):
    """A native-compatible inventory entry with no projectile or combat action."""
    panel = []
    for field in ('重量', '弹数', '回复力', '威力', '射程距离', '效果范围', '运行时间', '耐久值', '装填性能'):
        value = str(attributes.get(field, ''))
        if value and len(value) <= 20 and all(c in '0123456789./-%' for c in value):
            panel.append(f'{field} {value}')
    description = identity['name']
    if panel:
        description += '｜' + '｜'.join(panel)
    category = 'MACHINEGUN'
    name = identity['name']
    if repair_pod_model is not None or name.startswith(('修理舱', '修理仓')):
        category = 'REPAIR'
    elif '雷达舱' in name:
        category = 'RADAR'
    elif name.startswith('设置式对空炮'):
        category = 'AAG_POD'
    normalized, diagnostics = panel_attributes(attributes)
    normalized.setdefault('重量', 0)
    model_columns = runtime_data.current_visual_configuration().model_columns(
        identity['msma_id'], identity['item_id'])
    mount = model_columns.get(11)
    # Rendering follows the same runtime fields used by the CSV generator.
    # Missing mount data cannot be inferred from the inventory icon resource.
    weapon = dict(identity, resource=0, no_model=mount in (None, 0), model_mount=mount,
                model_resources={col:value for col,value in model_columns.items() if col in (2,3,4)},
                description=description,
                kind='CATALOG', category=category, action='GUN_SINGLE',
                attributes=normalized, attribute_diagnostics=diagnostics)
    mode = attributes.get('射击模式')
    if mode in ('自动','全自动','自动轮射'):
        weapon['action'] = 'GUN_RAPID'
    elif mode not in (None,'','单发'):
        diagnostics['射击模式'] = mode
    if '连射速度' in normalized:
        # Same verified display inversion used by the adapted trainer machinegun.
        delay = round(2.0 - normalized['连射速度'] * 19 / 15000, 4)
        if delay > 0:
            weapon['rapid_delay_seconds'] = delay
        else:
            diagnostics['连射速度'] = attributes['连射速度']
    if category == 'REPAIR':
        weapon['weapon_set_category'] = 'REPAIRPOD'
    if repair_pod_model is not None:
        weapon['repair_pod_model'] = repair_pod_model
    return weapon


def grant_record(weapon):
    return dict(item_id=weapon['item_id'], db_index=weapon['db_index'], unlock_source='grant')


def default_loadout(ident, profile, grade):
    definitions = granted_weapons(ident, profile, grade)[:30]
    slots = [0, 0, 0]
    for weapon in definitions:
        slot = weapon.get('default_slot')
        if slot is not None:
            if not 0 <= slot < len(slots) or slots[slot]:
                raise ValueError(f'invalid default loadout slot for catalog unit {ident}')
            slots[slot] = weapon['item_id']
    managed = any(w.get('inventory_policy_managed') for w in definitions)
    if managed and not any(slots):
        raise ValueError(f'configured unit {ident} lacks eligible default weapons')
    if definitions and not any(slots) and not managed:
        slots[0] = definitions[0]['item_id']
    weapons = [grant_record(weapon) for weapon in definitions if weapon['item_id'] in slots]
    return (weapons, slots) if any(slots) else None


def owned_unit(ident, profile, *, grade='silver'):
    if grade not in ('silver', 'gold'):
        raise ValueError('invalid blueprint grade')
    loadout = default_loadout(ident, profile, grade)
    if loadout is None:
        raise ValueError(f'catalog unit {ident} has no default loadout')
    weapons, slots = loadout
    unit = dict(uniqid=secrets.randbits(62)+1, msma_id=ident, nickname=profile['name'],
                cost=profile['cost'], energy=100,
                blueprint_grade=grade, deckslots=[255, 255], shield=profile.get('shield', 0),
                equipped_weapons=slots, weapons=weapons, catalog_loadout_revision=2)
    if 'hp' in profile:
        unit['hp'] = profile['hp']
    return unit


def native_affiliation(profile):
    # Native CSV90 -> definition+84. Preview camera selection at 7286CA
    # compares it with the pilot's faction before choosing the hangar frame.
    values = {'联邦': 0, '秩序': 0, '吉翁': 1, '抵抗': 1}
    faction = profile.get('faction')
    if faction not in values:
        raise ValueError(f'unsupported or missing unit affiliation: {faction!r}')
    return values[faction]


def settings_rows(template, profiles, equipment_unit_ids):
    for ident, p in profiles.items():
        row = list(template)
        row[0], row[1], row[5], row[6] = ident, p['model_id'], p['name'], p['name']
        row[87] = p['name']
        row[7] = p['role']
        row[90] = native_affiliation(p)
        row[38] = ident if ident in equipment_unit_ids and p.get('weapons') else 0
        shield=runtime_data.current_visual_configuration().shield(ident)
        row[44], row[52] = shield['shield_item_id'] if shield else 0, p['payload']
        for c in (56, 58, 60, 62, 64, 67, 69, 71, 73, 79):
            row[c] = row[c].replace('GM_REF_', f'CAT_{ident}_').replace('GM_EXP_', f'CAT_{ident}_')
        yield row


def detail_rows(template, profiles):
    for ident, p in profiles.items():
        values = {'RESPAWN_TIME': [p['time']]*11,
                  'WARP_TIME': [return_performance.timing(p.get('return_performance')).seconds],
                  'COST': [p['cost']], 'MAX_HP': [p['hp']],
                  'MOVE': [p['speed']*1680/2000], 'BOOST_GAUGEMAX': [p['capacity']],
                  'BOOST_GAUGEHEAL': [p['cooling']]}
        # Remaining curves retain the explicitly experimental motion baseline.
        for kind, *baseline in template:
            yield (kind, f'CAT_{ident}_{kind}', *values.get(kind, baseline))
