"""SQLite player hangar for the catalog-backed local server."""
from contextlib import closing, contextmanager
import json
import os
from pathlib import Path
import sqlite3
import struct
import tempfile

from hangar import HangarStore, MSSET_MAX_COUNT, decode_equipset, decode_msset, encode_equipset
from catalog_units import ALIAS_BASE, is_gold_only
from development_store import DevelopmentStore, migrate as migrate_development
from weapon_buildup import TICKET_DEFINITIONS, WEAPON_TICKETS, ticket_stack_id
import enhancement_tickets

APPLICATION_ID = 0x474D504C
SCHEMA = """
CREATE TABLE IF NOT EXISTS account (
    id INTEGER PRIMARY KEY, login TEXT NOT NULL UNIQUE
);
CREATE TABLE IF NOT EXISTS pilot (
    id INTEGER PRIMARY KEY, account_id INTEGER NOT NULL REFERENCES account(id),
    client_pilot_id INTEGER NOT NULL, UNIQUE(account_id, client_pilot_id)
);
CREATE TABLE IF NOT EXISTS owned_unit (
    id INTEGER PRIMARY KEY, pilot_id INTEGER NOT NULL REFERENCES pilot(id),
    uniqid TEXT NOT NULL, msma_id INTEGER NOT NULL, blueprint_grade TEXT,
    position INTEGER NOT NULL, payload TEXT NOT NULL, UNIQUE(pilot_id, uniqid)
);
CREATE TABLE IF NOT EXISTS unit_weapon_unlock (
    unit_id INTEGER NOT NULL REFERENCES owned_unit(id) ON DELETE CASCADE,
    weapon_key TEXT NOT NULL, position INTEGER NOT NULL,
    source TEXT NOT NULL CHECK(source IN ('starter','grant','legacy_unknown')),
    unlocked_at TEXT, payload TEXT NOT NULL, PRIMARY KEY(unit_id, weapon_key)
);
CREATE TABLE IF NOT EXISTS unit_loadout_slot (
    unit_id INTEGER NOT NULL REFERENCES owned_unit(id) ON DELETE CASCADE,
    slot INTEGER NOT NULL CHECK(slot BETWEEN 0 AND 2), weapon_key TEXT,
    PRIMARY KEY(unit_id, slot),
    FOREIGN KEY(unit_id, weapon_key) REFERENCES unit_weapon_unlock(unit_id, weapon_key)
);
CREATE TABLE IF NOT EXISTS equip_preset (
    unit_id INTEGER NOT NULL REFERENCES owned_unit(id) ON DELETE CASCADE,
    slot INTEGER NOT NULL, payload TEXT NOT NULL, PRIMARY KEY(unit_id, slot)
);
CREATE TABLE IF NOT EXISTS equip_preset_slot (
    unit_id INTEGER NOT NULL, preset_slot INTEGER NOT NULL,
    weapon_slot INTEGER NOT NULL CHECK(weapon_slot BETWEEN 0 AND 2),
    weapon_key TEXT,
    PRIMARY KEY(unit_id, preset_slot, weapon_slot),
    FOREIGN KEY(unit_id, preset_slot) REFERENCES equip_preset(unit_id, slot) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS deck (
    pilot_id INTEGER NOT NULL REFERENCES pilot(id), preset_index INTEGER NOT NULL,
    payload TEXT NOT NULL, PRIMARY KEY(pilot_id, preset_index)
);
CREATE TABLE IF NOT EXISTS legacy_weapon_review (
    pilot_id INTEGER NOT NULL REFERENCES pilot(id),
    uniqid TEXT NOT NULL, item_id INTEGER NOT NULL,
    payload TEXT NOT NULL, PRIMARY KEY(pilot_id, uniqid, item_id)
);
"""


TICKET_SCHEMA = """
CREATE TABLE IF NOT EXISTS weapon_ticket (
    pilot_id INTEGER NOT NULL REFERENCES pilot(id) ON DELETE CASCADE,
    item_id INTEGER NOT NULL,
    quantity INTEGER NOT NULL CHECK(quantity BETWEEN 0 AND 999),
    PRIMARY KEY(pilot_id, item_id)
)
"""


BUILDUP_SCHEMA = """
CREATE TABLE IF NOT EXISTS unit_buildup (
    pilot_id INTEGER NOT NULL REFERENCES pilot(id) ON DELETE CASCADE,
    uniqid TEXT NOT NULL,
    pidx INTEGER NOT NULL CHECK(pidx BETWEEN 0 AND 5),
    count INTEGER NOT NULL DEFAULT 0,
    gained INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY(pilot_id, uniqid, pidx)
)
"""


def dump(value):
    return json.dumps(value, ensure_ascii=False, separators=(',', ':'))


class SQLiteHangarStore(DevelopmentStore, HangarStore):
    """A single service writer, with transactional persistence per pilot."""

    def __init__(self, path, definitions, msma_id):
        super().__init__(path)
        # Legacy callers may pass the old model tuple. Its first identity
        # scopes the weapon catalog only; it is not a hangar model whitelist.
        self.msma_id = msma_id[0] if isinstance(msma_id, (tuple, list)) else msma_id
        identity = APPLICATION_ID + (msma_id is None)
        self.weapon_owners = {w['item_id']: w.get('msma_id', self.msma_id) for w in definitions}
        self.items = {w['item_id']: (w.get('catalog_key', w['name']), w.get('db_index', index), is_gold_only(w))
                      for index, w in enumerate(definitions)}
        self.keys = {entry[0]: item for item, entry in self.items.items()}
        if len(self.keys) != len(definitions):
            raise ValueError('duplicate player catalog weapon key')
        self.legacy_keys = {}
        for weapon in definitions:
            if alias := weapon.get('legacy_catalog_key'):
                item = weapon['item_id']
                if self.keys.setdefault(alias, item) != item:
                    raise ValueError('conflicting legacy catalog weapon key')
                self.legacy_keys[item] = alias
        self.path.parent.mkdir(parents=True, exist_ok=True)
        new = not self.path.exists()
        with self.connection() as db:
            if new:
                db.executescript(SCHEMA)
                db.execute(f'PRAGMA application_id={identity}')
            db.execute('BEGIN IMMEDIATE')
            version = db.execute('PRAGMA user_version').fetchone()[0]
            if db.execute('PRAGMA application_id').fetchone()[0] != identity or version not in (0, 1, 2, 3, 4):
                raise ValueError('unsupported player database')
            if version == 0 and not new:
                raise ValueError('unsupported player database')
            if version < 2:
                db.execute(TICKET_SCHEMA)
                db.execute('PRAGMA user_version=2')
            if version < 3:
                migrate_development(db)
            if version < 4:
                db.execute(BUILDUP_SCHEMA)
                db.execute('PRAGMA user_version=4')

    @contextmanager
    def connection(self):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute('PRAGMA foreign_keys=ON')
            yield db

    @staticmethod
    def pilot_key(db, account, pilot_id, create=False):
        if create:
            db.execute('INSERT OR IGNORE INTO account(login) VALUES (?)', (str(account),))
            db.execute('INSERT OR IGNORE INTO pilot(account_id,client_pilot_id) '
                       'SELECT id,? FROM account WHERE login=?', (int(pilot_id), str(account)))
        row = db.execute('SELECT p.id FROM pilot p JOIN account a ON a.id=p.account_id '
                         'WHERE a.login=? AND p.client_pilot_id=?', (str(account), int(pilot_id))).fetchone()
        return row[0] if row else None

    def grant_weapon_ticket(self, account, pilot_id, item, quantity):
        if item not in TICKET_DEFINITIONS or not 1 <= quantity <= 999:
            raise ValueError('unknown weapon ticket or invalid quantity')
        with self.lock, self.connection() as db:
            db.execute('BEGIN IMMEDIATE')
            pid = self.pilot_key(db, account, pilot_id)
            if pid is None:
                raise ValueError('pilot does not exist in player database')
            available = self._ticket_quantity(db, pid, item) + quantity
            if available > 999:
                raise ValueError('weapon ticket stack limit exceeded')
            db.execute('INSERT INTO weapon_ticket VALUES (?,?,?) '
                       'ON CONFLICT(pilot_id,item_id) DO UPDATE SET quantity=excluded.quantity',
                       (pid, item, available))
            return available

    def weapon_tickets(self, account, pilot_id):
        with self.connection() as db:
            pid = self.pilot_key(db, account, pilot_id)
            return [(ticket_stack_id(item), item, quantity)
                    for item, quantity in db.execute(
                        'SELECT item_id,quantity FROM weapon_ticket WHERE pilot_id=? AND quantity>0 '
                        'ORDER BY item_id', (pid,)) if item in TICKET_DEFINITIONS]

    def spend_weapon_ticket(self, account, pilot_id, item, quantity):
        """Consume `quantity` stacked tickets in one transaction (2026-11-25,
        msma_buildup). Raises ValueError when the pilot or the stack is short."""
        with self.lock, self.connection() as db:
            db.execute('BEGIN IMMEDIATE')
            pid = self.pilot_key(db, account, pilot_id)
            if pid is None:
                raise ValueError('pilot does not exist in player database')
            available = self._ticket_quantity(db, pid, item)
            if available < quantity:
                raise ValueError('insufficient weapon tickets')
            db.execute('UPDATE weapon_ticket SET quantity=? WHERE pilot_id=? AND item_id=?',
                       (available - quantity, pid, item))
            return available - quantity

    def msma_buildup_state(self, account, pilot_id, uniqid):
        """机体强化状态 {pidx: (count, gained)}（2026-12-01 装甲落地，无行=未强化）。"""
        with self.connection() as db:
            pid = self.pilot_key(db, account, pilot_id)
            if pid is None:
                return {}
            return {pidx: (count, gained) for pidx, count, gained in db.execute(
                'SELECT pidx,count,gained FROM unit_buildup WHERE pilot_id=? AND uniqid=?',
                (pid, str(uniqid)))}

    def save_msma_buildup(self, account, pilot_id, uniqid, pidx, count, gained):
        with self.lock, self.connection() as db:
            db.execute('BEGIN IMMEDIATE')
            pid = self.pilot_key(db, account, pilot_id)
            if pid is None:
                raise ValueError('pilot does not exist in player database')
            db.execute('INSERT INTO unit_buildup VALUES (?,?,?,?,?) '
                       'ON CONFLICT(pilot_id,uniqid,pidx) '
                       'DO UPDATE SET count=excluded.count, gained=excluded.gained',
                       (pid, str(uniqid), int(pidx), int(count), int(gained)))

    def clear_msma_buildup(self, account, pilot_id, uniqid):
        """机体强化重置：清零该机全部 pidx 状态（退款另计，见交接文档）。"""
        with self.lock, self.connection() as db:
            db.execute('BEGIN IMMEDIATE')
            pid = self.pilot_key(db, account, pilot_id)
            if pid is not None:
                db.execute('DELETE FROM unit_buildup WHERE pilot_id=? AND uniqid=?',
                           (pid, str(uniqid)))

    @staticmethod
    def _ticket_quantity(db, pid, item):
        row = db.execute('SELECT quantity FROM weapon_ticket WHERE pilot_id=? AND item_id=?',
                         (pid, item)).fetchone()
        return row[0] if row else 0

    def _owned_weapon(self, db, pid, uniqid, item):
        key = self.weapon_key(item)
        row = db.execute(
            'SELECT u.id,w.weapon_key,w.payload FROM owned_unit u JOIN unit_weapon_unlock w ON w.unit_id=u.id '
            'WHERE u.pilot_id=? AND u.uniqid=? AND w.weapon_key IN (?,?) '
            'ORDER BY w.weapon_key=? DESC', (pid, str(uniqid), key, self.legacy_keys.get(item), key)).fetchone()
        if row is None:
            raise ValueError('weapon is not owned by selected pilot')
        return row[0], row[1], json.loads(row[2])

    def weapon_enhancement(self, account, pilot_id, uniqid, item, ticket, param, *, check_stock, quantity=1):
        ticket = enhancement_tickets.stored_ticket(ticket)
        enhancement_tickets.validate_quantity(ticket, quantity)
        if ticket not in WEAPON_TICKETS:
            raise ValueError('unknown enhancement ticket')
        with self.connection() as db:
            pid = self.pilot_key(db, account, pilot_id)
            _, _, weapon = self._owned_weapon(db, pid, uniqid, item)
            if check_stock and self._ticket_quantity(db, pid, ticket) < quantity:
                raise ValueError('insufficient weapon tickets')
            return weapon.get('buildup_count', 0), weapon.get('buildup_values', [0] * 10)[param]

    def reinforce_weapon(self, account, pilot_id, uniqid, item, ticket, quantity, enhance):
        ticket = enhancement_tickets.stored_ticket(ticket)
        enhancement_tickets.validate_quantity(ticket, quantity)
        if ticket not in WEAPON_TICKETS:
            raise ValueError('invalid weapon ticket use')
        with self.lock, self.connection() as db:
            db.execute('BEGIN IMMEDIATE')
            pid = self.pilot_key(db, account, pilot_id)
            uid, key, weapon = self._owned_weapon(db, pid, uniqid, item)
            updated = db.execute('UPDATE weapon_ticket SET quantity=quantity-? '
                                 'WHERE pilot_id=? AND item_id=? AND quantity>=?',
                                 (quantity, pid, ticket, quantity))
            if updated.rowcount != 1:
                raise ValueError('insufficient weapon tickets')
            result = enhance(weapon)
            db.execute('UPDATE unit_weapon_unlock SET payload=? WHERE unit_id=? AND weapon_key=?',
                       (dump(weapon), uid, key))
            return result, self._ticket_quantity(db, pid, ticket)

    def reset_weapon_enhancement(self, account, pilot_id, uniqid, item):
        """Free reset of one owned weapon; serialize with reinforcement writes."""
        if not account or not pilot_id or not uniqid or not item:
            raise ValueError('invalid weapon reset identity')
        with self.lock, self.connection() as db:
            db.execute('BEGIN IMMEDIATE')
            pid = self.pilot_key(db, account, pilot_id)
            uid, key, weapon = self._owned_weapon(db, pid, uniqid, item)
            weapon['buildup_count'] = 0
            weapon['buildup_values'] = [0] * 10
            weapon.pop('buildup_pools', None)
            weapon['ticket_success'] = weapon['ticket_greatest'] = 0
            db.execute('UPDATE unit_weapon_unlock SET payload=? WHERE unit_id=? AND weapon_key=?',
                       (dump(weapon), uid, key))

    def weapon_key(self, item):
        if self.msma_id is None:
            return f'wire:{item}'
        if item not in self.items:
            raise ValueError('unknown catalog weapon')
        return self.items[item][0]

    def item_for_key(self, key):
        if self.msma_id is None:
            return int(key.removeprefix('wire:'))
        if key not in self.keys:
            raise ValueError(f'player weapon is missing from the active catalog: {key}')
        return self.keys[key]

    def units(self, account, pilot_id):
        with self.lock, self.connection() as db:
            pid = self.pilot_key(db, account, pilot_id)
            result = []
            for uid, uniqid, msma_id, grade, payload in db.execute(
                    'SELECT id,uniqid,msma_id,blueprint_grade,payload FROM owned_unit '
                    'WHERE pilot_id=? ORDER BY position', (pid,)):
                unit = dict(json.loads(payload), uniqid=int(uniqid), msma_id=msma_id)
                if grade is not None:
                    unit['blueprint_grade'] = grade
                unit['weapons'] = []
                for key, source, timestamp, data in db.execute(
                        'SELECT weapon_key,source,unlocked_at,payload FROM unit_weapon_unlock '
                        'WHERE unit_id=? ORDER BY position', (uid,)):
                    item = self.item_for_key(key)
                    weapon = dict(json.loads(data), item_id=item, unlock_source=source)
                    if self.msma_id is not None:
                        weapon['db_index'] = self.items[item][1]
                    if timestamp is not None:
                        weapon['unlocked_at'] = timestamp
                    unit['weapons'].append(weapon)
                unit['equipped_weapons'] = [self.item_for_key(key) if key else 0 for key, in db.execute(
                    'SELECT weapon_key FROM unit_loadout_slot WHERE unit_id=? ORDER BY slot', (uid,))]
                presets = []
                for slot, data in db.execute(
                        'SELECT slot,payload FROM equip_preset WHERE unit_id=? ORDER BY slot', (uid,)):
                    blob = bytearray(encode_equipset(json.loads(data)))
                    weapons = [self.item_for_key(key) if key else 0 for key, in db.execute(
                        'SELECT weapon_key FROM equip_preset_slot WHERE unit_id=? AND preset_slot=? '
                        'ORDER BY weapon_slot', (uid, slot))]
                    struct.pack_into('<3I', blob, 0x0A, *weapons)
                    presets.append(decode_equipset(bytes(blob)))
                if presets:
                    unit['equipsets'] = presets
                result.append(unit)
            return result

    def catalog_unit_ids(self, account):
        """All pilots of the authenticated account need tables before selection."""
        with self.connection() as db:
            return {row[0] for row in db.execute(
                'SELECT DISTINCT u.msma_id FROM owned_unit u JOIN pilot p ON p.id=u.pilot_id '
                'JOIN account a ON a.id=p.account_id WHERE a.login=?', (str(account),))}

    def replace_units(self, account, pilot_id, units):
        self._replace_units(account, pilot_id, units)

    def _replace_units(self, account, pilot_id, units, *, legacy_import=False):
        self._validate_catalog_units(units)
        with self.lock, self.connection() as db:
            db.execute('BEGIN IMMEDIATE')
            pid = self.pilot_key(db, account, pilot_id, create=True)
            if self.msma_id is not None and not legacy_import:
                existing = set(db.execute('SELECT uniqid,msma_id FROM owned_unit WHERE pilot_id=?', (pid,)))
                for unit in units:
                    ident = unit['msma_id']
                    if (ident > ALIAS_BASE and (str(unit['uniqid']), ident) not in existing
                            and not any(unit['equipped_weapons'])):
                        raise ValueError(f'new catalog unit {ident} needs an equipped default loadout')
            db.execute('DELETE FROM owned_unit WHERE pilot_id=?', (pid,))
            for index, unit in enumerate(units):
                self._insert_unit(db, pid, index, unit)

    def _validate_catalog_units(self, units):
        self.validate_units(units)
        for unit in units:
            if self.msma_id is None:
                continue
            for weapon in unit.get('weapons', []):
                item = self.items.get(weapon['item_id'])
                if unit['msma_id'] != self.weapon_owners.get(weapon['item_id']) or item is None or (item[2] and unit.get('blueprint_grade') != 'gold'):
                    raise ValueError('weapon is ineligible for this unit or blueprint grade')

    def _insert_unit(self, db, pid, index, unit):
        payload = {k: v for k, v in unit.items() if k not in {
            'uniqid', 'msma_id', 'blueprint_grade', 'weapons', 'equipped_weapons', 'equipsets'}}
        uid = db.execute(
            'INSERT INTO owned_unit(pilot_id,uniqid,msma_id,blueprint_grade,position,payload) '
            'VALUES (?,?,?,?,?,?)',
            (pid, str(unit['uniqid']), unit['msma_id'], unit.get('blueprint_grade'),
             index, dump(payload))).lastrowid
        for position, weapon in enumerate(unit.get('weapons', [])):
            source = weapon.get('unlock_source', 'grant')
            fields = {k: v for k, v in weapon.items() if k not in {
                'item_id', 'unlock_source', 'unlocked_at'}}
            if self.msma_id is not None:
                fields.pop('db_index', None)
            db.execute(
                'INSERT INTO unit_weapon_unlock VALUES (?,?,?,?,'
                "CASE WHEN ?='legacy_unknown' THEN ? ELSE coalesce(?,CURRENT_TIMESTAMP) END,?)",
                (uid, self.weapon_key(weapon['item_id']), position, source,
                 source, weapon.get('unlocked_at'), weapon.get('unlocked_at'), dump(fields)))
        db.executemany('INSERT INTO unit_loadout_slot VALUES (?,?,?)',
                       [(uid, slot, self.weapon_key(item) if item else None)
                        for slot, item in enumerate(unit['equipped_weapons'])])
        for entry in unit.get('equipsets', []):
            blob = encode_equipset(entry)
            weapons = struct.unpack_from('<3I', blob, 0x0A)
            if self.msma_id is not None and any(item and item not in self.items for item in weapons):
                raise ValueError('preset references an unknown catalog weapon')
            db.execute('INSERT INTO equip_preset VALUES (?,?,?)',
                       (uid, entry['slot'], dump(entry)))
            db.executemany('INSERT INTO equip_preset_slot VALUES (?,?,?,?)',
                           [(uid, entry['slot'], slot, self.weapon_key(item) if item else None)
                            for slot, item in enumerate(weapons)])

    def mssets(self, account, pilot_id):
        with self.lock, self.connection() as db:
            pid = self.pilot_key(db, account, pilot_id)
            return [json.loads(payload) for payload, in db.execute(
                'SELECT payload FROM deck WHERE pilot_id=? ORDER BY preset_index', (pid,))]

    def store_msset(self, account, pilot_id, blob):
        entry = decode_msset(blob)
        index = entry['index']
        if not 0 <= index < MSSET_MAX_COUNT:
            raise ValueError('msset index out of range')
        with self.lock, self.connection() as db:
            pid = self.pilot_key(db, account, pilot_id, create=True)
            db.execute('INSERT OR REPLACE INTO deck VALUES (?,?,?)', (pid, index, dump(entry)))
        return bytes.fromhex(entry['raw']), entry

    def remove_msset(self, account, pilot_id, index):
        with self.lock, self.connection() as db:
            pid = self.pilot_key(db, account, pilot_id)
            return bool(db.execute('DELETE FROM deck WHERE pilot_id=? AND preset_index=?',
                                   (pid, int(index))).rowcount)


def import_legacy(source, target, definitions, msma_id, starter_ids, clear_references):
    """Publish a fully checked new database, leaving the original JSON intact."""
    source, target = Path(source), Path(target)
    if target.exists():
        raise FileExistsError(target)
    original = json.loads(source.read_text(encoding='utf-8'))
    if original.get('schema_version') != 1:
        raise ValueError('unsupported legacy hangar schema')
    counts = {'pilots': 0, 'units': 0, 'retained': 0, 'pending': 0}
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='player-import-', dir=target.parent) as directory:
        staging = Path(directory) / target.name
        store = SQLiteHangarStore(staging, definitions, msma_id)
        keys = set(original.get('pilots', {})) | set(original.get('mssets', {}))
        for key in sorted(keys):
            account, pilot_id = json.loads(key)
            units = original.get('pilots', {}).get(key, [])
            review = []
            for unit in units:
                removed = set()
                for weapon in unit.get('weapons', []):
                    item = weapon['item_id']
                    if starter_ids is None or item in starter_ids:
                        weapon['unlock_source'] = 'legacy_unknown'
                        counts['retained'] += 1
                    else:
                        removed.add(item)
                        review.append((str(unit['uniqid']), item, dump(weapon)))
                        counts['pending'] += 1
                if starter_ids is not None:
                    for preset in unit.get('equipsets', []):
                        removed.update(item for item in struct.unpack_from('<3I', encode_equipset(preset), 0x0A)
                                       if item and item not in starter_ids)
                    clear_references(unit, removed)
            store._replace_units(account, pilot_id, units, legacy_import=True)
            with store.connection() as db:
                pid = store.pilot_key(db, account, pilot_id)
                db.executemany('INSERT INTO legacy_weapon_review VALUES (?,?,?,?)',
                               [(pid, *row) for row in review])
                db.executemany('INSERT INTO deck VALUES (?,?,?)',
                               [(pid, entry['index'], dump(entry))
                                for entry in original.get('mssets', {}).get(key, [])])
            counts['pilots'] += 1
            counts['units'] += len(units)
        with store.connection() as db:
            if db.execute('PRAGMA foreign_key_check').fetchall() or db.execute('PRAGMA integrity_check').fetchone() != ('ok',):
                raise ValueError('player database integrity check failed')
        os.link(staging, target)
    return counts
