"""Server-owned configuration snapshot and read-only installation check."""
import argparse
import copy
import hashlib
import json
import os
import sqlite3
import sys
from contextlib import closing
from functools import lru_cache
from pathlib import Path
import shutil
import presentation_data
import map_placement_schema
import map_scene
import development_data
import unit_client_variants as variants_data
import model_hangar_camera
import model_movement_policy
import weapon_inventory_policy as inventory_data
import weapon_visual_data
import projectile_data
import weapon_behavior_data
import weapon_charge
import weapon_enhancement_policy

DATA = Path(__file__).resolve().parent / 'data'
SETTINGS = DATA / 'settings'


REFERENCE = DATA.parent / 'reference'
DEFAULT_RUNTIME_DB = DATA / 'runtime.sqlite'
PUBLISHED_RUNTIME_DB = DATA / 'seeds' / 'runtime.sqlite'
RUNTIME_SOURCES = {
    name: REFERENCE / (name + '.json') for name in
    ('odessa_home_bases', 'map_object_models', 'training_dp',
     'gm_starter_weapons', 'gm_test_weapons')
}
RUNTIME_SOURCES['manifest'] = DATA / 'manifest.json'
RUNTIME_SOURCES['weapon_behavior_fallbacks'] = REFERENCE / 'weapon_behavior_fallbacks_v3.json'
RUNTIME_SOURCES['weapon_behavior_family_assignments'] = REFERENCE / 'weapon_behavior_family_assignments.json'
RUNTIME_SOURCES['weapon_charge_profiles'] = REFERENCE / 'weapon_charge_profiles.json'
RUNTIME_SOURCES['weapon_enhancement'] = REFERENCE / 'weapon_enhancement.json'
RUNTIME_SOURCES['battle_rules'] = REFERENCE / 'battle_rules.json'
RUNTIME_SOURCES['matchmaking'] = REFERENCE / 'matchmaking.json'
RUNTIME_SOURCES['faction_starters'] = REFERENCE / 'faction_starters.json'
RUNTIME_SOURCES['client_event_characters'] = REFERENCE / 'client_event_characters.json'
RUNTIME_SOURCES['practice_ai'] = REFERENCE / 'practice_ai.json'
RUNTIME_SOURCES['npc_rosters'] = REFERENCE / 'npc_rosters.json'
RUNTIME_SOURCES['scene_occlusion'] = REFERENCE / 'scene_occlusion.json'
RUNTIME_SOURCES['npc_orders'] = REFERENCE / 'npc_orders.json'
RUNTIME_SOURCES['battle_lifecycle'] = REFERENCE / 'battle_lifecycle.json'
RUNTIME_SOURCES['battle_hit_rules'] = REFERENCE / 'battle_hit_rules.json'
OPTIONAL_RUNTIME_DOCUMENTS={'weapon_behavior_fallbacks','weapon_behavior_family_assignments','weapon_charge_profiles','matchmaking','faction_starters','client_event_characters','practice_ai','npc_rosters','scene_occlusion','npc_orders','battle_lifecycle'}
OPTIONAL_RUNTIME_DOCUMENTS.add('battle_hit_rules')
OPTIONAL_RUNTIME_DOCUMENTS.add('shield_guard_policies')
OPTIONAL_RUNTIME_DOCUMENTS.add('shield_model_series')
OPTIONAL_RUNTIME_DOCUMENTS.add('unit_balance_overrides')
OPTIONAL_RUNTIME_DOCUMENTS.add('weapon_ui_icons')
_runtime_db = None
weapon_presentation = None
unit_development = development_data.EMPTY
unit_client_variants = variants_data.EMPTY
weapon_inventory_policy = inventory_data.EMPTY
native_template_reserved = frozenset()
_runtime_documents = None
APPLICATION_ID = 0x47525444


@lru_cache(maxsize=4)
def _weapon_ui_configuration(path):
    import weapon_ui_icons
    from shield_model_series import read_document
    with closing(sqlite3.connect(Path(path).resolve().as_uri()+'?mode=ro',uri=True))as db:
        return weapon_ui_icons.Configuration(read_document(db,weapon_ui_icons.DOCUMENT))


def current_weapon_ui_configuration():
    return _weapon_ui_configuration(str(_runtime_db or os.environ.get('GUNDAM_RUNTIME_DB')or PUBLISHED_RUNTIME_DB))


@lru_cache(maxsize=4)
def _unit_balance_overrides(path):
    import unit_balance_overrides
    from shield_model_series import read_document
    with closing(sqlite3.connect(Path(path).resolve().as_uri()+'?mode=ro',uri=True))as db:
        return unit_balance_overrides.Configuration(read_document(db,unit_balance_overrides.DOCUMENT))


def current_unit_balance_overrides():
    return _unit_balance_overrides(str(_runtime_db or os.environ.get('GUNDAM_RUNTIME_DB')or PUBLISHED_RUNTIME_DB))


@lru_cache(maxsize=4)
def _event_character_configuration(path):
    import client_event_characters
    with closing(sqlite3.connect(Path(path).resolve().as_uri()+'?mode=ro', uri=True)) as db:
        present = db.execute("SELECT 1 FROM runtime_source WHERE name='client_event_characters'").fetchone()
    return client_event_characters.Configuration(
        read_runtime_document(Path(path), 'client_event_characters') if present else None)


def event_character_appearances(layout, appearances):
    path = _runtime_db or os.environ.get('GUNDAM_RUNTIME_DB') or DEFAULT_RUNTIME_DB
    return _event_character_configuration(str(Path(path).resolve())).resolve(layout, appearances)


def current_practice_ai():
    import practice_ai
    path = _runtime_db or os.environ.get('GUNDAM_RUNTIME_DB') or DEFAULT_RUNTIME_DB
    with closing(sqlite3.connect(Path(path).resolve().as_uri()+'?mode=ro', uri=True)) as db:
        present = db.execute("SELECT 1 FROM runtime_source WHERE name='practice_ai'").fetchone()
    return practice_ai.Configuration(read_runtime_document(Path(path), 'practice_ai') if present else None)


def current_npc_rosters():
    import npc_rosters
    path=_runtime_db or os.environ.get('GUNDAM_RUNTIME_DB')or DEFAULT_RUNTIME_DB
    with closing(sqlite3.connect(Path(path).resolve().as_uri()+'?mode=ro',uri=True))as db:
        present=db.execute("SELECT 1 FROM runtime_source WHERE name='npc_rosters'").fetchone()
    return npc_rosters.Configuration(read_runtime_document(Path(path),'npc_rosters')if present else None)


def current_scene_occlusion():
    import scene_occlusion
    path=_runtime_db or os.environ.get('GUNDAM_RUNTIME_DB')or DEFAULT_RUNTIME_DB
    with closing(sqlite3.connect(Path(path).resolve().as_uri()+'?mode=ro',uri=True))as db:
        present=db.execute("SELECT 1 FROM runtime_source WHERE name='scene_occlusion'").fetchone()
    return scene_occlusion.Configuration(read_runtime_document(Path(path),'scene_occlusion')if present else None)


def current_npc_orders():
    import npc_orders
    path=_runtime_db or os.environ.get('GUNDAM_RUNTIME_DB')or DEFAULT_RUNTIME_DB
    with closing(sqlite3.connect(Path(path).resolve().as_uri()+'?mode=ro',uri=True))as db:
        present=db.execute("SELECT 1 FROM runtime_source WHERE name='npc_orders'").fetchone()
    return npc_orders.Configuration(read_runtime_document(Path(path),'npc_orders')if present else None)


@lru_cache(maxsize=4)
def _bootstrap_config(path):
    import client_bootstrap
    with closing(sqlite3.connect(Path(path).resolve().as_uri()+'?mode=ro', uri=True)) as db:
        present = db.execute("SELECT 1 FROM runtime_source WHERE name='client_bootstrap'").fetchone()
    return client_bootstrap.Configuration(read_runtime_document(Path(path), 'client_bootstrap')) if present else None


def bootstrap_body(name):
    path = _runtime_db or os.environ.get('GUNDAM_RUNTIME_DB')
    if path is None: return None
    config = _bootstrap_config(str(path))
    return config.body(name.replace('\\', '/')) if config is not None else None


def current_inventory_policy():
    if _runtime_db is not None:
        return weapon_inventory_policy
    path = Path(os.environ.get('GUNDAM_RUNTIME_DB') or PUBLISHED_RUNTIME_DB)
    with closing(sqlite3.connect(path.resolve().as_uri() + '?mode=ro', uri=True)) as db:
        return inventory_data.load(db)


@lru_cache(maxsize=4)
def _support_configuration(path):
    return read_runtime_document(Path(path), 'support_profiles')


def support_configuration():
    path = _runtime_db or os.environ.get('GUNDAM_RUNTIME_DB') or PUBLISHED_RUNTIME_DB
    return copy.deepcopy(_support_configuration(str(Path(path).resolve())))


@lru_cache(maxsize=4)
def _enhancement_policy(path):
    return weapon_enhancement_policy.Configuration(read_runtime_document(Path(path),'weapon_enhancement'))


def current_enhancement_policy():
    path=_runtime_db or os.environ.get('GUNDAM_RUNTIME_DB') or PUBLISHED_RUNTIME_DB
    return _enhancement_policy(str(Path(path).resolve()))


@lru_cache(maxsize=4)
def _visual_configuration(path):
    with closing(sqlite3.connect(Path(path).resolve().as_uri()+'?mode=ro',uri=True)) as db:
        return weapon_visual_data.load(db)


def current_visual_configuration():
    return _visual_configuration(str(_runtime_db or os.environ.get('GUNDAM_RUNTIME_DB') or PUBLISHED_RUNTIME_DB))


@lru_cache(maxsize=4)
def _projectile_profiles(path):
    with closing(sqlite3.connect(Path(path).resolve().as_uri()+'?mode=ro',uri=True)) as db:
        return projectile_data.load(db)


def current_projectile_profiles():
    return _projectile_profiles(str(_runtime_db or os.environ.get('GUNDAM_RUNTIME_DB') or PUBLISHED_RUNTIME_DB))


@lru_cache(maxsize=4)
def _movement_policy(path):
    with closing(sqlite3.connect(Path(path).resolve().as_uri()+'?mode=ro', uri=True)) as db:
        if db.execute('PRAGMA application_id').fetchone()[0] != APPLICATION_ID:
            raise ValueError('not a runtime configuration database')
        return model_movement_policy.load(db)


def current_movement_policy():
    path = _runtime_db or os.environ.get('GUNDAM_RUNTIME_DB') or PUBLISHED_RUNTIME_DB
    return _movement_policy(str(Path(path).resolve()))


def create_map_placement_tables(path):
    """Add empty placement tables to an existing runtime database."""
    uri = Path(path).resolve().as_uri() + '?mode=rw'
    with closing(sqlite3.connect(uri, uri=True)) as db, db:
        db.execute('PRAGMA foreign_keys=ON')
        if db.execute('PRAGMA application_id').fetchone()[0] != APPLICATION_ID:
            raise ValueError('not a runtime configuration database')
        db.execute('BEGIN IMMEDIATE')
        map_placement_schema.create_tables(db)
        if db.execute('PRAGMA foreign_key_check').fetchone():
            raise ValueError('runtime database foreign key check failed')


def import_runtime_documents(path, sources):
    """Import an explicit set of runtime definitions in one transaction."""
    path = Path(path)
    documents = []
    for name, source in sources.items():
        raw = source.read_bytes()
        documents.append((name, hashlib.sha256(raw).hexdigest(), json.loads(raw)))
    path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute('PRAGMA foreign_keys=ON')
        identity = db.execute('PRAGMA application_id').fetchone()[0]
        if identity != APPLICATION_ID and (identity or db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table'").fetchone()):
            raise ValueError('not a runtime configuration database')
        db.execute('BEGIN IMMEDIATE')
        db.execute(f'PRAGMA application_id={APPLICATION_ID}')
        db.execute('CREATE TABLE IF NOT EXISTS runtime_source(name TEXT PRIMARY KEY, sha256 TEXT NOT NULL)')
        db.execute("""CREATE TABLE IF NOT EXISTS runtime_section (
            document TEXT NOT NULL REFERENCES runtime_source(name) ON DELETE CASCADE,
            field TEXT NOT NULL, ordinal INTEGER NOT NULL, is_list INTEGER NOT NULL,
            value TEXT NOT NULL, PRIMARY KEY(document, field, ordinal)
        )""")
        map_placement_schema.create_tables(db)
        for name, digest, data in documents:
            db.execute('INSERT INTO runtime_source VALUES (?,?) ON CONFLICT(name) '
                       'DO UPDATE SET sha256=excluded.sha256', (name, digest))
            db.execute('DELETE FROM runtime_section WHERE document=?', (name,))
            rows = []
            for field, value in data.items():
                if isinstance(value, list):
                    rows.append((name, field, -1, 1, 'null'))
                    rows.extend((name, field, i, 1, json.dumps(item, ensure_ascii=False))
                                for i, item in enumerate(value))
                else:
                    rows.append((name, field, -1, 0, json.dumps(value, ensure_ascii=False)))
            db.executemany('INSERT INTO runtime_section VALUES (?,?,?,?,?)', rows)


def read_runtime_document(path, name):
    with closing(sqlite3.connect(Path(path).resolve().as_uri() + '?mode=ro', uri=True)) as db:
        if db.execute('PRAGMA application_id').fetchone()[0] != APPLICATION_ID:
            raise ValueError('not a runtime configuration database')
        rows = db.execute('SELECT field,ordinal,is_list,value FROM runtime_section '
                          'WHERE document=? ORDER BY field,ordinal', (name,)).fetchall()
    if not rows:
        raise ValueError(f'runtime database lacks {name}')
    result = {}
    for field, index, is_list, raw in rows:
        if is_list:
            if index == -1:
                result[field] = []
            else:
                result[field].append(json.loads(raw))
        else:
            result[field] = json.loads(raw)
    return result


def configure_runtime(path, *, require_weapon_presentation=False):
    global _runtime_db, _runtime_documents, weapon_presentation, unit_development, unit_client_variants, native_template_reserved, weapon_inventory_policy
    path = Path(path)
    _bootstrap_config.cache_clear()
    _event_character_configuration.cache_clear()
    if not path.exists():
        if require_weapon_presentation:
            raise ValueError(f'weapon presentation runtime database not found: {path}')
        import_runtime_documents(path, RUNTIME_SOURCES)
    with closing(sqlite3.connect(path.resolve().as_uri()+'?mode=ro',uri=True))as source_db:
        present={r[0]for r in source_db.execute('SELECT DISTINCT document FROM runtime_section')}
    documents = {name: read_runtime_document(path, name) for name in RUNTIME_SOURCES
                 if name not in OPTIONAL_RUNTIME_DOCUMENTS or name in present}
    if 'shield_guard_policies' in present:
        documents['shield_guard_policies']=read_runtime_document(path,'shield_guard_policies')
    if 'unit_balance_overrides' in present:
        import unit_balance_overrides
        unit_balance_overrides.Configuration(read_runtime_document(path,'unit_balance_overrides'))
    if 'weapon_ui_icons' in present:
        import weapon_ui_icons
        weapon_ui_icons.Configuration(read_runtime_document(path,'weapon_ui_icons'))
    if 'battle_hit_rules' in documents:
        import hit_defence
        hit_defence.Rules(documents['battle_hit_rules'])
    if 'shield_guard_policies' in documents:
        import shield_guard_policy
        shield_guard_policy.Configuration(documents['shield_guard_policies'])
        if 'battle_hit_rules' not in documents:raise ValueError('shield guard requires battle hit rules')
    weapon_behavior_data.Configuration(documents.get('weapon_behavior_fallbacks'))
    import weapon_behavior_family_data
    weapon_behavior_family_data.Configuration(documents.get('weapon_behavior_family_assignments'))
    weapon_charge.Configuration(documents.get('weapon_charge_profiles'))
    weapon_enhancement_policy.Configuration(documents['weapon_enhancement'])
    import client_event_characters
    event_characters = client_event_characters.Configuration(documents.get('client_event_characters'))
    import practice_ai
    practice_ai.Configuration(documents.get('practice_ai'))
    import npc_rosters
    npc_rosters.Configuration(documents.get('npc_rosters'))
    import scene_occlusion
    scene_occlusion.Configuration(documents.get('scene_occlusion'))
    import npc_orders
    npc_orders.Configuration(documents.get('npc_orders'))
    import player_lifecycle
    player_lifecycle.Configuration(documents.get('battle_lifecycle'))
    import battle_finish
    battle_finish.Configuration(documents['battle_rules'])
    if 'matchmaking' in documents:
        import matchmaking
        matchmaking.Configuration(documents['matchmaking'])
    import down_points
    down_points.validate_settings(documents['training_dp'])
    with closing(sqlite3.connect(path.resolve().as_uri() + '?mode=ro', uri=True)) as db:
        tables = {name for name, in db.execute("SELECT name FROM sqlite_schema WHERE type='table'")}
        new_tables = {'weapon_effect', 'weapon_action', 'unit_boost_effect'}
        if (require_weapon_presentation or tables & new_tables) and not new_tables <= tables:
            raise ValueError(f'weapon presentation tables missing in {path}: {sorted(new_tables - tables)}')
        presentation = presentation_data.load(db) if tables & new_tables else None
        development = development_data.load(db)
        variants = variants_data.load(db)
        inventory = inventory_data.load(db)
        weapon_visual_data.load(db)
        projectile_data.load(db)
        model_movement_policy.load(db)
        reserved = variants_data.reserved_ids(db) | event_characters.reserved_ids
        if require_weapon_presentation or model_hangar_camera.TABLE in tables:
            model_hangar_camera.load(db)
    _runtime_db, _runtime_documents = path, documents
    weapon_presentation = presentation
    unit_development = development
    unit_client_variants = variants
    weapon_inventory_policy = inventory
    _behavior_configuration.cache_clear()
    _charge_configuration.cache_clear()
    _visual_configuration.cache_clear()
    _unit_balance_overrides.cache_clear()
    _weapon_ui_configuration.cache_clear()
    _projectile_profiles.cache_clear()
    _movement_policy.cache_clear()
    _support_configuration.cache_clear()
    _enhancement_policy.cache_clear()
    battle_finish._configuration.cache_clear()
    down_points.settings.cache_clear()
    native_template_reserved = frozenset(reserved)
    deployable_appearances.cache_clear()
    _camera_rows.cache_clear()
    map_scene.load.cache_clear()
    for module, name in (('battle_layout', 'active_layout'), ('battlefield_objects', 'neutral_post_definition'),
                         ('hit_defence','_rules'),('repair_pods','_native_capacities')):
        function = getattr(sys.modules.get(module), name, None)
        if function is not None:
            function.cache_clear()


@lru_cache(maxsize=2)
def _camera_rows(path):
    with closing(sqlite3.connect(Path(path).resolve().as_uri() + '?mode=ro', uri=True)) as db:
        if db.execute('PRAGMA application_id').fetchone()[0] != APPLICATION_ID:
            raise ValueError('not a runtime configuration database')
        return model_hangar_camera.load(db)


def hangar_gaze_height(model_id):
    path = _runtime_db or os.environ.get('GUNDAM_RUNTIME_DB') or PUBLISHED_RUNTIME_DB
    rows = _camera_rows(str(Path(path).resolve()))
    model_hangar_camera.require_coverage(rows, (model_id,))
    return rows[model_id][0]


def require_camera_models(model_ids):
    path = _runtime_db or os.environ.get('GUNDAM_RUNTIME_DB') or PUBLISHED_RUNTIME_DB
    model_hangar_camera.require_coverage(_camera_rows(str(Path(path).resolve())), model_ids)


def scene_for(map_id, mission_id):
    path = _runtime_db or os.environ.get('GUNDAM_RUNTIME_DB') or DEFAULT_RUNTIME_DB
    if not Path(path).is_file():
        raise ValueError('map scene requires an explicit initialized runtime database')
    return map_scene.load(str(Path(path).resolve()), map_id, mission_id)


@lru_cache(maxsize=1)
def deployable_appearances():
    for path in dict.fromkeys((_runtime_db, PUBLISHED_RUNTIME_DB)):
        if path is None:
            continue
        with closing(sqlite3.connect(path.resolve().as_uri() + '?mode=ro', uri=True)) as db:
            if db.execute("SELECT 1 FROM sqlite_schema WHERE name='deployable_appearance'").fetchone():
                return presentation_data.read_deployable_appearances(db)
    raise ValueError('deployable_appearance is missing from the runtime configuration')


def current_behavior_configuration():
    path=_runtime_db or os.environ.get('GUNDAM_RUNTIME_DB') or PUBLISHED_RUNTIME_DB
    return _behavior_configuration(str(Path(path).resolve()))


def current_behavior_family_configuration():
    import weapon_behavior_family_data
    path = _runtime_db or os.environ.get('GUNDAM_RUNTIME_DB') or PUBLISHED_RUNTIME_DB
    with closing(sqlite3.connect(Path(path).resolve().as_uri()+'?mode=ro', uri=True)) as db:
        present = db.execute("SELECT 1 FROM runtime_source WHERE name='weapon_behavior_family_assignments'").fetchone()
    return weapon_behavior_family_data.Configuration(
        read_runtime_document(path, 'weapon_behavior_family_assignments') if present else None)


def current_charge_configuration():
    path=_runtime_db or os.environ.get('GUNDAM_RUNTIME_DB') or PUBLISHED_RUNTIME_DB
    return _charge_configuration(str(Path(path).resolve()))


@lru_cache(maxsize=2)
def _charge_configuration(path):
    with closing(sqlite3.connect(Path(path).as_uri()+'?mode=ro',uri=True))as db:
        present=db.execute("SELECT 1 FROM runtime_source WHERE name='weapon_charge_profiles'").fetchone()
    return weapon_charge.Configuration(read_runtime_document(path,'weapon_charge_profiles') if present else None)


@lru_cache(maxsize=2)
def _behavior_configuration(path):
    with closing(sqlite3.connect(Path(path).as_uri()+'?mode=ro',uri=True))as db:
        present=db.execute("SELECT 1 FROM runtime_source WHERE name='weapon_behavior_fallbacks'").fetchone()
    return weapon_behavior_data.Configuration(read_runtime_document(path,'weapon_behavior_fallbacks') if present else None)


def document(name):
    if _runtime_documents is not None:
        return copy.deepcopy(_runtime_documents[name])
    path = _runtime_db or os.environ.get('GUNDAM_RUNTIME_DB')
    if path is not None and Path(path).exists():
        return read_runtime_document(path, name)
    if DEFAULT_RUNTIME_DB.exists():
        return read_runtime_document(DEFAULT_RUNTIME_DB, name)
    # Source readers and tests can use source snapshots before DB setup.
    return json.loads(RUNTIME_SOURCES[name].read_text(encoding='utf-8'))


def faction_starter_configuration():
    from faction_starters import Configuration
    path=_runtime_db or os.environ.get('GUNDAM_RUNTIME_DB') or PUBLISHED_RUNTIME_DB
    return Configuration(read_runtime_document(path,'faction_starters'))


def settings_file(name):
    relative = name.replace('\\', '/').lstrip('/')
    path = (SETTINGS / relative).resolve()
    if not path.is_relative_to(SETTINGS.resolve()):
        return None
    if relative == 'autoexec_sv.cfg' and not path.is_file():
        path = SETTINGS / 'autoexec.cfg'
    return str(path) if path.is_file() else None


def validate():
    if bootstrap_body('autoexec.cfg') is not None:
        for name in ('autoexec.cfg', 'pilot_form.csv', 'download_list.csv'):
            if not bootstrap_body(name): raise ValueError('required database bootstrap missing: ' + name)
        return {'files': 3, 'empty_reference_tables': [], 'openssl': shutil.which('openssl'),
                'scope': 'Approved database-generated startup configuration; other tables use runtime generators.'}
    manifest = document('manifest') if _runtime_db or DEFAULT_RUNTIME_DB.exists() else json.loads((DATA / 'manifest.json').read_text(encoding='utf-8'))
    errors = []
    empty = []
    for entry in manifest['files']:
        path = (SETTINGS / entry['path']).resolve()
        if not path.is_relative_to(SETTINGS.resolve()):
            errors.append('invalid manifest path: ' + entry['path'])
            continue
        if not path.is_file():
            errors.append('missing: ' + entry['path'])
            continue
        content = path.read_bytes()
        if len(content) != entry['bytes'] or hashlib.sha256(content).hexdigest() != entry['sha256']:
            errors.append('hash mismatch: ' + entry['path'])
        if entry['status'] == 'empty_reference':
            empty.append(entry['path'])
    for name in ('pilot_form.csv', 'autoexec.cfg', 'download_list.csv'):
        path = SETTINGS / name
        if not path.is_file() or path.stat().st_size <= 3:
            errors.append('required configuration missing or empty: ' + name)
    if errors:
        raise RuntimeError('Server data check failed:\n' + '\n'.join(errors))
    return {'files': len(manifest['files']), 'empty_reference_tables': empty,
            'openssl': shutil.which('openssl'), 'scope': manifest['scope']}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--import-db', type=Path, help='Refresh runtime definitions from the checked local source files')
    parser.add_argument('--create-map-tables', type=Path, metavar='RUNTIME_DB',
                        help='Add the empty map and mission tables to an existing runtime database')
    args = parser.parse_args()
    if args.create_map_tables:
        create_map_placement_tables(args.create_map_tables)
        raise SystemExit(0)
    if args.import_db:
        import_runtime_documents(args.import_db, RUNTIME_SOURCES)
        configure_runtime(args.import_db)
    result = validate()
    print(json.dumps(result, ensure_ascii=True, indent=2))
    if not result['openssl']:
        # Informational only: server/camellia128.py provides the session cipher
        # without the openssl CLI (see PR #10).
        print('OpenSSL not found on PATH; pure-python Camellia (server/camellia128.py) '
              'will be used for the session cipher.')


def current_lifecycle_configuration():
    import player_lifecycle
    path = _runtime_db or os.environ.get('GUNDAM_RUNTIME_DB') or PUBLISHED_RUNTIME_DB
    with closing(sqlite3.connect(Path(path).resolve().as_uri()+'?mode=ro', uri=True)) as db:
        present = db.execute('SELECT 1 FROM runtime_source WHERE name=?', ('battle_lifecycle',)).fetchone()
    document = read_runtime_document(path, 'battle_lifecycle') if present else None
    return player_lifecycle.Configuration(document or None)
