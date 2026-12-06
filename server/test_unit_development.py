"""Development on real temporary SQLite stores, with two independent recipe sets."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import importlib.util
import copy
import csv
import io
import json
import sqlite3
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import catalog_units
import development_data as data
import fake_auth
import hangar
import unit_development as wire
import runtime_data
import unit_client_variants
import local_battle
from player_store import SQLiteHangarStore


class UnitDevelopmentTest(unittest.TestCase):
    def test_new_units_only_unlock_equipped_defaults_and_login_preserves_locks(self):
        gm=fake_auth.hangar_experiment
        for canonical in self.profiles:
            profile=copy.deepcopy(self.profiles[canonical])
            profile['weapons'].append(dict(profile['weapons'][0],item_id=canonical+70000,default_slot=None))
            for grade in ('silver','gold'):
                unit=catalog_units.owned_unit(canonical,profile,grade=grade)
                self.assertEqual({w['item_id'] for w in unit['weapons']},set(unit['equipped_weapons'])-{0})
                with patch.object(gm,'_catalog_units',{canonical:profile}):
                    reloaded=gm.upgrade_unarmed_unit(unit)
                self.assertEqual(reloaded['weapons'],unit['weapons'])

    def test_nondefault_weapon_unlock_is_explicit_and_gold_restricted(self):
        profile=copy.deepcopy(self.profiles[3001]);profile['weapons'][1]['default_slot']=None
        gold=catalog_units.owned_unit(3001,profile,grade='gold')
        silver=catalog_units.owned_unit(3001,profile,grade='silver')
        self.store.replace_units('a',1,[silver,gold])
        self.assertEqual({w['item_id'] for w in gold['weapons']},{9101})
        with self.assertRaisesRegex(ValueError,'ineligible'):
            self.store.add_weapon('a',1,silver['uniqid'],9102)
        self.assertTrue(self.store.add_weapon('a',1,gold['uniqid'],9102))
        self.assertFalse(self.store.add_weapon('a',1,gold['uniqid'],9102))
        saved=next(u for u in self.open_store().units('a',1) if u['uniqid']==gold['uniqid'])
        self.assertEqual({w['item_id'] for w in saved['weapons']},{9101,9102})

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / 'player.sqlite'
        self.runtime = Path(self.temp.name) / 'runtime.sqlite'
        self.definitions = [dict(item_id=i, name=str(i), msma_id=owner, db_index=n,
                                 attributes={}, gold_only=gold, default_slot=n)
                            for owner, items in ((3001, (9101, 9102)), (900302, (9201, 9202)))
                            for n, (i, gold) in enumerate(zip(items, (False, True)))]
        self.profiles = {owner: dict(name=str(owner), model_id=owner+100, cost=200, hp=3400,
                                     weapons=[w for w in self.definitions if w['msma_id'] == owner])
                         for owner in (3001, 900302)}
        variants=unit_client_variants.Variants(tuple(
            dict(catalog_msma_id=canonical,blueprint_grade=grade,client_msma_id=client,native_rank=rank,source_ref='synthetic')
            for canonical,grade,client,rank in ((3001,'silver',3001,'RANK1'),(3001,'gold',721002,'RANK2'),
                                               (900302,'silver',900302,'RANK1'),(900302,'gold',881006,'RANK2'))))
        variant_patch=patch.object(runtime_data,'unit_client_variants',variants.validate(self.profiles))
        variant_patch.start();self.addCleanup(variant_patch.stop)
        with closing(sqlite3.connect(self.runtime)) as db, db:
            db.execute('PRAGMA application_id=0x47525444')
            data.create_tables(db)
            for item, kind, group, typ in (
                    (101010221,'BLUEPRINT','plan','PLAN'), (555121,'BLUEPRINT','plan','PLAN'),
                    (6001,'MATERIAL','main','MAT_GENERATOR'), (6002,'MATERIAL','main','MAT_ENGINE'),
                    (81100001,'DEVELOPMENT_TICKET','consume','MECHANIC_TICKET'),
                    (80100001,'DEVELOPMENT_TICKET','consume','MECHANIC_TICKET')):
                db.execute('INSERT INTO development_item VALUES (?,?,?,?,?,?,?,?)',
                           (item,str(item),kind,group,typ,item,999,'synthetic'))
            for plan, output, grade, gp in ((101010221,3001,'gold',100),(555121,900302,'silver',70)):
                db.execute('INSERT INTO unit_development_recipe VALUES (?,?,?,?,?,?,?,?,?,?,?)',
                           (plan,plan,output,grade,1,gp,0,1,1,'synthetic','experimental'))
                db.execute('INSERT INTO unit_development_material VALUES (?,?,?)', (plan,6001,1 if output==3001 else 2))
                db.execute('INSERT INTO unit_development_material VALUES (?,?,?)', (plan,6002,2))
                for ticket in (81100001,80100001):
                    db.execute('INSERT INTO unit_development_ticket VALUES (?,?,?,?)', (plan,ticket,1,'experimental_success'))
            self.config = data.load(db).validate_profiles(self.profiles)
        self.store = self.open_store()
        self.store.replace_units('a', 1, [self.make_unit(3001, 'silver')])
        for item in self.config.items:
            self.store.grant_development_item('a',1,item,5,self.config)
        self.store.grant_gp('a',1,1000)

    def open_store(self):
        return SQLiteHangarStore(self.path, self.definitions, 3001)

    def make_unit(self, ident, grade):
        return catalog_units.owned_unit(ident, self.profiles[ident], grade=grade)

    def send(self, op=0xb567, plan=101010221, ticket=81100001, quantity=1, account='a', pilot=1, **kwargs):
        return wire.reply(self.store,self.config,self.make_unit,hangar.unit_add_body,
                          op,struct.pack('<IIH',plan,ticket,quantity),account,pilot,**kwargs)

    def snapshot(self):
        with self.store.connection() as db:
            return {table:list(db.execute('SELECT * FROM '+table)) for table in
                    ('owned_unit','unit_weapon_unlock','unit_loadout_slot','inventory_stack',
                     'weapon_ticket','pilot_currency','unit_development_job')}

    def test_two_configs_drive_output_grade_costs_and_client_tables(self):
        for plan, owner, grade, gp in ((101010221,3001,'gold',100),(555121,900302,'silver',70)):
            with self.subTest(plan=plan):
                before = self.store.gp_balance('a',1)
                estimate = self.send(0x6921,plan)
                self.assertEqual(estimate,[(0x129c,struct.pack('<II',0,gp))])
                packets = self.send(plan=plan)
                self.assertEqual([op for op,_ in packets],[0xa832,0xa34a])
                self.assertEqual(len(packets[1][1]),20)
                result, uniqid = struct.unpack_from('<IQ',packets[1][1])
                self.assertEqual(result,0)
                unit = next(u for u in self.store.units('a',1) if u['uniqid']==uniqid)
                self.assertEqual((unit['msma_id'],unit['blueprint_grade']),(owner,grade))
                self.assertEqual(len(unit['weapons']),2 if grade=='gold' else 1)
                self.assertEqual(self.store.gp_balance('a',1),before-gp)
        body = wire.table_body('item/msma_plan.csv',b'X\n',self.config)
        self.assertIn(b'900302',body)
        self.assertIn(b'721002',body)
        self.assertNotIn(b'601030105',body)

    def test_replay_restart_completion_and_next_legitimate_create(self):
        first = self.send(operation_id=100)
        state = self.snapshot()
        self.assertEqual(self.send(operation_id=100),first)
        self.assertEqual(self.snapshot(),state)
        self.store = self.open_store()
        self.assertEqual(self.send(operation_id=100),first)
        completed = self.send(0xff05,operation_id=101)
        self.assertEqual([op for op,_ in completed],[0xa832,0x55c6])
        self.assertEqual(self.send(0xff05,operation_id=101),completed)
        self.store.grant_development_item('a',1,6002,2,self.config)
        second = self.send()
        self.assertNotEqual(first[1][1],second[1][1])
        self.assertEqual(len(self.store.units('a',1)),4)

    def test_invalid_quantity_ticket_request_and_account_never_change_state(self):
        before = self.snapshot()
        for kw in ({'quantity':0},{'quantity':2},{'ticket':0},{'plan':9},
                   {'account':''},{'account':'other'},{'pilot':99}):
            with self.subTest(kw=kw):
                out=self.send(**kw)
                self.assertEqual(struct.unpack_from('<I',out[0][1])[0],1)
                self.assertEqual(self.snapshot(),before)
        for size in (0,9,11):
            out=wire.reply(self.store,self.config,self.make_unit,hangar.unit_add_body,
                           0xb567,bytes(size),'a',1)
            self.assertEqual(struct.unpack_from('<I',out[0][1])[0],1)

    def test_missing_inventory_and_gp_do_not_grant(self):
        for table in ('inventory_stack','pilot_currency','weapon_ticket'):
            with self.subTest(table=table), self.store.connection() as db:
                db.execute(f'UPDATE {table} SET '+('gp' if table=='pilot_currency' else 'quantity')+'=0')
            before=self.snapshot()
            out=self.send(ticket=80100001 if table=='weapon_ticket' else 81100001)
            self.assertEqual(struct.unpack_from('<I',out[0][1])[0],1)
            self.assertEqual(self.snapshot(),before)

    def test_serialization_and_late_failure_roll_back_every_table(self):
        for phase in ('serialize','insert','refresh'):
            with self.subTest(phase=phase):
                before=self.snapshot()
                def fail(*args):raise ValueError('synthetic failure')
                if phase=='serialize':
                    out=wire.reply(self.store,self.config,self.make_unit,fail,0xb567,
                                   struct.pack('<IIH',101010221,81100001,1),'a',1)
                elif phase=='insert':
                    with patch.object(self.store,'_insert_unit',side_effect=ValueError('synthetic insert')):
                        out=self.send()
                else:
                    out=self.send(inventory_updates=fail)
                self.assertEqual(struct.unpack_from('<I',out[0][1])[0],1)
                self.assertEqual(self.snapshot(),before)

    def test_shared_ticket_has_one_balance_and_atomic_charge(self):
        self.send(ticket=80100001)
        with self.store.connection() as db:
            self.assertEqual(db.execute('SELECT quantity FROM weapon_ticket WHERE item_id=80100001').fetchone()[0],4)
            self.assertIsNone(db.execute('SELECT 1 FROM inventory_stack WHERE item_id=80100001').fetchone())

    def test_concurrent_identical_request_on_separate_stores_charges_once(self):
        other=self.open_store()
        request=(101010221,81100001,1)
        def create(store):
            return store.develop_unit('a',1,request,self.config.recipes[request[0]],self.make_unit,hangar.unit_add_body,
                                      operation_id=100)
        with ThreadPoolExecutor(max_workers=2) as executor:
            replies=list(executor.map(create,(self.store,other)))
        self.assertEqual(replies[0],replies[1])
        self.assertEqual(self.store.gp_balance('a',1),900)
        self.assertEqual(len(self.store.units('a',1)),2)

    def test_conflicting_receipt_recipe_or_response_path_is_rejected(self):
        self.send(operation_id=100)
        before=self.snapshot()
        for op in (0xff05,0xb567):
            out=self.send(op,555121,operation_id=100)
            self.assertEqual(struct.unpack_from('<I',out[0][1])[0],1)
            self.assertEqual(self.snapshot(),before)

    def test_native_hall_integration_uses_current_store_and_real_inventory(self):
        with patch.object(fake_auth,'HANGAR_STORE',self.store), \
             patch.object(fake_auth.runtime_data,'unit_development',self.config), \
             patch.object(fake_auth.hangar_experiment,'create_catalog_unit',
                          side_effect=lambda ident,grade:self.make_unit(ident,grade)):
            out=fake_auth.hall_replies(0xb567,struct.pack('<IIH',101010221,81100001,1),'a',1)
            self.assertEqual([op for op,_ in out],[0xa832,0xa34a,0x02ee,0x090c])
            self.assertEqual(out[-1][1],struct.pack('<I',900))
            self.assertEqual(fake_auth.hall_replies(0x947e,b'', '',1),[])
            inventory=fake_auth.hall_replies(0x947e,b'','a',1)
            self.assertEqual(inventory[-1][1],struct.pack('<I',900))

    def test_inventory_native_group_limit_is_not_relaxed(self):
        extra=[('plan',i+1,i+1,1) for i in range(101)]
        with self.assertRaisesRegex(ValueError,'100-item'):
            wire.inventory_body(fake_auth.item_init_body([]),extra)

    def test_master_native_alias_development_uses_existing_stock_and_receipt(self):
        # Mapping is a transport concern; recipe/storage IDs remain unchanged.
        self.config.recipes[101010221]['tickets'][80200001] = dict(
            self.config.recipes[101010221]['tickets'][80100001])
        self.store.grant_weapon_ticket('a', 1, 80200001, 3)
        estimate = self.send(0x6921, ticket=690102010)
        self.assertEqual(estimate, [(0x129c, struct.pack('<II', 0, 100))])
        created = self.send(ticket=690102010, operation_id=70702)
        self.assertEqual(struct.unpack_from('<I', created[1][1])[0], 0)
        after = self.snapshot()
        # The old ID is the same request for receipt/replay purposes.
        self.assertEqual(self.send(ticket=80200001, operation_id=70702), created)
        self.assertEqual(self.snapshot(), after)
        with self.store.connection() as db:
            self.assertEqual(db.execute('SELECT quantity FROM weapon_ticket WHERE item_id=80200001').fetchone(), (2,))
            self.assertEqual(db.execute('SELECT count(*) FROM weapon_ticket WHERE item_id=690102010').fetchone(), (0,))

    def test_master_projection_is_shared_by_download_inventory_and_mode(self):
        self.config.items[80200001] = dict(self.config.items[80100001])
        base = fake_auth.weapon_buildup.table_body('item/item.csv', b'')
        projected = wire.table_body('item/item.csv', base, self.config, self.profiles, native_tickets=True)
        rows = [row for row in csv.reader(projected.decode().splitlines()) if row and row[0] == '690102010']
        self.assertEqual(len(rows), 1)
        extra = [('consume', 0x5000000000000002, 80200001, 3)]
        with patch.object(fake_auth, 'WEAPON_BUILDUP', True):
            inventory = fake_auth.item_init_body([(0x5000000000000002, 80200001, 3)])
        projected = wire.inventory_body(inventory, extra, native_tickets=True)
        self.assertEqual(struct.unpack_from('<I', projected, 58)[0], 1)
        self.assertEqual(struct.unpack_from('<I', projected, 70)[0], 690102010)
        with patch.object(fake_auth, 'WEAPON_BUILDUP', False):
            original = fake_auth.item_init_body([(0x5000000000000002, 80200001, 3)])
        self.assertEqual(struct.unpack_from('<I', wire.inventory_body(original, extra), 70)[0], 80200001)

    def test_runtime_missing_output_or_partial_tables_is_rejected(self):
        with self.assertRaisesRegex(ValueError,'catalog'):
            self.config.validate_profiles({})
        with closing(sqlite3.connect(':memory:')) as db, db:
            db.execute('CREATE TABLE development_item(item_id)')
            with self.assertRaisesRegex(ValueError,'incomplete'):
                data.load(db)

    def test_actual_v2_migration_is_idempotent_and_preserves_player_rows(self):
        before={k:v for k,v in self.snapshot().items() if k in ('owned_unit','unit_weapon_unlock','weapon_ticket')}
        with self.store.connection() as db:
            db.execute('DROP TABLE unit_development_job')
            db.execute('DROP TABLE inventory_stack')
            db.execute('DROP TABLE pilot_currency')
            db.execute('PRAGMA user_version=2')
        for _ in range(2):
            self.store=self.open_store()
            with self.store.connection() as db:
                self.assertEqual(db.execute('PRAGMA user_version').fetchone()[0],4)  # 2026-12-01 unit_buildup 迁移
                for table,rows in before.items():
                    self.assertEqual(list(db.execute('SELECT * FROM '+table)),rows)
                self.assertEqual(db.execute('PRAGMA integrity_check').fetchone(),('ok',))
                self.assertEqual(db.execute('PRAGMA foreign_key_check').fetchall(),[])
                self.assertEqual(db.execute('SELECT count(*) FROM inventory_stack').fetchone()[0],0)

    def test_schema_collision_aborts_migration_without_claiming_version_three(self):
        with self.store.connection() as db:
            for table in ('unit_development_job','inventory_stack','pilot_currency'):
                db.execute('DROP TABLE '+table)
            db.execute('CREATE TABLE inventory_stack(unexpected TEXT)')
            db.execute('PRAGMA user_version=2')
        with self.assertRaisesRegex(ValueError,'schema collision'):
            self.open_store()
        with self.store.connection() as db:
            self.assertEqual(db.execute('PRAGMA user_version').fetchone()[0],2)
            self.assertIsNone(db.execute("SELECT 1 FROM sqlite_schema WHERE name='pilot_currency'").fetchone())

    def test_runtime_import_is_idempotent_and_conflicting_update_rolls_back(self):
        path=Path(__file__).resolve().parents[1]/'tools/configure_unit_development.py'
        spec=importlib.util.spec_from_file_location('development_import_test',path)
        module=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        source={'source_ref':'synthetic','items':list(self.config.items.values()),'recipes':[]}
        for recipe in self.config.recipes.values():
            row=dict(recipe,output_model_id=self.profiles[recipe['output_msma_id']]['model_id'],
                     materials=[dict(item_id=i,quantity=q) for i,q in recipe['materials'].items()],
                     tickets=list(recipe['tickets'].values()))
            source['recipes'].append(row)
        destination=Path(self.temp.name)/'second-runtime.sqlite'
        with closing(sqlite3.connect(destination)) as db, db:
            db.execute('PRAGMA application_id=0x47525444')
        result=module.apply_source(destination,source,self.profiles)
        self.assertEqual(result['recipes'],2)
        self.assertEqual(module.apply_source(destination,source,self.profiles),result)
        before=destination.read_bytes()
        wrong=copy.deepcopy(source)
        wrong['recipes'][1]['gp_cost']=999
        with self.assertRaisesRegex(ValueError,'conflicting'):
            module.apply_source(destination,wrong,self.profiles)
        self.assertEqual(destination.read_bytes(),before)
        with closing(sqlite3.connect(destination)) as db:
            config=data.load(db)
        self.assertEqual(wire.table_body('item/msma_plan.csv',b'',config),
                         wire.table_body('item/msma_plan.csv',b'',self.config))
        corrected=copy.deepcopy(source)
        corrected['items'][0]['icon_resource_id']=7654321
        result=module.correct_item_icons(destination,corrected,self.profiles)
        self.assertEqual(len(result['icon_corrections']),1)
        self.assertEqual(module.correct_item_icons(destination,corrected,self.profiles),{'icon_corrections':[]})
        module.apply_source(destination,corrected,self.profiles)
        before=destination.read_bytes()
        wrong=copy.deepcopy(corrected)
        wrong['items'][0]['icon_resource_id']=1234567
        wrong['recipes'][0]['gp_cost']=999
        with self.assertRaisesRegex(ValueError,'unrelated recipe'):
            module.correct_item_icons(destination,wrong,self.profiles)
        self.assertEqual(destination.read_bytes(),before)

    def test_disabled_unmapped_sample_is_reported_and_never_guessed(self):
        path=Path(__file__).resolve().parents[1]/'tools/configure_unit_development.py'
        spec=importlib.util.spec_from_file_location('development_disabled_test',path)
        module=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        source={'source_ref':'synthetic','items':[], 'recipes':[
            {'plan_id':7,'enabled':False,'blocked_reason':'ambiguous catalog identity'}]}
        result=module.compile_source(source,{})
        self.assertEqual(result['recipes'],[])
        self.assertEqual(result['blocked'],[{'plan_id':7,'reason':'ambiguous catalog identity'}])

    def test_native_inventory_group_placement_and_balances_after_development(self):
        with patch.object(fake_auth,'HANGAR_STORE',self.store):
            out=self.send(inventory_updates=lambda db,pid:fake_auth.development_updates(db,pid,self.config))
        body=next(b for op,b in out if op==0x02ee)
        offset=32
        groups=[]
        for _ in range(4):
            count=struct.unpack_from('<I',body,offset)[0];offset+=4
            entries=[struct.unpack_from('<QIIIH',body,offset+i*22) for i in range(count)]
            offset+=count*22;groups.append({e[1]:e[-1] for e in entries})
        self.assertEqual(groups[3],{101010221:4,555121:5})
        self.assertEqual(groups[0][6001],4)
        self.assertEqual(groups[0][6002],3)
        self.assertEqual(groups[1][81100001],4)
        self.assertNotIn(101010221,groups[0])
        self.assertNotIn(101010221,groups[1])

    def test_replayed_creation_refreshes_current_balance_without_charging_again(self):
        with patch.object(fake_auth,'HANGAR_STORE',self.store):
            updates=lambda db,pid:fake_auth.development_updates(db,pid,self.config)
            first=self.send(inventory_updates=updates,operation_id=100)
            self.store.grant_gp('a',1,5)
            replay=self.send(inventory_updates=updates,operation_id=100)
        self.assertEqual(first[:2],replay[:2])
        self.assertEqual(replay[-1],(0x090c,struct.pack('<I',905)))
        self.assertEqual(self.store.gp_balance('a',1),905)

    def test_explicit_test_bundle_is_atomic_and_never_granted_at_login(self):
        before=self.snapshot()
        with self.assertRaisesRegex(ValueError,'unknown'):
            self.store.grant_development_bundle('a',1,{6001:2,999:1},100,self.config)
        self.assertEqual(self.snapshot(),before)
        result=self.store.grant_development_bundle('a',1,{6001:2},100,self.config)
        self.assertEqual(result,{'items':{6001:7},'gp':1100})

    def test_native_direct_requests_finish_without_optional_complete_message(self):
        def native(plan, token):
            return wire.reply(self.store,self.config,self.make_unit,hangar.unit_add_body,
                              0xb567,struct.pack('<IIH',plan,81100001,1),'a',1,operation_id=token)
        first=native(101010221,100001)
        second=native(555121,100002)
        self.assertEqual(struct.unpack_from('<I',second[1][1])[0],0)
        self.assertEqual(native(101010221,100001),first)
        self.assertEqual(len(self.store.units('a',1)),3)
        self.assertEqual(self.store.gp_balance('a',1),830)

    def test_native_two_direct_commands_do_not_wait_for_ff05(self):
        self.send()
        # Receipt left by the first deployed build: unit and costs already
        # committed, but its state incorrectly awaited an optional opcode.
        with self.store.connection() as db:
            db.execute("UPDATE unit_development_job SET state='awaiting_complete'")
        second=self.send(plan=555121)
        result=next(body for op,body in second if op==0xa34a)
        self.assertEqual(struct.unpack_from('<I',result)[0],0)
        self.assertEqual(self.store.gp_balance('a',1),830)
        self.assertEqual(len(self.store.units('a',1)),3)
        with self.store.connection() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM unit_development_job WHERE state='awaiting_complete'").fetchone()[0],0)

    def test_plan_material_columns_match_native_559a20_reader(self):
        rows=list(csv.reader(io.StringIO(wire.table_body('item/msma_plan.csv',b'',self.config).decode())))
        for row in rows:
            recipe=self.config.recipes[int(row[0])]
            decoded={int(row[item]):int(row[quantity]) for item,quantity in
                     ((13,15),(16,18),(19,21),(22,24),(25,27),(28,30)) if int(row[item])}
            self.assertEqual(decoded,recipe['materials'])

    def test_experimental_blueprints_use_shipped_silver_and_gold_backgrounds(self):
        source=json.loads((Path(__file__).parent/'reference/unit_development_experiment.json').read_text(encoding='utf-8'))
        items={item['item_id']:item for item in source['items']}
        for recipe in source['recipes']:
            # Resource IDs below are verified native art keys, unrelated to
            # the synthetic output msma ID or the blueprint's numeric suffix.
            art={('silver',False):101010111,('gold',False):101010121,
                 ('silver',True):201010111,('gold',True):201010121}
            zeon=recipe['plan_id'] in (121080111,121080121)
            self.assertEqual(items[recipe['blueprint_item_id']]['icon_resource_id'],
                             art[recipe['blueprint_grade'],zeon])

    def test_gold_and_silver_have_distinct_native_rarity_templates(self):
        silver=self.make_unit(3001,'silver')
        gold=self.make_unit(3001,'gold')
        silver_id=struct.unpack_from('<I',hangar.unit_wire(silver),8)[0]
        gold_id=struct.unpack_from('<I',hangar.unit_wire(gold),8)[0]
        # 7BD0D0 selects the nameplate from the settings row's +178.
        # One shared template cannot represent both stored grades.
        self.assertNotEqual(silver_id,gold_id)

    def test_native_silver_weapon_group_excludes_all_gold_only_definitions(self):
        # Exercise both normalized metadata and the existing raw catalog flag.
        self.profiles[900302]['weapons'][1].pop('gold_only')
        self.profiles[900302]['weapons'][1]['attributes']={'是否金限':'1'}
        rows=[]
        for canonical,profile in self.profiles.items():
            for weapon in profile['weapons']:
                row=[0]*29;row[0],row[2]=canonical,weapon['item_id'];rows.append(row)
        raw=runtime_data.unit_client_variants.project_table('msma/msma_weapon_set.csv',wire._csv(rows),self.profiles)
        groups={}
        for row in csv.reader(io.StringIO(raw.decode())):
            groups.setdefault(int(row[0]),set()).add(int(row[2]))
        for canonical,profile in self.profiles.items():
            for grade in ('silver','gold'):
                native=runtime_data.unit_client_variants.client_id(canonical,grade)
                expected={w['item_id'] for w in profile['weapons']} if grade=='gold' else {profile['weapons'][0]['item_id']}
                self.assertEqual(groups.get(native),expected)

    def test_unmapped_rank_one_groups_are_filtered_and_unknown_metadata_rejected(self):
        rows=[]
        for weapon in self.profiles[3001]['weapons']:
            row=[0]*29;row[0],row[2]=3001,weapon['item_id'];rows.append(row)
        # Only the other unit has variants, so this remains the generator's
        # legacy RANK1 template. Its silver list must still be filtered.
        variants=unit_client_variants.Variants(tuple(r for r in runtime_data.unit_client_variants.rows if r['catalog_msma_id']==900302))
        raw=variants.project_table('msma/msma_weapon_set.csv',wire._csv(rows),self.profiles)
        self.assertEqual({int(r[2]) for r in csv.reader(io.StringIO(raw.decode()))},{9101})
        rows[0][2]=999999
        with self.assertRaisesRegex(ValueError,'unknown catalog weapon'):
            variants.project_table('msma/msma_weapon_set.csv',wire._csv(rows),self.profiles)

    def test_legacy_preview_population_also_respects_gold_eligibility(self):
        gm=fake_auth.hangar_experiment
        weapons=[dict(w,msma_id=gm.MSMA_ID) for w in self.profiles[3001]['weapons']]
        with patch.object(gm,'_catalog_gm',('synthetic',200,weapons)),patch.object(gm,'_catalog_preview',True):
            for grade,expected in (('silver',{9101}),('gold',{9101,9102})):
                unit=dict(uniqid=999,msma_id=gm.MSMA_ID,blueprint_grade=grade,
                          weapons=[{'item_id':9101,'db_index':0}],equipped_weapons=[9101,0,0])
                upgraded=gm.upgrade_unarmed_unit(unit)
                self.assertEqual({w['item_id'] for w in upgraded['weapons']},expected)

    def test_variants_share_catalog_assets_and_match_every_native_projection(self):
        rows=[]
        for canonical,profile in self.profiles.items():
            row=['0']*92
            row[0],row[1],row[4],row[38]=canonical,profile['model_id'],'RANK1',canonical
            rows.append(row)
        body=wire._csv(rows)
        actual=wire.table_body('msma/msma_settings.csv',body,self.config,self.profiles)
        settings={int(r[0]):r for r in csv.reader(io.StringIO(actual.decode()))}
        plans={int(r[0]):r for r in csv.reader(io.StringIO(wire.table_body('item/msma_plan.csv',b'',self.config).decode()))}
        items={int(r[0]):r for r in csv.reader(io.StringIO(wire.table_body('item/item.csv',b'',self.config,self.profiles).decode()))}
        for recipe in self.config.recipes.values():
            canonical,grade=recipe['output_msma_id'],recipe['blueprint_grade']
            native=runtime_data.unit_client_variants.client_id(canonical,grade)
            unit=self.make_unit(canonical,grade)
            self.assertEqual(struct.unpack_from('<I',hangar.unit_wire(unit),8)[0],native)
            self.assertEqual(struct.unpack_from('<I',local_battle.spawn_unit_body(unit,0),8)[0],native)
            self.assertEqual(int(plans[recipe['plan_id']][5]),native)
            self.assertEqual(settings[native][4],{'silver':'RANK1','gold':'RANK2'}[grade])
            self.assertEqual(int(settings[native][1]),self.profiles[canonical]['model_id'])
            self.assertEqual(int(settings[native][38]),native)
            self.assertEqual(items[native][4],'MS')
            self.assertEqual(runtime_data.unit_client_variants.canonical_id(native),canonical)
        self.assertEqual(wire.table_body('msma/msma_model.csv',b'model unchanged',self.config),b'model unchanged')

    def test_missing_grade_or_conflicting_variant_fails_explicitly(self):
        unit=self.make_unit(3001,'gold');unit.pop('blueprint_grade')
        with self.assertRaisesRegex(ValueError,'missing native grade'):
            hangar.unit_wire(unit)
        rows=list(runtime_data.unit_client_variants.rows)
        for change in ({'client_msma_id':900302},{'native_rank':'RANK1'}):
            bad=[dict(r,**change) if r['catalog_msma_id']==3001 and r['blueprint_grade']=='gold' else r for r in rows]
            with self.assertRaises(ValueError):
                unit_client_variants.Variants(tuple(bad)).validate(self.profiles)
        with self.assertRaisesRegex(ValueError,'collides'):
            runtime_data.unit_client_variants.validate(self.profiles,reserved={721002})

    def test_old_receipt_rebuilds_native_presentation_without_recharging(self):
        current=runtime_data.unit_client_variants
        with patch.object(runtime_data,'unit_client_variants',unit_client_variants.EMPTY):
            original=self.send(operation_id=777)
        self.assertEqual(struct.unpack_from('<I',original[0][1],8)[0],3001)
        replay=self.send(operation_id=777)
        self.assertEqual(struct.unpack_from('<I',replay[0][1],8)[0],current.client_id(3001,'gold'))
        self.assertEqual(original[1:],replay[1:])
        self.assertEqual(self.store.gp_balance('a',1),900)
        self.assertEqual(len(self.store.units('a',1)),2)

    def test_variant_migration_repeat_and_collision_rollback(self):
        path=Path(__file__).resolve().parents[1]/'tools/configure_unit_variants.py'
        spec=importlib.util.spec_from_file_location('variant_import_test',path)
        module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
        source={'source_ref':'synthetic','variants':[
            {k:v for k,v in r.items() if k!='source_ref'} for r in runtime_data.unit_client_variants.rows]}
        self.assertEqual(module.apply_source(self.runtime,source,self.profiles),{'variants':4,'player_changes':0})
        self.assertEqual(module.apply_source(self.runtime,source,self.profiles),{'variants':4,'player_changes':0})
        before=self.runtime.read_bytes()
        wrong=copy.deepcopy(source);wrong['variants'][1]['client_msma_id']=123456
        with self.assertRaisesRegex(ValueError,'conflicting'):
            module.apply_source(self.runtime,wrong,self.profiles)
        self.assertEqual(self.runtime.read_bytes(),before)
        with closing(sqlite3.connect(self.runtime)) as db:
            self.assertEqual(len(unit_client_variants.load(db).rows),4)
            self.assertEqual(db.execute('PRAGMA integrity_check').fetchone(),('ok',))

    def test_native_estimate_then_complete_is_an_alternative_creation_path(self):
        self.send(0x6921)
        out=wire.reply(self.store,self.config,self.make_unit,hangar.unit_add_body,
                       0xff05,struct.pack('<IIH',101010221,81100001,1),'a',1,operation_id=100003)
        self.assertEqual([op for op,_ in out],[0xa832,0x55c6])
        self.assertEqual(struct.unpack_from('<I',out[1][1])[0],0)


if __name__ == '__main__':
    unittest.main()
