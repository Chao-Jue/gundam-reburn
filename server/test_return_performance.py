"""Stored return ratings drive native WARP and server timers together."""
import csv,gzip,io,sqlite3,tempfile,struct,unittest,json
from contextlib import closing
from pathlib import Path
from unittest.mock import patch
import runtime_data,hangar_experiment as h
import test_emergency_return as fixtures

class ReturnPerformanceTest(unittest.TestCase):
 def setUp(self):
  # This suite checks the raw-catalog contract without the later approved
  # owner overlay; overlay priority is covered by OwnerUnitBalanceTest.
  import unit_balance_overrides
  self.enterContext(patch.object(runtime_data,'current_unit_balance_overrides',return_value=unit_balance_overrides.Configuration()))
  keys=('_runtime_db','_runtime_documents','weapon_presentation','unit_development','unit_client_variants','native_template_reserved','weapon_inventory_policy')
  saved={k:getattr(runtime_data,k)for k in keys};p=patch.multiple(runtime_data,**saved);p.start();self.addCleanup(p.stop)
  self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.addCleanup(h.configure_catalog,None)
  root=Path(__file__).resolve().parent
  self.catalog=Path(self.tmp.name)/'catalog.sqlite';self.catalog.write_bytes(gzip.decompress((root/'data/seeds/unit_catalog.sqlite.gz').read_bytes()))
  runtime_data.configure_runtime(root/'data/seeds/runtime.sqlite');h.configure_catalog(self.catalog,require_factions=True)

 def test_raw_rating_is_preserved_and_per_unit_warp_is_derived(self):
  rows={r[1]:r for r in csv.reader(io.StringIO(h.table_body('msma/msma_battle_detail.csv',include_all=True).decode()))if r and r[0]=='WARP_TIME'}
  profiles=h.development_profiles()
  for ident,key,rating,seconds in((777001,'GM_REF_WARP_TIME',682,10),(777002,'ZAKU_REF_WARP_TIME',591,12),(800645,'CAT_800645_WARP_TIME',636,11),(800658,'CAT_800658_WARP_TIME',909,5)):
   with self.subTest(unit=ident):
    self.assertEqual(profiles[ident].get('return_performance'),rating)
    self.assertEqual(int(rows[key][2]),seconds)

 def test_non_gm_return_uses_the_same_derived_time_and_keeps_deadline(self):
  for ident,seconds in((800645,11),(800658,5),(777002,12)):
   f=fixtures.EmergencyReturnTest();f.setUp();f.unit['msma_id']=ident
   with self.subTest(unit=ident):
    packets=f.request();self.assertEqual(packets,[(0xFEBB,struct.pack('<iIHI',0,0,1,seconds*1000))])
    deadline=f.room.return_at;f.now+=1
    self.assertEqual(struct.unpack('<iIHI',f.request()[0][1])[-1],(seconds-1)*1000)
    self.assertEqual(f.room.return_at,deadline)

 def test_changing_only_stored_ratings_changes_generated_time_and_backend(self):
  with closing(sqlite3.connect(self.catalog))as db,db:
   for source,rating in((645,909),(658,682)):
    original=json.loads(db.execute('SELECT payload FROM source_row WHERE id=?',(source,)).fetchone()[0])
    updated=dict(original,紧急返回性能=rating)
    self.assertEqual({k:v for k,v in updated.items()if k!='紧急返回性能'},
                     {k:v for k,v in original.items()if k!='紧急返回性能'})
    db.execute('UPDATE source_row SET payload=? WHERE id=?',(json.dumps(updated,ensure_ascii=False),source))
  h.configure_catalog(self.catalog,require_factions=True)
  rows={r[1]:r for r in csv.reader(io.StringIO(h.table_body('msma/msma_battle_detail.csv',include_all=True).decode()))if r and r[0]=='WARP_TIME'}
  for ident,seconds in((800645,5),(800658,10)):
   self.assertEqual(rows[f'CAT_{ident}_WARP_TIME'][2],str(seconds))
   f=fixtures.EmergencyReturnTest();f.setUp();f.unit['msma_id']=ident
   self.assertEqual(struct.unpack('<iIHI',f.request()[0][1])[-1],seconds*1000)

class ReturnTimingRulesTest(unittest.TestCase):
 def test_normal_branch_anchors_boundaries_and_unquantized_value(self):
  from return_performance import timing
  from fractions import Fraction
  for rating,seconds in((0,25),(1136,0),(1000,3),(818,7),(500,14),(364,17),(315,18)):
   self.assertEqual(timing(rating).seconds,seconds)
   self.assertEqual(timing(rating).performance,rating)
   self.assertEqual(timing(rating).milliseconds,seconds*1000)
  self.assertEqual(timing(315).unquantized_seconds,Fraction(1807,100))
  for bad in(None,True,-1,1137,'682',682.0):
   with self.assertRaises(ValueError):timing(bad)

 def test_two_synthetic_units_change_both_table_and_timer_without_using_time_cap(self):
  import catalog_units
  for ident,rating,seconds in((840123,909,5),(850321,591,12)):
   profile=dict(time=777,cost=200,hp=3000,speed=1000,capacity=1000,cooling=200,return_performance=rating)
   row=list(catalog_units.detail_rows([('WARP_TIME',10)],{ident:profile}))[0]
   self.assertEqual(row,('WARP_TIME',f'CAT_{ident}_WARP_TIME',seconds))
   f=fixtures.EmergencyReturnTest();f.setUp();f.unit['msma_id']=ident
   with patch.object(h,'_catalog_units',{ident:profile}):
    self.assertEqual(struct.unpack('<iIHI',f.request()[0][1])[-1],seconds*1000)

 def test_missing_rating_and_unknown_unit_are_rejected_without_ten_second_fallback(self):
  import catalog_units
  p=dict(time=10,cost=200,hp=3000,speed=1000,capacity=1000,cooling=200)
  with self.assertRaises(ValueError):list(catalog_units.detail_rows([('WARP_TIME',10)],{840123:p}))
  for ident,profiles in((840123,{840123:p}),(850321,{})):
   f=fixtures.EmergencyReturnTest();f.setUp();f.unit['msma_id']=ident
   with patch.object(h,'_catalog_units',profiles):
    self.assertLess(struct.unpack_from('<i',f.request()[0][1])[0],0)
    self.assertIsNone(f.room.return_at)

if __name__=='__main__':unittest.main()
