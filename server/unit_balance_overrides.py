"""Explicit owner-approved unit/weapon numbers, separate from raw source rows."""
import copy
import hashlib
import json
import math
import re
import weapon_enhancement_policy

DOCUMENT='unit_balance_overrides'
VERSION='unit-balance-overrides-v1'
STAT_FIELDS={'hp','speed','capacity','cooling','payload','return_performance','cost','time'}
ATTRIBUTE_FIELDS={'重量','弹数','倒地值','威力','回复力','射程距离','装填性能','集弹性能','锁定','连射速度','效果范围','效果时间','运行时间','耐久力'}


def identity(value):
    if type(value)is not int or not 0<value<=0x7fffffff:raise ValueError('invalid balance identity')
    return value


class Configuration:
    def __init__(self,document=None):
        self._document=copy.deepcopy(document);self.units={};self.digest=None
        if document is None:return
        if (not isinstance(document,dict)or set(document)!={'version','units'}or document['version']!=VERSION
                or not isinstance(document['units'],list)or not 1<=len(document['units'])<=4096):
            raise ValueError('invalid unit balance document')
        items=set()
        for unit in document['units']:
            if not isinstance(unit,dict)or set(unit)!={'msma_id','model_id','source_ref','source_sha256','stats','weapons'}:
                raise ValueError('invalid balance unit fields')
            ident=identity(unit['msma_id']);identity(unit['model_id'])
            if ident in self.units:raise ValueError('duplicate balance unit')
            if not isinstance(unit['source_ref'],str)or not unit['source_ref'].strip():raise ValueError('balance source missing')
            if not isinstance(unit['source_sha256'],str)or not re.fullmatch('[0-9a-f]{64}',unit['source_sha256']):
                raise ValueError('balance source hash invalid')
            stats=unit['stats']
            if not isinstance(stats,dict)or not stats or set(stats)-STAT_FIELDS:raise ValueError('invalid balance stats')
            for key,value in stats.items():
                if type(value)is not int or not(0<=value<=1136 if key=='return_performance'else 0<value<=65535):
                    raise ValueError('invalid unit performance value')
            if not isinstance(unit['weapons'],list):raise ValueError('invalid balance weapon list')
            for weapon in unit['weapons']:
                if not isinstance(weapon,dict)or set(weapon)!={'item_id','name','attributes','enhancement'}:
                    raise ValueError('invalid balance weapon fields')
                item=identity(weapon['item_id'])
                if item in items:raise ValueError('duplicate balance weapon')
                items.add(item)
                if not isinstance(weapon['name'],str)or not weapon['name']:raise ValueError('balance weapon name missing')
                attrs=weapon['attributes']
                if not isinstance(attrs,dict)or set(attrs)-ATTRIBUTE_FIELDS:raise ValueError('unsupported numerical attribute')
                for key,value in attrs.items():
                    if key=='弹数':
                        if not isinstance(value,str)or not re.fullmatch(r'[0-9]+/[0-9]+',value):raise ValueError('invalid approved ammo')
                    elif type(value)not in(int,float)or not math.isfinite(value)or not 0<=value<=0x7fffffff:
                        raise ValueError('invalid approved attribute')
                weapon_enhancement_policy.validate_overrides(weapon['enhancement'],attrs)
            self.units[ident]=copy.deepcopy(unit)
        self.digest=hashlib.sha256(json.dumps(document,sort_keys=True,separators=(',',':'),allow_nan=False).encode()).hexdigest()

    def document(self):return copy.deepcopy(self._document)

    def apply(self,profiles):
        for ident,row in self.units.items():
            target=profiles.get(ident)
            if target is None or target.get('model_id')!=row['model_id']:raise ValueError('balance unit/model ownership mismatch')
            target.update(row['stats']);weapons={w['item_id']:w for w in target.get('weapons',())}
            for incoming in row['weapons']:
                weapon=weapons.get(incoming['item_id'])
                if weapon is None or weapon['name']!=incoming['name']or weapon.get('msma_id',ident)!=ident:
                    raise ValueError('balance weapon ownership/name mismatch')
                weapon['attributes'].update(copy.deepcopy(incoming['attributes']))
                if incoming['enhancement']:
                    weapon['attributes']['enhancement_overrides']=copy.deepcopy(incoming['enhancement'])
        return profiles
