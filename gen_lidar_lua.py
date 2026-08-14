# -*- coding: utf-8 -*-
"""
通用雷达协议 Lua Dissector 生成器 (Wireshark) —— 命令行驱动

用途：
    在命令行中附带一份协议表格(xlsx 或 csv)的路径，自动识别其字段布局，
    生成一个 Wireshark Lua dissector 文件。放进 Wireshark plugins 目录即可解析。

特点：
    - 不再在 py 内部预设 CONFIG，改为运行时传入表格路径。
    - 列布局(字段名列/长度列/说明列/数据起始行)自动推断。
    - 帧头字段自动从首个字段的说明中提取，实现【端口无关】的启发式识别。
    - 线性字段表逐行读取(MSOP/DIFOP 均按线性表处理，含重复 block 的表一笔带过)。

运行：
    python3 gen_lidar_lua.py <表格路径.xlsx|.csv> [-o 输出.lua] [--name 协议名] [--port N]
    示例：
        python3 gen_lidar_lua.py difop.xlsx
        python3 gen_lidar_lua.py difop.csv -o difop.lua --name RS-DIFOP --port 7788
"""

import argparse
import csv
import json
import os
import re
import sys

import openpyxl


# ============================ 生成器核心 ============================

def col(row, idx):
    """安全取单元格并转 str，越界或 None 返回 ''。"""
    if idx is None or idx >= len(row):
        return ''
    v = row[idx]
    return '' if v is None else str(v).strip()


def to_int(s):
    try:
        return int(float(s))
    except (ValueError, TypeError):
        return None


def lua_str(s):
    s = s.replace('\\', '\\\\').replace('"', '\\"')
    s = s.replace('\n', ' ').replace('\r', ' ')
    return s


def guess_type(name, length):
    """按字段名关键词 + 长度推断 Wireshark 字段类型。返回 (proto_type, base_or_None)。"""
    n = name.lower()
    if length == 4 and any(k in name for k in ('IP源地址', 'IP目标地址', '源地址', '目标地址', '子网掩码', '网关')):
        return ('ipv4', None)
    if length == 6 and ('mac' in n or 'MAC' in name):
        return ('ether', None)
    if length == 4 and ('q_' in n or name in ('pitch', 'yaw', 'row', 'x', 'y', 'z')):
        return ('float', None)
    if length == 1:
        return ('uint8', 'base.DEC')
    if length == 2:
        return ('uint16', 'base.DEC')
    if length == 4:
        return ('uint32', 'base.DEC')
    return ('bytes', None)


# 规范JSON字段类型 -> (lua_proto_type, base)。未知/缺省返回 (None,None) 触发启发式。
def _norm_type_to_lua(norm_type, length):
    """把规范化 type(uint/int/float/ipv4/ether/bytes) 映射为 Wireshark 类型。"""
    if not norm_type:
        return (None, None)
    t = str(norm_type).strip().lower()
    if t in ('ipv4', 'ip'):
        return ('ipv4', None)
    if t in ('ether', 'mac'):
        return ('ether', None)
    if t == 'float':
        return ('float', None)
    if t == 'bytes':
        return ('bytes', None)
    if t in ('uint', 'int'):
        signed = t == 'int'
        if length == 1:
            return ('int8' if signed else 'uint8', 'base.DEC')
        if length == 2:
            return ('int16' if signed else 'uint16', 'base.DEC')
        if length == 4:
            return ('int32' if signed else 'uint32', 'base.DEC')
        # 其它长度当 bytes 处理
        return ('bytes', None)
    return (None, None)


# 枚举提取：从 desc 中识别 "键:含义" 序列。容错分隔符与全/半角冒号。
_ENUM_KEY = r'(0x[0-9a-fA-F]+|\d+)\s*(?::|：|=|->)\s*'
_ENUM_ITER = re.compile(_ENUM_KEY)


def parse_enum(desc):
    """
    尝试从 desc 提取枚举表，返回 {int_value: label_str}；无法识别返回 None。
    支持写法示例：
        "0x01:RS-Helios 0x02:RS-Robin" / "0：off 1：on" / "0x10：airy"(单键也认)
    含义取到下一个键或字符串结尾；至少需 1 个有效键(键+分隔符+非空含义)。
    """
    if not desc:
        return None
    matches = list(_ENUM_ITER.finditer(desc))
    if len(matches) < 1:
        return None
    enum = {}
    for i, m in enumerate(matches):
        key_raw = m.group(1)
        try:
            key = int(key_raw, 16) if key_raw.lower().startswith('0x') else int(key_raw)
        except ValueError:
            continue
        val_start = m.end()
        val_end = matches[i + 1].start() if i + 1 < len(matches) else len(desc)
        label = desc[val_start:val_end].strip().strip(',;，；、').strip()
        if not label:
            continue
        # 含义若以"数字("开头(如 "0(dist)…")多为"字节位置说明"而非枚举含义，拒绝整个候选。
        # 但形如 "48线"(数字紧跟中文/字母)是合法枚举含义，需保留。
        if re.match(r'^\s*\d+\s*[（(]', label):
            return None
        # 单键时，含义若还是纯数字/区间(如 "0-359")则大概率不是枚举，忽略。
        if len(matches) == 1 and re.fullmatch(r'[0-9\.\-~/ ]+', label):
            continue
        # 截断过长的单项含义，避免标题又变冗长
        label = label[:24]
        enum[key] = label
    return enum if len(enum) >= 1 else None


def enum_to_lua(enum):
    """{1:'on',0:'off'} 或 {'0x1':'on'} -> '{ [1] = "on", [0] = "off" }'。
    key 兼容 int 或字符串(含 0x 前缀)，非法 key 跳过。"""
    parts = []
    for k, v in enum.items():
        if isinstance(k, int):
            ik = k
        else:
            s = str(k).strip()
            try:
                ik = int(s, 16) if s.lower().startswith('0x') else int(s)
            except ValueError:
                continue
        parts.append('[%d] = "%s"' % (ik, lua_str(str(v))))
    return '{ ' + ', '.join(parts) + ' }'


def bits_mask(hi, lo):
    """由高/低位下标(含端点, 0 为最低位)计算掩码整数。如 hi=3,lo=0 -> 0xF。"""
    return ((1 << (hi - lo + 1)) - 1) << lo


# 英文缩写字段名 -> 中文，覆盖常见 MSOP/DIFOP 字段。命中则显示中文，未命中保留原名。
# 键统一小写匹配。可持续补充以复用到后续雷达。
_ZH_NAME = {
    'pkt_head': '帧头',
    'pkthead': '帧头',
    'header': '帧头',
    'rev': '预留',
    'rev0': '预留0',
    'rev1': '预留1(线序号)',
    'rev2': '预留2',
    'rev3': '预留3',
    'rev4': '预留4',
    'pktcnt_toptobot': '包计数(顶到底)',
    'pktcnt_bottops': '包计数(底到顶)',
    'data_type': '数据类型',
    'data_ide': '数据标识',
    'timestamp': '时间戳',
    'lidar_type': '雷达类型',
    'lidar_model': '雷达型号',
    'rx_temp': '接收温度',
    'topboard_temp': '顶板温度',
    'tails': '帧尾',
    'tail': '帧尾',
    'azimuth': '水平角',
    'channel': '通道',
    'distance': '距离',
    'reflectivity': '反射率',
    'data block': '数据块',
    'data blcok': '数据块',
}


def zh_name(name):
    """把英文缩写字段名翻译为中文；未命中返回原名。整名命中或去数字后缀命中。"""
    if not name:
        return name
    key = name.strip().lower()
    if key in _ZH_NAME:
        return _ZH_NAME[key]
    # 去掉末尾数字/空格再试(如 "data blcok 1" -> "data blcok"，并把序号补回中文)
    m = re.match(r'^(.*?)[\s_]*(\d+)$', key)
    if m:
        base, num = m.group(1).strip(), m.group(2)
        if base in _ZH_NAME:
            return '%s%s' % (_ZH_NAME[base], num)
    return name


class LuaBuilder:
    """收集 ProtoField 声明并生成 dissector 主体。字段 abbr 前缀区分协议避免冲突。"""

    def __init__(self, proto_var, proto_abbr):
        self.proto_var = proto_var      # lua 变量名, e.g. difop_proto
        self.proto_abbr = proto_abbr    # 字段 abbr 前缀, e.g. difop
        self.pf_decls = []              # ProtoField 声明行
        self.pf_names = []              # ProtoField 变量名(用于注册)
        self._n = 0

    def add_field(self, name, length, desc='', meta=None):
        """
        注册一个 ProtoField，返回其变量名与类型。
        标题仅使用字段名(不拼备注)；若 desc 能解析出枚举，则为整型字段挂 valuestring。
        meta(来自规范JSON)可显式覆盖: type/enum/zh。缺省则回退启发式(guess_type/parse_enum)。
        若 meta.bits 存在(整型字段的位域定义)，同时注册各位域子 ProtoField，
        返回值第三项为位域子字段列表 [(var, hi, lo), ...]，供 build_dissector 挂到字段子树。
        """
        meta = meta or {}
        sid = '%s_f%03d' % (self.proto_abbr, self._n)
        self._n += 1
        # 类型：优先用 meta.type(规范化字段类型 -> lua类型)，否则启发式。
        t, base = _norm_type_to_lua(meta.get('type'), length)
        if t is None:
            t, base = guess_type(name, length)
        # 中文名：优先 meta.zh，否则英->中词典。
        disp = meta.get('zh') or zh_name(name)
        label = lua_str(disp)
        abbr = '%s.f%03d' % (self.proto_abbr, self._n - 1)
        # 位域：仅整型字段生效。给了 bits 就不再解析字段级枚举(二者互斥)。
        bit_fields = self._add_bits(sid, abbr, t, base, meta.get('bits')) \
            if t in ('uint8', 'uint16', 'uint32') else []
        # 枚举：优先 meta.enum(dict)，否则从 desc 解析(仅整型)。有 bits 时跳过。
        enum = None
        if t in ('uint8', 'uint16', 'uint32') and not bit_fields:
            if isinstance(meta.get('enum'), dict) and meta['enum']:
                enum = {str(k): str(v) for k, v in meta['enum'].items()}
            else:
                enum = parse_enum(desc)
        if t == 'float':
            decl = 'local pf_%s = ProtoField.float("%s", "%s")' % (sid, abbr, label)
        elif t == 'bytes':
            decl = 'local pf_%s = ProtoField.bytes("%s", "%s")' % (sid, abbr, label)
        elif t in ('ipv4', 'ether'):
            decl = 'local pf_%s = ProtoField.%s("%s", "%s")' % (sid, t, abbr, label)
        elif enum:
            decl = 'local pf_%s = ProtoField.%s("%s", "%s", %s, %s)' % (
                sid, t, abbr, label, base, enum_to_lua(enum))
        else:
            decl = 'local pf_%s = ProtoField.%s("%s", "%s", %s)' % (sid, t, abbr, label, base)
        self.pf_decls.append(decl)
        self.pf_names.append('pf_' + sid)
        return 'pf_' + sid, t, bit_fields

    def _add_bits(self, parent_sid, parent_abbr, t, base, bits):
        """为父整型字段的每个位域注册子 ProtoField(带 mask)。
        返回 [(var, hi, lo), ...]；bits 非法/为空返回 []。子字段类型与父同(整型)。"""
        if not isinstance(bits, list) or not bits:
            return []
        out = []
        for bi, b in enumerate(bits):
            if not isinstance(b, dict):
                continue
            hi, lo = b.get('hi'), b.get('lo')
            if not isinstance(hi, int) or not isinstance(lo, int) or lo > hi or lo < 0:
                continue
            bsid = '%s_b%02d' % (parent_sid, bi)
            babbr = '%s.b%02d' % (parent_abbr, bi)
            zh = b.get('zh') or ('bit%d' % lo if hi == lo else 'bit[%d:%d]' % (hi, lo))
            blabel = lua_str(str(zh))
            mask = '0x%X' % bits_mask(hi, lo)
            benum = b.get('enum')
            if isinstance(benum, dict) and benum:
                emap = {str(k): str(v) for k, v in benum.items()}
                decl = 'local pf_%s = ProtoField.%s("%s", "%s", %s, %s, %s)' % (
                    bsid, t, babbr, blabel, base, enum_to_lua(emap), mask)
            else:
                decl = 'local pf_%s = ProtoField.%s("%s", "%s", %s, nil, %s)' % (
                    bsid, t, babbr, blabel, base, mask)
            self.pf_decls.append(decl)
            self.pf_names.append('pf_' + bsid)
            out.append(('pf_' + bsid, hi, lo))
        return out

    def fields_reg_line(self):
        return '%s.fields = { %s }' % (self.proto_var, ', '.join(self.pf_names))


# ---------------------- 表加载：xlsx / csv ----------------------

def load_tables(path):
    """
    读取表格文件，返回 [(sheet_name, rows), ...]。
    - xlsx: 每个 sheet 为一张表(支持 MSOP+DIFOP 合并表)。
    - csv : 单张表，sheet_name 用文件名。
    rows 为二维列表(每行是单元格值列表)。
    """
    ext = os.path.splitext(path)[1].lower()
    if ext in ('.xlsx', '.xlsm'):
        wb = openpyxl.load_workbook(path, data_only=True)
        tables = []
        for sn in wb.sheetnames:
            ws = wb[sn]
            rows = [list(r) for r in ws.iter_rows(values_only=True)]
            tables.append((sn, rows))
        return tables
    if ext == '.csv':
        rows = []
        with open(path, newline='', encoding='utf-8-sig') as f:
            for r in csv.reader(f):
                rows.append(list(r))
        name = os.path.splitext(os.path.basename(path))[0]
        return [(name, rows)]
    raise SystemExit('不支持的表格格式: %s (仅支持 .xlsx / .csv)' % ext)


# ---------------------- 表头列自动识别 ----------------------

# 各语义列的关键词(小写匹配)。按优先级排列：靠前的关键词优先命中。
_NAME_KEYS = ('name', '名称', '信息', 'signal', 'field', '字段', '内容', '项目', 'item', 'module')
_LEN_KEYS = ('length', '长度', 'bytes', 'byte', 'len', 'size', '字节')
_DESC_KEYS = ('comment', '说明', '备注', '描述', '释义', 'desc', 'remark', 'note', '含义', '定义', 'instruction')
_OFF_KEYS = ('offset', '偏移', '地址')


def _match_col(header_cells, keys):
    """
    在一行表头单元格里定位列索引；找不到返回 None。
    按 keys 的顺序(优先级)逐个查找，命中靠前关键词的列优先。
    """
    cells = [(str(c).strip().lower() if c is not None else '') for c in header_cells]
    for k in keys:
        kl = k.lower()
        for idx, c in enumerate(cells):
            if c and kl in c:
                return idx
    return None


def _header_cols(header):
    """
    若该行像表头(能定位 name 与 len 列，且至少还有 offset/desc 之一)，返回列字典；否则 None。
    要求 ≥3 个语义列，避免把恰好含关键词的数据行(如 name 里含 'module'、类型列含 'byte')误判为表头。
    只在前若干列内定位，避免右侧注释列(如"客户项目自定义"含'项目'/'定义')造成误判。
    """
    scan_cols = header[:8]
    nc = _match_col(scan_cols, _NAME_KEYS)
    lc = _match_col(scan_cols, _LEN_KEYS)
    dc = _match_col(scan_cols, _DESC_KEYS)
    oc = _match_col(scan_cols, _OFF_KEYS)
    if nc is None or lc is None or nc == lc:
        return None
    if oc is None and dc is None:
        return None
    # name/len 必须落在相邻的前部列，真正表头这几列是聚拢的。
    if abs(nc - lc) > 4:
        return None
    return {
        'name_col': nc,
        'len_col': lc,
        'desc_col': dc,
        'off_col': oc,
        'group_col': nc,
        'header_keys': [str(c).strip().lower() for c in header if c],
    }


def _section_title(row):
    """段标题行：只有一个非空单元格(如 'DIFOP_1 (256Bytes)')，返回其文本；否则 ''。"""
    cells = [str(c).strip() for c in row if c is not None and str(c).strip()]
    if len(cells) == 1:
        return cells[0]
    return ''


def split_subtables(sheet_name, rows):
    """
    把一个 sheet 拆成若干子表。每遇到一个"表头行"视为一张子表的开始，
    数据到下一个表头行(或段标题行)前结束。子表名优先取表头上方的段标题。
    返回 [(subtable_name, cols, subrows), ...]。
    """
    # 先找出所有表头行的行号。
    header_idxs = [i for i, row in enumerate(rows) if _header_cols(row) is not None]
    if not header_idxs:
        return []

    subs = []
    seq = 0
    for h in header_idxs:
        cols = _header_cols(rows[h])
        cols['start_row'] = h + 1
        # 子表数据结束于下一个表头行(取其上方段标题行也一并排除)。
        nxt = next((x for x in header_idxs if x > h), len(rows))
        end = nxt
        # 若下一个表头上方是段标题行，数据不应含它。
        if nxt < len(rows) and _section_title(rows[nxt - 1]):
            end = nxt - 1
        subrows = rows[:end]      # detect 时用绝对行号，parse 用 start_row 起
        # 子表名：表头上方最近的段标题行 > sheet 名 + 序号
        title = ''
        for k in range(h - 1, max(-1, h - 4), -1):
            t = _section_title(rows[k])
            if t:
                title = t
                break
        if not title:
            title = sheet_name if len(header_idxs) == 1 else '%s_%d' % (sheet_name, seq + 1)
        # 清理标题：去掉括号里的字节数等，保留主名。
        title = re.sub(r'\s*[（(].*?[)）]\s*', '', title).strip() or sheet_name
        subs.append((title, cols, subrows))
        seq += 1
    return subs


def detect_columns(rows):
    """
    扫描前若干行寻找表头，按关键词定位 name/len/desc 列与数据起始行。
    返回 dict(name_col, len_col, desc_col, group_col, start_row)。
    必须能定位到 name 与 len 列，否则报错。
    """
    scan = min(len(rows), 10)
    best = None
    for i in range(scan):
        header = rows[i]
        nc = _match_col(header, _NAME_KEYS)
        lc = _match_col(header, _LEN_KEYS)
        dc = _match_col(header, _DESC_KEYS)
        oc = _match_col(header, _OFF_KEYS)
        if nc is not None and lc is not None:
            best = {
                'name_col': nc,
                'len_col': lc,
                'desc_col': dc,
                'off_col': oc,        # 显式 Offset 列(若有)，优先于累加推断
                'group_col': nc,      # 用名称列本身填充空 name(子项沿用上一名字)
                'start_row': i + 1,
                'header_keys': [str(c).strip().lower() for c in header if c],
            }
            break
    if best is None:
        raise SystemExit(
            '无法自动识别表头列(需含"名称/信息"与"长度")。\n'
            '请确认表格前若干行含表头，或检查关键词。')
    return best


# ---------------------- 帧头字段自动提取 ----------------------

# 字段候选模式(按优先级)：
#  1) 多个 0x 前缀字节：0xA5 0xFF 0x00 0x5A ...
#  2) 单个 0x 前缀长串：0x55AA055A
#  3) 空格/下划线分隔成组字节：A5 FF 00 5A  或  a5_ff_00_5a
#  4) 一整串连续十六进制(>=8 位=4字节)：55aa5aa5
# 说明：避免从英文单词(如 "header" 只有6位且含非hex)里误抓字节。
_MAGIC_0X_MULTI = re.compile(r'((?:0x[0-9a-fA-F]{2}[\s,]*){2,})')
_MAGIC_0X_ONE = re.compile(r'0x([0-9a-fA-F]{8,})\b')
_MAGIC_GROUPS = re.compile(r'((?:[0-9a-fA-F]{2}[\s_]+){3,}[0-9a-fA-F]{2})')
_MAGIC_RUN = re.compile(r'(?<![0-9a-fA-Fx])([0-9a-fA-F]{8,})(?![0-9a-fA-F])')
_HEX2 = re.compile(r'[0-9a-fA-F]{2}')


def _hex_run_to_bytes(run):
    if len(run) % 2 != 0:
        return None
    return [int(run[i:i + 2], 16) for i in range(0, len(run), 2)][:8]


def _parse_magic_from_text(desc):
    """从一段文本里按精确模式提取字段字节列表；抓不到返回 None。"""
    m = _MAGIC_0X_MULTI.search(desc)
    if m:
        bytes_hex = re.findall(r'0x([0-9a-fA-F]{2})', m.group(1))
        return [int(h, 16) for h in bytes_hex[:8]]
    m = _MAGIC_0X_ONE.search(desc)
    if m:
        return _hex_run_to_bytes(m.group(1))
    m = _MAGIC_GROUPS.search(desc)
    if m:
        bytes_hex = _HEX2.findall(m.group(1))
        return [int(h, 16) for h in bytes_hex[:8]]
    m = _MAGIC_RUN.search(desc)
    if m:
        return _hex_run_to_bytes(m.group(1))
    return None


def extract_magic(rows, cols):
    """
    从数据首行(通常是帧头)的说明列里提取字段字节列表。抓不到返回 None。
    """
    desc_col = cols.get('desc_col')
    if desc_col is None:
        return None
    start = cols['start_row']
    for row in rows[start:start + 3]:      # 只看前几行(帧头一般在最前)
        name = col(row, cols['name_col'])
        length = to_int(col(row, cols['len_col']))
        if length is None or length <= 0:
            continue
        desc = col(row, desc_col)
        # 仅当字段名像帧头时才提取，避免误抓普通数值
        nl = name.lower()
        head_kw_cn = ('帧头', '包头', '标志')
        head_kw_en = ('header', 'sop', 'pkt_head', 'pkthead', 'sync', 'hdr')
        if not (any(k in name for k in head_kw_cn) or any(k in nl for k in head_kw_en)):
            # 名字不像帧头就跳过这一行继续找
            continue
        return _parse_magic_from_text(desc)
    return None


# ---------------------- 表解析：线性字段表 ----------------------

def _name_from_desc(desc):
    """当名称列为空时，从说明列取第一行作为字段名，去掉换算公式尾巴。"""
    if not desc:
        return ''
    first = re.split(r'[\n\r]', desc)[0].strip()
    # 去掉常见公式/单位尾巴，如 "xxx：Data/100" 前的名称
    first = re.split(r'[:：]\s*$', first)[0].strip()
    return first[:40]


def parse_linear_table(rows, cols):
    """
    解析线性字段表。返回 [(offset, length, name, desc), ...], total_len。
    - 有显式 Offset 列时用它定位；offset 相对上一字段回退(出现子表)则停止解析。
    - 遇到重复表头行(子表说明)则停止，避免把 block 内部子表混入主表。
    - 名称列为空时，优先取说明列首行作为字段名；再退化为上一非空名。
    """
    name_col = cols['name_col']
    len_col = cols['len_col']
    desc_col = cols.get('desc_col')
    off_col = cols.get('off_col')
    group_col = cols.get('group_col')
    start_row = cols['start_row']
    header_keys = set(cols.get('header_keys') or [])

    fields = []
    off = 0
    last_group = ''
    prev_off = -1
    for row in rows[start_row:]:
        # 停止条件1：整行重复表头(子表开始)。
        cells = [str(c).strip().lower() for c in row if c is not None and str(c).strip()]
        if header_keys and len(cells) >= 2 and set(cells) & header_keys and \
                sum(1 for c in cells if c in header_keys) >= 2:
            break

        length = to_int(col(row, len_col))
        if length is None or length <= 0:
            continue

        # 显式 offset：若比上一字段末尾回退(子表偏移重置)，视为主表结束。
        exp_off = to_int(col(row, off_col)) if off_col is not None else None
        if exp_off is not None:
            if exp_off < prev_off:
                break
            off = exp_off

        name = col(row, name_col)
        desc = col(row, desc_col) if desc_col is not None else ''
        if not name:
            name = _name_from_desc(desc)
        if group_col is not None:
            g = col(row, group_col)
            if g:
                last_group = g
        if not name:
            name = last_group or '字段'

        fields.append((off, length, name, desc))
        prev_off = off + length
        off += length
    total = fields[-1][0] + fields[-1][1] if fields else 0
    return fields, total


# ============================ 生成 lua ============================

def _is_block(name, length):
    """点云数据块：名字含 block/数据块，或大段 bytes(>=64)。仅显示标题，不展开 hex。"""
    n = name.lower()
    if 'block' in n or '数据块' in name or 'blcok' in n:
        return True
    return length >= 64


def _is_timestamp(name, length):
    n = name.lower()
    return ('timestamp' in n or '时间戳' in name) and length >= 8


def _is_reserved(name):
    """预留/保留字段：不解析、不展示。"""
    n = name.strip().lower()
    return n.startswith('rev') or name.strip().startswith('预留') or '保留' in name


def _is_rawhex(name, length):
    """应原样按十六进制串展示的字段(不做数值换算、不加分隔符)。包含三类：
      1) 固件/软件版本号(PL/PS/AL 版本号、软件版本等)——逐字节版本段；
      2) PN 号(ALPN/PLPN/PSPN/Boot PN 等 Part Number/固件编号)——原始编码；
      3) 帧头/包头/状态头/同步标志(header/hdr/sync 等)——无明确数值含义的原始码。
    识别：名字命中关键词，且长度为 2~8 字节的多字节字段。"""
    n = name.lower()
    if not (2 <= length <= 8):
        return False
    # 明确有数值/网络语义的字段绝不按裸 hex 展示(IP/端口/MAC/计数/长度等)。
    # 英文关键词用词边界匹配，避免 'ip' 误伤 'difop'、'len' 误伤等。
    if any(k in name for k in ('IP', '端口', '地址', 'MAC', '计数', '长度', '数量')):
        return False
    if re.search(r'(^|[\s_\-])(ip|port|addr|mac|count|len|length|ipv4)([\s_\-]|$)', n):
        return False
    if '版本号' in name or '版本' in name or 'version' in n or 'firmware' in n:
        return True
    # PN 号(Part Number/固件编号): ALPN/PLPN/PSPN/Boot PN 等。用词边界匹配，
    # 避免误伤普通含 "pn" 的词：以 pn 结尾，或作为独立词/带分隔符出现。
    compact = re.sub(r'[^a-z0-9]', '', n)
    if compact.endswith('pn') or re.search(r'(^|[\s_\-])pn([\s_\-]|$)', n):
        return True
    head_cn = ('帧头', '包头', '状态头', '同步头', '同步标志')
    # 帧头类关键词用词边界匹配，避免 'sop' 误伤 MSOP/DIFOP 等前缀字段名。
    head_en = ('header', 'hdr', 'sync', 'pkt_head', 'pkthead', 'statushdr')
    if any(k in name for k in head_cn) or any(k in n for k in head_en):
        return True
    return bool(re.search(r'(^|[\s_\-])sop([\s_\-]|$)', n))


def _field_parts(f):
    """兼容 4 元组(off,len,name,desc) 与 5 元组(...,meta)。返回 (off,len,name,desc,meta)。"""
    if len(f) >= 5:
        return f[0], f[1], f[2], f[3], (f[4] or {})
    return f[0], f[1], f[2], f[3], {}


def build_dissector(lb, fields, total_len, proto_label, radar_name=None):
    """
    生成 dissector 主体行列表。
    fields 每项为 (off,len,name,desc[,meta])。meta.role(来自规范JSON)优先决定字段处理:
      reserved(跳过) / timestamp / block / normal(普通)。缺省 role 时用启发式。
    radar_name: 协议名里 RS 后面的雷达型号名；「雷达类型」字段直接固定显示它。
    """
    # 先为“普通字段”注册 ProtoField；block/timestamp 特殊处理，预留字段整体跳过。
    kinds = []
    parsed = [_field_parts(f) for f in fields]
    for (off, length, name, desc, meta) in parsed:
        role = (meta.get('role') or '').strip().lower()
        if radar_name and _is_lidar_type(name):
            # 「雷达类型」字段固定显示协议名里的雷达型号，忽略字节值。
            kinds.append(('radar', None))
        elif role == 'reserved' or (not role and _is_reserved(name)):
            kinds.append(('skip', None))
        elif role == 'timestamp' or (not role and _is_timestamp(name, length)):
            kinds.append(('timestamp', None))
        elif role == 'block' or (not role and _is_block(name, length)):
            kinds.append(('block', None))
        elif role == 'version' or role == 'magic' or (
                not meta.get('enum') and not meta.get('formula')
                and not meta.get('bits') and _is_rawhex(name, length)):
            # magic/帧头/同步字、版本号、PN 号等无数值含义字段，原样十六进制串
            # 展示。名字命中即生效(不限 role)——LLM 常把这类字段误标 normal，
            # 只要没有 enum/formula/bits 这类数值语义就按 hex 呈现。
            kinds.append(('rawhex', None))
        else:
            var, _, bit_fields = lb.add_field(name, length, desc, meta)
            kinds.append(('normal', (var, bit_fields)))

    lines = []
    lines.append('function %s.dissector(buf, pinfo, tree)' % lb.proto_var)
    lines.append('    local len = buf:len()')
    lines.append('    if len < 8 then return 0 end')
    lines.append('    pinfo.cols.protocol = "%s"' % proto_label)
    # 不覆盖 Info 列：保留 Wireshark/上层原本的 Info 内容，避免被插件文本淹没。
    lines.append('    local t = tree:add(%s, buf(), "%s Data (" .. len .. " bytes)")' % (lb.proto_var, proto_label))
    for i, (off, length, name, desc, meta) in enumerate(parsed):
        kind, var = kinds[i]
        if kind == 'skip':
            continue
        disp = meta.get('zh') or zh_name(name)
        # 越界保护：字段超出实际包长则跳过，避免 "Range is out of bounds"。
        lines.append('    if len >= %d then' % (off + length))
        if kind == 'radar':
            # 雷达类型：直接展示协议名里的型号，不解析字节值。
            lines.append('        t:add(buf(%d, %d), "%s: %s")'
                         % (off, length, lua_str(disp), lua_str(radar_name)))
        elif kind == 'timestamp':
            # 前6字节秒 + 后4字节微秒，拼成 unix 秒.微秒 展示。
            lines.append('        local ts_sec = buf(%d, 6):uint64()' % off)
            lines.append('        local ts_usec = buf(%d, 4):uint()' % (off + 6))
            lines.append('        t:add(buf(%d, %d), "%s: " .. tostring(ts_sec) .. "." .. string.format("%%06d", ts_usec) .. " (unix)")'
                         % (off, length, lua_str(disp)))
        elif kind == 'block':
            bsz = meta.get('block_size')
            if isinstance(bsz, int) and bsz > 0 and length >= bsz:
                # 点云数据区是 N 个等长小块(如 47 字节/块)的重复结构：
                # 按 block_size 逐块展开成子树，而非合并成一个大块。
                n = length // bsz
                lines.append('        local blk = t:add(%s, buf(%d, %d), "%s (%d bytes, %d×%d)")'
                             % (lb.proto_var, off, length, lua_str(disp), length, n, bsz))
                lines.append('        for i = 0, %d do' % (n - 1))
                lines.append('            local bo = %d + i * %d' % (off, bsz))
                lines.append('            if len >= bo + %d then' % bsz)
                lines.append('                blk:add(%s, buf(bo, %d), "%s #" .. (i + 1) .. " (%d bytes)")'
                             % (lb.proto_var, bsz, lua_str(disp), bsz))
                lines.append('            end')
                lines.append('        end')
                # 余下不足一整块的尾部字节(如 CRC/填充)单独挂出。
                rem = length - n * bsz
                if rem > 0:
                    lines.append('        blk:add(%s, buf(%d, %d), "尾部 (%d bytes)")'
                                 % (lb.proto_var, off + n * bsz, rem, rem))
            else:
                lines.append('        t:add(%s, buf(%d, %d), "%s (%d bytes)")'
                             % (lb.proto_var, off, length, lua_str(disp), length))
        elif kind == 'rawhex':
            # 版本号/帧头/包头等无明确数值含义的字段：原样十六进制串显示
            # (如 b0900465)，不做数值换算、不加分隔符。
            lines.append('        t:add(buf(%d, %d), "%s: " .. buf(%d, %d):bytes():tohex(true))'
                         % (off, length, lua_str(disp), off, length))
        else:
            var, bit_fields = var
            formula = meta.get('formula')
            if bit_fields:
                # 有位域：父字段本身是「按位解析」的状态字，其整体数值无意义，
                # 故以二进制串展示(如 0b01000000)，再逐位挂子字段。
                lines.append('        local pv = buf(%d, %d):uint()' % (off, length))
                lines.append('        local bt = t:add(buf(%d, %d), "%s: " .. rs_to_bin(pv, %d))'
                             % (off, length, lua_str(disp), length * 8))
                if formula:
                    lines.append('        bt:append_text(" [%s]")' % lua_str(str(formula)))
                for bvar, _hi, _lo in bit_fields:
                    lines.append('        bt:add(%s, buf(%d, %d))' % (bvar, off, length))
            elif formula:
                # 有换算公式：把公式原文附在字段值后展示(仅提示，不代算)。
                lines.append('        t:add(%s, buf(%d, %d)):append_text(" [%s]")'
                             % (var, off, length, lua_str(str(formula))))
            else:
                lines.append('        t:add(%s, buf(%d, %d))' % (var, off, length))
        lines.append('    end')
    lines.append('    return len')
    lines.append('end')
    return lines


def slugify(name):
    """协议名 -> lua 合法标识符前缀。"""
    s = re.sub(r'[^0-9a-zA-Z]+', '_', name).strip('_').lower()
    return s or 'proto'


def _radar_name_from_proto(proto_name):
    """从协议名里取 RS 后面的雷达型号名(如 RS-Helios→Helios, RSM1→M1)。
    取不到则返回 None。仅用于「雷达类型」字段的固定展示。"""
    if not proto_name:
        return None
    m = re.search(r'rs[\-_ ]*([0-9A-Za-z]+)', str(proto_name), re.I)
    if m:
        return m.group(1)
    return None


def _is_lidar_type(name):
    """判断是否为「雷达类型/型号」字段。"""
    n = name.lower()
    return ('雷达类型' in name or '雷达型号' in name or '型号' in name
            or 'lidar_type' in n or 'lidartype' in n
            or 'radar_type' in n or 'model' in n)


# sheet 名 -> 默认端口(启发式已能跨端口，端口仅作兜底)。
_DEFAULT_PORTS = {'msop': 6699, 'difop': 7788}


def default_port_for(sheet_name):
    s = sheet_name.lower()
    for key, port in _DEFAULT_PORTS.items():
        if key in s:
            return port
    return 0


def _packet_dict(name, fields, total_len, magic, default_port):
    """把内部字段元组转成规范化 packet dict(便于导出 JSON / 统一生成)。"""
    fs = []
    for f in fields:
        off, length, fname, desc, meta = _field_parts(f)
        item = {'offset': off, 'len': length, 'name': fname, 'desc': desc}
        for k in ('role', 'type', 'enum', 'zh', 'bits', 'formula', 'block_size'):
            if meta.get(k):
                item[k] = meta[k]
        fs.append(item)
    return {
        'name': name,
        'total_len': total_len,
        'default_port': default_port,
        'magic': ('' .join('%02x' % x for x in magic)) if magic else None,
        'fields': fs,
    }


def _packet_fields(pkt):
    """规范化 packet dict -> build_dissector 需要的 (off,len,name,desc,meta) 列表。"""
    out = []
    for fld in pkt.get('fields', []):
        meta = {}
        for k in ('role', 'type', 'enum', 'zh', 'bits', 'formula', 'block_size'):
            if fld.get(k) is not None:
                meta[k] = fld[k]
        out.append((int(fld['offset']), int(fld['len']),
                    fld.get('name', '') or '', fld.get('desc', '') or '', meta))
    return out


def _hexstr_to_bytes(s):
    """'55aa5aa5' 或 '0x55 0xaa ...' -> [0x55,0xaa,...]；空/非法返回 None。"""
    if not s:
        return None
    return _parse_magic_from_text(str(s))


def build_packet(pkt, proto_prefix, port_override, bound_ports, radar_name=None):
    """
    从规范化 packet dict 生成一段 lua，返回 (lua_lines, stat) 或 None(无字段)。
    这是 xlsx 确定性路径与 LLM/JSON 路径的共同生成核心。
    radar_name: 协议名里 RS 后面的雷达型号，供「雷达类型」字段固定展示。
    """
    fields = _packet_fields(pkt)
    if not fields:
        return None
    sub_name = pkt['name']
    total_len = int(pkt.get('total_len') or (fields[-1][0] + fields[-1][1]))
    magic = _hexstr_to_bytes(pkt.get('magic'))

    slug = slugify(sub_name)
    proto_id = '%s_%s' % (proto_prefix, slug) if proto_prefix else slug
    proto_var = '%s_proto' % proto_id
    proto_label = sub_name
    port = port_override if port_override else int(pkt.get('default_port') or 0)

    lb = LuaBuilder(proto_var, proto_id)

    lines = []
    lines.append('-- ---------------- %s ----------------' % sub_name)
    lines.append('local %s = Proto("%s", "%s")' % (proto_var, proto_id, proto_label))
    body = build_dissector(lb, fields, total_len, proto_label, radar_name)
    lines.extend(lb.pf_decls)
    lines.append('')
    lines.append(lb.fields_reg_line())
    lines.append('')
    lines.extend(body)
    lines.append('')

    if magic:
        magic_u32 = '0x' + ''.join('%02x' % x for x in magic[:4])
        lines.append('-- Heuristic (match by header magic, port-independent)')
        lines.append('local function %s_heuristic(buf, pinfo, tree)' % proto_id)
        lines.append('    if buf:len() < %d then return false end' % min(total_len, 8))
        lines.append('    if buf(0, 4):uint() ~= %s then return false end' % magic_u32)
        lines.append('    %s.dissector(buf, pinfo, tree)' % proto_var)
        lines.append('    return true')
        lines.append('end')
        lines.append('%s:register_heuristic("udp", %s_heuristic)' % (proto_var, proto_id))
        lines.append('')
    if port and port not in bound_ports:
        lines.append('DissectorTable.get("udp.port"):add(%d, %s)' % (port, proto_var))
        lines.append('')
        bound_ports.add(port)
    elif port:
        # 端口已被同类子表占用：仅靠上面注册的 heuristic 或 Wireshark "Decode As" 识别。
        lines.append('-- (port %d already bound to another dissector; use heuristic/Decode As)' % port)
        lines.append('')
        port = 0

    stat = {
        'sub': sub_name, 'fields': len([f for f in fields]),
        'total_len': total_len, 'magic': magic, 'port': port,
    }
    return lines, stat


def build_norm_from_tables(tables, proto_name):
    """
    确定性路径：把 xlsx/csv 各 sheet 内的子表解析成规范化文档。
    返回 {'protocol':name, 'packets':[packet_dict, ...]}。
    """
    packets = []
    for sheet_name, rows in tables:
        subs = split_subtables(sheet_name, rows)
        if not subs:
            print('跳过(无可识别表头):', sheet_name)
            continue
        for sub_name, cols, subrows in subs:
            fields, total_len = parse_linear_table(subrows, cols)
            if not fields:
                print('跳过(无字段):', sub_name)
                continue
            magic = extract_magic(subrows, cols)
            packets.append(_packet_dict(sub_name, fields, total_len, magic,
                                        default_port_for(sub_name)))
    return {'protocol': proto_name, 'packets': packets}


def validate_norm(doc):
    """
    规范化文档校验护栏(拦 LLM 幻觉 / 结构错误)。返回 (errors, warnings)。
    - 结构: protocol/packets/字段必备键
    - 长度自洽: 相邻字段 offset 连续；Σlen 与 total_len 一致(允许尾部变长 block)
    - 字段: 若给出必须是偶数位十六进制
    """
    errors, warnings = [], []
    if not isinstance(doc, dict) or 'packets' not in doc:
        return (['文档缺少 packets 顶层键'], warnings)
    if not doc['packets']:
        errors.append('packets 为空')
    for pi, pkt in enumerate(doc.get('packets', [])):
        tag = 'packet[%d](%s)' % (pi, pkt.get('name', '?'))
        if not pkt.get('name'):
            errors.append('%s 缺少 name' % tag)
        flds = pkt.get('fields')
        if not isinstance(flds, list) or not flds:
            errors.append('%s 缺少 fields' % tag)
            continue
        mg = pkt.get('magic')
        if mg and (len(re.sub(r'[^0-9a-fA-F]', '', str(mg))) % 2 != 0):
            errors.append('%s magic 非偶数位十六进制: %r' % (tag, mg))
        cursor = None
        acc = 0
        for fi, fld in enumerate(flds):
            ftag = '%s.field[%d](%s)' % (tag, fi, fld.get('name', '?'))
            for key in ('offset', 'len'):
                if not isinstance(fld.get(key), int):
                    errors.append('%s 缺少整数 %s' % (ftag, key))
            off, ln = fld.get('offset'), fld.get('len')
            if isinstance(off, int) and isinstance(ln, int):
                if cursor is not None and off != cursor:
                    warnings.append('%s offset 不连续: 期望 %d 实得 %d' % (ftag, cursor, off))
                cursor = off + ln
                acc += ln
            # bits(位域)校验：结构合法且 hi/lo 落在 [0, len*8-1]。非法则报错拦截。
            bits = fld.get('bits')
            if bits is not None:
                if not isinstance(bits, list) or not bits:
                    errors.append('%s bits 必须为非空数组' % ftag)
                elif not isinstance(ln, int):
                    errors.append('%s 有 bits 但字段 len 非整数' % ftag)
                else:
                    nbits = ln * 8
                    for bi, b in enumerate(bits):
                        btag = '%s.bit[%d]' % (ftag, bi)
                        if not isinstance(b, dict):
                            errors.append('%s 位域项须为对象' % btag)
                            continue
                        hi, lo = b.get('hi'), b.get('lo')
                        if not isinstance(hi, int) or not isinstance(lo, int):
                            errors.append('%s 缺少整数 hi/lo' % btag)
                            continue
                        if lo > hi:
                            errors.append('%s lo(%d) > hi(%d)' % (btag, lo, hi))
                        if lo < 0 or hi >= nbits:
                            errors.append('%s 位下标越界: [%d:%d] 超出 0..%d'
                                          % (btag, hi, lo, nbits - 1))
        tl = pkt.get('total_len')
        if isinstance(tl, int) and cursor is not None and cursor > tl:
            errors.append('%s 字段末尾 %d 超过 total_len %d' % (tag, cursor, tl))
        elif isinstance(tl, int) and cursor is not None and cursor < tl:
            warnings.append('%s 字段合计 %d < total_len %d(可能有变长/尾部 block)' % (tag, cursor, tl))
    return (errors, warnings)


def load_norm(path):
    """读取规范化 JSON 文档。"""
    with open(path, encoding='utf-8') as f:
        return json.load(f)


def autofix_norm(doc):
    """
    自动修复护栏级别可确定性纠正的问题，无需人工/外力介入。返回修复说明列表 fixes。

    覆盖场景(仅动 role=='block' 字段，绝不改其它字段的数值)：
      1. block 起点错位：用「前一字段结尾」前向传播修正每个字段的 offset。
      2. 合并块长度错误：一段连续 block 的最后一个 block，其长度补齐到
         紧随其后的「非 block 字段起点」(或 total_len)，把中间空洞/重叠吸收掉。

    设计原则(保证安全、只在可唯一确定时才改)：
      - 非 block 字段(normal/magic/timestamp/reserved)的 offset 视为可信锚点，绝不改。
      - block 的精确边界完全由相邻确定性字段决定：起点=前一字段结尾；
        一段 block 里除最后一个外，保留各自给定长度(如等长点云块)，
        仅让最后一个 block 伸缩去填满到下一个可信锚点。
      - 因此无需读原表、无需再调 LLM，即可唯一地反推正确 offset/len。
    """
    fixes = []
    for pkt in doc.get('packets', []):
        flds = pkt.get('fields')
        if not isinstance(flds, list) or not flds:
            continue
        tl = pkt.get('total_len')
        pname = pkt.get('name', '?')

        # 第一遍：前向传播修正 block 的起点(offset)。非 block 字段的 offset 是可信锚点。
        cursor = None
        for fld in flds:
            off, ln = fld.get('offset'), fld.get('len')
            if not isinstance(off, int) or not isinstance(ln, int):
                cursor = None
                continue
            if fld.get('role') == 'block' and cursor is not None and off != cursor:
                fixes.append('%s.%s: block 起点 %d → %d(对齐前一字段结尾)'
                             % (pname, fld.get('name', '?'), off, cursor))
                fld['offset'] = off = cursor
            cursor = off + ln

        # 第二遍：一段连续 block 的最后一个，长度补齐到其后第一个"非 block 字段起点"(或 total_len)。
        for fi, fld in enumerate(flds):
            if fld.get('role') != 'block':
                continue
            # 只处理"块段的末尾"：下一个字段不是 block(或已到末尾)。
            if fi + 1 < len(flds) and flds[fi + 1].get('role') == 'block':
                continue
            off, ln = fld.get('offset'), fld.get('len')
            if not isinstance(off, int) or not isinstance(ln, int):
                continue
            anchor = None
            if fi + 1 < len(flds):
                no = flds[fi + 1].get('offset')
                if isinstance(no, int):
                    anchor = no
            elif isinstance(tl, int):
                anchor = tl
            if anchor is not None and anchor > off and ln != anchor - off:
                fixes.append('%s.%s: block 长度 %d → %d(补齐到下一边界 %d)'
                             % (pname, fld.get('name', '?'), ln, anchor - off, anchor))
                fld['len'] = anchor - off
    return fixes


def infer_block_size(doc):
    """确定性兜底：为缺 block_size 的 block 字段，从字段名/说明里推断单块字节数。

    不依赖 LLM——LLM 常漏填 block_size 导致点云区又被合并成一个大块。
    这里从 desc/name 里正则提取块结构描述(如“每块47字节”“共22个块”“Block×32”)，
    在能唯一确定且能整除时补上 block_size。返回修复说明列表。
    """
    fixes = []
    for pkt in doc.get('packets', []):
        for fld in pkt.get('fields', []):
            role = (fld.get('role') or '').strip().lower()
            if role != 'block':
                continue
            if isinstance(fld.get('block_size'), int) and fld['block_size'] > 0:
                continue  # 已有则不动
            ln = fld.get('len')
            if not isinstance(ln, int) or ln <= 0:
                continue
            text = '%s %s' % (fld.get('name', ''), fld.get('desc', ''))
            bsz = None
            # 1) 直接给出单块字节数：“每块47字节 / 每个块 47 Byte / 单块47B / 块大小47”
            m = re.search(r'(?:每个?块|每个?数据块|单块|块大小|每包|每帧块)\s*[:：]?\s*(\d+)\s*(?:字节|byte|bytes|b)\b',
                          text, re.I)
            if m:
                bsz = int(m.group(1))
            # 2) 给出块数：“共22个块 / 22个数据块 / ×32 / x 32 blocks”——用总长/块数
            if bsz is None:
                mc = re.search(r'(?:共|×|x|\*)\s*(\d+)\s*(?:个)?\s*(?:块|数据块|block)', text, re.I)
                if mc is None:
                    # 数量在关键词之后：“Block×32 / 数据块 ×22 / block x 16”
                    mc = re.search(r'(?:块|数据块|block)\s*(?:×|x|\*)\s*(\d+)', text, re.I)
                if mc:
                    cnt = int(mc.group(1))
                    if cnt > 0 and ln % cnt == 0:
                        bsz = ln // cnt
            # 采纳条件：能整除、块数>1、单块不至于过小(排除误判)。
            if bsz and bsz > 0 and ln % bsz == 0 and ln // bsz > 1 and bsz >= 2:
                fld['block_size'] = bsz
                fixes.append('%s.%s: 推断 block_size=%d(%d 字节 / %d 块)'
                             % (pkt.get('name', '?'), fld.get('name', '?'),
                                bsz, ln, ln // bsz))
    return fixes


def reconcile_total_len(doc):
    """确定性修正 total_len 与字段布局的不一致。返回修复说明列表。

    场景：LLM 常把某个 packet 的 total_len 填错(尤其同一 sheet 里含多张
    独立子表，如 DIFOP_1 / DIFOP_2 时容易张冠李戴)，导致字段实际末尾
    超过 total_len 而被判硬错误、无谓重试。字段布局本身(offset/len 连续
    自洽)是可信的，故以「字段实际末尾」为准回填 total_len。

    只在字段 offset 连续自洽时才修正 total_len，避免掩盖真正的结构错误。
    """
    fixes = []
    for pkt in doc.get('packets', []):
        flds = pkt.get('fields')
        if not isinstance(flds, list) or not flds:
            continue
        cursor = 0
        contiguous = True
        for fld in flds:
            off, ln = fld.get('offset'), fld.get('len')
            if not isinstance(off, int) or not isinstance(ln, int):
                contiguous = False
                break
            if off != cursor:
                contiguous = False
                break
            cursor = off + ln
        if not contiguous:
            continue
        tl = pkt.get('total_len')
        if isinstance(tl, int) and cursor > tl:
            fixes.append('%s: total_len %d → %d(以字段实际末尾为准)'
                         % (pkt.get('name', '?'), tl, cursor))
            pkt['total_len'] = cursor
    return fixes


def render_lua(doc, output, port):
    """把规范化文档渲染成一份 lua 文件。"""
    proto_name = doc.get('protocol') or 'PROTO'
    # 确定性兜底: LLM 常漏填 block_size，这里从字段名/说明推断补上，
    # 保证点云区能按块拆分而非合并成一个大块(不依赖模型稳定性)。
    for fx in infer_block_size(doc):
        print('  [autofix]', fx, flush=True)
    packets = doc.get('packets', [])
    multi = len(packets) > 1
    prefix = slugify(proto_name) if multi else ''

    out = []
    out.append('-- ============================================================')
    out.append('-- %s dissector for Wireshark' % proto_name)
    out.append('-- Auto-generated by gen_lidar_lua.py')
    out.append('-- Identified by header magic (heuristic) when available, port-independent.')
    out.append('-- Place this single .lua into Wireshark plugins dir.')
    out.append('-- ============================================================')
    out.append('')
    # 位域状态字用的二进制格式化辅助: 把 v 按 nbits 位输出为二进制串，
    # 每 4 位以空格分组(如 0100 0000)，便于按位阅读故障/状态位。
    out.append('-- 二进制格式化(位域状态字按位展示用)')
    out.append('local function rs_to_bin(v, nbits)')
    out.append('    local s = ""')
    out.append('    for i = nbits - 1, 0, -1 do')
    out.append('        local bit = math.floor(v / (2 ^ i)) % 2')
    out.append('        s = s .. tostring(math.floor(bit))')
    out.append('        if i % 4 == 0 and i > 0 then s = s .. " " end')
    out.append('    end')
    out.append('    return "0b" .. s')
    out.append('end')
    out.append('')

    stats = []
    bound_ports = set()
    radar_name = _radar_name_from_proto(proto_name)
    for pkt in packets:
        port_override = port if not multi else 0
        result = build_packet(pkt, prefix, port_override, bound_ports, radar_name)
        if result is None:
            print('跳过(无字段):', pkt.get('name'))
            continue
        lines, stat = result
        out.extend(lines)
        stats.append(stat)

    if not stats:
        raise SystemExit('未解析到任何字段，请检查规范化文档或表格布局。')

    text = '\n'.join(out) + '\n'
    with open(output, 'w', encoding='utf-8') as f:
        f.write(text)

    print('解析完成 →', proto_name, '(共 %d 个数据包)' % len(packets))
    for s in stats:
        magic_str = ('0x' + ''.join('%02X' % x for x in s['magic'])) if s['magic'] else '(未识别)'
        print('  [%s] 字段:%d 总长:%d 包头:%s 端口:%s'
              % (s['sub'], s['fields'], s['total_len'], magic_str, s['port'] or '无'))
    print('已生成 Lua 插件:', output, '(%d 字节)' % len(text))


def generate(input_path, output, proto_name, port, llm_mode='auto', norm_out=None):
    """
    统一入口。按输入类型选择规范化来源：
      .json         : 直接作为规范化文档(可为 LLM 产物或手工整理)。
      .xlsx/.csv    : 确定性解析成规范化文档；llm_mode=force 或 auto失败时转 LLM(占位)。
    校验护栏通过后渲染 lua。norm_out 指定则把规范化文档落盘供审阅。
    """
    ext = os.path.splitext(input_path)[1].lower()

    if ext == '.json':
        doc = load_norm(input_path)
        if not doc.get('protocol'):
            doc['protocol'] = proto_name
    else:
        tables = load_tables(input_path)
        if llm_mode == 'force':
            doc = normalize_with_llm(input_path, tables, proto_name)
        else:
            doc = build_norm_from_tables(tables, proto_name)
            errors, _ = validate_norm(doc)
            if errors and llm_mode == 'auto':
                print('确定性解析校验未过，尝试 LLM 规范化...')
                doc = normalize_with_llm(input_path, tables, proto_name)

    print('正在检查并修正字段边界…', flush=True)
    fixes = autofix_norm(doc)
    for fx in fixes:
        print('  [autofix]', fx)

    print('正在核对字段是否完整、有无冲突…', flush=True)
    errors, warnings = validate_norm(doc)
    for w in warnings:
        print('  [warn]', w)
    if errors:
        for e in errors:
            print('  [error]', e)
        raise SystemExit('规范化文档校验失败，已中止(未生成 lua)。')

    if norm_out:
        with open(norm_out, 'w', encoding='utf-8') as f:
            json.dump(doc, f, ensure_ascii=False, indent=2)
        print('已保存字段清单(JSON):', norm_out)

    print('正在生成 Lua 插件…', flush=True)
    render_lua(doc, output, port)


# ============================ LLM 规范化层配置 ============================
# 三项均可用环境变量覆盖：LIDAR_LLM_BASE / LIDAR_LLM_MODEL / LIDAR_LLM_KEY。
# 默认接入智谱开放平台 glm-4.7-flash(OpenAI 兼容接口)。

_LLM_BASE_URL = os.environ.get('LIDAR_LLM_BASE', 'https://open.bigmodel.cn/api/paas/v4')
_LLM_MODEL = os.environ.get('LIDAR_LLM_MODEL', 'glm-4.7-flash')
_LLM_DEFAULT_KEY = 'bfe74bf5ff4d4fd3a6eac868ad0d60fc.5IPc3fA4NJ8TiUsh'
_LLM_MAX_RETRY = 3
_LLM_OVERLOAD_RETRY = 6
_LLM_MAX_TOKENS = 16000     # 需容纳推理模型的思考过程 + 较大的 JSON 输出

# 规则集(System Prompt)：从 9 份速腾雷达协议表(MSOP/DIFOP)与手册中提炼的规范化规则。
_LLM_SYSTEM_PROMPT = """你是雷达通信协议解析专家。任务：把用户给的“协议表格纯文本”转换成严格的 JSON 解析描述，供程序生成 Wireshark dissector。只输出 JSON，不要任何解释文字。

# 背景知识（速腾聚创 RoboSense 雷达协议）
- 雷达 UDP 报文分两类：MSOP(点云数据包，默认端口 6699) 与 DIFOP(设备信息包，默认端口 7788)。
- MSOP 结构通常为：Header(帧头/时间戳/型号等) + 多个重复的 Data Block(点云数据，占绝大部分字节) + Tail(尾部/CRC)。Data Block 内部是逐点/逐通道的重复结构。
- DIFOP 是一张较长的线性字段表(电机、以太网、序列号、电压电流温度监控、故障码等)。
- 帧头(pkt_head/header/DIFOP帧头/StatusHdr 等)通常给出十六进制字段，如 0x55AA055A 或 "0xA5 0xFF 0x00 0x5A ..."。

# 输出 JSON Schema
{
  "protocol": "协议名(字符串)",
  "packets": [
    {
      "name": "包名(如 MSOP / DIFOP / DIFOP_1，同一协议内唯一)",
      "total_len": 整数(该包总字节数),
      "default_port": 整数(MSOP填6699, DIFOP填7788, 其它未知填0),
      "magic": "帧头字段的连续十六进制字符串(如 55aa055a)；无字段填 null",
      "fields": [
        {
          "offset": 整数(相对包首字节偏移),
          "len": 整数(字节数),
          "name": "字段英文/原名",
          "zh": "简洁中文名(必填，用于展示)",
          "desc": "原始说明(可空)",
          "role": "magic|timestamp|reserved|block|version|normal 之一",
          "type": "uint|int|float|ipv4|ether|bytes 之一",
          "enum": {"键":"含义"} 或省略,
          "bits": [ {"hi":整数, "lo":整数, "zh":"该位域中文名", "enum":{"键":"含义"} 或省略} ] 或省略,
          "formula": "该字段的换算公式原文(如 电压=Data/100 V)，无则省略",
          "block_size": 整数(仅 role="block" 时给出：该数据区由等长小块重复构成时，单个小块的字节数，如每个点云块 47 字节则填 47；无重复结构则省略)
        }
      ]
    }
  ]
}

# 转换规则（务必遵守）
1. 只处理“协议报文”sheet(MSOP/DIFOP 及其变体)。忽略“版本记录/CONTENT/目录/修订历史”等非协议 sheet。
2. 一个 MSOP 报文即使表格里分成 Header / Data / Tail 多段，也要合并成【一个】packet。点云数据部分用一个 role="block" 字段整体表示(name 如 data_block，len 取该段总字节数)，不要逐点展开。若表格说明点云区是由「N 个等长小块」重复构成(如“每个数据块 47 字节，共 22 个块”或“Block×N，每块 M 字节”)，务必把单块字节数填入该 block 字段的 block_size(如 47)，插件会据此按块展开。
3. 一个 sheet 内若含多张相互独立的报文子表(例如两张不同长度的 DIFOP，各自带独立表头/段标题)，拆成【多个】packet，name 用其段标题(如 DIFOP_1、DIFOP_2)。每个 packet 的 total_len 必须等于【它自己】字段的实际末尾(最后一个字段 offset+len)，绝不可套用别的子表的长度；不同子表的字段不能混进同一个 packet。
4. offset：表格有偏移列就用它；没有就从 0 开始按 len 累加。字段必须按 offset 升序、连续、不重叠、不越界(末尾<=total_len；尾部变长 block 可使 Σlen 接近 total_len)。
5. role 判定：
   - 帧头/同步字 → magic，并把字段填到 packet.magic。
   - 名字或说明含 timestamp/时间戳、且>=8字节 → timestamp。
   - 名字含 REV/预留/保留 → reserved。
   - 点云数据块/大段重复数据(通常>=64字节) → block。
   - 名字含“版本号/版本/version”的多字节字段(如 PL版本号/PS版本号/AL版本号/软件版本号，通常2~8字节) → version。这类字段插件会原样按十六进制串展示(如 b0900465)，不做数值换算、不加分隔符。
   - 其余 → normal。
6. type 判定：IP地址→ipv4；MAC→ether；名字像角度/坐标(pitch/yaw/x/y/z/q_*)的4字节→float；1/2/4字节整数→uint(有符号写int)；其它→bytes。
7. enum：当说明里给出“键:含义”映射(如 “1:48线 2:96线” 或 “0:off 1:on”)时填入 enum(键为字符串)。仅整型字段可带 enum。纯粹的字节位置说明(如 “16:0(dist);1(Hist)”)不是枚举，忽略。
8. zh 必填：把英文/缩写字段名翻成简洁中文(如 lidar_type→雷达类型, temperature→温度, motor_speed→电机转速)。已是中文则原样。
9. magic 只保留十六进制数字(去掉 0x、空格、下划线)，如 "0xA5 0xFF 0x00 0x5A" → "a5ff005a"。
10. 数值一律用整数类型，不要字符串包裹数字。只输出一个 JSON 对象。
11. bits(位域展开，DIFOP 状态字/故障码/使能标志尤其常见)：当整型字段(type=uint/int, len<=4)的说明按“位”给出含义时，把每个位/位段填入 bits 数组：
    - 识别写法：“bit0:电机故障 bit1:激光故障”、“b7~b4:通道号”、“[7:4]:xxx [3:0]:yyy”、“第0位:xxx 第1~2位:yyy”等。
    - hi/lo 为该位段的高/低位下标(单个位则 hi==lo)，下标以 0 为最低位；范围须落在 [0, len*8-1] 内。
    - 每个位域给简洁中文 zh；若该位段还带取值含义(如 “0:正常 1:故障”)则填该位域自己的 enum。
    - 单个 bit 若仅是开关(如 “1:故障/0:正常”)也可省略 enum，只给 zh。
    - bits 与字段级 enum 互斥：给了 bits 就不要再给整字段 enum。纯字节位置说明(如 “16:0(dist);1(Hist)”)不是位域，忽略。
12. formula(换算公式，电压/电流/温度/转速等监控量尤其常见)：当字段说明里给出把原始寄存器值换算成物理量的公式(如 “电压=Data/100 V”、“电流值=Data*0.01A”、“温度=Data-40 ℃”、“单位:0.01V”)时，把该公式原文提取为 formula 字符串(尽量精简、保留单位)。仅作展示用，不要在 JSON 里替用户计算。无换算说明则省略该键。"""

_LLM_USER_TMPL = """协议名：{proto}

以下是协议表格的纯文本(r=行号, c=列号, 空单元格已省略)。请按规则转换为 JSON：

{tables}"""


def _llm_chat(client, messages):
    """调用一次 chat；对过载(524)/限流(429)/超时做指数退避重试。返回文本内容。"""
    import time
    delay = 5
    for i in range(1, _LLM_OVERLOAD_RETRY + 1):
        try:
            print('  正在连接 AI(%s)…' % _LLM_MODEL, flush=True)
            print('  已连接，正在等待 AI 分析表格(内容较多，约需数十秒)…', flush=True)
            resp = client.chat.completions.create(
                model=_LLM_MODEL, messages=messages, temperature=0,
                max_tokens=_LLM_MAX_TOKENS, timeout=180,
                extra_body={'thinking': {'type': 'disabled'}})
            print('  AI 已返回结果。', flush=True)
            return resp.choices[0].message.content or ''
        except Exception as e:
            msg = str(e)
            transient = any(k in msg for k in ('524', '429', '满载', 'timeout', 'Timeout',
                                               'overload', '502', '503', '504'))
            if not transient or i == _LLM_OVERLOAD_RETRY:
                raise
            print('  AI 服务器正忙(%s)，%d 秒后自动重试(第 %d/%d 次)…'
                  % (msg[:40], delay, i, _LLM_OVERLOAD_RETRY), flush=True)
            time.sleep(delay)
            delay = min(delay * 2, 40)
    return ''


def normalize_with_llm(input_path, tables, proto_name):
    """
    LLM 规范化层：调用大模型(OpenAI 兼容)把任意表格转成规范化文档。
    - key 从环境变量 LIDAR_LLM_KEY 读取(不内置)；base_url/model 见 _LLM_*(亦可用环境变量覆盖)。
    - 输出严格 JSON(本项目 Schema)，经 validate_norm 护栏校验；不过则把错误回填令模型自修正，最多重试 _LLM_MAX_RETRY 次。
    """
    try:
        from openai import OpenAI
    except ImportError:
        raise SystemExit('需要 openai 库：pip install openai')

    api_key = os.environ.get('LIDAR_LLM_KEY') or _LLM_DEFAULT_KEY
    client = OpenAI(api_key=api_key, base_url=_LLM_BASE_URL)

    table_text = _tables_to_text(tables)
    user_msg = _LLM_USER_TMPL.format(proto=proto_name, tables=table_text)
    messages = [
        {'role': 'system', 'content': _LLM_SYSTEM_PROMPT},
        {'role': 'user', 'content': user_msg},
    ]

    last_err = None
    for attempt in range(1, _LLM_MAX_RETRY + 1):
        print('正在用 AI 读懂协议表(第 %d 次尝试)…' % attempt, flush=True)
        content = _llm_chat(client, messages)
        print('  正在整理 AI 返回的字段…', flush=True)
        doc = _extract_json(content)
        if doc is None:
            last_err = '模型未返回可解析 JSON'
            messages.append({'role': 'assistant', 'content': content})
            messages.append({'role': 'user',
                             'content': '你的输出无法解析为 JSON。请只输出符合 Schema 的 JSON，不要任何解释。'})
            continue
        if not doc.get('protocol'):
            doc['protocol'] = proto_name
        # 先做确定性修复(block 边界 + total_len 回填)，把「字段末尾超过
        # total_len」这类布局自洽、仅 total_len 填错的问题就地消解，避免
        # 无谓重试直至耗尽次数。
        for fx in autofix_norm(doc):
            print('  [autofix]', fx)
        for fx in reconcile_total_len(doc):
            print('  [autofix]', fx)
        errors, warnings = validate_norm(doc)
        for w in warnings:
            print('  [warn]', w)
        if not errors:
            return doc
        last_err = '; '.join(errors[:8])
        messages.append({'role': 'assistant', 'content': content})
        messages.append({'role': 'user',
                         'content': '你输出的 JSON 校验未通过，请修正以下问题后重新输出完整 JSON：\n- '
                                    + '\n- '.join(errors[:12])})
    raise SystemExit('LLM 规范化多次校验失败，最后错误：%s' % last_err)


def _tables_to_text(tables):
    """把 [(sheet, rows)] 序列化为紧凑文本(带行号/列号)喂给模型。空单元格省略。"""
    parts = []
    for sheet_name, rows in tables:
        parts.append('### SHEET: %s' % sheet_name)
        for ri, row in enumerate(rows):
            cells = []
            for ci, c in enumerate(row):
                if c is None:
                    continue
                s = str(c).strip()
                if s:
                    cells.append('c%d=%s' % (ci, s.replace('\n', ' / ')))
            if cells:
                parts.append('r%d | %s' % (ri, ' | '.join(cells)))
    return '\n'.join(parts)


def _extract_json(text):
    """从模型输出里提取 JSON 对象(容忍```json 包裹或前后噪声)。失败返回 None。"""
    if not text:
        return None
    m = re.search(r'```(?:json)?\s*(\{.*\})\s*```', text, re.S)
    raw = m.group(1) if m else None
    if raw is None:
        i, j = text.find('{'), text.rfind('}')
        raw = text[i:j + 1] if i != -1 and j > i else text
    try:
        return json.loads(raw)
    except Exception:
        return None


def main():
    ap = argparse.ArgumentParser(
        description='通用雷达协议 Lua dissector 生成器：输入 xlsx/csv 协议表或规范化 JSON，生成 Wireshark lua。')
    ap.add_argument('table', help='输入路径 (.xlsx / .csv / 规范化 .json)')
    ap.add_argument('-o', '--output', help='输出 lua 路径 (默认与输入同名 .lua)')
    ap.add_argument('--name', help='协议名 (默认取输入文件名)')
    ap.add_argument('--port', type=int, default=0,
                    help='默认 UDP 端口 (仅单包时生效；多包按名自动分配 MSOP/DIFOP)')
    ap.add_argument('--llm', choices=('auto', 'force', 'off'), default='off',
                    help='规范化策略：off=仅确定性解析(默认)；auto=解析失败自动转LLM；force=直接用LLM')
    ap.add_argument('--norm-out', help='把规范化中间 JSON 文档落盘到此路径(供审阅/手改/复现)')
    args = ap.parse_args()

    if not os.path.isfile(args.table):
        raise SystemExit('找不到输入文件: %s' % args.table)

    base = os.path.splitext(os.path.basename(args.table))[0]
    output = args.output or (os.path.splitext(args.table)[0] + '.lua')
    proto_name = args.name or base

    generate(args.table, output, proto_name, args.port,
             llm_mode=args.llm, norm_out=args.norm_out)


if __name__ == '__main__':
    main()
