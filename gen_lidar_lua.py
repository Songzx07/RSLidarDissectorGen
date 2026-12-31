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
def _norm_type_to_lua(norm_type, length, base_str=None):
    """把规范化 type(uint/int/float/ipv4/ether/bytes) 映射为 Wireshark 类型。
    注意：Wireshark Lua 规定有符号整型(int8/16/32)只能用 base.DEC。"""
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
        b = 'base.DEC' if signed else (base_str or 'base.DEC')
        if length == 1:
            return ('int8' if signed else 'uint8', b)
        if length == 2:
            return ('int16' if signed else 'uint16', b)
        if length == 4:
            return ('int32' if signed else 'uint32', b)
        # 其它长度当 bytes 处理
        return ('bytes', None)
    return (None, None)


# ---- 十六进制 / 十进制展示进制裁决 ----

_DEC_PHYS_CN = ('端口', '计数', '次数', '长度', '数量', '列数', '转速', '帧率', '温度',
                '露点', '电压', '电流', '湿度', '角度', '相角', '相位', '间隔',
                '时间', '时长', '像素', '距离', '反射率', '标定', '增益', '频率')
_DEC_PHYS_EN = re.compile(
    r'(?:^|[\s_\-])(port|cnt|count|counter|len|length|size|speed|rpm|freq|frequency|rate|col|column|'
    r'temp|tmp|tmon|volt|vmon|imon|curr|current|hum|humidity|dew|angle|fov|yaw|'
    r'pitch|roll|phase|interval|time|duration|runningtime|pixel|dist|distance|'
    r'pwm|zero)(?:[\s_\-\d]|$)', re.I)

_HEX_ID_CN = ('帧头', '包头', '状态头', '信息头', '帧尾', '校验', '故障', '异常',
              '错误码', '掩码', '协议版本', '雷达类型', '雷达型号', '逻辑物理地址',
              '逻辑功能地址', '逻辑测试器地址', '网络地址')
_HEX_ID_EN = re.compile(
    r'(?:^|[\s_\-])(crc|crc16|crc32|checksum|csum|dataid|data_id|fault|faultid|'
    r'faultvalue|err|error|dtc|diag|mask|flag|flags|statuscode|status_code|'
    r'logical.*addr|netaddr|net_addr|protocol_?ver(?:sion)?|lidar_?type|'
    r'lidar_?model|hdr|header|tail|magic|sync)(?:[\s_\-\d]|$)', re.I)

_HEX_LITERAL_RE = re.compile(
    r'\b0x[0-9a-fA-F]+\b|(?:^|[\s:：])(?:[0-9A-Fa-f]{2}\s+){1,7}[0-9A-Fa-f]{2}(?:$|[\s~;；,/])')


def _enum_prefers_hex(enum, desc=''):
    """枚举键是否明确以十六进制(0x.. 或含 A-F)定义。"""
    if isinstance(enum, dict) and enum:
        for k in enum:
            ks = str(k).strip()
            if ks.lower().startswith('0x'):
                return True
            if re.fullmatch(r'[0-9a-fA-F]+', ks) and re.search(r'[a-fA-F]', ks):
                return True
    if desc and re.search(r'\b0x[0-9a-fA-F]+\s*(?:[:：=]|->|表示|-(?!\d))', desc):
        return True
    return False


def _split_camel(name):
    """把 CamelCase 标识符拆成下划线小写词(如 DTCList → dtc_list, MsopDstPort → msop_dst_port)。"""
    if not name:
        return ''
    s = re.sub(r'([A-Z]+)([A-Z][a-z])', r'\1_\2', str(name))
    s = re.sub(r'([a-z0-9])([A-Z])', r'\1_\2', s)
    return s.lower()


def resolve_base(name, length, desc='', meta=None, signed=False):
    """为整型 ProtoField 裁决展示进制('base.HEX' / 'base.DEC')。
    作为十六进制/十进制的唯一裁决口，兜底轻量模型遗漏或选错进制的问题。"""
    if signed:
        return 'base.DEC'
    meta = meta or {}
    role = (meta.get('role') or '').strip().lower()
    if role in ('magic', 'version'):
        return 'base.HEX'

    zh = str(meta.get('zh') or '')
    full_name = '%s %s' % (name or '', zh)
    n_low = _split_camel(name)
    enum = meta.get('enum')
    has_hex_enum = _enum_prefers_hex(enum, desc)

    # 1) 明确的十六进制标识类(CRC/DataID/故障码/协议版本/雷达类型/逻辑地址等)或 0x 枚举字段
    if any(k in full_name for k in _HEX_ID_CN) or _HEX_ID_EN.search(n_low) or has_hex_enum:
        return 'base.HEX'

    # 2) 强物理量/计数/端口/长度类一律用十进制
    if any(k in full_name for k in _DEC_PHYS_CN) or _DEC_PHYS_EN.search(n_low):
        return 'base.DEC'

    # 3) 显式 schema base 字段
    mb = str(meta.get('base') or '').strip().lower()
    if mb in ('hex', 'base.hex'):
        return 'base.HEX'
    if mb in ('dec', 'base.dec'):
        return 'base.DEC'

    # 4) 说明里以十六进制写法给出取值
    if desc and _HEX_LITERAL_RE.search(desc):
        return 'base.HEX'

    return 'base.DEC'


def _is_little_endian(desc='', meta=None):
    """字段是否显式声明小端序(默认网络字节序/大端)。"""
    meta = meta or {}
    end = str(meta.get('endian') or '').strip().lower()
    if end in ('le', 'little', 'little-endian', 'little_endian'):
        return True
    if end in ('be', 'big', 'big-endian', 'big_endian'):
        return False
    if desc and re.search(r'小端|little[\s_\-]?endian', desc, re.I):
        return True
    return False


# ---- 位域 / 枚举 / 公式的确定性提取与清洗(兜底轻量模型遗漏或误判) ----

_BITFIELD_HINT_RE = re.compile(
    r'(?:^|[\s/;；,，(（])(?:bit|b)\s*\[?\s*\d+(?:\s*[-~:]\s*(?:bit|b)?\d+)?\s*\]?\s*(?:[（(][^)）]{1,24}[)）])?\s*(?:[:：\-]|indicates\b|表示)|'
    r'第\s*\d+(?:\s*[-~到至]\s*\d+)?\s*位\s*[:：\-]?|'
    r'(?:^|[\s/;；,，])0b[01]+\s*[:：=]', re.I)

_BIT_SEG_RE = re.compile(
    r'(?:^|[\s/;；,，(（])(?:'
    r'(?:bit|b)\s*\[?\s*(\d+)(?:\s*[-~:]\s*(?:bit|b)?(\d+))?\s*\]?'
    r'|第\s*(\d+)(?:\s*[-~到至]\s*(\d+))?\s*位'
    r')\s*(?:[（(]([^)）]{1,24})[)）])?\s*(?:[:：]|-(?!\s*(?:bit|b|\d))|indicates\b|表示)\s*', re.I)


def _has_bitfield_syntax(desc):
    """判断说明文本是否按位(bit)定义子域。命中后绝不回退到整字段 parse_enum。"""
    if not desc:
        return False
    # 排除公式中的整字段写法(如 Y=(bit15:0)/128)
    cleaned = re.sub(r'=\s*\(\s*bit\d+:\d+\s*\)', '', desc, flags=re.I)
    return bool(_BITFIELD_HINT_RE.search(cleaned))


def parse_bits(desc, length):
    """从 desc 确定性提取位域定义列表 [{hi, lo, zh, enum?}]；无则返回 None。"""
    if not desc or length not in (1, 2, 4):
        return None
    cleaned = re.sub(r'=\s*\(\s*bit\d+:\d+\s*\)', '', desc, flags=re.I)
    matches = list(_BIT_SEG_RE.finditer(cleaned))
    if not matches:
        return None
    nbits = length * 8
    bits = []
    seen = set()
    for i, m in enumerate(matches):
        a = int(m.group(1) if m.group(1) is not None else m.group(3))
        b_raw = m.group(2) if m.group(1) is not None else m.group(4)
        b = int(b_raw) if b_raw is not None else a
        paren_title = (m.group(5) or '').strip()
        hi, lo = max(a, b), min(a, b)
        # 跳过越界、重复、以及覆盖整个字段宽度的非子位域(如 bit15:0)
        if lo < 0 or hi >= nbits or (hi - lo + 1) >= nbits or (hi, lo) in seen:
            continue
        seg_end = matches[i + 1].start() if i + 1 < len(matches) else len(cleaned)
        seg = cleaned[m.end():seg_end].strip().strip('/;；,，、').strip()
        if not seg and not paren_title:
            continue
        # 跳过预留位段
        seg_head = re.split(r'[\s/;；,，]', seg)[0].lower() if seg else ''
        if seg_head in ('reserved', 'rev', 'res', '预留', '保留') or seg.lower().startswith(('reserved', '预留', '保留')):
            continue
        # 切分位域标题与可能的位内取值映射(支持 "0b0: False / 0b1: True" 与 "锁相 = 1，失锁 = 0")
        sub_enum_m = re.search(r'(?:^|[\s/;；,，])(0b[01]+|0x[0-9a-fA-F]+|\d+)\s*(?:[:：=]|->|-(?!\d))\s*', seg)
        benum = None
        if sub_enum_m:
            title = paren_title or seg[:sub_enum_m.start()].strip().strip('/;；,，、:：').strip()
            benum = _parse_sub_bit_enum(seg[sub_enum_m.start():], hi - lo + 1)
        else:
            title = paren_title or seg
            # 支持 "锁相 = 1，失锁 = 0" 这种值在等号右侧的位内枚举写法
            benum = _parse_sub_bit_enum_rhs(seg, hi - lo + 1)
        title = re.sub(r'\s+', ' ', title).strip()[:32]
        if not title:
            title = 'bit%d' % lo if hi == lo else 'bit[%d:%d]' % (hi, lo)
        item = {'hi': hi, 'lo': lo, 'zh': title}
        if benum:
            item['enum'] = benum
        bits.append(item)
        seen.add((hi, lo))
    return bits if bits else None


def _parse_sub_bit_enum_rhs(text, width):
    """提取 '含义 = 数值' 形式的位内枚举(如 '锁相 = 1，失锁 = 0')。"""
    if not text:
        return None
    max_v = (1 << width) - 1
    out = {}
    for m in re.finditer(r'([^,，;；/\n=：:]{1,16}?)\s*=\s*(0b[01]+|0x[0-9a-fA-F]+|\d+)(?=$|[\s,，;；/\n])', text, re.I):
        lbl = m.group(1).strip()
        raw_k = m.group(2).lower()
        try:
            k = int(raw_k, 2) if raw_k.startswith('0b') else (int(raw_k, 16) if raw_k.startswith('0x') else int(raw_k))
        except ValueError:
            continue
        if 0 <= k <= max_v and lbl:
            out[str(k)] = lbl
    return out if out else None


def _parse_sub_bit_enum(text, width):
    """提取单个位段内部的取值映射(支持 0b0:/0b1:、0x..:、0:/1:)。"""
    pat = re.compile(r'(?<![0-9a-zA-Z_\-~])(0b[01]+|0x[0-9a-fA-F]+|\d+)\s*(?:[:：=]|->|-(?!\d))\s*', re.I)
    ms = list(pat.finditer(text))
    if not ms:
        return None
    max_v = (1 << width) - 1
    out = {}
    for i, m in enumerate(ms):
        raw_k = m.group(1).lower()
        try:
            k = int(raw_k, 2) if raw_k.startswith('0b') else (int(raw_k, 16) if raw_k.startswith('0x') else int(raw_k))
        except ValueError:
            continue
        if k < 0 or k > max_v:
            continue
        end = ms[i + 1].start() if i + 1 < len(ms) else len(text)
        lbl = _clean_enum_label(text[m.end():end])
        if lbl:
            out[str(k)] = lbl
    return out if out else None


# 枚举提取：从 desc 中识别 "键:含义" / "键-含义" / "键表示含义" 序列。
_ENUM_KEY = r'(?<![0-9a-zA-Z_\-~])(0x[0-9a-fA-F]+|\d+)\s*(?:[:：=]|->|表示|-(?!\d))\s*'
_ENUM_ITER = re.compile(_ENUM_KEY)
_ENUM_PROSE_STOP = re.compile(
    r'(?:[/;；]\s*(?:\d+\)|注[:：]|说明[:：]|note\b|if\b|when\b|synchronized\s*:))', re.I)


def _clean_enum_label(raw):
    """清洗枚举含义文本：切掉后续长段解释与尾部分隔符。"""
    if not raw:
        return ''
    s = _ENUM_PROSE_STOP.split(raw)[0]
    s = s.strip().strip('/,;，；、').strip()
    s = re.sub(r'\s+', ' ', s)
    return s[:48]


def parse_enum(desc):
    """
    尝试从 desc 提取枚举表，返回 {int_value: label_str}；无法识别返回 None。
    支持写法示例：
        "0x01:RS-Helios 0x02:RS-Robin" / "0：off 1：on" / "0-未同步；1-已同步" / "0x00表示内部计时"
    若 desc 含位域语法(bit0/0b0等)则拒绝，避免把位域误拼成整字节枚举。
    """
    if not desc or _has_bitfield_syntax(desc):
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
        label = _clean_enum_label(desc[val_start:val_end])
        if not label:
            continue
        # 含义若以"数字("开头(如 "0(dist)…")多为"字节位置说明"而非枚举含义，拒绝整个候选。
        if re.match(r'^\s*\d+\s*[（(]', label):
            return None
        # 单键时，含义若还是纯数字/区间/默认说明(如 "0-359" / "Default:0x70")则忽略。
        if len(matches) == 1:
            if re.fullmatch(r'[0-9\.\-~/ ]+', label):
                continue
            prefix = desc[:m.start()].lower()
            if re.search(r'(?:default|默认|因子|factor|offset|unit|单位)\s*[:：=]?\s*$', prefix):
                continue
        enum[key] = label
    return enum if len(enum) >= 1 else None


def _parse_enum_key(k, assume_hex=False):
    """把枚举键(int / '0x0A' / '10' / 'A')解析为 int；失败返回 None。"""
    if isinstance(k, int):
        return k
    s = str(k).strip()
    if not s:
        return None
    try:
        if s.lower().startswith('0x'):
            return int(s, 16)
        if s.lower().startswith('0b'):
            return int(s, 2)
        if assume_hex:
            return int(s, 16)
        return int(s, 10)
    except ValueError:
        if re.fullmatch(r'[0-9a-fA-F]+', s):
            try:
                return int(s, 16)
            except ValueError:
                return None
        return None


def _enum_keys_are_bare_hex(enum):
    """检查枚举键中是否存在无 0x 前缀的纯十六进制字母键(如 'A','B','C','D')。"""
    if not isinstance(enum, dict):
        return False
    for k in enum:
        ks = str(k).strip()
        if not ks.lower().startswith(('0x', '0b')) and re.fullmatch(r'[0-9a-fA-F]+', ks) and re.search(r'[a-fA-F]', ks):
            return True
    return False


def _sanitize_enum(enum, name='', desc='', length=1):
    """清洗枚举表：修复无 0x 前缀的十六进制键、过滤越界键和伪默认值枚举、清理标签噪点。"""
    if not isinstance(enum, dict) or not enum:
        return None
    bare_hex = _enum_keys_are_bare_hex(enum)
    desc_hex = _enum_prefers_hex(None, desc)
    max_val = (1 << (length * 8)) - 1 if length in (1, 2, 4) else None
    cleaned = {}
    for k, v in enum.items():
        ik = _parse_enum_key(k, assume_hex=bare_hex)
        if ik is None:
            continue
        if max_val is not None and (ik < 0 or ik > max_val):
            continue
        lbl = _clean_enum_label(str(v))
        if not lbl:
            continue
        # 保留 0x 风格便于 resolve_base 感知原表进制
        ks = str(k).strip()
        use_hex_fmt = bare_hex or ks.lower().startswith('0x') or desc_hex
        out_k = ('0x%02X' % ik) if use_hex_fmt else str(ik)
        cleaned[out_k] = lbl
    if not cleaned:
        return None
    # 过滤单条“默认端口/默认10Hz”这类伪枚举(会令非默认正常值在 Wireshark 里显示 Unknown)
    if len(cleaned) == 1:
        only_lbl = next(iter(cleaned.values())).lower()
        n_full = '%s %s' % (name or '', desc or '')
        is_phys = any(k in n_full for k in _DEC_PHYS_CN) or bool(_DEC_PHYS_EN.search(_split_camel(name)))
        if is_phys and ('默认' in only_lbl or 'default' in only_lbl):
            return None
    return cleaned


def enum_to_lua(enum):
    """{1:'on',0:'off'} 或 {'0x1':'on'} 或 {'A':'Hist'} -> '{ [1] = "on", [0] = "off" }'。"""
    bare_hex = _enum_keys_are_bare_hex(enum)
    parts = []
    seen = set()
    for k, v in enum.items():
        ik = _parse_enum_key(k, assume_hex=bare_hex)
        if ik is None or ik in seen:
            continue
        seen.add(ik)
        parts.append('[%d] = "%s"' % (ik, lua_str(_clean_enum_label(str(v)) or str(v))))
    return '{ ' + ', '.join(parts) + ' }'


def parse_formula(desc):
    """从 desc 提取精简换算公式或单位/精度提示；无则返回 None。"""
    if not desc:
        return None
    # 1) factor / offset / unit 写法(如 "factor:1, offset:-80, Unit:°C" 或 "factor:0.01 deg")
    m = re.search(
        r'(factor\s*[:：=]\s*[\d.\-]+(?:\s*[,，;；]?\s*offset\s*[:：=]\s*[\d.\-]+)?'
        r'(?:\s*[,，;；]?\s*(?:unit|单位)?\s*[:：=]?\s*[^\s/;；,，]{1,12})?)', desc, re.I)
    if m:
        return re.sub(r'\s+', ' ', m.group(1)).strip().rstrip(',;，；/')[:48]
    # 2) 显式等式(含算术运算符，保留除号 /，如 "T = 503.975 * topboard_temp /4096 - 273.15" / "Y=(bit15:0)/128")
    m = re.search(r'([A-Za-z\u4e00-\u9fff_][A-Za-z0-9\u4e00-\u9fff_]{0,12}\s*=\s*[^;；。\n]{2,56})', desc)
    if m and re.search(r'[*/+\-]', m.group(1)) and not re.search(r'==', m.group(1)):
        cand = m.group(1).strip().rstrip(',;，；/')
        if len(cand) <= 64:
            return cand
    # 3) 明确单位/精度(如 "单位1mV" / "单位为0.01度" / "精度为0.01°")
    m = re.search(r'((?:单位|精度|分辨率)\s*(?:为|[:：=])?\s*[\d.]+\s*[a-zA-Z°℃%μΩ度/]+)', desc)
    if m:
        return m.group(1).strip()[:40]
    return None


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
        # 进制裁决：对无符号整型按字段语义/说明/schema统一决定 HEX 或 DEC(有符号固定 DEC)。
        if t in ('uint8', 'uint16', 'uint32'):
            base = resolve_base(name, length, desc, meta, signed=False)
        elif t in ('int8', 'int16', 'int32'):
            base = 'base.DEC'
        # 中文名：优先 meta.zh，否则英->中词典。
        disp = meta.get('zh') or zh_name(name)
        label = lua_str(disp)
        abbr = '%s.f%03d' % (self.proto_abbr, self._n - 1)
        # 位域：仅整型字段生效。给了 bits(或从 desc 兜底识别出 bits)就不再解析字段级枚举。
        raw_bits = meta.get('bits')
        if not raw_bits and t in ('uint8', 'uint16', 'uint32'):
            raw_bits = parse_bits(desc, length)
        bit_fields = self._add_bits(sid, abbr, t, base, raw_bits) \
            if t in ('uint8', 'uint16', 'uint32') else []
        # 枚举：优先 meta.enum(经清洗)，否则从 desc 解析(仅整型、且无 bits/无位域语法)。
        enum = None
        if t in ('uint8', 'uint16', 'uint32') and not bit_fields:
            if isinstance(meta.get('enum'), dict) and meta['enum']:
                enum = _sanitize_enum(meta['enum'], name, desc, length)
            elif not _has_bitfield_syntax(desc):
                enum = _sanitize_enum(parse_enum(desc), name, desc, length)
            # 若清洗后得到带 0x 键的枚举，复核一次进制(如 frame_rate 0x0A:10Hz)
            if enum and _enum_prefers_hex(enum, desc):
                base = 'base.HEX'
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
    # PN 号(Part Number/固件编号)与多字节序列号(SN): 原始编码串展示
    compact = re.sub(r'[^a-z0-9]', '', n)
    if compact.endswith('pn') or re.search(r'(^|[\s_\-])pn([\s_\-]|$)', n):
        return True
    if ('序列号' in name or compact in ('sn', 'intsn') or re.search(r'(^|[\s_\-])sn([\s_\-]|$)', n)) and length <= 8:
        return True
    head_cn = ('帧头', '包头', '状态头', '信息头', '同步头', '同步标志', '帧尾')
    # 帧头/帧尾类关键词用词边界匹配，避免 'sop' 误伤 MSOP/DIFOP 等前缀字段名。
    head_en = ('header', 'hdr', 'sync', 'pkt_head', 'pkthead', 'statushdr', 'infohdr', 'tail')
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
        has_enum = bool(meta.get('enum')) or (not _has_bitfield_syntax(desc) and bool(parse_enum(desc)))
        if radar_name and _is_lidar_type(name) and not has_enum and not meta.get('bits'):
            # 无枚举的「雷达类型」字段：显示实际十六进制字节并附协议名里的型号提示。
            kinds.append(('radar', None))
        elif role == 'reserved' or (not role and _is_reserved(name)):
            kinds.append(('skip', None))
        elif role == 'timestamp' or (not role and _is_timestamp(name, length)):
            kinds.append(('timestamp', None))
        elif role == 'block' or (not role and _is_block(name, length)):
            kinds.append(('block', None))
        elif role == 'version' or role == 'magic' or (
                not has_enum and not meta.get('formula')
                and not meta.get('bits') and not _has_bitfield_syntax(desc)
                and _is_rawhex(name, length)):
            # magic/帧头/帧尾/同步字、版本号、PN/SN 等无数值含义字段，原样十六进制串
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
        is_le = _is_little_endian(desc, meta)
        add_fn = 'add_le' if is_le else 'add'
        uint_fn = 'le_uint' if is_le else 'uint'
        uint64_fn = 'le_uint64' if is_le else 'uint64'
        # 越界保护：字段超出实际包长则跳过，避免 "Range is out of bounds"。
        lines.append('    if len >= %d then' % (off + length))
        if kind == 'radar':
            # 雷达类型(无枚举时)：同时保留原始十六进制字节值与协议名型号提示，便于排障核对。
            lines.append('        t:add(buf(%d, %d), "%s: 0x" .. buf(%d, %d):bytes():tohex(true) .. " (%s)")'
                         % (off, length, lua_str(disp), off, length, lua_str(radar_name)))
        elif kind == 'timestamp':
            if length >= 10:
                # 10字节时间戳：前6字节秒 + 后4字节微秒
                lines.append('        local ts_sec = buf(%d, 6):%s()' % (off, uint64_fn))
                lines.append('        local ts_usec = buf(%d, 4):%s()' % (off + 6, uint_fn))
                lines.append('        t:add(buf(%d, %d), "%s: " .. tostring(ts_sec) .. "." .. string.format("%%06d", ts_usec) .. " (unix)")'
                             % (off, length, lua_str(disp)))
            elif length == 8:
                # 8字节时间戳：前4字节秒 + 后4字节微秒(避免旧版硬编码 off+6,4 越界崩溃)
                lines.append('        local ts_sec = buf(%d, 4):%s()' % (off, uint_fn))
                lines.append('        local ts_usec = buf(%d, 4):%s()' % (off + 4, uint_fn))
                lines.append('        t:add(buf(%d, %d), "%s: " .. tostring(ts_sec) .. "." .. string.format("%%06d", ts_usec) .. " (unix)")'
                             % (off, length, lua_str(disp)))
            else:
                lines.append('        t:add(buf(%d, %d), "%s: 0x" .. buf(%d, %d):bytes():tohex(true))'
                             % (off, length, lua_str(disp), off, length))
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
            # 版本号/帧头/包头/PN/SN 等无明确数值含义的字段：原样十六进制串显示
            # (如 b0900465)，不做数值换算、不加分隔符。
            lines.append('        t:add(buf(%d, %d), "%s: " .. buf(%d, %d):bytes():tohex(true))'
                         % (off, length, lua_str(disp), off, length))
        else:
            var, bit_fields = var
            formula = meta.get('formula') or parse_formula(desc)
            if bit_fields:
                # 有位域：父字段同时展示十六进制与二进制串(如 0x05 (0b0000 0101))，再逐位挂子字段。
                lines.append('        local pv = buf(%d, %d):%s()' % (off, length, uint_fn))
                lines.append('        local bt = t:add(buf(%d, %d), "%s: " .. string.format("0x%%0%dx", pv) .. " (" .. rs_to_bin(pv, %d) .. ")")'
                             % (off, length, lua_str(disp), length * 2, length * 8))
                if formula:
                    lines.append('        bt:append_text(" [%s]")' % lua_str(str(formula)))
                for bvar, _hi, _lo in bit_fields:
                    lines.append('        bt:%s(%s, buf(%d, %d))' % (add_fn, bvar, off, length))
            elif formula:
                # 有换算公式：把公式原文附在字段值后展示(仅提示，不代算)。
                lines.append('        t:%s(%s, buf(%d, %d)):append_text(" [%s]")'
                             % (add_fn, var, off, length, lua_str(str(formula))))
            else:
                lines.append('        t:%s(%s, buf(%d, %d))' % (add_fn, var, off, length))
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
    """判断是否为「雷达类型」字段(不含 lidar_model/雷达型号，避免覆盖具体型号枚举)。"""
    n = name.lower()
    return ('雷达类型' in name or 'lidar_type' in n or 'lidartype' in n or 'radar_type' in n)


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
        for k in ('role', 'type', 'base', 'endian', 'enum', 'zh', 'bits', 'formula', 'block_size'):
            if meta.get(k):
                item[k] = meta[k]
        fs.append(item)
    return {
        'name': name,
        'total_len': total_len,
        'default_port': default_port,
        'magic': (''.join('%02x' % x for x in magic)) if magic else None,
        'fields': fs,
    }


def _packet_fields(pkt):
    """规范化 packet dict -> build_dissector 需要的 (off,len,name,desc,meta) 列表。"""
    out = []
    for fld in pkt.get('fields', []):
        meta = {}
        for k in ('role', 'type', 'base', 'endian', 'enum', 'zh', 'bits', 'formula', 'block_size'):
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


def build_packet(pkt, proto_prefix, port_override, bound_ports, radar_name=None, proto_name=None):
    """
    从规范化 packet dict 生成一段 lua，返回 (lua_lines, stat) 或 None(无字段)。
    这是 xlsx 确定性路径与 LLM/JSON 路径的共同生成核心。
    radar_name: 协议名里 RS 后面的雷达型号，供无枚举的「雷达类型」字段附型号提示。
    """
    fields = _packet_fields(pkt)
    if not fields:
        return None
    sub_name = pkt['name']
    fields_end = fields[-1][0] + fields[-1][1]
    total_len = int(pkt.get('total_len') or fields_end)
    magic = _hexstr_to_bytes(pkt.get('magic'))

    slug = slugify(sub_name)
    proto_id = '%s_%s' % (proto_prefix, slug) if proto_prefix else slug
    proto_var = '%s_proto' % proto_id
    # Protocol 列展示带上协议名，方便多雷达插件共存时一眼分辨命中的是哪款雷达。
    if proto_name and proto_name.lower() not in sub_name.lower():
        proto_label = '%s %s' % (proto_name, sub_name)
    else:
        proto_label = sub_name
    port = port_override if port_override else int(pkt.get('default_port') or 0)

    lb = LuaBuilder(proto_var, proto_id)

    lines = []
    lines.append('-- ---------------- %s ----------------' % sub_name)
    lines.append('local %s = Proto("%s", "%s")' % (proto_var, proto_id, lua_str(proto_label)))
    body = build_dissector(lb, fields, total_len, lua_str(proto_label), radar_name)
    lines.extend(lb.pf_decls)
    lines.append('')
    lines.append(lb.fields_reg_line())
    lines.append('')
    lines.extend(body)
    lines.append('')

    fixed_len = (total_len > 0 and fields_end == total_len)
    if magic:
        magic_hex = ''.join('%02x' % x for x in magic)
        magic_len = len(magic)
        lines.append('-- Match by full header magic%s (supports multi-radar coexistence)'
                     % (' + exact length' if fixed_len else ''))
        lines.append('local function %s_match(buf)' % proto_id)
        if fixed_len:
            lines.append('    if buf:len() ~= %d then return false end' % total_len)
        else:
            lines.append('    if buf:len() < %d then return false end' % max(magic_len, 8))
        if magic_len == 4:
            lines.append('    return buf(0, 4):uint() == 0x%s' % magic_hex)
        else:
            lines.append('    return string.lower(buf(0, %d):bytes():tohex(true)) == "%s"' % (magic_len, magic_hex))
        lines.append('end')
        lines.append('local function %s_heuristic(buf, pinfo, tree)' % proto_id)
        lines.append('    if not %s_match(buf) then return false end' % proto_id)
        lines.append('    %s.dissector(buf, pinfo, tree)' % proto_var)
        lines.append('    return true')
        lines.append('end')
        lines.append('%s:register_heuristic("udp", %s_heuristic)' % (proto_var, proto_id))
        lines.append('')
    if port:
        if magic:
            # 端口兜底链式分发：先按帧头+包长校验，不匹配则透传给之前注册在同端口的插件，
            # 实现多款速腾雷达(同用 6699/7788)或同文件多子包(DIFOP1/DIFOP2)在 Wireshark 中共存。
            mux_id = '%s_mux' % proto_id
            lines.append('local _udp_tbl_%s = DissectorTable.get("udp.port")' % proto_id)
            lines.append('local _prev_%s = _udp_tbl_%s:get_dissector(%d)' % (proto_id, proto_id, port))
            lines.append('local %s_proto = Proto("%s", "%s (Port %d)")'
                         % (mux_id, mux_id, lua_str(proto_label), port))
            lines.append('function %s_proto.dissector(buf, pinfo, tree)' % mux_id)
            lines.append('    if %s_match(buf) then return %s.dissector(buf, pinfo, tree) end'
                         % (proto_id, proto_var))
            lines.append('    if _prev_%s then return _prev_%s:call(buf, pinfo, tree) end'
                         % (proto_id, proto_id))
            lines.append('    return 0')
            lines.append('end')
            lines.append('_udp_tbl_%s:add(%d, %s_proto)' % (proto_id, port, mux_id))
            lines.append('')
            bound_ports.add(port)
        elif port not in bound_ports:
            lines.append('DissectorTable.get("udp.port"):add(%d, %s)' % (port, proto_var))
            lines.append('')
            bound_ports.add(port)
        else:
            lines.append('-- (port %d already bound to another dissector; use heuristic/Decode As)' % port)
            lines.append('')
            port = 0

    stat = {
        'sub': sub_name, 'fields': len(fields),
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


def validate_norm(doc, strict=False):
    """
    规范化文档校验护栏(拦 LLM 幻觉 / 结构错误)。返回 (errors, warnings)。
    - 结构: protocol/packets/字段必备键，offset>=0、len>0
    - 长度自洽: 严禁重叠(off < cursor)；strict=True(LLM 自愈环)时，非 block 的 offset 断档、
      block 后带尾部却未达 total_len、magic 字节数与帧头字段 len 不符也判硬错误以触发重试。
    - 位域/枚举合法性: bits 范围合法，enum 键可解析。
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
        mg_clean = re.sub(r'[^0-9a-fA-F]', '', str(mg)) if mg else ''
        if mg and (not mg_clean or len(mg_clean) % 2 != 0):
            errors.append('%s magic 非偶数位十六进制: %r' % (tag, mg))

        # 核对 magic 字节数是否与帧头字段 len 一致(拦截如 8 字节帧头只抄出 7 字节的截断)
        magic_fld = next((f for f in flds if (f.get('role') or '').lower() == 'magic'), None)
        if mg_clean and len(mg_clean) % 2 == 0 and magic_fld and isinstance(magic_fld.get('len'), int):
            mlen = magic_fld['len']
            if 1 <= mlen <= 8 and len(mg_clean) // 2 != mlen:
                msg = ('%s magic 长度 %d 字节(%s)与帧头字段 %s 的 len=%d 不符，请逐字节核对原表帧头'
                       % (tag, len(mg_clean) // 2, mg_clean, magic_fld.get('name', '?'), mlen))
                (errors if strict else warnings).append(msg)

        cursor = None
        prev_role = ''
        has_block_before_tail = False
        block_seen = False
        for fi, fld in enumerate(flds):
            ftag = '%s.field[%d](%s)' % (tag, fi, fld.get('name', '?'))
            for key in ('offset', 'len'):
                if not isinstance(fld.get(key), int):
                    errors.append('%s 缺少整数 %s' % (ftag, key))
            off, ln = fld.get('offset'), fld.get('len')
            role = (fld.get('role') or '').strip().lower()
            if role == 'block':
                block_seen = True
            elif block_seen:
                has_block_before_tail = True
            if isinstance(off, int) and off < 0:
                errors.append('%s offset 为负数: %d' % (ftag, off))
            if isinstance(ln, int) and ln <= 0:
                errors.append('%s len 须为正整数: %d' % (ftag, ln))
            if isinstance(off, int) and isinstance(ln, int) and ln > 0:
                if cursor is not None and off < cursor:
                    errors.append('%s offset 重叠: 上一字段结束于 %d，本字段 offset=%d(重叠 %d 字节)'
                                  % (ftag, cursor, off, cursor - off))
                elif cursor is not None and off > cursor:
                    gap = off - cursor
                    msg = ('%s offset 不连续: 上一字段结束于 %d，本字段 offset=%d(缺少 %d 字节，请核对原表是否漏行或算错偏移)'
                           % (ftag, cursor, off, gap))
                    if strict and role != 'block' and prev_role != 'block':
                        errors.append(msg)
                    else:
                        warnings.append(msg)
                cursor = off + ln
            prev_role = role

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

            # enum 键合法性校验
            enum = fld.get('enum')
            if enum is not None:
                if not isinstance(enum, dict):
                    errors.append('%s enum 必须为对象' % ftag)
                else:
                    bare_hex = _enum_keys_are_bare_hex(enum)
                    for ek in enum:
                        if _parse_enum_key(ek, assume_hex=bare_hex) is None:
                            errors.append('%s enum 键无法解析为整数/十六进制: %r' % (ftag, ek))

        tl = pkt.get('total_len')
        if isinstance(tl, int) and cursor is not None and cursor > tl:
            errors.append('%s 字段末尾 %d 超过 total_len %d' % (tag, cursor, tl))
        elif isinstance(tl, int) and cursor is not None and cursor < tl:
            shortfall = tl - cursor
            if strict and has_block_before_tail:
                errors.append('%s 字段末尾 %d 小于包总长 %d(差 %d 字节)，请核对点云 block 总长度(是否漏乘块数)及尾部字段 offset'
                              % (tag, cursor, tl, shortfall))
            else:
                warnings.append('%s 字段合计 %d < total_len %d(可能有变长/尾部 block)' % (tag, cursor, tl))
    return (errors, warnings)


def load_norm(path):
    """读取规范化 JSON 文档。"""
    with open(path, encoding='utf-8') as f:
        return json.load(f)


def autofix_magic(doc):
    """确定性核对/修正 magic：统一十六进制格式，并用帧头字段 desc 反查防模型漏抄字节。"""
    fixes = []
    for pkt in doc.get('packets', []):
        pname = pkt.get('name', '?')
        flds = pkt.get('fields') or []
        raw_mg = pkt.get('magic')
        if raw_mg:
            clean = re.sub(r'[^0-9a-fA-F]', '', str(raw_mg)).lower()
            if clean != raw_mg:
                pkt['magic'] = clean or None
        magic_fld = next((f for f in flds if (f.get('role') or '').lower() == 'magic'), None)
        if magic_fld and isinstance(magic_fld.get('len'), int):
            mlen = magic_fld['len']
            cur = pkt.get('magic') or ''
            desc_bytes = _parse_magic_from_text(magic_fld.get('desc', '') or '')
            if desc_bytes and len(desc_bytes) == mlen:
                desc_hex = ''.join('%02x' % x for x in desc_bytes)
                if cur.lower() != desc_hex:
                    fixes.append('%s: magic %r → %r(按帧头说明精确提取)' % (pname, cur or None, desc_hex))
                    pkt['magic'] = desc_hex
    return fixes


def autofix_norm(doc):
    """
    自动修复护栏级别可确定性纠正的问题，无需人工/外力介入。返回修复说明列表 fixes。

    覆盖场景(只在数学上可唯一确定时才改，绝不掩盖漏行)：
      0. magic 确定性核对(帧头 desc 与 packet.magic 对齐)。
      1. 纯累加算术漂移：若所有字段 len 均为正且 Σlen == total_len(无漏行)，
         直接按 len 累加纠正模型算错的 offset(如 94+384 算成 378)。
      2. block 起点/终点边界对齐：前向对齐前一字段结尾、末块长度补齐到下一锚点。
      3. 单 block + 尾部总长缺口：若尾部字段紧贴 block 且 (total_len - tail_len - block_off)
         恰好是原 block 长度的整数倍(模型只写了单块字节数漏乘块数)，自动展开并平移尾部。
      4. total_len 回填与 block_size 推断。
    """
    fixes = []
    fixes.extend(autofix_magic(doc))

    for pkt in doc.get('packets', []):
        flds = pkt.get('fields')
        if not isinstance(flds, list) or not flds:
            continue
        tl = pkt.get('total_len')
        pname = pkt.get('name', '?')

        # 1) 纯累加漂移修复：仅当全部 len>0 且 Σlen == total_len(确认无漏行)时重算 offset
        if isinstance(tl, int) and all(isinstance(f.get('len'), int) and f['len'] > 0 for f in flds):
            if sum(f['len'] for f in flds) == tl:
                cursor = 0
                drifted = 0
                for f in flds:
                    if f.get('offset') != cursor:
                        f['offset'] = cursor
                        drifted += 1
                    cursor += f['len']
                if drifted:
                    fixes.append('%s: Σlen(%d)==total_len，已按长度累加修正 %d 处 offset 算术漂移'
                                 % (pname, tl, drifted))

        # 2) 前向传播修正 block 的起点(offset)。非 block 字段的 offset 视为可信锚点。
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

        # 3) 一段连续 block 的最后一个，长度补齐到其后第一个"非 block 字段起点"(或 total_len)。
        for fi, fld in enumerate(flds):
            if fld.get('role') != 'block':
                continue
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

        # 4) 单 block + 尾部字段但末尾 < total_len：检查是否漏乘块数(精确整倍数)
        block_idxs = [i for i, f in enumerate(flds) if (f.get('role') or '').lower() == 'block']
        if len(block_idxs) == 1 and isinstance(tl, int):
            bi = block_idxs[0]
            if bi + 1 < len(flds):
                bf = flds[bi]
                boff, blen = bf.get('offset'), bf.get('len')
                tail = flds[bi + 1:]
                if (isinstance(boff, int) and isinstance(blen, int) and blen > 0
                        and all(isinstance(t.get('offset'), int) and isinstance(t.get('len'), int) and t['len'] > 0 for t in tail)):
                    # 检查尾部字段是否紧贴原 block 连续排列
                    tc = boff + blen
                    tail_contig = True
                    for t in tail:
                        if t['offset'] != tc:
                            tail_contig = False
                            break
                        tc += t['len']
                    tail_len = sum(t['len'] for t in tail)
                    target_blen = tl - boff - tail_len
                    if tail_contig and tc < tl and target_blen > blen and target_blen % blen == 0:
                        mult = target_blen // blen
                        delta = target_blen - blen
                        bf['len'] = target_blen
                        if not bf.get('block_size'):
                            bf['block_size'] = blen
                        for t in tail:
                            t['offset'] += delta
                        fixes.append('%s.%s: block 长度 %d → %d(%d×%d)，尾部 %d 个字段同步后移 +%d 字节'
                                     % (pname, bf.get('name', '?'), blen, target_blen,
                                        mult, blen, len(tail), delta))

    fixes.extend(reconcile_total_len(doc))
    fixes.extend(infer_block_size(doc))
    return fixes


def enrich_and_sanitize_norm(doc):
    """确定性语义补全与清洗：兜底轻量模型漏填 bits/enum/formula、选错有符号/进制、伪枚举等问题。"""
    fixes = []
    for pkt in doc.get('packets', []):
        pname = pkt.get('name', '?')
        for fld in pkt.get('fields', []):
            name = fld.get('name', '') or ''
            desc = fld.get('desc', '') or ''
            ln = fld.get('len')
            if not isinstance(ln, int) or ln <= 0:
                continue
            role = (fld.get('role') or 'normal').strip().lower()
            fld['role'] = role
            ftype = (fld.get('type') or '').strip().lower()

            # 1) 有符号 / 无符号防错：带负偏移换算(如 offset:-80 / Data-80)而未标 signed 的温度实为无符号字节
            if role == 'normal' and ln in (1, 2, 4):
                formula_txt = str(fld.get('formula') or '')
                combined = '%s %s' % (desc, formula_txt)
                explicit_signed = bool(re.search(r'(?<![a-z])signed\b|有符号|补码', combined, re.I))
                explicit_unsigned = bool(re.search(r'\bunsigned\b|无符号', combined, re.I))
                has_neg_offset = bool(re.search(r'offset\s*[:：=]\s*-\s*\d+|-\s*(?:40|50|80|100|273)\b|0\s*代表\s*-\s*\d+', combined, re.I))
                if ftype == 'int' and (explicit_unsigned or (has_neg_offset and not explicit_signed)):
                    fld['type'] = ftype = 'uint'
                    fixes.append('%s.%s: type int → uint(含负偏移/无符号说明)' % (pname, name))
                elif ftype == 'uint' and explicit_signed and not explicit_unsigned:
                    fld['type'] = ftype = 'int'
                    fixes.append('%s.%s: type uint → int(明确声明有符号)' % (pname, name))

            if role != 'normal':
                continue

            # 2) 位域确定性兜底：模型漏填 bits 时从 desc 提取，避免降级成错乱枚举
            if ln in (1, 2, 4) and ftype in ('uint', 'int', '') and not fld.get('bits') and _has_bitfield_syntax(desc):
                extracted_bits = parse_bits(desc, ln)
                if extracted_bits:
                    fld['bits'] = extracted_bits
                    fld.pop('enum', None)
                    fixes.append('%s.%s: 从说明补全 %d 个位域(bits)' % (pname, name, len(extracted_bits)))

            # 3) 枚举清洗与兜底：修正无 0x 的十六进制键、过滤伪默认值枚举、补全模型漏掉的枚举
            if ln in (1, 2, 4) and ftype in ('uint', '') and not fld.get('bits'):
                if isinstance(fld.get('enum'), dict) and fld['enum']:
                    orig_enum = fld['enum']
                    clean_e = _sanitize_enum(orig_enum, name, desc, ln)
                    if clean_e is None:
                        fld.pop('enum', None)
                        fixes.append('%s.%s: 移除无效/默认值伪枚举' % (pname, name))
                    elif clean_e != orig_enum:
                        fld['enum'] = clean_e
                        fixes.append('%s.%s: 规范化枚举键/标签(%d 项)' % (pname, name, len(clean_e)))
                elif not _has_bitfield_syntax(desc):
                    parsed_e = _sanitize_enum(parse_enum(desc), name, desc, ln)
                    if parsed_e:
                        fld['enum'] = parsed_e
                        fixes.append('%s.%s: 从说明补全枚举(%d 项)' % (pname, name, len(parsed_e)))

            # 4) 换算公式/单位兜底
            if not fld.get('formula') and desc:
                fm = parse_formula(desc)
                if fm:
                    fld['formula'] = fm
                    fixes.append('%s.%s: 从说明补全换算/单位 [%s]' % (pname, name, fm))

            # 5) 进制裁决回填到 JSON(便于人工审阅和手改覆盖)
            if ln in (1, 2, 4) and ftype in ('uint', 'int') and not fld.get('bits') and not _is_rawhex(name, ln):
                resolved = resolve_base(name, ln, desc, fld, signed=(ftype == 'int'))
                want_base = 'hex' if resolved == 'base.HEX' else 'dec'
                if fld.get('base') != want_base:
                    fld['base'] = want_base

            # 6) 小端标识回填
            if not fld.get('endian') and _is_little_endian(desc, fld):
                fld['endian'] = 'le'
    return fixes


def infer_block_size(doc):
    """确定性兜底：为缺 block_size 的 block 字段，从字段名/说明里推断单块字节数。

    不依赖 LLM——LLM 常漏填 block_size 导致点云区又被合并成一个大块。
    这里从 desc/name 里正则提取块结构描述(如“每块47字节”“共22个块”“Block×32”“block 12(100bytes)”)，
    在能唯一确定且能整除(或仅有<=16字节尾部)时补上 block_size。返回修复说明列表。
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
            allow_rem = False
            # 0) "Data block 12(100bytes)" 形式(含块数与单块字节数，允许少量尾部字节)
            mb = re.search(r'(?:block|数据块)\s*(\d+)\s*[（(]\s*(\d+)\s*(?:bytes?|字节)\s*[)）]', text, re.I)
            if mb:
                cnt, sz = int(mb.group(1)), int(mb.group(2))
                if cnt > 1 and sz >= 2 and cnt * sz <= ln and (ln - cnt * sz) <= 16:
                    bsz = sz
                    allow_rem = True
            # 1) 直接给出单块字节数：“每块47字节 / 每个块 47 Byte / 单块47B / 块大小47”
            if bsz is None:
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
            # 采纳条件：块数>1、单块>=2，且整除(或显式声明 N(M bytes) 仅剩少量尾部)。
            if bsz and bsz >= 2 and ln // bsz > 1 and (allow_rem or ln % bsz == 0):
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
    # 单包协议同样加协议名前缀，防止多款单包 DIFOP 插件在 Wireshark 中 Proto 重名冲突。
    prefix = slugify(proto_name)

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
        result = build_packet(pkt, prefix, port_override, bound_ports, radar_name, proto_name)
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
    fixes = autofix_norm(doc) + enrich_and_sanitize_norm(doc)
    for fx in fixes:
        print('  [autofix]', fx)

    print('正在核对字段是否完整、有无冲突…', flush=True)
    errors, warnings = validate_norm(doc, strict=False)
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
          "base": "hex|dec(可选，仅无符号整型；CRC/ID/故障码/协议版本/0x枚举填hex，端口/计数/温度/电压/转速/角度填dec)",
          "endian": "be|le(可选，默认be大端；仅当表格明确注明小端/little-endian时填le)",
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
1. 只处理“协议报文”sheet(MSOP/DIFOP 及其变体)。若当前 sheet 是“版本记录/CONTENT/目录/修订历史”等非协议表，返回 {"protocol":"...","packets":[]}。
2. 一个 MSOP 报文即使表格里分成 Header / Data / Tail 多段，也要合并成【一个】packet。点云数据部分用一个 role="block" 字段整体表示(name 如 data_block，len 取该段总字节数——注意乘以块数，不可只填单块字节数)，不要逐点展开。若表格说明点云区是由「N 个等长小块」重复构成(如“每个数据块 47 字节，共 22 个块”或“Block×N，每块 M 字节”)，务必把单块字节数填入 block_size(如 47)，len 填 N×M。
3. 一个 sheet 内若含多张相互独立的报文子表(例如两张不同长度的 DIFOP，各自带独立表头/段标题)，拆成【多个】packet，name 用其段标题(如 DIFOP_1、DIFOP_2)。每个 packet 的 total_len 必须等于【它自己】字段的实际末尾(最后一个字段 offset+len)，绝不可套用别的子表的长度；不同子表的字段不能混进同一个 packet。
4. offset 与 len 严格核对：表格有偏移列就对照核验，无偏移列则从 0 起严格累加(下一字段 offset == 上一字段 offset + len)，绝不跳号、不重叠、不漏行(包括每一行预留/Reserved 字节)。
5. role 判定：
   - 帧头/同步字 → magic，并把完整十六进制字节填到 packet.magic(字节数必须等于帧头字段 len)。
   - 名字或说明含 timestamp/时间戳、且>=8字节 → timestamp。
   - 名字含 REV/预留/保留 → reserved。
   - 点云数据块/大段重复数据(通常>=64字节) → block。
   - 名字含“版本号/版本/version”的多字节字段(如 PL版本号/PS版本号/AL版本号/软件版本号，通常2~8字节) → version。这类字段插件会原样按十六进制串展示(如 b0900465)，不做数值换算、不加分隔符。
   - 其余 → normal。
6. type 与 base(进制) 判定：
   - IP地址→ipv4；MAC→ether；名字像角度/坐标(pitch/yaw/x/y/z/q_*)的4字节→float；1/2/4字节整数→uint(仅当明确标注有符号/signed/补码时写 int；带负偏移换算如 offset:-80 / Data-80 的原始字节是无符号 uint)；其它→bytes。
   - base：CRC/DataId/故障码/错误码/状态码/逻辑地址/协议版本/雷达类型/0x 开头枚举 → "hex"；端口/计数/长度/温度/电压/电流/转速/角度/时间 → "dec"。有符号 int 只能用 dec。
7. enum 与 desc：
   - 当说明给出离散“取值→含义”映射(如 “0x00:双回波 0x04:最强回波” 或 “0-未同步 1-已同步”)时【必须】填入 enum；十六进制键必须带 "0x" 前缀(如 "0x0A"，不要写 "A")。
   - 不要把端口/帧率/计数等数值字段的单个“默认值说明”(如“默认端口6699”)写成 enum。
   - 纯粹的字节位置说明(如 “16:0(dist);1(Hist)”、“byte0-1: ...”)不是枚举，忽略。
   - 只要原表该行有说明/备注(含单位、公式、枚举、位域、帧头、默认值)，务必保留简洁原文在 desc 中，不要留空！
8. zh 必填：把英文/缩写字段名翻成简洁中文(如 lidar_type→雷达类型, temperature→温度, motor_speed→电机转速)。已是中文则原样。
9. magic 只保留十六进制数字(去掉 0x、空格、下划线)，如 "0xA5 0xFF 0x00 0x5A" → "a5ff005a"，并逐字节核对长度与帧头 len 一致。
10. 数值一律用整数类型，不要字符串包裹数字。只输出一个 JSON 对象。
11. bits(位域展开，DIFOP 状态字/故障码/使能标志尤其常见)：当整型字段(type=uint/int, len<=4)的说明按“位”给出含义时，把每个有效位/位段填入 bits 数组(跳过 Reserved/预留位)：
    - 识别写法：“bit0:电机故障 bit1:激光故障”、“b7~b4:通道号”、“[7:4]:xxx [3:0]:yyy”、“第0位:xxx 第1~2位:yyy”等。
    - hi/lo 为该位段的高/低位下标(单个位则 hi==lo)，下标以 0 为最低位；范围须落在 [0, len*8-1] 内。
    - 每个位域给简洁中文 zh；若该位段还带取值含义(如 “0b0:正常 0b1:故障”)则填该位域自己的 enum(键写 "0"/"1")。
    - bits 与字段级 enum 互斥：给了 bits 就不要再给整字段 enum。
12. formula(换算公式，电压/电流/温度/转速等监控量尤其常见)：当字段说明里给出把原始寄存器值换算成物理量的公式或精度单位(如 “电压=Data/100 V”、“factor:1, offset:-80, Unit:°C”、“单位:1mV”)时，提取精简原文填入 formula。无换算说明则省略该键。"""

_LLM_USER_TMPL = """协议名：{proto}

以下是协议表格的纯文本(r=行号, c=列号, 空单元格已省略, 同单元格换行以 ; 分隔)。请按规则转换为 JSON：

{tables}"""


_NON_PROTO_SHEET_RE = re.compile(
    r'版本|修订|变更|目录|封面|概览|history|revision|changelog|content|index|cover|readme|overview', re.I)


def _is_non_protocol_sheet(sheet_name):
    """按 sheet 名过滤目录/修订记录等非协议页，减少轻量模型上下文干扰。"""
    return bool(sheet_name and _NON_PROTO_SHEET_RE.search(str(sheet_name)))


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


def _normalize_sheet_with_llm(client, sheet_name, rows, proto_name, allow_empty=False):
    """按单个 sheet 调用 LLM 规范化 + 确定性修复 + 严格护栏校验，显著降低轻量模型长表漂移/漏字段概率。"""
    table_text = _tables_to_text([(sheet_name, rows)])
    user_msg = _LLM_USER_TMPL.format(proto=proto_name, tables=table_text)
    messages = [
        {'role': 'system', 'content': _LLM_SYSTEM_PROMPT},
        {'role': 'user', 'content': user_msg},
    ]

    last_err = None
    for attempt in range(1, _LLM_MAX_RETRY + 1):
        print('正在用 AI 读懂协议表 [%s](第 %d 次尝试)…' % (sheet_name, attempt), flush=True)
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
        # 若多 sheet 场景中本页确为非协议说明页，允许返回空 packets 并跳过
        if allow_empty and isinstance(doc.get('packets'), list) and not doc['packets']:
            print('  [跳过非协议页]', sheet_name, flush=True)
            return []
        for fx in autofix_norm(doc) + enrich_and_sanitize_norm(doc):
            print('  [autofix]', fx, flush=True)
        errors, warnings = validate_norm(doc, strict=True)
        for w in warnings:
            print('  [warn]', w, flush=True)
        if not errors:
            return doc.get('packets', [])
        last_err = '; '.join(errors[:8])
        messages.append({'role': 'assistant', 'content': content})
        messages.append({'role': 'user',
                         'content': '你输出的 JSON 校验未通过，请逐条核对原表修正以下问题后重新输出完整 JSON：\n- '
                                    + '\n- '.join(errors[:12])})
    raise SystemExit('LLM 规范化 [%s] 多次校验失败，最后错误：%s' % (sheet_name, last_err))


def normalize_with_llm(input_path, tables, proto_name):
    """
    LLM 规范化层：按 sheet 拆分调用轻量模型把任意表格转成规范化文档，
    每个 sheet 独立经过确定性修复、语义兜底与严格护栏自愈，最后合并。
    """
    try:
        from openai import OpenAI
    except ImportError:
        raise SystemExit('需要 openai 库：pip install openai')

    api_key = os.environ.get('LIDAR_LLM_KEY') or _LLM_DEFAULT_KEY
    client = OpenAI(api_key=api_key, base_url=_LLM_BASE_URL)

    # 先按 sheet 名过滤目录/修订记录页(若全被过滤则保留原列表)
    proto_tables = [(sn, rows) for sn, rows in tables if not _is_non_protocol_sheet(sn)]
    if not proto_tables:
        proto_tables = list(tables)

    # 忽略几乎为空的 sheet
    non_empty = []
    for sn, rows in proto_tables:
        filled = sum(1 for r in rows if any(c is not None and str(c).strip() for c in r))
        if filled >= 3:
            non_empty.append((sn, rows))
    if not non_empty:
        non_empty = proto_tables

    all_packets = []
    seen_names = {}
    multi_sheet = len(non_empty) > 1
    for sn, rows in non_empty:
        pkts = _normalize_sheet_with_llm(client, sn, rows, proto_name, allow_empty=multi_sheet)
        for p in pkts:
            pname = str(p.get('name') or sn).strip()
            if pname in seen_names:
                seen_names[pname] += 1
                p['name'] = '%s_%d' % (pname, seen_names[pname])
            else:
                seen_names[pname] = 1
                p['name'] = pname
            all_packets.append(p)

    if not all_packets:
        raise SystemExit('LLM 规范化未从任何 sheet 中提取到有效协议包。')
    return {'protocol': proto_name, 'packets': all_packets}


def _tables_to_text(tables):
    """把 [(sheet, rows)] 序列化为紧凑文本(带行号/列号)喂给模型。空单元格省略，换行以 ; 分隔防与除号混淆。"""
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
                    s_clean = re.sub(r'\s*[\r\n]+\s*', ' ; ', s)
                    cells.append('c%d=%s' % (ci, s_clean))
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
