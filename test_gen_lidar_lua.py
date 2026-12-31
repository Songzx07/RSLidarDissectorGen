#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""回归自检：覆盖轻量模型常见故障(错位、漏位域/枚举/公式、HEX/DEC选错、多插件共存)并校验生成 Lua 语法。"""
import copy
import os
import tempfile

import gen_lidar_lua as g

HERE = os.path.dirname(os.path.abspath(__file__))


def _check_lua_syntax(lua_path):
    """用 lupa 检查生成的 Lua 语法无误(可加载编译)。"""
    try:
        from lupa import LuaRuntime
    except ImportError:
        return
    lua = LuaRuntime()
    with open(lua_path, encoding='utf-8') as f:
        src = f.read()
    # 只编译检查语法，不执行 Wireshark API
    loader = lua.eval('function(code) local fn, err = load(code); return fn ~= nil, err end')
    ok, err = loader(src)
    assert ok, 'Lua 语法错误 (%s): %s' % (lua_path, err)


def _find_field(pkt, name):
    for f in pkt['fields']:
        if f.get('name') == name:
            return f
    raise AssertionError('缺少字段: %s.%s' % (pkt.get('name'), name))


def test_emx_autofix_and_hex_enum():
    doc = g.load_norm(os.path.join(HERE, 'examples/output/emx.norm.json'))
    g.autofix_norm(doc)
    g.enrich_and_sanitize_norm(doc)
    errs, _ = g.validate_norm(doc, strict=True)
    assert not errs, 'EMX 修复后仍有错误: %s' % errs

    # 1) MSOP 576字节 block 漏乘块数修复(192 -> 768, block_size=192, Crc32 移至 808)
    msop = doc['packets'][0]
    blk = _find_field(msop, 'point_data')
    crc = _find_field(msop, 'Crc32')
    assert blk['len'] == 768 and blk['block_size'] == 192
    assert crc['offset'] == 808 and crc['base'] == 'hex'

    # 2) return_mode 裸十六进制键 A/B/C/D 自动补 0x 且不被丢弃
    rm = _find_field(msop, 'return_mode')
    assert '0x0A' in rm['enum'] and rm['enum']['0x0A'] == 'Hist'
    assert rm['base'] == 'hex'

    # 3) DIFOP_2 100字节算术漂移(94+384 算成 378) 自动修正到 478，Crc32 到 496
    difop2 = doc['packets'][2]
    assert _find_field(difop2, 'SurfacePitchOffset')['offset'] == 478
    assert _find_field(difop2, 'Crc32')['offset'] == 496

    # 4) 故障码/DataId/逻辑地址应判 HEX，端口/电压/温度应判 DEC
    difop1 = doc['packets'][1]
    assert _find_field(difop1, 'FaultID')['base'] == 'hex'
    assert _find_field(difop1, 'DTCList')['base'] == 'hex'
    assert _find_field(difop1, 'DataId')['base'] == 'hex'
    assert _find_field(difop1, 'LogicalPhyAddress')['base'] == 'hex'
    assert _find_field(difop1, 'MsopDstPort')['base'] == 'dec'
    assert _find_field(difop1, 'MCU_VMON_VIN')['base'] == 'dec'
    assert _find_field(difop1, 'TMON_MCU_INT')['base'] == 'dec'


def test_em4_bits_enum_signed_and_base():
    doc = g.load_norm(os.path.join(HERE, 'examples/output/em4.norm.json'))
    g.autofix_norm(doc)
    g.enrich_and_sanitize_norm(doc)
    errs, _ = g.validate_norm(doc, strict=True)
    assert not errs, 'EM4 修复后仍有错误: %s' % errs

    msop, difop1 = doc['packets'][0], doc['packets'][1]

    # 1) main_temp(offset:-80) 从 int 修正为 uint 并提取 formula
    mt = _find_field(msop, 'main_temp')
    assert mt['type'] == 'uint' and mt['base'] == 'dec'
    assert 'offset:-80' in mt.get('formula', '')
    # VCSEL_interval 显式 signed 保持 int
    assert _find_field(msop, 'VCSEL_interval')['type'] == 'int'

    # 2) 枚举提取不带尾部斜杠与长段说明污染
    tm = _find_field(msop, 'time_mode')
    assert tm['enum']['0x00'] == 'Internal time'
    assert tm['enum']['0x03'] == 'gPTP'
    assert tm['base'] == 'hex'

    # 3) pack_mode 含 bit7~4，绝不能被误解析成脏枚举
    pm = _find_field(msop, 'pack_mode')
    assert pm.get('bits') and not pm.get('enum')

    # 4) DIFOP1 位域自动提取(不再退化成 {0: "Heating off / 0b", 7: "Reserved"})
    heater = _find_field(difop1, 'Lidar_Heater_Status')
    assert heater.get('bits') and len(heater['bits']) == 1 and heater['bits'][0]['lo'] == 0
    assert not heater.get('enum')
    ff = _find_field(difop1, 'LidarFunctionFault')
    assert len(ff.get('bits', [])) == 2 and not ff.get('enum')

    # 5) 进制选择校验
    assert _find_field(msop, 'protocol_version')['base'] == 'hex'
    assert _find_field(msop, 'Crc32')['base'] == 'hex'
    assert _find_field(msop, 'DataId')['base'] == 'hex'
    assert _find_field(msop, 'frame_rate')['base'] == 'hex'
    assert _find_field(msop, 'DataLength')['base'] == 'dec'
    assert _find_field(msop, 'Counter')['base'] == 'dec'


def test_m1p_dash_enum_and_false_enum_filter():
    doc = g.load_norm(os.path.join(HERE, 'examples/output/m1p.norm.json'))
    g.autofix_norm(doc)
    g.enrich_and_sanitize_norm(doc)
    errs, _ = g.validate_norm(doc, strict=True)
    assert not errs, 'M1P 错误: %s' % errs

    difop, msop = doc['packets'][0], doc['packets'][1]
    # 1) 过滤单条默认端口伪枚举
    assert 'enum' not in _find_field(difop, 'MSOP_Port')
    assert 'enum' not in _find_field(difop, 'DIFOP_Port')
    assert 'enum' not in _find_field(difop, 'Frequency_Setting')
    # 2) 提取 "0-未同步成功；1-外部时间已同步；2-时钟源掉线"
    ts = _find_field(difop, 'Timesync_Status')
    assert ts['enum']['0'] == '未同步成功' and ts['enum']['2'] == '时钟源掉线'
    # 3) 提取 "0x00表示..." 与 "0x00-双回波"
    rm = _find_field(msop, 'return_mode')
    assert rm['enum']['0x00'].startswith('双回波') and rm['base'] == 'hex'
    tm = _find_field(msop, 'time_mode')
    assert len(tm['enum']) == 4 and tm['base'] == 'hex'
    # 4) 提取公式 Temp=mems_tmp-80
    assert 'mems_tmp-80' in _find_field(msop, 'mems_tmp').get('formula', '')


def test_strict_validation_catches_gap_and_truncated_magic():
    # RS-Helios.norm.json 存在 2 字节 offset 断档(18 -> 20)，strict=True 必须拦截
    rs_h = g.load_norm(os.path.join(HERE, 'examples/output/RS-Helios.norm.json'))
    g.autofix_norm(rs_h)
    errs, _ = g.validate_norm(rs_h, strict=True)
    assert any('缺少 2 字节' in e for e in errs), '未拦截 2 字节断档: %s' % errs
    # 同时 MSOP block 12(100bytes) 应正确推断 block_size=100
    assert _find_field(rs_h['packets'][1], 'data_block').get('block_size') == 100

    # Helios.norm.json 8字节帧头只抄了7字节 magic(a5ff0055115555)，strict=True 必须拦截
    h = g.load_norm(os.path.join(HERE, 'Helios.norm.json'))
    g.autofix_norm(h)
    errs2, _ = g.validate_norm(h, strict=True)
    assert any('magic 长度' in e for e in errs2), '未拦截 magic 截断: %s' % errs2

    # 若 desc 中含完整帧头，autofix_magic 应能自动修复
    h_fix = copy.deepcopy(h)
    h_fix['packets'][0]['fields'][0]['desc'] = 'a5_ff_00_5a_11_11_55_55'
    g.autofix_norm(h_fix)
    assert h_fix['packets'][0]['magic'] == 'a5ff005a11115555'


def test_lua_generation_coexistence_and_edge_cases():
    with tempfile.TemporaryDirectory() as td:
        # 生成所有示例 norm.json 的 Lua 并做语法校验
        for fname, pname in [
            ('examples/output/em4.norm.json', 'RS-EM4'),
            ('examples/output/m1p.norm.json', 'RS-M1P'),
            ('examples/output/emx.norm.json', 'RS-EMX'),
            ('examples/output/RS-Helios.norm.json', 'RS-Helios'),
        ]:
            out_lua = os.path.join(td, pname + '.lua')
            g.generate(os.path.join(HERE, fname), out_lua, pname, 0)
            _check_lua_syntax(out_lua)
            with open(out_lua, encoding='utf-8') as f:
                code = f.read()
            # 确认链式端口 mux、完整 magic+长度匹配存在
            assert '_match(buf)' in code and '_mux' in code
            if pname == 'RS-Helios':
                # lidar_model 的枚举不得被 radar_name 写死覆盖
                assert 'RS-Helios-5515' in code

        # 单包协议 + 8字节时间戳 + 小端字段 + 真实 xlsx 离线路径
        edge_doc = {
            'protocol': 'RS-Edge',
            'packets': [{
                'name': 'DIFOP',
                'total_len': 16,
                'default_port': 7788,
                'magic': 'a5ff005a',
                'fields': [
                    {'offset': 0, 'len': 4, 'name': 'hdr', 'zh': '帧头', 'role': 'magic', 'type': 'bytes'},
                    {'offset': 4, 'len': 8, 'name': 'timestamp', 'zh': '时间戳', 'role': 'timestamp', 'type': 'bytes'},
                    {'offset': 12, 'len': 2, 'name': 'volt', 'zh': '电压', 'desc': '小端 单位1mV', 'role': 'normal', 'type': 'uint'},
                    {'offset': 14, 'len': 2, 'name': 'crc16', 'zh': 'CRC16', 'role': 'normal', 'type': 'uint'},
                ],
            }],
        }
        g.autofix_norm(edge_doc)
        g.enrich_and_sanitize_norm(edge_doc)
        edge_lua = os.path.join(td, 'edge.lua')
        g.render_lua(edge_doc, edge_lua, 0)
        _check_lua_syntax(edge_lua)
        with open(edge_lua, encoding='utf-8') as f:
            ec = f.read()
        assert 'Proto("rs_edge_difop"' in ec          # 单包也带协议前缀
        assert 'buf(4, 4):uint()' in ec and 'buf(8, 4):uint()' in ec  # 8字节时间戳不越界
        assert 't:add_le(' in ec                      # 小端字段走 add_le
        assert 'base.HEX' in ec and 'base.DEC' in ec

        # 确定性读取真实 xlsx(离线模式)并核对真实表边界情况
        airy_doc = g.build_norm_from_tables(
            g.load_tables(os.path.join(HERE, 'examples/protocols/Airy_MSOP_DIFOP.xlsx')), 'RS-Airy')
        g.autofix_norm(airy_doc)
        g.enrich_and_sanitize_norm(airy_doc)
        tb = _find_field(airy_doc['packets'][0], 'topboard_temp')
        assert '/4096 - 273.15' in tb.get('formula', ''), '公式被除号截断: %r' % tb.get('formula')
        gps = _find_field(airy_doc['packets'][1], 'GPS状态')
        assert len(gps.get('bits', [])) == 5, 'GPS状态应提取5个位域: %s' % gps.get('bits')
        assert gps['bits'][0]['enum']['1'] == '锁相'

        difop_doc = g.build_norm_from_tables(
            g.load_tables(os.path.join(HERE, 'examples/protocols/difop.xlsx')), 'RS-Difop')
        g.autofix_norm(difop_doc)
        g.enrich_and_sanitize_norm(difop_doc)
        vbd = _find_field(difop_doc['packets'][0], 'RX-479 VBD P端（Temp_TOP_RX_P）')
        assert not vbd.get('bits') and 'bit15:0' in vbd.get('formula', '')

        for xlsx, pname in [
            ('examples/protocols/Airy_MSOP_DIFOP.xlsx', 'RS-Airy'),
            ('examples/protocols/difop.xlsx', 'RS-Difop'),
        ]:
            out_lua = os.path.join(td, pname + '.lua')
            g.generate(os.path.join(HERE, xlsx), out_lua, pname, 0, llm_mode='off')
            _check_lua_syntax(out_lua)

        # 用 lupa 模拟 Wireshark 同时加载 RS-EM4.lua + RS-M1P.lua，验证同端口 6699 链式共存
        try:
            from lupa import LuaRuntime
            lua = LuaRuntime()
            lua.execute("""
            base = { DEC = 1, HEX = 2 }
            ProtoField = setmetatable({}, { __index = function(_, k)
                return function(...) return { kind = k, args = {...} } end
            end })
            local _ports = {}
            local _tbl = {}
            function _tbl:get_dissector(p) return _ports[p] end
            function _tbl:add(p, d) _ports[p] = d end
            DissectorTable = { get = function(_) return _tbl end }
            function Proto(id, label)
                local p = { id = id, label = label, fields = {} }
                function p:register_heuristic(_, fn) self._heur = fn end
                function p:call(buf, pinfo, tree) return self.dissector(buf, pinfo, tree) end
                return p
            end
            function make_buf(n, m4)
                local b = { _len = n, _m4 = m4 }
                function b:len() return self._len end
                function b:uint() return self._m4 end
                function b:uint64() return 0 end
                function b:le_uint() return 0 end
                function b:le_uint64() return 0 end
                function b:bytes() return { tohex = function() return "55aa5aa5" end } end
                return setmetatable(b, { __call = function(self, off, l)
                    if off == nil then return self end
                    return make_buf(l, self._m4)
                end })
            end
            function make_tree()
                local t = {}
                function t:add(...) return make_tree() end
                function t:add_le(...) return make_tree() end
                function t:append_text(...) end
                return t
            end
            """)
            for fn in ('RS-EM4.lua', 'RS-M1P.lua'):
                with open(os.path.join(td, fn), encoding='utf-8') as f:
                    lua.execute(f.read())
            # 1084 字节命中 RS-EM4 MSOP，1210 字节命中 RS-M1P MSOP_1210，互不抢包
            res = lua.eval("""(function()
                local tbl = DissectorTable.get("udp.port")
                local d6699 = tbl:get_dissector(6699)
                local p1 = { cols = {} }
                d6699:call(make_buf(1084, 0x55aa5aa5), p1, make_tree())
                local p2 = { cols = {} }
                d6699:call(make_buf(1210, 0x55aa5aa5), p2, make_tree())
                return p1.cols.protocol .. "|" .. p2.cols.protocol
            end)()""")
            assert res == 'RS-EM4 MSOP|RS-M1P MSOP_1210', '同端口共存分发失败: %r' % res
        except ImportError:
            pass

        # 非协议 sheet 过滤
        assert g._is_non_protocol_sheet('版本记录')
        assert g._is_non_protocol_sheet('Revision History')
        assert not g._is_non_protocol_sheet('HELIOS-DIFOP')


if __name__ == '__main__':
    test_emx_autofix_and_hex_enum()
    test_em4_bits_enum_signed_and_base()
    test_m1p_dash_enum_and_false_enum_filter()
    test_strict_validation_catches_gap_and_truncated_magic()
    test_lua_generation_coexistence_and_edge_cases()
    print('ALL TESTS PASSED')
