import string

import sys
import z3

from fuddly.framework.plumbing import *

from fuddly.framework.node import *
from fuddly.framework.value_types import *
from fuddly.framework.data_model import *
from fuddly.framework.encoders import *
import fuddly.framework.dmhelpers.xml as xml
from fuddly.framework.dmhelpers.json import *
from fuddly.framework.dmhelpers.xml import tag_builder as xtb
from fuddly.framework.dmhelpers.xml import xml_decl_builder
from fuddly.framework.constraint_helpers import Constraint, Z3Constraint

class MyDF_DataModel(DataModel):

    file_extension = 'df'
    name = 'mydf'

    def build_data_model(self):

        test_node_desc = \
        {'name': 'TestNode',
         'contents': [
             # block 1
             {'section_type': MH.Ordered,
              'duplicate_mode': MH.Copy,
              'contents': [

                  {'contents': BitField(subfield_sizes=[21,2,1], endian=VT.BigEndian,
                                        subfield_values=[None, [0b10], [0,1]],
                                        subfield_val_extremums=[[500, 600], None, None]),
                   'name': 'val1',
                   'qty': (1, 5)},

                  {'name': 'val22'},

                  {'name': 'val21-qty',
                   'contents': UINT16_be(values=[2,4])},

                  {'name': 'middle',
                   'custo_set': MH.Custo.NTerm.FrozenCopy,
                   'custo_clear': MH.Custo.NTerm.MutableClone,
                   'separator': {'contents': {'name': 'sep',
                                              'contents': String(values=['\n'], absorb_regexp='\n+'),
                                              'absorb_csts': AbsNoCsts(regexp=True)}},
                   'contents': [{
                       'section_type': MH.Random,
                       'contents': [

                           {'contents': String(values=['OK', 'KO'], size=2),
                            'name': 'val2',
                            'qty': (1, 3)},

                           {'name': 'val21',
                            'qty_from': 'val21-qty',
                            'clone': 'val1'},

                           {'name': 'USB_desc',
                            'import_from': 'usb',
                            'data_id': 'STR'},

                           {'contents': lambda x: Node('cts', values=[x[0].to_bytes() \
                                                                      + x[1].to_bytes()]),
                            'name': 'val22',
                            'node_args': [('val21', 2), 'val3']}
                       ]}]},

                  {'contents': String(max_sz = 10),
                   'name': 'val3',
                   'sync_qty_with': 'val1',
                   'alt': [
                       {'conf': 'alt1',
                        'contents': SINT8(values=[1,4,8])},
                       {'conf': 'alt2',
                        'contents': UINT16_be(min=0xeeee, max=0xff56),
                        'determinist': True}]}
              ]},

             # block 2
             {'section_type': MH.Pick,
              'weights': (10,5),
              'contents': [
                  {'contents': String(values=['PLIP', 'PLOP'], size=4),
                   'name': 'val4'},

                  {'contents': SINT16_be(values=[-1, -3, -5, 7]),
                   'name': 'val5'}
              ]},

             # block 3
             {'section_type': MH.FullyRandom,
              'contents': [
                  {'contents': String(values=['AAA', 'BBBB', 'CCCCC']),
                   'name': ('val21', 2)},

                  {'contents': UINT8(values=[2, 4, 6, 8]),
                   'qty': (2, 3),
                   'name': 'val7'}
              ]}
         ]}


        def keycode_helper(blob, constraints, node_internals):
            off = blob.find(b'\xd2')
            if off > -1:
                return AbsorbStatus.Accept, off, None
            else:
                return AbsorbStatus.Reject, 0, None

        abstest_desc = \
        {'name': 'AbsTest',
         'contents': [

             {'name': 'prefix',
              'contents': UINT8(values=[0xcc, 0xff, 0xee])},

             {'name': 'variable_string',
              'contents': String(max_sz=20),
              'set_attrs': [NodeInternals.Abs_Postpone]},

             {'name': 'keycode',
              'contents': UINT16_be(values=[0xd2d3, 0xd2fe, 0xd2aa]),
              'absorb_helper': keycode_helper},

             {'name': 'variable_suffix',
              'contents': String(values=['END', 'THE_END'])}
         ]}


        abstest2_desc = \
        {'name': 'AbsTest2',
         'contents': [

             {'name': 'prefix',
              'contents': UINT8(values=[0xcc, 0xff, 0xee])},

             {'name': 'variable_string',
              'contents': String(max_sz=20),
              'set_attrs': [NodeInternals.Abs_Postpone]},

             {'name': 'keycode',
              'contents': UINT16_be(values=[0xd2d3, 0xd2fe, 0xd2aa])},

             {'name': 'variable_suffix',
              'contents': String(values=['END', 'THE_END'])}
         ]}


        separator_desc = \
        {'name': 'separator',
         'separator': {'contents': {'name': 'sep_nl',
                                    'contents': String(values=['\n'], absorb_regexp='[\r\n|\n]+'),
                                    'absorb_csts': AbsNoCsts(regexp=True)},
                       'prefix': False,
                       'suffix': False,
                       'unique': True},
         'contents': [
             {'section_type': MH.FullyRandom,
              'contents': [
                  {'name': 'parameters',
                   'separator': {'contents': {'name': ('sep',2),
                                              'contents': String(values=[' '], absorb_regexp=' +'),
                                              'absorb_csts': AbsNoCsts(regexp=True)}},
                   'qty': 3,
                   'contents': [
                       {'section_type': MH.FullyRandom,
                        'contents': [
                            {'name': 'color',
                             'determinist': True,  # used only for test purpose
                             'contents': [
                                 {'name': 'id',
                                  'contents': String(values=['color='])},
                                 {'name': 'val',
                                  'contents': String(values=['red', 'black'])}
                             ]},
                            {'name': 'type',
                             'contents': [
                                 {'name': ('id', 2),
                                  'contents': String(values=['type='])},
                                 {'name': ('val', 2),
                                  'contents': String(values=['circle', 'cube', 'rectangle'], determinist=False)}
                            ]},
                        ]}]},
                  {'contents': String(values=['AAAA', 'BBBB', 'CCCC'], determinist=False),
                   'qty': (4, 6),
                   'name': 'str'}
              ]}
         ]}

        separator_2_desc = \
        {'name': 'sep2',
         'separator': {'contents': {'name': 'sep', 'contents': String(values=[','])},
                       'prefix': False, 'suffix': False, 'unique': True,
                       'always': True, 'optional_tail': True},
         'contents': [
             {'name': 'c1', 'contents': '11'},
             {'name': 'c2', 'contents': '22'},
             {'name': 'c3', 'contents': '33', 'qty': (0,1)},
             {'name': 'c4', 'contents': '44', 'qty': (0,1)},
             {'name': 'c5', 'contents': '55', 'qty': (0,1), 'default_qty': 0},
             {'name': 'c6', 'contents': '66', 'qty': (0,1), 'default_qty': 0},
         ]}

        separator_3_desc = \
        {'name': 'sep3',
         'separator': {'contents': {'name': 'sep', 'contents': String(values=[','])},
                       'prefix': False, 'suffix': False, 'unique': True,
                       'always': True, 'optional_tail': False},
         'contents': [
             {'name': 'c1', 'contents': '11'},
             {'name': 'c2', 'contents': '22'}
         ]}


        sync_desc = \
        {'name': 'exist_cond',
         'shape_type': MH.Ordered,
         'contents': [
             {'name': 'opcode',
              'contents': String(values=['A1', 'A2', 'A3'], determinist=True, case_sensitive=False)},

             {'name': 'command_A1',
              'contents': String(values=['AAA', 'BBBB', 'CCCCC'], case_sensitive=False),
              'exists_if': (RawCondition('A1'), 'opcode'),
              'qty': 3},

             {'name': 'command_A2',
              'contents': UINT32_be(values=[0xDEAD, 0xBEEF]),
              'exists_if': (RawCondition('A2'), 'opcode')},

             {'name': 'command_A3',
              'exists_if': (RawCondition('A3'), 'opcode'),
              'contents': [
                  {'name': 'A3_subopcode',
                   'contents': BitField(subfield_sizes=[15,2,4], endian=VT.BigEndian,
                                        subfield_values=[None, [1,2], [5,6,12]],
                                        subfield_val_extremums=[[500, 600], None, None],
                                        determinist=False)},

                  {'name': 'A3_int',
                   'contents': UINT16_be(values=[10, 20, 30], determinist=False)},

                  {'name': 'A3_deco1',
                   'exists_if': (IntCondition(10), 'A3_int'),
                   'contents': String(values=['*1*0*'])},

                  {'name': 'A3_deco2',
                   'exists_if': (IntCondition(neg_val=[10]), 'A3_int'),
                   'contents': String(values=['+2+0+3+0+'])}
              ]},

             {'name': 'A31_payload',
              'contents': String(values=['$ A31_OK $', '$ A31_KO $'], determinist=False, case_sensitive=False),
              'exists_if': (BitFieldCondition(sf=2, val=[6,12]), 'A3_subopcode')},

             {'name': 'A32_payload',
              'contents': String(values=['$ A32_VALID $', '$ A32_INVALID $'], determinist=False, case_sensitive=False),
              'exists_if': (BitFieldCondition(sf=[0, 1, 2], val=[[500, 501], [1, 2], 5]), 'A3_subopcode')}
         ]}


        len_gen_desc = \
        {'name': 'len_gen',
         'contents': [
             {'name': 'len',
              'contents': LEN(UINT32_be),
              'node_args': 'payload',
              'absorb_csts': AbsNoCsts()},

             {'name': 'payload',
              'contents': String(min_sz=10, max_sz=100, determinist=False)},
         ]}


        offset_gen_desc = \
        {'name': 'off_gen',
         'custo_set': MH.Custo.NTerm.MutableClone,
         'contents': [
             {'name': 'prefix',
              'contents': String(size=10, alphabet='*+')},
              # 'contents': String(max_sz=10, min_sz=1, alphabet='*+')},

             {'name': 'body',
              # 'custo_set': MH.Custo.NTerm.MutableClone,
              'shape_type': MH.FullyRandom,
              'random': True,
              'contents': [
                  {'contents': String(values=['AAA']),
                   'qty': 10,
                   'name': 'str'},
                  {'contents': UINT8(values=[0x3F]),
                   'name': 'int'}
              ]},

             {'name': 'len',
              'contents': OFFSET(use_current_position=False, vt=UINT8),
              'node_args': ['prefix', 'int', 'body']},
         ]}


        misc_gen_desc = \
        {'name': 'misc_gen',
         'contents': [
             {'name': 'integers',
              'contents': [
                  {'name': 'int16',
                   'qty': (2, 10),
                   'contents': UINT16_be(values=[16, 1, 6], determinist=False)},

                  {'name': 'int32',
                   'qty': (3, 8),
                   'contents': UINT32_be(values=[32, 3, 2], determinist=False)}
              ]},

             {'name': 'int16_qty',
              'contents': QTY(node_name='int16', vt=UINT8),
              'node_args': 'integers'},

             {'name': 'int32_qty',
              'contents': QTY(node_name='int32', vt=UINT8),
              'node_args': 'integers'},

             {'name': 'tstamp',
              'contents': TIMESTAMP("%H%M%S"),
              'absorb_csts': AbsCsts(content=False)},

             {'name': 'crc',
              'contents': CRC(UINT32_be),
              'node_args': ['tstamp', 'int32_qty'],
              'absorb_csts': AbsCsts(content=False)}

         ]}



        shape_desc = \
        {'name': 'shape',
         'separator': {'contents': {'name': 'sep',
                                    'contents': String(values=[' [!] '])}},
         'contents': [

             {'weight': 20,
              'contents': [
                  {'name': 'prefix1',
                   'contents': String(size=10, alphabet='+')},

                  {'name': 'body_top',
                   'contents': [

                       {'name': 'body',
                        'separator': {'contents': {'name': 'sep2',
                                                   'contents': String(values=['::'])}},
                        'shape_type': MH.Random,
                        'contents': [
                            {'contents': String(values=['AAA', 'BBB']),
                             'qty': (0, 4),
                             'name': 'str'},
                            {'contents': UINT8(values=[0x3E]), # chr(0x3E) == '>'
                             'name': 'int'}
                        ]},

                   ]},

                   {'contents': String(values=['?','!']),
                    'name': 'int3'}
              ]},

             {'weight': 20,
              'contents': [
                  {'name': 'prefix2',
                   'contents': String(size=10, alphabet='>')},

                  {'name': 'body'}
              ]}
         ]}

        for_network_tg1 = Node('4tg1', vt=String(values=['FOR_TARGET_1']))
        for_network_tg1.set_semantics(['TG1'])

        for_network_tg2 = Node('4tg2', vt=String(values=['FOR_TARGET_2']))
        for_network_tg2.set_semantics(['TG2'])

        for_net_default_tg = Node('4default', vt=String(values=['FOR_DEFAULT_TARGET']))

        basic_intg = Node('intg', vt=UINT16_be(values=[10]))

        enc_desc = \
        {'name': 'enc',
         'contents': [
             {'name': 'data0',
              'contents': String(values=['Plip', 'Plop']) },
             {'name': 'crc',
              'contents': CRC(vt=UINT32_be, after_encoding=False),
              'node_args': ['enc_data', 'data2'],
              'absorb_csts': AbsFullCsts(content=False, similar_content=False)},
             {'name': 'enc_data',
              'encoder': GZIP_Enc(6),
              'set_attrs': [NodeInternals.Abs_Postpone],
              'contents': [
                 {'name': 'len',
                  'contents': LEN(vt=UINT8, after_encoding=False),
                  'node_args': 'data1',
                  'absorb_csts': AbsFullCsts(content=False, similar_content=False)},
                 {'name': 'data1',
                  'contents': String(values=['Test!', 'Hello World!'], codec='utf-16-le') },
              ]},
             {'name': 'data2',
              'contents': String(values=['Red', 'Green', 'Blue']) },
         ]}


        example_desc = \
        {'name': 'ex',
         'contents': [
             {'name': 'data0',
              'contents': String(values=['Plip', 'Plop']) },

             {'name': 'data_group',
              'contents': [

                 {'name': 'len',
                  'mutable': False,
                  'contents': LEN(vt=UINT8, after_encoding=False),
                  'node_args': 'data1',
                  'absorb_csts': AbsFullCsts(content=False, similar_content=False)},

                 {'name': 'data1',
                  'contents': String(values=['Test!', 'Hello World!']) },

                 {'name': 'data2',
                  'qty': (1,3),
                  'semantics': ['sem1', 'sem2'],
                  'contents': UINT16_be(min=10, max=0xa0ff),
                  'alt': [
                       {'conf': 'alt1',
                        'contents': SINT8(values=[1,4,8])},
                       {'conf': 'alt2',
                        'contents': UINT16_be(min=0xeeee, max=0xff56)} ]},

                 {'name': 'data3',
                  'semantics': ['sem2'],
                  'sync_qty_with': 'data2',
                  'contents': UINT8(values=[30,40,50]),
                  'alt': [
                       {'conf': 'alt1',
                        'contents': SINT8(values=[1,4,8])}]},
                ]},

             {'name': 'data4',
              'contents': String(values=['Red', 'Green', 'Blue']) }
         ]}

        regex_desc = {'name': 'regex',
                      'contents': r'(333|444)|(foo|bar)|\d|[th|is]'}


        xml1_desc = xml.tag_builder('A1', params={'p1':'a', 'p2': ['foo', 'bar'], 'p3': 'c'},
                                    contents=['foo', 'bar'], node_name='xml1')

        xml2_desc = xml.tag_builder('B1', params={'p1':'a', 'p2': ['foo', 'bar'], 'p3': 'c'},
                                    contents=Node('intg', vt=UINT32_be(values=[1, 2, 3])),
                                    node_name='xml2')

        xml3_desc = xml.tag_builder('C1', params={'p1':'a', 'p2': ['foo', 'bar'], 'p3': 'c'},
                     contents= \
                         {'name': 'intg',
                          'contents': UINT16_be(values=[60,70,80])}, node_name='xml3')

        xml4_desc = \
            {'name': 'xml4',
             'contents': [
                 {'name': 'inside_cpy',
                  'clone': 'i2'},
                 xml.tag_builder('D1', params={'p1':'a', 'p2': ['foo', 'bar'], 'p3': 'c'},
                                 specific_fuzzy_vals={'p2': ['myfuzzyvalue!']},
                                 contents= \
                                     {'name': 'inside',
                                      'contents': [
                                          {'name': 'i1',
                                           'clone': 'outside'},
                                          {'name': 'i2',
                                           'contents': String(values=['FOO', 'BAR'])}
                                      ]} ),
                 {'name': 'outside',
                  'contents': UINT16_be(values=[30,40,50])},
             ] }

        xml5_desc = \
            {'name': 'xml5',
             'contents': [
                 xml_decl_builder(determinist=False),
                 xtb('command', params={'name': ['LOGIN', 'CMD_1', 'CMD_2']},
                     nl_prefix=True, refs={'name': 'cmd_val'}, contents= \
                         [xtb('LOGIN', condition=(RawCondition(val=['LOGIN']), 'cmd_val'),
                              params={'auth': ['cert', 'psk'], 'backend': ['ssh', 'serial']},
                              specific_fuzzy_vals={'auth': ['None']}, determinist=False, contents= \
                             [xtb('msg_id', contents=Node('mid', vt=INT_str(min=0))),
                              xtb('username', contents=['MyUser'], absorb_regexp=r'\w*'),
                              xtb('password', contents=['plopi'],
                                  absorb_regexp=r'[^<\s]*')]),
                          xtb('CMD_1', condition=(RawCondition(val=['CMD_1']), 'cmd_val'), contents= \
                              [{'name': 'msg_id'},
                               xtb('counter', contents=Node('counter_val', vt=UINT8()))]),
                          xtb('CMD_2', condition=(RawCondition(val=['CMD_2']), 'cmd_val'), contents= \
                              [{'name': 'msg_id'},
                               {'name': 'counter'},
                               xtb('filename', contents=Node('fln',
                                                             vt=Filename(values=['/usr/bin/ls'])))])
                          ])
             ]}

        json_sample_1 = \
            {"menu": {
                "id": "file",
                "value": "File",
                "popup": {
                    "menuitem": [
                        {"value": "New", "onclick": "CreateNewDoc()"},
                        {"value": "Open", "onclick": "OpenDoc()"},
                        {"value": "Close", "onclick": "CloseDoc()"}
                    ]
                }
            }}

        json1_desc = json_builder('json1', sample=json_sample_1)

        json_sample_2 = \
            {"glossary": {
                "title": "example glossary",
                "GlossDiv": {
                    "title": "S",
                    "GlossList": {
                        "GlossEntry": {
                            "ID": "SGML",
                            "SortAs": "SGML",
                            "GlossTerm": "Standard Generalized Markup Language",
                            "Acronym": "SGML",
                            "Abbrev": "ISO 8879:1986",
                            "GlossDef": {
                                "para": "A meta-markup language, used to create markup languages such as DocBook.",
                                "GlossSeeAlso": ["GML", "XML"]
                            },
                            "GlossSee": "markup"
                        }
                    }
                }
            }}

        json2_desc = json_builder('json2', sample=json_sample_2)

        file_desc = \
            {'name': 'file',
             'contents': Filename(values=['test.txt']),
             'debug': True
            }


        nested_desc = \
            {'name': 'nested',
             'custo_clear': MH.Custo.NTerm.MutableClone,
             'contents': [
                 {'name' : 'line',
                  'qty': (0,50), 'default_qty': 2,
                  'contents': [
                      {'name': 'sep', 'contents': String(values=['..'])},
                      {'name': 'wrapper',
                       'contents': [
                           {'name': 'point',
                            'contents': [

                                {'weight':50,
                                 'contents': [
                                     {'name': 'lat',
                                      'contents': [
                                          {'name': 'lat_dir',
                                           'contents': String(values=['N', 'S'])},
                                          {'name': 'lat_deg',
                                           'contents': INT_str(min=0, max=90, min_size=2)},
                                          {'name': 'lat_min',
                                           'qty': (0,1),
                                           'contents': INT_str(min=0, max=59, min_size=2)},
                                      ]},
                                 ]},

                                {'weight':40,
                                 'contents': [
                                     {'name': 'lon',
                                      'contents': [
                                          {'name': 'lon_dir',
                                           'contents': String(values=['E', 'W'])},
                                          {'name': 'lon_deg',
                                           'contents': INT_str(min=0, max=180, min_size=3)},
                                          {'name': 'lon_min',
                                           'qty': (0,1),
                                           'contents': INT_str(min=0, max=59, min_size=2)},
                                      ]},
                                 ]}

                            ]}
                       ]}
                  ]}
             ]}


        csp_desc = \
            {'name': 'csp',
             'constraints': [
                 Constraint(relation=lambda d1, d2: d1[1]+1 == d2[0] or d1[1]+2 == d2[0],
                            vars=('delim_1', 'delim_2')),
                 Constraint(relation=lambda x, y, z: x == 3*y + z,
                            vars=('x_val', 'y_val', 'z_val')),
             ],
             'constraints_highlight': True,
             'contents': [
                 {'name': 'equation',
                  'contents': String(values=['x = 3y + z'])},
                 {'name': 'delim_1',
                  'contents': String(values=[' [', ' (']),# },
                  'default': ' ('},
                 {'name': 'variables',
                  'separator': {'contents': {'name': 'sep', 'contents': String(values=[', '])},
                                'prefix': False, 'suffix': False},
                  'contents': [
                      {'name': 'x',
                       'contents': [
                           {'name': 'x_symbol',
                            'contents': String(values=['x:', 'X:'])},
                           {'name': 'x_val',
                            'contents': INT_str(min=120, max=130)} ]},
                      {'name': 'y',
                       'contents': [
                           {'name': 'y_symbol',
                            'contents': String(values=['y:', 'Y:'])},
                           {'name': 'y_val',
                            'contents': INT_str(min=30, max=40)}]},
                      {'name': 'z',
                       'contents': [
                           {'name': 'z_symbol',
                            'contents': String(values=['z:', 'Z:'])},
                           {'name': 'z_val',
                            'contents': INT_str(min=1, max=3)}]},
                  ]},
                 {'name': 'delim_2', 'contents': String(values=['-', ']', ')'])},
             ]}


        csp_z3_desc = \
            {'name': 'csp_z3',
             'constraints': [
                 Z3Constraint(relation='Or([x_val >=123, x_val <= 100])',
                              vars=('x_val', 'y_val', 'z_val')),
                 Z3Constraint(relation='x_val == 3*y_val + z_val',
                              vars=('x_val', 'y_val', 'z_val')),
             ],
             'constraints_highlight': True,
             'contents': [
                 {'name': 'equation',
                  'contents': String(values=['x = 3y + z'])},
                 {'name': 'delim_1', 'contents': String(values=[' [',])},
                 {'name': 'variables',
                  'separator': {'contents': {'name': 'sep', 'contents': String(values=[', '])},
                                'prefix': False, 'suffix': False},
                  'contents': [
                      {'name': 'x',
                       'contents': [
                           {'name': 'x_symbol',
                            'contents': String(values=['x:', 'X:'])},
                           {'name': 'x_val',
                            'contents': INT_str(min=10, max=300)} ]},
                      {'name': 'y',
                       'contents': [
                           {'name': 'y_symbol',
                            'contents': String(values=['y:', 'Y:'])},
                           {'name': 'y_val',
                            'contents': INT_str(min=30, max=40)}]},
                      {'name': 'z',
                       'contents': [
                           {'name': 'z_symbol',
                            'contents': String(values=['z:', 'Z:'])},
                           {'name': 'z_val',
                            'contents': INT_str(min=1, max=3)}]},
                  ]},
                 {'name': 'delim_2', 'contents': String(values=[']',])},
             ]}


        csp_str_desc = \
            {'name': 'csp_str',
             'constraints': [
                 Z3Constraint(
                     relation="Or(["
                              "And([SubSeq(delim_1, 1, 1) == '(', delim_2 == ')']),"
                              "And([SubSeq(delim_1, 1, 1) == '[', delim_2 == ']'])"
                              "])",
                     vars=('delim_1', 'delim_2'),
                 ),
             ],
             'constraints_highlight': True,
             'contents': [
                 {'name': 'equation',
                  'contents': String(values=['x = 3y + z'])},
                 {'name': 'delim_1',
                  'contents': String(values=[' [', ' (']),
                  'default': ' ('},
                 {'name': 'variables',
                  'namespace': 'varns',
                  'separator': {'contents': {'name': 'sep', 'contents': String(values=[', '])},
                                'prefix': False, 'suffix': False},
                  'constraints': [
                      Z3Constraint(relation='x == 3*y + z',
                                   vars=('x', 'y', 'z'),
                                   var_to_varns={
                                       'x': ('val', 'xns'),
                                       'y': ('val', 'yns'),
                                       'z': ('val', 'zns')
                                   }),
                  ],
                  'contents': [
                      {'name': 'x',
                       'namespace': 'xns',
                       'contents': [
                           {'name': 'symbol',
                            'contents': String(values=['x:', 'X:'])},
                           {'name': 'val',
                            'contents': INT_str(min=120, max=130)} ]},
                      {'name': 'y',
                       'namespace': 'yns',
                       'contents': [
                           {'name': 'symbol',
                            'contents': String(values=['y:', 'Y:'])},
                           {'name': 'val',
                            'contents': INT_str(min=30, max=40)}]},
                      {'name': 'z',
                       'namespace': 'zns',
                       'contents': [
                           {'name': 'symbol',
                            'contents': String(values=['z:', 'Z:'])},
                           {'name': 'val',
                            'contents': INT_str(min=1, max=3)}]},
                  ]},
                 {'name': 'delim_2', 'contents': String(values=['-', ']', ')'])},
             ]}



        csp_ns_desc = \
            {'name': 'csp_ns',
             'constraints': [Constraint(relation=lambda lat_deg, lon_deg: lat_deg == lon_deg + 1,
                                        vars=('lat_deg', 'lon_deg'),
                                        var_to_varns={'lat_deg': ('deg', 'lat'),
                                                      'lon_deg': ('deg', 'lon')}),
                             Constraint(lambda lat_min, lon_deg: lat_min == lon_deg + 10,
                                        vars=('lat_min', 'lon_deg'),
                                        var_to_varns={'lon_deg': ('deg', 'lon'),
                                                      'lat_min': ('min', 'lat')})],
             'contents': [
                 {'name': 'latitude',
                  'namespace': 'lat',
                  'contents': [
                      {'name': 'dir',
                       'contents': String(values=['N', 'S'])},
                      {'name': 'deg',
                       'contents': INT_str(min=0, max=90, min_size=2)},
                      {'name': 'min',
                       'contents': INT_str(min=0, max=59, min_size=2)},
                  ]},
                 {'name': 'longitude',
                  'namespace': 'lon',
                  'contents': [
                      {'name': 'dir',
                       'contents': String(values=['E', 'W'])},
                      {'name': 'deg',
                       'contents': INT_str(min=0, max=180, min_size=3)},
                      {'name': 'min',
                       'contents': INT_str(min=0, max=59, min_size=2)},
                  ]},
             ]}


        csp_basic_desc = \
            {'name': 'csp_basic',
             'constraints': [
                 Z3Constraint(relation='idx != 100',
                              vars=('idx',)),
             ],
             'constraints_highlight': True,
             'contents': [
                 {'name': 'prefix', 'contents': String(values=['> '])},
                 {'name': 'idx', 'contents': INT_str(values=[1,2,3,100,4,5,6,7,8,100]),
                  'default': 6},
                 {'name': 'suffix', 'contents': String(values=[' <'])},
             ]}

        csp_default_desc = \
            {'name': 'csp_default',
             'constraints': [
                 Z3Constraint(relation='idx != 100',
                              vars=('idx',)),
                 Z3Constraint(relation="Or(["
                                       "And([prefix=='(', suffix==')']),"
                                       "And([prefix=='<', suffix=='>']),"
                                       "])",
                              vars=('prefix', 'suffix'))
             ],
             'constraints_highlight': True,
             'contents': [
                 {'name': 'prefix', 'contents': String(samples=['('], alphabet='(<'), #String(values=['(', '<']),
                  'default': '<'},
                 {'name': 'idx', 'contents': INT_str(values=[1,2,3,100,4,5,6,7,8,100]),
                  'default': 6},
                 {'name': 'suffix', 'contents': String(values=[')', '>', '-'])},
             ]}



        str_desc = \
            {'name': 'str',
             'contents': [
                 # {'name': 'str1', 'contents': String(values=['a', 'b', 'c'])},
                 # {'name': 'str2',
                 #  'contents': String(samples=['x', 'y'], alphabet='xy', min_sz=1, max_sz=3)},
                 {'name': 'str3',
                  'contents': String(samples=['OK'], alphabet=String.non_ctrl_char+String.ctrl_char_set,
                                     min_sz=1, max_sz=3)},
                 {'name': 'idx', 'contents': INT_str(values=[1,2,3,4,5])},
             ]}

        rnd_desc = \
            {'name': 'rnd',
             'shape_type': MH.Random,
             'determinist': True,
             'separator': {'contents': {'name': 'sep', 'contents': String(values=['/'])},
                           'prefix': True, 'suffix': False, 'unique': True, 'always': False},
             'contents': [
                 {'name': 'int2',
                  'qty': (1),
                  'contents': INT_str(values=[7])},
                 {'name': 'ignore_me',
                  'contents': [
                      {'name': 'ignore_me',
                       'qty': (0, 1), 'default_qty': 0,
                       'contents': String(values=['ignore_me'])},
                  ]},
                 {'name': 'dlyd_alpha2_ignore',
                  'exists_if': (RawCondition(val='1'), 'int'),
                  'qty': (0),
                  'contents': String(values=['B'])},
                 {'name': 'alpha',
                  'contents': String(values=['x', 'y', 'z'])},
                 {'name': 'dlyd_alpha1',
                  'exists_if': (RawCondition(val='1'), 'int'),
                  'qty': (1),
                  'contents': String(values=['A'])},
                 {'name': 'dlyd_alpha3',
                  'exists_if': (RawCondition(val='1'), 'int'),
                  'qty': (3),
                  'contents': String(values=['C'])},
                 {'name': 'int',
                  # 'exists_if': (RawCondition(val='9'), 'int3'),
                  'contents': INT_str(values=[1, 2, 3])},
                 # {'name': 'int3',
                 #  'contents': INT_str(values=[9])},
             ]}


        shape_type_1_desc = \
            {'name': 'shp1',
             # 'shape_type': MH.Random,
             # 'determinist': True,
             'separator': {'contents': {'name': 'sep', 'contents': String(values=['/'])},
                           'prefix': True, 'suffix': False, 'unique': True, 'always': False},
             'contents': [
                 {'section_type': MH.Pick,
                  'contents': [
                      {'name': '7',
                       'contents': String(values=['7'])},
                      {'name': '8',
                       'contents': String(values=['8'])},
                      {'name': '9',
                       'contents': String(values=['9'])},
                  ]},
                 {'section_type': MH.Random,
                  'contents': [
                      {'name': 'A',
                       'contents': String(values=['A'])},
                      {'name': 'B',
                       'contents': String(values=['B'])},
                      {'name': 'C',
                       'contents': String(values=['C'])},
                      {'name': 'D',
                       'contents': String(values=['D'])},
                      {'name': 'E',
                       'contents': String(values=['E'])},
                      {'name': 'F',
                       'contents': String(values=['F'])},
                  ]},
                 {'section_type': MH.Pick,
                  'contents': [
                      {'name': '1',
                       'contents': String(values=['1'])},
                      {'name': '2',
                       'contents': String(values=['2'])},
                      {'name': '3',
                       'contents': String(values=['3'])},
                  ]},
                 {'section_type': MH.Random,
                  'contents': [
                      {'name': 'M',
                       'contents': String(values=['M'])},
                      {'name': 'N',
                       'contents': String(values=['N'])},
                      {'name': 'O',
                       'contents': String(values=['O'])},
                      {'name': 'P',
                       'contents': String(values=['P'])},
                      {'name': 'Q',
                       'contents': String(values=['Q'])},
                  ]},
                 {'section_type': MH.Pick,
                  'contents': [
                      {'name': 'X',
                       'contents': String(values=['X'])},
                      {'name': 'Y',
                       'contents': String(values=['Y'])},
                      {'name': 'Z',
                       'contents': String(values=['Z'])},
                  ]},
             ]}


        shape_type_2_desc = \
            {'name': 'shp2',
             'separator': {'contents': {'name': 'sep', 'contents': String(values=['/'])},
                           'prefix': True, 'suffix': False, 'unique': True, 'always': False},
             'contents': [
                 {'section_type': MH.Random,
                  'contents': [
                      {'name': 'A',
                       'contents': String(values=['A'])},
                      {'name': 'B',
                       'contents': String(values=['B'])},
                      {'name': 'C',
                       'contents': String(values=['C'])},
                      {'name': 'D',
                       'contents': String(values=['D'])},
                      {'name': 'E',
                       'contents': String(values=['E'])},
                      {'name': 'F',
                       'contents': String(values=['F'])},
                  ]},
                 {'section_type': MH.Pick,
                  'contents': [
                      {'name': '1',
                       'contents': String(values=['1'])},
                      {'name': '2',
                       'contents': String(values=['2'])},
                      {'name': '3',
                       'contents': String(values=['3'])},
                  ]},
                 {'section_type': MH.Random,
                  'contents': [
                      {'name': 'M',
                       'contents': String(values=['M'])},
                      {'name': 'N',
                       'contents': String(values=['N'])},
                      {'name': 'O',
                       'contents': String(values=['O'])},
                      {'name': 'P',
                       'contents': String(values=['P'])},
                      {'name': 'Q',
                       'contents': String(values=['Q'])},
                  ]},
                 {'section_type': MH.Pick,
                  'contents': [
                      {'name': 'X',
                       'contents': String(values=['X'])},
                      {'name': 'Y',
                       'contents': String(values=['Y'])},
                      {'name': 'Z',
                       'contents': String(values=['Z'])},
                  ]},
             ]}


        ns_desc = \
            {'name': 'ns',
             'contents': [
                 {'name': 'str1', 'contents': String(values=['STR1_IN_ROOTNS'])},
                 {'name': 'wrapped_str',
                  'namespace': 'ns_2',
                  'contents': [
                      {'name': 'wrapped_str',
                       'namespace': 'ns_3',
                       'contents': [
                           {'name': 'str1', 'contents': String(values=['.STR1_IN_NS3'])},
                       ]},
                      {'name': 'str1', 'contents': String(values=['.STR1_IN_NS2'])},
                  ]}
             ]}


        nested_nt_desc = \
        {'name': 'nested_nt',
         'contents': [
             {'name': 'TopLevel',
              'qty': (0,1), 'default_qty': 1,
              'contents': [
                  {'name': 'Prefix', 'mutable': False,
                   'contents': String(values=['(PRE)'])},
                  {'name': 'MidLevel',
                   'contents': [
                       {'name': 'BottomLevel',
                        'separator': {'contents': {'name': 'dash', 'contents': String(values=['-'])},
                                      'prefix': False, 'suffix': False, 'unique': True, 'always': False},
                        'contents': [
                            {'name': 'Term',
                             'qty': (1,4), 'default_qty': 2,
                             'separator': {'contents': {'name': 'ddash', 'contents': String(values=['='])},
                                           'prefix': False, 'suffix': False, 'unique': True, 'always': True},
                             'contents': [
                                 {'name': 'T_first',
                                  'qty': (0,1), 'default_qty': 1,
                                  'contents': [
                                      {'name': 'Tfirst_pld',
                                       'contents': String(values=['T1st'])},
                                  ]},
                                 {'name': 'T_second',
                                  'qty': (0,1), 'default_qty': 1,
                                  'contents': String(values=['T2nd'])},
                             ]}
                        ]}
                   ]}
              ]},
                # CRC
                {'name': 'crc',
                'contents': CRC(vt=INT_str, poly=0x11021, init_crc=0, xor_out=0xffff, rev=True,
                              clear_attrs=[NodeInternals.Freezable],min_sz=4,reverse_str=True),
                'node_args': ['TopLevel'],
                'clear_attrs': MH.Attr.Freezable},
         ]}


        def_qty_desc = \
            {'name': 'dqty',
             'contents': [
                 {'name': 'int_s', 'contents': INT_str(values=[8])},
                 {'name': 'inner',
                  'contents': [
                      {'name': 'case1',
                       'qty': (0, 3), 'default_qty': 0,
                       'contents': [
                           {'name': 'int1', 'contents': INT_str(values=[1])},
                           {'name': 'sep1', 'contents': String(values=['-'])}
                       ]},
                      {'name': 'case2',
                       'qty': (0, 6), 'default_qty': 1,
                       'contents': [
                           {'name': 'int2', 'contents': INT_str(values=[2])},
                       ]},
                  ]},
                 {'name': 'int_e', 'contents': INT_str(values=[8])},
             ]}


        tlv_rec0_desc = \
            {'name': 'rec0',
             'contents': [
                 {'name': 'type', 'contents': String(values=['SA','SB','TLV']),
                  'default': 'TLV'},
                 {'name': 'length', 'contents': LEN(vt=INT_str),
                  'mutable': False,
                  'node_args': 'value'},
                 {'name': 'value',
                  'contents': [
                      {'name': 'str_a',
                       'exists_if': (RawCondition('SA'), 'type'),
                       'contents': String(values=['my_string'])},
                      {'name': 'str_b',
                       'exists_if': (RawCondition('SB'), 'type'),
                       'contents': String(values=['your_string'])},
                      {'name': 'tlv_a',
                       'exists_if': (RawCondition('TLV'), 'type'),
                       'contents': MH.RecursiveLink('rec0', recursion_threshold=5),
                       'default_node': {'name': 'def_node_a',
                                        'contents': String(values=['SA7our_str',
                                                                   'SA11another_str',
                                                                   'SA9their_str'])}},
                  ]},
             ]}


        tlv_rec0b_desc = {
            'name': 'rec0b',
            'contents': [
                {'name': 'type', 'contents': String(values=['SA','SB','TLV']),
                 'default': 'TLV'},
                {'name': 'length', 'contents': LEN(vt=INT_str),
                 # 'mutable': False,
                 'node_args': 'value'},
                {'name': 'value',
                 'custo_clear': MH.Custo.NTerm.MutableClone,
                 'custo_set': MH.Custo.NTerm.CycleClone,
                 'contents': [
                     {'name': 'str_a',
                      'exists_if': (RawCondition('SA'), 'type'),
                      'contents': String(values=['my_string'])},
                     {'name': 'str_b',
                      'exists_if': (RawCondition('SB'), 'type'),
                      'contents': String(values=['your_string'])},
                     {'name': 'tlv_a',
                      'qty': 3,
                      'exists_if': (RawCondition('TLV'), 'type'),
                      'contents': MH.RecursiveLink('rec0b', recursion_threshold=5),
                      'default_node': {'name': 'def_node_a',
                                       'contents': String(values=['SA7our_str',
                                                                  'SA11another_str',
                                                                  'SA9their_str'])}},
                 ]},
            ]}


        tlv_rec1_desc = \
            {'name': 'rec1',
             'contents': [
                 {'name': 'type', 'contents': String(values=['SA','SB','TLV']),
                  'default': 'TLV'},
                 {'name': 'value',
                  'contents': [
                      {'name': 'str_a',
                       'exists_if': (RawCondition('SA'), 'type'),
                       'contents': String(values=['my_string'])},
                      {'name': 'str_b',
                       'exists_if': (RawCondition('SB'), 'type'),
                       'contents': String(values=['your_string'])},
                      {'name': 'tlv_a',
                       'exists_if': (RawCondition('TLV'), 'type'),
                       'contents': MH.RecursiveLink('rec1', recursion_threshold=5),
                       'default_node': {'name': 'def_node_a',
                                        'contents': String(values=['SAmy_string9'])}},
                  ]},
                 {'name': 'length', 'contents': LEN(vt=INT_str),
                  'mutable': False,
                  'node_args': 'value'},
             ]}

        tlv_rec2_desc = \
            {'name': 'rec2',
             'contents': [
                 {'name': 'type', 'contents': String(values=['SA','SB','TLV']),
                  'default': 'TLV'},
                 {'name': 'length', 'contents': LEN(vt=INT_str),
                  'mutable': False,
                  'node_args': 'value'},
                 {'name': 'value',
                  'contents': [
                      {'name': 'str_a',
                       'exists_if': (RawCondition('SA'), 'type'),
                       'contents': String(values=['my_string'])},
                      {'name': 'str_b',
                       'exists_if': (RawCondition('SB'), 'type'),
                       'contents': String(values=['your_string'])},
                      {'name': 'tlv_a',
                       'exists_if': (RawCondition('TLV'), 'type'),
                       'contents': MH.RecursiveLink('rec2', recursion_threshold=6),
                       'default_node': {'name': 'def_node_a',
                                        'contents': String(values=['SA9my_string'])}},
                      {'name': 'tlv_b',
                       'exists_if': (RawCondition('TLV'), 'type'),
                       'contents': MH.RecursiveLink('rec2', recursion_threshold=4),
                       'default_node': {'name': 'def_node_b',
                                        'contents': String(values=['SB11your_string'])}},
                  ]},
             ]}

        tlv_rec3_desc = \
            {'name': 'rec3',
             'contents': [
                 {'name': 'type', 'contents': String(values=['SA','SB','TLVA','TLVB']),
                  'default': 'TLVA'},
                 {'name': 'length', 'contents': LEN(vt=INT_str),
                  'mutable': False,
                  'node_args': 'value'},
                 {'name': 'value',
                  'contents': [
                      {'name': 'str_a',
                       'exists_if': (RawCondition('SA'), 'type'),
                       'contents': String(values=['my_string'])},
                      {'name': 'str_b',
                       'exists_if': (RawCondition('SB'), 'type'),
                       'contents': String(values=['your_string'])},
                      {'name': 'tlv_a',
                       'exists_if': (RawCondition('TLVA'), 'type'),
                       'contents': MH.RecursiveLink('rec3', recursion_threshold=6),
                       'default_node': {'name': 'def_node_a',
                                        'contents': String(values=['SA9my_string'])}},
                      {'name': 'tlv_b',
                       'exists_if': (RawCondition('TLVB'), 'type'),
                       'contents': MH.RecursiveLink('rec3', recursion_threshold=4),
                       'default_node': {'name': 'def_node_b',
                                        'contents': String(values=['SB11your_string'])}},
                  ]},
             ]}


        tlv_rec4_desc = \
            {'name': 'rec4',
             'contents': [
                 {'name': 'type', 'contents': String(values=['SA','SB','TLVA','TLVB']),
                  'default': 'TLVA'},
                 {'name': 'length', 'contents': LEN(vt=INT_str),
                  'mutable': False,
                  'node_args': 'value'},
                 {'name': 'value',
                  'contents': [
                      {'name': 'str_a',
                       'exists_if': (RawCondition('SA'), 'type'),
                       'contents': String(values=['my_string'])},
                      {'name': 'tlv_a',
                       'exists_if': (RawCondition('TLVA'), 'type'),
                       'contents': MH.RecursiveLink('rec4', recursion_threshold=6),
                       'default_node': {'name': 'def_node_a',
                                        'contents': String(values=['SA9my_string'])}},
                      {'name': 'str_b',
                       'exists_if': (RawCondition('SB'), 'type'),
                       'contents': String(values=['your_string'])},
                  ]},
             ]}


        recbig_desc = \
            {'name': 'recbig',
             'contents': [
                 {'name': 'preamble',
                  'contents': String(values=['(', '['])},

                 {'name': 'part1',
                  'namespace': 'p1ns',
                  'contents': [
                      {'name': 'type', 'contents': String(values=['Hero', 'Object', 'Mix']),
                       'default': 'Mix'},
                      {'name': 'length', 'contents': LEN(vt=INT_str),
                       'mutable': False,
                       'node_args': 'value'},
                      {'name': 'value',
                       'custo_set': MH.Custo.NTerm.CycleClone,
                       'custo_clear': MH.Custo.NTerm.MutableClone,
                       'contents': [
                           {'name': 'hero',
                            'exists_if': (RawCondition('Hero'), 'type'),
                            'contents': String(values=['Gandalf','Eärendil'])},
                           {'name': 'mix',
                            'qty': 2,
                            'exists_if': (RawCondition('Mix'), 'type'),
                            'contents': MH.RecursiveLink('part1',
                                                         recursion_threshold=3,
                                                         namespace=NodeBuilder.RootNS),
                            'default_node': {'name': 'def_node',
                                             'debug': True,
                                             'contents': String(values=['Hero5Gimli',
                                                                        'Object3Bow',
                                                                        'Object5Sword'])}},
                           {'name': 'object',
                            'exists_if': (RawCondition('Object'), 'type'),
                            'contents': String(values=['Staff', 'Hammer'])},
                       ]},
                  ]},

                 {'name': 'part2',
                  'namespace': 'p2ns',
                  'contents': [

                      {'name': 'start',
                       'contents': String(values=[' <', ' |'])},

                      {'name': 'part2.1',
                       'contents': [
                           {'name': 'type', 'contents': String(values=['Land', 'River', 'World']),
                            'default': 'World'},
                           {'name': 'length', 'contents': LEN(vt=INT_str),
                            'mutable': False,
                            'node_args': 'value'},
                           {'name': 'value',
                            'custo_set': MH.Custo.NTerm.CycleClone,
                            'custo_clear': MH.Custo.NTerm.MutableClone,
                            'contents': [
                                {'name': 'land',
                                 'exists_if': (RawCondition('Land'), 'type'),
                                 'contents': String(values=['Pelargir', 'Osgiliath'])},
                                {'name': 'world',
                                 'qty': 3,
                                 'exists_if': (RawCondition('World'), 'type'),
                                 'contents': MH.RecursiveLink('part2.1',
                                                              recursion_threshold=2),
                                 'default_node': {'name': 'def_node',
                                                  'debug': True,
                                                  'contents': String(values=['Land7Numenor',
                                                                             'River6Anduin',
                                                                             'Land6Gondor'])}},
                                {'name': 'river',
                                 'exists_if': (RawCondition('River'), 'type'),
                                 'contents': String(values=['Nimrodel', 'Brandywine'])},
                            ]},
                       ]},

                      {'name': 'exit',
                       'contents': String(values=['>', '|'])},
                  ]},

                 {'name': 'epilogue',
                  'contents': String(values=[')', ']'])},
             ]}


        optional_desc = {
            'name': 'opt',
            'contents': [
                {'name': 'prefix', 'contents': '<'},
                {'name': 'pld',
                 'contents': INT_str(min=1,max=5),
                 'qty': (0,1)},
                {'name': 'suffix', 'contents': '>'}
            ]
        }


        fragment_desc = {
            'name': 'frag_cmd',
            'contents': [
                {'name': 'cmd_type',
                 'contents': String(values=['CMD'])},
                {'name': 'frag_idx',
                 'semantics': 'f_idx',
                 'contents': UINT8(min=0, max=19)},
                {'name': 'frag_count',
                 'semantics': 'f_count',
                 'contents': UINT8(min=1, max=20)},
                {'name': 'size',
                 'semantics': 'size',
                 'contents': UINT16_be()},
                {'name': 'payload',
                 'semantics': 'pld',
                 'sync_size_with': 'size',
                 'contents': String(samples=['empty'], max_sz=400)}
            ]
        }


        bitstring_desc = {
            'name': 'bitstring',
            'contents': [
                {'name': 'timestamp',
                 'qty': (0, 1),
                 # 'custo_set': MH.Custo.NTerm.DelayCollapsing,
                 'description': 'Timestamp [OPTIONAL]',
                 'contents': [
                     {'name': 'hours',  # 2 bits
                      'description': 'Timehours',
                      'contents': BitString(intvalues=[4,8,16,23], variable_size=False,
                                            delta_minmax_mode=True,
                                            value_descs={16: 'sixteen hour'}),
                      'default': 16},
                     {'name': 'minutes',  # 6 bits
                      'description': 'Timeminutes',
                      'contents': BitString(min_intvalue=0, max_intvalue=59, variable_size=False),
                      'default': 36},
                     {'name': 'seconds',  # 6 bits
                      'description': 'Timeseconds',
                      'contents': BitString(min_intvalue=0, max_intvalue=59, variable_size=False),
                      'default': 46},
                 ]},

                {'name': 'hdr',
                 'description': 'ATCmessageheader',
                 # 'custo_set': [MH.Custo.NTerm.DelayCollapsing,
                 #               MH.Custo.NTerm.NotAlwaysByteAligned],
                 'contents': [
                     {'name': 'msg_id',  # 6 bits
                      'description': 'Msgidentificationnumber',
                      'contents': BitString(min_intvalue=20, max_intvalue=60, variable_size=False,
                                            delta_minmax_mode=True,
                                            value_descs={23: 'documented ID'}),
                      'default': 23},

                     {'name': 'ICAOfn_len',  # 4 bits
                      'private': 1,  # tag
                      'description': 'ICAOfacilityname length',
                      'contents': BitString(fixed_nb_bits=4, min_intvalue=0, max_intvalue=15)},

                     {'name': 'ICAOfacilityname',  # 63 bits
                      'sync_size_with': ('ICAOfn_len', -3),
                      'private': 1,  # tag
                      'contents': BitString(letter_bit_sz=7, min_nb_bits=3 * 7, max_nb_bits=18 * 7,
                                            bindefault=b'AAAAAAAAA')},
                     # {'name': 'padding',
                     #  'contents': BitString(fixed_nb_bits=6, min_intvalue=0, max_intvalue=31)},

                 ]},
            ]}

        bf_nested_desc = {
            'name': 'bf_nested',
            # 'custo_set': MH.Custo.NTerm.CollapsePadding,
            'contents': [
                {'name': 'header',
                 'contents': BitField(subfield_sizes=[3,1], endian=VT.BigEndian,
                                      subfield_val_extremums=[[0,7], [0,1]],
                                      defaults=[0b100,0],
                                      subfield_descs=['wtype', 'parity'],
                                      subfield_value_descs={0:{0b100: 'proto'}} )},
                {'name': 'protoID',
                 'exists_if': (BitFieldCondition(sf=0, val=[0b100]), 'header'),
                 'contents': BitField(subfield_sizes=[4], endian=VT.BigEndian,
                                      subfield_val_extremums=[[1,9]],
                                      defaults=[7],
                                      subfield_value_descs={0:{7:'nested'}} ) },

                {'name': 'wt_ext',
                 'exists_if': (BitFieldCondition(sf=0, val=[0b001]), 'header'),
                 'contents': BitField(subfield_sizes=[4], endian=VT.BigEndian,
                                      subfield_val_extremums =[[8,11]]) },

                {'name': 'nested',
                 'exists_if/and': [(BitFieldCondition(sf=0, val=[0b100]), 'header'),
                                   (BitFieldCondition(sf=0, val=[7,8]), 'protoID')],
                 'contents': [
                     {'name': 'invert_addr_wrapper',
                      'exists_if': (BitFieldCondition(sf=0, val=[7]), 'protoID'),
                      'encoder': BitInverter_Enc(),
                      'contents': [
                          {'name': 'addr',
                           'contents': UINT8()}
                      ]},
                     {'name': 'reserved',
                      'exists_if': (BitFieldCondition(sf=0, val=[8]), 'protoID'),
                      'contents': UINT8(values=[0])},
                     {'name': 'version',
                      'contents': BitField(subfield_sizes=[4,4], endian=VT.BigEndian,
                                           subfield_values=[[0,1,2,3],[0]],
                                           defaults=[1, 0]) }
                 ]},

                {'name': 'SAL',
                 'contents': UINT8(min=0, max=255, default=123)}
            ]}

        self.register(bitstring_desc, bf_nested_desc, bit_oriented=True)

        sync_val_desc = {
            'name': 'sync_val',
            'custo_set': MH.Custo.NTerm.CycleClone,
            'contents': [
                {'name': 'item',
                 'qty': (1,10),
                 'default_qty': 4,
                 'contents': [
                     {'name': 'prefix',
                      'contents': String(values=['PR'])},
                     {'name': 'id',
                      'contents': INT_str(min=5, max=80),
                      'default': 10},
                     {'name': 'inside',
                      'contents': [
                          {'name': 'sprefix', 'contents': String(values=['=='])},
                          {'name': 'subitem',
                           'qty': (1,4), 'default_qty': 3,
                           'contents': [
                               {'name': 'prologue', 'contents': String(values=['[s]'])},
                               {'name': 'id_p1',
                                'sync_value_with': 'presuffix',
                                'contents': String(values=['S/', 'T/', 'U/'])},
                               {'name': 'id_p2', 'contents': String(values=['id:'])},
                               {'name': 'id_synced',
                                'sync_value_with': 'id',
                                'contents': INT_str(min=5, max=80)},
                               {'name': 'epilogue', 'contents': String(values=['[e]'])},
                           ]}
                      ]},
                     {'name': 'presuffix',
                      'contents': String(values=['S/', 'T/', 'U/']),
                      'default': 'T'},
                     {'name': 'suffix',
                      'contents': String(values=['\n'])},
                 ]}
            ]}


        self.register(test_node_desc, abstest_desc, abstest2_desc,
                      separator_desc, separator_2_desc, separator_3_desc,
                      sync_desc, len_gen_desc, misc_gen_desc, offset_gen_desc,
                      shape_desc, for_network_tg1, for_network_tg2, for_net_default_tg, basic_intg,
                      enc_desc, example_desc,
                      regex_desc, xml1_desc, xml2_desc, xml3_desc, xml4_desc, xml5_desc,
                      json1_desc, json2_desc, file_desc, nested_desc,
                      csp_desc, csp_z3_desc, csp_str_desc, csp_ns_desc, csp_basic_desc,
                      csp_default_desc, str_desc, rnd_desc,
                      shape_type_1_desc, shape_type_2_desc, ns_desc, nested_nt_desc, def_qty_desc,
                      tlv_rec0_desc, tlv_rec0b_desc, tlv_rec1_desc, tlv_rec2_desc, tlv_rec3_desc,
                      tlv_rec4_desc, recbig_desc,
                      optional_desc, fragment_desc, sync_val_desc)


    def validation_tests(self):

        print('\n*** Positive absorption tests ***\n')
        ok = True
        data = [
            "11,22,33,44,55,66",
            "11,22,33,,,66",
            "11,22,,,55,66",
            "11,22,33,44,,",
            "11,22,33,,,",
            "11,22,33,,",
            "11,22,33",
        ]

        for idx, d in enumerate(data):
            print(f'# test case #{idx}')
            atom, desc = self.decode(d, atom_name='sep2', requested_abs_csts=AbsFullCsts())
            print(desc)
            if atom is None:
                ok = False

        print('\n*** Negative absorption tests ***\n')
        # should not work
        data = [
            "11,22,33,44,55,66,",
            "11,22,33,44,,,",
            ",11,22,33,,,",
        ]

        for idx, d in enumerate(data):
            print(f'# test case #{idx}')
            atom, desc = self.decode(d, atom_name='sep2', requested_abs_csts=AbsFullCsts())
            print(desc)
            if atom is not None:
                ok = False

        return ok



data_model = MyDF_DataModel()
