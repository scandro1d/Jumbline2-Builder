"""Survey libJumbline2Lib.so: sections, function symbols, ARM/Thumb split,
instruction mix, and anything capstone can't decode."""
import sys, collections
from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB

path = sys.argv[1]
f = open(path, 'rb')
elf = ELFFile(f)
data = open(path, 'rb').read()

print('== sections')
for s in elf.iter_sections():
    print(f"{s.name:20} addr={s['sh_addr']:#09x} off={s['sh_offset']:#09x} size={s['sh_size']:#08x} flags={s['sh_flags']:#x}")

attrs = elf.get_section_by_name('.ARM.attributes')
if attrs:
    print('== ARM attributes')
    for sub in attrs.iter_subsections():
        for ss in sub.iter_subsubsections():
            for a in ss.iter_attributes():
                print('  ', a.tag, a.value)

text = elf.get_section_by_name('.text')
tlo, thi = text['sh_addr'], text['sh_addr'] + text['sh_size']
toff = text['sh_offset'] - tlo

funcs = {}
for sym in elf.get_section_by_name('.dynsym').iter_symbols():
    if sym['st_info']['type'] == 'STT_FUNC' and sym['st_shndx'] != 'SHN_UNDEF':
        v = sym['st_value']
        funcs[v & ~1] = (sym.name, bool(v & 1), sym['st_size'])
print('== function symbols:', len(funcs), 'thumb:', sum(1 for x in funcs.values() if x[1]))
covered = sum(x[2] for x in funcs.values())
print(f'   bytes covered by sized symbols: {covered:#x} of .text {text["sh_size"]:#x}')

arm = Cs(CS_ARCH_ARM, CS_MODE_ARM); thumb = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
mn = collections.Counter(); bad = []
indirect = collections.Counter()
for a, (name, th, sz) in sorted(funcs.items()):
    if not sz: continue
    code = data[a + toff:a + toff + sz]
    md = thumb if th else arm
    end = 0
    for ins in md.disasm(code, a):
        mn[ins.mnemonic.split('.')[0]] += 1
        end = ins.address + ins.size - a
        op = ins.op_str
        if ins.mnemonic.startswith(('bx', 'blx')) and not op.startswith('#'):
            indirect[ins.mnemonic + (' lr' if op == 'lr' else ' reg')] += 1
        if ins.mnemonic.startswith(('ldr', 'pop', 'ldm')) and 'pc' in op.split(',')[0] + (op if 'pop' in ins.mnemonic or 'ldm' in ins.mnemonic else ''):
            indirect['load-pc'] += 1
        if ins.mnemonic.startswith('mov') and op.startswith('pc'):
            indirect['mov pc'] += 1
    if end < sz:
        bad.append((name, hex(a), th, end, sz))

print('== decode stopped early (data/literal pools or bad decode):', len(bad))
for b in bad[:15]: print('  ', b)
print('== indirect control flow:', dict(indirect))
print('== top mnemonics:', mn.most_common(80))
vfp = {k: v for k, v in mn.items() if k.startswith('v')}
print('== VFP/NEON mnemonics:', vfp)
