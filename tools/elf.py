import struct,sys
d=open(sys.argv[1],'rb').read()
shoff=struct.unpack_from('<I',d,0x20)[0];shnum,shstr=struct.unpack_from('<HH',d,0x30)
secs=[struct.unpack_from('<IIIIIIIIII',d,shoff+i*40) for i in range(shnum)]
def nm(base,o):e=d.index(b'\0',base+o);return d[base+o:e].decode()
sb=secs[shstr][4]
S={nm(sb,s[0]):s for s in secs}
for n,s in S.items():
  if n in('.text','.data','.rodata','.bss','.init_array','.data.rel.ro','.ARM.exidx'):print(n,hex(s[5]))
dyn=S['.dynsym'];ds=S['.dynstr'][4]
imp=[];exp=[]
for i in range(dyn[5]//16):
  st_name,val,sz,info,oth,shn=struct.unpack_from('<IIIBBH',d,dyn[4]+i*16)
  n=nm(ds,st_name)
  if not n:continue
  (imp if shn==0 else exp).append((n,val))
print('imports',len(imp),'exports',len(exp))
print('JNI exports',[n for n,v in exp if n.startswith('Java_') or n=='JNI_OnLoad'][:40])
thumb=sum(1 for n,v in exp if v&1);print('thumb exports',thumb)
o=S['.dynamic'][4]
while True:
  t,v=struct.unpack_from('<iI',d,o);o+=8
  if t==0:break
  if t==1:print('NEEDED',nm(ds,v))
print('sample imports',sorted(n for n,v in imp)[:400])
