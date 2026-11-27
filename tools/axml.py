import struct,sys
d=open(sys.argv[1],'rb').read()
def u16(o):return struct.unpack_from('<H',d,o)[0]
def u32(o):return struct.unpack_from('<I',d,o)[0]
o=8;strs=[]
while o<len(d):
    t,h,sz=u16(o),u16(o+2),u32(o+4)
    if t==1:
        n=u32(o+8);flags=u32(o+16);ss=u32(o+20);utf8=flags&0x100
        for i in range(n):
            p=o+ss+u32(o+h+i*4)
            if utf8:
                l=d[p];p+=2 if l&0x80 else 1
                l=d[p];
                if l&0x80: l=((l&0x7f)<<8)|d[p+1];p+=1
                p+=1;strs.append(d[p:p+l].decode('utf8','replace'))
            else:
                l=u16(p);strs.append(d[p+2:p+2+l*2].decode('utf16'))
    elif t==0x102:
        name=strs[u32(o+20)];ac=u16(o+28);ao=o+16+u16(o+24)
        at=[]
        for i in range(ac):
            a=ao+i*20;an=strs[u32(a+4)];raw=u32(a+8);typ=d[a+15];val=u32(a+16)
            at.append(f"{an}={strs[raw] if raw!=0xffffffff else val}")
        if name in('manifest','uses-sdk','application','activity','uses-feature','uses-permission'):print(name,at)
    o+=sz
