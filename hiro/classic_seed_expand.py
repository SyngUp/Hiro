# mypy: ignore-errors
#!/usr/bin/env python3
"""
Pure-Python interpreter for the pinned libCoreFP seed-expansion path.

This does NOT execute native machine code. It interprets a predecoded x86-64
instruction map using Python integer/register/memory operations. The ELF is
loaded as static data (lookup tables and constants) and is never dlopen'd,
called, or executed by the host CPU.

Input contract recovered from the real call site:
    b48_raw_64 (64 bytes; x16 is its first 16 bytes)
    context_semantic_384 (384 bytes)
    descriptor50_key (60 bytes)
    descriptor50_raw (40 bytes; meta10/meta18/type are read from it)

The function is therefore G(x16, b48_tail, context384, key60, metadata),
not proven to be a one-argument F(x16).
"""
from __future__ import annotations
import argparse
import gzip
import hashlib
import json
import struct
from pathlib import Path

BASE = 0x1000000000
IMAGE_SIZE = 0x720000
HEAP_BASE = BASE + 0x20000000
STACK_BASE = BASE + 0x10000000
HEAP_SIZE = 0x100000
STACK_SIZE = 0x20000
ENTRY = 0x4ae9c0
READY = 0x50b928
ELF_SHA256 = "cc75fb416f3f03b283d16a22d2ffb130a03c830a6a66f291389472bae524b175"
MASK32 = 0xffffffff
MASK64 = 0xffffffffffffffff

REG64 = ["rax","rcx","rdx","rbx","rsp","rbp","rsi","rdi",
         "r8","r9","r10","r11","r12","r13","r14","r15"]
REG_ALIAS = {}
for r in REG64:
    REG_ALIAS["%"+r] = (r,64,0)
for r,suffs in {
    "rax":("eax","ax","al"), "rcx":("ecx","cx","cl"),
    "rdx":("edx","dx","dl"), "rbx":("ebx","bx","bl"),
    "rsp":("esp","sp","spl"), "rbp":("ebp","bp","bpl"),
    "rsi":("esi","si","sil"), "rdi":("edi","di","dil")
}.items():
    REG_ALIAS["%"+suffs[0]]=(r,32,0)
    REG_ALIAS["%"+suffs[1]]=(r,16,0)
    REG_ALIAS["%"+suffs[2]]=(r,8,0)
for i in range(8,16):
    REG_ALIAS[f"%r{i}d"]=(f"r{i}",32,0)
    REG_ALIAS[f"%r{i}w"]=(f"r{i}",16,0)
    REG_ALIAS[f"%r{i}b"]=(f"r{i}",8,0)
for r,base in [("ah","rax"),("ch","rcx"),("dh","rdx"),("bh","rbx")]:
    REG_ALIAS["%"+r]=(base,8,8)
for i in range(16):
    REG_ALIAS[f"%xmm{i}"]=(f"xmm{i}",128,0)

def split_ops(s: str):
    """Internal helper for split_ops."""
    parts=[]; depth=0; start=0
    for i,ch in enumerate(s):
        if ch=="(": depth+=1
        elif ch==")": depth-=1
        elif ch=="," and depth==0:
            parts.append(s[start:i].strip()); start=i+1
    if s[start:].strip(): parts.append(s[start:].strip())
    return parts

def parse_elf(raw: bytes):
    """Internal helper for parse_elf."""
    if raw[:4] != b"\x7fELF" or raw[4] != 2 or raw[5] != 1:
        raise ValueError("expected little-endian ELF64")
    if struct.unpack_from("<H",raw,18)[0] != 62:
        raise ValueError("expected x86-64 ELF")
    phoff=struct.unpack_from("<Q",raw,32)[0]
    shoff=struct.unpack_from("<Q",raw,40)[0]
    phentsize,phnum=struct.unpack_from("<HH",raw,54)
    shentsize,shnum,shstrndx=struct.unpack_from("<HHH",raw,58)
    image=bytearray(IMAGE_SIZE)
    for i in range(phnum):
        p=phoff+i*phentsize
        p_type,p_flags,p_offset,p_vaddr,p_paddr,p_filesz,p_memsz,p_align=struct.unpack_from("<IIQQQQQQ",raw,p)
        if p_type==1:
            if p_vaddr+p_memsz>IMAGE_SIZE or p_offset+p_filesz>len(raw):
                raise ValueError("PT_LOAD outside image")
            image[p_vaddr:p_vaddr+p_filesz]=raw[p_offset:p_offset+p_filesz]
    shstr_off=struct.unpack_from("<Q",raw,shoff+shstrndx*shentsize+24)[0]
    shstr_size=struct.unpack_from("<Q",raw,shoff+shstrndx*shentsize+32)[0]
    shstr=raw[shstr_off:shstr_off+shstr_size]
    rela=None
    for i in range(shnum):
        p=shoff+i*shentsize
        nameoff=struct.unpack_from("<I",raw,p)[0]
        end=shstr.find(b"\0",nameoff)
        name=shstr[nameoff:end].decode("ascii","replace")
        if name==".rela.dyn":
            off=struct.unpack_from("<Q",raw,p+24)[0]
            size=struct.unpack_from("<Q",raw,p+32)[0]
            rela=raw[off:off+size]
            break
    if rela is None:
        raise ValueError(".rela.dyn not found")
    for off in range(0,len(rela),24):
        r_offset,r_info,r_addend=struct.unpack_from("<QQq",rela,off)
        r_type=r_info&0xffffffff
        if r_type!=8: # R_X86_64_RELATIVE
            raise ValueError(f"unexpected relocation type {r_type}")
        struct.pack_into("<Q",image,r_offset,(BASE+r_addend)&MASK64)
    return image

class Memory:
    """Semantic helper class Memory."""
    def __init__(self,image,heap,stack,extra):
        self.segments=[(BASE,image),(HEAP_BASE,heap),(STACK_BASE,stack)]
        self.extra=extra
    def _loc(self,addr,n):
        if addr in self.extra and n<=8:
            return ("extra",addr)
        for base,data in self.segments:
            off=addr-base
            if 0<=off and off+n<=len(data):
                return data,off
        raise MemoryError(f"unmapped address {addr:#x} size {n}")
    def read(self,addr,n):
        """Internal helper for read."""
        obj,off=self._loc(addr,n)
        if obj=="extra":
            return int(self.extra[off]).to_bytes(8,"little")[:n]
        return bytes(obj[off:off+n])
    def write(self,addr,data):
        """Internal helper for write."""
        obj,off=self._loc(addr,len(data))
        if obj=="extra":
            self.extra[off]=int.from_bytes(data.ljust(8,b"\0"),"little")
        else:
            obj[off:off+len(data)]=data

class X86:
    """Semantic helper class X86."""
    def __init__(self,regs,flags,mem,insns):
        self.r=dict(regs)
        for i in range(16): self.r.setdefault(f"xmm{i}",0)
        self.flags=dict(flags)
        self.mem=mem
        self.insns=insns
        self.rdtsc_low=0
        self.rdtsc_high=0
    def regread(self,op):
        """Internal helper for regread."""
        base,w,shift=REG_ALIAS[op.strip()]
        return (self.r[base]>>shift)&((1<<w)-1),w
    def regwrite(self,op,val):
        """Internal helper for regwrite."""
        base,w,shift=REG_ALIAS[op.strip()]
        mask=(1<<w)-1; val &=mask
        if w==64: self.r[base]=val
        elif w==32: self.r[base]=val
        else:
            old=self.r[base]
            self.r[base]=(old&~(mask<<shift))|(val<<shift)
    def effaddr(self,op,pc,ilen):
        """Internal helper for effaddr."""
        s=op.strip().split("#",1)[0].strip()
        for seg in ("%fs:","%gs:","%ds:","%es:"):
            if s.startswith(seg): s=s[len(seg):]
        import re
        m=re.fullmatch(r"([+-]?(?:0x[0-9a-fA-F]+|[0-9]+))?\((%[a-zA-Z0-9]+)?(?:,(%[a-zA-Z0-9]+)?(?:,([1248]))?)?\)",s)
        if m:
            disp=int(m.group(1),0) if m.group(1) else 0
            base=m.group(2); idx=m.group(3); scale=int(m.group(4) or 1)
            a=disp
            if base:
                if base=="%rip": a+=BASE+pc+ilen
                else: a+=self.regread(base)[0]
            if idx: a+=self.regread(idx)[0]*scale
            return a&MASK64
        if s.startswith("*"): return self.effaddr(s[1:],pc,ilen)
        try: return int(s,0)
        except Exception: raise ValueError(f"bad memory operand {op!r} at {pc:#x}")
    def readop(self,op,width,pc,ilen):
        """Internal helper for readop."""
        op=op.strip()
        if op.startswith("$"): return int(op[1:],0)&((1<<width)-1)
        if op in REG_ALIAS: return self.regread(op)[0]
        if "(" in op or op.startswith("*"):
            addr=self.effaddr(op,pc,ilen)
            return int.from_bytes(self.mem.read(addr,width//8),"little")
        try: return int(op,0)&((1<<width)-1)
        except Exception: raise ValueError(f"cannot read operand {op!r} at {pc:#x}")
    def writeop(self,op,val,width,pc,ilen):
        """Internal helper for writeop."""
        op=op.strip()
        if op in REG_ALIAS:
            self.regwrite(op,val); return
        addr=self.effaddr(op,pc,ilen)
        self.mem.write(addr,(val&((1<<width)-1)).to_bytes(width//8,"little"))
    def width_dest(self,op,mn):
        """Internal helper for width_dest."""
        if op.strip() in REG_ALIAS: return REG_ALIAS[op.strip()][1]
        suffix=mn[-1:] if mn[-1:] in "bwlq" else ""
        return {"b":8,"w":16,"l":32,"q":64}.get(suffix,32)
    def bin_width(self,ops,mn):
        """Internal helper for bin_width."""
        if len(ops)>=2 and ops[1].strip() in REG_ALIAS: return REG_ALIAS[ops[1].strip()][1]
        if len(ops)>=2 and ops[0].strip() in REG_ALIAS: return REG_ALIAS[ops[0].strip()][1]
        suffix=mn[-1:] if mn[-1:] in "bwlq" else ""
        return {"b":8,"w":16,"l":32,"q":64}.get(suffix,32)
    def parity(self,x):
        """Return the x86 parity flag for the low byte of x."""
        return bin(x&0xff).count("1")%2==0
    def logic_flags(self,res,w):
        """Internal helper for logic_flags."""
        mask=(1<<w)-1;res &=mask
        self.flags["ZF"]=int(res==0);self.flags["SF"]=(res>>(w-1))&1
        self.flags["PF"]=int(self.parity(res));self.flags["CF"]=0;self.flags["OF"]=0
    def add_flags(self,a,b,res,w,carry=0):
        """Internal helper for add_flags."""
        mask=(1<<w)-1;aa=a&mask;bb=b&mask;rr=res&mask
        self.flags["CF"]=int(aa+bb+carry>mask)
        self.flags["ZF"]=int(rr==0);self.flags["SF"]=(rr>>(w-1))&1
        self.flags["PF"]=int(self.parity(rr))
        self.flags["OF"]=int((~(aa^bb)&(aa^rr)&(1<<(w-1)))!=0)
    def sub_flags(self,a,b,res,w,borrow=0):
        """Internal helper for sub_flags."""
        mask=(1<<w)-1;aa=a&mask;bb=b&mask;rr=res&mask
        self.flags["CF"]=int(aa<bb+borrow)
        self.flags["ZF"]=int(rr==0);self.flags["SF"]=(rr>>(w-1))&1
        self.flags["PF"]=int(self.parity(rr))
        self.flags["OF"]=int(((aa^bb)&(aa^rr)&(1<<(w-1)))!=0)
    def cond(self,cc):
        """Internal helper for cond."""
        f=self.flags;cf=f["CF"];zf=f["ZF"];sf=f["SF"];of=f["OF"];pf=f["PF"]
        table={
            "e":zf==1,"z":zf==1,"ne":zf==0,"nz":zf==0,
            "b":cf==1,"c":cf==1,"nae":cf==1,"ae":cf==0,"nb":cf==0,"nc":cf==0,
            "a":cf==0 and zf==0,"nbe":cf==0 and zf==0,"be":cf==1 or zf==1,"na":cf==1 or zf==1,
            "g":zf==0 and sf==of,"nle":zf==0 and sf==of,"ge":sf==of,"nl":sf==of,
            "l":sf!=of,"nge":sf!=of,"le":zf==1 or sf!=of,"ng":zf==1 or sf!=of,
            "s":sf==1,"ns":sf==0,"o":of==1,"no":of==0,"p":pf==1,"pe":pf==1,"np":pf==0,"po":pf==0
        }
        return table.get(cc,False)
    def exec_one(self,pc):
        """Internal helper for exec_one."""
        ilen,mn0,ops0,line=self.insns[pc]
        ops=split_ops(ops0.split("#",1)[0].strip())
        mn=mn0
        if mn in ("addl","addq"):mn="add"
        elif mn in ("subl","subq"):mn="sub"
        elif mn in ("xorl","xorq"):mn="xor"
        elif mn in ("andl","andq"):mn="and"
        elif mn in ("orl","orq"):mn="or"
        elif mn in ("cmpl","cmpq"):mn="cmp"
        elif mn in ("testb","testl","testq"):mn="test"
        elif mn in ("movl","movq","movb","movw"):mn="mov"
        elif mn in ("shrl","shll","shrq","shlq"):mn=mn[:-1]
        elif mn in ("roll","rorl"):mn=mn[:-1]
        if mn=="c6":mn="add";ops=["$0x1","%esi"]
        if mn.startswith("nop") or mn in ("cs","ds","es","fs","gs","data16","addr32"):return
        if mn=="rdtsc":
            self.r["rax"]=self.rdtsc_low&MASK32
            self.r["rdx"]=self.rdtsc_high&MASK32
            return
        if mn in ("jmp","call","ret") or mn.startswith("j"):return
        if mn=="lea":
            self.writeop(ops[1],self.effaddr(ops[0],pc,ilen),64,pc,ilen);return
        if mn in ("mov","movabs"):
            if ops[1].strip() in REG_ALIAS:w=REG_ALIAS[ops[1].strip()][1]
            elif ops[0].strip() in REG_ALIAS:w=REG_ALIAS[ops[0].strip()][1]
            else:w=self.bin_width(ops,mn0)
            self.writeop(ops[1],self.readop(ops[0],w,pc,ilen),w,pc,ilen);return
        if mn in ("movzbl","movzwl"):
            w=8 if mn=="movzbl" else 16
            self.writeop(ops[1],self.readop(ops[0],w,pc,ilen),32,pc,ilen);return
        if mn=="movslq":
            v=self.readop(ops[0],32,pc,ilen)
            if v&0x80000000:v-=1<<32
            self.writeop(ops[1],v,64,pc,ilen);return
        if mn=="cltq":
            v=self.r["rax"]&MASK32
            if v&0x80000000:v-=1<<32
            self.r["rax"]=v&MASK64;return
        if mn in ("add","sub","xor","and","or","adc","sbb","cmp","test"):
            w=self.bin_width(ops,mn0);a=self.readop(ops[0],w,pc,ilen);b=self.readop(ops[1],w,pc,ilen);mask=(1<<w)-1
            if mn in ("add","adc"):
                c=self.flags["CF"] if mn=="adc" else 0;r=(b+a+c)&mask;self.add_flags(b,a,r,w,c)
                if mn!="cmp":self.writeop(ops[1],r,w,pc,ilen)
            elif mn in ("sub","sbb","cmp"):
                c=self.flags["CF"] if mn=="sbb" else 0;r=(b-a-c)&mask;self.sub_flags(b,a,r,w,c)
                if mn!="cmp":self.writeop(ops[1],r,w,pc,ilen)
            elif mn=="xor":
                r=(b^a)&mask;self.logic_flags(r,w);self.writeop(ops[1],r,w,pc,ilen)
            elif mn=="and":
                r=(b&a)&mask;self.logic_flags(r,w);self.writeop(ops[1],r,w,pc,ilen)
            elif mn=="or":
                r=(b|a)&mask;self.logic_flags(r,w);self.writeop(ops[1],r,w,pc,ilen)
            elif mn=="test":self.logic_flags((b&a)&mask,w)
            return
        if mn=="neg":
            w=self.width_dest(ops[0],mn0);v=self.readop(ops[0],w,pc,ilen);r=(-v)&((1<<w)-1)
            self.sub_flags(0,v,r,w);self.flags["CF"]=int(v!=0);self.writeop(ops[0],r,w,pc,ilen);return
        if mn=="not":
            w=self.width_dest(ops[0],mn0);self.writeop(ops[0],~self.readop(ops[0],w,pc,ilen),w,pc,ilen);return
        if mn=="imul":
            if len(ops)==3:w=self.width_dest(ops[2],mn0);a=self.readop(ops[0],w,pc,ilen);b=self.readop(ops[1],w,pc,ilen);dest=ops[2]
            elif len(ops)==2:w=self.width_dest(ops[1],mn0);a=self.readop(ops[0],w,pc,ilen);b=self.readop(ops[1],w,pc,ilen);dest=ops[1]
            else:w=self.width_dest(ops[0],mn0);a=self.readop(ops[0],w,pc,ilen);b=self.r["rax"]&((1<<w)-1);dest=None
            sa=a-(1<<w) if a>>(w-1) else a;sb=b-(1<<w) if b>>(w-1) else b
            prod=sa*sb;r=prod&((1<<w)-1);ov=int(prod<-(1<<(w-1)) or prod>(1<<(w-1))-1)
            self.flags["CF"]=ov;self.flags["OF"]=ov
            if dest:self.writeop(dest,r,w,pc,ilen)
            elif w==32:self.r["rax"]=r;self.r["rdx"]=(prod>>32)&MASK32
            else:self.r["rax"]=prod&MASK64;self.r["rdx"]=(prod>>64)&MASK64
            return
        if mn=="mul":
            w=self.width_dest(ops[0],mn0);a=self.readop(ops[0],w,pc,ilen);b=self.r["rax"]&((1<<w)-1);prod=a*b
            if w==8:self.regwrite("%ax",prod);ov=int(prod>0xff)
            elif w==16:self.regwrite("%ax",prod);self.regwrite("%dx",prod>>16);ov=int(prod>0xffff)
            elif w==32:self.r["rax"]=prod&MASK32;self.r["rdx"]=(prod>>32)&MASK32;ov=int(prod>>32!=0)
            else:self.r["rax"]=prod&MASK64;self.r["rdx"]=(prod>>64)&MASK64;ov=int(prod>>64!=0)
            self.flags["CF"]=ov;self.flags["OF"]=ov;return
        if mn in ("div","divb","divw","divl","divq","idiv","idivb","idivw","idivl","idivq"):
            signed=mn.startswith("idiv");suf=mn[-1:] if mn[-1:] in "bwlq" else "l";w={"b":8,"w":16,"l":32,"q":64}[suf]
            d=self.readop(ops[0],w,pc,ilen)
            if w==8:
                dividend=self.r["rax"]&0xffff
                if signed:dividend=dividend-(1<<16) if dividend&0x8000 else dividend;d=d-(1<<8) if d&0x80 else d
                q=abs(dividend)//abs(d);q=-q if (dividend<0)^(d<0) else q;rem=dividend-q*d
                self.regwrite("%al",q);self.regwrite("%ah",rem)
            elif w==16:
                dividend=((self.r["rdx"]&0xffff)<<16)|(self.r["rax"]&0xffff)
                if signed:dividend=dividend-(1<<32) if dividend&0x80000000 else dividend;d=d-(1<<16) if d&0x8000 else d
                q=abs(dividend)//abs(d);q=-q if (dividend<0)^(d<0) else q;rem=dividend-q*d
                self.regwrite("%ax",q);self.regwrite("%dx",rem)
            elif w==32:
                dividend=((self.r["rdx"]&MASK32)<<32)|(self.r["rax"]&MASK32)
                if signed:dividend=dividend-(1<<64) if dividend&(1<<63) else dividend;d=d-(1<<32) if d&(1<<31) else d
                q=abs(dividend)//abs(d);q=-q if (dividend<0)^(d<0) else q;rem=dividend-q*d
                self.regwrite("%eax",q);self.regwrite("%edx",rem)
            else:
                dividend=((self.r["rdx"]&MASK64)<<64)|(self.r["rax"]&MASK64)
                if signed:dividend=dividend-(1<<128) if dividend&(1<<127) else dividend;d=d-(1<<64) if d&(1<<63) else d
                q=abs(dividend)//abs(d);q=-q if (dividend<0)^(d<0) else q;rem=dividend-q*d
                self.r["rax"]=q&MASK64;self.r["rdx"]=rem&MASK64
            return
        if mn in ("shl","shr","sar"):
            w=self.width_dest(ops[1],mn0);count=self.readop(ops[0],8,pc,ilen)&0x3f;v=self.readop(ops[1],w,pc,ilen);mask=(1<<w)-1
            if count:
                if mn=="shl":cf=(v>>(w-count))&1 if count<=w else 0;r=(v<<count)&mask
                elif mn=="shr":cf=(v>>(count-1))&1 if count<=w else 0;r=v>>count
                else:
                    sv=v-(1<<w) if v>>(w-1) else v;cf=(v>>(count-1))&1 if count<=w else (v>>(w-1))&1;r=(sv>>count)&mask
                self.flags["CF"]=cf;self.flags["ZF"]=int(r==0);self.flags["SF"]=(r>>(w-1))&1;self.flags["PF"]=int(self.parity(r))
                if count==1:self.flags["OF"]=int(((r>>(w-1))&1)^cf) if mn=="shl" else int((v>>(w-1))&1) if mn=="shr" else 0
                self.writeop(ops[1],r,w,pc,ilen)
            return
        if mn in ("shrd","shld"):
            count=self.readop(ops[0],8,pc,ilen)&0x3f;w=self.width_dest(ops[2],mn0);src=self.readop(ops[1],w,pc,ilen);dst=self.readop(ops[2],w,pc,ilen);mask=(1<<w)-1
            if count:
                if mn=="shrd":r=((dst>>count)|(src<<(w-count)))&mask;cf=(dst>>(count-1))&1
                else:r=((dst<<count)|(src>>(w-count)))&mask;cf=(dst>>(w-count))&1
                self.flags["CF"]=cf;self.flags["ZF"]=int(r==0);self.flags["SF"]=(r>>(w-1))&1;self.flags["PF"]=int(self.parity(r));self.writeop(ops[2],r,w,pc,ilen)
            return
        if mn in ("rol","ror"):
            w=self.width_dest(ops[1],mn0);count=self.readop(ops[0],8,pc,ilen)%w;v=self.readop(ops[1],w,pc,ilen);mask=(1<<w)-1
            if count:
                if mn=="rol":r=((v<<count)|(v>>(w-count)))&mask;cf=r&1
                else:r=((v>>count)|(v<<(w-count)))&mask;cf=(r>>(w-1))&1
                self.flags["CF"]=cf
                if count==1:self.flags["OF"]=(((r>>(w-1))&1)^cf) if mn=="rol" else (((r>>(w-1))&1)^((r>>(w-2))&1))
                self.writeop(ops[1],r,w,pc,ilen)
            return
        if mn.startswith("cmov"):
            cc=mn[4:];w=self.width_dest(ops[1],mn0)
            if self.cond(cc):self.writeop(ops[1],self.readop(ops[0],w,pc,ilen),w,pc,ilen)
            return
        if mn.startswith("set"):
            self.writeop(ops[0],int(self.cond(mn[3:])),8,pc,ilen);return
        if mn in ("xorps","pxor"):
            a=self.readop(ops[0],128,pc,ilen);b=self.readop(ops[1],128,pc,ilen);self.writeop(ops[1],a^b,128,pc,ilen);return
        if mn in ("movups","movaps","movdqu","movdqa"):
            self.writeop(ops[1],self.readop(ops[0],128,pc,ilen),128,pc,ilen);return
        if mn=="xchg":
            w=self.width_dest(ops[0],mn0);a=self.readop(ops[0],w,pc,ilen);b=self.readop(ops[1],w,pc,ilen);self.writeop(ops[0],b,w,pc,ilen);self.writeop(ops[1],a,w,pc,ilen);return
        if mn=="push":
            v=self.readop(ops[0],64,pc,ilen);self.r["rsp"]=(self.r["rsp"]-8)&MASK64;self.mem.write(self.r["rsp"],v.to_bytes(8,"little"));return
        if mn=="pop":
            v=int.from_bytes(self.mem.read(self.r["rsp"],8),"little");self.r["rsp"]=(self.r["rsp"]+8)&MASK64;self.writeop(ops[0],v,64,pc,ilen);return
        raise NotImplementedError(f"{mn0} {ops0} at {pc:#x}")

def parse_target(op):
    """Internal helper for parse_target."""
    token=op.strip().split()[0]
    if token.startswith("0x"):return int(token,16)
    return int(token,16)
def code_pc(target):
    """Internal helper for code_pc."""
    if BASE<=target<BASE+IMAGE_SIZE:return target-BASE
    if 0<=target<IMAGE_SIZE:return target
    raise ValueError(f"branch target outside mapped ELF: {target:#x}")
def auto_step(cpu,pc):
    """Internal helper for auto_step."""
    ilen,mn,ops0,line=cpu.insns[pc]
    ops=split_ops(ops0.split("#",1)[0].strip())
    if mn=="jmp":
        target=cpu.readop(ops[0][1:],64,pc,ilen) if ops[0].startswith("*") else BASE+parse_target(ops[0])
        return code_pc(target)
    if mn.startswith("j"):
        cc=mn[1:]
        return parse_target(ops[0]) if cpu.cond(cc) else pc+ilen
    if mn=="call":
        target=cpu.readop(ops[0][1:],64,pc,ilen) if ops[0].startswith("*") else BASE+parse_target(ops[0])
        cpu.r["rsp"]=(cpu.r["rsp"]-8)&MASK64
        cpu.mem.write(cpu.r["rsp"],(BASE+pc+ilen).to_bytes(8,"little"))
        return code_pc(target)
    if mn=="ret":
        target=int.from_bytes(cpu.mem.read(cpu.r["rsp"],8),"little")
        cpu.r["rsp"]=(cpu.r["rsp"]+8)&MASK64
        return code_pc(target)
    cpu.exec_one(pc)
    return pc+ilen


import lzma as _lzma
import threading as _threading

_HERE = Path(__file__).resolve().parent
_IR_LOCK = _threading.Lock()
_IR_CACHE = None

_READ_MASK = bytes.fromhex(
    '25bfd00b97a9777bef3660b5338fcd4a68a17e0c2cbecf1958b7290e7ff9de63e0eb'
    'cc9a01ba1a79277d038c287223648922ad1df0fa3e11af10cac5b80852d5e5f25585'
    'ae1b8dedee4026a3cedf9f16921e2ea2ece6b180a6c414e893bcd7370ab9f817c912'
    '47989c386776a078c173ac509d59712a65e4e7c362480530d69e427ce307aaf475fce2'
    '86b69670c78bb439c04efdfbd3150d6cd9694c5f5b4318835e452435810f8ea76fc89'
    '9496bdc5d4bdaa800dd2191b2f5d854d25a44612bcbdb5c82d43bc22f7a566ee1ffb'
    'd2d3d94534f6d13466651f18a4df3873134883c740641f7321ffea5903f1cf602092'
    '06aeab0d1bbe9b3a404578495c6ab3a9b'
)
_POINTER_BIAS = 0x25caf8a4f3ff7314
_M32 = 0xffffffff
_M64 = 0xffffffffffffffff


def encode_context(plain384, physical_base, g_read=0):
    """Internal helper for encode_context."""
    if len(plain384) != 384:
        raise ValueError('expect 384 context bytes')
    out = bytearray(384)
    for i, b in enumerate(plain384):
        q = ((((physical_base + i + _POINTER_BIAS) & _M32) ^ (g_read & _M32)) & 0x7fffffff)
        q = (q * 0x3d60527b) & _M32
        u = ((q ^ (q >> 16)) * 0x3d60527b) & _M32
        out[i] = (b & 255) ^ (u & 255) ^ _READ_MASK[u >> 24]
    return bytes(out)


def _load_ir():
    global _IR_CACHE
    if _IR_CACHE is None:
        with _IR_LOCK:
            if _IR_CACHE is None:
                raw = _lzma.decompress((_HERE / 'data' / 'classic_expand_ir.xz').read_bytes())
                obj = json.loads(raw)
                ins = {int(k): (v[0], v[1], v[2], '') for k, v in obj['instructions'].items()}
                runs = [(int(r['addr']), bytes.fromhex(r['data'])) for r in obj['data']]
                _IR_CACHE = (ins, runs)
    return _IR_CACHE


def _build_image(runs):
    image = bytearray(IMAGE_SIZE)
    for addr, data in runs:
        image[addr:addr + len(data)] = data
    return image


def build_machine_inputs(x16, context, key, meta10_raw, meta18_raw, instruction_map, runs):
    """Internal helper for build_machine_inputs."""
    if len(x16) != 16:
        raise ValueError('x16 must be 16 bytes')
    if len(context) != 384:
        raise ValueError('context must be 384 bytes')
    if len(key) != 60:
        raise ValueError('descriptor key must be 60 bytes')
    image = _build_image(runs)
    ctx_encoded = encode_context(context, 0x20011000, 0)
    heap = bytearray(HEAP_SIZE)
    stack = bytearray(STACK_SIZE)
    p = HEAP_BASE + 0x10000
    ctxp = HEAP_BASE + 0x11000
    desc28 = HEAP_BASE + 0x12000
    output_holder = HEAP_BASE + 0x13000
    desc50 = HEAP_BASE + 0x14000
    keyptr = HEAP_BASE + 0x17000
    heap[0:64] = bytes(x16) + bytes(48)
    heap[ctxp - HEAP_BASE:ctxp - HEAP_BASE + 384] = ctx_encoded
    heap[keyptr - HEAP_BASE:keyptr - HEAP_BASE + 60] = key
    h = ((p ^ 0x57290dea29a34f69) * 0x525d332d) & MASK32

    def w32(addr, v):
        """Internal helper for w32."""
        struct.pack_into('<I', heap, addr - HEAP_BASE, v & MASK32)

    def w64(addr, v):
        """Internal helper for w64."""
        struct.pack_into('<Q', heap, addr - HEAP_BASE, v & MASK64)

    w32(p + 0x00, 0x26ca73f6 - h)
    w32(p + 0x20, 0x2d212a11 - h)
    w32(p + 0x38, 0 - h)
    w32(p + 0x3c, 0x7c22fd90 + h)
    w32(p + 0x40, 0x5c44c74d + h)
    w64(p + 0x08, HEAP_BASE + 0x15000)
    w64(p + 0x10, HEAP_BASE + 0x16000)
    w64(p + 0x18, ctxp + 0x25caf8a4f3ff7314)
    w64(p + 0x28, desc28 + 0x4f7ffea8db606d20)
    w64(p + 0x30, output_holder + 0x8ef12df2117c5fe0)
    w64(p + 0x48, HEAP_BASE)
    w64(p + 0x50, desc50 + 0x7c9f05c5de20e940)
    w64(desc50, keyptr)
    w32(desc50 + 8, len(key) - 0xe1cde4c9)
    w64(desc50 + 0x10, meta10_raw)
    w64(desc50 + 0x18, meta18_raw)
    w32(desc50 + 0x20, 0x1e321e2a)
    struct.pack_into('<Q', image, 0x7110a8, 0x9feda765924170e1)
    struct.pack_into('<Q', image, 0x711a98, 0x706ef8fbc44db258 ^ (HEAP_BASE + 0xf0000))
    struct.pack_into('<Q', image, 0x711068, HEAP_BASE + 0xe0000)
    struct.pack_into('<I', image, 0x711a90, 0xff)
    malloc_stub = bytes.fromhex(
        '48b8c850400000000000488b084889fa4881c2ff0f00004881e200f0ffff49c7c000100000'
        '4c39c273034c89c24c8d04114c89004889c8c3'
    )
    image[0x6ff000:0x6ff000 + len(malloc_stub)] = malloc_stub
    rel = 0x6ff000 - (0x6ffe40 + 5)
    image[0x6ffe40:0x6ffe45] = b'\xe9' + struct.pack('<i', rel)
    image[0x6ffe50] = 0xc3
    mem = Memory(image, heap, stack, {0x4050c8: HEAP_BASE + 0x20000})
    regs = {r: 0 for r in REG64}
    regs['rdi'] = p
    regs['rbp'] = STACK_BASE + 0x18000
    regs['rsp'] = regs['rbp'] + 8
    regs['rax'] = 0x402a0c
    mem.write(regs['rsp'], (0x402a0c).to_bytes(8, 'little'))
    flags = {'CF': 0, 'PF': 0, 'AF': 0, 'ZF': 0, 'SF': 0, 'OF': 0}
    return X86(regs, flags, mem, instruction_map)


def derive_seed(x16, context384, key60, meta10_raw, meta18_raw, *, timestamp=0,
                max_steps=4_000_000, instructions=None, runs=None):
    """Internal helper for derive_seed."""
    if instructions is None or runs is None:
        _ins, _runs = _load_ir()
        if instructions is None:
            instructions = _ins
        if runs is None:
            runs = _runs
    ins = instructions
    cpu = build_machine_inputs(bytes(x16), bytes(context384), bytes(key60),
                               int(meta10_raw), int(meta18_raw), ins, runs)
    cpu.rdtsc_low = timestamp & MASK32
    cpu.rdtsc_high = (timestamp >> 32) & MASK32
    pc = ENTRY
    steps = 0
    while pc != READY:
        if pc not in cpu.insns:
            raise KeyError(f'instruction map lacks reachable PC {pc:#x}')
        pc = auto_step(cpu, pc)
        steps += 1
        if steps > max_steps:
            raise RuntimeError('instruction limit exceeded')
    outptr = int.from_bytes(cpu.mem.read(cpu.r['rbp'] - 0xd80, 8), 'little')
    raw = cpu.mem.read(outptr, 384)
    return bytes(raw[i] ^ ((-(31 * (outptr + i))) & 0xff) ^ 0xbb for i in range(384))
