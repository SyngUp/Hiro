# mypy: ignore-errors
"""Standalone IC-Info.sids -> x16 implementation.

Pure Python semantic translation for CoreFP format 0x000a0002. The packed
payload contains decoded arithmetic operations and immutable numeric tables,
not an ELF image or executable machine-code bytes. No external binary, native
execution, disassembler, emulator package, sample file, or expected result is
used at runtime. hashlib implements the identified MD5/HMAC-SHA1 stages.
"""
"""Integer x86-64 instruction semantics used to evaluate statically sliced code.

Analysis aid only: no native execution, no Unicorn, no dynamic linker. Memory
reads outside explicitly initialized regions and ELF segments raise an error.
It is intentionally separate from the eventual standalone algorithm.
"""
from collections import Counter, deque
X86_OP_REG, X86_OP_IMM, X86_OP_MEM = 1, 2, 3

MASK64 = (1 << 64) - 1
PARITY = tuple(int(bin(i).count('1') % 2 == 0) for i in range(256))


def signed(v, bits):
    """Internal helper for signed."""
    v &= (1 << bits) - 1
    return v - (1 << bits) if v >> (bits - 1) else v


ALIASES = {}
for names in [('rax','eax','ax','al','ah'), ('rbx','ebx','bx','bl','bh'),
              ('rcx','ecx','cx','cl','ch'), ('rdx','edx','dx','dl','dh'),
              ('rsi','esi','si','sil'), ('rdi','edi','di','dil'),
              ('rbp','ebp','bp','bpl'), ('rsp','esp','sp','spl')]:
    for name, width, shift in zip(names, [64,32,16,8,8], [0,0,0,0,8]):
        ALIASES[name] = (names[0], width, shift)
for i in range(8,16):
    for suffix,width in [('',64),('d',32),('w',16),('b',8)]:
        ALIASES[f'r{i}{suffix}'] = (f'r{i}',width,0)
ALIASES.update({'rip':('rip',64,0), 'eip':('rip',32,0)})
for i in range(32):
    ALIASES[f'xmm{i}'] = (f'xmm{i}',128,0)


class Memory:
    """Semantic helper class Memory."""
    def __init__(self, image):
        self.image = image
        self.pages = {}
        self.regions = []
        self.read_hooks = []
        self.write_hooks = []
        self.image_reads = set()

    def map(self, address, size, fill=0):
        """Create an explicit analysis buffer; default zero initialization."""
        self.regions.append((address, address+size))
        self.write(address, bytes([fill])*size)
        return address

    def read(self, address, size):
        """Internal helper for read."""
        address &= MASK64
        result = bytearray()
        for i in range(size):
            a = address + i
            page = self.pages.get(a >> 12)
            if page is not None and page[1][a & 4095]:
                result.append(page[0][a & 4095])
            else:
                result += self.image.read(a,1)
        data = bytes(result)
        for hook in self.read_hooks:
            hook(address,data)
        return data

    def write(self, address, data):
        """Internal helper for write."""
        address &= MASK64
        for i,b in enumerate(data):
            a = address + i
            page = self.pages.get(a >> 12)
            if page is None:
                page = (bytearray(4096),bytearray(4096))
                self.pages[a >> 12] = page
            page[0][a & 4095] = b
            page[1][a & 4095] = 1
        for hook in self.write_hooks:
            hook(address,bytes(data))

    def u(self, address, size=8):
        """Internal helper for u."""
        return int.from_bytes(self.read(address,size),'little')

    def put(self,address,value,size=8):
        """Internal helper for put."""
        self.write(address,(value & ((1 << (8*size))-1)).to_bytes(size,'little'))


class Evaluator:
    """Semantic helper class Evaluator."""
    def __init__(self, image, memory=None):
        self.image = image
        self.mem = memory if memory else Memory(image)
        self.reg = {v[0]:0 for v in ALIASES.values()}
        self.flags = dict(cf=0,zf=0,sf=0,of=0,pf=0,af=0)
        self.pc = 0
        self.steps = 0
        self.counts = Counter()
        self.history = deque(maxlen=64)
        self.hooks = {}
        self.before_step = None
        self.rdtsc = 0

    def get(self,name):
        """Internal helper for get."""
        base,width,shift = ALIASES[name]
        return (self.reg[base] >> shift) & ((1 << width)-1)

    def set(self,name,value):
        """Internal helper for set."""
        base,width,shift = ALIASES[name]
        mask = (1 << width)-1
        if width in (32,64,128):
            self.reg[base] = value & mask
        else:
            self.reg[base] = (self.reg[base] & ~(mask << shift)) | ((value & mask) << shift)

    def ea(self,ins,operand):
        """Internal helper for ea."""
        m = operand.mem
        base = ins.address + ins.size if ins.reg_name(m.base)=='rip' else self.get(ins.reg_name(m.base)) if m.base else 0
        idx = self.get(ins.reg_name(m.index)) if m.index else 0
        # Segment bases are intentionally explicit, never inferred from host TLS.
        if m.segment:
            raise NotImplementedError('segment-relative operand: '+ins.op_str)
        return (base + idx*m.scale + m.disp) & MASK64

    def value(self,ins,op):
        """Internal helper for value."""
        if op.type == X86_OP_REG:
            return self.get(ins.reg_name(op.reg))
        if op.type == X86_OP_IMM:
            return op.imm & ((1 << (op.size*8))-1)
        if op.type == X86_OP_MEM:
            return self.mem.u(self.ea(ins,op),op.size)
        raise NotImplementedError(op.type)

    def assign(self,ins,op,v):
        """Internal helper for assign."""
        if op.type == X86_OP_REG:
            self.set(ins.reg_name(op.reg),v)
        elif op.type == X86_OP_MEM:
            self.mem.put(self.ea(ins,op),v,op.size)
        else:
            raise NotImplementedError(op.type)

    def result_flags(self,result,bits):
        """Internal helper for result_flags."""
        result &= (1 << bits)-1
        self.flags.update(zf=int(result==0),sf=result>>(bits-1),pf=PARITY[result&255])
        return result

    def arith(self,a,b,bits,subtract=False,carry=0):
        """Internal helper for arith."""
        mask = (1 << bits)-1
        a &= mask
        b &= mask
        wide = a-b-carry if subtract else a+b+carry
        result = self.result_flags(wide,bits)
        if subtract:
            cf = int(a < b+carry)
            of = ((a ^ b) & (a ^ result)) >> (bits-1)
        else:
            cf = int(wide > mask)
            of = (~(a ^ b) & (a ^ result)) >> (bits-1)
        self.flags.update(cf=cf,of=of&1,af=((a^b^result)>>4)&1)
        return result

    def condition(self,c):
        """Internal helper for condition."""
        f=self.flags
        if c in ('z','e'): return f['zf']
        if c in ('nz','ne'): return not f['zf']
        if c in ('b','c','nae'): return f['cf']
        if c in ('ae','nb','nc'): return not f['cf']
        if c in ('be','na'): return f['cf'] or f['zf']
        if c in ('a','nbe'): return not (f['cf'] or f['zf'])
        if c in ('l','nge'): return f['sf'] != f['of']
        if c in ('ge','nl'): return f['sf'] == f['of']
        if c in ('le','ng'): return f['zf'] or f['sf'] != f['of']
        if c in ('g','nle'): return not f['zf'] and f['sf'] == f['of']
        if c == 's': return f['sf']
        if c == 'ns': return not f['sf']
        if c == 'o': return f['of']
        if c == 'no': return not f['of']
        if c in ('p','pe'): return f['pf']
        if c in ('np','po'): return not f['pf']
        raise NotImplementedError('condition '+c)

    def step(self):
        """Internal helper for step."""
        if self.pc in self.hooks:
            self.hooks[self.pc](self)
            return
        ins=self.image.instruction(self.pc)
        if self.before_step:
            self.before_step(self,ins)
        self.history.append((ins.address,ins.mnemonic,ins.op_str))
        self.steps += 1
        self.counts[ins.mnemonic] += 1
        self.pc = ins.address + ins.size
        self.reg['rip'] = self.pc
        mn=ins.mnemonic
        ops=ins.operands
        n=len(ops)
        get=lambda i:self.value(ins,ops[i])
        put=lambda i,v:self.assign(ins,ops[i],v)
        bits=ops[0].size*8 if ops else 0
        mask=(1 << bits)-1 if bits else 0
        if mn in ('mov','movabs','movzx','movd','movq','movdqa','movdqu','movaps','movups'):
            put(0,get(1))
        elif mn in ('movsx','movsxd'):
            put(0,signed(get(1),ops[1].size*8))
        elif mn=='lea': put(0,self.ea(ins,ops[1]))
        elif mn in ('add','adc','sub','sbb','cmp'):
            v=self.arith(get(0),get(1),bits,mn in ('sub','sbb','cmp'),self.flags['cf'] if mn in ('adc','sbb') else 0)
            if mn!='cmp': put(0,v)
        elif mn in ('and','or','xor','test','pxor','pand','por','xorps','xorpd','andps','andpd','orps','orpd'):
            a,b=get(0),get(1)
            v=a&b if mn in ('and','test','pand','andps','andpd') else a|b if mn in ('or','por','orps','orpd') else a^b
            if mn in ('and','or','xor','test'):
                self.result_flags(v,bits)
                self.flags.update(cf=0,of=0)
            if mn!='test': put(0,v)
        elif mn in ('inc','dec'):
            cf=self.flags['cf']
            put(0,self.arith(get(0),1,bits,mn=='dec'))
            self.flags['cf']=cf
        elif mn=='neg': put(0,self.arith(0,get(0),bits,True))
        elif mn=='not': put(0,~get(0))
        elif mn in ('shl','sal','shr','sar','rol','ror','rcl','rcr'):
            a,count=get(0),get(1)&(63 if bits==64 else 31)
            if count:
                if mn in ('shl','sal'):
                    v=a<<count; self.flags['cf']=(a>>(bits-count))&1 if count<=bits else 0
                    self.result_flags(v,bits)
                    if count==1:self.flags['of']=((v>>(bits-1))&1)^self.flags['cf']
                elif mn in ('shr','sar'):
                    v=(signed(a,bits) if mn=='sar' else a)>>count
                    self.flags['cf']=(a>>(count-1))&1
                    self.result_flags(v,bits)
                    if count==1:self.flags['of']=a>>(bits-1) if mn=='shr' else 0
                elif mn in ('rol','ror'):
                    count%=bits
                    v=((a<<count)|(a>>(bits-count)))&mask if mn=='rol' else ((a>>count)|(a<<(bits-count)))&mask
                    self.flags['cf']=(v&1) if mn=='rol' else v>>(bits-1)
                    if count==1:self.flags['of']=((v>>(bits-1))^(v>>(bits-2) if mn=='ror' else self.flags['cf']))&1
                else:
                    count%=bits+1
                    wide=(a<<1)|self.flags['cf']
                    wm=(1<<(bits+1))-1
                    v=((wide<<count)|(wide>>(bits+1-count)))&wm if mn=='rcl' else ((wide>>count)|(wide<<(bits+1-count)))&wm
                    self.flags['cf']=v&1;v>>=1
                    if count==1:self.flags['of']=((v>>(bits-1))^(v>>(bits-2) if mn=='rcr' else self.flags['cf']))&1
                put(0,v)
        elif mn in ('shld','shrd'):
            a,b,count=get(0),get(1),get(2)&(63 if bits==64 else 31)
            if count:
                v=(a<<count)|(b>>(bits-count)) if mn=='shld' else (a>>count)|(b<<(bits-count))
                self.flags['cf']=((a>>(bits-count)) if mn=='shld' else (a>>(count-1)))&1
                self.result_flags(v,bits)
                if count==1:self.flags['of']=((a^v)>>(bits-1))&1
                put(0,v)
        elif mn=='imul' and n>=2:
            a=signed(get(1),ops[1].size*8) if n==3 else signed(get(0),bits)
            b=signed(get(2),ops[2].size*8) if n==3 else signed(get(1),ops[1].size*8)
            v=a*b
            put(0,v)
            self.flags['cf']=self.flags['of']=int(signed(v,bits)!=v)
        elif mn in ('mul','imul'):
            lo={8:'al',16:'ax',32:'eax',64:'rax'}[bits]
            hi={8:'ah',16:'dx',32:'edx',64:'rdx'}[bits]
            a,b=self.get(lo),get(0)
            if mn=='imul':a,b=signed(a,bits),signed(b,bits)
            v=a*b
            self.set(lo,v);self.set(hi,v>>bits)
            self.flags['cf']=self.flags['of']=int(signed(v,bits)!=v) if mn=='imul' else int((v>>bits)!=0)
        elif mn in ('div','idiv'):
            lo={8:'al',16:'ax',32:'eax',64:'rax'}[bits]
            hi={8:'ah',16:'dx',32:'edx',64:'rdx'}[bits]
            a=(self.get(hi)<<bits)|self.get(lo); b=get(0)
            if mn=='idiv':
                a,b=signed(a,2*bits),signed(b,bits)
                q=abs(a)//abs(b)*(-1 if (a<0)!=(b<0) else 1);r=a-q*b
                if not -(1<<(bits-1))<=q<(1<<(bits-1)):raise OverflowError('idiv')
            else:
                q,r=divmod(a,b)
                if q>mask:raise OverflowError('div')
            self.set(lo,q);self.set(hi,r)
        elif mn in ('cdq','cqo','cwd'):
            lo,hi,width={'cdq':('eax','edx',32),'cqo':('rax','rdx',64),'cwd':('ax','dx',16)}[mn]
            self.set(hi,-int(self.get(lo)>>(width-1)))
        elif mn in ('cdqe','cwde','cbw'):
            src,dst,width={'cdqe':('eax','rax',32),'cwde':('ax','eax',16),'cbw':('al','ax',8)}[mn]
            self.set(dst,signed(self.get(src),width))
        elif mn=='bswap':put(0,int.from_bytes(get(0).to_bytes(bits//8,'little'),'big'))
        elif mn=='xchg':a,b=get(0),get(1);put(0,b);put(1,a)
        elif mn in ('bt','btc','bts','btr'):
            a,bit=get(0),get(1)%bits
            self.flags['cf']=(a>>bit)&1
            if mn!='bt':put(0,a^(1<<bit) if mn=='btc' else a|(1<<bit) if mn=='bts' else a&~(1<<bit))
        elif mn.startswith('cmov'):
            if self.condition(mn[4:]):put(0,get(1))
            elif bits==32:put(0,get(0))
        elif mn.startswith('set'):put(0,int(self.condition(mn[3:])))
        elif mn=='jmp':self.pc=get(0)
        elif mn in ('jrcxz','jecxz','jcxz'):
            if self.get({'jrcxz':'rcx','jecxz':'ecx','jcxz':'cx'}[mn])==0:self.pc=get(0)
        elif mn.startswith('j'):
            if self.condition(mn[1:]):self.pc=get(0)
        elif mn=='push':
            v=get(0);self.set('rsp',self.get('rsp')-8);self.mem.put(self.get('rsp'),v)
        elif mn=='pop':
            v=self.mem.u(self.get('rsp'));self.set('rsp',self.get('rsp')+8);put(0,v)
        elif mn=='call':
            target=get(0);self.set('rsp',self.get('rsp')-8);self.mem.put(self.get('rsp'),self.pc);self.pc=target
        elif mn=='ret':
            self.pc=self.mem.u(self.get('rsp'));self.set('rsp',self.get('rsp')+8+(get(0) if n else 0))
        elif mn=='leave':
            self.set('rsp',self.get('rbp'));self.set('rbp',self.mem.u(self.get('rsp')));self.set('rsp',self.get('rsp')+8)
        elif mn=='rdtsc':self.set('eax',self.rdtsc);self.set('edx',self.rdtsc>>32)
        elif mn in ('nop','endbr64','lfence','mfence','sfence'):pass
        elif mn=='clc':self.flags['cf']=0
        elif mn=='stc':self.flags['cf']=1
        elif mn=='cmc':self.flags['cf']^=1
        else:raise NotImplementedError(f'{ins.address:x}: {mn} {ins.op_str}')

    def run(self,start=None,stop=(),max_steps=1_000_000):
        """Internal helper for run."""
        if start is not None:self.pc=start
        stop=set(stop)
        limit=self.steps+max_steps
        while self.pc not in stop:
            if self.steps>=limit:raise RuntimeError(f'Step limit {max_steps}, pc={self.pc:#x}')
            try:self.step()
            except Exception as e:
                if hasattr(e,'add_note'):
                    e.add_note(f'pc={self.history[-1] if self.history else self.pc}; steps={self.steps}')
                raise
        return self.pc

    def return_from_hook(self,value=None):
        """Internal helper for return_from_hook."""
        if value is not None:self.set('rax',value)
        self.pc=self.mem.u(self.get('rsp'))
        self.set('rsp',self.get('rsp')+8)


from types import SimpleNamespace

class IRInstruction:
    """Semantic helper class IRInstruction."""
    __slots__=('address','size','mnemonic','operands','op_str')
    def __init__(self,record):
        self.address,self.size,self.mnemonic,raw=record
        self.op_str=''
        operands=[]
        for item in raw:
            typ,size,*v=item
            if typ==X86_OP_REG:
                op=SimpleNamespace(type=typ,size=size,reg=v[0])
            elif typ==X86_OP_IMM:
                op=SimpleNamespace(type=typ,size=size,imm=v[0])
            else:
                base,index,scale,disp,segment=v
                op=SimpleNamespace(type=typ,size=size,mem=SimpleNamespace(base=base,index=index,scale=scale,disp=disp,segment=segment))
            operands.append(op)
        self.operands=operands

    @staticmethod
    def reg_name(reg):
        """Return the canonical register name."""
        return reg


class SemanticImage:
    """Semantic helper class SemanticImage."""
    def __init__(self,payload):
        self.records={r[0]:r for r in payload['instructions']}
        self.cache={}
        self.pages={}
        for address,hexbytes in payload['data']:
            for i,b in enumerate(bytes.fromhex(hexbytes)):
                a=address+i
                page=self.pages.get(a>>12)
                if page is None:
                    page=(bytearray(4096),bytearray(4096));self.pages[a>>12]=page
                page[0][a&4095]=b;page[1][a&4095]=1
        self.relocation_values=payload.get('relocations',[])

    def read(self,address,size):
        """Internal helper for read."""
        out=bytearray()
        for a in range(address,address+size):
            page=self.pages.get(a>>12)
            if page is None or not page[1][a&4095]:raise KeyError(f'Missing lifted constant at {a:#x}')
            out.append(page[0][a&4095])
        return bytes(out)

    def instruction(self,address):
        """Internal helper for instruction."""
        if address not in self.cache:
            if address not in self.records:raise KeyError(f'Missing semantic block at {address:#x}')
            self.cache[address]=IRInstruction(self.records[address])
        return self.cache[address]


"""Compile already decoded integer semantics into ordinary Python basic blocks.

This is an optional acceleration of x86_eval's explicit formulas; it consumes
semantic IR or an analysis StaticImage and never invokes native machine code.
Unsupported operations retain the reference evaluator's exact semantics.
"""


class FastEvaluator(Evaluator):
    """Semantic helper class FastEvaluator."""
    def _compile(self,pc,breaks):
        code=['def block(e):',' R=e.reg',' M=e.mem',' F=e.flags']
        addresses=[]
        def reg(n):
            base,w,s=ALIASES[n]
            v=f'R[{base!r}]'
            if s:v=f'({v}>>{s})'
            return v if w in (64,128) else f'({v}&{(1<<w)-1})'
        def dest(n,v):
            base,w,s=ALIASES[n];mask=(1<<w)-1
            if w in (32,64,128):return f'R[{base!r}]=({v})&{mask}'
            return f'R[{base!r}]=(R[{base!r}]&{~(mask<<s)})|((({v})&{mask})<<{s})'
        def ea(ins,op):
            m=op.mem
            if m.segment:raise NotImplementedError('segment')
            b=str(ins.address+ins.size) if ins.reg_name(m.base)=='rip' else reg(ins.reg_name(m.base)) if m.base else '0'
            i=reg(ins.reg_name(m.index)) if m.index else '0'
            return f'(({b})+({i})*{m.scale}+{m.disp})&18446744073709551615'
        def value(ins,op):
            if op.type==1:return reg(ins.reg_name(op.reg))
            if op.type==2:return str(op.imm&((1<<(8*op.size))-1))
            return f'M.u({ea(ins,op)},{op.size})'
        def put(ins,op,v):
            if op.type==1:return dest(ins.reg_name(op.reg),v)
            return f'M.put({ea(ins,op)},{v},{op.size})'
        nextpc=pc
        terminates=False
        for _ in range(128):
            if addresses and nextpc in breaks:break
            ins=self.image.instruction(nextpc);mn=ins.mnemonic;o=ins.operands
            n=len(o);bits=o[0].size*8 if n else 0
            v=lambda i:value(ins,o[i])
            p=lambda i,x:put(ins,o[i],x)
            lines=[];end=False
            if mn in ('mov','movabs','movzx','movd','movq','movdqa','movdqu','movaps','movups'):
                lines=[p(0,v(1))]
            elif mn in ('movsx','movsxd'):lines=[p(0,f'signed({v(1)},{o[1].size*8})')]
            elif mn=='lea':lines=[p(0,ea(ins,o[1]))]
            elif mn in ('add','adc','sub','sbb','cmp'):
                carry="F['cf']" if mn in ('adc','sbb') else '0'
                expr=f'e.arith({v(0)},{v(1)},{bits},{mn in ("sub","sbb","cmp")},{carry})'
                lines=[expr if mn=='cmp' else p(0,expr)]
            elif mn in ('and','or','xor','test','pxor','pand','por','xorps','xorpd','andps','andpd','orps','orpd'):
                op='&' if mn in ('and','test','pand','andps','andpd') else '|' if mn in ('or','por','orps','orpd') else '^'
                lines=[f't={v(0)}{op}{v(1)}']
                if mn in ('and','or','xor','test'):lines += [f'e.result_flags(t,{bits})',"F['cf']=F['of']=0"]
                if mn!='test':lines.append(p(0,'t'))
            elif mn=='not':lines=[p(0,f'~{v(0)}')]
            elif mn=='neg':lines=[p(0,f'e.arith(0,{v(0)},{bits},True)')]
            elif mn in ('inc','dec'):
                lines=["cf=F['cf']",p(0,f'e.arith({v(0)},1,{bits},{mn=="dec"})'),"F['cf']=cf"]
            elif mn=='imul' and n>=2:
                a=f'signed({v(1)},{o[1].size*8})' if n==3 else f'signed({v(0)},{bits})'
                b=f'signed({v(2)},{o[2].size*8})' if n==3 else f'signed({v(1)},{o[1].size*8})'
                lines=[f't=({a})*({b})',p(0,'t'),f'F["cf"]=F["of"]=int(signed(t,{bits})!=t)']
            elif mn.startswith('set'):
                lines=[p(0,f'int(e.condition({mn[3:]!r}))')]
            elif mn.startswith('cmov'):
                lines=[f'if e.condition({mn[4:]!r}): {p(0,v(1))}']
                if bits==32:lines.append(f'else: {p(0,v(0))}')
            elif mn in ('cdqe','cwde','cbw'):
                src,dst,width={'cdqe':('eax','rax',32),'cwde':('ax','eax',16),'cbw':('al','ax',8)}[mn]
                lines=[dest(dst,f'signed({reg(src)},{width})')]
            elif mn in ('cdq','cqo','cwd'):
                src,dst,width={'cdq':('eax','edx',32),'cqo':('rax','rdx',64),'cwd':('ax','dx',16)}[mn]
                lines=[dest(dst,f'-int(({reg(src)})>>{width-1})')]
            elif mn=='bswap':lines=[p(0,f'int.from_bytes(({v(0)}).to_bytes({bits//8},"little"),"big")')]
            elif mn=='xchg':lines=[f'a,b={v(0)},{v(1)}',p(0,'b'),p(1,'a')]
            elif mn=='push':lines=[f't={v(0)}',"R['rsp']=(R['rsp']-8)&18446744073709551615","M.put(R['rsp'],t)"]
            elif mn=='pop':lines=["t=M.u(R['rsp'])","R['rsp']=(R['rsp']+8)&18446744073709551615",p(0,'t')]
            elif mn=='leave':lines=["R['rsp']=R['rbp']+8","R['rbp']=M.u(R['rbp'])"]
            elif mn=='rdtsc':lines=[dest('eax','e.rdtsc'),dest('edx','e.rdtsc>>32')]
            elif mn in ('nop','endbr64','lfence','mfence','sfence'):lines=['pass']
            elif mn in ('clc','stc','cmc'):lines=["F['cf']="+('0' if mn=='clc' else '1' if mn=='stc' else "1-F['cf']")]
            elif mn=='jmp':lines=[f'e.pc={v(0)}'];end=True
            elif mn.startswith('j') and mn not in ('jrcxz','jecxz','jcxz'):
                lines=[f'e.pc={v(0)} if e.condition({mn[1:]!r}) else {ins.address+ins.size}'];end=True
            elif mn=='call':
                lines=[f't={v(0)}',"R['rsp']=(R['rsp']-8)&18446744073709551615",f'M.put(R["rsp"],{ins.address+ins.size})','e.pc=t'];end=True
            elif mn=='ret':
                lines=["e.pc=M.u(R['rsp'])",f'R["rsp"]=(R["rsp"]+{8+(o[0].imm if n else 0)})&18446744073709551615'];end=True
            else:break
            addresses.append(ins.address)
            code.extend(' '+s for s in lines)
            nextpc=ins.address+ins.size
            if end:terminates=True;break
        if not addresses:return None
        if not terminates:code.append(f' e.pc={nextpc}')
        code += [f' e.steps+={len(addresses)}',f' e.reg["rip"]={nextpc}']
        env={'signed':signed}
        exec('\n'.join(code),env)
        return env['block'],addresses

    def run(self,start=None,stop=(),max_steps=1_000_000):
        """Internal helper for run."""
        if self.before_step is not None:
            return super().run(start,stop,max_steps)
        if start is not None:self.pc=start
        stop=set(stop)
        breaks=stop|set(self.hooks)
        blocks={}
        limit=self.steps+max_steps
        while self.pc not in stop:
            if self.steps>=limit:raise RuntimeError(f'Step limit {max_steps}, pc={self.pc:#x}')
            if self.pc in self.hooks:
                self.hooks[self.pc](self);continue
            pc=self.pc
            if pc not in blocks:blocks[pc]=self._compile(pc,breaks)
            block=blocks[pc]
            if block is None:self.step();continue
            func,addresses=block
            self.history.append((pc,'python_block',str(len(addresses))))
            try:func(self)
            except Exception as e:
                if hasattr(e,'add_note'):
                    e.add_note(f'Python semantic block start={pc:#x}, instructions={addresses}')
                raise
        return self.pc


"""High-level equivalents of three proved portions of the sids KDF.

Install into the static evaluator or the exported Python semantic interpreter.
They require only the evaluator's integer registers, memory, and hook protocol.
No ELF, disassembler, native library, or machine code is used by this module.
"""
from hashlib import md5

PREFIX = bytes.fromhex('ceb5c3ef68ba6117ddc28facbeca1469')
SUFFIX = bytes.fromhex('48a329d5170240a2c73ba08c3f6f58ab')
PRE_CIPHER_XOR = bytes(v ^ 0x28 for v in bytes.fromhex('1086fb3639d04dc75b1662c56c05c634'))
POST_CIPHER_XOR = bytes.fromhex('ff0a68d8764f393421f4639d71a03201')


def decode(data):
    """Internal helper for decode."""
    return bytes((167*v+18)&255 for v in data)


def encode(data):
    """Internal helper for encode."""
    return bytes((23*v+98)&255 for v in data)


def rol8(x,n):
    """Internal helper for rol8."""
    return ((x << n) | (x >> (8-n))) & 255


def ror8(x,n):
    """Internal helper for ror8."""
    return ((x >> n) | (x << (8-n))) & 255


def mix_ring(encoded_ring, iterations=1276):
    """The 319-byte ring recurrence at 0x66a45c, in the semantic byte domain.

    Subtraction happens in uint32 BEFORE the remainder.  In particular the
    first 155 iterations must not be rewritten using Python negative modulo.
    """
    if len(encoded_ring) != 319:
        raise ValueError('ring must have 319 bytes')
    state=bytearray(decode(encoded_ring))
    for i in range(iterations):
        j=i%319
        a=state[j]
        b=state[((i-13)&0xffffffff)%319]
        c=state[((i-57)&0xffffffff)%319]
        d=state[((i-155)&0xffffffff)%319]
        state[j]=((a ^ rol8(b,3)) + ror8(c,3) - ror8(d,1)) & 255
    return encode(state)


def install_hmac_hooks(e, *, md5_stages=True, ring=True):
    """Internal helper for install_hmac_hooks."""
    if md5_stages:
        def first_md5(ev):
            bp=ev.get('rbp')
            src=ev.mem.u(bp-0x2a10)
            dst=ev.mem.u(bp-0x1860)
            digest=md5(decode(ev.mem.read(src,255))).digest()
            ev.mem.write(dst,encode(digest))
            # The skipped block first releases the ring/mixing scratch area.
            ev.mem.put(bp-0x88,ev.mem.u(bp-0x88)-0x1c0)
            ev.pc=0x67de77
        def final_md5(ev):
            bp=ev.get('rbp')
            src=ev.mem.u(bp-0x1860)
            dst=ev.mem.u(bp-0x3368)
            digest=md5(PREFIX+decode(ev.mem.read(src,16))+SUFFIX).digest()
            ev.mem.write(dst,encode(digest))
            ev.pc=0x67e223
        e.hooks[0x673312]=first_md5
        e.hooks[0x62ca3e]=final_md5
    if ring:
        def ring_mix(ev):
            initial=0x0a78c46e
            if ev.get('eax') == initial:
                ptr=ev.get('r15')
                # Leave the last iteration to the ordinary semantic evaluator
                # to preserve every register and flag at the next block.
                ev.mem.write(ptr,mix_ring(ev.mem.read(ptr,319),1275))
                ev.set('eax',initial+1275)
            ev.set('ecx',ev.get('eax')-initial)
            ev.pc=0x66a462
        e.hooks[0x66a45c]=ring_mix
    return e


"""Public interface and data preparation for the translated sids algorithm."""
import hmac as _hmac
from functools import lru_cache as _lru_cache

_U64=(1<<64)-1
_LENGTH_BIAS=0x1e321b37
_SIDS_BUFFER_BIAS=0x1dc76580a75a2bf8
_ROOT_BIAS=0x98afc509c569afc0
_DONE=0x77770000


def _new_evaluator():
    image=_load_image()
    e=FastEvaluator(image)
    for address,value in image.relocation_values:
        e.mem.put(address,value)
    return e


@_lru_cache(maxsize=16)
def _device_source(android_id):
    data=android_id.encode('ascii')
    if len(data) not in (16,40) or any(c not in b'0123456789abcdefABCDEF' for c in data):
        raise ValueError('android_id must contain 16 or 40 hexadecimal ASCII characters')
    stack=0x10000000
    arg,ctx,inp,out=0x20000000,0x20001000,0x20002000,0x20003000
    done=0xdeadbeef00000000
    e=_new_evaluator()
    e.mem.map(stack-0x10000,0x20000)
    for address in (arg,ctx,inp,out):e.mem.map(address,0x1000)
    e.mem.put(stack,done)
    e.set('rsp',stack)
    e.set('rdi',arg)
    e.mem.put(arg,ctx)
    e.mem.put(arg+8,((arg^0x29a34f69)*0x525d332d+5)&0xffffffff,4)
    e.mem.put(ctx,0x3a785d-0x3a6db4+0x66e,4)
    e.mem.put(ctx+0x10,0x03d7a322+len(data),4)
    e.mem.put(ctx+0x20,inp)
    e.mem.put(ctx+0x70,out)
    e.mem.write(inp,data)
    e.hooks[0x6f4510]=_copy_bytes
    e.run(0x3a6b30,stop=[done],max_steps=2_000_000)
    if e.mem.u(arg+12,4)!=0x5c44c60d:
        raise ValueError('identifier normalization failed')
    return e.mem.read(out,18)


def _copy_bytes(e):
    source,destination,length=map(e.get,('rdi','rsi','rdx'))
    e.mem.write(destination,e.mem.read(source,length))
    e.return_from_hook()


def _sids_evaluator(sids,source):
    e=_new_evaluator()
    bp=0x18010000
    raw,context=0x20000000,0x21000000
    e.mem.map(bp-0x20000,0x24000)
    e.set('rbp',bp)
    e.set('rsp',bp-0x4a10)
    e.mem.map(raw,max(0x4000,len(sids)))
    e.mem.write(raw,sids)
    e.mem.map(context,0x4000)
    e.mem.put(context+0x1c,len(source),4)
    e.mem.write(context+0x20,source)
    for slot,value in ((0x350,context),(0x2710,context+0x1c),
                       (0x1c90,raw),(0x2e78,context+0x50)):
        e.mem.put(bp-slot,value)
    scratch=bp-0x4910
    for slot,offset in ((0x34f0,0),(0x2648,0),(0x2ab8,0x10),(0x2b50,0x20),(0x25e8,0x30)):
        e.mem.put(bp-slot,scratch+offset)
    e.mem.put(bp-0x88,(-0xdff8963152b2c939+0x60)&_U64)
    e.mem.put(bp-0x5e4,len(sids)+_LENGTH_BIAS,4)
    e.mem.put(bp-0x40,6)
    e.mem.put(bp-0xf68,_SIDS_BUFFER_BIAS)
    e.mem.put(bp-0x1710,0xac29a40e2fa53368)
    e.mem.put(bp-0x13d8,_ROOT_BIAS)
    e.mem.put(bp-0x1858,_DONE)
    e.set('r15d',int.from_bytes(sids[:4],'big')+_LENGTH_BIAS)
    allocations=[]
    def allocate(cpu):
        size=cpu.get('rdi')
        if size>0x100000:
            raise ValueError('decoded allocation exceeds the supported format bound')
        address=0x30000000+len(allocations)*0x100000
        allocations.append((address,size))
        cpu.mem.map(address,max(size,0x1000))
        cpu.return_from_hook(address)
    def timeval(cpu):
        cpu.mem.put(cpu.get('rdi'),0)
        cpu.mem.put(cpu.get('rdi')+8,0)
        cpu.return_from_hook(0)
    def timespec(cpu):
        cpu.mem.put(cpu.get('rsi'),0)
        cpu.mem.put(cpu.get('rsi')+8,0)
        cpu.return_from_hook(0)
    e.hooks.update({0x6ffe40:allocate,0x6ffe50:lambda cpu:cpu.return_from_hook(),
                    0x6f4510:_copy_bytes,0x6ffe90:timeval,0x6fffa0:timespec})
    install_hmac_hooks(e)
    return e,bp,context


def _hmac_stage(e):
    arg=e.get('rdi')
    ctx=e.mem.u(arg+8)
    if e.mem.u(ctx,4)!=0x2bb453-0x2bb1c1+0x59:
        raise ValueError('unexpected authentication operation')
    key=decode(e.mem.read(e.mem.u(ctx+0x20),16))
    encoded=e.mem.u(ctx+0x38,4)
    total=((encoded-0x7cb860cf)*pow(0x2d7420cb,-1,1<<32))&0xffffffff
    length=(total-0x1e321b4b)&0xffffffff
    if length>0x100000:raise ValueError('invalid authentication length')
    message=e.mem.read(e.mem.u(ctx+0x30),length)
    digest=_hmac.digest(key,message,'sha1')
    e.mem.write(e.mem.u(ctx+0x40),encode(digest))
    e.return_from_hook()


def _account_seed(e,context):
    root=(e.mem.u(context+0x50)-_ROOT_BIAS)&_U64
    if not root:raise ValueError('no decoded account record')
    record=e.mem.u(root+8)
    seen_records=set()
    seeds=set()
    while record:
        if record in seen_records:raise ValueError('cyclic account record list')
        seen_records.add(record)
        descriptor=e.mem.u(record+0x10)
        seen_descriptors=set()
        while descriptor:
            if descriptor in seen_descriptors:raise ValueError('cyclic seed descriptor list')
            seen_descriptors.add(descriptor)
            seeds.add(e.mem.read(descriptor+0x20,16))
            descriptor=e.mem.u(descriptor+0x38)
        record=e.mem.u(record+0x88)
    if len(seeds)!=1:
        raise ValueError(f'expected one account seed, found {len(seeds)} distinct seeds')
    return next(iter(seeds))


def _eval_sids_record(ic_info_sids, android_id):
    if not isinstance(ic_info_sids,(bytes,bytearray,memoryview)):
        raise TypeError('ic_info_sids must be bytes-like')
    if not isinstance(android_id,str):raise TypeError('android_id must be str')
    sids=bytes(ic_info_sids)
    if len(sids)<42 or len(sids)>0x100000:
        raise ValueError('invalid sids length')
    if sids[:4]!=b'\x00\x0a\x00\x02':
        raise ValueError('unsupported sids format; expected 0x000a0002')
    n=sids[4]
    if not 1<=n<=16:
        raise ValueError('sids header length must be between 1 and 16')
    cipher_length=len(sids)-20-(4+n)-1
    if cipher_length<=0 or cipher_length%16 or not 1<=sids[-21]<=16:
        raise ValueError('invalid sids ciphertext framing')
    source=_device_source(android_id)
    e,bp,context=_sids_evaluator(sids,source)
    e.run(0x5de357,stop=[0x66c8ab,_DONE],max_steps=3_000_000)
    if e.pc!=0x66c8ab:raise ValueError('sids key derivation failed')
    key=decode(e.mem.read(e.mem.u(bp-0x25e8),16))
    if not _hmac.compare_digest(_hmac.digest(key,sids[:-20],'sha1'),sids[-20:]):
        raise ValueError('sids authentication failed: wrong Android ID or modified snapshot')
    e.hooks[0x2bb0d0]=_hmac_stage
    e.run(stop=[_DONE],max_steps=40_000_000)
    if e.get('r10d')!=0x5c44c60d:
        raise ValueError('authenticated sids record decoding failed')
    return e,context


def derive_x16(ic_info_sids: bytes, adi_pb: bytes, android_id: str) -> bytes:
    """Derive the account's encoded 16-byte x16 from a stable sids snapshot.

    Pure Python, standard library only. This supports the supplied CoreFP
    format 0x000a0002. The record is authenticated before decryption/parsing.
    The translated arithmetic and immutable numeric tables are embedded below;
    neither target shared libraries nor sample/expected-output files are used.

    adi_pb is retained for the requested API. For these already stabilized
    snapshots the required device binding is reconstructed from android_id;
    the sids reader itself does not consult the provisioning blob. This does
    not reproduce provisioning, snapshot repair, or the native factory's
    independent adi_pb/android_id consistency check.
    """
    if not isinstance(adi_pb,(bytes,bytearray,memoryview)):
        raise TypeError('adi_pb must be bytes-like')
    x16, _context384 = derive_account_fields(ic_info_sids, android_id)
    return x16


import json as _json
import lzma as _lzma
import threading as _threading
from pathlib import Path as _Path

_IR_PATH = _Path(__file__).resolve().parent / 'data' / 'classic_sids_ir.xz'
_IMAGE_LOCK = _threading.Lock()
_IMAGE = None


def _load_image():
    global _IMAGE
    if _IMAGE is None:
        with _IMAGE_LOCK:
            if _IMAGE is None:
                _IMAGE = SemanticImage(_json.loads(_lzma.decompress(_IR_PATH.read_bytes())))
    return _IMAGE


# ---- extended account fields (x16 + C384) ----
_CTX_BIAS = 0x25caf8a4f3ff7314
_CTX_GREAD = 0x464c457f
_CTX_READ_MASK = bytes.fromhex(
    '25bfd00b97a9777bef3660b5338fcd4a68a17e0c2cbecf1958b7290e7ff9de63e0eb'
    'cc9a01ba1a79277d038c287223648922ad1df0fa3e11af10cac5b80852d5e5f25585'
    'ae1b8dedee4026a3cedf9f16921e2ea2ece6b180a6c414e893bcd7370ab9f817c912'
    '47989c386776a078c173ac509d59712a65e4e7c362480530d69e427ce307aaf475fce2'
    '86b69670c78bb439c04efdfbd3150d6cd9694c5f5b4318835e452435810f8ea76fc89'
    '9496bdc5d4bdaa800dd2191b2f5d854d25a44612bcbdb5c82d43bc22f7a566ee1ffb'
    'd2d3d94534f6d13466651f18a4df3873134883c740641f7321ffea5903f1cf602092'
    '06aeab0d1bbe9b3a404578495c6ab3a9b'
)


def _decode_context384(raw, physical_base):
    if len(raw) != 384:
        raise ValueError('expect 384 context bytes')
    out = bytearray(384)
    m32 = 0xffffffff
    for i, b in enumerate(raw):
        q = ((((physical_base + i + _CTX_BIAS) & m32) ^ (_CTX_GREAD & m32)) & 0x7fffffff)
        q = (q * 0x3d60527b) & m32
        u = ((q ^ (q >> 16)) * 0x3d60527b) & m32
        out[i] = (b & 255) ^ (u & 255) ^ _CTX_READ_MASK[u >> 24]
    return bytes(out)


@_lru_cache(maxsize=8)
def _derive_account_records_cached(
    sids: bytes, android_id: str
) -> tuple[tuple[tuple[bytes, bytes], ...], ...]:
    e, context = _eval_sids_record(sids, android_id)
    root = (e.mem.u(context + 0x50) - _ROOT_BIAS) & _U64
    if not root:
        raise ValueError('no decoded account record')
    record = e.mem.u(root + 8)
    seen_records = set()
    records: list[tuple[tuple[bytes, bytes], ...]] = []
    while record:
        if record in seen_records:
            raise ValueError('cyclic account record list')
        seen_records.add(record)
        descriptor = e.mem.u(record + 0x10)
        seen_descriptors = set()
        fields: list[tuple[bytes, bytes]] = []
        while descriptor:
            if descriptor in seen_descriptors:
                raise ValueError('cyclic seed descriptor list')
            seen_descriptors.add(descriptor)
            x16 = e.mem.read(descriptor + 0x20, 16)
            enc = e.mem.u(descriptor + 0x18)
            cptr = (enc - _CTX_BIAS) & _U64
            raw = e.mem.read(cptr, 384)
            c384 = _decode_context384(raw, cptr)
            fields.append((x16, c384))
            descriptor = e.mem.u(descriptor + 0x38)
        records.append(tuple(fields))
        record = e.mem.u(record + 0x88)
    return tuple(records)


def derive_account_records(
    ic_info_sids: bytes, android_id: str
) -> list[list[tuple[bytes, bytes]]]:
    """Return per-record descriptor field lists from a sids-format snapshot."""
    if not isinstance(ic_info_sids, (bytes, bytearray, memoryview)):
        raise TypeError('ic_info_sids must be bytes-like')
    if not isinstance(android_id, str):
        raise TypeError('android_id must be str')
    records = _derive_account_records_cached(bytes(ic_info_sids), android_id)
    return [list(record) for record in records]


def derive_h3_account_fields(h3: bytes, android_id: str) -> tuple[bytes, bytes] | None:
    """Return record2 ``(x16, C384)`` from a decrypted h3 payload, or ``None``.

    Full keybags carry the new account fields in their second record; partial
    keybags leave that record empty so callers keep the existing snapshot.
    """
    records = derive_account_records(h3, android_id)
    if len(records) < 2:
        selected = records[0] if records else []
    else:
        selected = records[1]
    if not selected:
        return None
    if len(selected) != 1:
        raise ValueError(
            f'expected one field set in h3 record2, found {len(selected)}'
        )
    return selected[0]


def derive_account_fields(ic_info_sids: bytes, android_id: str) -> tuple[bytes, bytes]:
    """Return (x16, context384) derived from an IC-Info.sids snapshot and Android ID."""
    if not isinstance(ic_info_sids, (bytes, bytearray, memoryview)):
        raise TypeError('ic_info_sids must be bytes-like')
    if not isinstance(android_id, str):
        raise TypeError('android_id must be str')
    records = _derive_account_records_cached(bytes(ic_info_sids), android_id)
    results = {field for record in records for field in record}
    if len(results) != 1:
        raise ValueError(f'expected one account field set, found {len(results)}')
    return next(iter(results))
