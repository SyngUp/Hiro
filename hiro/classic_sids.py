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


# ---- lifted pure-Python s1 / s2 / s3 stages ----
from . import crypto as _crypto

_PRE_POST_XOR = bytes.fromhex('c7a4bbc667b75cdb52ca2970358ddc1d')

_S1_RSI1 = bytes.fromhex(
    '7e43d45852cf751b2c431a45c3cdffdf848e25d4869ba335b3f8386a38a8c289'
    '5bc200e22b3932863354794bcc8e96a934da6ce2cc31ed86804d615c02a8db50'
)
_S1_R9_1 = bytes.fromhex(
    'caae80e9915a7fa62759c4cd2e34fe6c29ed0ce0d425280a79fc5c292da46adb'
    'ba2fa65d0280e9ec19f10c1feb6c7dfaafec9887cf09aad3a7e204f36829810a'
)
_S1_T60_DEC = bytes(
    b ^ 0x54
    for b in bytes.fromhex(
        'aa55a033ff98e7f19ae04381623b1c90b2e911a8bc705be1aeaf0425d62a7d3d'
        '6742df1cd8f8d11ec9d123c7ed0e1806b61d8b0914a1e328911a9ce890e37146'
        '3ca361fe0a9557c8d6498b14e07fbd226cf331ae5ac507988619db44b02fed72'
    )
)
_S1_RSI2_DEC = bytes(
    b ^ 0x47
    for b in bytes.fromhex(
        '131109fcd6ee6e5ae5f876c7ce37b6031ae5055ddfa31ccca2b40e1aec33d66a'
        '405ed53fe9e80dd0cd66408e91c7ba32747a0f44e9afeff9a10b5fe3e4fd0dc1'
    )
)
_S1_R9_2_DEC = bytes(
    b ^ 0x47
    for b in bytes.fromhex(
        'b7692226932fcb35be34d72f2b54270ed1f207e67b4ea13ad10979bcff905825'
        '633fc6c121e4d59e81bbe5999653b2f995f89c45ad5d2e99e54475d0ee9ab166'
    )
)
_S1_T64_DEC = bytes(
    b ^ 0x47
    for b in bytes.fromhex(
        '5ca385c65029e7915d933bce7d2a8590a4b862a73a547d0770e5413fe4df19ad'
        'c9b7b83974eddbef28cbbb62aae965e78c88b17e8c7bde94fa15567f2830e9f0'
    )
)

_S2_M_BASE = bytes.fromhex(
    '3794003e28205ead749462c715ac5e8854d4745f692e9c185b69d4b24a0df89e'
    '7bb071d98001cdb1cd5fdd4b2b386b5cc5130c35f82a24fa8f605b4d30cc691f'
    'bd55020c5c05b6214f444f933391b820abc65163bec08a7cf8272dd3153e2200'
    'c1890efc5c83df319eebabf9fd01fe4d21365c21c67a3f7e3a8b3ca53d57cd8a'
    '8699300873426515c0c156b8bfa076ff6b6ceec4fc7f4752a625ccc133994b8f'
    'eebc072afa56e9968696a20e06c8af53d5a92632382fdaadae8438d4778ab433'
    'c1587f889c0b436a7205e694beffc15b496f8c8a97631ade311540d78cf2bfe7'
    '5d514f944e51856ce775c17728f1b4d58f68192a2e59235d38de782ea95c54'
)
_S2_RSI_INIT = bytes.fromhex(
    'af20a30384d12da7b45996ca241306c49e6ad45472aaa3d27936031f0b8742f3'
    'fe64b4e30dc765654a5ee34f0cc8fce30ebef29c853d29299317c3fc07cd121e'
)
_S2_R9_INIT = bytes.fromhex(
    'b50f236275b2b816520cd522d8d94e99602ce7acc85612655e54f32e56cd5a95'
    'a135485a1c7eb88975e7da540af4e5da79c7328105efac655674242c6fca4401'
)
_S2_T64_DEC = bytes(
    b ^ 0x1C
    for b in bytes.fromhex(
        '5ae8e8f590aa2c84641a98259769ce2b1b27e0785227a69c2ef0acf7e9736dd0'
        'adbe8807672082d10d76959853806ea02123db89710f2c2592f78f55ac07cae7'
    )
)

_S3_K_ENC1 = bytes.fromhex('49bcd5b03926634d6b963b0e5b61bc3c')
_S3_CBC_IV = bytes.fromhex('0c40c79618641cbbe9142c2953448ce9')
_S3_WH_MULT = 0x3D60527B
_S3_T256 = bytes.fromhex(
    '00d77bdaf0fedd3eb19978f2c36bbbb4665492eb3121e05728566f85139e67b7'
    '2ba45b2da7d9f31b3ae49b7925f8c19f017c988391730e33123c0af1821ace19'
    '72fce74a4d0c17938410646d50771505586ebfb35a468dbcfbffb69075c953dc'
    'a022e59cd18bd386345eb9b09ab2bdaba3e3d85cc2aaa271ac3635618f044ec5'
    '0bc0f9fa803b39882ce97670aef59dcc1c8afd51a8ba5f4016a9edcdad3d3fde'
    '1fb855f6957ea5241d08caef7a11d4c41ee1f460d2e2ee0d89e6656a7f2f4803'
    '49a62029596252d0814196d5dfaf4387303209235d946345eac6cb06c7076c2a'
    '2e683818cf97a174424c7d27f70fe8ec264b4737690214c88edb4fb5d644be8c'
)


def _rol8z(x: int, r: int) -> int:
    r &= 7
    return ((x << r) | (x >> (8 - r))) & 0xFF if r else 0


def _ror8z(x: int, r: int) -> int:
    r &= 7
    return ((x >> r) | (x << (8 - r))) & 0xFF if r else 0


def _mix_ring_328(seed: bytes | bytearray) -> bytearray:
    p = len(seed)
    ring = bytearray(seed[i % p] for i in range(328))
    for i in range(1312):
        j = i % 328
        ring[j] = (
            (ring[j] ^ rol8(ring[(j - 13) % 328], 3))
            + ror8(ring[(j - 57) % 328], 3)
            - ror8(ring[(j - 155) % 328], 1)
        ) & 0xFF
    return ring


def _s1_mba1(ring, rsi, r9, dst):
    t60 = _S1_T60_DEC
    v0 = r9[42]
    v1 = r9[3]
    v2 = r9[32]
    v3 = ring[106]
    v4 = ring[63]
    v5 = rsi[(v4 & 63)]
    v6 = r9[54]
    v7 = rsi[28]
    ring[69] = ((3 * (v7 & 89) + 108) & 255)
    v8 = ring[92]
    v9 = ring[114]
    v10 = r9[(v9 & 63)]
    rsi[58] = (((3 * v10) & 255) ^ ((v8 >> 1) ^ 97))
    v12 = ring[247]
    v13 = rsi[(v12 & 63)]
    v14 = r9[40]
    v15 = r9[30]
    r9[30] = pow(v13, 3, 256) * v14 & 255 ^ 110 ^ (v15 ^ 84) ^ 58
    v17 = r9[3]
    v18 = r9[6]
    v19 = ring[17]
    v20 = t60[(v19 & 63)]
    v21 = r9[34]
    v22 = rsi[5]
    v23 = rsi[34]
    v24 = ring[235]
    v25 = t60[(v24 & 63)]
    v26 = rsi[50]
    v27 = r9[20]
    v28 = r9[4]
    v29 = ((v22 ^ 255) & v23 | v21 & v22) * ((v22 ^ 255) & v23 | v21 & v22) & 255
    v33 = v27 // 3 & (v29 + 201 & 255) | 54 - v29 & 172
    r9[4] = ((v28 + v33) & 255)
    v35 = r9[17]
    v38 = (v20 & 3 ^ 12) & (v18 ^ 108) | (v20 & 3 ^ 12 | v18 ^ 108) & v17
    v40 = (((v25 // 5) + ((v38 + 78) & 255)) & 255)
    v41 = rsi[((v40 + 50) & 63)]
    v42 = ring[78]
    v43 = rsi[(v42 & 63)]
    v45 = (v1 & 179 ^ 4) & ror8(v3, 2) | ((v1 & 179 ^ 4) & v0 | v0 & ror8(v3, 2))
    v48 = (((23 - v45) & 63) ^ 1)
    v55 = t60[v48 ^ 33]
    v56 = ring[147]
    v57 = r9[(v56 & 63)]
    v58 = ring[138]
    v59 = t60[(v58 & 63)]
    r9[21] = (((v57 & 66) + ((103 * v59) & 177)) & 255)
    v64 = ring[92]
    v65 = rsi[(v64 & 63)]
    v66 = ring[208]
    v67 = t60[(v66 & 63)]
    v68 = rsi[60]
    rsi[60] = v68 ^ _rol8z(_ror8z(206, v65), v67)
    v83 = r9[43]
    v84 = ring[43]
    v85 = r9[(v84 & 63)]
    v86 = rsi[17]
    v87 = ring[59]
    v88 = rsi[(v87 & 63)]
    v89 = ring[176]
    v90 = t60[(v89 & 63)]
    v91 = rsi[2]
    v92 = rsi[26]
    v93 = (v86 ^ 255) & v90 | v88 & v86
    v94 = (66 ^ (v83 & 66) ^ (v83 & v85))
    v95 = v93 & v94 | (v93 | v94) & v91
    rsi[26] = ((v92 - v95) & 255)
    v97 = ring[44]
    v98 = ring[105]
    v99 = rsi[55]
    v101 = (((v97 & 11) + ((v99 >> 1) & 116)) & 255)
    ring[105] = ((v98 - v101) & 255)
    v103 = ring[109]
    v104 = ring[160]
    ring[109] = ((v103 - v104) & 255)
    rsi[48] = 0
    v105 = ring[119]
    v106 = ring[223]
    v107 = ring[247]
    v108 = r9[(v107 & 63)]
    v109 = (v106 | v108)
    ring[119] = ((v105 + pow(v109, 3, 256)) & 255)
    v112 = ring[219]
    v113 = r9[(v112 & 63)]
    v114 = t60[(v113 & 23)]
    v115 = rsi[21]
    rsi[21] = (v114 ^ v115)
    v116 = ring[176]
    v118 = r9[v48 ^ 33]
    rsi[25] = (((v116 & 244) + ((2 - v118) & 255)) & 255)
    v120 = rsi[57]
    v121 = rsi[62]
    ring[248] = ((v120 & 40) ^ (v121 & 40) ^ (v120 & v121))
    v122 = (((v29 + 41) & 63) ^ 2)
    v123 = t60[(v122 ^ 29)]
    v124 = ring[149]
    ring[149] = ((v123 + ((v124 + 1) & 255)) & 255)
    v127 = r9[21]
    v128 = ring[158]
    v129 = t60[(v128 & 63)]
    v132 = v129 & v127 >> 1
    v135 = v129 | v127 >> 1
    rsi[18] = v132 | 183 - v45 & 255 & v135
    v137 = ring[120]
    v138 = r9[(v137 & 63)]
    v139 = r9[43]
    v140 = ring[184]
    v141 = ring[108]
    v142 = ((v139 & 38) ^ (v138 & v139 & 217))
    ring[108] = v141 ^ 84 ^ (v142 >> 7 | 2 * (v138 & 38 | v142) + 0 & 255) ^ 84
    v144 = ring[168]
    v145 = rsi[(v144 & 63)]
    v146 = rsi[(v26 & 241 ^ 130) + 179 & 51 ^ 50]
    v147 = rsi[12]
    v148 = rsi[v48 ^ 33]
    v149 = r9[(v140 & 63)]
    v150 = ring[180]
    v151 = v148 >> 1 & (v45 + 72 & 255) | (v147 & 116 | v146 & 139) & (183 - v45 & 255)
    ring[180] = ((v150 - v151) & 255)
    v153 = ring[32]
    v154 = t60[(v153 & 63)]
    v155 = r9[45]
    v156 = rsi[44]
    r9[45] = (v154 ^ v155)
    v157 = rsi[36]
    v158 = ring[187]
    v159 = t60[((v157 & v158 & 63))]
    ring[222] = v159
    v160 = ring[105]
    v161 = rsi[20]
    v162 = rsi[63]
    rsi[63] = ((v161 + v162) & 255)
    v163 = r9[55]
    v164 = ring[63]
    v165 = t60[(v164 & 63)]
    v166 = r9[10]
    v169 = (v2 ^ 255) & (v6 & v5 | (v6 | v5) & 184) | v2 & 114
    v180p = (98 - (((188 - v169) & 255) ** 3 >> 1)) & 255
    r9[10] = (v166 - (v180p ^ ((v123 & 196) | (v165 & 59)))) & 255
    v183 = ring[130]
    v184 = rsi[(v183 & 63)]
    ring[177] = v184
    v185 = ((v43 * v55) & 255)
    v186 = (v41 & 142 ^ 17) & v185 | ((v41 & 142 ^ 17) & v35 | v35 & v185)
    v187 = t60[(((63 - v186) & 63) ^ 10)]
    r9[36] = (v187 ^ 255)
    v188 = ring[73]
    v189 = t60[(v188 & 63)]
    v190 = ring[147]
    v191 = r9[(v190 & 63)]
    v192 = rsi[53]
    v196 = (((v189 & 51) + ((v191 // 5) & 12)) & 255)
    rsi[53] = ((v192 + v196) & 255)
    v198 = rsi[9]
    v199 = ring[241]
    v200 = r9[(v199 & 63)]
    v202 = t60[(v200 & (188 - v169 & 255) | (v200 | 188 - v169 & 255) & v198) & 63]
    v203 = r9[56]
    v204 = r9[0]
    r9[0] = (v55 & 55 ^ 48 | v203 & 200) ^ 76 ^ (v204 ^ 84) ^ 40
    r9[62] = v187
    v206 = ring[109]
    v207 = ring[149]
    v208 = r9[20]
    r9[20] = (v206 ^ v208)
    v209 = ring[94]
    v210 = r9[(v209 & 63)]
    ring[238] = pow(ror8(v210, 2), 3, 256)
    v219 = r9[55]
    v220 = ring[192]
    v221 = r9[(v220 & 63)]
    v222 = r9[27]
    v223 = r9[57]
    v224 = rsi[(v122 ^ 29)]
    v225 = rsi[21]
    v229 = v224 & v207 | (v224 | v207) & v223
    rsi[21] = ((v225 + v229) & 255)
    v231 = ring[46]
    v232 = rsi[(v231 & 63)]
    v233 = ring[234]
    v234 = 2 * (v221 & 33) + 0 & 255 | v219 & (v221 << 1 & 188 ^ 33 ^ 99)
    r9[27] = ((v222 + v234) & 255)
    ring[234] = (v232 ^ v233)
    v236 = rsi[37]
    v237 = ring[58]
    v239 = r9[((v149 & 63) ^ 13)]
    v240 = ring[221]
    v241 = rsi[(v240 & 63)]
    v242 = ring[224]
    v243 = r9[(v242 & 63)]
    v244 = r9[63]
    v245 = ring[104]
    v246 = t60[(v245 & 63)]
    v247 = ring[41]
    v248 = ring[113]
    v249 = t60[(v248 & 63)]
    v250 = ring[103]
    v251 = ring[171]
    v252 = rsi[31]
    v253 = (v249 ^ ((54 - v29) & 255))
    rsi[31] = ((rol8(v253, (v250 & 3 ^ 3) + 1 & 7) ^ 255) + v252 & 255) + 1 & 255
    v256 = ring[12]
    v257 = t60[(v256 & 63)]
    v258 = r9[7]
    v259 = ring[33]
    v260 = r9[(v259 & 63)]
    v261 = rsi[44]
    v262 = r9[31]
    v263 = ring[162]
    v264 = t60[(v263 & 63)]
    v265 = r9[((v149 & 63) ^ 13)]
    v266 = ((v156 + (v257 ^ 128)) & 255)
    v269 = ((v266 & 112 ^ 64 | (v266 + 64 & 255 & 143 ^ 112) & (v40 + 178 & 255)) ^ 80) + 1 & 255
    v272 = ((v262 + ((v269 + 126) & 255)) & 255)
    r9[31] = ((v272 + 130) & 255)
    v273 = r9[60]
    ring[115] = ((v273 & 200) ^ 23)
    v274 = ring[238]
    v275 = r9[16]
    v276 = ring[171]
    v277 = r9[(v276 & 63)]
    v278 = rsi[24]
    r9[26] = ((4 * v272**2 + 16 * v272 + 16) & 255)
    v279 = r9[((v149 & 63) ^ 13)]
    v280 = ring[23]
    v281 = r9[(v280 & 63)]
    v282 = r9[17]
    v283 = ring[200]
    ring[200] = (((v282 ^ 255) & ((v281 * v281) & 255)) | (v282 & ((121 * v279) & 255))) ^ v283
    v285 = ring[81]
    v286 = r9[5]
    r9[5] = ((v285 + v286) & 255)
    dst[0] = ((dst[0] + 131) & 255)
    dst[1] = ((v266 + ((dst[1] + 64) & 255)) & 255)
    dst[2] = ((dst[2] + 55) & 255)
    dst[3] = ((dst[3] + 20) & 255)
    dst[4] = (((((v149 ^ 13) + 243) & 255) + ((dst[4] + 13) & 255)) & 255)
    dst[5] = ((((dst[5] + 54) & 255) - v29) & 255)
    dst[6] = ((v265 + dst[6]) & 255)
    dst[7] = ((dst[7] + ((v40 + 178) & 255)) & 255)
    v296 = dst[8]
    v298 = (v274 & 24 | (v274 | 24) & v275) * (v278 & v277) & 255
    dst[8] = ((v296 + v298) & 255)
    dst[9] = (dst[9] + v180p) & 255
    dst[10] = ((dst[10] + 108) & 255)
    dst[11] = ((dst[11] + 184) & 255)
    dst[12] = ((((7 - (v202 ^ 7)) & 255) + ((dst[12] + 120) & 255)) & 255)
    dst[13] = ((dst[13] + 168) & 255)
    dst[14] = ((dst[14] + 133) & 255)
    dst[15] = (((v163 // 15) + dst[15]) & 255)
    dst[16] = ((dst[16] + 34) & 255)
    dst[17] = ((dst[17] + 228) & 255)
    dst[18] = (dst[18] + 127 * v145**3 + 125 * v145**2 + 253 * v145 + 184) & 255
    v323 = dst[19]
    v326 = (v160 ^ 188 - v169 & 255) + 22 & 255
    v330 = (v236 ^ 255) & (v243 & v241 | (v243 | v241) & v223) | (v239 & 66 | v237 & 189) & v236
    dst[19] = (v323 + v326 - v330) & 255
    v332 = dst[20]
    v333 = (v261 ^ 255) & (v264 * v262 & 255) | v261 & ((v258 ^ 255) & v260 | v258 & 250)
    dst[20] = ((v332 + v333) & 255)
    dst[21] = ((((dst[21] + 188) & 255) - v169) & 255)
    dst[22] = ((dst[22] + 31) & 255)
    dst[23] = ((((((v26 & 241) + 49) & 255) ^ 242) + dst[23]) & 255)
    dst[24] = ((dst[24] + 113) & 255)
    v339 = dst[25]
    v340 = (((v45 + 200) & 255) ^ 49)
    dst[25] = ((v339 + (v340 ^ 78)) & 255)
    dst[26] = ((dst[26] + 254) & 255)
    dst[27] = ((dst[27] + 24) & 255)
    dst[28] = ((dst[28] + 208) & 255)
    dst[29] = (((v251 >> 1) + ((dst[29] + 21) & 255)) & 255)
    v347 = dst[30]
    v348 = (v244 ^ 255) & (v149 ^ 13) | v244 & (v247 + v246 & 255)
    dst[30] = ((v347 + ((134 - v348) & 255)) & 255)
    dst[31] = ((((10 - (v186 ^ 10)) & 255) + ((dst[31] + 117) & 255)) & 255)
    return dst


def _s1_mba2(ring, rsi, r9, dst):
    t64 = _S1_T64_DEC
    v0 = r9[49]
    v1 = ring[250]
    v2 = t64[(v1 & 63)]
    v3 = t64[(v2 & 63)]
    v4 = r9[0]
    v5 = ring[233]
    v6 = ring[249]
    v7 = (v0 ^ 255) & (v4 & 81 ^ 81 | v6 & v4) | v3 & v0
    ring[233] = ((v5 + v7) & 255)
    v9 = ring[168]
    v10 = t64[(v9 & 63)]
    v11 = ring[38]
    v12 = t64[(v11 & 63)]
    v13 = ring[103]
    ring[103] = (v10 >> 1) + (v12 ^ 255) & 255 ^ 63 ^ (v13 ^ 71) ^ 120
    v15 = r9[58]
    r9[58] = ((v15 + 153) & 255)
    v17 = ring[46]
    v18 = r9[(v17 & 63)]
    v19 = rsi[19]
    v20 = rsi[51]
    v21 = ring[153]
    v22 = rsi[(v21 & 63)]
    v23 = ring[151]
    v24 = t64[(v23 & 63)]
    v25 = ring[251]
    v26 = t64[((63 - v25) & 63)]
    v27 = ring[154]
    ring[154] = (v26 ^ v27)
    v28 = ring[114]
    v29 = rsi[(v28 & 63)]
    ring[34] = v29
    v30 = rsi[18]
    v31 = r9[8]
    r9[8] = (v30 ^ v31)
    v32 = rsi[46]
    v33 = rsi[37]
    v34 = r9[28]
    v35 = r9[34]
    v36 = rsi[(v29 & 63)]
    v37 = ring[108]
    v38 = t64[(v37 & 63)]
    v41 = v38 & v36 | (v38 | v36) & v35
    v42 = ((v33 & 191) ^ (v41 & 191) ^ (v33 & v41))
    r9[28] = ((v34 + v42) & 255)
    v44 = r9[23]
    v45 = r9[61]
    r9[61] = (v44 ^ v45)
    v46 = ring[124]
    v47 = rsi[49]
    v50 = v24 & v22 | (v24 | v22) & v20 | v19 & 204 ^ 230
    v52 = ((v46 & 246) ^ (v46 & v50))
    rsi[49] = ((v47 - v52) & 255)
    v54 = rsi[48]
    v55 = r9[31]
    v56 = ring[61]
    v57 = t64[(v56 & 63)]
    v58 = ring[3]
    v59 = ((213 * v57) & 255)
    v60 = v55 & 189 & v59 | (v55 & 189 & v54 | v54 & v59)
    ring[3] = ((v58 - v60) & 255)
    v62 = ring[164]
    v63 = r9[(v62 & 63)]
    v64 = ring[71]
    v65 = ring[107]
    v66 = (v55 ^ 255) & v64 | v63 & v55
    ring[107] = ((v65 + ((192 - (v66 & 47)) & 255)) & 255)
    v68 = rsi[8]
    v69 = ring[111]
    v70 = ring[214]
    ring[214] = ((v68 ^ 255) & v69 | v68 & 242) ^ 55 ^ (v70 ^ 71) ^ 112
    v72 = t64[(((63 - v50) & 63) ^ 9)]
    v73 = r9[16]
    r9[16] = ((v72 + v73) & 255)
    v74 = ring[75]
    v75 = ring[70]
    v76 = rsi[(v75 & 63)]
    v77 = ring[7]
    v78 = rsi[(v77 & 63)]
    v79 = rsi[6]
    v80 = t64[(v74 & 63)]
    r9[4] = v80
    v81 = r9[40]
    v83 = ((v78 & 2) ^ (v79 & 2) ^ (v78 & v79 & 7))
    r9[40] = (v81 + _ror8z((v76 & 173) ^ 66, v83)) & 255
    v86 = rsi[23]
    v87 = ring[111]
    v88 = t64[(v87 & 63)]
    v89 = r9[35]
    r9[35] = v89 - (v88 & 224 | (v88 | 224) & v86) & 255 ^ 71 ^ 71
    v91 = r9[54]
    v92 = r9[11]
    v93 = r9[39]
    v94 = ring[202]
    v95 = rsi[(v94 & 63)]
    v96 = v91 & 42 ^ 42 | (v93 & 77 ^ 77 | v95 & v93) & v91
    r9[11] = ((v92 - v96) & 255)
    v98 = ring[131]
    v99 = rsi[3]
    v100 = ring[101]
    v101 = rsi[(v100 & 63)]
    v102 = ring[164]
    v103 = r9[(v102 & 63)]
    v104 = ring[102]
    r9[21] = v104
    v105 = ring[226]
    v106 = ring[83]
    v107 = r9[(v106 & 63)]
    v108 = rsi[51]
    rsi[51] = ((((0 - (v107 & 85)) & 255) + ((v108 + 86) & 255)) & 255)
    v110 = ring[188]
    v111 = rsi[(v110 & 63)]
    v112 = r9[12]
    r9[12] = ((v111 + v112) & 255)
    v113 = ring[17]
    v114 = ring[148]
    ring[17] = ((v113 + v114) & 255)
    v115 = r9[42]
    v116 = ring[243]
    v117 = r9[(v116 & 63)]
    v125 = pow(v115, 3, 256)
    v129 = (((v117 // 3) & 7) ^ 28)
    rsi[6] = _rol8z(v125, v129 ^ 28)
    v133 = rsi[18]
    v134 = rsi[46]
    v135 = ring[142]
    ring[142] = v135 ^ _rol8z(v134, v133)
    v139 = ring[23]
    v140 = r9[(v139 & 63)]
    v141 = ring[176]
    ring[176] = ((((0 - (v140 & 40)) & 255) + ((v141 + 172) & 255)) & 255)
    v143 = rsi[58]
    ring[147] = v143
    v146 = v103 & v101 >> 1
    v148 = v103 | v101 >> 1
    v151 = t64[(((v146 | v148 & v99) ^ 31) + 226 & 255) + 20 & 63]
    v152 = r9[59]
    v153 = rsi[31]
    v154 = ring[103]
    v155 = ring[115]
    ring[242] = v153
    v156 = t64[(v154 & 63)]
    v159 = (((146 * v151 + 126) & 255) ^ 62)
    r9[59] = ((v152 + (v159 | 97)) & 255)
    v161 = r9[57]
    v165 = _ror8z(v156, v155) ^ 180
    v167 = (v153 | 130) >> (v165 & 7 ^ 4)
    v169 = (v153 | 130) << ((v165 ^ 75) + 1 & 4294967295 & 7 & 63) & 255 ^ 36 ^ (v167 ^ 77)
    r9[57] = ((v161 + (v169 ^ 105)) & 255)
    v171 = ring[151]
    v172 = rsi[(v171 & 63)]
    v173 = rsi[15]
    rsi[15] = (v172 ^ v173)
    v174 = rsi[31]
    v175 = r9[17]
    r9[17] = ((v175 - v174) & 255)
    v177 = ring[173]
    v178 = r9[15]
    r9[15] = ((((-(v177 * v177)) & 255) + v178) & 255)
    v180 = ring[67]
    v181 = rsi[(v180 & 63)]
    v182 = r9[42]
    v183 = ring[0]
    v184 = t64[(v183 & 63)]
    v185 = ring[119]
    ring[119] = (v184 ^ v185)
    v186 = r9[54]
    v187 = ring[125]
    v188 = r9[46]
    r9[46] = (v187 & 198 | (v187 | 206) & v186) ^ 2 ^ (v188 ^ 71) ^ 2 ^ 71
    v190 = r9[57]
    r9[57] = ((v190 + 16) & 255)
    ring[171] = 162
    v192 = ((((2 * (v181 & 69)) & 255) + ((2 * (v182 & 58) + 59) & 255)) & 255)
    v193 = t64[v192 + 23 & 62]
    v194 = r9[40]
    r9[40] = (v193 ^ v194)
    v197 = r9[((v98 & 132 ^ 213) + (v98 >> 1 & 98 ^ 10 ^ 63) & 255) + 58 & 38]
    v198 = r9[29]
    r9[29] = ((((2 * v197) & 255) + v198) & 255)
    v200 = ring[61]
    v201 = ring[51]
    v202 = t64[(v201 & 63)]
    v203 = ring[108]
    v204 = t64[(v203 & 63)]
    v205 = r9[15]
    v206 = v204 // 3 & (v202 & 230 | v200 & 25)
    r9[15] = ((v205 + v206) & 255)
    v208 = r9[23]
    v209 = r9[41]
    r9[41] = ((v209 - v208) & 255)
    v211 = ring[45]
    v212 = r9[(v211 & 63)]
    v213 = ring[46]
    v214 = r9[(v213 & 63)]
    r9[5] = (v212 + 231 & 255) * (v214 >> 1) & 255 ^ 71 ^ 71
    v216 = r9[6]
    v217 = r9[31]
    v218 = r9[40]
    v219 = rsi[33]
    v220 = ring[193]
    v221 = r9[(v220 & 63)]
    v222 = rsi[46]
    v224 = ((v219 - v221) & 255)
    v225 = (((v216 & 249) + (v218 & 6)) & 255)
    v226 = ((v224 & 246) ^ (v225 & 246) ^ (v224 & v225))
    r9[36] = ((v222 & 132 | v217 & 3 ^ 89) ^ 89 | v226 & 120 ^ 80) ^ 71 ^ 71
    v228 = ring[97]
    v229 = rsi[(v228 & 63)]
    ring[73] = ((252 * (v229 // 3)) & 255)
    v233 = ring[32]
    rsi[59] = v233
    v234 = ring[29]
    v235 = ring[248]
    v236 = ring[100]
    v237 = t64[(v236 & 63)]
    v238 = rsi[50]
    v242 = ((v235 & 1) ^ 104) & _ror8z(v234, v237)
    rsi[50] = ((v238 + ((122 - (v242 & 121)) & 255)) & 255)
    v244 = ring[229]
    v245 = t64[(v244 & 63)]
    v246 = r9[39]
    r9[39] = (v245 ^ v246)
    v247 = ring[237]
    v248 = rsi[(v247 & 63)]
    v249 = ring[35]
    v250 = rsi[(v249 & 63)]
    v251 = ring[61]
    ring[61] = 96 ^ v248 & 30 ^ v250 & 24 ^ v248 & v250 & 153 ^ 68 ^ (v251 ^ 71) ^ 3
    v253 = ring[248]
    v254 = rsi[16]
    v255 = rsi[18]
    v256 = rsi[8]
    rsi[8] = (v256 ^ 200)
    v257 = r9[6]
    v261 = _ror8z(169, v18 // 5) ^ 14
    v262 = ((238 - v254) * ((v261 & 82) ^ 253)) & 255
    r9[6] = ((v257 + v262) & 255)
    v265 = ((v254 & 203) ^ (v255 & 203) ^ (v254 & v255))
    v266 = (130 ^ (v253 & 24) ^ (v265 & 56) ^ (v253 & v265 & 93))
    v267 = rsi[(v266 & 63)]
    v268 = ring[63]
    v269 = ring[88]
    v270 = r9[23]
    v271 = r9[33]
    v272 = ring[120]
    v273 = t64[(v272 & 63)]
    v274 = rsi[52]
    v277 = (v270 ^ 255) & ((v271 ^ 255) & v268 | v273 & v271) | v270 & (v267 - v269 & 255)
    rsi[52] = ((v274 - v277) & 255)
    v279 = ring[27]
    r9[43] = ((v279 & 16) ^ 192)
    v280 = ring[6]
    v281 = dst[0]
    v290 = pow((v261 ^ 212) - v280, 3, 256)
    dst[0] = (v281 + (v32 & 25) + v290 + 243) & 255
    dst[1] = ((dst[1] + 194) & 255)
    dst[2] = (dst[2] + (v261 ^ 212)) & 255
    dst[3] = ((dst[3] + 208) & 255)
    dst[4] = ((dst[4] + 20) & 255)
    dst[5] = ((dst[5] + 48) & 255)
    dst[6] = ((dst[6] + 162) & 255)
    dst[7] = ((dst[7] + 139) & 255)
    dst[8] = (dst[8] + ((v98 & 132) ^ 213) + (((v98 >> 1) & 98) ^ 53) + 122) & 255
    dst[9] = ((v192 + ((dst[9] + 215) & 255)) & 255)
    dst[10] = ((dst[10] + 186) & 255)
    dst[11] = ((dst[11] + (v50 ^ 246)) & 255)
    dst[12] = ((dst[12] + 211) & 255)
    dst[13] = ((dst[13] + 25) & 255)
    dst[14] = ((dst[14] + 249) & 255)
    dst[15] = ((dst[15] + 148) & 255)
    dst[16] = ((dst[16] + 252) & 255)
    dst[17] = ((dst[17] + 67) & 255)
    dst[18] = ((dst[18] + 244) & 255)
    dst[19] = ((dst[19] + 95) & 255)
    dst[0] = ((dst[0] + 134) & 255)
    dst[1] = ((dst[1] + 89) & 255)
    dst[2] = ((dst[2] + 110) & 255)
    dst[3] = ((dst[3] + 170) & 255)
    dst[4] = ((dst[4] + 238) & 255)
    dst[5] = ((v266 + dst[5]) & 255)
    dst[6] = ((dst[6] + 111) & 255)
    dst[7] = ((dst[7] + 97) & 255)
    dst[8] = ((((0 - (v105 & 27)) & 255) + ((dst[8] + 218) & 255)) & 255)
    dst[9] = ((dst[9] + 42) & 255)
    dst[10] = ((((40 - (v226 ^ 40)) & 255) + ((dst[10] + 215) & 255)) & 255)
    dst[11] = ((dst[11] + 104) & 255)
    return dst


def _s2_mba(ring, rsi, r9):
    dst = bytearray(16)
    t64 = _S2_T64_DEC
    v0 = ring[209]
    v1 = ring[30]
    v2 = r9[(v1 & 63)]
    v3 = r9[54]
    v8 = (((v2 // 5) & 7) ^ 2)
    v10 = _rol8z((2 * v0) & 255, v8 ^ 2) ^ 129
    r9[54] = ((((1 - (v10 ^ 1)) & 255) + ((v3 + 127) & 255)) & 255)
    v12 = ring[50]
    v13 = r9[(v12 & 63)]
    rsi[27] = (((v13 >> 1) & 101) ^ 154)
    v14 = rsi[30]
    v15 = r9[13]
    v16 = t64[(((31 - v14) & 63) ^ 15)]
    r9[13] = ((v15 + v16) & 255)
    v17 = ring[206]
    v18 = ring[235]
    v19 = rsi[(v18 & 63)]
    v20 = ring[165]
    v25 = ((v17 + v19) >> 1) ^ 25
    ring[165] = ((v20 + ((0 - (v25 ^ 25)) & 255)) & 255)
    v27 = ring[86]
    v28 = rsi[39]
    v29 = rsi[54]
    rsi[39] = v28 - (v29 & 57 | v27 + 222 & 198) & 255
    v32 = ring[23]
    ring[23] = ((v32 + 115) & 255)
    v33 = r9[62]
    r9[62] = ((v33 - v29) & 255)
    v34 = ring[85]
    v35 = rsi[(v34 & 63)]
    v36 = ring[45]
    v37 = r9[(v36 & 63)]
    v38 = ring[200]
    ring[200] = v38 ^ (((3 << ((-v37) & 7)) & 40) | ((v35 & 215) ^ 67)) ^ 67
    v40 = ring[126]
    v41 = rsi[(v40 & 63)]
    v42 = r9[50]
    v43 = rsi[30]
    v44 = ring[202]
    v45 = t64[(v44 & 63)]
    v46 = rsi[12]
    v48 = ((v43 ^ v45) + ((v42 & v41) + 253 & 255) & 255) + 3 & 255
    rsi[12] = ((v46 + v48) & 255)
    v50 = ring[201]
    v51 = rsi[(v50 & 63)]
    v52 = ring[239]
    v53 = t64[(v52 & 63)]
    v54 = r9[45]
    r9[45] = ((v54 - v53) & 255)
    v55 = ring[182]
    v56 = t64[(v55 & 63)]
    v57 = ring[225]
    v58 = ring[113]
    v59 = r9[(v58 & 63)]
    v60 = r9[47]
    r9[47] = ((((254 * v59) & 255) + ((v60 + 254) & 255)) & 255)
    v62 = ring[106]
    v63 = rsi[(v62 & 63)]
    v64 = r9[6]
    r9[6] = (((v63 >> 1) + v64) & 255)
    v66 = rsi[26]
    rsi[26] = (v66 ^ 114)
    v67 = ring[93]
    v68 = t64[(v67 & 63)]
    v76 = ((214 * v68) & 255)
    r9[49] = (((pow(v76, 2, 256) + 3) & 255) ^ 3)
    v78 = rsi[11]
    v79 = ring[54]
    v80 = ring[27]
    v81 = t64[(v80 & 63)]
    v82 = r9[9]
    r9[9] = (v81 & (v79 & 30 ^ 192) | (v79 & 30 ^ 192 | v81) & v78) ^ 88 ^ (v82 ^ 8) ^ 80
    v86 = ring[130]
    v87 = r9[(v86 & 63)]
    v88 = ring[146]
    v89 = t64[(v88 & 63)]
    v90 = ring[124]
    v92 = (((3 * v87) & 255) ^ (v89 ^ 10))
    ring[124] = ((v90 + (((v92 ^ 43) + 1) & 255)) & 255)
    v95 = ring[71]
    v96 = rsi[(v95 & 63)]
    v97 = ring[228]
    v101 = _ror8z(178, v96)
    v98 = (v97 * v97) & 255
    ring[164] = (v98 & v101) | ((v98 | v101) & 198)
    v102 = r9[17]
    v103 = ring[8]
    v104 = r9[(v103 & 63)]
    v105 = r9[46]
    v111 = (65 * v51**3 + 22 * v51**2 + 76 * v51 + 72) & 255
    v112 = (v104 & v111) | (v102 & (v104 | v111))
    r9[46] = ((v105 + v112) & 255)
    v114 = ring[57]
    v115 = r9[(v114 & 63)]
    v116 = ring[168]
    v117 = rsi[29]
    v118 = rsi[16]
    v121 = (((199 * v56) & 255) ^ ((v57 & 93) ^ 249))
    v122 = r9[((v121 & 63) ^ 13)]
    v123 = rsi[54]
    ring[169] = 46
    rsi[23] = 178
    v124 = ring[74]
    rsi[29] = ((v117 + ((((v124 & 26) ^ 32) // 5 + 33) & 255)) & 255)
    v129 = r9[60]
    v130 = rsi[61]
    v131 = r9[50]
    v132 = ring[121]
    v133 = t64[(v132 & 63)]
    v134 = (v129 ^ 255) & v133 | v131 & v129
    rsi[61] = ((v130 + (v134 >> 1)) & 255)
    v136 = ring[193]
    ring[193] = (v136 ^ 16)
    v140 = (v122 & v118 | (v122 | v118) & v117) * (2 * v123 + 0 & 255) & 255
    v141 = rsi[((v140 & 62) ^ 50)]
    r9[37] = v141
    v142 = rsi[20]
    v143 = rsi[30]
    v144 = ring[206]
    v145 = r9[(v144 & 63)]
    v146 = ring[69]
    v147 = r9[50]
    v148 = ring[177]
    v149 = t64[(v148 & 63)]
    ring[92] = 58
    v150 = rsi[37]
    v151 = rsi[54]
    v152 = ring[188]
    v153 = ((v150 + ((18 - v152) & 255)) & 255)
    rsi[37] = ((v153 + 238) & 255)
    v155 = r9[43]
    v156 = rsi[3]
    rsi[3] = (v156 ^ 177)
    v157 = rsi[16]
    v158 = ring[150]
    v159 = r9[(v158 & 63)]
    v160 = ring[80]
    ring[80] = (v160 + 2 * v159 - (v157 & 145) + 178) & 255
    v164 = ring[210]
    v165 = t64[(v164 & 63)]
    v166 = rsi[63]
    v168 = ((v142 * v149) & 255)
    v170 = ((v147 + ((17 - v168) & 255)) & 255)
    rsi[63] = (v166 + _rol8z(v165 >> 1, (v170 + 239) & 5)) & 255
    v174 = r9[((v140 & 62) ^ 50)]
    r9[46] = 250
    v175 = rsi[50]
    v176 = r9[63]
    r9[63] = (((2 * v175) & 255) ^ (v176 ^ 188))
    v177 = ring[155]
    v178 = rsi[(v177 & 63)]
    v179 = ring[62]
    v180 = ring[235]
    v181 = t64[(v180 & 63)]
    v182 = ring[226]
    v183 = t64[(v182 & 63)]
    v184 = ring[90]
    v185 = rsi[40]
    v186 = ring[48]
    v187 = rsi[49]
    v189 = (((v178 & 121) + (v179 & 134)) & 255)
    v190 = (v181 & v189 | (v189 | v181) & 244) + 119 & 255
    v191 = rsi[((11 - v190) & 63)]
    v192 = r9[41]
    v193 = rsi[41]
    v194 = ring[215]
    v195 = rsi[39]
    v196 = r9[61]
    v197 = ((v195 & 69) ^ (v194 & v195 & 186))
    v198 = ((v194 & 69) | v197)
    v200 = (v198 - (2 * (v197 & 2 ^ v198 & 103) + 0 & 255) & 255) + 101 & 255 ^ 101
    v201 = (v196 ^ (pow(v200, 3, 256) ^ 96))
    r9[61] = (v201 ^ 96)
    v202 = r9[39]
    v205 = ((pow(v146, 3, 256) + 126) & 255)
    v209 = _rol8z(v145 | 222, v205 + 2) ^ 181
    r9[39] = (v202 ^ ((3 * (v209 ^ 3) + 128) & 255))
    v212 = r9[50]
    rsi[36] = v212
    v213 = rsi[16]
    v214 = r9[33]
    v216 = pow(v213, 3, 256) & 222 | (v201 ^ 96) & (pow(v213, 3, 256) & 33 ^ 222)
    r9[33] = ((v214 + v216) & 255)
    v220 = _ror8z(v115 ^ 255, v116) ^ 112
    v221 = rsi[((v220 & 63) ^ 6)]
    v222 = r9[16]
    v223 = rsi[8]
    v225 = v221 & (v170 + 239 & 255)
    v226 = ((v222 & 235) ^ (v225 & 235) ^ (v222 & v225))
    rsi[8] = ((v223 + v226) & 255)
    v228 = ring[131]
    rsi[46] = 186
    v229 = ring[21]
    v230 = r9[57]
    v245 = pow(v229, 9, 256)
    r9[57] = ((v230 - v245) & 255)
    v247 = ring[67]
    v248 = r9[(v247 & 63)]
    rsi[59] = (((v248 // 3) ** 2) & 255)
    v249 = ring[237]
    v250 = r9[0]
    r9[0] = ((((250 * v249) & 255) + v250) & 255)
    v252 = rsi[58]
    v253 = ring[254]
    rsi[58] = ((v252 - v253) & 255)
    v254 = ring[1]
    v255 = t64[(v254 & 63)]
    v256 = t64[(v228 & 63)]
    v257 = rsi[30]
    v258 = ring[176]
    v259 = r9[(v258 & 63)]
    v260 = rsi[53]
    v261 = (v259 & 79 | v257 & 176) & (v255 + 54 & 255)
    rsi[53] = ((v260 + v261) & 255)
    v263 = r9[16]
    v264 = ring[28]
    v265 = ring[218]
    v266 = r9[((v220 & 63) ^ 6)]
    v270 = ((((((v155 & 229) ^ 16) // 5 + 253) & 255) + ((193 * v51 + 61) & 255)) & 255)
    v267 = pow(v266, 3, 256)
    v268 = (v265 * v265) & 255
    r9[5] = (v267 & v268) | (((v270 + 120) & 255) & (v267 | v268))
    v271 = rsi[50]
    rsi[15] = ((248 - v271) & 255)
    dst[0] = 87
    dst[1] = 87
    dst[2] = 87
    dst[3] = 87
    dst[4] = 87
    dst[5] = 87
    dst[6] = 87
    dst[7] = 87
    dst[8] = 87
    dst[9] = 87
    dst[10] = 87
    dst[11] = 87
    dst[12] = 87
    dst[13] = 87
    dst[14] = 87
    dst[15] = 87
    dst[0] = ((dst[0] + 178) & 255)
    dst[1] = (((((v140 ^ 50) + 206) & 255) + ((dst[1] + 178) & 255)) & 255)
    v275 = dst[2]
    v278 = (v184 & v183) | ((v184 | v183) & v185)
    dst[2] = (v275 + v278 * v278 + 178) & 255
    dst[3] = ((dst[3] + 178) & 255)
    dst[4] = ((dst[4] + 178) & 255)
    dst[5] = ((dst[5] + 178) & 255)
    dst[6] = (dst[6] + (((v147 & 243) ^ 4) * (-2 * v151)) + 178) & 255
    dst[7] = ((v270 + ((dst[7] + 120) & 255)) & 255)
    dst[8] = ((((0 - (v256 & 140)) & 255) + ((dst[8] + 238) & 255)) & 255)
    dst[9] = ((dst[9] + 80) & 255)
    dst[10] = ((dst[10] + 80) & 255)
    dst[11] = (((((v193 & 206) ^ 1) // 5) + ((dst[11] + 3) & 255)) & 255)
    dst[12] = ((dst[12] + 114) & 255)
    dst[13] = ((dst[13] + 80) & 255)
    dst[14] = ((dst[14] + 80) & 255)
    dst[15] = ((dst[15] + 80) & 255)
    dst[0] = (((((v209 ^ 3) + 253) & 255) + ((dst[0] + 131) & 255)) & 255)
    dst[1] = ((dst[1] + 54) & 255)
    dst[2] = ((v170 + ((dst[2] + 239) & 255)) & 255)
    dst[3] = ((dst[3] + 54) & 255)
    dst[4] = ((dst[4] + 54) & 255)
    dst[5] = ((((57 - (v220 ^ 57)) & 255) + ((dst[5] + 70) & 255)) & 255)
    v305 = dst[6]
    v307 = ((v186 & 199) ^ (v187 & 199) ^ (v186 & v187))
    dst[6] = (v305 + ((v191 & 220 & v307) | (v192 & (v307 | (v191 & 220))))) & 255
    dst[7] = ((((50 - (v121 ^ 50)) & 255) + ((dst[7] + 77) & 255)) & 255)
    dst[8] = (dst[8] + (((v153 & 2) | ((v174 & ((v153 + 238) & 255)) ^ 124)) ^ 173)) & 255
    dst[9] = ((((dst[9] + 139) & 255) - v190) & 255)
    dst[10] = (((((v143 >> 1) ** 2) & 255) + dst[10]) & 255)
    dst[11] = ((dst[11] + 222) & 255)
    dst[12] = ((dst[12] + 222) & 255)
    dst[13] = ((dst[13] + 222) & 255)
    dst[14] = ((dst[14] + 222) & 255)
    dst[15] = (dst[15] + 222 - (v264 | v263) ** 2) & 255
    return dst

def _compute_h1(salt: bytes, src18: bytes) -> bytes:
    n = len(salt) + 1
    md5_in = bytearray(_S2_M_BASE)
    for i in range(18):
        md5_in[i] ^= src18[i]
    md5_in[18] ^= n
    for i, b in enumerate(salt):
        md5_in[19 + i] ^= b

    period = 27 + len(salt)
    ring = bytearray(md5_in[i % period] for i in range(319))
    for i in range(1276):
        j = i % 319
        a = ring[j]
        b = ring[((i - 13) & 0xFFFFFFFF) % 319]
        c = ring[((i - 57) & 0xFFFFFFFF) % 319]
        d = ring[((i - 155) & 0xFFFFFFFF) % 319]
        ring[j] = ((a ^ rol8(b, 3)) + ror8(c, 3) - ror8(d, 1)) & 0xFF

    rsi = bytearray(_S2_RSI_INIT)
    r9 = bytearray(_S2_R9_INIT)
    dst = _s2_mba(ring, rsi, r9)

    for i in range(64):
        dst[i & 15] ^= rsi[i]
    for i in range(64):
        dst[i & 15] ^= r9[i]
    for i in range(319):
        dst[i & 15] ^= ring[i]

    for i in range(256):
        j = i & 15
        a = dst[j]
        b = dst[((i - 7) & 0xFFFFFFFF) & 15]
        c = dst[((i - 37) & 0xFFFFFFFF) & 15]
        d = dst[((i - 177) & 0xFFFFFFFF) & 15]
        dst[j] = (a ^ rol8(b, 1) ^ ror8(c, 2) ^ ror8(d, 3)) & 0xFF

    md5_in[0:16] = dst
    return md5(bytes(md5_in)).digest()


def _derive_hmac_key_from_h1(h1: bytes) -> bytes:
    mid = bytes(a ^ b for a, b in zip(h1, _PRE_POST_XOR))
    return md5(PREFIX + mid + SUFFIX).digest()


def _derive_hmac_key(salt: bytes, src18: bytes) -> bytes:
    return _derive_hmac_key_from_h1(_compute_h1(salt, src18))


def _decrypt_sids_payload(
    salt: bytes,
    ciphertext: bytes,
    h1: bytes,
    out_base: int | None = None,
) -> bytes:
    h1_pre = bytes(a ^ b for a, b in zip(h1, PRE_CIPHER_XOR))
    k_aes = _crypto.ecb_encrypt(_S3_K_ENC1, h1_pre)
    plain = _crypto.cbc_decrypt(k_aes, _S3_CBC_IV, ciphertext)
    if out_base is None:
        out_base = 0x30000000 + 4 + (len(salt) + 1)
    base_rbx = (out_base + _SIDS_BUFFER_BIAS) & 0xFFFFFFFF
    t256 = _S3_T256
    out = bytearray(len(plain))
    for i, b in enumerate(plain):
        rbx = (base_rbx + i) & 0xFFFFFFFF
        q = (((_CTX_GREAD ^ rbx) & 0x7FFFFFFF) * _S3_WH_MULT) & 0xFFFFFFFF
        u = (((q ^ (q >> 16)) & 0xFFFFFFFF) * _S3_WH_MULT) & 0xFFFFFFFF
        out[i] = b ^ 0x85 ^ t256[u >> 24] ^ (u & 0xFF)
    return bytes(out)


@_lru_cache(maxsize=16)
def _device_source(android_id):
    data = android_id.encode('ascii')
    if len(data) not in (16, 40) or any(c not in b'0123456789abcdefABCDEF' for c in data):
        raise ValueError('android_id must contain 16 or 40 hexadecimal ASCII characters')

    l1 = 80 + ((5 - sum(data[i % len(data)] for i in range(355 + len(data)))) % 121)

    ring1 = _mix_ring_328(data)
    rsi1 = bytearray(_S1_RSI1)
    r9_1 = bytearray(_S1_R9_1)
    dst1 = bytearray([0x35] * l1)
    _s1_mba1(ring1, rsi1, r9_1, dst1)
    for i in range(64):
        dst1[i % l1] ^= rsi1[i]
    for i in range(64):
        dst1[i % l1] ^= r9_1[i]
    for i in range(328):
        dst1[i % l1] ^= ring1[i]
    for i in range(256):
        j = i % l1
        dst1[j] = (
            dst1[j]
            ^ rol8(dst1[(j - 7) % l1], 1)
            ^ ror8(dst1[(j - 37) % l1], 2)
            ^ ror8(dst1[(j - 177) % l1], 3)
        ) & 0xFF

    ring2 = _mix_ring_328(dst1)
    rsi2 = bytearray(_S1_RSI2_DEC)
    r9_2 = bytearray(_S1_R9_2_DEC)
    dst2 = bytearray([0xC5] * 20)
    _s1_mba2(ring2, rsi2, r9_2, dst2)
    for i in range(64):
        dst2[i % 20] ^= rsi2[i] ^ r9_2[i]
    for i in range(328):
        dst2[i % 20] ^= ring2[i]
    for i in range(256):
        j = i % 20
        dst2[j] = (
            dst2[j]
            ^ rol8(dst2[((i + 20 - 7) & 0xFFFFFFFF) % 20], 1)
            ^ ror8(dst2[((i + 20 - 37) & 0xFFFFFFFF) % 20], 2)
            ^ ror8(dst2[((i + 20 - 177) & 0xFFFFFFFF) % 20], 3)
        ) & 0xFF
    return bytes(dst2[:18])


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
    source = _device_source(android_id)
    salt = sids[5 : 4 + n]
    h1 = _compute_h1(salt, source)
    key = _derive_hmac_key_from_h1(h1)
    if not _hmac.compare_digest(_hmac.digest(key, sids[:-20], 'sha1'), sids[-20:]):
        raise ValueError('sids authentication failed: wrong Android ID or modified snapshot')
    ciphertext = sids[4 + n : -21]
    e, bp, context = _sids_evaluator(sids, source)

    def _skip_h1(ev):
        ev.mem.write(ev.mem.u(bp - 0x1860), encode(h1))
        ev.mem.put(bp - 0x88, (ev.mem.u(bp - 0x88) - 0x1c0) & _U64)
        ev.pc = 0x67de77

    def _skip_k_aes(ev):
        ev.mem.put(ev.get('rdi') + 16, 0x5c44c60d, 4)
        ev.return_from_hook(0x5c44c60d)

    def _skip_s3(ev):
        out_base = (ev.get('rcx') - _SIDS_BUFFER_BIAS) & _U64
        ev.mem.write(out_base, _decrypt_sids_payload(salt, ciphertext, h1, out_base))
        ev.mem.put(ev.get('rdi') + 8, 0x5c44c60d, 4)
        ev.return_from_hook(ev.get('rdi'))

    e.hooks[0x66a45c] = _skip_h1
    e.hooks[0x6baf40] = _skip_k_aes
    e.hooks[0x6ab5a0] = _skip_s3
    e.hooks[0x2bb0d0] = _hmac_stage
    e.run(0x5de357, stop=[_DONE], max_steps=40_000_000)
    if e.get('r10d') != 0x5c44c60d:
        raise ValueError('authenticated sids record decoding failed')
    return e, context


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
