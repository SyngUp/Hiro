"""Verified partial stages of v1 flow (pure Python research helpers).

Verified against dynamic captures (not a complete flow):
- diffuse_byte/diffuse_state: 1276/1276 diffusion writes exact (captures.json 15400->163330).
- fold_tables / fold_state_plus83: table-fold 128B and state-fold 319B exact.
- init_state: formula exact for latest L=59 when supplied live A/B/C tables.
"""

def _wrap(step, offset, size):
    return ((step - offset) & 0xFFFFFFFF) % size

def init_state(prepared, length, A, B, C, size=319):
    """319B state init (0x5ce20): L=26+len(prefix), j=i%L, c=j&15.
    Latest verified: length=59. A/B/C are libZ local tables.
    """
    out = bytearray(size)
    for i in range(size):
        j = i % length
        c = j & 15
        v = A[c] ^ prepared[j] ^ ((c * 81) & 0xFF) ^ B[c + 1] ^ C[c]
        out[i] = (2 * v + (v ^ 0x7F) + 0xFE) & 0xFF
    return out

def _rol8(v, s):
    return ((v << s) | (v >> (8 - s))) & 0xFF

def _ror8(v, s):
    return ((v >> s) | (v << (8 - s))) & 0xFF

def diffuse_byte(a, b, c, d):
    """Execute the diffuse byte operation."""
    a8 = (a + 0x83) & 0xFF
    b8 = (b + 0x83) & 0xFF
    c8 = (c + 0x83) & 0xFF
    d8 = (d + 0x83) & 0xFF
    return ((a8 ^ _rol8(b8, 3)) + _rol8(c8, 5) - _ror8(d8, 1) + 0x7D) & 0xFF

def diffuse_state(state, steps=1276):
    """Execute the diffuse state operation."""
    st = bytearray(state)
    for step in range(steps):
        slot = step % 319
        st[slot] = diffuse_byte(st[slot], st[_wrap(step,13,319)], st[_wrap(step,57,319)], st[_wrap(step,155,319)])
    return st

def fold_tables(buf16, tables):
    """Execute the fold tables operation."""
    out = bytearray(buf16)
    for i, v in enumerate(tables): out[i % len(out)] ^= v
    return out

def fold_state_plus83(buf16, state):
    """Execute the fold state plus83 operation."""
    out = bytearray(buf16)
    for i, v in enumerate(state): out[i % len(out)] ^= (v + 0x83) & 0xFF
    return out
