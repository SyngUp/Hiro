import hashlib
import unittest

from hiro.auth import file_key as fk

# Vectors recorded from the reference implementation (oracle harness), not derived
# from this port: they pin the whole derivation byte for byte.
HARDWARE_DIGEST = bytes((index * 3 + 7) & 0xFF for index in range(20))
PREFIX = bytes((index * 11 + 2) & 0xFF for index in range(24))
BINDING_WORD = 0x12345678

PREPARED = bytes.fromhex(
    '0eb6860ac681cdc580fffeffe4ebe6f3f8e5f1d2d5cfddfce2f49bdb6a454443a6a0fa8784dee8ebe8c9c6cc2030620a'
    '30303635'
)

DIFFUSED = bytes.fromhex(
    '2a37224ee699ea3b04cd7cf1fe26fba0afa6a917ff191cb79910cf75aa266f15f9a927cfa1e4ddec425bdd396dbbc339'
    '555ccf35692b6b378be8510171416c58621890f72085fc3127c5b0fba195162b3c1228ea6681d6954d3d7f0a09e78449'
    '4e7f24eade52d41b951fa08a0025e53f214f0caec3b4d94ad9762ef809e69994f8af9210673af8dc141251b35f1c90d3'
    '6a4cd644364dec75678659c0395b786647af5545acb73f8a568c8eccd61a12d515fd49bf8b0ea57d1769e7b7a010d8cf'
    'b7ce3d92ef11a412637d9f5b81142903da8b9ef1d972d27e9ee68d1dab647cc35a18f00e7432a0f70411c616bcd12a6a'
    '7c2e51483b98bb6e70ae952fe71945d73f7801a052aedfb07bc20404b3238a44bbd65086f840c67fd9dec49a110ac8ee'
    'bfca235fd6f308a1fb2476bdf009d2d6ac28d1b634e6c9c2176fb058cec5b6'
)

STATE = bytes.fromhex(
    '2a37224ee699ea3b04cd7cf1fe26fba0afa6a917ff191cb79910cf75aa263715f9a927cfa1e4ddec425bdd39d2bbc339'
    '555ccf35692b6b378be8510171416c584a1890f72085fc3127c5b0fba195162b3c1228ea6681d6954d3d7f0a09e75c49'
    '9b7f24eadb48d41b951fa08a0025e53f214f0caec3b4d94ad9762ef809e69994f8af9210673af8dc141251b35f1c90d3'
    '6a4cd644364dec00678659c0395b786647af5545acb73f8a568c8eccd61a126c15fd49bf8b0ea57d1769e7b7ce10d8cf'
    'b7ce3dc4ef11a412637d9f5b81142903da8b9ef1d972d2009ee68d1dab647cc35a18f09e7432a0f70411c616bcb02a6a'
    '7c2e51483b98bb6e7071952fe71945d73f7801a052aedfb07bc20404b3238a44bbd65086f840c67fd9dec49a110ac8ee'
    'bfca235fd6f308a1fb2476bdf009d2d6ac28d1b634e6c9c2176fb058cec5b6'
)

TABLES = bytes.fromhex(
    '1ac632ae43632c25fc3901c5bf8ac8f7ac2e1ece00a81704f5dde0776026e41abd9c404b002a5ffdd21ac1cad6e2ab1c'
    '19ea04b5066037d9cdb14fd97f17000b4432649f38632034392035045e32312036382033302066332031382037372035'
    '302030629d61390a4e3036346164302034302063340565612066f0203732201c'
)

REDUCED_INPUT = bytes.fromhex(
    '0f2778f2d50f1de55a25fd23cb2493f3'
)

REDUCED = bytes.fromhex(
    'f85400661095d26fa0391625adfb0c6b'
)

DIGEST = bytes.fromhex(
    '5556913f4216d0b838ee3788b0aba569'
)


class FileKeyDerivation(unittest.TestCase):
    def _prepared(self):
        return fk.prepare_file_key_input(HARDWARE_DIGEST, PREFIX, BINDING_WORD)

    def _mutated(self):
        diffused = fk.diffuse_file_key_input(self._prepared())
        return fk.mutate_file_key_state(diffused, fk.FILE_KEY_INITIAL_TABLES)

    def test_prepared_input(self):
        self.assertEqual(self._prepared(), PREPARED)

    def test_diffusion(self):
        diffused = fk.diffuse_file_key_input(self._prepared())
        self.assertEqual(bytes(diffused), DIFFUSED)

    def test_mutation_state_tables_and_input(self):
        state, tables, reduced = self._mutated()
        self.assertEqual(bytes(state), STATE)
        self.assertEqual(bytes(tables), TABLES)
        self.assertEqual(bytes(reduced), REDUCED_INPUT)

    def test_reduction(self):
        state, tables, reduced = self._mutated()
        reduced = bytearray(reduced)
        fk.fold_file_key_bytes(reduced, tables[:64])
        fk.fold_file_key_bytes(reduced, tables[64:])
        fk.fold_file_key_bytes(reduced, state)
        fk.mix_file_key_input(reduced)
        self.assertEqual(bytes(reduced), REDUCED)

    def test_derived_digest(self):
        digest = fk.derive_file_key_digest(HARDWARE_DIGEST, PREFIX, BINDING_WORD)
        self.assertEqual(digest, DIGEST)

    def test_unbound_digest_differs(self):
        bound = fk.derive_file_key_digest(HARDWARE_DIGEST, PREFIX, BINDING_WORD)
        unbound = fk.derive_file_key_digest(HARDWARE_DIGEST, PREFIX)
        self.assertNotEqual(bound, unbound)

    def test_prefix_capacity(self):
        fk.prepare_file_key_buffer(HARDWARE_DIGEST, bytes(227))
        with self.assertRaises(ValueError):
            fk.prepare_file_key_buffer(HARDWARE_DIGEST, bytes(228))

    def test_short_hardware_digest_rejected(self):
        with self.assertRaises(ValueError):
            fk.prepare_file_key_input(bytes(19), PREFIX)


if __name__ == "__main__":
    unittest.main()
