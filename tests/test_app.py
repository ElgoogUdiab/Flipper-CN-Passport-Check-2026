"""Host-side tests against the same C sources as the FAP. No NFC or user data."""
import csv
import ctypes as c
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from Crypto.Cipher import DES, DES3
from Crypto.Util.Padding import pad
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding

ROOT = Path(__file__).resolve().parents[1]
SDK = Path(os.environ.get("UFBT_HOME", ROOT / ".ufbt")) / "current/sdk_headers/f7_sdk/lib"
TMP = tempfile.TemporaryDirectory()
LIB = Path(TMP.name) / "check.so"
subprocess.run([
    os.environ.get("CC", "cc"), "-std=c11", "-fPIC", "-O2", "-shared",
    "-Wall", "-Wextra", "-Werror", '-DMBEDTLS_CONFIG_FILE="mbedtls_cfg.h"',
    "-I" + str(SDK), "-I" + str(SDK / "mbedtls/include"),
    "app/bac.c", "app/check.c", "app/type_b.c", "app/vendor/des.c", "app/vendor/sha1.c",
    "app/vendor/sha256.c", "-o", str(LIB),
], cwd=ROOT, check=True)
lib = c.CDLL(str(LIB))
hexbytes = bytes.fromhex


class Result(c.Structure):
    _fields_ = [("status", c.c_int), ("serial", c.c_char * 41), ("digest", c.c_ubyte * 32),
                ("issue", c.c_char_p)]

class ReadInfo(c.Structure):
    _fields_ = [("stage", c.c_char_p), ("sw", c.c_uint16), ("length", c.c_uint8),
                ("received", c.c_bool)]


lib.check_document.argtypes = [c.c_char_p, c.c_size_t, c.c_bool, c.POINTER(Result)]
lib.check_document.restype = None
lib.valid_date.argtypes = [c.c_char_p]
lib.valid_date.restype = c.c_bool
lib.check_digit.argtypes = [c.c_char_p, c.c_size_t]
lib.check_digit.restype = c.c_char
Exchange = c.CFUNCTYPE(c.c_size_t, c.c_void_p, c.c_void_p, c.c_size_t, c.c_void_p, c.c_size_t)
Progress = c.CFUNCTYPE(None, c.c_void_p, c.c_uint)
lib.read_sod.argtypes = [c.c_char_p, c.c_char_p, Exchange, Progress, c.c_void_p,
                         c.c_void_p, c.POINTER(c.c_size_t), c.POINTER(ReadInfo)]


def check(data, allow_bare=True):
    result = Result()
    lib.check_document(data, len(data), allow_bare, c.byref(result))
    return result


def tlv(tag, data):
    n = len(data)
    width = (n.bit_length()+7)//8
    size = bytes([n]) if n < 128 else bytes([128 + width]) + n.to_bytes(width, "big")
    return bytes([tag]) + size + data


def seq(data):
    return tlv(0x30, data)


DSC = x509.load_pem_x509_certificate((ROOT / "tests/public_dsc.pem").read_bytes())
DER = DSC.public_bytes(Encoding.DER)
SN = DSC.serial_number.to_bytes(8, "big")
SKI = DSC.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest
NAME = DSC.issuer.public_bytes()
CA = (ROOT / "data/csca.der").read_bytes()
INVALID, OTHER_CA, INCIDENT, OTHER_CRL, MISS, CONFLICT = range(6)


def envelope(certs=DER, sid=None, duplicate=False, wrapped=True, id_data=False, body=b"fixture"):
    # Deliberately unsigned test data with a placeholder signature. The app
    # selects an identifier, and must never claim to authenticate the document.
    if sid is None:
        sid = seq(NAME + tlv(2, SN))
    version = tlv(2, b"\x03" if sid.startswith(b"\x80") else b"\x01")
    alg = seq(tlv(6, hexbytes("608648016503040201")))
    info = seq(version + sid + alg + alg + tlv(4, b"placeholder"))
    content_oid = "2a864886f70d010701" if id_data else "678108010101"
    payload = seq(tlv(6, hexbytes(content_oid)) + tlv(0xa0, tlv(4, body)))
    sd = seq(tlv(2, b"\x03") + tlv(0x31, alg) + payload + tlv(0xa0, certs)
             + tlv(0x31, info * (2 if duplicate else 1)))
    cms = seq(tlv(6, hexbytes("2a864886f70d010702")) + tlv(0xa0, sd))
    return tlv(0x77, cms) if wrapped else cms


class Certificates(unittest.TestCase):
    def test_china_id_data(self):
        # Synthetic content matching the layout of gmrtd's public CN fixture.
        head = tlv(2, b"\0") + seq(tlv(6, hexbytes("608648016503040201")) + tlv(5, b""))
        one = seq(tlv(2, b"\1") + tlv(4, bytes(32)))
        two = seq(tlv(2, b"\2") + tlv(4, bytes([1])*32))
        valid = seq(head + seq(one + two))
        for chain in (DER, CA + DER):
            sample = envelope(chain, id_data=True, body=valid)
            self.assertEqual(check(sample, False).status, INCIDENT)
        for invalid in (b"fixture", seq(head + seq(one)), seq(head + seq(one + one)), valid[:-1]):
            result = check(envelope(id_data=True, body=invalid))
            self.assertEqual(result.status, INVALID)
            self.assertEqual(result.issue, b"SOD / LDS layout")
        self.assertEqual(check(envelope(CA, id_data=True, body=valid)).status, INVALID)

    def test_known_public_dsc(self):
        for value in (DER, envelope(), envelope(wrapped=False)):
            result = check(value)
            self.assertEqual(result.status, INCIDENT)
            self.assertEqual(result.serial, b"35DC5A6EC7F04FBC")
            self.assertEqual(bytes(result.digest), hashlib.sha256(DER).digest())
        self.assertEqual(check(DER, False).status, INVALID)

    def test_signer_selection(self):
        self.assertEqual(check(envelope(CA + DER)).status, INCIDENT)
        self.assertEqual(check(envelope(CA + DER, tlv(0x80, SKI))).status, INCIDENT)
        self.assertEqual(check(envelope(DER + DER)).status, INVALID)
        self.assertEqual(check(envelope(duplicate=True)).status, INVALID)
        self.assertEqual(check(envelope(sid=tlv(0x80, b"missing"))).status, INVALID)
        self.assertEqual(check(envelope(CA)).status, INVALID)
        self.assertEqual(check(envelope(sid=seq(NAME + tlv(2, b"\x01")))).status, INVALID)

    def test_scope_and_collision(self):
        self.assertEqual(check(CA).status, INVALID)
        self.assertEqual(check(DER.replace(b"Chinese Government", b"Foreign Government")).status, OTHER_CA)
        self.assertEqual(check(DER.replace(SN, hexbytes("0123456789abcdef"))).status, MISS)
        self.assertEqual(check(DER[:-1] + bytes([DER[-1]^1])).status, CONFLICT)
        for other in ("69F494A02CAE527D", "7536938ABED4FCB8"):
            self.assertEqual(check(DER.replace(SN, hexbytes(other))).status, OTHER_CRL)

    def test_all_serials_require_the_right_fingerprint(self):
        with (ROOT / "data/incident.csv").open() as f:
            for row in csv.DictReader(f):
                sn = hexbytes(row["serial_hex"])
                self.assertEqual(check(DER.replace(SN, sn)).status,
                                 INCIDENT if sn == SN else CONFLICT)

    def test_truncation_and_wrong_type(self):
        data = envelope()
        for i in range(len(data)):
            self.assertEqual(check(data[:i]).status, INVALID)
        for bad in (b"", data+b"\x00", b"\x77\x80"+data, b"\x77\x82\xff\xff",
                    tlv(0x77, DER), data.replace(hexbytes("678108010101"), bytes(6)),
                    b"\x30"*8193, b"\x30\x81\x01\x00"):
            self.assertEqual(check(bad).status, INVALID)


# ICAO Doc 9303 part 11, Appendix D, fixed interoperability transcript. The
# protected file selection is changed from EF.COM to EF.SOD and uses a fixture.
KENC = hexbytes("979EC13B1CBFE9DCD01AB0FED307EAE5")
KMAC = hexbytes("F1CB1F1FB5ADF208806B89DC579DC1F8")
ENTROPY = hexbytes("781723860C06C2260B795240CB7049B01C19B33E32804F0B")
OK = hexbytes("9000")


def padded(data):
    return pad(data, 8, style="iso7816")


def tag8(ssc, data):
    cipher = DES.new(KMAC[:8], DES.MODE_CBC, bytes(8))
    last = cipher.encrypt(padded(ssc.to_bytes(8, "big") + data))[-8:]
    temp = DES.new(KMAC[8:], DES.MODE_ECB).decrypt(last)
    return tlv(0x8e, DES.new(KMAC[:8], DES.MODE_ECB).encrypt(temp))


def enc(data):
    cipher = DES3.new(KENC, DES3.MODE_CBC, bytes(8))
    return tlv(0x87, b"\x01" + cipher.encrypt(padded(data)))


def transcript(data):
    frames = [
        ("00a4040c07a0000002471001", "9000"),
        ("0084000008", "4608F919887022129000"),
        ("008200002872C29C2371CC9BDB65B779B8E8D37B29ECC154AA56A8799FAE2F498F76ED92F25F1448EEA8AD90A728",
         "46B9342A41396CD7386BF5803104D7CEDC122B9132139BAF2EEDC94EE178534F2F2D235D074D74499000"),
    ]
    pairs = [(hexbytes(a), hexbytes(b)) for a, b in frames]
    ssc = 0x887022120C06C226
    items = [(hexbytes("0ca4020c"), enc(b"\x01\x1d"), b"")]
    for pos in [0] + list(range(4, len(data), 112)):
        piece = data[pos:pos+(4 if pos == 0 else 112)]
        items.append((b"\x0c\xb0"+pos.to_bytes(2, "big"), tlv(0x97, bytes([len(piece)])), enc(piece)))
    for header, body, result in items:
        body += tag8(ssc+1, padded(header)+body)
        resp = result + tlv(0x99, OK)
        pairs.append((header+bytes([len(body)])+body+b"\0", resp+tag8(ssc+2, resp)+OK))
        ssc += 2
    return pairs


ATQB = hexbytes("501234567800000000008141")
DISCOVERY = hexbytes("050008")
ATTRIB = hexbytes("1D1234567800080100")
Frame = c.CFUNCTYPE(c.c_size_t, c.c_void_p, c.c_void_p, c.c_size_t, c.c_void_p, c.c_size_t, c.c_uint32)


class Link(c.Structure):
    _fields_ = [("frame", Frame), ("ctx", c.c_void_p), ("fwt", c.c_uint32),
                ("max_info", c.c_uint16), ("number", c.c_uint8), ("attrib", c.c_uint8),
                ("ready", c.c_bool)]


lib.b_activate.argtypes = [c.POINTER(Link), Frame, c.c_void_p, c.c_bool]
lib.b_exchange.argtypes = [c.POINTER(Link), c.c_char_p, c.c_size_t, c.c_void_p, c.c_size_t]
lib.b_exchange.restype = c.c_size_t


class TypeB(unittest.TestCase):
    def setUp(self):
        self.requests, self.replies = [], []
        self.link = Link()

        @Frame
        def radio(_, tx, n, rx, cap, timeout):
            self.requests.append((c.string_at(tx, n), timeout))
            value = self.replies.pop(0) if self.replies else b""
            if len(value) > cap:
                return 0
            c.memmove(rx, value, len(value))
            return len(value)

        self.radio = radio

    def activate(self, attrib=b"\x10", atqb=ATQB):
        self.replies = [atqb, attrib]
        return lib.b_activate(c.byref(self.link), self.radio, None, True)

    def exchange(self, payload, cap=256):
        out = c.create_string_buffer(cap)
        size = lib.b_exchange(c.byref(self.link), payload, len(payload), out, cap)
        return out.raw[:size]

    def test_cid_independent_of_mbli(self):
        for upper in range(16):
            byte = upper << 4
            self.assertEqual(self.activate(bytes([byte])), 5)
            self.assertEqual(self.link.attrib, byte)
            self.assertEqual(self.requests[-2:], [(DISCOVERY, 18000), (ATTRIB, 65536)])
            self.assertEqual(self.activate(bytes([byte | 1])), 4)
            self.assertFalse(self.link.ready)
            self.assertEqual(self.exchange(b"x"), b"")

    def test_incomplete_link(self):
        self.assertEqual(self.activate(atqb=b""), 0)
        self.assertEqual(self.activate(atqb=ATQB[:8]), 1)
        self.assertEqual(self.activate(atqb=ATQB[:-2]+bytes(2)), 2)
        self.assertEqual(self.activate(attrib=b""), 3)

    def test_chaining_and_wait(self):
        self.assertEqual(self.activate(atqb=ATQB[:-2]+hexbytes("0141")), 5)
        self.replies = [hexbytes("A2"), hexbytes("F202"), b"\x13abc", b"\x02def"]
        self.assertEqual(self.exchange(b"x"*14), b"abcdef")
        self.assertEqual(self.requests[-4:], [(b"\x12"+b"x"*13,65536), (b"\x03x",65536),
                                              (hexbytes("F202"),131072), (hexbytes("A2"),65536)])
        self.assertEqual(self.link.number, 1)

    def test_reject_bad_blocks(self):
        for bad in ("03abcd", "f200", "f23c", "029000ff", "a2", "02"):
            self.assertEqual(self.activate(), 5)
            self.replies = [hexbytes(bad)]
            self.assertEqual(self.exchange(b"x", 2), b"")
            self.assertFalse(self.link.ready)


class Reading(unittest.TestCase):
    def test_fields(self):
        for v, digit in [(b"L898902C<", b"3"), (b"690806", b"1"), (b"940623", b"6")]:
            self.assertEqual(lib.check_digit(v, len(v)), digit)
        for date in (b"000229", b"241231", b"280229"):
            self.assertTrue(lib.valid_date(date))
        for date in (b"000000", b"230229", b"251332", b"260431", b"YYMMDD"):
            self.assertFalse(lib.valid_date(date))

    def read(self, pairs):
        sent, progress, errors = [], [], []

        @Exchange
        def exchange(_, tx, n, rx, cap):
            i = len(sent)
            sent.append(c.string_at(tx, n))
            if i >= len(pairs) or sent[-1] != pairs[i][0] or len(pairs[i][1]) > cap:
                errors.append(i)
                return 0
            value = pairs[i][1]
            c.memmove(rx, value, len(value))
            return len(value)

        buf = c.create_string_buffer(b"x"*8192, 8192)
        length = c.c_size_t()
        self.info = ReadInfo()
        status = lib.read_sod(b"L898902C<690806940623", ENTROPY, exchange,
                              Progress(lambda _, x: progress.append(x)), None, buf, c.byref(length),
                              c.byref(self.info))
        self.assertFalse(errors, f"Unexpected APDU at {errors}")
        if not status:
            self.assertEqual(len(pairs), len(sent))
            self.assertEqual(progress[-1], 100)
        else:
            self.assertEqual(length.value, 0)
            self.assertEqual(buf.raw, bytes(8192))
        return status, buf.raw[:length.value]

    def test_auth_and_protected_read(self):
        data = envelope()
        pairs = transcript(data)
        self.assertEqual(pairs[3][1].hex(), "990290008e08fa855a5d4c50a8ed9000")
        status, value = self.read(pairs)
        self.assertEqual(status, 0)
        self.assertEqual(data, value)
        self.assertEqual(check(value, False).status, INCIDENT)

    def test_failure_details(self):
        for i, reply, step, sw, length in [
            (1, b"", b"Challenge", 0, 0),
            (1, bytes(4) + OK, b"Challenge", 0x9000, 4),
            (2, b"\x63\x00", b"BAC auth", 0x6300, 0),
            (3, b"\x6A\x82", b"SOD select", 0x6a82, 0),
            (4, OK, b"SOD header", 0x9000, 0),
        ]:
            pairs = transcript(envelope())[:i+1]
            pairs[i] = pairs[i][0], reply
            self.assertNotEqual(self.read(pairs)[0], 0)
            self.assertEqual((self.info.stage, self.info.sw, self.info.length, self.info.received),
                             (step, sw, length, bool(reply)))

    def test_fail_closed(self):
        for index in (2, 3, 4, 8):
            pairs = transcript(envelope())
            tx, rx = pairs[index]
            pairs[index] = tx, bytes([rx[0]^1]) + rx[1:]
            self.assertEqual(self.read(pairs)[0], 4)
        for index, response, code in [(2, b"\x63\x00", 3), (1, b"", 1), (5, b"\x90\x00", 4)]:
            pairs = transcript(envelope())
            pairs[index] = pairs[index][0], response
            self.assertEqual(self.read(pairs)[0], code)
        self.assertEqual(self.read(transcript(hexbytes("77822000")))[0], 6)


if __name__ == "__main__":
    unittest.main(verbosity=2)
