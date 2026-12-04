"""PKCS#12 (RFC 7292) for the certificate AltStore-family apps sign with:
SideStore and AltStore read `ALTCertificate.p12` from their bundle (with
`ALTCertificateID` in Info.plist naming the certificate) and open it with
the certificate's portal machine identifier as the password; without it they
ask Apple for a new certificate or to revoke one. The key bag uses PBES2
(PBKDF2-HMAC-SHA256, AES-256-CBC), the MAC HMAC-SHA256, as current OpenSSL
and Apple's Security framework write them (LiveContainer's OpenSSL 3 opens
it; the `cryptography` a-Shell ships would write 3DES/RC2, which it does
not). `open_p12` reads such a file back (Options › Apple ID › Certificates ›
Import)."""

import hashlib
import hmac
import os

from .. import crypto, der

ITERATIONS = 2048
DATA = "1.2.840.113549.1.7.1"
ENCRYPTED_DATA = "1.2.840.113549.1.7.6"
KEY_BAG = "1.2.840.113549.1.12.10.1.1"
SHROUDED_KEY_BAG = "1.2.840.113549.1.12.10.1.2"
CERT_BAG = "1.2.840.113549.1.12.10.1.3"
OLD_ENCRYPTION = ("这个 .p12 用的是旧加密，BariStore 打不开。从 BariStore 导出证书（设置 › Apple ID › 证书 › 导出），再导入那个文件。")
NOT_P12 = "不是 BariStore 能读的 .p12 文件"


class P12Error(Exception):
    pass


def _bmp(s):
    return s.encode("utf-16-be")


def pkcs12_kdf(password, salt, id, iterations, n):
    """RFC 7292 appendix B.2 key derivation with SHA-256 (u = 32, v = 64)."""
    v = 64

    def fill(src):
        if not src:
            return b""
        size = v * ((len(src) + v - 1) // v)
        return (src * (size // len(src) + 1))[:size]

    i = bytearray(fill(salt) + fill(_bmp(password) + b"\0\0"))
    out = b""
    while len(out) < n:
        a = hashlib.sha256(bytes((id,)) * v + bytes(i)).digest()
        for _ in range(1, iterations):
            a = hashlib.sha256(a).digest()
        b = int.from_bytes((a * 2)[:v], "big")
        for at in range(0, len(i), v):
            block = (int.from_bytes(i[at:at + v], "big") + b + 1) % (1 << (8 * v))
            i[at:at + v] = block.to_bytes(v, "big")
        out += a[:n - len(out)]
    return out


def _content_info_data(content):
    return der.seq(der.oid(DATA), der.ctx(0, der.octets(content)))


def _attributes(local_key_id, name):
    return der.set_of(der.seq(der.oid("1.2.840.113549.1.9.20"), der.set_of(der.tlv(0x1E, _bmp(name)))),
                      der.seq(der.oid("1.2.840.113549.1.9.21"), der.set_of(der.octets(local_key_id))))


def pkcs12(cert, key, password, name):
    """The certificate (DER) and its key as a .p12 protected by `password`."""
    attrs = _attributes(hashlib.sha1(cert).digest(), name)
    cert_bag = der.seq(der.oid(CERT_BAG),
                       der.ctx(0, der.seq(der.oid("1.2.840.113549.1.9.22.1"), der.ctx(0, der.octets(cert)))), attrs)
    salt, iv = os.urandom(16), os.urandom(16)
    aes_key = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, ITERATIONS, 32)
    sealed = crypto.aes_cbc(aes_key, iv, crypto.pkcs7_pad(crypto.rsa_to_der(key)), True)
    pbes2 = der.seq(der.oid("1.2.840.113549.1.5.13"), der.seq(
        der.seq(der.oid("1.2.840.113549.1.5.12"),
                der.seq(der.octets(salt), der.integer(ITERATIONS), der.seq(der.oid("1.2.840.113549.2.9"), der.null()))),
        der.seq(der.oid("2.16.840.1.101.3.4.1.42"), der.octets(iv))))
    key_bag = der.seq(der.oid(SHROUDED_KEY_BAG), der.ctx(0, der.seq(pbes2, der.octets(sealed))), attrs)
    auth_safe = der.seq(_content_info_data(der.seq(cert_bag)), _content_info_data(der.seq(key_bag)))
    mac_salt = os.urandom(16)
    mac_key = pkcs12_kdf(password, mac_salt, 3, ITERATIONS, 32)
    digest = hmac.new(mac_key, auth_safe, hashlib.sha256).digest()
    mac_data = der.seq(der.seq(der.seq(der.oid("2.16.840.1.101.3.4.2.1"), der.null()), der.octets(digest)),
                       der.octets(mac_salt), der.integer(ITERATIONS))
    return der.seq(der.integer(3), _content_info_data(auth_safe), mac_data)


def _is(t, dotted):
    return t.raw == der.oid(dotted)


def _parts(t):
    """The parts of a SEQUENCE (or of an explicit [n] wrapper)."""
    if t.tag & 0x20 == 0:
        raise P12Error(NOT_P12)
    return der.children(t.content)


def _first(content):
    return der.read(content)[0]


def _decrypt(alg, data, password):
    """PBES2: PBKDF2 (HMAC-SHA1 or -SHA256) and AES-128/192/256-CBC."""
    alg = _parts(alg)
    if len(alg) < 2 or not _is(alg[0], "1.2.840.113549.1.5.13"):
        raise P12Error(OLD_ENCRYPTION)
    scheme = _parts(alg[1])
    if len(scheme) < 2:
        raise P12Error(OLD_ENCRYPTION)
    kdf, enc = _parts(scheme[0]), _parts(scheme[1])
    if len(kdf) < 2 or not _is(kdf[0], "1.2.840.113549.1.5.12") or len(enc) < 2:
        raise P12Error(OLD_ENCRYPTION)
    params = _parts(kdf[1])
    if len(params) < 2 or params[0].tag != 0x04 or params[1].tag != 0x02 or len(params[1].content) > 4:
        raise P12Error(OLD_ENCRYPTION)
    salt, iterations = params[0].content, int.from_bytes(params[1].content, "big")
    if not 0 < iterations <= 1 << 24:
        raise P12Error(OLD_ENCRYPTION)
    prf = next((t for t in params if t.tag == 0x30), None)
    if prf is None:
        hash_name = "sha1"
    else:
        prf = _parts(prf)
        if prf and _is(prf[0], "1.2.840.113549.2.7"):
            hash_name = "sha1"
        elif prf and _is(prf[0], "1.2.840.113549.2.9"):
            hash_name = "sha256"
        else:
            raise P12Error(OLD_ENCRYPTION)
    size = next((n for oid, n in (("2.16.840.1.101.3.4.1.2", 16), ("2.16.840.1.101.3.4.1.22", 24),
                                  ("2.16.840.1.101.3.4.1.42", 32)) if _is(enc[0], oid)), None)
    if size is None or len(enc[1].content) != 16 or len(data) % 16:
        raise P12Error(OLD_ENCRYPTION)
    key = hashlib.pbkdf2_hmac(hash_name, password.encode(), salt, iterations, size)
    try:
        return crypto.pkcs7_unpad(crypto.aes_cbc(key, enc[1].content, data, False))
    except ValueError:
        raise P12Error("密码不对。")


def _data_content(info):
    """The content of a ContentInfo of type data: [0] { OCTET STRING }."""
    if len(info) >= 2 and _is(info[0], DATA) and info[1].tag == 0xA0:
        octets = _first(info[1].content)
        if octets.tag == 0x04:
            return octets.content
    raise P12Error(NOT_P12)


def open_p12(p12, password):
    """(certificate DER, RSA key) a .p12 holds (PBES2 encryption, as
    BariStore, OpenSSL 3 and current Apple tools write it)."""
    try:
        return _open(p12, password)
    except ValueError as e:
        raise P12Error(NOT_P12) from e


def _open(p12, password):
    pfx = _parts(_first(p12))
    if len(pfx) < 2:
        raise P12Error(NOT_P12)
    auth_safe = _data_content(_parts(pfx[1]))
    certs, keys = [], []
    for info in _parts(_first(auth_safe)):
        info = _parts(info)
        if info and _is(info[0], ENCRYPTED_DATA):
            # [0] { EncryptedData { version, { type, algorithm, [0] IMPLICIT content } } }
            if len(info) < 2:
                raise P12Error(OLD_ENCRYPTION)
            encrypted = _parts(_first(info[1].content))
            if len(encrypted) < 2:
                raise P12Error(OLD_ENCRYPTION)
            content = _parts(encrypted[1])
            if len(content) < 3 or content[2].tag != 0x80:
                raise P12Error(OLD_ENCRYPTION)
            bags = _decrypt(content[1], content[2].content, password)
        else:
            bags = _data_content(info)
        for bag in _parts(_first(bags)):
            bag = _parts(bag)
            if len(bag) < 2:
                continue
            kind, value = bag[0], _first(bag[1].content)
            if _is(kind, CERT_BAG):
                cert = _parts(value)
                if len(cert) > 1:
                    certs.append(_first(cert[1].content).content)
            elif _is(kind, KEY_BAG):
                keys.append(value.raw)
            elif _is(kind, SHROUDED_KEY_BAG):
                shrouded = _parts(value)
                if len(shrouded) < 2:
                    raise P12Error(NOT_P12)
                keys.append(_decrypt(shrouded[0], shrouded[1].content, password))
    if not keys:
        raise P12Error("这个 .p12 里没有私钥。")
    try:
        key = crypto.rsa_from_der(keys[0])
        public = crypto.rsa_public_pkcs1(key)
    except Exception:
        raise P12Error("密码不对，或者不是 RSA 密钥。")
    for c in certs:
        try:
            if public in der.cert_info(c).spki:
                return c, key
        except ValueError:
            pass
    raise P12Error("这个 .p12 里没有和它的密钥配套的证书。")
