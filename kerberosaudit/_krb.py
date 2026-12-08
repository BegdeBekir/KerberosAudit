"""Minimal Kerberos AS-REQ client (RFC 4120) for read-only KDC probes.

Builds an AS-REQ without pre-authentication and classifies the KDC's answer: the account does not exist, needs
pre-authentication (with the encryption types it has keys for, from PA-ETYPE-INFO2), is disabled, or answered
with an AS-REP (pre-authentication not required). Only metadata is returned; the encrypted part of an AS-REP is
never kept or printed."""
from __future__ import annotations

import os
import socket
import struct
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

ETYPES = {1: "des-cbc-crc", 3: "des-cbc-md5", 17: "aes128-cts-hmac-sha1-96", 18: "aes256-cts-hmac-sha1-96",
          23: "rc4-hmac", 24: "rc4-hmac-exp"}
ERRORS = {6: "KDC_ERR_C_PRINCIPAL_UNKNOWN", 7: "KDC_ERR_S_PRINCIPAL_UNKNOWN", 12: "KDC_ERR_POLICY", 14: "KDC_ERR_ETYPE_NOSUPP",
          18: "KDC_ERR_CLIENT_REVOKED", 23: "KDC_ERR_KEY_EXPIRED", 24: "KDC_ERR_PREAUTH_FAILED", 25: "KDC_ERR_PREAUTH_REQUIRED",
          37: "KRB_AP_ERR_SKEW", 68: "KDC_ERR_WRONG_REALM", 60: "KRB_ERR_GENERIC"}
PA_ETYPE_INFO2 = 19
PA_PAC_REQUEST = 128


# --- DER -----------------------------------------------------------------------------------------------------------

def _len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _len(len(value)) + value


def ctx(n: int, value: bytes) -> bytes:
    return tlv(0xA0 + n, value)


def seq(*items: bytes) -> bytes:
    return tlv(0x30, b"".join(items))


def der_int(n: int) -> bytes:
    return tlv(0x02, n.to_bytes(max(1, (n.bit_length() + 8) // 8), "big", signed=True))


def gstr(s: str) -> bytes:
    return tlv(0x1B, s.encode("utf-8"))


def gtime(t: datetime) -> bytes:
    return tlv(0x18, t.strftime("%Y%m%d%H%M%SZ").encode())


def read_tlv(data: bytes, pos: int = 0) -> tuple[int, bytes, int]:
    tag = data[pos]
    ln = data[pos + 1]
    p = pos + 2
    if ln & 0x80:
        nb = ln & 0x7F
        ln = int.from_bytes(data[p:p + nb], "big")
        p += nb
    if p + ln > len(data):
        raise ValueError("truncated DER")
    return tag, data[p:p + ln], p + ln


def fields(value: bytes) -> dict:
    """Context-tagged fields of a SEQUENCE body: {n: inner value bytes (TLV)}."""
    out, p = {}, 0
    while p < len(value):
        t, v, p = read_tlv(value, p)
        if t & 0xE0 == 0xA0:
            out[t & 0x1F] = v
    return out


def items(value: bytes) -> list[bytes]:
    out, p = [], 0
    while p < len(value):
        t, v, p = read_tlv(value, p)
        out.append(v)
    return out


def as_int(v: bytes) -> int:
    _, b, _ = read_tlv(v)
    return int.from_bytes(b, "big", signed=True)


def as_str(v: bytes) -> str:
    _, b, _ = read_tlv(v)
    return b.decode("utf-8", "replace")


def principal(name_type: int, *names: str) -> bytes:
    return seq(ctx(0, der_int(name_type)), ctx(1, seq(*(gstr(n) for n in names))))


# --- messages ------------------------------------------------------------------------------------------------------

def as_req(user: str, realm: str, etypes=(18, 17, 23), nonce: int | None = None, pac: bool = True) -> bytes:
    realm = realm.upper()
    till = datetime.now(timezone.utc) + timedelta(days=1)
    padata = []
    if pac:
        padata.append(seq(ctx(1, der_int(PA_PAC_REQUEST)), ctx(2, tlv(0x04, seq(ctx(0, tlv(0x01, b"\xff")))))))
    body = seq(ctx(0, tlv(0x03, b"\x00\x50\x80\x00\x10")),  # forwardable, renewable, canonicalize, renewable-ok
               ctx(1, principal(1, user)),
               ctx(2, gstr(realm)),
               ctx(3, principal(2, "krbtgt", realm)),
               ctx(5, gtime(till)),
               ctx(7, der_int(nonce if nonce is not None else struct.unpack(">I", os.urandom(4))[0] & 0x7FFFFFFF)),
               ctx(8, seq(*(der_int(e) for e in etypes))))
    parts = [ctx(1, der_int(5)), ctx(2, der_int(10))]
    if padata:
        parts.append(ctx(3, seq(*padata)))
    parts.append(ctx(4, body))
    return tlv(0x6A, seq(*parts))


@dataclass
class Reply:
    kind: str                      # "as-rep" | "error"
    code: int = 0
    name: str = ""
    etypes: list = field(default_factory=list)   # PA-ETYPE-INFO2 etypes (preauth required) or [enc-part etype] for AS-REP
    salts: list = field(default_factory=list)
    realm: str = ""
    text: str = ""

    @property
    def exists(self) -> bool | None:
        if self.kind == "as-rep":
            return True
        if self.code in (25, 24, 18, 23, 14, 12):
            return True
        if self.code == 6:
            return False
        return None

    @property
    def roastable(self) -> bool:
        return self.kind == "as-rep"


def parse(data: bytes) -> Reply:
    tag, body, _ = read_tlv(data)
    if tag == 0x6B:  # AS-REP
        _, s, _ = read_tlv(body)
        f = fields(s)
        enc = fields(read_tlv(f[6])[1]) if 6 in f else {}
        return Reply("as-rep", etypes=[as_int(enc[0])] if 0 in enc else [], realm=as_str(f[3]) if 3 in f else "")
    if tag != 0x7E:
        raise ValueError("not a Kerberos reply (tag 0x%02x)" % tag)
    _, s, _ = read_tlv(body)
    f = fields(s)
    code = as_int(f[6])
    r = Reply("error", code, ERRORS.get(code, "KDC_ERR_%d" % code), realm=as_str(f[9]) if 9 in f else "",
              text=as_str(f[11]) if 11 in f else "")
    if 12 in f:
        try:
            edata = read_tlv(f[12])[1]
            for pa in items(read_tlv(edata)[1]):
                pf = fields(pa)
                if as_int(pf[1]) != PA_ETYPE_INFO2:
                    continue
                for entry in items(read_tlv(read_tlv(pf[2])[1])[1]):
                    ef = fields(entry)
                    r.etypes.append(as_int(ef[0]))
                    r.salts.append(as_str(ef[1]) if 1 in ef else "")
        except (ValueError, KeyError, IndexError):
            pass
    return r


def exchange(host: str, msg: bytes, timeout: float = 5.0, port: int = 88) -> bytes:
    with socket.create_connection((host, port), timeout=timeout) as s:
        s.settimeout(timeout)
        s.sendall(struct.pack(">I", len(msg)) + msg)
        hdr = _recv(s, 4)
        n = struct.unpack(">I", hdr)[0]
        if n > 1 << 20:
            raise ValueError("oversized Kerberos reply")
        return _recv(s, n)


def _recv(s, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("KDC closed the connection")
        buf += chunk
    return buf


def probe(host: str, user: str, realm: str, etypes=(18, 17, 23), timeout: float = 5.0, port: int = 88) -> Reply:
    """One AS-REQ without pre-authentication. Never counts as a failed logon (no password is sent)."""
    return parse(exchange(host, as_req(user, realm, etypes), timeout, port))


def etype_names(ids) -> list[str]:
    return [ETYPES.get(e, str(e)) for e in ids]


# msDS-SupportedEncryptionTypes bits
SET_DES_CRC, SET_DES_MD5, SET_RC4, SET_AES128, SET_AES256 = 1, 2, 4, 8, 16


def supported_names(v: int) -> list[str]:
    names = [(SET_DES_CRC, "DES-CBC-CRC"), (SET_DES_MD5, "DES-CBC-MD5"), (SET_RC4, "RC4"), (SET_AES128, "AES128"), (SET_AES256, "AES256")]
    return [n for b, n in names if v & b]
