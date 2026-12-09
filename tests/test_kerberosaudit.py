import argparse
from datetime import datetime, timedelta, timezone

import pytest
from fake_ldap import FakeDirectory, FakeEntry, sid_bytes

from kerberosaudit import _krb as K
from kerberosaudit import cli

BASE = "DC=corp,DC=local"
DOM = "S-1-5-21-1-2-3"
DA = "CN=Domain Admins,CN=Users," + BASE


def ft(days_ago):
    t = datetime.now(timezone.utc) - timedelta(days=days_ago)
    return str(int((t - datetime(1601, 1, 1, tzinfo=timezone.utc)).total_seconds() * 10_000_000))


_rid = iter(range(1100, 9999))


def user(name, uac=0x200, pwd=10, rid=None, **kw):
    return FakeEntry("CN=%s,CN=Users,%s" % (name, BASE), objectClass=["top", "person", "user"], sAMAccountName=name,
                     userAccountControl=uac, pwdLastSet=ft(pwd), objectSid=sid_bytes("%s-%d" % (DOM, rid or next(_rid))), **kw)


def directory():
    return FakeDirectory([
        FakeEntry(BASE, objectClass=["domain"], objectSid=sid_bytes(DOM), minPwdLength=7),
        FakeEntry(DA, objectClass=["top", "group"], sAMAccountName="Domain Admins", objectSid=sid_bytes(DOM + "-512")),
        FakeEntry("CN=Protected Users,CN=Users," + BASE, objectClass=["top", "group"], sAMAccountName="Protected Users",
                  objectSid=sid_bytes(DOM + "-525")),
        FakeEntry("CN=Read-only Domain Controllers,CN=Users," + BASE, objectClass=["top", "group"], objectSid=sid_bytes(DOM + "-521"),
                  whenCreated=(datetime.now(timezone.utc) - timedelta(days=3000)).strftime("%Y%m%d%H%M%S.0Z")),
        user("Administrator", rid=500, memberOf=[DA]),
        user("krbtgt", uac=0x202, rid=502, servicePrincipalName="kadmin/changepw"),
        user("svc_sql", pwd=800, servicePrincipalName=["MSSQLSvc/sql01.corp.local:1433"], **{"msDS-SupportedEncryptionTypes": 4}),
        user("svc_web", servicePrincipalName="HTTP/web.corp.local", **{"msDS-SupportedEncryptionTypes": 24}),
        user("sql_admin", servicePrincipalName="MSSQLSvc/db.corp.local", memberOf=[DA]),
        user("nopreauth", uac=0x400200),
        user("disabled_roast", uac=0x400202),
        user("legacy", pwd=4000),
        user("desuser", **{"msDS-SupportedEncryptionTypes": 3}),
    ])


def reply(kind="error", code=25, etypes=(18,)):
    return K.Reply(kind, code, K.ERRORS.get(code, ""), list(etypes))


def args(**kw):
    a = argparse.Namespace(user="alice", password="x", domain="CORP", hashes=None, ldaps=False, ldap_port=0, timeout=2,
                           no_verify=False, no_kdc=False, probe_user=None)
    a.__dict__.update(kw)
    return a


def run(monkeypatch, probe, **kw):
    d = directory()
    monkeypatch.setattr(cli.L, "connect", lambda *a, **k: d)
    monkeypatch.setattr(cli.K, "probe", probe)
    return cli.audit("10.0.0.10", args(**kw), [])


def test_ldap_findings(monkeypatch):
    def probe(host, user, realm, etypes=(18, 17, 23), timeout=5, port=88):
        assert realm == "CORP.LOCAL"
        if user == "nopreauth":
            return reply("as-rep", 0, (23,))
        if etypes == (3, 1):
            return reply(code=14, etypes=())
        return reply(etypes=etypes[:1])
    rows, findings = run(monkeypatch, probe)
    by = {f.check: f for f in findings}
    assert by["krb-asrep-roastable"].severity == "high" and by["krb-asrep-roastable"].evidence["verified"]
    assert by["krb-asrep-roastable"].evidence["accounts"] == ["nopreauth"]  # disabled account ignored
    k = by["krb-kerberoastable"]
    assert k.severity == "critical" and k.evidence["privileged"] == ["sql_admin"]
    assert sorted(k.evidence["accounts"]) == ["sql_admin", "svc_sql", "svc_web"]  # krbtgt excluded
    assert k.evidence["rc4"] == ["svc_sql", "sql_admin"] or set(k.evidence["rc4"]) == {"svc_sql", "sql_admin"}
    assert k.evidence["old_password"] == ["svc_sql"]
    assert by["krb-des-accounts"].evidence["accounts"] == ["desuser"]
    assert by["krb-no-aes-keys"].evidence["accounts"] == ["legacy"]
    assert set(by["krb-admins-not-protected"].evidence["accounts"]) == {"Administrator", "sql_admin"}
    assert by["krb-rc4-enabled"].severity == "medium"
    assert "krb-des-enabled" not in by
    assert all("cipher" not in str(f.evidence) for f in findings)


def test_flag_set_but_kdc_requires_preauth(monkeypatch):
    rows, findings = run(monkeypatch, lambda *a, **k: reply(), no_kdc=True)
    f = next(f for f in findings if f.check == "krb-asrep-roastable")
    assert f.severity == "medium" and not f.evidence["verified"]


def test_kdc_allows_des(monkeypatch):
    rows, findings = run(monkeypatch, lambda h, u, r, etypes=(), timeout=5, port=88: reply(etypes=etypes[:1]))
    assert next(f for f in findings if f.check == "krb-des-enabled").severity == "high"


def test_user_probes_without_account(monkeypatch):
    monkeypatch.setattr(cli.K, "probe", lambda h, u, r, *a, **k: reply("as-rep", 0, (23,)) if u == "bob" else reply(code=6, etypes=()))
    x = cli.Ctx("10.0.0.10", "CORP.LOCAL", args(user=None))
    cli.user_probes(x, ["alice", "bob", "carol"])
    assert [f.evidence["accounts"] for f in x.findings] == [["bob"]]


def test_realm_from_domain_argument():
    assert cli.realm_for("h", args(user=None, domain="corp.local")) == "CORP.LOCAL"
    assert cli.realm_for("h", args(user="a@corp.local", domain="")) == "CORP.LOCAL"


def test_needs_something(capsys):
    assert cli.main(["10.0.0.10", "--no-kdc"]) == 2


# -- final pass: UDP fallback when 88/tcp does not connect --------------------------
def test_exchange_falls_back_to_udp():
    import socket as _s
    import threading as _t
    from kerberosaudit import _krb
    u = _s.socket(_s.AF_INET, _s.SOCK_DGRAM)
    u.bind(("127.0.0.1", 0))
    port = u.getsockname()[1]                     # nothing listens on this TCP port

    def h():
        d, a = u.recvfrom(4096)
        u.sendto(b"REPLY:" + d[:4], a)
    _t.Thread(target=h, daemon=True).start()
    _krb._UDP_ONLY.discard(("127.0.0.1", port))
    assert _krb.exchange("127.0.0.1", b"\x6a\x81\x00\x00", 2, port) == b"REPLY:\x6a\x81\x00\x00"
    assert ("127.0.0.1", port) in _krb._UDP_ONLY
    u.close()
