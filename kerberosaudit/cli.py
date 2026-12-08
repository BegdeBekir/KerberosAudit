"""KerberosAudit — AS-REP roastable and Kerberoastable accounts, weak Kerberos encryption, read-only.

With a domain account it reads the accounts that matter for Kerberos attacks from LDAP: no pre-authentication
(AS-REP roasting), user accounts with SPNs (Kerberoasting) and how strong their tickets would be, DES-enabled
accounts, accounts that have no AES keys, and admins outside Protected Users. Without an account it asks the KDC
directly which encryption types it still issues (DES, RC4) and, with --users, which of the given accounts answer
without pre-authentication. It never requests service tickets and never prints AS-REP ciphertext: nothing here
produces a crackable hash."""
from __future__ import annotations

import functools
from datetime import datetime, timezone

from . import __version__
from . import _ad as ad
from . import _core as core
from . import _krb as K
from . import _ldap as L

UAC_DISABLED, UAC_DONT_REQ_PREAUTH, UAC_DES_ONLY, UAC_NOT_DELEGATED = 0x2, 0x400000, 0x200000, 0x100000
PROTECTED_USERS = "-525"
RODC_GROUP = "-521"


class Ctx:
    def __init__(self, host: str, realm: str, args) -> None:
        self.host, self.realm, self.args = host, realm, args
        self.rows: list[dict] = []
        self.findings: list[core.Finding] = []
        self.now = datetime.now(timezone.utc)

    def row(self, account: str, issue: str, detail: str = "", enctypes: str = "", pwd_age="", admin: bool = False) -> None:
        self.rows.append({"host": self.host, "realm": self.realm, "account": account, "issue": issue, "detail": detail,
                          "enctypes": enctypes, "pwd_age_days": pwd_age, "admin": "yes" if admin else ""})

    def find(self, check, title, sev, detail, remediation, evidence=None, port=88) -> None:
        self.findings.append(core.Finding(self.host, port, check, title, sev, detail, evidence or {}, remediation))


# --- KDC probes (no account needed) --------------------------------------------------------------------------------

def kdc_probes(x: Ctx, probe_user: str) -> None:
    """Which encryption types will the KDC still use? Offer only DES, then only RC4, for an existing account."""
    t = x.args.timeout
    try:
        base = K.probe(x.host, probe_user, x.realm, (18, 17, 23), t)
    except (OSError, ValueError) as e:
        core.debug("%s: KDC probe failed: %s" % (x.host, e))
        return
    if base.code == 68:
        x.row(probe_user, "KDC", "wrong realm %s (KDC says %s): use -d" % (x.realm, base.realm))
        return
    if not base.exists:
        x.row(probe_user, "KDC", "probe account %s not found (%s): use --probe-user" % (probe_user, base.name))
        return
    if base.roastable:
        _asrep_finding(x, [probe_user], verified=True)
    x.row(probe_user, "KDC", "keys for this account", ", ".join(K.etype_names(base.etypes)))
    for label, ets, check in (("DES", (3, 1), "krb-des-enabled"), ("RC4", (23,), "krb-rc4-enabled")):
        try:
            r = K.probe(x.host, probe_user, x.realm, ets, t)
        except (OSError, ValueError) as e:
            core.debug("%s: %s probe failed: %s" % (x.host, label, e))
            continue
        allowed = r.code in (25, 24) or r.roastable
        x.row(probe_user, "KDC %s" % label, "allowed" if allowed else "refused (%s)" % r.name, ", ".join(K.etype_names(r.etypes)))
        if not allowed:
            continue
        if label == "DES":
            x.find(check, "KDC still issues DES Kerberos keys", "high",
                   "An AS-REQ offering only DES for %s was answered with pre-authentication data for DES: the KDC accepts "
                   "56-bit DES, which is cracked in hours." % probe_user,
                   "Remove DES from 'Network security: Configure encryption types allowed for Kerberos' on DCs and clear "
                   "USE_DES_KEY_ONLY / DES bits in msDS-SupportedEncryptionTypes.", {"probe_user": probe_user, "etypes": r.etypes})
        else:
            x.find(check, "KDC still issues RC4 (RC4-HMAC) Kerberos tickets", "medium",
                   "An AS-REQ offering only RC4-HMAC for %s was accepted. RC4 keys are the unsalted NT hash: a Kerberoasted or "
                   "AS-REP-roasted RC4 ticket cracks far faster than AES, and the NT hash itself works as an RC4 key "
                   "(overpass-the-hash)." % probe_user,
                   "Move to AES-only: set msDS-SupportedEncryptionTypes to AES on accounts and DCs, then disable RC4 on the DCs "
                   "(Microsoft's RC4 removal guidance, 2026). Audit event 4769 ticket encryption types first.",
                   {"probe_user": probe_user})


def user_probes(x: Ctx, users: list[str]) -> None:
    roastable = []
    for u in users:
        try:
            r = K.probe(x.host, u, x.realm, (18, 17, 23), x.args.timeout)
        except (OSError, ValueError) as e:
            core.debug("%s: %s: %s" % (x.host, u, e))
            continue
        if r.roastable:
            roastable.append(u)
            x.row(u, "AS-REP roastable", "KDC answered without pre-authentication (AS-REP etype %s)" % ", ".join(K.etype_names(r.etypes)))
    if roastable:
        _asrep_finding(x, roastable, verified=True)


def _asrep_finding(x: Ctx, users: list[str], verified: bool, admins=(), refused: bool = False) -> None:
    if any(f.check == "krb-asrep-roastable" for f in x.findings):
        return
    sev = "medium" if refused else ("critical" if admins else "high")
    x.find("krb-asrep-roastable", "%d account(s) do not require Kerberos pre-authentication (AS-REP roasting)" % len(users), sev,
           "Anyone on the network can request an AS-REP for %s without a password and crack it offline%s.%s" % (
               ", ".join(users[:20]) + (" …" if len(users) > 20 else ""),
               " (confirmed: the KDC answered without pre-authentication)" if verified else
               " (flag set in AD; this KDC still demanded pre-authentication, but any DC that honours the flag will answer)"
               if refused else " (flag set in AD)",
               " Privileged: %s." % ", ".join(admins) if admins else ""),
           "Clear 'Do not require Kerberos preauthentication' (DONT_REQ_PREAUTH) on every account, and give any account "
           "that truly needs it a 25+ character password.", {"accounts": users, "verified": verified})


# --- LDAP (with an account) ----------------------------------------------------------------------------------------

def ldap_checks(c, d: ad.Domain, x: Ctx) -> list[str]:
    priv = ad.privileged_members(c, d, list(ad.TIER0))
    admins = {e.get("sAMAccountName").lower() for g in priv.values() for e in g}
    users = c.search(d.base, "(&(objectCategory=person)(objectClass=user))", ad.USER_ATTRS)
    en = [u for u in users if ad.enabled(u)]

    def age(u):
        return ad.age_days(u.get("pwdLastSet"), x.now)

    def enc(u):
        v = u.int("msDS-SupportedEncryptionTypes")
        return v, "not set (RC4 by default)" if not v else ", ".join(K.supported_names(v))

    # AS-REP roastable
    asrep = [u for u in en if u.int("userAccountControl") & UAC_DONT_REQ_PREAUTH]
    verified_names, unconfirmed = [], []
    for u in asrep:
        n = u.get("sAMAccountName")
        status = "flag set"
        if not x.args.no_verify:
            try:
                r = K.probe(x.host, n, x.realm, (18, 17, 23), x.args.timeout)
                status = ("confirmed: AS-REP without pre-auth (%s)" % ", ".join(K.etype_names(r.etypes))) if r.roastable else \
                    "flag set, but the KDC still asked for pre-auth (%s)" % r.name
                (verified_names if r.roastable else unconfirmed).append(n)
            except (OSError, ValueError) as e:
                status = "flag set (KDC probe failed: %s)" % e
        x.row(n, "AS-REP roastable", status, enc(u)[1], age(u), n.lower() in admins)
    if asrep:
        names = [u.get("sAMAccountName") for u in asrep]
        _asrep_finding(x, names, verified=bool(verified_names), admins=[n for n in names if n.lower() in admins],
                       refused=bool(unconfirmed) and not verified_names and len(unconfirmed) == len(asrep))

    # Kerberoastable
    roast = [u for u in en if u.raw("servicePrincipalName") and u.get("sAMAccountName").lower() != "krbtgt"]
    weak_enc, old_pw, adm = [], [], []
    for u in roast:
        n = u.get("sAMAccountName")
        v, label = enc(u)
        rc4 = not v or (v & K.SET_RC4 and not v & (K.SET_AES128 | K.SET_AES256))
        a = age(u)
        if rc4:
            weak_enc.append(n)
        if a is not None and a > 365:
            old_pw.append(n)
        if n.lower() in admins:
            adm.append(n)
        x.row(n, "Kerberoastable", "; ".join(u.all("servicePrincipalName")[:3]) + (" …" if len(u.raw("servicePrincipalName")) > 3 else ""),
              label, a if a is not None else "", n.lower() in admins)
    if roast:
        names = [u.get("sAMAccountName") for u in roast]
        sev = "critical" if adm else ("high" if weak_enc or old_pw else "medium")
        x.find("krb-kerberoastable", "%d user account(s) with SPNs (Kerberoasting)" % len(names), sev,
               "Any domain user can request a service ticket for %s and crack the account password offline.%s%s%s" % (
                   ", ".join(names[:20]) + (" …" if len(names) > 20 else ""),
                   " Privileged: %s." % ", ".join(adm) if adm else "",
                   " Tickets would be RC4 (no AES in msDS-SupportedEncryptionTypes): %s." % ", ".join(weak_enc) if weak_enc else "",
                   " Password older than a year: %s." % ", ".join(old_pw) if old_pw else ""),
               "Use gMSAs for services; otherwise 25+ character random passwords, AES-only (msDS-SupportedEncryptionTypes = 24), "
               "no admin rights on service accounts, and remove SPNs that are not needed.",
               {"accounts": names, "privileged": adm, "rc4": weak_enc, "old_password": old_pw}, port=389)

    # DES-enabled accounts (encryption-type bits; USE_DES_KEY_ONLY is reported by ADPosture too)
    des = [u for u in en if u.int("msDS-SupportedEncryptionTypes") & (K.SET_DES_CRC | K.SET_DES_MD5)
           or u.int("userAccountControl") & UAC_DES_ONLY]
    for u in des:
        x.row(u.get("sAMAccountName"), "DES enabled", "msDS-SupportedEncryptionTypes / USE_DES_KEY_ONLY", enc(u)[1], age(u))
    if des:
        n = [u.get("sAMAccountName") for u in des]
        x.find("krb-des-accounts", "%d account(s) allow DES Kerberos encryption" % len(n), "medium",
               "DES bits are set on %s: if the KDC still allows DES, their tickets can be cracked regardless of password strength." % ", ".join(n),
               "Clear the DES bits and USE_DES_KEY_ONLY; reset the passwords so AES keys exist.", {"accounts": n}, port=389)

    # No AES keys: password last set before the domain gained AES (creation of the Read-only Domain Controllers group)
    cutoff = None
    try:
        r = c.search(d.base, "(objectSid=%s)" % d.sid_of(RODC_GROUP), ["whenCreated"], page_size=0)
        cutoff = L.generalized_time(r[0].get("whenCreated")) if r else None
    except L.LDAPError:
        pass
    if cutoff:
        noaes = [u for u in en if (L.filetime(u.get("pwdLastSet")) or cutoff) < cutoff]
        for u in noaes:
            x.row(u.get("sAMAccountName"), "no AES keys", "password set before the domain supported AES (%s)" % cutoff.date(), "RC4 only", age(u))
        if noaes:
            n = [u.get("sAMAccountName") for u in noaes]
            x.find("krb-no-aes-keys", "%d account(s) have no AES Kerberos keys" % len(n), "low",
                   "Their password predates AES support in the domain, so only the RC4 key exists: %s. They will break when RC4 "
                   "is disabled and their tickets are always RC4." % ", ".join(n[:30]),
                   "Reset these passwords (twice for service accounts with cached keys).", {"accounts": n}, port=389)

    # Admins outside Protected Users
    pu = ad.group_dn(c, d, "Protected Users") if "Protected Users" in ad.PRIVILEGED else ""
    if not pu:
        try:
            r = c.search(d.base, "(objectSid=%s)" % d.sid_of(PROTECTED_USERS), ["distinguishedName"], page_size=0)
            pu = r[0].dn if r else ""
        except L.LDAPError:
            pu = ""
    if pu and admins:
        members = {e.get("sAMAccountName").lower() for e in ad.members(c, d, pu)}
        outside = sorted({e.get("sAMAccountName") for g in priv.values() for e in g if ad.enabled(e)
                          and e.get("sAMAccountName").lower() not in members and e.get("sAMAccountName").lower() != "krbtgt"})
        x.row("Protected Users", "membership", "%d member(s); %d enabled tier-0 admin(s) outside" % (len(members), len(outside)))
        if outside:
            x.find("krb-admins-not-protected", "%d tier-0 admin(s) are not in Protected Users" % len(outside), "low",
                   "Protected Users forces AES, blocks delegation and NTLM and shortens TGT lifetime for its members. Outside it: %s."
                   % ", ".join(outside[:30]), "Add admin accounts (not service accounts) to Protected Users after testing.",
                   {"accounts": outside}, port=389)
    return [u.get("sAMAccountName") for u in en]


# --- per DC --------------------------------------------------------------------------------------------------------

def realm_for(host: str, args) -> str:
    if args.domain and "." in args.domain:
        return args.domain.upper()
    if args.user and "@" in args.user:
        return args.user.split("@", 1)[1].upper()
    try:
        c = L.LDAP(host, 389, False, args.timeout)
        try:
            base = c.rootdse(["defaultNamingContext"]).get("defaultNamingContext")
        finally:
            c.close()
        return L.dn_to_domain(base).upper()
    except (OSError, L.LDAPError, ValueError, IndexError, ConnectionError) as e:
        core.debug("%s: rootDSE: %s" % (host, e))
    return (args.domain or "").upper()


def audit(host: str, args, users: list[str]):
    x = Ctx(host, "", args)
    if args.user:
        try:
            c, d = ad.open_domain(host, args)
        except (OSError, L.LDAPError, ValueError, IndexError, ConnectionError) as e:
            core.debug("%s: LDAP: %s" % (host, e))
            return None
        x.realm = d.dns.upper()
        try:
            ldap_checks(c, d, x)
        except L.LDAPError as e:
            x.row("-", "error", "LDAP: %s" % str(e)[:100])
        finally:
            c.close()
    else:
        x.realm = realm_for(host, args)
        if not x.realm:
            core.debug("%s: realm unknown: use -d corp.local" % host)
            return None
    if not args.no_kdc:
        probe_user = args.probe_user or (L.creds_from_args(args).user if args.user else "") or "Administrator"
        kdc_probes(x, probe_user)
    if users:
        user_probes(x, users)
    return x.rows, x.findings


async def run(args) -> int:
    users = []
    for path in args.users or []:
        users += [u.strip() for u in core.read_lines(path) if u.strip() and not u.startswith("#")]
    users = list(dict.fromkeys(users))
    if not args.user and not users and args.no_kdc:
        core.info("kerberosaudit: nothing to do (no account, no --users, --no-kdc)", False)
        return 2
    targets = core.build_targets(args, services=("kerberos", "ldap"), ports=(88, 389))
    hosts = list(dict.fromkeys(t.host for t in targets))
    if not args.all_dcs:
        hosts = hosts[:1]
    report = core.Report("kerberosaudit", __version__, targets=len(hosts))
    res = await core.run_all(hosts, functools.partial(audit, args=args, users=users), 4, args.rate, False, "dcs")
    for r in res:
        if r:
            report.results += r[0]
            report.findings += r[1]
    if not res or not any(res):
        core.info("kerberosaudit: no answer from %s (not a DC, wrong credentials, or unknown realm: use -d corp.local) — use --debug"
                  % ", ".join(hosts), False)
        return 1
    core.write_report(report, args, COLUMNS)
    return 0


COLUMNS = [("host", "DC"), ("account", "ACCOUNT"), ("issue", "ISSUE"), ("detail", "DETAIL"), ("enctypes", "ENCRYPTION"),
           ("pwd_age_days", "PWD AGE (d)"), ("admin", "ADMIN")]


def parser():
    p = core.base_parser("kerberosaudit", "AS-REP roastable and Kerberoastable accounts, DES / RC4 on the KDC, accounts without AES "
                         "keys and admins outside Protected Users. Read-only: no service tickets, no hashes.", __version__,
                         epilog="examples:\n  kerberosaudit 10.0.0.10 -u alice -p 'Summer2026!' -d CORP\n"
                                "  kerberosaudit 10.0.0.10 -d corp.local --users users.txt      # no account\n"
                                "  kerberosaudit --from hosts.json -u alice -H <NT hash> -d CORP -o kerberos.json")
    ad.add_auth_args(p)
    g = p.add_argument_group("options")
    g.add_argument("--users", action="append", metavar="FILE", help="without an account: test these usernames for AS-REP roasting")
    g.add_argument("--probe-user", help="existing account used for the KDC DES / RC4 probes (default: -u user, else Administrator)")
    g.add_argument("--no-kdc", action="store_true", help="skip the KDC encryption-type probes")
    g.add_argument("--no-verify", action="store_true", help="do not confirm DONT_REQ_PREAUTH accounts with an AS-REQ")
    g.add_argument("--all-dcs", action="store_true", help="query every given DC (default: the first that answers)")
    p.set_defaults(timeout=10.0)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
