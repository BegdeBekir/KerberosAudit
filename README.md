# KerberosAudit

[![CI](https://github.com/BegdeBekir/KerberosAudit/actions/workflows/ci.yml/badge.svg)](https://github.com/BegdeBekir/KerberosAudit/actions/workflows/ci.yml) ![Python](https://img.shields.io/badge/python-3.10%2B-blue) ![License](https://img.shields.io/badge/license-MIT-green) ![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)

**Find AS-REP roastable and Kerberoastable accounts, DES / RC4 still issued by the KDC, accounts without AES keys and admins outside Protected Users — without requesting a single ticket hash.**

Kerberoasting and AS-REP roasting are on almost every internal pentest report, and the evidence that matters to
the client is *which* accounts, *how weak* their tickets are and *whether any of them is an admin* — not a file of
hashes. KerberosAudit answers exactly that and stays read-only: it never requests a service ticket and never keeps
AS-REP ciphertext, so its output contains nothing crackable.

With any domain account it reads from LDAP the accounts without pre-authentication (and confirms each one with a
single AS-REQ), the user accounts with SPNs together with their encryption types, password age and admin
membership, DES-enabled accounts, accounts whose password predates AES in the domain, and tier-0 admins outside
Protected Users. With or without an account it asks the KDC whether it still hands out DES and RC4 keys. Without an
account, `--users` checks a username list for AS-REP roasting.

Its Kerberos and LDAP clients are built in (NTLM with sealing, pass-the-hash, LDAPS); no third-party package.

Step **11** of the internal network pentest toolkit — see [the full list](#the-toolkit).

## What it finds

| Check | Severity | What it means |
|---|---|---|
| `krb-asrep-roastable` | critical/high/medium | Enabled accounts with DONT_REQ_PREAUTH (confirmed with an AS-REQ; critical if an admin) |
| `krb-kerberoastable` | critical/high/medium | Enabled user accounts with SPNs (critical if an admin; high if RC4-only or password older than a year) |
| `krb-rc4-enabled` | medium | The KDC issues RC4-HMAC keys (an AS-REQ offering only RC4 is accepted) |
| `krb-des-enabled` | high | The KDC issues DES keys |
| `krb-des-accounts` | medium | Accounts with DES encryption-type bits or USE_DES_KEY_ONLY |
| `krb-no-aes-keys` | low | Password set before the domain supported AES: RC4 key only |
| `krb-admins-not-protected` | low | Tier-0 admins outside Protected Users |

## How it works

* **KDC probes** — AS-REQs without pre-authentication for one existing account (`-u` user, `--probe-user`, or
  Administrator): first offering AES and RC4, then only DES, then only RC4. A `PREAUTH_REQUIRED` answer carrying
  PA-ETYPE-INFO2 for the offered type means the KDC will use it; `ETYPE_NOSUPP` means it will not. No password is
  sent, so these requests are not failed logons and cannot lock an account.
* **LDAP** (with `-u`) — one authenticated session: users with DONT_REQ_PREAUTH, users with servicePrincipalName
  (krbtgt excluded), msDS-SupportedEncryptionTypes, pwdLastSet, recursive tier-0 membership, the creation date of
  the Read-only Domain Controllers group (when AES keys started to exist) and Protected Users membership.
* **Confirmation** — every DONT_REQ_PREAUTH account gets one AS-REQ. If the KDC answers with an AS-REP, only its
  encryption type is recorded; the ciphertext is dropped immediately.

## Install

Python 3.10 or newer.

```bash
pip install git+https://github.com/BegdeBekir/KerberosAudit
```

Or download the wheel from the [latest release](https://github.com/BegdeBekir/KerberosAudit/releases/latest) and `pip install` it. Without installing: `python -m kerberosaudit …` from a checkout.

## Usage

```bash
# with a domain user
kerberosaudit 10.0.0.10 -u alice -p 'Summer2026!' -d CORP

# no account: KDC encryption types and a username list
kerberosaudit 10.0.0.10 -d corp.local --users users.txt

# pass-the-hash, report files
kerberosaudit --from hosts.json -u alice -H 8846f7eaee8fb117ad06bdd830b7586c -d CORP -o krb.json -o krb.md
```

Example output (from the [test lab](#tested-against)):

```text
DC          ACCOUNT          ISSUE             DETAIL                                     ENCRYPTION                PWD AGE (d)  ADMIN
----------  ---------------  ----------------  -----------------------------------------  ------------------------  -----------  -----
10.77.0.10  asrep_user       AS-REP roastable  flag set, but the KDC still asked for pre…  not set (RC4 by default)  0
10.77.0.10  svc_sql          Kerberoastable    MSSQLSvc/sql01.lab.local:1433              RC4                       0
10.77.0.10  old_admin        Kerberoastable    HTTP/intranet.lab.local                    not set (RC4 by default)  0            yes
10.77.0.10  helpdesk         DES enabled       msDS-SupportedEncryptionTypes / USE_DES_…  DES-CBC-CRC, DES-CBC-MD5  0
10.77.0.10  auditor          KDC DES           refused (KDC_ERR_ETYPE_NOSUPP)
10.77.0.10  auditor          KDC RC4           allowed                                    rc4-hmac

SEVERITY  TARGET          FINDING
--------  --------------  -------------------------------------------------------------------------
CRITICAL  10.77.0.10:389  2 user account(s) with SPNs (Kerberoasting)
MEDIUM    10.77.0.10:88   1 account(s) do not require Kerberos pre-authentication (AS-REP roasting)
MEDIUM    10.77.0.10:88   KDC still issues RC4 (RC4-HMAC) Kerberos tickets
MEDIUM    10.77.0.10:389  1 account(s) allow DES Kerberos encryption
LOW       10.77.0.10:389  2 tier-0 admin(s) are not in Protected Users
```

### Tool options

| Option | Meaning |
|---|---|
| `-u / -p / -d / -H` | domain account (optional): enables the LDAP checks |
| `-d corp.local` | realm when there is no account (otherwise read from the rootDSE) |
| `--users FILE` | usernames to test for AS-REP roasting (no account needed) |
| `--probe-user NAME` | existing account for the KDC encryption-type probes |
| `--no-kdc / --no-verify` | skip the KDC probes / the AS-REQ confirmation of DONT_REQ_PREAUTH accounts |
| `--all-dcs` | query every given DC instead of the first that answers |

### Common options

Every tool in the toolkit shares these.

| Option | Meaning |
|---|---|
| `TARGET …` | IPs, hostnames, CIDR (`10.0.0.0/24`), ranges (`10.0.0.1-50`) or `host:port` |
| `-iL FILE` | read targets from a file, one per line (`-` = stdin) |
| `--from JSON` | take targets from another tool's `-o results.json` (HostSweep, PortProbe, …) |
| `--exclude LIST` | IPs / networks / names never to touch |
| `--max-hosts N` | refuse to run on more hosts than this (default 65536) |
| `-c N` / `--rate N` / `-t SEC` | parallelism, new connections per second, network timeout |
| `-o FILE` | write `.json`, `.jsonl`, `.csv` or `.md` (repeatable) |
| `--format json\|jsonl\|csv` | machine output on stdout instead of the table |
| `--min-severity LEVEL` / `--findings-only` | filter what is shown |
| `-q` / `--debug` / `--no-color` | quiet, per-host errors, plain output |

## Output

The table goes to stdout and progress to stderr, so `> file` keeps only results. With `-o` you get:

- **`.json`** — everything: results, findings (check id, severity, evidence, remediation) and a severity summary. Other tools read it with `--from`.
- **`.csv`** — the results table, safe to open in Excel (cells starting with `= + - @` are escaped).
- **`.md`** — findings and results as Markdown tables, ready to paste into a report.
- **`.jsonl`** — one result per line, for `jq` and log pipelines.

## Chaining

```bash
hostsweep 10.0.0.0/24 -o hosts.json
kerberosaudit --from hosts.json -u alice -p 'Summer2026!' -d CORP -o krb.json
adposture --from hosts.json -u alice -p 'Summer2026!' -d CORP -o ad.json
```

## Safety

Read-only. No TGS requests and no AS-REP ciphertext is kept or printed, so the output never contains a crackable hash. AS-REQs without pre-authentication send no password and do not count towards lockout.

- Scope is explicit: nothing is scanned that is not on the command line, in `-iL` or in `--from`, and `--exclude` always wins.
- `--rate`, `-c` and `-t` keep the load predictable on fragile networks.
- Use it only on networks you are authorised to test.

## Tested against

A Docker lab (`10.77.0.0/24`) with a Samba AD domain controller, Samba file servers (SMB1 with signing off, and SMB3 with signing required), Redis, MongoDB, PostgreSQL, MySQL, Memcached, Apache 2.4.49, nginx 1.18 with TLS 1.0, Tomcat 8.5, a legacy host with vsftpd, telnet, SNMP and weak SSH, and xrdp — plus a real Windows 11 24H2 host. Tested against the lab Samba AD DC with an RC4-only service account, a Kerberoastable admin, a DES-enabled account and a DONT_REQ_PREAUTH account. Samba's KDC still demands pre-authentication for that account, which the tool reports as unconfirmed (medium).

## The toolkit

One tool per step of an internal network penetration test. Each one does one job, reads the previous one's JSON with `--from`, and writes findings with severity, evidence and remediation.

| # | Tool | Finds |
|---|---|---|
| 1 | [HostSweep](https://github.com/BegdeBekir/HostSweep) | Live hosts, NetBIOS names, domain controllers, MAC vendors |
| 2 | [PortProbe](https://github.com/BegdeBekir/PortProbe) | Open TCP/UDP ports with service, product and version |
| 4 | [LegacyWindows](https://github.com/BegdeBekir/LegacyWindows) | End-of-life Windows (2000 … 2012 R2, old 10/11), SMBv1, MS17-010 |
| 5 | [VersionHunter](https://github.com/BegdeBekir/VersionHunter) | End-of-life software and versions with known critical CVEs |
| 6 | [SMBAudit](https://github.com/BegdeBekir/SMBAudit) | SMB signing, SMB1, null sessions, guest access, readable / writable shares |
| 7 | [ShareSecrets](https://github.com/BegdeBekir/ShareSecrets) | Passwords, keys, vaults, unattend files and backups inside readable shares |
| 8 | [GPPHunter](https://github.com/BegdeBekir/GPPHunter) | GPP cpassword (MS14-025) and passwords in logon scripts on SYSVOL / NETLOGON |
| 9 | [LDAPAudit](https://github.com/BegdeBekir/LDAPAudit) | LDAP signing, LDAPS channel binding, anonymous search, cleartext binds |
| 10 | [ADPosture](https://github.com/BegdeBekir/ADPosture) | AD password policy, krbtgt age, privileged groups, risky account flags, stale and EOL objects |
| 11 | **KerberosAudit** | AS-REP roastable and Kerberoastable accounts, DES / RC4 on the KDC, accounts without AES keys |
| 12 | [DelegationAudit](https://github.com/BegdeBekir/DelegationAudit) | Unconstrained, constrained (protocol transition) and resource-based delegation paths |
| 13 | [ADCSAudit](https://github.com/BegdeBekir/ADCSAudit) | AD CS: ESC1, ESC2, ESC3, ESC4, ESC5, ESC8, ESC9, ESC13, ESC15 |
| 14 | [LAPSAudit](https://github.com/BegdeBekir/LAPSAudit) | LAPS coverage, stopped rotation, who can read local admin passwords |
| 15 | [MAQCheck](https://github.com/BegdeBekir/MAQCheck) | MachineAccountQuota, SeMachineAccountPrivilege, CreateChild ACEs, user-created computers |
| 16 | [CoercionSurface](https://github.com/BegdeBekir/CoercionSurface) | PrinterBug, PetitPotam, DFSCoerce, ShadowCoerce, MS-EVEN, WebClient — detected, never triggered |
| 17 | [ZeroLogonCheck](https://github.com/BegdeBekir/ZeroLogonCheck) | Non-destructive CVE-2020-1472 (ZeroLogon) test |
| 18 | [RPCMap](https://github.com/BegdeBekir/RPCMap) | Anonymous RPC endpoint-mapper inventory with interface names, roles and attack surface |
| 19 | [RelaySurface](https://github.com/BegdeBekir/RelaySurface) | NTLM relay targets: SMB signing, DC LDAP signing / LDAPS channel binding, HTTP(S) NTLM endpoints |
| 20 | [RDPAudit](https://github.com/BegdeBekir/RDPAudit) | NLA, Standard RDP Security, TLS and certificate, OS build, BlueKeep-era hosts |
| 21 | [WinRMAudit](https://github.com/BegdeBekir/WinRMAudit) | WinRM / OMI listeners: Basic and CredSSP auth, unauthenticated Identify, OMIGOD, OS build, certificate |
| 22 | [WSUSAudit](https://github.com/BegdeBekir/WSUSAudit) | WSUS over HTTP, client update policy in Group Policy, user-proxy detection, CVE-2025-59287 surface |
| 23 | [NameResAudit](https://github.com/BegdeBekir/NameResAudit) | LLMNR / NBT-NS / mDNS: passive capture of poisonable queries, responders per host, GPO check |
| 24 | [WPADCheck](https://github.com/BegdeBekir/WPADCheck) | WPAD: wpad.<domain> in DNS and what it serves, PAC servers, LLMNR fall-through, DisableWpad policy |
| 25 | [IPv6Audit](https://github.com/BegdeBekir/IPv6Audit) | Unmanaged IPv6: DHCPv6 clients with no DHCPv6 server (mitm6), router advertisements, DHCPv6 servers, IPv6 GPO |
| 26 | [DNSAudit](https://github.com/BegdeBekir/DNSAudit) | DNS servers: zone transfer (AXFR), unsigned dynamic updates, open recursion, version / end-of-life BIND |
| 27 | [DHCPAudit](https://github.com/BegdeBekir/DHCPAudit) | DHCP servers on the segment (rogue / multiple) and what they hand out: WPAD, DNS, WINS / node type, PXE |
| 28 | [SNMPAudit](https://github.com/BegdeBekir/SNMPAudit) | Vendor-default SNMP communities, what they expose (Windows users, process command lines), writable communities, SNMPv3 engine |
| 29 | [InfraAudit](https://github.com/BegdeBekir/InfraAudit) | Cisco Smart Install, device configs on TFTP, HSRP / VRRP without real authentication |
| 30 | [IPMIAudit](https://github.com/BegdeBekir/IPMIAudit) | BMC / IPMI on UDP 623: cipher suite 0, IPMI 2.0 RAKP hash exposure, anonymous login, IPMI 1.5 weak auth |

## License

MIT — see [LICENSE](LICENSE).
