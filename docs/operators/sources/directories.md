# Directory sources: LDAP and Active Directory

Two connectors share one implementation. `ldap` reads OpenLDAP, 389 Directory Server and other LDAPv3 directories. `active_directory` reads Active Directory and, as far as the attributes go, Samba AD. They read identities and who belongs to which group. They list no data objects: a directory is where most access paths start, not where the data lives, so discovery, sampling and content reads are not supported. The access read is.

The connector never changes the directory. A session sends a bind, searches, the end of a paged search, an unbind, and the extended operations StartTLS and Who Am I. A source-level test fails the build if the package calls a write method of the LDAP client, and a wire-level test decodes what a real server receives.

## What was verified, and what was not

| Item | State |
|---|---|
| OpenLDAP 2.4.57 (`osixia/openldap:1.5.0`) over LDAPS, StartTLS and clear text | Run against the real server: check, principals, memberships, comparison with the server's own answers, wire audit, failures, the default size limit, a connection cut in the middle, scale. |
| Active Directory, protocol shape | Simulated. An in-process LDAP responder returns AD-shaped entries (binary SID and GUID values built at run time, `member;range=` chunks, `msDS-User-Account-Control-Computed`, tokenGroups, a Deleted Objects container). It proves the connector's reading of AD responses. It does not prove AD behaves that way. |
| Samba AD | Real domain controller, in CI on amd64 (`samba_test.go`, build tag `connectors`): nested membership of 120 accounts equals `tokenGroups`, and that of 120 accounts and 20 groups in a cycle equals the in-chain matching rule (`1.2.840.113556.1.4.1941`); a group that needs range retrieval is read completely; the bind account is found and its administrative rights are reported. |
| 389 Directory Server | Presets and attribute handling are written from the product documentation. Not run against a server. |
| Incremental reads | `uSNChanged`, `invocationId` and Deleted Objects: simulated only. `modifyTimestamp` and `contextCSN`: simulated only (the OpenLDAP container was not used for them). |
| Referral following | Simulated only. |

## Settings

| Setting | Default | Meaning |
|---|---|---|
| `servers` | required | Comma or line separated `ldaps://host[:port]`, `ldap://host[:port]` or a bare `host[:port]`, up to 8, tried in order. A bare host uses LDAPS on 636. |
| `base_dns` | required | One or more base DNs separated by semicolons or new lines (commas belong to a DN), up to 16. Everything below each base is read. |
| `bind_dn` | empty | DN or, for Active Directory, user principal name of the searching account. Empty binds anonymously and is reported as a warning. |
| `password` | secret | Needed whenever `bind_dn` is set. An empty password is refused: it would be an unauthenticated bind, which many servers accept silently. |
| `tls_mode` | from the URLs | `ldaps` (TLS from the first byte; `ldaps://` and bare hosts), `starttls` (`ldap://`), or `none`. Mixing a scheme with a contradicting mode is refused. |
| `allow_cleartext` | `false` | Must be `true` to use `tls_mode none`. Check then warns on every run. A password is never sent without TLS while this is `false`, even if the check were bypassed. |
| `ca_file`, `ca_pem` | system roots | The authority that signed the server certificates. There is no setting that turns certificate or host name verification off. |
| `tls_server_name` | the host in `servers` | The name the certificate is checked against, for certificates issued to another name than the address. |
| `preset` | `openldap` / `ad` | `openldap`, `389ds` (kind `ldap`) or `ad` (kind `active_directory`). |
| `user_filter`, `group_filter` | from the preset | Operator filters. They must compile as exactly one LDAP filter; text that closes early or leaves anything after the filter is refused. |
| `id_attribute` | `entryUUID`, `nsUniqueId`, `objectGUID` | The immutable identifier. |
| `login_attribute` | `uid`, `sAMAccountName` | Also resolves `memberUid`. |
| `name_attribute` | empty | Display name; defaults to `displayName`, then `cn`. |
| `member_attributes` | from the preset | Attributes on a group that list members. |
| `page_size` | 500 | 10 to 5000. Lowered to the server's `MaxPageSize` where Active Directory publishes it. |
| `request_timeout_seconds` | 120 | One page. A longer wait drops the connection and retries on the next server. |
| `max_principals` | 2000000 | Bounds the in-memory index. A directory beyond it is read as far as the limit and reported as incomplete. |

Presets:

| Preset | Users | Groups | Identifier | Members |
|---|---|---|---|---|
| `openldap` | `inetOrgPerson`, `posixAccount`, `person`, `account`, `simpleSecurityObject` | `groupOfNames`, `groupOfUniqueNames`, `posixGroup`, `groupOfURLs`, `groupOfMembers` | `entryUUID` | `member`, `uniqueMember`, `memberUid`, and `gidNumber` as the primary group |
| `389ds` | as above plus `nsPerson`, `nsAccount` | as above | `nsUniqueId` | as above |
| `ad` | `(&(objectClass=user)(!(objectClass=group)))`, which includes computers and managed service accounts | `group`, plus `foreignSecurityPrincipal` | `objectGUID` | `member`, and `primaryGroupID` as the primary group |

## Network

The worker connects to the configured hosts and ports and nothing else, through the egress policy: the initial connections, failover, and every followed referral. A referral to a host that is not in `servers` is not followed. It is reported in the check (`referrals`), and when it names a DN below a search base the read is marked incomplete, because that part of the tree was not seen. The message names that part. Read a child domain as a source of its own, or add one of its servers.

A search from the root of an Active Directory domain always brings referrals to the configuration and to the DNS zones, whose names look as if they were below the domain. Those partitions cannot hold accounts, so they do not make a read incomplete. For any other partition the connector asks the directory (`CN=Partitions` in the configuration) whether it is a domain. When the account may not read that list, an unknown partition counts as missing.

Ports: 636 for LDAPS, 389 for StartTLS or clear text. For Active Directory the global catalog (3269/3268) is not used: it holds a partial attribute set.

## Least-privilege setup

The account needs read access to the identifier, name, state and membership attributes under the base DNs, and no right to write or to read secrets.

**OpenLDAP.**
```
dn: olcDatabase={1}mdb,cn=config
changetype: modify
add: olcAccess
olcAccess: {1}to attrs=userPassword,shadowLastChange by dn.exact="cn=datactl,ou=service,dc=example,dc=org" none by * break
olcAccess: {2}to * by dn.exact="cn=datactl,ou=service,dc=example,dc=org" read by * break
-
add: olcLimits
olcLimits: dn.exact="cn=datactl,ou=service,dc=example,dc=org" size.soft=unlimited size.hard=soft size.pr=unlimited size.prtotal=unlimited
```
The size limit matters: OpenLDAP's default of 500 entries applies to a paged search as well (`size.prtotal`). Without a limit for this account the read stops at 500 entries and ends as incomplete with `size_limit`. This was observed against a real server.

**389 Directory Server.** Grant `read, search, compare` on the base DN to the account with an ACI that targets the attributes `objectClass`, `nsUniqueId`, `entryUUID`, `uid`, `cn`, `displayName`, `mail`, `member`, `uniqueMember`, `memberUid`, `memberURL`, `nsAccountLock`, `manager`, `departmentNumber` and the POSIX attributes, and none of `userPassword`. Set `nsSizeLimit`, `nsLookThroughLimit` and `nsPagedSizeLimit` on the account to a value above the directory size.

**Active Directory.** A member of `Domain Users` can already read everything this connector reads, which is the point: create a dedicated account, put it in no administrative group, and do not delegate anything. Check reports membership in Domain Admins, Enterprise Admins, Schema Admins, Administrators, Account Operators, Server Operators, Print Operators, Backup Operators and similar (read from `tokenGroups`), and `adminCount=1`. For domains that restrict `Authenticated Users` from reading `member`, grant `List contents`, `Read all properties` and `Read permissions` on the OUs to this account. A group whose members the account cannot read is detected (see completeness below) and reported.

Removing the account, or its read right, ends the source's access to the directory and nothing else.

## What is read

| Operation | Source |
|---|---|
| Product, version, naming contexts | root DSE: `vendorName`, `vendorVersion`, `supportedCapabilities`, `domainControllerFunctionality`, `namingContexts` |
| Identity | Who Am I; for AD the identifiers in the token of the connection (`tokenGroups` of the root DSE), which find the account however it signed in (`DOMAIN\name`, `name@domain` or a DN) and wherever it is in the domain; the account entry; `tokenGroups` or `memberOf` |
| Limits | AD: the default query policy (`lDAPAdminLimits`: `MaxPageSize`, `MaxValRange`, `MaxResultSetSize`); everywhere: what the server answers |
| Principals | paged subtree searches with the user and group filters |
| Memberships | the member attributes of groups; ranged retrieval of `member;range=` |
| Primary group | `primaryGroupID` (AD), `gidNumber` against POSIX groups |
| Incremental | `uSNChanged`, `highestCommittedUSN`, `invocationId` and `CN=Deleted Objects` with the show-deleted control (AD); `modifyTimestamp`, `entryCSN`, `contextCSN` (others) |

A read makes three passes: an index of every principal (only identifiers), the principals with their attributes, then the groups with their members. All principals are emitted before any membership, because the scan stores facts in batches and a membership may only name principals that already exist. Memory is the index (about 800 bytes per principal measured for the whole read), the current page, and one group entry; a group of 100,000 members is not held in memory as edges.

### Principals

IDs are stable provider IDs, never names:

| ID | From |
|---|---|
| `guid:<guid>` | Active Directory `objectGUID` (the 16 mixed-endian bytes are decoded) |
| `uuid:<uuid>` | `entryUUID` or `nsUniqueId` |
| `dn:<normalised DN>` | Fallback when the entry has no identifier, and the ID of an unresolved reference. A DN changes when an entry is renamed or moved, so a rename looks like a delete and a create. Attribute `id_source` says which was used; Check warns when the DN is used. |
| `uid:<login>`, `sid:<sid>` | Unresolved references from `memberUid` and from a primary group outside the bases |

`Kind` is `user`, `group`, `service` (service accounts, computers, managed service accounts) or `external` (foreign security principals and unresolved references). The platform tells humans from machines with `identity_class` (`human`, `service`, `machine`, `group`, `external`), `identity_confidence` (`certain`, `likely`, `weak`) and `identity_basis`, the evidence in words:

| Evidence | Class | Confidence |
|---|---|---|
| `objectClass=computer`, `userAccountControl` trust bits, `msDS-ManagedServiceAccount`, `msDS-GroupManagedServiceAccount` | machine or service | certain |
| `servicePrincipalName` set; `simpleSecurityObject`, `applicationProcess`, `device`; `posixAccount` below uid 1000 without a person class | service or machine | likely |
| `person`, `inetOrgPerson`, AD `user` with `person` | human | likely |
| matched the user filter and nothing says what it is | human | weak |

An administrator who also holds an SPN is classed as a service. The class is evidence, not a verdict; use the basis in a policy.

Attributes carried: `dn`, `sid`, `upn`, `login`, `sam_account_name`, `uid_number`, `gid_number`, `department` and `manager` (the manager's principal ID, or `dn:` form when the manager is not in the directory read), `created`, `directory_class`, `account_state`, the groups' `group_scope`, `group_security` (a distribution group grants nothing), `admin_count`, `dynamic_group`, and `value_issues` when a value was not valid UTF-8 and was repaired.

### Account state

`account_state` is `disabled`, `expired`, `locked` or `enabled`, in that order of precedence, and `Enabled` is false for disabled and expired accounts. A locked account stays `Enabled` and carries `locked=true`, because a lockout lapses.

| Source | Reading |
|---|---|
| `userAccountControl` bit 2 | disabled |
| `accountExpires` | absent, `0` and `0x7FFFFFFFFFFFFFFF` all mean never; a date beyond year 9999 means never; a negative or non-numeric value is `unknown` and flagged; a real date in the past means expired |
| `msDS-User-Account-Control-Computed` bit `0x10` | locked, as the server evaluates it; without it `lockoutTime` is used and flagged as possibly lapsed |
| `msDS-User-Account-Control-Computed` bit `0x800000` | `password_expired` |
| `pwdLastSet` = 0 | `must_change_at_next_logon`, not "never set" |
| `lastLogonTimestamp` | `last_logon` with `last_logon_accuracy`: the attribute is replicated lazily and can be 14 days or more behind the real last logon (`msDS-LogonTimeSyncInterval`). It is not a precise activity signal. |
| `nsAccountLock` (389) | disabled |
| `pwdAccountLockedTime` (OpenLDAP ppolicy) | locked; `000001010000Z` is the permanent lock marker |
| `pwdEndTime`, `shadowExpire`, `passwordExpirationTime` | expired and `password_expired` |

### Memberships

One edge per direct membership, as the server stores it. Nesting is not flattened: the platform resolves it, and cycles (a group that contains itself, a ring of groups) are therefore plain edges. `Attributes["source"]` is `member`, `uniqueMember`, `memberUid`, `primaryGroupID` or `gidNumber`; primary group edges also carry `primary_group=true`. `uniqueMember` values with the optional `#'bitstring'B` suffix are accepted.

- **Active Directory primary group.** `member` does not list it. Every user's `primaryGroupID` becomes an edge to the group whose SID is the user's domain SID plus that number. Without this a user would appear to lack `Domain Users`.
- **Large groups.** Active Directory answers `member;range=0-1499` and the connector asks for `member;range=1500-*` until the server writes `*`. Each chunk is checked to start where the last one ended. At most 5,000 follow-ups per group (7.5 million members).
- **POSIX.** `memberUid` names are resolved through the login attribute. A login used by two principals is not guessed: it becomes an unresolved reference `uid:<login>` with the reason.
- **Dangling members and other domains.** A member DN that is not under the search bases becomes a principal of kind `external` with `resolution=unresolved` and the edge to it is kept, so a group that contains someone from a trusted domain, a deleted account or an out-of-scope OU stays visible. Foreign security principals are emitted as `external` with their SID.
- **Scope.** Include and exclude patterns match the path of the entry's DN: the domain components first as a dotted name, then each OU from the top (`corp.example.org/Staff/Sales/Ada`). Excluded principals are not emitted and edges from them are dropped.

### Completeness

A group is never reported complete unless it is. The group principal carries `members_complete` (`true`, `false` or `unknown`, which is what it has between the principals pass and the groups pass), `members_read`, and when false `members_incomplete_reason`. Reasons:

- a range request failed or returned values from the wrong position (`member list interrupted after N members`);
- a dynamic group (`memberURL`) that the server did not resolve into `member` values (OpenLDAP with the `dynlist` overlay and 389 DS resolve them on read; without it the group is partial);
- Active Directory: a group with no `member` attribute while other entries name it in `memberOf`, which means the account may not read its members. Empty groups are checked this way, up to 20,000 per read.

A partial group is reported as a gap: the scan ends as `partial`, keeps what it knew of that group's members, shows them as unconfirmed since then, and still ends what was removed elsewhere. A read that the server cut short (a size or administrative limit, `max_principals`, a referral into a search base that was not followed) returns an error that wraps `connector.ErrIncomplete` instead, and then ends nothing; an unread group is not an empty group.

## Incremental reads

`ReadAccessDelta` on the session is the incremental interface. The scan pipeline does not call it yet (the connector contract has no delta for access facts); it exists so that the contract can adopt it.

- **Active Directory.** The cursor holds the `invocationId` of the domain controller, `highestCommittedUSN` read before the first search, the bases, the filters and the time. Changed entries are those with `uSNChanged >= cursor`. USNs are local to one controller, so a different controller (a different `invocationId`), a controller restored from a backup (a lower USN) or changed bases make the cursor expire (`connector.ErrCursorExpired`) and the caller reads everything. Deletions come from `CN=Deleted Objects` with the show-deleted control. If that container is not readable, or the cursor is older than 60 days (tombstones are kept 180 days by default), deletions are found by comparing the principal IDs the caller holds with the ones in the directory.
- **OpenLDAP, 389 DS and others.** The cursor holds the server's time (from the root DSE, the newest `contextCSN`, or `cn=monitor`; the local clock minus 10 minutes when the server says nothing) minus a 60 second overlap, and each replica's `contextCSN`. Changed entries are selected by `entryCSN` when the server has it, else `modifyTimestamp`. A replica whose `contextCSN` is behind the cursor expires it. Deletions are always found by the identifier comparison. 389 DS without CSNs cannot detect a lagging replica; the 60 second overlap is the only protection.
- A changed group is re-read completely; the consumer replaces the group's direct edges (`GroupSnapshot` is called first). A changed user re-emits its primary group edge.
- A delta that ends incomplete returns the cursor it was given.

## Failures

Every provider failure is an `*Error` with a `Kind`, the operation, the server address and the numeric result code. Its text never contains the password, a filter, an attribute value, or the server's free-text diagnostic (which can echo a DN); for Active Directory bind failures only the documented sub-code is kept. `errors.Is(err, connector.ErrDenied)` is true for refused credentials and access, `errors.Is(err, netx.ErrNotAllowed)` for egress.

| Kind | When |
|---|---|
| `bad_credentials`, `account_locked`, `account_disabled`, `account_expired`, `password_expired`, `logon_restricted` | bind refused. AD sub-codes 52e, 775, 533, 701, 532/773, 530/531; ppolicy and 389 DS text. A refused bind is not retried on other servers, to avoid locking the account. |
| `certificate`, `tls` | untrusted authority, wrong name, expired certificate, a server that does not speak TLS on that port |
| `egress_refused` | destination not in the settings |
| `unwilling_to_perform`, `security_required` | the server refused the request, or requires TLS |
| `busy`, `unavailable`, `time_limit`, `server_gone`, `unreachable` | retried up to three times with a delay, moving to the next server; then returned |
| `size_limit`, `admin_limit` | during a read these end the read as incomplete rather than failing it |
| `malformed` | the server sent bytes that are not LDAP |
| `insufficient_access`, `no_such_object` | the account cannot read a base |
| `settings` | invalid settings |

Entries with missing or malformed attributes are not errors: a missing identifier falls back to the DN, invalid UTF-8 is repaired and flagged with `value_issues`, a SID or GUID of the wrong length is ignored, an unparsable time becomes `unknown`.

Every value that enters a filter is escaped with RFC 4515 escaping (`*`, `(`, `)`, `\`, NUL and non-ASCII bytes): the bind name in the account lookup, a group DN in the hidden-member probe and every cursor field (which must also match a fixed shape). Operator filters must compile as one filter. The only DN the connector builds is the Deleted Objects container from a naming context. These are covered by injection tests.

## Check

Check reports: the product and version from the root DSE (OpenLDAP does not publish a version there, and says so), naming contexts, the TLS version and cipher and that the chain and name were verified, the identity (Who Am I plus the account entry), the page size and, for Active Directory, `MaxPageSize`, `MaxValRange` and the other query limits, missing rights (a base that does not exist or cannot be read, an attribute that no sampled entry returned, membership attributes that cannot be read), and excess:

- Active Directory: membership, direct or nested, in the privileged groups listed above;
- others: the account looks like the root or manager account (`cn=Directory Manager`, `cn=admin`, `cn=Manager`, `cn=root`), or is a member of an administrators group;
- everywhere: readable `userPassword`, `unixUserPassword`, `sambaNTPassword`, `sambaLMPassword`, `ms-Mcs-AdmPwd`, `msLAPS-Password`, `msLAPS-EncryptedPassword` or `msDS-ManagedPassword` on the first 100 users and groups. The check requests these attributes only to see whether they come back and discards the values, which are never stored or logged.

Write rights cannot be tested without writing, so they are inferred from identity and group membership only; Check says so.

Warnings: anonymous bind, clear text, a bind password that expires within 14 days (from the password policy control), a kind that does not match the server (an AD server under the `ldap` connector and the reverse). The proof is the exact searches that returned entries and their counts.

## Scale

The target is 200,000 users and 50,000 groups with one group of 100,000 members. That size was run, against a real OpenLDAP 2.4.57 (`osixia/openldap:1.5.0`, 4 GiB container, `olcDbNoSync` during loading only) over loopback, from `TestOpenLDAPScale`:

| | |
|---|---|
| Directory | 200,000 users (`inetOrgPerson`, `posixAccount`, with manager, mail, department, primary group), 50,006 groups (nested, a cycle, a self-member, `groupOfUniqueNames`, three `posixGroup` with `memberUid`, one group with a dangling and an out-of-tree member, one empty) and the big group of 100,000 members |
| Read | 300,015 principal facts (the groups are sent twice: with their principal, then again once their completeness is known) and 516,500 membership facts, page size 1,000 |
| Time | 45.6 s on the first run (about 17,900 facts/s), 2 min 12 s on the second, which also ran with the garbage collector forced to a 10% target and on a machine whose load did not fall (see below) |
| Memory | Peak heap of the test process: 369 MiB with 86 MiB of that being the test's own model of the directory, so the read needed about 283 MiB at the default collector setting and about 195 MiB with the collector at 10%. That is about 800 bytes per principal for the whole read, dominated by the index of principal identifiers and the largest group entry. Nothing in the read grows with the number of memberships: the 100,000 member group is streamed. |
| Correctness | The read was compared edge by edge with the model that generated the directory: 516,495 distinct edges expected, 516,495 read, 0 missing, 0 extra. The big group has 100,000 edges and `members_complete=true`. |
| Loading the server | 200,000 users and 50,006 groups took 4 min 42 s and 6 min 16 s with six writers. These are test-setup times, not connector times. |
| Machine | Apple silicon, 10 cores, 32 GiB for the Docker VM, shared and heavily loaded throughout: load average between 57 and 67 on 10 cores. Times are therefore an upper bound for an idle machine and carry no promise. |

Active Directory ranges were exercised at 4 values per range in the simulated tests and at the real 1,500 against a Samba domain controller. A 100,000-member group was read from OpenLDAP in one entry, not through ranges.

OpenLDAP's default limit of 500 entries applies to paged searches. A bind account with the default limits against 700 users returned 529 principals and the read ended as incomplete with `size_limit`; that was run against the real server.

## Limits

- No data objects: discovery, sampling and content reads are not supported.
- Directory ACLs (OpenLDAP `olcAccess`, 389 DS ACIs, AD security descriptors) are not read, so the facts say who is in which group, not who may read which entry.
- 389 DS roles (`nsRoleDN`) and class of service, and dynamic groups on servers that do not resolve them, are not expanded; such groups are reported partial.
- Active Directory `tokenGroups` and the in-chain rule are not used for membership (they would flatten the graph); they are the server's answers that the tests compare with.
- Read-only domain controllers and the global catalog are not treated specially.
- SASL, Kerberos and client certificate binds are not supported; use a simple bind over TLS.
- Case folding of DNs is ASCII-wise for DNs that are not valid UTF-8 and Unicode-wise otherwise; a directory that returns the same entry's DN in different forms is outside what is handled.
- The index holds every principal in memory: about 800 bytes per principal measured for the whole read at 250,000 principals.
- Incremental reads are not yet called by the scan.

## Troubleshooting

| Symptom | Cause and action |
|---|---|
| `certificate: ... authority that is not trusted` | Set `ca_file` or `ca_pem`. Samba and many directories use a private CA. |
| `certificate: ... not valid for the host name used` | The certificate names a different host. Use that name in `servers`, or set `tls_server_name`. |
| `bad_credentials` right after set-up | Check the bind name form: AD takes `user@domain` or a DN; OpenLDAP takes a DN. |
| `account_locked` | The account is locked out. Do not retry in a loop; unlock it, then fix the stored password. |
| `settings: tls_mode none ...` | Use LDAPS or StartTLS, or set `allow_cleartext` knowingly. |
| The scan is `partial` with `size_limit` | The server stops results at a limit: OpenLDAP `olcLimits`, 389 DS `nsSizeLimit`, AD `MaxResultSetSize`. Raise it for this account. |
| A group is `members_complete=false`, "may not read" | The account cannot read `member` on that group. Grant read on the group's members. |
| A group is `members_complete=false`, "dynamic group" | Enable the `dynlist` overlay (OpenLDAP) or a server that resolves `memberURL`. |
| Everyone is missing the `Domain Users` edge | The preset is not `ad`, or the connector kind is `ldap`. Use `active_directory`. |
| Principals have `id_source=dn` | The identifier attribute is not readable or not set. Fix the ACL, or set `id_attribute`. |
