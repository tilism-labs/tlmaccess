# The grants document

A server applies 2 kinds of signed object. The grants document says who may log in to the server and as which account. Only the owner, or a delegate within a scope the owner set, signs it. Revocation records take access away again, and revocation.md specifies them. This file specifies the grants document: its signers, its fields, the rules a document satisfies on its own, the chain that orders documents, host certificates, and what a host verifies before it applies one.

A grants document is canonical JSON as canonical-form.md defines it, followed by a detached SSHSIG signature as sshsig.md defines it. This file does not restate either format. The word bundle in the names of the corpus and of some limits means the signed objects of this file and of revocation.md.

## Signed objects and namespaces

Every signed object has a namespace. The namespace names the signer's role, so a verifier knows which keys may have signed an object, and which rules apply to it, before it parses anything.

| Namespace | Object | Signed by | The keys come from |
|---|---|---|---|
| `tlmaccess-grants` | grants document | admin keys, at least `admin_threshold` of them | the applied grants document, or the enrolment anchor for a first document |
| `tlmaccess-grants-delegated` | delegated grants document | the keys of 1 delegation, at least its `quorum` | the `delegations` of the applied grants document |
| `tlmaccess-revoke-owner` | revocation record | 1 admin key, or the quorum for some records | the applied grants document |
| `tlmaccess-revoke-narrowing` | revocation record | the narrowing key | the applied grants document |
| `tlmaccess-revoke-agent` | revocation record | 1 read key | the applied grants document |
| `tlmaccess-revoke-delegated` | revocation record | 1 key of a delegation | the applied grants document |
| `tlmaccess-sync` | sync proof (syncproof.md) | a sync key | the `sync_keys` of the applied grants document |

A reader MUST refuse a verified message in a namespace that this table does not list, with `UnknownNamespace`. [vector: bundle/grants-refuse-unknown-namespace]

A message in the namespace `tlmaccess-sync` is a sync proof, whose document and checks syncproof.md specifies. [vector: bundle/sync-accept]

The policy document has its own namespace, `tlmaccess-policy`, and policydoc.md specifies it. The other namespaces in use are listed in sshsig.md.

A reader parses an object only after its signature has verified, under the keys that the namespace selects, and it takes the type of the object from the namespace in which the signature verified. A reader MUST NOT decode the bytes of an object to find out which keys may have signed it, and MUST NOT take the type of an object from anything the object says. (no vector: both rules limit what a reader reads and where it takes the type from, and a corpus case records only the outcome; pkg/bundle's Parse takes only verified bytes)

An owner's tool also reads grants documents that nobody has signed yet, to show and edit them. It reads them with the same decoder and the same rules. A document that nobody has signed MUST NOT be applied, and a host MUST NOT apply any rule of the chain to one. (no vector: a property of the programming interface, which pkg/bundle's tests cover)

## What a host verifies, in order

A host that is handed a grants document does the following, in this order. The first step that fails refuses the document, and nothing after it runs.

1. It selects the keys from the namespace. For `tlmaccess-grants` these are the admin keys of the grants document it has applied, or of the enrolment anchor when it has applied none. For `tlmaccess-grants-delegated` these are the keys of every delegation of the applied document whose scope has the `policy` kind.
2. It verifies the signatures over the raw bytes, in the namespace, against that key set, as sshsig.md, "Verifying a list of signatures", says. An empty list and a list of more than 16 signatures are refused with `SignatureCount`, and 2 signatures by 1 signer are refused with `DuplicateSigner`, before any hashing.
3. It parses the verified bytes with the rules of this file that read the document alone ("Rules a document satisfies on its own" and the sections it points to). This needs the bytes and nothing else, so it gives the same answer on every machine at every time.
4. It holds the parsed document to the chain ("Version, chain and hash"), which compares it with the applied document or the anchor, and for a delegated document also to the delegation's scope ("Delegated documents").
5. It renders the document into the files of the server, and swaps them in. This is not part of the format and this specification does not define it.

A host MUST carry out steps 1 to 4 in this order. (no vector: an order of operations, which a corpus case cannot show; pkg/bundle's chain tests cover steps 3 and 4)

A host MUST refuse a document whose signature verified but which breaks a rule, with the reason of the rule. A host that cannot decide yet whether a document follows the applied one, because its predecessor has not been applied, MUST defer the document and try it again after the next document applies. "Version, chain and hash" says when that happens. A host MUST also defer a grants document whose signature is by a key outside the set of step 1, because a document that has not applied yet may add its signer. (no vector: the deferrals, and the refusals that compare a document with the applied one, need the host's applied state, which a corpus case cannot hold; internal/host/verify's table of grants documents covers them)

## The enrolment anchor

A host that has applied no document verifies its first one against an anchor, which it made when it was enrolled. An anchor holds the tenant ID (README.md, "Terms"), the server name, the admin keys that sign the first document, the number of them whose signatures the first document needs, the break-glass keys and the recovery keys of the policy head that the enrolling device followed, and the lowest version the first document may have, or 0 for no lowest version. The first document names the anchor's admin keys, `admin_threshold`, `break_glass` and `recovery_keys` ("Version, chain and hash"), so that a coordinator cannot enrol a host at an older document that names a key the owner has since removed. The lowest version is the one that the next publish gives the server's grants document, after the head of that server's grants chain that the enrolling device followed and verified itself, and never a version that the coordinator states. A coordinator that withholds newer grants documents from the enrolling device can still give the new host, as its first document, an owner-signed document at or above that floor that a later one superseded and that has not expired by the host's time high-water mark. Such a document has the anchor's admin, break-glass and recovery keys, so it differs from the current one only in its routine and delegated access, and those end at its `expires` ("Expiry"). The same rule means that a host which has applied no document yet refuses, with `Scope`, every document of a policy whose admin keys, `admin_threshold`, break-glass keys or recovery keys changed after it was enrolled, so such a host applies nothing until the owner enrols it again (`tlmaccess host add`), which gives it an anchor with the new keys. (no vector: needs the host's state; pkg/bundle's `TestCheckFirstHoldsTheFirstDocumentToTheAnchor` covers the refusal)

An anchor MUST be refused when its tenant is not a tenant ID or its server is not a server name, when it holds more than 16 admin keys, more than 16 break-glass keys or more than 4 recovery keys, which is the refusal `Limit`, when it holds no admin key, when its threshold is below 1, above the number of keys or above 15, or when 2 of its keys are the same key. A key and its FIDO twin are the same key, because a threshold that counted both would let 1 secret fill 2 places in the quorum. (no vector: an anchor is made by the host at enrolment and no corpus case holds one; pkg/bundle's chain tests cover it)

### The anchor as the owner sends it

The owner's CLI sends the anchor to the host on the standard input of `tlmaccess-apply enroll`, together with where the host's sync process finds the coordinator. It is 1 object in canonical form of at most 65,536 bytes, whose strings are at most 16,384 bytes as written, with the fields below. It is not signed, because the owner's pinned ssh session carries it and the admin keys sign the first document. A server that joins from the server (hostjoin.md) takes no anchor on its standard input. The anchor comes inside the answer, where Tb binds it to the code, and the server holds it as its pending join (hostjoin.md, "After Ta"). Its fields are the table's, and the answer's caps and refusals apply in place of the 65,536 and 16,384 bytes above (hostjoin.md, "The answer"). A host MUST refuse an anchor that is not in canonical form, that has a field the table does not list or lacks a required one, or whose `v` is not 1. (no vector: the anchor is a host's input at enrolment and no corpus case holds one; internal/hostanchor's tests cover it)

Every key line of an anchor, in `admin_keys`, `break_glass` and `recovery_keys`, is bare: the key type and the key, with no comment. A host MUST refuse an anchor with a key line that has a comment. The owner's device writes bare lines, and the keys are compared by their wire form, so a comment carries nothing, and leaving it out holds each line to 1,024 bytes that JSON writes with no escape. The largest legal anchor is then under 47,000 bytes: 36 key lines of 1,024 bytes, a `coordinator_ca` of 8,192 bytes as written, and every other field at its limit. (no vector: the anchor is a host's input at enrolment and no corpus case holds one; internal/hostanchor's `TestDecodeRefusesAnAnchorThatCannotEnrolAHost` covers the refusal and `TestTheLargestLegalAnswerReads` the size)

| Field | Type | Required | Limits | Meaning, and what absent means |
|---|---|---|---|---|
| `admin_keys` | array of strings | required | 1 to 16, each a key line with no comment | The admin keys that sign the first document. |
| `break_glass` | array of strings | optional | 1 to 16, each a key line with no comment | The `break_glass` keys that the first document names. Absent means the first document names none. |
| `coordinator_ca` | string | optional | 1 PEM certificate, at most 8,192 bytes as written | The root certificate that a `ca-sha256` pin names, which is signed by its own key and may sign certificates. Absent means the pin is a leaf pin, and it is present only with a `ca-sha256` pin. |
| `coordinator_pin` | string | required unless `no_coordinator` | a pin | The coordinator's TLS pin, of its leaf certificate or of its root. Absent only with `no_coordinator`. |
| `coordinator_url` | string | required unless `no_coordinator` | an `https` origin | Where the host's sync process reaches the coordinator. Absent only with `no_coordinator`. |
| `no_coordinator` | boolean | optional | the value true | The owner runs with no coordinator and sends the host every document over ssh ("An owner with no coordinator"). Absent means the host syncs with the coordinator that the 2 fields above name. |
| `recovery_keys` | array of strings | optional | 1 to 4, each a key line with no comment | The `recovery_keys` that the first document names. Absent means the first document names none. |
| `server` | string | required | server name | The server, as the first document names it. |
| `tenant` | string | required | tenant ID (README.md, "Terms") | The tenant, as the first document names it. The host's sync process sends it on every call. |
| `threshold` | unsigned integer | required | 1 to the number of admin keys, and at most 15 | The number of admin keys whose signatures the first document needs. |
| `v` | unsigned integer | required | the value 1 | The version of this format. |
| `version` | unsigned integer | required | 0 to 2^53 - 1 | The lowest version that the first document may have, and 0 for none. |

The 2 key lists are optional, and not required, because canonical form writes an empty list as absent (canonical-form.md), and absent means the same as in the grants document: no such key.

A host MUST refuse an anchor for a host that has applied a document unless it records the same tenant, server, admin keys, threshold, break-glass keys, recovery keys, version and `no_coordinator` as the enrolment it has, because the host verifies only its first document against the enrolment. It MUST refuse an anchor of another tenant or server than the enrolment it has, except on a host that a rollback left with no applied and no staged document, which enrols afresh as a host with no enrolment does. (no vector: both need the host's state; internal/host/cmd's tests cover them)

### An owner with no coordinator

An owner may run with no coordinator, on 1 device that holds what a coordinator would and sends each server its documents over the owner's own ssh session. Such an anchor says so with `no_coordinator` and holds no `coordinator_url`, `coordinator_pin` or `coordinator_ca`. A host MUST refuse an anchor that has `no_coordinator` and any of those 3 fields, and MUST refuse one that has neither `no_coordinator` nor both `coordinator_url` and `coordinator_pin`, so that a missing field never reads as no coordinator. A join always runs through a coordinator, so a server MUST refuse an answer whose anchor has `no_coordinator` (hostjoin.md, "The answer"). A host enrolled with `no_coordinator` keeps no sync config. In its place enrol writes the spool file `etc/no-coordinator`, on which the sync process stops for good once it has made the key that the host's reports carry, and a run of apply that no push started reads no document. It sends no report to anyone: the owner's device reads the signed report that each push returns. Such a host takes no sync proof, because it has no sync keys. (no vector: the anchor is a host's input at enrolment and no corpus case holds one; internal/hostanchor's tests cover the refusals)

## The objects of a grants document

### The grants object

The top-level object of a grants document has the fields below. The grants document has no `kind` field, because the namespace says who signed it, and it has no field for revocations, which are separate records. It has no field for edit areas either, and a reader MUST refuse one as an unknown field. [vector: bundle/grants-refuse-unknown-field]

| Field | Type | Required | Limits | Meaning, and what absent means |
|---|---|---|---|---|
| `tenant` | string | required | tenant ID | The tenant ID of the tenant the document is for (README.md, "Terms"). Every document of 1 chain has the same tenant. |
| `server` | string | required | server name | The server the document is for. Every document of 1 chain has the same server. |
| `version` | unsigned integer | required | 1 to 2^53 - 1 | The position of the document in its chain. The chain section says how it steps. |
| `previous` | string | optional | hash | The hash of the grants document this one follows. A first document has none. |
| `expires` | integer | required | greater than 0 | A Unix time in seconds. A host drops the routine and delegated access that this document grants from this time ("Expiry"). |
| `confirm_by` | integer | optional | greater than 0, and only in an owner document | A Unix time in seconds by which the owner confirms the change on each host that applies it before then, or that host reverts it ("The confirm window"). Absent means that the document gets no owner's window. The owner's window is v0.3 (access#1345). A v0.2 owner's tool never writes the field, and a v0.2 host checks the field as this row and "Delegated documents" say and arms no owner's window for it. |
| `admin_keys` | array of strings | required | at most 16, each a key line | The keys that sign owner grants documents. It is never empty, because the threshold needs at least 1 key. |
| `admin_threshold` | unsigned integer | required | 1 to the number of admin keys, and at most 15 | The number of distinct admin keys whose signatures an owner document needs. The cap of 15 exists because a signed object carries at most 16 signatures. |
| `recovery_keys` | array of strings | optional | at most 4, each a key line that is 1 of `admin_keys` in the same encoding | The admin keys that the owner designated as recovery keys, which the compile copies from the policy's admin keys of kind `recovery` (policydoc.md, "Recovery keys"). Absent means none. |
| `read_keys` | array of strings | optional | at most 16, each a key line | The owner's read keys. One of them signs the revocation of an agent. Absent means none. |
| `agents` | map of agent objects, by agent name | optional | at most 256 entries | The owner's agents and their keys. Absent means none. |
| `routine_ca` | string | optional | key line | The key whose certificates the routine principals and the routine bounded lines trust. Absent means the document has no routine CA. |
| `routine_ca_operator` | string | optional | the value `customer` | Who holds the private half of the routine CA. Absent means the vendor holds it, and `customer` means the owner does ("Rules a document satisfies on its own", "The routine CA operator"). |
| `narrowing_key` | string | optional | key line | The key that signs the coordinator's narrowing revocations. Absent means there is none. |
| `sync_keys` | array of strings | optional | at most 4, each an `ecdsa-sha2-nistp384` key line | The coordinator's keys for the sync proof. Absent means none. |
| `routine_sync_hours` | unsigned integer | optional | 1 to 8,784 (366 days), and only with at least 1 sync key | The hours of the window of syncproof.md, "When a host counts as synced", which check 12 of hostdelegate.md reads before a host delegate signs. It ends no access: a host keeps its routine CA line until `expires`. Absent means a host delegate signs with no verified sync. |
| `delegations` | map of delegation objects, by delegation ID | optional | at most 64 entries | The delegates. Absent means none. |
| `accounts` | map of account objects, by account name | optional | at most 256 entries | The accounts on the server and who may log in to each. Absent means none. |
| `roles` | map of role objects, by role name | optional | at most 128 entries | The access roles. Absent means none. |
| `root_account` | string | optional | account name | The 1 account that root access goes through on a host that does not let root log in. Absent means the host logs root in directly. |
| `break_glass_account` | string | optional | account name | The owner's own account that carries the emergency keys on a host that has a root account. Absent means none. |
| `break_glass` | array of strings | optional | at most 16, each a key line | The emergency keys that the owner keeps offline. Absent means none. |
| `host_cert` | string | optional | host certificate line | An OpenSSH host certificate for the server. Absent means none. |
| `host_cert_keep` | boolean | optional | true, or absent | Tells the host to keep serving the host certificate it has. Not with `host_cert`. |

A reader MUST accept a document that writes every field above that this table lists, and MUST accept a document of the same shape in the delegated namespace. [vector: bundle/grants-accept-base] [vector: bundle/grants-delegated-accept-base]

The file `grants-accept-base` writes every field but `confirm_by`, `routine_ca_operator`, `root_account`, `break_glass_account`, `host_cert` and `host_cert_keep`, and the corpus has 1 case for each of those, named in the sections below.

A reader MUST accept a document whose `previous` is absent, because the first document of a chain has none. (no vector: every corpus grants case has a previous; pkg/bundle's chain tests cover a first document)

### The agent object

An agent is an identity that acts for the owner, with the keys it signs in with. A read key revokes an agent by these keys, and by the certificate IDs that name the agent.

| Field | Type | Required | Limits | Meaning, and what absent means |
|---|---|---|---|---|
| `keys` | array of strings | required | at most 4, each a key line | The keys the agent signs in with. |

### The account object

An account holds who may log in to 1 account on the server. A principal is `account@host`, where the host part names the server. A host writes the routine CA's line of principals, which holds the routine and the delegated principals, with `restrict,pty` in front of its other options, as it writes a bounded line, so that a certificate the routine CA signs can turn on a terminal and nothing else. Of the cert-authority lines, only an admin CA's goes without it, because the owner holds those keys. (no vector: a rendering rule, which is outside the bytes of a document; internal/host/render's tests cover it)

| Field | Type | Required | Limits | Meaning, and what absent means |
|---|---|---|---|---|
| `admin_principals` | array of strings | optional | at most 32, each a principal | The principals that an admin certificate may name for this account. Absent means none. |
| `routine_principals` | array of strings | optional | at most 128, each a principal | The principals that a routine certificate may name. Absent means none. "Rules a document satisfies on its own", "The routine CA's principals", says when a document needs a `routine_ca`. |
| `bounded` | array of bounded line objects | optional | at most 128 | The bounded lines. Absent means none. |
| `delegated` | map of arrays of strings, by delegation ID | optional | at most 64 entries, each array at most 4 principals | The principals that a delegate added, listed under the ID of the delegation that added them. What they grant, and until when, is in "What a delegate's principals grant". Absent means none. |

### The bounded line object

A bounded line trusts a CA for exactly 1 principal on the account, with options that hold even if the CA is compromised. A host writes the line with `restrict,pty` in front of its other options, so that a certificate the CA signs can turn on a terminal and nothing else: no forwarding of ports, the agent or X11, and no user rc file. (no vector: a rendering rule, which is outside the bytes of a document; internal/host/render's tests cover it)

| Field | Type | Required | Limits | Meaning, and what absent means |
|---|---|---|---|---|
| `ca` | string | required | `routine`, or the ID of a delegation | Which CA the line trusts. `routine` is the document's routine CA. Any other value is the ID of a delegation that signs certificates. |
| `principal` | string | required | a principal | The 1 principal the line accepts. |
| `command` | string | optional | printable ASCII with no `"` and no `\` | The command sshd forces for the line. Absent means the line forces none. |
| `from` | string | optional | 1 to 200 characters of hexadecimal digits and `.`, `:`, `/` and `,` | The addresses the line accepts a login from. Absent means any address. |

### The role object

A role says what an account may do. The host creates the account, adds it to the groups, and writes the commands to its sudo rules. A command has no wildcard ("Grammars"), so a role that needs more than a fixed command installs a wrapper and lists the wrapper.

| Field | Type | Required | Limits | Meaning, and what absent means |
|---|---|---|---|---|
| `account` | string | required | account name, not `root`, not the root account, not the break-glass account | The account the host creates for this role. |
| `groups` | array of strings | optional | at most 32, each an account name | The groups the account joins. Absent means none. |
| `sudo` | array of strings | optional | at most 128, each a command | The exact commands the account may run as root. Absent means none. |
| `sudo_as` | map of arrays of strings, by run-as user | optional | at most 16 entries, each array at most 128 commands | The exact commands the account may run as another user, by that user's account name. Absent means none. |

A command with no arguments means that no arguments are allowed. A host that writes a sudo rule for it MUST write the rule so that sudo allows no arguments, because sudo reads a bare command as the command with any arguments. (no vector: a rendering rule, which is outside the bytes of a document; pkg/bundle's tests cover the grammar only)

### The delegation object

A delegation is a delegate: keys that sign delegated documents, or certificates, within a scope. The owner grants it by signing the document that holds it.

| Field | Type | Required | Limits | Meaning, and what absent means |
|---|---|---|---|---|
| `keys` | array of strings | required | at most 16, each a key line | The delegate's keys. |
| `quorum` | unsigned integer | required | 1 to the number of keys, and at most 15 | The number of the keys whose signatures a delegated document needs. |
| `expires` | integer | required | greater than 0 | A Unix time in seconds at which the delegation lapses. |
| `scope` | delegation scope object | required | see below | What the delegate may do. |

### The delegation scope object

| Field | Type | Required | Limits | Meaning, and what absent means |
|---|---|---|---|---|
| `hosts` | array of strings | required | 1 to 256, each a host name | The servers the delegate covers. A server enforces this field for itself. |
| `kinds` | array of strings | required | 1 or 2 entries, each `cert` or `policy`, and a repeat is accepted | What the delegate may sign. `cert` lets its keys act as a CA on the bounded lines that name the delegation. `policy` lets it sign delegated grants documents. |
| `accounts` | array of strings | optional | at most 256, each an account name | The accounts the delegate may touch. A server enforces this field for itself. Absent means none. |

## Grammars

Several fields hold names, key lines and commands. Each grammar below is exact, because the text is later written into files that sshd or sudo reads line by line, and a reader MUST apply it to every value that a field says holds one. A reader MUST refuse a value that is outside the grammar with `Name`, a key line with `Key` instead, and a `previous` that is not a hash with `Invalid`. [vector: bundle/grants-refuse-bad-tenant] The `ca` of a bounded line has no grammar of its own, and "Rules a document satisfies on its own", "Bounded lines", holds it.

- A host name is 1 or more labels separated by `.`. A label is 1 to 63 letters, digits and hyphens, and does not start or end with a hyphen. The whole name is at most 64 bytes. Upper-case letters are allowed. The last label is not all digits and does not start with `0x` or `0X` (policydoc.md, "Grammars"), so that no resolver reads the name as an IPv4 address. So `.`, `..`, `-o`, `10.0.0.5` and `167772165` are not host names, and the underscore is not a character of a host name.
- A server name is a host name with no upper-case letter, because every server of a policy is named in lower case (policydoc.md) and principals, scopes and reports name a server byte for byte.
- An account name, which is also the grammar of a group, a role name, an agent name and a run-as user, is 1 to 32 characters. The first is a lower-case letter or `_`, and the others are lower-case letters, digits, `_` and `-`.
- A delegation ID is an account name that does not start with `_`, and it is not `routine`, which a bounded line uses for the routine CA.
- A principal is `local@host` split at the first `@`. The host part is a server name, because records and certificates compare a principal byte for byte, so a principal such as `deploy@Web1` would match no server and could still be read as `deploy@web1`. The local part is 1 to 41 characters, where the first is a lower-case letter or `_` and the others are lower-case letters, digits, `_`, `+` and `-`. The local part is not a reserved name.
- A hash is the 7 characters `sha256:` followed by exactly 64 lower-case hexadecimal digits.
- A bounded line's command is printable ASCII, which is the bytes from 0x20 to 0x7e, with no `"` and no `\`. A command that is present is not empty.
- A sudo command, in a role's `sudo` and `sudo_as`, is an absolute path to a program followed by literal arguments, separated by single spaces. The program is the text before the first space. It starts with `/`, and it is a clean path, which means that cleaning it with the rules of a Unix path removes nothing, so it has no `//`, no `.` or `..` element and no trailing `/`, and it is not `/` itself. The whole command is printable ASCII. It contains none of the characters `,` `:` `=` `\` `*` `?` `[` `]` `!` `(` `)` `{` `}` `#` `$` `"` `'` `` ` `` `;` `&` `|` `<` `>`, which sudo or a shell reads as syntax or as a wildcard. It does not end in a space and holds no 2 spaces in a row. A command that ends in `/` would be a directory to sudo, which allows every command under it, and `ALL` is not an absolute path, so the rules refuse both.

A reader MUST refuse a sudo command that breaks any of these rules with `Name`. (no vector: the corpus has no case with a bad sudo command; pkg/bundle's tests cover each character)

The reserved names are `toor`, `tlmaccess-probe`, `tlmaccess`, `_tlmaccess`, `sync`, `shutdown`, `halt` and `operator`. A document MUST NOT use one as an account name, a group, a role name, an agent name, a delegation ID, a run-as user, the account of a role, the root account, the break-glass account, or the local part of a principal. `root` is not reserved, because an account can be named `root`, and the rules on roles, run-as users and the break-glass account below name the places where it is not allowed. A reader MUST refuse a reserved name with `Name`. (no vector: the corpus has no reserved-name case; pkg/bundle's tests cover each name)

`tlmaccess-root` is Tilism Access's root account, which a server whose sshd refuses root's key logins gets when it joins (hostjoin.md, "The offer"). It is not reserved, because a host's root account may be it, and the principals and grants that reach that account then name it. A policy document (policydoc.md) or a grants document MUST NOT use it as the account of a role, a run-as user, an agent name, a delegation ID, the break-glass account or an account in the scope of a delegation that has the `policy` kind, since each of those would share root's way in with a role's sudo list, an agent, a delegate or the owner's emergency keys. A reader MUST refuse it there with `Name`, except as a break-glass account that is also the host's root account, which is `Invalid` as any such pair is. (no vector: the corpus has no case of it; pkg/bundle's and pkg/policydoc's validation tables cover each place)

### Key lines

A key line is the text of 1 OpenSSH public key as `authorized_keys` writes it, and it has exactly 1 spelling. It is the key type, 1 space and the base64 of the key, and optionally 1 more space and a comment. The base64 uses the standard alphabet with padding. The comment is not empty, and it neither starts nor ends with a space. The line has no tab. The next 4 paragraphs give its other rules on spacing and base64. An `ssh-rsa` key also writes its public exponent and its modulus as minimal integers, with no redundant leading zero byte, so that the blob is what encoding the key writes. A key line satisfies all of these rules and the rules below, and a reader MUST refuse one that does not with `Key`. [vector: bundle/revoke-owner-refuse-key-that-is-not-a-key]

A reader MUST refuse a key line with a space before the key type with `Key`. [vector: bundle/grants-refuse-key-line-with-a-leading-space]

A reader MUST refuse a key line with a space after its last field with `Key`. [vector: bundle/grants-refuse-key-line-with-a-trailing-space]

A reader MUST refuse a key line with a run of 2 spaces between its fields with `Key`. [vector: bundle/grants-refuse-key-line-with-2-spaces]

A reader MUST refuse a key line whose base64 does not re-encode to the same text, because the unused trailing bits of its last character are not zero, with `Key`. [vector: bundle/grants-refuse-key-line-with-trailing-bits-in-the-base64]

A reader MUST refuse an `ssh-rsa` key line whose integers are not minimally encoded with `Key`. [vector: bundle/grants-refuse-key-line-with-a-non-minimal-rsa-integer]

An `ssh-rsa` modulus MUST be positive, and a reader MUST refuse a key line whose modulus is negative with `Key`. [vector: bundle/grants-refuse-key-line-with-a-negative-rsa-modulus]

An `ssh-rsa` public exponent MUST be odd and from 3 to 2^24-1, and a reader MUST refuse a key line whose exponent is not with `Key`. (no vector: the corpus has no such key; internal/names reads every key line with golang.org/x/crypto/ssh, which refuses it)

The point of an ECDSA key, `sk-ecdsa-sha2-nistp256@openssh.com` included, MUST be in uncompressed form, `04` and then both coordinates at the curve's full length, each below the field prime, and on the curve that its key type names, so the point at infinity is refused whether it is written as `00` or as `04` and zeros, and a reader MUST refuse a key line whose point is not with `Key`. (no vector: the corpus has no such key; internal/names reads every key line with golang.org/x/crypto/ssh, which refuses it)

Each coordinate of an ECDSA point MUST have more bits than half the bit length of its curve's order, and MUST be below the order minus 1, and a reader MUST refuse a key line whose point has a coordinate that breaks either with `Key`. OpenSSH 10.2 and earlier refuse such a point when they load a key, so 1 such key in a KRL or a keys file would stop the host from loading the file. [vector: bundle/grants-refuse-key-line-with-a-small-ecdsa-coordinate]

The application of an `sk-ssh-ed25519@openssh.com` or `sk-ecdsa-sha2-nistp256@openssh.com` key MUST hold no NUL byte, and a reader MUST refuse a key line whose application holds one with `Key`. OpenSSH refuses a key whose application holds a NUL before its last byte, so 1 such key would stop the host from loading the file that it is in. It drops a NUL at the end and writes the key again without it, so the key that it hashes for a KRL would not be the key that the line names. [vector: bundle/grants-refuse-key-line-with-a-nul-at-the-end-of-a-fido-application]

A key line also satisfies these rules.

- It is at most 1,024 bytes, comment included.
- It holds exactly 1 public key and nothing else. It has no options before the key type, and no text after the key other than the comment. A line that holds a certificate is not a key line.
- The key type is `ssh-ed25519`, `sk-ssh-ed25519@openssh.com`, `ecdsa-sha2-nistp256`, `ecdsa-sha2-nistp384`, `ecdsa-sha2-nistp521`, `sk-ecdsa-sha2-nistp256@openssh.com`, or `ssh-rsa` with a modulus of at least 2,048 bits. Every other type is refused, so that OpenSSH on a host can load every key.
- Every byte is printable ASCII, 0x20 to 0x7e, and none is `"` or `,`. A line break would add a line to the file the key is written into, and a quote or a comma would end an option of it.

A key MUST NOT appear twice in a grants document, in 1 field or in 2, so that a key has 1 role. A key and its FIDO twin are the same key for this rule, as sshsig.md defines the identity of a signer. The routine CA, the narrowing key, each admin, read, sync, agent, delegate and emergency key all count. A reader MUST refuse a document that breaks this with `Key`. [vector: bundle/grants-refuse-admin-key-twice]

The `sync_keys` are held to a further rule. Each MUST be an `ecdsa-sha2-nistp384` key, because the coordinator's sync key is a software P-384 key. A reader MUST refuse any other type with `Key`. (no vector: the corpus has no sync key of another type; pkg/bundle's tests cover it)

## Rules a document satisfies on its own

Each rule below reads the document alone. None depends on the host, the time, a list that changes between versions of a host, or another document, which is what makes parsing a function of the signed bytes. The rules that compare 2 documents are in the sections after this one. When a document breaks several rules a reader reports 1 of them, and which one is not part of the contract. Every refusal in this section is `Invalid`, except a refusal of a name's grammar, which is `Name`, and a refusal of a key, which is `Key`.

**The header.** The tenant MUST be a tenant ID, the server MUST be a server name, `version` MUST NOT be 0, `expires` MUST be greater than 0, and `previous`, when present, MUST be a hash. A tenant that is not a tenant ID, or a server that is not a server name, is `Name`. [vector: bundle/grants-refuse-bad-tenant] [vector: bundle/grants-refuse-version-0]

**The admin threshold.** `admin_threshold` MUST be at least 1, at most the number of admin keys, and at most 15. (no vector: the corpus has no threshold case; pkg/bundle's tests cover it)

**The recovery keys.** Each of `recovery_keys` MUST be 1 of `admin_keys` in the same encoding, which is the wire form and never the comment, or it is `Invalid`, and a key MUST NOT appear twice in the list, or it is `Key`. A FIDO twin of an admin key is not that admin key here, because verifiers trust exact encodings. [vector: bundle/grants-accept-recovery-keys] [vector: bundle/grants-refuse-recovery-key-not-admin]

From v0.2 the owner's tool MUST write `recovery_keys` in every grants document whose policy has a recovery key, first documents included. (no vector: a rule of the owner's tool, which the client's tests are to cover)

**The sync fields.** `routine_sync_hours` MUST be at most 8,784, and a document that sets it MUST list at least 1 sync key. Without a sync key no host could verify a sync, and a host delegate would stop signing at the end of its first window (hostdelegate.md, check 12). (no vector: the corpus has no case that breaks this; pkg/bundle's tests cover it)

**The confirm window.** `confirm_by`, when present, MUST be greater than 0. "Delegated documents" says why a delegated document never has it. [vector: bundle/grants-accept-confirm-by]

**The routine CA operator.** `routine_ca_operator`, when present, MUST be `customer`, so that the vendor has 1 spelling. A reader MUST accept a document that writes it. [vector: bundle/grants-accept-customer-run-routine-ca]

**The host certificate.** `host_cert_keep` and `host_cert` MUST NOT both be set. [vector: bundle/grants-refuse-host-cert-and-keep] The host certificate section below gives the rules on `host_cert` itself.

**The routine CA's principals.** A document that has any routine principal, any delegated principal or any bounded line of the routine CA MUST have a `routine_ca`, because such a line renders nothing without it. (no vector: the corpus has no case that breaks this; pkg/bundle's tests cover it)

**The root account and the break-glass account.** The root account is a real, named account other than `root`, which only a certificate from an admin key or a delegate key reaches. The break-glass account is the owner's own account, and carries the emergency keys on a host that has a root account. A document MUST satisfy all of these. (no vector: the corpus has only the accepting case below; pkg/bundle's tests cover each refusal)

- `break_glass_account` is not set without `root_account`.
- When `root_account` is set and `break_glass` lists any key, `break_glass_account` is set too, because root cannot log in on such a host, so a key on it would reach nothing.
- `root_account` and `break_glass_account` are not the same account, and neither is `root`. Each is an account name, and not a reserved name.
- The account that either one names, when the document holds it under `accounts`, has no routine principals and no bounded line of the routine CA, because only an admin or delegate certificate reaches it.

A reader MUST accept a document that sets both accounts correctly. [vector: bundle/grants-accept-root-and-break-glass-account]

**Accounts.** Each key of `accounts` MUST be an account name and not reserved. Each admin principal and routine principal MUST be a principal. Each key of `agents` MUST be an account name and not reserved. (no vector: the corpus has no case that breaks this; pkg/bundle's tests cover it)

**Roles.** Each role name and each `account` MUST be an account name and not reserved. A role's `account` MUST NOT be `root`, the root account or the break-glass account, because a role on one of them would give it to the role's sudo list. Each group MUST be an account name and not reserved. Each run-as user in `sudo_as` MUST be an account name, not reserved, and not `root`, the root account or the break-glass account. Each command MUST be a sudo command. (no vector: the corpus has no case that breaks this; pkg/bundle's tests cover it)

**Delegations.** Each delegation ID MUST be a delegation ID. `quorum` MUST be at least 1, at most the number of keys, and at most 15. `expires` MUST be greater than 0. The scope MUST have at least 1 host and at least 1 kind, every kind MUST be `cert` or `policy`, every host MUST be a host name, and every account MUST be an account name that is not reserved. A scope that has any other field MUST be refused with `UnknownField`, which is how a grants document refuses the agents, commands and lifetime that only the policy document's scope defines. (no vector: the corpus has the delegation of its accepting cases only; pkg/bundle's tests cover each refusal)

**Delegated principals.** Every list in an account's `delegated` map MUST be under the ID of a delegation that the document holds. That delegation MUST have the `policy` kind, MUST name the account in its scope's `accounts`, and MUST name the document's own server in its scope's `hosts`. Every principal in the list MUST be a principal. An owner who narrows a delegation therefore drops what it granted, because a document that keeps the principals is refused. (no vector: the corpus's delegated principal is a valid one; pkg/bundle's tests cover each refusal)

**Bounded lines.** The principal of a bounded line MUST be a principal, its command MUST satisfy the grammar above, and its `from` MUST satisfy the grammar above. A line whose `ca` is `routine` MUST have a routine CA in the document. A line whose `ca` is anything else MUST name a delegation of the document that has the `cert` kind, that names the account in its scope's `accounts`, and that names the document's server in its scope's `hosts`. A line of a delegation on an account that reaches root, as defined below, MUST have a `command`, so that 1 stolen delegate key cannot open a root shell. A bounded line of the routine CA on `root` MUST have a `command`. (no vector: the corpus's bounded line is a valid one; pkg/bundle's tests cover each refusal)

### Accounts that reach root

Some rules depend on whether an account reaches root. The set is computed from the document alone. An account reaches root when it is `root`, when it is `toor`, which is the same user on the BSDs, when it is the root account or the break-glass account, when it is the `account` of a role that has any `sudo` command, or when it is the `account` of a role that has a non-empty `sudo_as` list for a run-as user that itself reaches root. The last rule is transitive, however many steps it takes.

These rules use the set.

- A delegation with the `policy` kind MUST NOT name, in its scope's `accounts`, an account that reaches root, whatever the roles are. A policy delegate holds a quorum of its own and no admin threshold, so root would otherwise be 1 quorum away. A delegation with only the `cert` kind MAY name such an account, the root account included, for the bounded lines of its own CA, which only the owner writes. (no vector: the corpus has no case that breaks this; pkg/bundle's tests cover it)
- When the routine CA is held by the vendor, which is when `routine_ca_operator` is absent, an account that has routine principals or a bounded line of the routine CA MUST NOT reach root. Whoever holds the CA key could otherwise get root, and root comes only from a per-request approval under an admin or delegate CA. A bounded line of the routine CA on any other account is allowed, because it is narrower than a routine principal there: it lets the host hold a routine grant's command and source address even when the CA that forces them is compromised. That holds only while the account has no routine principal and no routine line without a command, either of which lets a certificate with no forced command log in, so the owner's tool warns when it compiles such a mix. A document whose routine CA is held by the customer is not held to this rule. (no vector: the corpus has no case that breaks this; pkg/bundle's tests cover it)

A reader of the document cannot know which accounts the host service created, so the next rules are the host's and not refusals. Whoever runs the routine CA, a host MUST NOT render a routine principal or a bounded line of the routine CA on an account that the host service did not create, except an envelope's lines on `root`, which only a customer-run CA can have. Such an account takes certificates from an admin or delegate key only, as each login is approved. A host MUST also not render a bounded line of a delegation that forces no `command` on such an account, and MUST log it as a danger line, because root reach there can come from what a reader of the document cannot see, such as a setuid file, a file capability, polkit or pam_wheel, so the rule above that a delegation's line on an account that reaches root has a `command` could not hold, and 1 stolen delegate key could open a root shell. A delegation's line that forces a command still renders. (no vector: a rendering rule, which is outside the bytes of a document; internal/host/render's tests cover it)

### Rules the format leaves to other tools

The groups that reach root and the directories that no sudo command may sit in change between versions of a host, so a reader does not check them, and a document is not refused for them. The owner's tool refuses them when it compiles a document. A host MUST refuse a newly granted pair of an account and a group that uses one, meaning a pair that the applied document lacks, and MUST keep an applied grant working. A document that lists such a group is therefore valid for a reader of this specification. (no vector: the list is outside the format, so no corpus case holds it)

Whether a role's account is the server's own is outside the format too, and a host renders no routine line there ("Accounts that reach root"), so a routine grant on it gives the agent nothing on that server. A grant's account on a server is the account of its role in the server's version of the role, or else the global one. Before the owner approves a policy, the owner's tool MUST refuse a routine grant whose `who`, `as` and `on` no routine grant of the head policy has, when every server that the grant covers lists its account in `server_accounts` of the server's latest verified applied-state report (hostreport.md), and the refusal names the grant, the servers, that the account is each server's own and the `ts` of each report, so that the owner can wait for a newer report. It MUST warn instead, naming the grant and each server where it renders nothing, when only some of the servers list the account, and for a grant that the head policy already holds, so that a publish that only removes access, such as dropping a lost device's keys, is never blocked. It MUST also warn, naming the same, for each server whose report can't tell, which is a server with no verified report, a report that lacks the cap `server-accounts`, or one that sets `server_accounts_cut` and lists the account in neither `server_accounts` nor `routine_accounts`. (no vector: a check over a host's report, which no corpus case holds) An account that the server's admin makes after that report is missed, so after apply the owner's tool MUST name each routine grant whose account a later report with the cap `routine-accounts` leaves out of `routine_accounts` on a server that the grant covers, unless that report sets `expired`, whose live generation has no routine line, or lists 64 accounts. (no vector: the same) A refusal widens nothing, and the owner can give the agent access by naming an account that Tilism Access creates.

The list is 1 table of groups for each OS family ("The groups that reach root" below), and it is the same table for the compile and for apply. A group is on it when it reaches root or reads root's credentials, such as `docker` or `shadow`, and a group that only reads logs or the screen, such as `adm`, is not. The compile judges each host by that host's own family and by its roles as the host resolves them, and a host whose family is not known is judged by the groups of every family together. Apply MUST take the family from the platform it runs on and never from a document, and MUST refuse on a family that the table lacks.

A reader does not add the list to the set in "Accounts that reach root", because it never reads the list. Apply MUST do so when it renders lines: it adds each account that holds a pair of a group on the list to the seeds of that set, so that the account counts as reaching root for every rule of the render that uses the set, and the walk carries the rest. A pair that is applied and no longer refused therefore still keeps a delegate from a login with no command on its account. Apply MUST NOT add the seeds when it judges a delegated document, so a delegated document that adds a principal on such an account applies, and the render leaves the principal out with a danger line. (no vector: the list is outside the format; internal/host/render's TestALineThatItsAccountOrItsCAMayNotHaveIsLeftOutAndListed covers the render)

## Version, chain and hash

Grants documents of 1 server form a chain. Each document names the document before it by hash, and carries a version that grows.

The hash of a grants document is the lower-case hexadecimal SHA-256 of the exact bytes that were signed, after the 7 characters `sha256:`. The signatures are not part of the hash, so 2 copies of 1 document that carry different signatures have the same hash. The next document writes this value in `previous`. A revocation record's ID is built the same way, as revocation.md says. [vector: bundle/grants-accept-base]

A host MUST check a document that follows the applied one by the steps below, in this order, and the first step that fails gives the refusal. Each step names its refusal. (no vector: the chain checks need an applied document, which a corpus case cannot hold; pkg/bundle's chain tests cover them, and internal/host/verify's grants table covers step 2)

1. **Scope.** The tenant and the server of the document MUST equal those of the applied document, and a document for another tenant or server is refused with `Scope`.
2. **Replaced.** If the document's hash is on the list of delegated documents that an owner document replaced, it is refused with `Replaced`, whatever else holds after step 1. An apply reports a `Replaced` document as stale, which records no new refusal. The host recorded its hash when an owner document replaced it or a revert undid it, so a sync that sends it again is nothing new.
3. **Replacement.** At the same parent, an owner document beats a delegated one. When the document is an owner document, the applied document is a delegated one, and the document has the same `previous` and the same `version` as the applied document, it replaces the applied document, and step 4 does not apply to it. Step 5 does. This is the only case in which a host takes a document at the applied version. The host MUST record the replaced hash and MUST NOT take that document from a sync again, so that no upload or fetch can bring it back. The one exception is the host's own dead-man revert, which lands the last confirmed document when an armed change goes unconfirmed, and records the reverted document's hash with the replaced ones ("The confirm window", for an owner's window and for the host's login probe).
4. **Version and `previous`.** Every other document satisfies all of the following, in this order, and the first that fails gives the refusal.
   1. Its `version` MUST be greater than the applied one, or the document is `Stale`, and a host drops a stale document without recording a refusal.
   2. Its `previous` MUST equal the hash of the applied document, or the document is `Chain`. A document with a different `previous` at a higher version may follow a document that the host has not reached yet, so the host defers it, as "What a host verifies, in order" says.
   3. Its `version` MUST be at most 1,000 above the applied version for an owner document, and exactly 1 above it for a delegated document, or the document is `Step`.
   4. A delegated document's `version` MUST also be at most 64 above that of the last owner document in the chain before it, or the document is `Step`. Each delegated document moves the version by exactly 1, so this caps a run of delegated documents with no owner document between them at 64. The owner's tool walks a served chain back to its last owner document before it publishes to that server (access#590), and without the cap a longer run would hold the owner's publish to that server with nothing the owner could change. The owner's next document ends the run, whether it follows the last delegated document or replaces it. The rejected alternative, an owner document that replaces a whole run, is another chain rule for every host to implement, while the cap is 1 comparison, and its cost is a refusal that the delegate sees at its 65th document in a row.
5. **Signatures.** An owner document MUST carry signatures from at least `admin_threshold` distinct admin keys of the applied document, where `admin_threshold` is the applied document's value. A delegated document needs no admin signature. A document with too few is refused with `Quorum`. Three more rules apply to an owner document.
   - An owner document that is against the recovery keys of the applied document, which is when a recovery key of the applied document is not one of its own, it has a recovery key that the applied document has not, or its `admin_threshold` differs, MUST also carry a signature by a recovery key of the applied document when the applied document has one, or it is refused with `Quorum`.
   - An owner document with a recovery key after an applied document with none is refused with `Quorum` too, since no recovery key of the applied document can sign it, so only the first document that a host applies designates recovery keys. The keys are compared and the signers counted as policydoc.md, "Recovery keys", compares and counts them, so the grants chain holds the backup as the policy chain does.
   - A host that has reverted to an earlier document keeps the admin threshold of the last document that applied forward as a floor. It counts every quorum of an owner document, a first document's after it enrols again included, against the larger of that floor and the threshold that this step names, but never against more than the number of admin keys that the quorum reads. So a host can refuse with `Quorum` a document that a coordinator stores as the head.

For an owner document, `Quorum` is the last refusal of the chain check and of the first-document check below, so that a refusal with `Quorum` means that every other rule passed. A delegated document's quorum is its delegation's and is not its last rule, so the same does not hold for it. (no vector: the checks need an applied document or an anchor, which a corpus case cannot hold; pkg/bundle's `TestCheckFirstHoldsTheFirstDocumentToTheAnchor` pins, with the row "an expired document and 1 of 2 admin signers", that the count of `CheckFirst` comes after the expiry rule just before it, and `TestCheckChainHoldsADocumentToTheAppliedHeadAndItsOwnerSigners` pins, with the row "a step over 1,000 and 1 of 2 admin signers", that the count of the chain check, which `CheckNext` and `CheckStep` both run, comes after the step rule just before it)

A walk over documents applied in the past, which proves only that each is a lawful successor of the one before, uses the steps above and the checks of "Delegated documents" without the time-bound one, that the delegation has not lapsed, because a grants document carries no signing time. A host that decides whether to apply a document uses the time-bound check as well. (no vector: the checks need an applied document; pkg/bundle's chain tests cover them, with `CheckStep` as the check of the walk and `CheckNext` as the check of a host that decides)

A host MUST check the first document that it applies against the anchor instead, by the steps below, in this order, and the first step that fails gives the refusal. (no vector: the first-document check needs an anchor, which a corpus case cannot hold; pkg/bundle's chain tests cover it)

1. The document MUST be an owner document, which is refused with `Invalid` otherwise.
2. Its tenant and server MUST equal the anchor's, or it is refused with `Scope`.
3. Its `admin_threshold` MUST equal the anchor's threshold, and its `admin_keys`, `break_glass` and `recovery_keys` MUST each be the same set of keys as the anchor's admin keys, break-glass keys and recovery keys, compared by the wire form and never the comment, so that the order and the comments make no difference. Otherwise it is refused with `Scope`, because a document that names other keys belongs to another enrolment than the anchor's, as one for another server does. So a coordinator cannot enrol a host at an older document that names an admin key or a break-glass key that the owner has since removed, which would keep its access after the document expires ("Expiry").
4. Its `version` MUST NOT be below the anchor's lowest version, or it is refused with `Stale`, so that a coordinator cannot enrol a host at an older document that the quorum once signed. The host records this refusal, unlike the drop of a stale next document.
5. Its `expires` MUST be after the host's time high-water mark, or it is refused with `Stale`, so that a host never starts at a document that a later one has had time to supersede. The host records this refusal too.
6. At least the anchor's threshold of the anchor's keys MUST have signed it, counted against the floor that a host which enrols again keeps (step 5 above), or it is refused with `Quorum`.

Its `previous` is not checked, because a host enrols at whatever the head is.

The keys that may sign the next document are those of step 1 of "What a host verifies, in order", whatever the `expires` and `hosts` of a delegation say, since the checks above hold those. The first document has no applied document, so its keys are the anchor's. The signatures that a stored delegated document holds MUST all belong to 1 delegation, so a merge that would mix the signatures of 2 delegations is refused, as a host refuses such a list ("Delegated documents"). (no vector: the rule is about a store of signatures, which a corpus case cannot hold)

A document that is applied moves the host's applied version and hash. A host keeps only what the next check needs of an owner document, which is its hash, its tenant, its server, its version, its `previous`, its admin keys, its `recovery_keys` and its own `admin_threshold`, beside the floor that a revert keeps. The quorum is counted against the larger of the 2 thresholds, and whether a next document is against the recovery keys is decided by the document's own. It also keeps the whole document when the applied document is a delegated one, because a delegated next document is compared with it, and the `version` of the last owner document before it, which the cap on a run of delegated documents reads. It keeps that `version` with each confirmed document that its dead-man revert can land as well, so that a revert to a delegated document restores the run that it was in. A v0.2 coordinator holds no delegated document (proto.md, "The `OwnerService` service"), so the last owner version of its head is the head's own. A coordinator that takes delegated documents (v0.3, access-coordinator#45) keeps that `version` with each document that it holds, because it checks a published document by the same rules (proto.md, `PublishGrants`).

### The confirm window

The owner's window is v0.3 (access#1345). It covers `confirm_by`, rule 1, the paragraph after rule 2 on arming for an owner's window, rule 3, the deadline of rule 5, rule 6, the paragraphs after rule 6, the cap `confirm-state` and push.md, "Confirming a change". A v0.2 host arms a change only for its login probe. It sets no `unconfirmed`, and it confirms or reverts the probe's change in the run that armed it, or in the next run's start after a crash, before that run reports. The parts that the probe reads are v0.2: which documents the probe arms, rule 2's test of a document that extends, all of rule 4, and rule 5's revert, which lands the change's confirmed document and records every document applied since as replaced.

An owner document's `confirm_by` is a dead-man switch for a change that could cut the owner off in a way that the host's own checks miss. A host that arms the change reverts it unless the owner confirms it on that host in time, by the verb of push.md, "Confirming a change", over a connection that shows that the owner can still log in. The time is absolute, and not a span from the apply, so that a host that applies the document late, with nobody there to confirm it, applies it with no window instead of reverting it hours after the publish. A host also arms a change of its own, with no owner's window, while its login probe checks that sshd still takes a login after a change goes live, and a probe that fails reverts that change. The probe arms only a document that rule 2 would arm, one that extends the document that it follows and gains a member or changes the host certificate, so that no revert, by an owner's window or by the probe, gives back access that a document removed. A document that narrows applies with no probe, and a lock-out that it causes is answered by the host's lockout checks before it applies and by the owner's break-glass keys after. A host that keeps these rules writes the cap `confirm-state` in its reports (hostreport.md). (no vector: the rules need an applied document and a clock, which a corpus case cannot hold; internal/host/revert's and internal/host/apply's tests cover them)

1. A host compares `confirm_by` with the later of its clock and its time high-water mark (revocation.md, "Expiry and the clock"), so that a clock set back does not bring a passed `confirm_by` back. The window itself runs on a clock that counts from the host's boot and that setting the wall clock does not move (rules 3 and 5).
2. A document extends the document that it follows, which is the applied document whether the document follows it by `previous` or replaces it, when every field that either document has is the same in both, except for the changes below. An absent list or map counts as an empty one. Any other difference makes it a document that narrows, so a field that this list does not name, a later version's included, costs a change only its window and never brings access back by a revert.
   - `version` and `previous` change, and `confirm_by` appears, changes or goes.
   - `host_cert` and `host_cert_keep` change.
   - The document's `expires`, or a delegation's, moves later.
   - A list or map whose members each grant access gains members and keeps every member that it had: `admin_keys`, `break_glass`, `agents` and an agent's `keys`, `accounts` and an account's `admin_principals`, `routine_principals`, `bounded` and `delegated`, `roles` and a role's `sudo`, `sudo_as` and each array of `sudo_as`, each array of an account's `delegated`, and `delegations`. A role's `groups` is not among them, because a group can restrict on a host that matches by group, and a gained role that has `groups` narrows too, because a host merges roles by account and so can put an account that exists in the group. A map's members are matched by name, and a member that both documents have is held to these rules field by field, so an account that gains a routine principal still extends. A list's members are compared whole, so a bounded line whose `command` or `from` changed is a member gone and another added, and the document narrows. A gained bounded line with the `ca` and `principal` of a kept line, or kept bounded lines in another order, also narrows, because sshd takes the first line that matches. Every other list that this item names is a set here, so its order is not compared, and a list that it does not name is compared in order.

   A host that applies an owner document with `confirm_by` at least 120 seconds after the time of rule 1, other than the first document that it applies, MUST arm the change when the document extends the document that it follows and gains a member or changes `host_cert` or `host_cert_keep`, and MUST NOT arm any other document for an owner's window. A document that narrows is never armed, whatever else it does, because its revert would give back the access that it removed, so a `confirm_by` that a compromised tool adds to a document that drops a key and adds another can't bring the dropped key back. A document that only moves an end of access later never arms. A host applies a document whose `confirm_by` is closer than 120 seconds, or past, with no owner's window, so that a delivery timed close to `confirm_by` cannot revert a change before anyone could confirm it.
3. The window's span is the earlier of 3,600 seconds and `confirm_by` less the time of rule 1 when the host arms the change. At the arm the host keeps the span, the reading of its boot clock, which keeps counting through a suspend, and the identity of its boot, such as Linux's boot ID. A document that extends the document that it follows and gains a member or changes the host certificate joins a waiting owner's window, unless rule 4 makes it wait, whether or not it has a `confirm_by` of its own. The change keeps its confirmed document and its deadline, and the joining document's own `confirm_by` is not read, so that no chain of widenings holds a narrowing back for more than 1 hour. A change holds at most 64 documents, and a host defers a document that would be the 65th, as rule 4 says.
4. While sshd has not read an armed change, whatever armed it, or while the host's login probe holds a change, every grants document waits and joins nothing. Otherwise, while a change is armed, a host defers every document that it would not join to the change. After a confirmation it applies the deferred documents in order. After a revert it applies a deferred document only when the document still follows the applied one by the chain checks above, so a document that the owner built on a reverted one never applies, and the owner's tool builds the next document on the confirmed document that the host's report names. Revocation records never wait.
5. The deadline has passed once the host's boot clock has advanced by the span since the arm, or once the host has booted again since the arm, which a changed boot identity shows, so that no setting of the wall clock holds a revert off and no reboot starts the window over. A host that reboots while a change waits therefore reverts it, and so does a host that cannot read its boot identity or whose boot clock reads below its reading at the arm. When the deadline passes before the owner confirms, the host reverts. It lands the change's confirmed document and records the hash of every document applied since as replaced (step 3 of the chain checks above), and every other revert of the change lands that document too. A confirmation after the deadline confirms nothing.
6. While a host holds an armed change, whether an owner's window or its login probe armed it, every applied-state report that it writes MUST set `unconfirmed` (hostreport.md), a report that it seals again with a fresh `ts` included, and the host takes the armed change and the applied document that the report names from 1 consistent reading of its state. A host that cannot read whether it holds an armed change sets `unconfirmed` too.

So a report that has the cap `confirm-state` and sets neither `unconfirmed` nor `rolled_back` names a document that the host has confirmed, and every later revert lands that document or a newer one (rules 3 and 5). A tool that reads reports to learn that no revert can undo a document, as `tlmaccess key remove` does (signer.md, "Removing the old key"), relies on that and reads no time.

The owner's tool MUST write `confirm_by` only when the owner asks for a window for that publish, at most 3,600 seconds after it signs the document, and only in a document for a server whose host's latest verified report has the cap `confirm-state`, since a v0.2 host arms no window for it and an older host refuses it as unknown, which would hold every later document behind that refusal. It MUST NOT write `confirm_by` in a document that narrows by rule 2, because the revert would give back what the document removed; such a publish takes no window, and the tool says so and names publishing the narrowing on its own first. (no vector: rules of the owner's tool, which the client's tests are to cover)

## Delegated documents

No tool signs or uploads a delegated grants document before v0.3, because the delegated approver and `Cosign` are v0.3 (access-coordinator#45, "The ApproverService schema" in proto.md).

A delegate signs a delegated grants document in the namespace `tlmaccess-grants-delegated`. A host that is given one checks it against the applied document, which may be an owner's or an earlier delegated one, because a delegate's document may follow another delegate's and the delegations do not change between them. The host holds the document to the chain rules above, and to the rules below.

The delegation is the one whose keys signed the document. Every signer MUST be a key of the same delegation of the applied document, and at least that delegation's `quorum` of distinct keys MUST have signed. Keys are compared by their encoding, so a signer that only shares a secret with a delegate key, such as its FIDO twin, is no delegate key. The host MUST NOT take the delegation's ID from the caller, so that the caller cannot name a wider delegation than the signers'. A document that fails this is refused with `Invalid`. (no vector: the delegated check needs an applied document, which a corpus case cannot hold; pkg/bundle's delegated tests cover each refusal)

The delegation MUST hold the `policy` kind, MUST NOT have lapsed, which means the host's time high-water mark MUST be before its `expires`, and MUST name the document's server in its `hosts`. The time is the host's high-water mark, which revocation.md defines, and not its wall clock, so that turning the clock back does not revive a lapsed delegation. (no vector: the delegated check needs an applied document and a clock; pkg/bundle's delegated tests cover each refusal)

A delegated document MUST change nothing but `accounts`, `version` and `previous`. Every other field but `confirm_by` MUST equal the applied document's, `expires` included. A delegated document MUST NOT have `confirm_by`, and a reader MUST refuse one that has it with `Invalid` on its own, because only the owner confirms a change and a delegate could otherwise arm a revert that the owner never asked for. [vector: bundle/grants-delegated-refuse-confirm-by] A delegated document that changed `expires` could shorten it, and a host drops every delegated line when the document expires, so it could drop the lines of the delegations outside its scope. The rule is written as what a delegate may change, so a field that a later version adds is out of the delegate's reach until the format says otherwise. (no vector: the delegated check needs an applied document; pkg/bundle's delegated tests cover it)

Within `accounts`, a delegate MAY change or create an account only if its scope names the account. (no vector: the check needs an applied document; pkg/bundle's delegated tests cover it) In such an account, a delegate does the following.

- MAY add the principal `<account>@<server>`, for the document's own server and no other, to the account's `delegated` list under its own delegation ID. It MUST NOT add a principal to `routine_principals`, which is the owner's. (no vector: the check needs an applied document; pkg/bundle's delegated tests cover it)
- MAY remove routine principals, principals in its own `delegated` list, and bounded lines whose `ca` is its own delegation ID. (no vector: the check needs an applied document; pkg/bundle's delegated tests cover it)
- MAY remove an account, when the account is in its scope, has no admin principals, has no bounded line of another CA, and has no `delegated` list of another delegation. (no vector: the check needs an applied document; pkg/bundle's delegated tests cover it)
- MUST NOT add a bounded line, change an admin principal, change another delegation's `delegated` list, remove another delegation's bounded line, or change an account outside its scope. (no vector: the check needs an applied document; pkg/bundle's delegated tests cover it)

The version of a delegated document, and the replacement of one by an owner document at the same parent, are held by steps 3 and 4 of the chain checks in "Version, chain and hash". After a replacement the delegate's tool issues its grant again if it still applies.

### What a delegate's principals grant

A principal in an account's `delegated` list grants access only while the document holds that delegation and the delegation has not expired. A delegation that has lapsed takes back what it granted, and one that the owner renews has it again. A host MUST compute the routine principals of an account at a time as follows, with the time the host's high-water mark. (no vector: the computation needs a clock, which a corpus case cannot hold; pkg/bundle's tests cover it)

1. Start with the account's `routine_principals`, each with no end of its own.
2. For each entry of the account's `delegated` map, look up the delegation by its ID. When the document does not hold it, or when the time is at or after the smaller of the delegation's `expires` and the document's `expires`, skip it. Otherwise add each of its principals, with that smaller value as its end.
3. A principal that is listed more than once appears once. It has no end if the owner listed it, and otherwise the latest end among the delegations that listed it.

The result is the list of the principals that a routine certificate may name for that account at that time. A host that renders the principal MUST write the end, 1 hour early, as the `expiry-time` of the line, so that sshd drops it on time even if the host has stopped, and MUST write the document's `expires` for a principal that has no end. An early end only closes access sooner, and it covers a local time that a clock change repeats. An account that the document does not hold has none. (no vector: a rendering rule, which is outside the bytes of a document)

## Host certificates

A grants document may carry the server's host certificate, so that clients that trust the owner's CA trust the server's host key. The field `host_cert` holds 1 OpenSSH host certificate in the form `authorized_keys` writes it. The fields of the certificate that the owner's device signs are in signer.md, under "The host certificate".

A reader MUST refuse a `host_cert` that is not exactly 1 host certificate, with `Key`. A host certificate line has the same spelling as a key line, with a host certificate type in place of the key type, and it is held to the same rules on spaces, base64 and printable text. A line is not exactly 1 host certificate when it is a user certificate, or has options before the certificate type, text after the certificate other than its comment, a character outside printable ASCII, a `"` or a `,`. [vector: bundle/grants-refuse-host-cert-that-is-a-user-cert]

The key that the certificate certifies is held to the key types and the rules for an `ssh-rsa` key that a key line has, so a reader MUST refuse a host certificate for a key of another type, for an RSA key of fewer than 2,048 bits, or for an RSA key whose modulus is not positive, with `Key`. (no vector: the corpus has no host certificate for such a key; pkg/bundle's tests cover it)

A reader MUST accept a document that holds such a certificate. [vector: bundle/grants-accept-host-cert]

A device that can certify no host key sends `host_cert_keep` instead of a certificate. It tells the host to keep serving the certificate it has. A reader MUST accept `host_cert_keep` alone. [vector: bundle/grants-accept-host-cert-keep] A reader MUST refuse a document that has both fields with `Invalid`, as "Rules a document satisfies on its own", "The host certificate", says. [vector: bundle/grants-refuse-host-cert-and-keep]

The reader checks the shape of the line and the type of the certified key, and nothing else. It does not verify the certificate's signature, its validity period, its principals or the key that signed it. The signature on the document already authorises the bytes, and the host check below catches a broken certificate before clients do.

Before a host serves the certificate of a document it applies, it MUST check that the certificate certifies the host's own host key, that it verifies under 1 of the document's `admin_keys`, and that the host's time mark is inside its validity period. A certificate that `host_cert_keep` keeps is checked again in the same way under the document that keeps it, and one that fails is served no longer. When a check of a new certificate fails, the host MUST keep serving the certificate it already has. (no vector: a host-only check that needs the host's own key)

## Expiry

`expires` is the time from which the document stops granting routine and delegated access. A host whose time high-water mark is at or after `expires` swaps in a generation without the routine and delegated CA lines, with the admin and break-glass access untouched, and from v0.2 sets `expired` in its reports (hostreport.md). The next valid document restores them. A delegate's principals end at the smaller of the delegation's `expires` and the document's `expires`, as the section above says. A host MUST NOT read an expired document as invalid, since only the access that expiry takes away changes. (no vector: expiry depends on a clock and on rendering, which a corpus case cannot hold)

## Refusals

Each row is the reason code of a refusal, which is the name of the sentinel error without its `Err` prefix, and it is what a corpus case writes in `reason`. The refusals of the decoder are in canonical-form.md and the refusals of revocation records are in revocation.md. Here are those that a grants document or the chain can give.

| Reason | When a host gives it |
|---|---|
| `UnknownNamespace` | A verified message is in a namespace this specification has no object for. |
| `Name` | A name, a principal, a command or an address is outside its grammar, or is reserved. |
| `Key` | A key line is not exactly 1 public key of an accepted type, a host certificate is not exactly 1 host certificate, or 1 key is in 2 places of a document. |
| `Invalid` | A document is well formed and breaks a rule of the format, such as a threshold above the number of admin keys, a version of 0, a `previous` that is not a hash, a bounded line of a CA that signs no certificates, or an account that reaches root under a vendor-run CA. A chain check also gives it for a first document that is not an owner's and for a delegated document that its delegation may not make. |
| `Scope` | A document is for another tenant or server than the applied document or the anchor, or a first document names other admin keys, another `admin_threshold`, other break-glass keys or other recovery keys than the anchor. |
| `Quorum` | An owner document has fewer than `admin_threshold` distinct signatures from the applied admin keys, or a first document has fewer than the anchor's threshold. A coordinator also gives it for an owner document on an ancestor of the head that meets every other condition of the head rule and has fewer than `admin_threshold` distinct signatures from the head's admin keys (`proto.md`, `PublishGrants`). |
| `Stale` | A document's version is at or below the applied version, which a host drops without recording a refusal, or a first document's version is below the anchor's lowest version or its `expires` is at or before the host's time high-water mark, which a host refuses and records. |
| `Chain` | A document's `previous` is not the applied hash, at a version above the applied one. A host defers it. A coordinator gives it for an uploaded document whose `previous` it does not store, for an owner document whose `previous` is a stored document off the path to the head, and for an owner document on an ancestor of the head that the head rule does not admit for a reason other than the head's quorum (`proto.md`, `PublishGrants`). The owner's tool then fetches the head and the host's report before it publishes again. |
| `Step` | A document follows the applied one but moves its version by more than its signer may. |
| `Replaced` | A delegated document was replaced by an owner document, and a host never applies it again. |

## The groups that reach root

| Family | Groups |
|---|---|
| `linux` | `sudo`, `wheel`, `admin`, `root`, `shadow`, `docker`, `dockerroot`, `lxd`, `incus`, `incus-admin`, `microk8s`, `snap_microk8s`, `libvirt`, `libvirtd`, `libvirt-qemu`, `disk`, `kmem`, `staff`, `src`, `input` |
| `freebsd` | `wheel`, `kmem`, `operator` |

A family is the OS name that the host's platform gives. A change to the table is a change to this file. (no vector: the list is outside the format, so no corpus case holds it)


## Evolving the format

A reader refuses a field that it does not know, so an older host refuses a grants document that holds a new field, and every later document of that server's chain waits behind the refused one. The owner's tool MUST therefore write a field, or a value of a checked field, that a later version adds only in a document for a server whose host's latest verified report holds the cap that hostreport.md pairs with it, as `confirm_by` waits on `confirm-state` ("The confirm window"). A change that a cap can't gate, such as a new reading of a field that already exists, is a new namespace or a new chain, and never a new reading of old bytes. (no vector: a rule of the owner's tool, which the client's tests are to cover)

## Security considerations

This file assumes a hostile coordinator, a hostile network, a delegate whose keys are stolen, and a vendor whose routine CA key is compromised. It does not assume that a quorum of the owner's admin keys is hostile.

A coordinator or a network can withhold, replay, reorder and substitute documents, and it cannot sign one. A host verifies a signature, in its namespace and under the keys that the namespace selects, before it parses anything ("Signed objects and namespaces", "What a host verifies, in order"). The chain checks ("Version, chain and hash") refuse or defer a document for another tenant or server, an old version, a step above the cap, another predecessor, a delegated document that an owner document replaced, and a first document below the anchor's lowest version, expired by the host's time high-water mark, or naming other admin, break-glass or recovery keys or another threshold than the anchor. So a coordinator that keeps an old document the quorum once signed cannot use it to give a new host a key that the owner has since removed. A key and its FIDO twin count once, so 1 secret cannot fill 2 places in a quorum (sshsig.md, "Verifying a list of signatures").

A delegate whose keys are stolen can act only within its delegation's scope ("Delegated documents"). A delegated document changes nothing but `accounts`, `version` and `previous`, and adds no routine principal ("Delegated documents"). A `policy` delegation cannot name an account that reaches root ("Accounts that reach root"). The delegation lapses by the host's time high-water mark, so setting the clock back does not revive it ("Delegated documents"). A routine CA that the vendor holds cannot get root ("Accounts that reach root"), and a host writes the routine CA's lines with `restrict,pty` ("The account object").

The owner's window and the host's login probe answer a change that cuts the owner off ("The confirm window"). They arm only a document that extends the one it follows, so a revert never gives back access that a document removed ("The confirm window", rule 2). Names, key lines and commands are written into files that sshd and sudo read line by line, and the grammars refuse the syntax characters of a name, a principal and a command, and the line breaks, quotes and commas of a key line ("Grammars"). A key line's comment is otherwise free text.

What remains open is this. A coordinator that withholds documents holds a host at the document it has applied. Routine and delegated access then end at `expires` ("Expiry"), while admin and break-glass access stay. A quorum of admin keys can sign any document that this file allows, and only the host's lockout checks and the owner's break-glass keys answer a lock-out that the confirm window does not arm. A reader cannot judge the rules that depend on the host, such as which accounts the host service created and which groups reach root, so a document that this file accepts can still be refused or rendered in part by a host ("Accounts that reach root", "Rules the format leaves to other tools").
