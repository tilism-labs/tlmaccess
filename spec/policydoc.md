# The policy document

The policy document is the owner's statement, for one tenant, of which servers exist, which agents act for the owner, what each agent may get on which servers, and which keys vouch for all of it. The owner's command line tool builds it, an administrator signs it, and the coordinator, the routine certificate authority (CA), the approver and every signer read it. Servers never read it. A server applies a grants document, which the owner's tool compiles from the policy document and signs separately, and which is specified in bundle.md.

This file is the reference for building a second reader of the policy document. It says how a policy document is signed and verified, what every field means and how it is limited, which rules a document satisfies on its own, which rules compare 2 documents, and the 3 lookups that every consumer shares.

A policy document is canonical JSON as canonical-form.md defines it, followed by a detached SSHSIG signature as sshsig.md defines it. This file does not restate either format.

## Signing and verification

A policy document is signed in the SSHSIG namespace `tlmaccess-policy`. The namespace names the signer's role, which is the admin keys of the head, so a reader knows which keys may have signed before it parses anything. A document signed in any other namespace is not a policy document. A reader MUST refuse a message that was verified in another namespace. [vector: policydoc/policy-refuse-other-namespace]

The signed bytes are the canonical JSON of the document, exactly as the decoder accepts them. The hash that the next document names as its `previous` is the lower-case hexadecimal SHA-256 of those same bytes, written after the prefix `sha256:`. The signature is not part of the hash. [vector: policydoc/policy-accept-second-version]

A consumer reads a policy document in 4 steps, in this order.

1. It verifies the SSHSIG signature over the raw bytes in the namespace `tlmaccess-policy`, with a set of trusted keys and at least 1 signature. The trusted set is the admin keys of the head, which is the document the new one follows. For a tenant's first document there is no head, and the trusted set is whatever the consumer pinned when it enrolled the tenant, called the anchor. No byte of the document is parsed before this step succeeds.
2. It parses the verified bytes with the rules of this file that read the document alone. This step needs the bytes and nothing else, so it gives the same answer on every machine at every time.
3. It verifies the signatures again under the head's and the document's admin keys together, by the admission rule of "The chain and the quorum", or under the anchor's and the document's for a first document, and checks the parsed document against the head or the anchor. This step checks the tenant, the chain of versions and hashes, the expiry and the number of distinct admin keys that signed, except that a reader that follows the chain does not check the expiry of a version it crosses ("Following the chain").
4. It applies the lookups at the end of this file to answer a request.

A reader MUST NOT parse a policy document before the signature over its bytes has been verified. (no vector: an order of operations in the consumer, which a corpus case cannot show; pkg/policydoc's API takes only verified bytes)

An unsigned policy document, which the owner's tool reads for display and editing, is parsed with the same decoder and the same rules as a signed one. A reader MUST NOT apply any chain, quorum or lookup rule to a document whose signature was not verified. (no vector: a property of the API that takes only verified bytes, which pkg/policydoc's tests cover)

## Reading a document

### Limits of the decoder

The decoder reads the whole document before any rule of this file runs, so a document that is not canonical is refused as not canonical even when it also breaks a rule. These limits apply to a policy document, and they apply to signed input too, because a signer can be hostile.

| Limit | Value |
|---|---|
| Size of the document | 4 MiB (4,194,304 bytes) |
| Nesting depth of objects and arrays | 8 |
| Length of an object key, as written | 64 bytes |
| Length of a string, as written, escapes included | 8,192 bytes |
| Entries in any array or object | 4,096, or the cap of the field when that is lower |
| Values in the whole document | 512,000 |
| Memory the decoder may charge for what it builds | 32 MiB, by the charging rule of canonical-form.md |

A reader MUST refuse a document that exceeds any of these limits, and the refusal is `Limit`. (no vector: the corpus holds 2 cases for `Limit`, which exceed the cap on an array and the cap on a string, and the limits of the decoder are canonical-form.md's; internal/canon's decoder tests cover them)

A reader MUST refuse an array or object that has more entries than the cap that the field tables below give for its field. The corpus case has 5 sync keys where the cap is 4. [vector: policydoc/policy-refuse-over-a-cap]

A field marked optional is absent from the canonical form when it is empty: an empty string, an empty array, an empty object, `false`, or the number 0. A reader MUST refuse a document that writes an optional field with its empty value. (no vector: the corpus's not-canonical case adds whitespace and not an empty optional field; canonical-form.md owns the rule and internal/canon's decoder tests cover it)

A reader MUST refuse a document that lacks a field marked required. An array or object that is required may be empty, and is then written as `[]` or `{}`. [vector: policydoc/policy-refuse-missing-field]

A reader MUST refuse a key that no field of its object has, including a known name in another letter case. [vector: policydoc/policy-refuse-unknown-field]

A reader MUST refuse a value of the wrong JSON type for its field, and `null` is the wrong type for every field. [vector: policydoc/policy-refuse-wrong-type]

A reader MUST refuse an object that writes one key twice. [vector: policydoc/policy-refuse-duplicate-key]

Objects with fixed fields are written with their keys in the order canonical-form.md gives. Objects whose keys are names, such as `hosts`, `agents`, `roles`, `delegations` and the `sudo_as` object of a role, are written with their keys sorted by UTF-16 code units and with no key twice. Numbers are plain integers that never exceed 2^53 - 1. All times are Unix times in seconds, and all durations are whole seconds.

### Grammars

Every rule below refers to these grammars. Each is a byte-level rule, not a Unicode one, and each refuses a control character because the names end up in files that other programs read line by line.

| Grammar | Rule |
|---|---|
| Host name | At most 64 bytes. Dot-separated labels of ASCII letters, digits and hyphens. No label is empty, none exceeds 63 bytes, and none starts or ends with a hyphen. Upper-case letters are allowed. The last label is not all digits and does not start with `0x` or `0X`, so that no resolver can read the name as an IPv4 address in another notation, such as `10.0.0.01`, `010.0.0.1`, `167772161` or `0X0A000001`. So an IP address is never a host name, and a host gives its addresses in `addrs`. |
| Lower-case host name | A host name with no upper-case letter. |
| Account name | `[a-z_][a-z0-9_-]{0,31}`. The same grammar names accounts, groups, roles, agents, admin key labels and run-as users. |
| Delegation ID | An account name that does not start with an underscore and is not the word `routine`. |
| Printable text | Bytes 0x20 to 0x7e only. |
| Command | 1 to 200 bytes of printable text. |
| Hash | The text `sha256:` followed by exactly 64 lower-case hexadecimal digits. |
| Address | An IPv4 or IPv6 address in the single spelling that a standard textual printer writes: no zone, no leading zeros, lower-case hexadecimal, compressed IPv6, and no IPv4-mapped IPv6 form. |
| Target | A user, then exactly 1 `@`, then a host. The user is an account name, and the host is a lower-case host name or an address. A host is never bracketed and carries no zone or port, so every reader splits a target the same way. The first byte can never be a hyphen, so a target is never read as an option. |
| From list | 1 to 200 bytes. A comma-separated list in which each item is an address, or a prefix in `address/length` form. A prefix is written in its one spelling, has its host bits clear, is not an IPv4-mapped IPv6 prefix, and is never of the full length of its address family. A single host is therefore a bare address and never a prefix of 32 or 128 bits. |
| Reserved name | One of `toor`, `tlmaccess-probe`, `tlmaccess`, `_tlmaccess`, `sync`, `shutdown`, `halt`, `operator`. |

### Key lines

Every key field of a policy document holds an OpenSSH public key line, as it appears in an `authorized_keys` file, under these rules.

- The line is at most 1,024 bytes, comment included.
- It has exactly 1 spelling: the key type, 1 space and the base64 of the key, and optionally 1 more space and a comment. The base64 uses the standard alphabet with padding, and it is the text that encoding the decoded bytes writes, so the unused trailing bits of its last character are zero. The comment is not empty, and it neither starts nor ends with a space. The line has no space before the key type or after the last field, no run of 2 spaces and no tab. An `ssh-rsa` key writes its public exponent and its modulus as minimal integers. The cases that break the spelling are listed under key lines in bundle.md.
- It holds exactly 1 public key, with no options and no text after the key. A comment after the key is part of the line.
- It is not a certificate. A key slot names a key, and the same key written as a certificate would sit in 2 roles under 2 names.
- The key type is `ssh-ed25519`, `sk-ssh-ed25519@openssh.com`, `ecdsa-sha2-nistp256`, `ecdsa-sha2-nistp384`, `ecdsa-sha2-nistp521`, `sk-ecdsa-sha2-nistp256@openssh.com` or `ssh-rsa`, and an RSA modulus has at least 2,048 bits.
- Its key values are those of bundle.md's "Key lines": an RSA public exponent is odd and from 3 to 2^24-1, and an ECDSA point is uncompressed and on its key type's curve.
- The whole line is printable text with no double quote and no comma. A line break therefore makes the line invalid, which matters because some parsers skip a line that does not parse and read the next one.

A reader MUST refuse a key field that does not satisfy these rules, and the refusal is `Key`. [vector: bundle/revoke-owner-refuse-key-that-is-not-a-key] The corpus case is in the bundle family, because both documents read a key line with the same code.

A key and its FIDO twin are 1 key. The twin of an `ssh-ed25519` key is the `sk-ssh-ed25519@openssh.com` key with the same public point, and the twin of an `ecdsa-sha2-nistp256` key is the `sk-ecdsa-sha2-nistp256@openssh.com` key with the same curve and point. Whoever holds the secret of one can sign as the other. Two keys with the same identity therefore count as 1 key everywhere this file says a key may appear once, and everywhere it counts signers. The identity of a key is its type family, its curve where it has one, and its public point. The application string of a FIDO key is not part of the identity. A key of any other type is its own identity. (no vector: the corpus case for a repeated key uses the same encoding twice and not a FIDO twin; pkg/policydoc's tests cover the twin rule)

### The policy object

The top-level object is the policy document. Each field below is written under the name in the first column.

| Field | Type | Required | Limits | Meaning, and what absent means |
|---|---|---|---|---|
| `tenant` | string | required | Tenant ID | The tenant ID of the tenant the document is for (README.md, "Terms"). Every document of 1 chain has the same tenant. |
| `version` | unsigned integer | required | 1 to 2^53 - 1 | The position in the chain. The first document is version 1, and each later document is exactly 1 more than the one it follows. |
| `previous` | string | optional | Hash | The hash of the document this one follows. Version 1 has none and every later version has one. |
| `expires` | integer | required | Greater than 0 and at most 253,402,300,799 (9999-12-31T23:59:59Z) | The Unix time after which no service accepts the document. The cap is the last second that an RFC 3339 time can spell, with its 4 digits for the year, so a time in the document can always be written as RFC 3339. [vector: policydoc/policy-refuse-expires-over-cap] |
| `admin_keys` | array of admin key objects | required | At most 16 | The keys that sign policy documents and the grants documents of every server. The array is never empty, because the threshold below needs at least 1 key. |
| `admin_threshold` | unsigned integer | required | 1 to the number of admin keys, and at most 15 | The number of distinct admin keys that a change needs to be signed by, when "How many signatures a change needs" holds the change to the threshold. The limit of 15 exists because a signed object carries at most 16 signatures. |
| `read_keys` | array of read key objects | optional | At most 16 | The owner's read keys, 1 for each device. A read key signs read tokens and device invites, and revokes an agent, without a touch. Absent means no read keys. |
| `routine_ca` | string | optional | Key line | The key whose certificates the routine grants trust. Absent means the document names no routine CA. |
| `routine_ca_operator` | string | optional | The value `customer` | Who holds the private half of the routine CA. Absent means the vendor holds it. `customer` means the owner does. No other value is written. |
| `ca_host` | CA host object | optional | See the object | The machine that runs a customer's routine CA, or the hosted CA under the reserved CA host name of hostedca.md. Absent means none is named. |
| `narrowing_key` | string | optional | Key line | The key that signs the coordinator's narrowing revocations. Absent means there is none. |
| `sync_keys` | array of strings | optional | At most 4, each an `ecdsa-sha2-nistp384` key line | The coordinator's keys for the sync proof. Absent means no sync keys. |
| `routine_sync_hours` | unsigned integer | optional | 1 to 8,784 (366 days), and only with at least 1 sync key | The hours of the window of syncproof.md, "When a host counts as synced", which check 12 of hostdelegate.md reads before a host delegate signs. It ends no access: a host keeps its routine CA line until the grants document's `expires`. Absent means a host delegate signs with no verified sync. |
| `break_glass` | array of strings | optional | At most 16, each a key line | The emergency keys the owner keeps offline. Absent means none. |
| `revoked_host_keys` | array of strings | optional | At most 1,024, each a key line that is not a FIDO key | Host keys that no device trusts for any server, such as a stolen one ("Revoked host keys"). Absent means none. |
| `hosts` | object of host objects, by host name | required | At most 4,096 | The servers of the tenant. The object may be empty. |
| `agents` | object of agent objects, by agent name | optional | At most 256 | The owner's agents. Absent means none. |
| `roles` | object of role objects, by role name | optional | At most 128 | The roles a routine grant may name. Absent means none. |
| `grants` | array of grant objects | optional | At most 4,096 | Who may get what, where. Absent means no grants. |
| `delegations` | object of delegation objects, by delegation ID | optional | At most 64 | Delegates, which are keys that sign within a scope. Absent means none. |
| `services` | services object | optional | See the object | Where the coordinator, the routine CA and the console are, and what pins the first 2 services' certificates. Absent means none is named. |

A smallest document that satisfies every rule is a first document with 1 admin key and no host, agent, CA or service. It is written on 1 line with no whitespace. The key line here is the corpus's `ed25519` test key.

```
{"admin_keys":[{"key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBG3c9B02GKG5KwL91+XmbQZXmD7Oidj0C2I6UMoiCqV testvectors-ed25519","kind":"software","label":"laptop"}],"admin_threshold":1,"expires":2000000000,"hosts":{},"tenant":"0b1f4c9e-7a3d-4e52-9c86-3d2a1f0e5b74","version":1}
```

The corpus case `policy-accept-base` writes every field of the format at least once, except 4 that other cases write or that the corpus lacks. These are the `seal_key` of a read key, which is newer than the corpus (no vector: pkg/policydoc's tests write it), the `host` of a delegation, which `policy-accept-host-delegation` writes, `revoked_host_keys`, which `policy-accept-revoked-host-keys` writes, and the `console_url` of the services object, which `policy-accept-console-url` writes. The case `policy-accept-second-version` is the same document at version 2 with a `previous`. A reader MUST accept both. [vector: policydoc/policy-accept-base] [vector: policydoc/policy-accept-second-version]

### The admin key object

An admin key is a key with the owner's name for it.

| Field | Type | Required | Limits | Meaning, and what absent means |
|---|---|---|---|---|
| `key` | string | required | Key line | The public key. |
| `label` | string | required | Account name, and unique among the admin keys | The owner's name for the key, such as the device that holds it. |
| `kind` | string | required | One of `se`, `sk`, `software`, `recovery`, `device` | How the key is held. `se` is a Secure Enclave key, `sk` a FIDO key and `software` a key in a file. `recovery` is a recovery key, whatever its storage ("Recovery keys"), which is a FIDO key with its key handle document or a software key in the file of `recoverykey.md`. `device` is another owner device's key whose signer this device does not know. Every kind but `recovery` is what the owner's tool recorded from the signer's own report, which nothing verifies, so a check, a gate or a decision MUST NOT treat it as true. The 1 exception takes trust away and never grants it. A key of kind `software` is not a closing key (`signin.md`, "What a closure needs"), so a signer that reports its storage wrongly can make its key count for less, never for more. `recovery` is no claim about storage: it is the owner's signed designation of the key's role, and the rules of "Recovery keys" read it. A change of an admin key's kind is still a change of the admin keys, which a signer shows the owner, so it needs the head's threshold as any other change of them does. |

### The read key object

A read key is the key of 1 owner device that signs read tokens and revokes agents.

| Field | Type | Required | Limits | Meaning, and what absent means |
|---|---|---|---|---|
| `key` | string | required | An `ecdsa-sha2-nistp384` or `ecdsa-sha2-nistp256` key line | The public key. A read key signs without a touch, so a FIDO key is refused. A software read key is P-384, and P-256 is allowed because the Secure Enclave holds only P-256 keys. |
| `device` | string | required | The `label` of an admin key, and at most 1 read key for each device | The device that holds the key. |
| `seal_key` | string | optional | 88 bytes, the standard padded base64 of an uncompressed P-256 point of 65 bytes, other than the point at infinity, no 2 read keys with 1 seal key, and no seal key that is the point of a P-256 key of any field, a FIDO `sk-ecdsa-sha2-nistp256@openssh.com` key included | The device's key that the owner device that makes an invite seals this device's reveal nonce to (agentdoc.md, "The seal"). The device holds its private half, in a TPM or the Secure Enclave where it has one. Absent means that the device opens no seal. The owner's tool always writes one, and the field is optional so that a device that holds none still has a read key. A `seal_key` MUST NOT be the point of a P-256 key of any field, a FIDO `sk-ecdsa-sha2-nistp256@openssh.com` key included, so that no key both signs and opens seals. (no vector: not a corpus case; pkg/policydoc's validation table covers it) |

### The CA host object

The CA host names the machine that runs a customer's routine CA and the key that machine signs its read and call tokens with when it calls `CAService` (readauth.md, and proto.md, `CAService`). A CA host whose `name` is `tlmaccess-hosted-ca`, the reserved CA host name of hostedca.md, names the hosted CA, and its `relay_key` is the vendor relay key. No server takes that name (rule 7).

| Field | Type | Required | Limits | Meaning, and what absent means |
|---|---|---|---|---|
| `name` | string | required | Host name | The machine that runs the routine CA. |
| `relay_key` | string | required | Key line | The key that the machine signs its tokens to `CAService` with. |

The `ca_host` field of the policy object is optional, and it is absent when both fields would be empty. A present `ca_host` that writes both fields empty is not canonical. Rule 6 of "Rules a document satisfies on its own" holds the other limits: a present `ca_host` that writes either field empty breaks a rule of the format, and a document that has a `ca_host` has a `routine_ca`.

### The host object

A host is what the owner's device needs to compile a server's grants document and to reach the server.

| Field | Type | Required | Limits | Meaning, and what absent means |
|---|---|---|---|---|
| `names` | array of strings | optional | At most 16, each a lower-case host name | Other names the server answers to. Absent means none. |
| `addrs` | array of strings | optional | At most 16, each an address | Addresses the server answers to. Absent means none. |
| `port` | unsigned integer | optional | 1 to 65,535 | The ssh port. Absent means 22. |
| `tags` | array of strings | optional | At most 32, each a lower-case host name | Labels that a grant or a scope can name as `tag:` and the label. Absent means none. |
| `target` | string | optional | Target | The ssh destination the command line tool uses, written `user@host`, with its port in `port`. It carries no ssh arguments, since a signed list of ssh options would give a recovered device more than it needs to reach a server. Absent means the tool has no destination for this server. |
| `strict` | boolean | optional | `true` only | Written as `true` or not at all. The tool's strict-checking switch for this server. Absent means `false`. |
| `sudo` | boolean | optional | `true` only | The tool runs its commands on the server through sudo, because the target is not root. Absent means `false`. |
| `root_account` | string | optional | Account name | The account that root access goes through on a server that does not let root log in. Absent means the server lets root log in directly. |
| `roles` | object of role objects, by role name | optional | At most 128 | Roles that replace a global role's groups and sudo lists on this server. Each name is a role of the policy object with the same `account`. Absent means the server uses the global roles. |

The key of a host in the `hosts` object is its name, and rule 7 of "Rules a document satisfies on its own" holds it to a lower-case host name.

No 2 hosts may share a name or an address. The key of a host, its `names` and its `addrs` form 1 namespace for this check. A host may list its own key as a name, and a host may list the same value twice. A reader MUST refuse a document in which a name or an address belongs to 2 different hosts, because the owner signs a host certificate with the principals the document gives each host, and a host that listed another's name would be accepted as that host. (no vector: not a corpus case; pkg/policydoc's validation table covers it)

### The agent object

An agent is an identity of the owner's that signs in with a key.

| Field | Type | Required | Limits | Meaning, and what absent means |
|---|---|---|---|---|
| `key` | string | required | Key line | The key the agent signs in with. |
| `from` | string | optional | From list | The addresses the agent's certificates are limited to. Absent means any address. |

The key of an agent in the `agents` object is its name. Rule 11 of "Rules a document satisfies on its own" holds it to an account name other than `owner`, which a grant uses for the owner's own logins, `owner-login` and Tilism Access's root account.

### The role object

A role says what an account on a server may do. The same object is used for a global role and for a host's replacement of one.

| Field | Type | Required | Limits | Meaning, and what absent means |
|---|---|---|---|---|
| `account` | string | required | Account name that is not a root name | The account the server creates for the role. |
| `groups` | array of strings | optional | At most 32, each an account name | The groups the account joins. Absent means none. |
| `sudo` | array of strings | optional | At most 128 | The exact commands the account may run as root. Absent means none. |
| `sudo_as` | object of arrays of strings, by run-as user | optional | At most 16 users, each with at most 128 commands, and each user an account name that is not a root name | The exact commands the account may run as another user. Absent means none. |

The name of a role is an account name. The account and every run-as user MUST NOT be a root name. The root names are `root`, `toor`, the `root_account` of any host, and the account that a host with a root account takes as its owner account, which is the user before the `@` of its `target`. The root names of the whole document apply to every role, whichever host comes first in the document. (no vector: not a corpus case; pkg/policydoc's validation table covers it)

The strings in `sudo` and `sudo_as` are not checked by the parse rules of this file, apart from the limits on their number and their length. The grammar of a sudo command, the groups that reach root and the directories that no command may sit in change between versions of a server and are applied when the owner's tool compiles a grants document, and again when a server applies one. bundle.md, "Rules the format leaves to other tools", defines the groups that reach root, and the owner's compile checks them over a policy document, which is the refusal `RootGroup`. (no vector: the compile is outside this file and the parse rules do not read these strings; pkg/policydoc's `CheckRootGroups` is the compile's check of the groups, and its tests cover that the parse rules do not read the strings)

### The grant object

A grant says what `who` may get as `as` on `on`. There are 4 kinds, told apart by the fields they use. A field that a kind does not use MUST NOT be written, so that no reader grants by a field that another reader ignores. (no vector: not a corpus case; pkg/policydoc's validation table covers it)

| Field | Type | Required | Limits | Meaning, and what absent means |
|---|---|---|---|---|
| `who` | string | required | `owner`, or the name of an agent of the document | The owner's own logins, or an agent. |
| `as` | string | required | Account name | The role, for a routine grant, or the account, for an approval grant. For an envelope grant it is `root`. |
| `on` | string | required | `*`, the key of a host, or `tag:` followed by a tag that some host carries | The servers the grant covers. |
| `ttl_s` | unsigned integer | optional | 60 to 86,400 for a routine grant, at most 3,600 when the document names a `routine_ca` and `routine_ca_operator` is absent (rule 15), and 60 to 3,600 for an envelope grant | The longest certificate lifetime in seconds. Absent for a routine grant means 3,600. An envelope grant requires it. |
| `command` | string | optional | Command | The command a routine grant's certificate is forced to. Absent means the grant forces none. |
| `approval` | string | optional | The value `required` | Marks an approval grant. Absent means the grant is not an approval grant. |
| `max_s` | unsigned integer | optional | 60 to 86,400 | The longest approved certificate in seconds. An approval grant requires it. |
| `envelope` | boolean | optional | `true` only | Marks an envelope grant. Absent means `false`. |
| `commands` | array of strings | optional | At most 64, each a Command | The commands an envelope grant allows, 1 certificate for each. An envelope grant requires at least 1. |

The 4 kinds are these.

- An owner grant has `who` equal to `owner` and writes no field beyond `who`, `as` and `on`. It does not require `as` to be a role. [vector: policydoc/policy-accept-base]
- A routine grant is for an agent, writes no `approval`, `max_s`, `envelope` or `commands`, and names a role of the document in `as`. It gives the agent a certificate of up to `ttl_s` seconds, forced to `command` when that is set. [vector: policydoc/policy-accept-base]
- An approval grant is for an agent and has `approval` equal to `required`. It writes `max_s`, and writes none of `ttl_s`, `command`, `commands` or `envelope`. Each request under it needs the owner's approval, for up to `max_s` seconds. [vector: policydoc/policy-accept-base]
- An envelope grant is for an agent and has `envelope` equal to `true`, `as` equal to `root`, a `ttl_s` and at least 1 command. It writes no `max_s`, no `command` and no `approval`. The routine CA issues bounded root on demand, for each of the listed commands, so that a stolen CA key cannot open a root shell. [vector: policydoc/policy-accept-base] (no vector for the refusal of an envelope with no commands: pkg/policydoc's validation table covers it)

A reader MUST refuse a grant whose fields do not fit exactly 1 of these kinds, or whose values leave their limits. (no vector: not a corpus case; pkg/policydoc's validation table has a row for each of these limits)

#### Grants that give the same access

2 grants give the same access when every field is the same once each default is written out: an absent `ttl_s` of a routine grant reads as the 3,600 that it means, and the `commands` of an envelope grant compare as a set. So a routine grant with no `ttl_s` and one with a `ttl_s` of 3,600 give the same access, and 2 that differ in `ttl_s` otherwise do not.

1. A reader MUST accept a document that holds 2 or more grants that give the same access, because they grant nothing that 1 of them doesn't. [vector: policydoc/policy-accept-grants-that-give-the-same-access]
2. The owner's tool MUST NOT write a document that holds 2 or more grants that give the same access, unless the head that it follows holds each of them byte for byte, a copy for each copy, because an owner who removes 1 of them would leave the access in place while believing it gone. So a group that a head holds may be carried unchanged, and no later publish adds back a copy that a publish dropped. (no vector: the owner's tool's behaviour, which no corpus case holds; pkg/policydoc's tests of the owner's tool's check cover it)

A head that holds such a pair keeps the access when the owner removes 1 of them, and a take of the access removes both. So the residual is that the head lists the same access twice, and that an owner who edits 1 of them away still gives it, until a take or an edit removes both.

### The delegation object

A delegation is a delegate: keys that sign within a scope until a time. A delegated grants document needs a quorum of the keys, and a certificate needs 1 of them.

| Field | Type | Required | Limits | Meaning, and what absent means |
|---|---|---|---|---|
| `keys` | array of strings | required | At most 16, each a key line | The delegate's keys. |
| `quorum` | unsigned integer | required | 1 to the number of keys, and at most 15 | The number of the keys whose signatures a delegated grants document needs. It does not apply to a certificate, which carries 1 signature. |
| `expires` | integer | required | Greater than 0 and at most 253,402,300,799 (9999-12-31T23:59:59Z) | The Unix time at which the delegation lapses. The cap is the policy's, for the same reason. [vector: policydoc/policy-refuse-delegation-expires-over-cap] |
| `scope` | scope object | required | See the object | What the delegate may sign. |
| `host` | string | optional | See rule 13 | The host that holds the delegation's key and signs certificates for itself alone, as hostdelegate.md says. Absent means that no host holds the delegation. |

The key of a delegation in the `delegations` object is its ID, and rule 13 of "Rules a document satisfies on its own" holds it to a delegation ID.

A reader that learns which delegation a signing key belongs to MUST compare the key with each of the delegations' `keys` by its wire form, the exact bytes of its encoding, and never by a fingerprint text, a comment or the secret that a key and its FIDO twin share, so the twin of a delegate's key is no delegate key. A key appears in 1 place of a document (rule 2 of "Rules a document satisfies on its own"), so at most 1 delegation matches. (no vector: a lookup over a parsed document, which the corpus does not hold; pkg/policydoc's lookup tests cover it)

`host` is newer than the other fields of the delegation object. A reader that does not know it refuses a document that writes it as an unknown field, as every reader refuses an unknown field (Reading a document), so a device that publishes a document with `host` before the readers of the owner's other devices know the field leaves those devices unable to read the head.

#### An agent's own delegation

An account with no coordinator (bundle.md, "An owner with no coordinator") has no `routine_ca`. Each of its agents signs its own login certificates with a second key, its `ca_key`, which the owner's tool makes with the agent on the owner's own device and records with the agent, and the document holds 1 delegation for each such agent. The delegation's ID is the agent's name, its `keys` are that key alone, its `quorum` is 1 and its `expires` is the document's. Its scope has the `on` of each of the agent's routine grants as `hosts`, `cert` alone as `kinds`, the account of each such grant's role on each host that the grant covers as `accounts`, the agent alone as `agents`, the grants' commands as `commands`, absent when 1 of the grants has none, and 3,600 as `max_ttl_s`.

The owner's tool MUST make these delegations from the agents and their grants at each compile, and MUST refuse a `delegations` section in the owner's file for such an account, so that removing an agent by any path removes its delegation. The servers' grants documents trust the key through bounded lines alone, 1 for each routine grant of the agent, with the grant's account and host as the principal and the agent's `from` and the grant's command as the options, so the scope is only an upper bound and grants no login by itself. Before it signs, the owner's tool MUST refuse a routine grant whose account reaches root on a host that it covers, naming the agent, the host and the account, and MUST refuse an envelope grant, a routine grant of an agent that has no `ca_key`, and more than 64 such agents. (no vector: a rule of the owner's tool; internal/client/policy's agent CA tests cover it)

The agent signs only what "What the routine CA may issue" allows it, for at most 3,600 seconds. No host holds that limit, because a host holds such a certificate to its bounded line and to the delegation's `expires`. So a copy of an agent's `ca_key` logs in as that agent, to that agent's own logins, until a document without the agent reaches the host or the document expires, and the 3,600 seconds do not bound it. A recovery of such an account drops every agent, because the agents ran on the device that was lost.

### The scope object

A scope bounds a delegate.

| Field | Type | Required | Limits | Meaning, and what absent means |
|---|---|---|---|---|
| `hosts` | array of strings | required | 1 to 256, each `*`, the key of a host, or `tag:` followed by a tag that some host carries | The servers the delegate may sign for. |
| `kinds` | array of strings | required | 1 to 2, each `cert` or `policy` | What the delegate may sign. `cert` is certificates. `policy` is delegated grants documents. A delegate never signs a policy document, which only admin keys sign. |
| `accounts` | array of strings | optional | At most 256, each an account name | The accounts a certificate may be for. Absent means no account is allowed. |
| `agents` | array of strings | optional | At most 64, each the name of an agent of the document | The agents a certificate may be for. Absent means any agent of the document. |
| `commands` | array of strings | optional | At most 64, each a Command | The forced commands a certificate may carry. Absent means any command. |
| `max_ttl_s` | unsigned integer | optional | 60 to 86,400 | The longest certificate in seconds. Absent means 86,400. |

### The services object

The services object says where the coordinator and the routine CA are, and what pins the certificate each presents. A pin is the text `sha256:` followed by 64 lower-case hexadecimal digits, which is the SHA-256 of the service's own certificate in DER form, or the text `ca-sha256:` followed by 64 lower-case hexadecimal digits, which is the SHA-256 of the DER form of the root certificate that signs it. A root is the PEM text of that 1 root certificate.

| Field | Type | Required | Limits | Meaning, and what absent means |
|---|---|---|---|---|
| `coordinator_url` | string | optional | A service URL | The coordinator's origin. |
| `coordinator_pin` | string | optional | A pin | What pins the coordinator's certificate. |
| `coordinator_root` | string | optional | PEM of 1 root certificate, at most 8,192 bytes as written | The root that a `ca-sha256:` pin names. The rule on a service's fields below says when it is required and when it is refused. |
| `ca_url` | string | optional | A service URL | The routine CA's origin. |
| `ca_pin` | string | optional | A pin | What pins the routine CA's certificate. |
| `ca_root` | string | optional | PEM of 1 root certificate, at most 8,192 bytes as written | The root that a `ca-sha256:` pin names. The rule on a service's fields below says when it is required and when it is refused. |
| `console_url` | string | optional | A service URL of at most 224 bytes | The console's origin, which a device opens to sign a browser in to the console (signin.md), and the only origin whose console tokens the coordinator takes for the tenant. It has no pin, because the device only opens it in the browser. Its cap counts the URL's bytes, the scheme included, and is the cap of a console token's `site`. A change of it needs the head's threshold ("How many signatures a change needs") and is against the recovery keys ("Recovery keys"). Absent means the tenant has no console. Which publish writes it is "The console's origin". [vector: policydoc/policy-accept-console-url] [vector: policydoc/policy-accept-console-url-at-cap] [vector: policydoc/policy-refuse-console-url-over-cap] |

The `services` field of the policy object is absent when all 7 fields are empty, and a `services` object that writes none of them is not canonical.

The cap on a root is the cap on a string of "Limits of the decoder", and it is the cap that bundle.md gives a host's anchor for the same root (`coordinator_ca`), so that a root which a policy document carries always fits an anchor. A reader MUST refuse a root over it with `Limit`, before any rule of this section runs. [vector: policydoc/policy-refuse-root-over-cap]

A service URL is the origin of the service in its 1 spelling, which is the text `https://`, a host, and a port when the port is not 443. The scheme is lower-case `https`. The host is a lower-case DNS name of letters, digits and hyphens with labels of at most 63 bytes and at most 253 bytes in all, or an IP address in the spelling of the address grammar, with an IPv6 address in square brackets. The last label of a name is not all digits and does not start with `0x`, so that no resolver can read the name as an IPv4 address in another notation. The URL has no user information, no path (not even a trailing `/`), no query and no fragment. A port is written as a decimal number from 1 to 65,535 with no leading zero, and the default port 443 is not written. A URL in any other spelling of the same origin breaks a rule of the format. [vector: policydoc/policy-accept-base]

When any of a service's 3 fields is present, the URL and the pin MUST both be present and valid. A `ca-sha256:` pin MUST come with a root that is exactly 1 PEM `CERTIFICATE` block with nothing after it, that is signed by its own key, that is a CA by its basic constraints and has the certificate-signing key usage, and whose DER form hashes to the pin. A root is signed by its own key when its signature verifies under the public key that it holds, and its issuer and subject are not compared, because the pin names its exact bytes and a comparison of its names adds nothing to that. A `sha256:` pin MUST NOT come with a root. (no vector: the corpus holds the accepted forms, with leaf pins and with `ca-sha256:` pins and roots, and no refusal of these rules; pkg/policydoc's validation table and pkg/svc's tests cover the refusals)

The owner's signer, which shows a document before it signs it, MAY hold a root only to being exactly 1 PEM `CERTIFICATE` block with nothing after it whose DER form hashes to the pin, and need not parse X.509 to check that the root is signed by its own key, a CA, or allowed to sign certificates. The URL and pin rules, and the rule that a `sha256:` pin MUST NOT come with a root, still bind the signer. Every other reader holds a root to the whole rule, so a document whose root is not a CA signed by its own key is refused by the coordinator, the routine CA, the approver and the owner's tools, and the cost of the narrow check is a document that the owner signed and that nothing accepts. (no vector: a choice of the signer, which the corpus cannot show)

### Checking a pin

A device that connects to a service MUST check the certificates that the server sends in the TLS handshake against the pin it holds, by these steps, and MUST refuse the connection at the first that fails. A pin that no certificate matches is a pin mismatch, a certificate outside its validity period is expired, and a handshake with no certificate is a refusal of its own. (no vector: a TLS handshake, which no corpus case holds; pkg/svc's tests cover each step except the root's size in step 3, which access#1158 adds)

1. A `sha256:` pin is met when the first certificate that the server sends, in DER form, hashes to the pin and is inside its validity period at the device's clock. The device reads no other certificate that the server sends, checks no name, and MUST NOT use any root, the system's roots included, with a leaf pin.
2. A `ca-sha256:` pin that came with a root, as in a services object or an enrolment anchor's `coordinator_ca` (bundle.md), uses that root, and the device MUST NOT take a root from the handshake for it.
3. A `ca-sha256:` pin from a join token (agentdoc.md), from an account token (`init owner --token-file` in `cmd/tlmaccess/JSON.md`), from the pin that a server's `tlmaccess-apply join` takes, while the server holds no pending join or enrolment whose anchor carries the root (hostjoin.md, "The server's steps", step 4), or from the 3 values that a recovery takes (recoverykey.md, "What the owner's tool hands the writer"), none of which carries a root, takes its root from the certificates that the server sends. At least 1 of them, the first included, MUST hash in DER form to the pin and meet the rule for a root above: signed by its own key, a CA by its basic constraints, and with the certificate-signing key usage. For a chain that holds none, the device MUST refuse the connection as a pin mismatch, and it MUST NOT fall back to any other root or pin. For a root that is over 8,192 bytes as written, counting each line break of its PEM as the 2 bytes of `\n`, the device MUST refuse the connection before it writes anything, so that no publish writes a root that a host's anchor refuses (bundle.md, `coordinator_ca`). For any other `ca-sha256:` pin that came with no root, the device MUST refuse the connection, so that a signed document that leaves out its root is never repaired from the handshake. The first publish of a device whose pin came from an account token MUST write the root that this step verified, in PEM, as `coordinator_root` beside that pin as `coordinator_pin`, so that its services object meets the rule for a `ca-sha256:` pin above.
4. With a root from step 2 or 3, the leaf MUST verify to that root as the only root the device trusts, with the other certificates that the server sends serving only as intermediates. The chain MUST be valid for the host of the service URL, every certificate of it, the root included, MUST be inside its validity period at the device's clock, and where the leaf or a certificate above it lists extended key usages, they MUST include server authentication or `anyExtendedKeyUsage`, which RFC 5280 section 4.2.1.12 defines as no restriction of the key's purpose.

Step 3 trusts no more than step 2, because the pin names the root's exact bytes and the handshake only delivers them. A pin taken from a token therefore survives each renewal of the service's leaf, which a `sha256:` pin does not.

A coordinator that is pinned by a `ca-sha256:` pin MUST send its root in its chain, because a device that joined by token holds no other copy of it. (no vector: the coordinator's TLS configuration, which no corpus case holds) A coordinator that moves its devices from a leaf pin to a root pin also accepts the audiences of both pins while they move, because an audience names its pin (readauth.md, "What a call holds a token to").

### Revoked host keys

`revoked_host_keys` lists host keys that the owner no longer trusts, such as the key of a server that was stolen or re-keyed after a leak. Each is a key line of a type that "Key lines" allows other than the 2 FIDO types, since a server's host key is never a FIDO key. [vector: policydoc/policy-accept-revoked-host-keys] [vector: policydoc/policy-refuse-revoked-host-key-fido] A device that connects to a server MUST refuse a listed key, whether the server offers it plain or in a host certificate, because a host certificate carries serial 0 and lives until its `valid_before` (signer.md), so the stolen key's own certificate stays valid. A device MUST NOT sign a host certificate for a listed key, and the owner's helper MUST refuse to. Both rules hold from v0.2, while no device writes the list yet, so that the release that first writes it finds every v0.2 device already refusing what it lists. (no vector: rules of a device that connects and of the helper. A device's refusal of a listed key is covered by internal/client/sshconfig's tests of the `@revoked` lines of both `known_hosts` files and by internal/client/publish's tests of the pin, and the refusal to sign is covered by the client's tests when it is built. An OpenSSH test of each supported version is still to come)

The field rides in the policy document and not in an owner revocation record. A record takes away what a host's grants document allows and is applied by the host (revocation.md), while a host key is checked by the device that connects, which for an agent is a reader of the policy head and of no record.

### Fields that are read before they are written

Every reader accepts `revoked_host_keys` from v0.2, and no device writes it before a release that a change to this file names when it lets the owner change the list. (no vector: a rule about releases)

From v0.2, a device that builds a document from its own sources MUST carry `revoked_host_keys` from its head into it as the same value, with its strings in the same order, until the release that lets that device write the field, so that a device that cannot yet change it never drops what a newer device wrote. (no vector: a rule of the owner's device, which the client's tests are to cover) The rule does not bind a device that co-signs a change that another device built, because the change shows it the fields. A description of a change MUST name each key that `next` adds to or drops from `revoked_host_keys` and say that a drop needs the head's `admin_threshold`, and MUST show the old and the new `console_url` when they differ and say that the change needs a recovery key's signature when the head has one, so that a co-signer sees a change that a device of the rule would never make. (no vector: what a describer shows, which no corpus case holds)

### The console's origin

Every reader accepts `console_url` from v0.2, and devices write it from v0.2. The tenant's first publish, which the device that took the account token makes, MUST write the token's console origin as `console_url` (`init owner --token-file` in `cmd/tlmaccess/JSON.md`), beside the `coordinator_root` of "Checking a pin", step 3, and MUST write no `console_url` when the token carries none. From v0.2.1 the first publish of a tenant that a sign-up made, which has no account token to take an origin from, MUST write as `console_url` the console origin that the device signed up through, which the owner confirmed on the device before it made any key. Every later publish, a recovery's and a paired device's included, MUST carry `console_url` from the head that it follows unchanged, and absent when the head has none, because the console's sessions end when it changes (signin.md, "Checking a token"), except a publish that the owner's move of the console builds, which writes the new origin and needs the signatures that the `console_url` rule of "How many signatures a change needs" gives. (no vector: what the owner's device writes, which the client's tests are to cover)

## Rules a document satisfies on its own

These rules read the document and nothing else. They do not read the time, a server, a list that changes between versions of a server or a tool, or another document, so a reader's answer is a function of the signed bytes alone. A reader MUST refuse a document that breaks any of them. [vector: policydoc/policy-refuse-bad-tenant] [vector: policydoc/policy-refuse-threshold-0] [vector: policydoc/policy-refuse-admin-key-twice] The order below is the order the reference reader applies them, and it decides only which refusal a document that breaks several rules gets. The reason a reader reports for such a document is not part of the contract, and its verdict is.

1. **Header.** The tenant is a tenant ID (README.md, "Terms"), and the refusal is `Name`. The version is at least 1. The expiry is after the year 1970. Version 1 has no `previous`, and every later version has a `previous` that is a hash. A breach other than the tenant is `Invalid`. [vector: policydoc/policy-refuse-bad-tenant]
2. **Keys.** Every key field is a key line, and no key appears twice, in 1 field or in 2, so that a key has 1 role. The fields that hold a key are `admin_keys`, `read_keys`, `routine_ca`, the `relay_key` of `ca_host`, `narrowing_key`, `sync_keys`, `break_glass`, `revoked_host_keys`, the key of each agent and the keys of each delegation. A read key is `ecdsa-sha2-nistp384` or `ecdsa-sha2-nistp256`, a sync key is `ecdsa-sha2-nistp384`, and a revoked host key is not a FIDO key ("Revoked host keys"). A read key's `seal_key` is a point of P-256 in its 1 spelling, which refuses an off-curve point and the point at infinity, the only point of low order on a curve whose cofactor is 1, and no 2 read keys share one, so that an invite sealed to 1 device opens on that device alone. A seal key is no key line, so it is compared only with the other seal keys and with the points of the P-256 keys of every field, FIDO keys included as their twins are, and no seal key is the point of one, so that no key both signs and opens seals. The refusal is `Key`. [vector: policydoc/policy-refuse-admin-key-twice] [vector: policydoc/policy-accept-p256-read-key] [vector: policydoc/policy-refuse-sk-ecdsa-read-key] [vector: policydoc/policy-refuse-revoked-host-key-in-2-roles] (no vector for the seal key: the corpus is older than the field; pkg/policydoc's validation table covers it)
3. **Admin keys.** The threshold is from 1 to the number of admin keys and at most 15. Each label is an account name and no 2 admin keys share one, and each kind is one of the 5 kinds. At most 4 admin keys are of kind `recovery`, which is what a grants document's `recovery_keys` can carry (bundle.md), so that a policy whose recovery keys no grants document can hold is refused here and never reaches the compile. [vector: policydoc/policy-refuse-5-recovery-keys] Each read key's device is the label of an admin key, and no device has 2 read keys. A breach is `Invalid`, except a label that is not an account name, which is `Name`. [vector: policydoc/policy-refuse-threshold-0]
4. **Sync.** `routine_sync_hours` is at most 8,784, and it is present only when `sync_keys` has at least 1 key, because without a sync key no server could verify a sync and a host delegate would stop signing at the end of its first window (hostdelegate.md, check 12). A breach is `Invalid`. (no vector: not a corpus case; pkg/policydoc's validation table covers it)
5. **Operator.** `routine_ca_operator` is absent or `customer`. A breach is `Invalid`. (no vector: not a corpus case; pkg/policydoc's validation table covers it)
6. **CA host.** When `ca_host` is present, both of its fields are non-empty, its `name` is a host name, and the document has a `routine_ca`. A name that is not a host name is `Name` and any other breach is `Invalid`. (no vector: not a corpus case; pkg/policydoc's validation table covers it)
7. **Hosts.** Each host's key, each name and each tag is a lower-case host name, and each address is an address. No name or address belongs to 2 hosts. A host's `port` is at most 65,535. A `root_account` is an account name. A target is a target. A breach of a grammar or of uniqueness is `Name`, and a breach of the port limit is `Invalid`. [vector: policydoc/policy-accept-target-address] [vector: policydoc/policy-refuse-target-bracketed-address] [vector: policydoc/policy-refuse-target-zone] [vector: policydoc/policy-refuse-target-port] No host's key and no name of a host is `tlmaccess-hosted-ca`, the reserved CA host name of hostedca.md, so that a `ca_host` of that name never names a server of the document, and a breach is `Name`. [vector: policydoc/policy-refuse-host-reserved-ca-name] Rules 7 to 9 run together, 1 host at a time, after the root names of the whole document are collected. (no vector for the other breaches: not corpus cases; pkg/policydoc's validation table covers them)
8. **Break-glass account of a host with a root account.** The owner's tool sets the grants document's break-glass account to the user of the host's target, so a host with a `root_account` has these rules. When the document has `break_glass` keys the host MUST have a `target`, and when it has none the target is optional. A target's user, which the Target grammar makes an account name, MUST NOT be a reserved name, `root`, the host's own `root_account` or Tilism Access's root account (bundle.md, "Grammars"). A breach is `Name` for a reserved name and for Tilism Access's root account, and `Invalid` for the rest, and a host whose own `root_account` is Tilism Access's root account is refused as `Invalid`. A host with no `root_account` has no such account. (no vector: not a corpus case; pkg/policydoc's validation table covers it)
9. **Host roles.** Each role under a host's `roles` meets the role rules below and replaces a global role of the same name that has the same `account`. A breach is `Invalid`, or `Name` for a grammar. (no vector: not a corpus case; pkg/policydoc's validation table covers it)
10. **Roles.** Each role name, account and group is an account name. No account or run-as user is a root name, as defined with the role object, or Tilism Access's root account (bundle.md, "Grammars"). A breach is `Name`. (no vector: not a corpus case; pkg/policydoc's validation table covers it)
11. **Agents.** Each agent name is an account name other than `owner`, `owner-login` and Tilism Access's root account (bundle.md, "Grammars"), and a `from` is a from list. `owner-login` is the key ID of the owner's login certificate (signer.md), and an agent's certificates carry its name as their key ID, so an agent of that name would make its certificate read as the owner's login. A breach is `Name`. (no vector: not a corpus case; pkg/policydoc's validation table covers it)
12. **Grants.** Each `as` is an account name. Each `on` is `*`, a host of the document, or `tag:` and a tag that a host of the document carries, so that a typo is refused and does not become an access that covers nothing. Each `who` is `owner` or an agent of the document. Each grant fits 1 kind of the grant object, with the limits of that kind, and each routine grant names a role of the document. Each command is a Command. A malformed `as` or command is `Name` and any other breach is `Invalid`. (no vector: not a corpus case; pkg/policydoc's validation table covers it)
13. **Delegations.** Each ID is a delegation ID other than Tilism Access's root account (bundle.md, "Grammars"), and the quorum and expiry are in range. Each scope names at least 1 host and 1 kind, each kind is `cert` or `policy`, each host is `*`, a host of the document or a tag that a host carries, each account is an account name, and not Tilism Access's root account when the scope has the kind `policy` (bundle.md, "Grammars"), each agent is an agent of the document, each command is a Command, and `max_ttl_s` is 0 or from 60 to 86,400. A delegation with `host` is held by that host. Its `host` is a lower-case host name and the key of a host of the document, never one of a host's `names` or a tag. It has exactly 1 key, its scope's `kinds` is the 1-element list `["cert"]`, and its scope's `hosts` is the 1-element list `[host]`. So its `quorum` is 1. No 2 delegations have the same `host`. `host` widens nothing, because what a delegation covers is still its scope's `hosts`. A grammar breach, including a `host` that is not a lower-case host name, is `Name`, and any other breach is `Invalid`. [vector: policydoc/policy-accept-host-delegation] [vector: policydoc/policy-refuse-host-delegation-not-lower-case] [vector: policydoc/policy-refuse-host-delegation-alias] [vector: policydoc/policy-refuse-host-delegation-unknown-host] [vector: policydoc/policy-refuse-host-delegation-2-keys] [vector: policydoc/policy-refuse-host-delegation-kind-twice] [vector: policydoc/policy-refuse-host-delegation-policy-kind] [vector: policydoc/policy-refuse-host-delegation-host-twice] [vector: policydoc/policy-refuse-host-delegation-shared-host] (no vector for the other breaches: not corpus cases; pkg/policydoc's validation table covers them)
14. **Services.** Each service that has any field meets the rules of the services object, except that the owner's signer MAY check a root as the services object allows. A breach is `Invalid`. [vector: policydoc/policy-accept-services-with-ca-roots]
15. **Vendor-run routine CA.** When `routine_ca_operator` is absent, the vendor holds the routine CA and could mint any certificate, so root comes only from a per-request approval under a key that the owner holds. A document in that state MUST NOT contain an envelope grant, and MUST NOT contain a routine grant for an agent whose `as` is a role whose account reaches root, by bundle.md's "Accounts that reach root", in the global roles or on any host of the document, whichever hosts the grant covers. That set comes from the document alone, so it counts `root`, a root or break-glass account, sudo and commands run as an account that reaches root, and never the root-group list, which a reader does not read. The rule compares accounts, as the request lookup does, because a host gives an account the rules of every role of that account. Owner grants and approval grants are not restricted by this rule. When such a document also names a `routine_ca`, every routine grant's lifetime, which is its `ttl_s` or the 3,600 that an absent `ttl_s` means, is at most 3,600 seconds, so that a certificate stolen from a vendor-held CA lives at most an hour, while an agent that renews loses nothing. A document that names no `routine_ca` issues no routine certificate, so this clause does not read it, and no document that a tool wrote before the hosted CA (hostedca.md) is refused by it. A breach is `Invalid`. [vector: policydoc/policy-refuse-vendor-routine-ttl-over-3600] (no vector for the other breaches: not corpus cases; pkg/policydoc's validation table covers them)

The reference reader checks lists for duplicate elements only where a rule above says so. It accepts a list that repeats a tag, a group, a command or a scope kind. A delegation with `host` is the exception, since rule 13 holds its `kinds` and `hosts` to 1-element lists.

## The chain and the quorum

Parse checks nothing that compares 2 documents. The checks below take the verified document and the head it follows, or the anchor for a first document. The consumer has verified the signatures already, with the admin keys of the head and of `next` as the trusted set and at least 1 signature, and the counts below read the distinct keys that signed and never a signature. A signer counts toward a rule only when it is in the set that the rule names, so a key that only `next` holds counts toward the new document's own threshold of check 5 and never toward `need`.

A signer counts once, and a key and its FIDO twin are 1 signer ("Key lines").

The keys that may sign the next document are the admin keys of the head and of the next document. A verifier MUST admit a document in these 2 steps, so that a document's own keys never admit it. This is the admission rule that the walk and the coordinator cite.

1. Before it parses a byte, verify at least 1 signature under the head's admin keys alone, as a verifier of a first document uses the anchor's keys ("A tenant's first document").
2. Read the document, and verify again under the head's and the document's admin keys together.

A reader that filters signatures by these keys compares encodings, as the verifier trusts them, so a key's FIDO twin that neither document lists never reaches a count. A key's encoding is its wire form, the exact bytes that the key line's base64 holds, and never its comment. Whether a signer is in the set that counts 1 and 2 of check 5 name is decided by identity, so a key and its FIDO twin are 1 signer wherever both are trusted, and counting by identity only de-duplicates signers that the verifier already trusted. Count 3 is decided by encoding: a key that `next` lists counts only when a signature by that exact encoding verified, so that a document that rewrites a key as its twin is signed by the twin and never names a key that can't sign.

### Following the head

A document `next` follows a head `head` when all of these hold, and a reader MUST refuse a document for which any fails. (no vector: checks against a head, which the corpus does not hold; pkg/policydoc's tests cover them)

1. `next.tenant` equals `head.tenant`. The refusal is `Chain`. (no vector: a check against a head, which the corpus does not hold; pkg/policydoc's tests cover it)
2. `next.version` equals `head.version` plus 1. The refusal is `Chain`. (no vector: a check against a head, which the corpus does not hold; pkg/policydoc's tests cover it)
3. `next.previous` equals the hash of the head's signed bytes. The refusal is `Chain`. (no vector: a check against a head, which the corpus does not hold; pkg/policydoc's tests cover it)
4. `next.expires` is after the current time. A document is expired when the time is equal to or later than its expiry. The refusal is `Expired`. The head's own expiry is not read, because a head that has lapsed is what the document that renews it follows. (no vector: a check against the clock, which the corpus does not hold; pkg/policydoc's tests cover it)
5. The signers of `next` meet these 3 counts, and the refusal for each is `Quorum`. (no vector: a check against a head, which the corpus does not hold; pkg/policydoc's tests cover it)
   1. At least `need` distinct admin keys of the head are among them, where `need` is given below.
   2. When the change is against the recovery keys and the head has a recovery key, or when `next` has a recovery key and the head has none, a signer of `next` is a recovery key of the head ("Recovery keys"). A head with no recovery key has none to sign, so no document that follows it can designate one.
   3. When the admin keys or the threshold differ, at least `next.admin_threshold` distinct admin keys of `next` are among them, so that a document never names a key set that its own keys can't sign for, and a key that it adds has signed it. A signed object carries at most 16 signatures, so a replacement of every admin key whose head threshold and new threshold add up to more than 16 is made in steps.

The checks run in this order. Each reader also keeps its own mark of the highest version it has seen and refuses a fork, as step 2 of "Following the chain" does.

`Quorum` is the last refusal of these checks, so that a `Quorum` refusal means that every other check passed. A first document also counts its signers last, so that `Quorum` from it means that every other check passed once the anchor has passed step 3 of "A tenant's first document", because that step refuses with `Quorum` an anchor whose threshold no quorum can meet. A first document is held to its expiry only when the anchor names no version, so the counts follow the expiry rule for that anchor only. (no vector: checks against a head or an anchor, which the corpus does not hold; pkg/policydoc's `TestCheckRefuses` pins, with the row "a change of the admin keys that has expired and that 1 admin key signs", that the count of `Check` comes after the expiry rule just before it, and `TestCheckFirstRefuses` pins, with the row "a document that has expired and 1 key signs", that for an anchor with no hash the counts of `CheckFirst` come after the expiry rule just before them, and no row pins the counts after the last rule before them for an anchor that names a document)

### How many signatures a change needs

The number of signatures `need` is the head's `admin_threshold` when the change from `head` to `next` can take over a server, trusts a stolen host key again, or steers the owner's devices to sign for a party that the quorum never approved, and 1 for any other change. A change does one of those when any of the following is true.

- The admin keys differ. The admin keys are compared as a set of triples of encoding, label and kind, so a change of a label or a kind counts, and so does rewriting a key as its FIDO twin, because verifiers trust exact encodings and the rewrite takes the key's vote away.
- The read keys differ, compared as a set of triples of key identity, device and `seal_key`, an absent seal key included. A read key reads every document and revokes agents, and a swapped seal key hands every later invite's secret to whoever holds its private half. The owner's tool writes a seal key into a read key that the head already holds only in a publish whose only change is that `seal_key`, built from the head, whose approval names it as a change of the read key, so that the owner never approves it under the name of another change. A device whose read key has no seal key, such as one set up before seal keys, gains or replaces one this way, and above a threshold of 1 that publish needs the quorum like any change of the read keys. (no vector: a rule of the owner's tool, which the client's tests are to cover)
- The break-glass keys differ, compared as a set of key identities. The grants document removes these keys only under the quorum.
- A revoked host key of `head` is not among those of `next`, compared by key identity. Removing one trusts a stolen host key again, and the threshold keeps a revocation in force after the owner removes a thief's admin key: at 1 signature the thief could drop it first and wait, and the publish that removes the key would not show the drop. Adding one is not on this list, so that the owner revokes a lost host key from 1 device at once. A thief's additions only stop devices from reaching servers, and the owner drops them in the publish that removes the thief's key, which needs the quorum anyway.
- The owner's grants move, defined below.
- The services' `console_url` differs, an absent one included. A device signs a browser in to the console that `console_url` names, and the coordinator takes a console token whose `site` is the `console_url` of the stored head (signin.md, "Checking a token", step 3), so a console that a thief with fewer admin keys than the threshold moved would get console sessions that the owner's devices signed for it. The change is also against the recovery keys ("Recovery keys"), so a thief who holds the threshold of owner devices can't move it either when the head has a recovery key. The other services fields stay at 1 signature. A moved `coordinator_url` or `coordinator_pin` changes only the `aud` that a device writes, which the real coordinator refuses (readauth.md, "What a call holds a token to", step 1), and a certificate from the CA at a moved URL is still held to `routine_ca`, so the URL alone moves no trust.
- `next.admin_threshold` differs from `head.admin_threshold`. A raise costs the quorum too, because a thief with fewer admin keys than the threshold could otherwise raise it alone, and the owner's next change would then need the thief's own signature. A head with a threshold of 1 needs 1 signature, so opting in to a quorum stays cheap, and a head with a recovery key also needs 1 of those ("Recovery keys").

A change of the routine CA, the narrowing key, the sync keys, the agents, the roles, the other grants, the delegations, the services other than `console_url` or an addition to the revoked host keys alone needs 1 signature. A reader MUST compute `need` from these rules. (no vector: a check against a head, which the corpus does not hold; pkg/policydoc's tests cover it)

The owner's grants move when the set of servers that an owner grant covers changes for any account, defined as follows. A grant of the owner with `as` equal to an account covers a server of the document when `on` is `*`, when `on` is the key of that server, or when `on` is `tag:` and a tag that the server carries in that document. The servers considered are the servers of both documents, which are the common servers, and the servers only in `next`. The servers only in `head` are not considered, because removing a server takes access away.

1. For each account, the common servers that the owner grants of `head` cover are compared with those that the owner grants of `next` cover. Any difference is a move.
2. An owner grant of `next` that covers a server only `next` has is a move. A server's enrolment is the owner's own act, but 1 document can remove a server and the next can add it back under a tag that an owner grant names, which would give the owner's grants a machine that is still enrolled.

(no vector: a check against a head, which the corpus does not hold; pkg/policydoc's tests cover it)

A change that drops an admin key, a read key or the narrowing key also changes what that key's revocation records do. A record that no key of its role in `next` signed reaches no server enrolled after the change, and an owner record left with fewer signatures than it needs stops acting on admin access and in its retires on every server. So the change's description lists those records with their case, and when both documents have an `admin_threshold` of 1 the owner's tool signs again what acted under `head`, unless the owner drops it (revocation.md, "Removing a key that signs records").

### Recovery keys

The recovery keys of a document are its admin keys of kind `recovery`, compared by encoding. They outlast a stolen owner device. A change from `head` to `next` is against the recovery keys when a recovery key of `head` is not a recovery key of `next`, which covers its removal, its rewrite as its FIDO twin and a change of its kind, when `next` has a recovery key that `head` has not, when `next.admin_threshold` differs from `head.admin_threshold`, or when the services' `console_url` differs, an absent one included. When the head has a recovery key, such a change needs a recovery key of the head among its signers, by count 2 of check 5, and there is no other way to make it. When the head has none, count 2 refuses any `next` that has one, so recovery keys are designated only in a tenant's first document or under a recovery key's signature, and a thief who holds an owner device can't designate a key of their own that the owner could never remove. Every other change needs no recovery key's signature. That includes the removal of any other admin key and a change of a recovery key's label, which keeps its encoding and its kind. The rule holds at every threshold.

So at a threshold of 1 a thief who holds 1 owner device can't remove a recovery key, designate their own, raise the threshold to outvote it, or move the console that every owner device signs browsers in to, and a recovery key alone can sign a document that sets the whole admin set, which ends any key the thief added. An owner with 2 recovery keys replaces a lost one with the other. An owner who loses every recovery key can't replace them and enrols again as a new tenant. A tenant whose first document designates no recovery key has none of this protection and can't gain it without enrolling again as a new tenant, so the owner's tool designates at least 1 recovery key when it creates the tenant, and 2 where it can. (no vector: a check against a head, which the corpus does not hold; pkg/policydoc's tests cover it)

A description of a policy or a grants document change MUST name a change of the recovery keys as a kind of its own, apart from the admin keys, naming each recovery key that it adds or removes and, when `admin_threshold` changes, the new threshold beside the old, each with the number of admin keys of its document, as in "2 of 3 admin keys", and saying that the change needs a recovery key's signature when the head has one, and MUST NOT count a recovery key among the admin keys that change or show a change that only moves a designation as no change, because a change against the recovery keys is the one that a thief would hide. (no vector: what a describer shows, which no corpus case holds)

The rule can't help an owner who holds fewer keys than the threshold, such as 1 recovery key at a threshold of 2, because a recovery key that could sign alone would be a master key in a thief's hands.

### A tenant's first document

A first document has no head, and it is checked against the anchor, which is the set of admin keys and the threshold that the tenant was enrolled with. A reader MUST refuse a first document for which any check fails. (no vector: checks against an anchor, which the corpus does not hold; pkg/policydoc's tests cover them)

1. The version is 1, or the anchor's version when the anchor is at a version, and then the document's hash is the anchor's hash as well. The refusal is `Chain`.
2. The document has not expired, as above. The refusal is `Expired`. An anchor that names a version is the exception, as "An anchor at a version" says.
3. The anchor is a set of keys that could have been enrolled, which a reader checks before it counts any signer, and a coordinator checks when it makes an anchor. It holds at most 16 keys, which is the refusal `Limit`. Each key is a key line under the rules of a key field, and no 2 of them are 1 secret, so a key and its FIDO twin are 1 key, which are both the refusal `Key`. Its threshold is at least 1, at most the number of keys and at most 15, which is the refusal `Quorum`. An anchor with a threshold of 0 would need no signature, and an anchor with no key has no threshold that fits. An anchor that names a version names its hash too, as `sha256:` and 64 lower-case hexadecimal digits, and an anchor that names no version names no hash, and any other pair is the refusal `Invalid`.
4. At least the anchor's threshold of the anchor's keys are among the signers. The refusal is `Quorum`.
5. At least the document's own `admin_threshold` of its own admin keys are among the signers. The refusal is `Quorum`.

A coordinator's anchor of a tenant may also hold read keys: the creating device's read key, which signs the tokens of the owner's calls until the tenant has a head (proto.md, OwnerService). There are at most 4, each a read key's key line (an `ecdsa-sha2-nistp384` or `ecdsa-sha2-nistp256` key, and no FIDO key), no 2 of them 1 secret, and none 1 secret with an anchor admin key, so a key has 1 role. They are held to this, a breach is `Limit` or `Key`, and no rule of a first document reads them. (no vector: a coordinator's anchor, which the corpus does not hold; pkg/policydoc's `CheckAnchorReadKeys` holds them to this, and its tests cover it)

A first document that replaces the anchor's keys or changes the threshold still needs the anchor's whole threshold, which is stricter than a later document because a first document has no earlier change to take 1 signature from. A signer counts toward a rule only when the signer is in the set that the rule names, so a signer that is in both sets counts for both. A verifier of a first document supplies a trusted set that holds the anchor's keys and the document's own admin keys, since otherwise a signer that a rule would count is never seen. (no vector: a check against an anchor, which the corpus does not hold; pkg/policydoc's tests cover it)

### An anchor at a version

A reader that holds no head does not have to enrol at version 1. The owner's device, from a head that it has verified, writes the reader an anchor at that head's version `N`: the admin keys and threshold of the document at version `N`, so that no key that an earlier document removed is in it, with `N` and the hash of that document. The anchor admits 1 document, the one at version `N` whose hash is the anchor's hash, and checks it as a first document above, with rule 1 as given there. Its `previous` is not read, because the hash says which document it is. Its expiry is not read either, because the device that wrote the anchor recorded that document itself, and so that an owner who let the head lapse can still enrol and renew it. A tenant's first document, which an anchor with no version admits, has only its expiry to show that it is current, so that check stays for it. Every read of the head after enrolment refuses an expired head ("Following the chain"). The anchor's keys and threshold are that document's admin keys and threshold, with each key compared by its encoding, and an anchor whose keys or threshold differ is the refusal `Invalid`. It admits the document at version `N` plus 1 as it admits any later document, by the rules of "Following the head", and it never admits an earlier one. (no vector: a check against an anchor, which the corpus does not hold; pkg/policydoc's tests cover it)

Both quorum rules of a first document apply, so the document at version `N` needs the signatures of the anchor's threshold of its own admin keys. A document that replaced the admin keys under the quorum of the document before it, and that none of its own keys signed, is not a document that an anchor can name. The owner's device adds the signatures of its new keys to that document first, which changes no byte that the hash covers. (no vector: a check against an anchor, which the corpus does not hold; pkg/policydoc's tests cover it)

A routine CA that a server starts by its applied grants document (hostreport.md, "The host's routine CA") has no owner's device to write its anchor, so it writes its own. Its keys and threshold are that document's `admin_keys` and `admin_threshold`, and it takes the version and the hash from the head that it fetches first. It MUST take that head only when these steps pass, in this order, and MUST save no anchor when one fails. Keys compare by their encodings, and a list of keys compares as a set of encodings, so neither its order nor a comment counts. (no vector: needs the CA's store and the coordinator)

1. **The rules.** The head passes rules 2 to 4 of "A tenant's first document" against the document's keys and threshold. Otherwise the rule's own refusal.
2. **The admin keys.** The head's admin keys are the document's `admin_keys` as a set, and its `admin_threshold` is the document's. Otherwise `Invalid`.
3. **The CA.** The head's `routine_ca` is the CA's own key, and its `routine_ca_operator` is `customer`. Otherwise `Invalid`.
4. **The CA host.** The head has a `ca_host` whose `name` is the document's server and whose `relay_key` is this server's own relay key. Otherwise `Invalid`.
5. **The document's head.** The head's `expires` equals the document's `expires`, which the compile copies from the policy that it compiles and signer.md's "The bundle tie" holds to that policy exactly. `expires` doesn't grow with the version, because each publish sets it from its own lifetime (`tlmaccess publish --policy-life`), so only equality ties the head to the document. A head that has moved on since the document fails this step, and the CA takes its first head after it applies the next document. Otherwise `Chain`.

It then saves the head's version and hash as its anchor at a version, in the place of the owner's device in step 1 of "Following the chain". A CA whose store already holds a record MUST keep it and write no anchor, so that a restart never moves it below the head that it holds. (no vector: needs the CA's store and the coordinator)

The hosted CA (hostedca.md) has no owner's device and no applied grants document. Its anchor for a tenant is the anchor of the tenant's pending slot, which is the admin keys and the threshold that the bind job carried ("The pending slot" in hostedca.md). It MUST take as its anchor at a version only the document that these steps find, and MUST save no anchor when they find none, so that the key stays pending. Keys compare by their encodings, and a list of keys as a set of encodings, as above. (no vector: needs the hosted CA's store and the coordinator)

1. **The rules.** The document passes rules 2 to 4 of "A tenant's first document" against the anchor's keys and threshold, so it verifies under the anchor's keys before any byte of it is read. Otherwise the rule's own refusal.
2. **The admin keys.** The document's admin keys are the anchor's keys as a set, and its `admin_threshold` is the anchor's. Otherwise `Invalid`.
3. **The CA.** The document's `routine_ca` is the pending key, and its `routine_ca_operator` is absent. Otherwise `Invalid`.
4. **The CA host.** The document has a `ca_host` whose `name` is the reserved CA host name of hostedca.md and whose `relay_key` is the vendor relay key. Otherwise `Invalid`.

The hosted CA tries the tenant's stored head first, and when the head fails a step, which a head that has moved on since the publish that named the key does when it changed the admin keys, it fetches the version below it with `GetPolicy` and tries that, down to at most 64 versions below the head. The walk stops at the first version that verifies under the anchor's keys and does not name the pending key as its `routine_ca`, because the key is new and no version below one that names another key can name it. There is no step 5, because no grants document ties the hosted CA to an `expires`, and a document's expiry is not read here, as for any anchor at a version. The hosted CA then replaces the tenant's whole record, anchor and head, with the document's version and hash as a new anchor with no head, and makes the pending key current, in 1 write (hostedca.md, rule 2 of "The pending slot"). That write is a new anchor of the kind that an owner's device saves, and it does not go through step 4's save rule of "Following the chain", so that the rule which refuses a lower or other chain still holds for every other write of the record. The hosted CA then follows the chain from that anchor to the stored head by "Following the chain". (no vector: needs the hosted CA's store and the coordinator)

### Following the chain

A reader that follows the policy chain holds 1 verified head and walks forward from it 1 version at a time. The agent and the owner's tool use that reader, and from v0.2 the approver does too. The reader keeps its anchor and its head in 1 record in its own store, so that losing the record loses both. A reader MUST do the following, and nothing else decides that a document is trusted but that store, which is trusted as the anchor is: a store that an attacker can write decides the head.

1. Take the anchor from the store, and refuse as follows.
   - Refuse with `Invalid` a store that holds no anchor, until the owner's device saves a fresh anchor as a record with no head.
   - Refuse with `Invalid` an anchor that names no version.
   - Refuse with `Chain` a saved head that is below the anchor's version, and one at the anchor's version whose hash is not the anchor's. A head above the anchor's version is admitted on the store's word.
   - Refuse with `Invalid` a record whose version is not its head's version, which is 0 with no head.
   - Refuse with `Invalid` a verifier, a fetch or a store that is missing.
2. With no head, fetch the version of the anchor, verify it with the anchor's keys and then with the anchor's and its own admin keys together, as a first document's rule 5 needs, and check it as an anchor at a version. With a head, fetch the head's version again, and refuse with `Chain` a coordinator that holds no such version or serves other bytes for it, because 2 documents at 1 version are a fork and a version that is missing is a rollback.
3. Fetch the version after the head's, and stop when the coordinator holds none. A fetch reads at most 4 MiB of document and 16 signatures of at most 16 KiB each. Verify the document by the admission rule of "The chain and the quorum", and then apply the checks of "Following the head" except rule 4, its expiry. A document that is not the next version is refused by those checks as a version that is not the head's plus 1. The walk does not read a version's expiry, so that a version which expired after a later one superseded it never stops a reader below the head, and a reader that was offline for that time reaches the head and its revocations. A walk that ends on a version that has expired holds it as the head, and the reader then refuses to give it out, as the paragraph after these steps says, so the reader decides nothing by an expired policy and never falls back to an older one.
4. Hold the document as the head only after the store has kept it with the anchor, its signatures and the keys that signed it, so that a restart verifies the head again and resumes from it, and a crash between versions loses at most the version in progress. A save MUST replace the record only when the record holds the reader's anchor (its version and hash) and the head that the reader holds, so that 2 readers of 1 store cannot move it backwards, and a reader cannot write an older anchor over one that the owner's device saved since. A save that finds another anchor or head MUST be refused with `Chain`. A save is a temp file that is synced and renamed over the record, so that a crash leaves a whole record.
5. Walk at most 64 versions in 1 call. Each costs a fetch of up to 4 MiB and up to 16 runs of `ssh-keygen`, and the next call resumes from the head that the last version saved. The cap never refuses a version, so it holds back no revocation.

A reader that follows these steps trusts no key that a version it has verified ousted. A store that is restored from a backup takes the anchor back with it, so the reader is as current as the backup.

A head may have expired, because the walk does not read a version's expiry and a head's expiry is not read when its successor is checked. The reader MUST refuse with `Expired` to give out an expired head, so that the caller does not read the expiry itself. The reader MAY give the held head out apart from its expiry to build the document that follows it, which is the one that renews a lapsed head, and MUST NOT give it out to decide anything. (no vector: a procedure of the reader, which a corpus case cannot show; pkg/policydoc's `Follower` does no I/O of its own, and its follower tests cover the procedure, including with `TestFollowerRefuses` that no key which a verified version ousted is trusted, in the row for a key that the second of 3 versions ousted and that signs the third)

## Lookups

Six lookups answer the questions that the coordinator, the CA, the signers and, from v0.2, the approver and the owner's device ask of a parsed document. Every consumer MUST apply them as written here, so that no 2 consumers disagree about a request. They read the document and the arguments and nothing else. (no vector: lookups over a parsed document, which the corpus does not hold; pkg/policydoc's lookup tests cover them)

### Which servers a target covers

A target `on` covers the server whose key in `hosts` is `name` and whose host object is `h` when `on` is `*`, when `on` equals `name`, or when `on` is `tag:` followed by a tag that is in the `tags` of `h`. Nothing else covers it. In particular, an alias in `names` or an address in `addrs` is not a name for this purpose. A server that the document does not have is covered by no target. (no vector: a lookup over a parsed document, which the corpus does not hold; pkg/policydoc's lookup tests cover it)

### What a request for access may get

The request names an agent, a server, an account and a command, which is empty when the request names none. The answer is either that no grant covers the request, or a longest lifetime in seconds together with the command the certificate is bound to and whether the login is a role's routine login. Where this file says a grant is considered, the agent is the grant's `who`, and the server is covered by the grant's `on` by the lookup above.

1. A request by `owner` is covered by no grant.
2. The approval grants are considered first. An approval grant counts when its `as` equals the account. The answer is the longest `max_s` among them, with no bound command and no routine mark. If at least 1 counts, the answer is final.
3. Otherwise the routine grants are considered. A routine grant is a grant that is neither an approval nor an envelope grant. It counts when the account of the role it names, in the server's version of the role or else the global one, equals the account, and its `command` equals the request's command, where the empty string equals only the empty string. Its lifetime is its `ttl_s`, or 3,600 when absent. The answer is the longest of them, bound to the command of the grant and marked as a routine login.
4. Otherwise no grant covers the request.

The owner's grants, the envelope grants and the approval grants of other accounts never count. A routine grant counts by its role's account and never by the role's name, because the server creates the account and a certificate for the name would reach another account or none. (no vector: a lookup over a parsed document, which the corpus does not hold; pkg/policydoc's lookup tests cover it)

### What the routine CA may issue

An ask names an agent, a server, an account, a command that is empty when there is none, and a lifetime (agentdoc.md, "The ask"). The routine CA may sign a certificate for it only if all of the following hold, checked in this order, and otherwise it refuses with `Scope`.

1. A grant allows the ask. Either the request lookup above, for the ask's agent, server, account and command, answers with a routine login, or an envelope grant is considered whose `as` equals the account and whose `commands` holds the command, on a server that has no `root_account`. Root can't log in on a server that has one, so a certificate for root there would open no line. An approval grant that counts in the request lookup hides the routine grants of its account, as it does there, and never hides an envelope grant, which bounds root to the commands it lists.
2. The lifetime is greater than 0 and at most the routine login's lifetime, or else the longest `ttl_s` of the envelope grants that allow the ask.
3. The document satisfies rule 15 of "Rules a document satisfies on its own". A reader has applied it already, and the CA applies it again because a vendor-held CA that signed root would undo the rule, whatever that reader missed.

(no vector: a lookup over a parsed document, which the corpus does not hold; pkg/policydoc's lookup tests cover each check)

### Which accounts the routine CA may issue for

An agent, a server and an account are covered when some command, the empty one included, makes rule 1 of "What the routine CA may issue" hold for an ask with that agent, server, account and command. An owner's device reads this from v0.2 to judge a login, whose login object names no command (`auditlog.md`, step 4 of "The login check"). (no vector: a lookup over a parsed document, which the corpus does not hold)

### What a delegate may sign

Every consumer of this lookup is v0.2: the delegated approver (access#38), the coordinator's `ApproverService` (access-coordinator#45) and the host delegate (access#652). No v0.1 component signs a delegate's certificate or judges one by it.

A delegate that signs a certificate states the delegation's ID, an agent, a server, an account, a command that is empty when there is none, and a lifetime. The delegate's keys may sign it only if all of the following hold, checked in this order, and the first that fails gives the refusal named.

1. The document has the delegation. Otherwise `Scope`.
2. The delegation has not expired, which is when the current time is before its `expires`. Otherwise `Expired`.
3. The scope has the `cert` kind. Otherwise `Scope`.
4. At least 1 of the scope's `hosts` covers the server, by the lookup above. Otherwise `Scope`.
5. The account is in the scope's `accounts`. An empty list allows no account. Otherwise `Scope`.
6. The agent is an agent of the document. Otherwise `Scope`.
7. The scope's `agents` is empty, or the agent is in it. Otherwise `Scope`.
8. The lifetime is greater than 0 and at most the scope's `max_ttl_s`, or 86,400 seconds when that is absent. Otherwise `Scope`.
9. The certificate ends no later than the delegation expires, which is when the current time plus the lifetime is not after `expires`. Otherwise `Scope`.
10. The scope's `commands` is empty, or the command is in it. An empty command is never in a non-empty list. Otherwise `Scope`.
11. The command is not empty, or the account does not reach root on that server, as defined below. Otherwise `Scope`.

Checks 1 to 7 say whether the request lies inside the delegation's authority: the delegation, its kind, and the server, account and agent it covers. Checks 8 to 11 judge the lifetime and command that the agent asked for. A service that shows a delegate only what it has authority over MUST leave a request that fails any of checks 1 to 7 out of every listing, and MUST answer a call that names one as it answers an ID that it does not hold. It MUST show a request that fails only checks 8 to 11, and refuse to store a certificate for it with `Scope`. Check 9 depends on the time, so a request that the delegate could see does not vanish from its view as the delegation nears its end. (no vector: a lookup over a parsed document, which the corpus does not hold; pkg/policydoc's lookup tests put each check on its side)

Whether a key of the delegation signed is the verifier's. A certificate carries 1 signature, so it needs 1 key of a delegation with the `cert` kind, and `quorum` counts only for delegated grants documents. Checks 6, 9 and 11 hold the certificate to what the server renders from the grants document: the agent is one of the document's, the certificate ends before the delegation does, and a certificate for an account that reaches root carries a command. (no vector: a lookup over a parsed document, which the corpus does not hold; pkg/policydoc's lookup tests cover it)

An account reaches root on a server when it is in the set that this walk builds.

- The set starts with `root` and `toor`.
- It adds the server's `root_account`, if it has one.
- If the server has a root account and a target, it adds the server's owner account, which is the user before the `@` of the target.
- It adds the account of every role that has at least 1 sudo command.
- It adds the account of every role that holds a group on the root-group list of any OS family (spec/bundle.md, "Rules the format leaves to other tools"), because the document names no OS and apply seeds the same accounts (bundle.md, "Accounts that reach root").
- It then adds the account of every role that has at least 1 command in `sudo_as` for a user already in the set, and repeats until it adds nothing.

For each role the server's own version of the role is used when the host object has one with that name, and the global role otherwise. (no vector: a lookup over a parsed document, which the corpus does not hold; pkg/policydoc's lookup tests cover it)

### The owner's login principals

The owner's login principals are `account@server` for each grant of the owner, with its `as` as the account, on every server whose host object its `on` covers, as "Which servers a target covers" says, except `root@server` on a server whose host object has a `root_account`, because root can't log in there. On such a server the owner's root access is its login as the `root_account`, which an owner grant with that account as its `as` gives, and a grant `as` root gives nothing there. They are a set, with each principal once. A certificate for the owner's own logins MUST name exactly these, and a reader that checks one MUST compare the two as sets. (no vector: a lookup over a parsed document, which the corpus does not hold; pkg/policydoc's lookup tests cover it)

## The key list

The owner's tool signs a key list beside every policy document. It records each admin key with its label and kind, and each read key, of the policy that it names. A device that joins later or recovers learns from it which keys the owner holds, from a source that an admin key signed and not from the coordinator's word. The list is canonical JSON like a policy document, with a closed field set, and it is signed in the namespace `tlmaccess-keylist`.

### The key list object

| Field | Type | Presence | Limits | Meaning |
|---|---|---|---|---|
| `admin_keys` | array of admin key objects | required | 1 to 16 | The admin keys of the policy that `policy` names, each with its label and kind. |
| `policy` | string | required | `sha256:` and 64 lower-case hexadecimal digits | The hash of the policy document that the list is signed beside, spelled as a `previous` is. |
| `read_keys` | array of read key objects | optional | At most 16 | The read keys of that policy. Absent means none. |
| `tenant` | string | required | Tenant ID | The tenant ID of the policy (README.md, "Terms"), so that a list of one tenant cannot be given to another that has the same owner. |
| `version` | unsigned integer | required | An integer from 1 to 2^53-1 | The version of the policy that `policy` names. |

The list is at most 73,728 bytes, and a reader MUST refuse one over it with `Limit`. The largest legal list has 16 admin keys and 16 read keys, each key line written at 1,024 bytes with a comment of backslashes, each read key with a `seal_key`, each label at 32 bytes, and a `tenant` and a `version` at their caps, and it is 66,824 bytes. (no vector: the corpus holds no key list)

### The rules of the key list

- The signature is a detached SSHSIG in the namespace `tlmaccess-keylist` by 1 of the admin keys of the policy that `policy` names. A verifier MUST accept the list only if the signature verifies under 1 of those keys, so it refuses a key that the policy does not list, and a signature in the namespace `tlmaccess-policy`. It asks for 1 signature, whatever `admin_threshold` is, because each admin key signs the list on its own, so that a key used alone at recovery can say which list it last signed. (no vector: the corpus holds no key list)
- A verifier MUST check the size before it verifies, and it MUST NOT read the list before the signature has verified. (no vector: an order of operations in the consumer, which a corpus case cannot show; pkg/policydoc's tests cover it)
- A `tenant` that is not a tenant ID MUST be refused with `Name`. A `version` of 0, a `policy` that is not a hash, and an empty `admin_keys` MUST be refused with `Invalid`. (no vector: the corpus holds no key list)
- The keys of the list are held to the rules that hold them in the policy document. A key that is not exactly 1 public key in its one spelling, a read key that is not `ecdsa-sha2-nistp384` or `ecdsa-sha2-nistp256`, a key that is in 2 places, an admin key that is also a read key included, a `seal_key` that is not a P-256 point in its one spelling, a `seal_key` of 2 read keys, and a `seal_key` that is the point of a P-256 admin or read key, FIDO or not, MUST be refused with `Key`. A label that is not an account name MUST be refused with `Name`. A label that 2 admin keys share, a kind outside the 5, a read key whose `device` is the label of no admin key, and a device with 2 read keys MUST be refused with `Invalid`. (no vector: the corpus holds no key list; pkg/policydoc's tests cover a row for each rule that the policy document's rules share)
- A list is the list of a policy when it is the list that the policy gives: its `tenant` and `version` are the policy's, its `policy` is the hash of the policy's bytes, and its `admin_keys` and `read_keys` are the policy's, in the policy's order. A signer MUST build the list from the policy that it signs beside and compare it with the list that it is shown before it signs, and a reader that holds the policy MUST do the same before it counts the list as the policy's. (no vector: needs the policy)
- A reader that holds a policy head MUST verify the list under the head's admin keys and refuse, with `Chain`, a list whose `tenant` is not the head's or whose `policy` is not the head's hash. A signature by a current key does not make an older list current, so without this check a list of an earlier version, or of another tenant of the same owner, would pass. (no vector: needs the head)
- A reader that holds no head and holds an admin key of the owner's chain, such as an owner's device that recovers with its backup key, MUST verify the list under that key and refuse, with `Chain`, a list of another tenant. It MUST NOT read `policy` before the signature has verified. It then MUST fetch the policy that `policy` names, check that the bytes hash to it (refusing a mismatch with `Chain`), and follow the chain from that policy to the head by the checks of "Following the chain", and it MUST NOT trust any key that the list names until that has succeeded. (no vector: needs the coordinator and the chain)
- A reader that holds no head and no admin key of the owner's chain, such as an agent that joins with its join token or a new owner device that joins with its device token (pairing.md, "The device invite"), reads no key list. A new device's own admin key is in no list yet, so no list could tell it which keys the owner holds. Its anchor is the version and hash of a policy that it trusts by another path, which for both is its token's `VERSION` and `HASH`. It MUST fetch that policy, refuse with `Chain` bytes that do not hash to the anchor, and follow the chain from it to the head by the checks of "Following the chain". Bytes whose hash the reader already trusts are authenticated by that hash, so it MAY decode them, after their size cap, before it verifies their signatures, to learn the keys that those signatures are checked under. (no vector: needs the coordinator and the chain)
- An account's first publish MUST carry a key list that every admin key of its policy that the publishing device can sign with has signed, the backup key included, as signatures of the 1 `keylist` of its `PublishPolicy` (proto.md). A key that has signed no list cannot start a recovery, because a reader that holds only that key has no other way to tell a real list from one that a coordinator made. A recovery key whose key file the publishing device wrote (recoverykey.md) is one that it can sign with. When the run stops before every such key has signed, the device MUST open the files again and publish the same policy with its list signed by them, as a `PublishPolicy` of the same policy whose list gains signers, and the owner's tool MUST report the first publish as unfinished until then. An admin key that another device holds MUST sign that list when its device first follows the head, as a `PublishPolicy` of the same policy whose list gains a signer. A coordinator does not check which admin keys signed, and takes a list that 1 of them signed, as proto.md's `PublishPolicy` says. (no vector: a duty of the owner's tool at setup)
- A reader keeps, for each admin key and tenant, the list with the highest `version` that the key signed. It MUST refuse a list whose `version` is not above the held one with `NotNewer`, which includes a list of the same `version` that differs from the held one, because 1 policy version has 1 list. A reader MUST count a held list only while it verifies under the head's admin keys. That keeps an older signed list from putting back keys that a later policy removed, but only for a reader that already holds a list of that key. A reader that holds none relies on the 2 rules above. The held list itself is no refusal: a resend of it is a duplicate and changes nothing, so an upload that is retried after a lost response succeeds. A reader MUST NOT compare lists of different tenants. (no vector: needs state; pkg/policydoc's `CheckKeyListReplaces` holds the comparison with the held list, for the coordinator and the owner's tool alike, and that the held list still verifies is the caller's)

### Example

This is the list of the smallest policy document in "The policy object", whose `policy` is the hash of that document's bytes.

```json
{"admin_keys":[{"key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBG3c9B02GKG5KwL91+XmbQZXmD7Oidj0C2I6UMoiCqV testvectors-ed25519","kind":"software","label":"laptop"}],"policy":"sha256:5e427c8fa7eaa281f44669304f22522a17a155bb60dc96ed0d8789acc1db56c1","tenant":"0b1f4c9e-7a3d-4e52-9c86-3d2a1f0e5b74","version":1}
```

## The key handle document

The owner's FIDO backup key is an admin key that signs only with its authenticator and the key handle file that goes with it. The authenticator keeps nothing, so a device that recovers needs the handle, and the owner may keep it at the coordinator. The owner's tool uploads it as a key handle document, which an admin key signs, so that the coordinator cannot hand back the handle of another key, or an older one, and be believed. The document is canonical JSON like a key list, with a closed field set, and it is signed in the namespace `tlmaccess-key-handle`. The document is v0.2: the owner's tool builds and checks it in access#421 and the coordinator stores it in access-coordinator#114, so no v0.1 tool uploads or reads one.

### The key handle document object

| Field | Type | Presence | Limits | Meaning |
|---|---|---|---|---|
| `handle` | string | required | At most 8,192 bytes as written, and the text of rule 4 | The key file, exactly as ssh-keygen writes it. It is encrypted under the owner's passphrase, and rule 5 says what it holds. |
| `key` | string | required | Exactly 1 public key of type `sk-ecdsa-sha2-nistp256@openssh.com`, in the key line spelling | The admin key that the handle is for. |
| `label` | string | required | Account name | The label of that admin key in the policy. |
| `tenant` | string | required | Tenant ID | The tenant ID that the owner signs the document for (README.md, "Terms"), so that a handle of one tenant cannot be given to another that has the same owner. |
| `ts` | unsigned integer | required | An integer from 0 to 2^53-1 | The Unix time in seconds at which the owner signed the document. |

The document is at most 12,288 bytes, and a reader MUST refuse one over it with `Limit`. The largest legal document has the longest `handle` that a string may be written with and whose encrypted section is a multiple of 16 bytes, a `key` written at 1,024 bytes with a comment of backslashes, and a `label`, a `tenant` and a `ts` at their caps, and it is 10,193 bytes. (no vector: the corpus holds no key handle document)

### The rules of the key handle document

1. The signature is a detached SSHSIG in the namespace `tlmaccess-key-handle` by 1 of the admin keys of the owner's policy head. That includes the backup key itself. A verifier MUST accept the document only if the signature verifies under 1 of those keys, so it refuses a key that the policy does not list, and a signature in the namespace `tlmaccess-keylist` or any other. It asks for 1 signature, whatever `admin_threshold` is, because each admin key signs on its own, as for the key list. (no vector: the corpus holds no key handle document)
2. A verifier MUST check the size before it verifies, and it MUST NOT read the document before the signature has verified, except that a device holding no head may use an unverified document's `key` and `handle` only to drive its own authenticator and to build its own read token, as rule 10 says; it MUST NOT store, show or act on any other field until step 3 verifies the document. (no vector: an order of operations in the consumer, which a corpus case cannot show; pkg/policydoc's tests cover it)
3. A `tenant` or a `label` that is outside its grammar MUST be refused with `Name`. A `key` that is not exactly 1 public key in its one spelling, or that is not of type `sk-ecdsa-sha2-nistp256@openssh.com`, MUST be refused with `Key`, which includes an `sk-ssh-ed25519@openssh.com` key and a plain `ecdsa-sha2-nistp256` key. (no vector: the corpus holds no key handle document)
4. The `handle` MUST be exactly the text that ssh-keygen writes, or the document is refused with `Invalid`. That text is the line `-----BEGIN OPENSSH PRIVATE KEY-----` and an LF, then the standard padded base64 of the file's bytes in lines of 70 characters, the last line holding 1 to 70, each ending in LF, and then the line `-----END OPENSSH PRIVATE KEY-----` and an LF. It has no PEM header lines, no CR and nothing before the first line or after the last. (no vector: the corpus holds no key handle document)
5. The file's bytes MUST be all of the following, or the document is refused with `Invalid`. They begin with `openssh-key-v1` and a NUL byte, then the ciphername `aes256-ctr` and the kdfname `bcrypt`. The kdfoptions hold a salt of 16 bytes and a number of rounds of at least 16, which is the default of `ssh-keygen`, and nothing else. The floor is the work of each guess at the passphrase, because the coordinator hands the file to anyone who knows the fingerprint of the key. The file holds exactly 1 key. The encrypted section has a length that is a positive multiple of 16, and nothing follows it. The ciphername `none` is refused even beside the kdfname `bcrypt`, because that file holds its key in the clear. The format is what Tilism Access's own key generation writes, `ssh-keygen -t ecdsa-sk -a 100` with no `-Z`, and a reader reads the header itself, because a library that decrypts or reports "needs a passphrase" also takes a file that is not encrypted. (no vector: the corpus holds no key handle document)
6. The public key that the file embeds MUST be the key of the `key` field, compared by wire bytes, or the document is refused with `Key`. (no vector: the corpus holds no key handle document)
7. A reader that holds the policy head MUST refuse with `Scope` a document unless its `tenant` is the head's and the head has an admin key whose `label` is the document's and whose key has the same wire encoding as the document's `key`. It compares the bytes and not the identity of the secret, which the key twin rule uses to count signers, because a handle names 1 exact FIDO key: the plain `ecdsa-sha2-nistp256` key with the same point has the secret and cannot load the handle. (no vector: needs the head; pkg/policydoc's tests cover the twin row)
8. A reader keeps, for each tenant and label, the `ts` of the document with the highest one that it holds, as the floor. It MUST refuse a document whose `ts` is not above the floor with `NotNewer`, and one whose `ts` is more than 10 minutes past its clock with `Invalid`, the window of the host key document (hostreport.md), so that a `ts` far in the future cannot hold the floor out of reach. A resend of the held document is a duplicate and no refusal, so that an upload that is retried after a lost response succeeds and changes nothing. (no vector: needs state)
9. A document counts as held only while it verifies under the admin keys of the head and passes the check of rule 7. When the head changes, a reader MUST run both again on the stored bytes. A document that fails is no longer used, but its `ts` stays the floor, so that only a newer document replaces it. (no vector: needs state; pkg/policydoc's `CheckHandleFor` and `CheckHandleReplaces` hold rules 7 to 9 for the coordinator and the owner's tool alike, `CheckHandleReplaces` and `hostreport.CheckReplaces` share the comparison of `ts` with the floor and the clock in internal/sigdoc, and the caller passes the floor, which is the `ts` of the document it holds whether or not that document still verifies, and passes the held document only while it counts)
10. The owner's tool MUST run these checks on any document that a call returns, before it writes the file at mode 0600 with its `.pub`, and it MUST NOT trust the coordinator's copy of a handle. They are, in this order:
    1. The document's `key` has the fingerprint that the tool asked for, written as proto.md writes the `fingerprint` of `GetKeyHandleRequest`.
    2. The document verifies under the admin keys of the owner's policy head.
    3. The document passes the check against that head that rule 7 gives.
    4. The document passes the check against the document that the tool holds that rule 8 gives.

    The first check exists because the request carries no label, and a coordinator that is asked for 1 key can otherwise return the valid handle of another admin key, which passes every other check. The first check does not compare the `tenant`, which rule 7 checks against the head. A handle of another tenant for the same key wraps the same credential, so before that check it can sign nothing that the right handle could not. A tool that holds a head MUST run all of them before it asks the authenticator for anything. The checks hold whatever call fetched the document, and none of them needs a token. The handle gives nobody a signature, because the authenticator wraps the key under its own device secret and the passphrase encrypts the file. The checks keep a coordinator from handing the owner the handle of another key, or an older handle that the owner has since replaced.

    A device that holds no head, such as a fresh laptop, MUST recover in this order.
    1. It fetches the handle without a token and does not trust it yet, and it runs only the check of the fingerprint on the decoded document, which is the 1 reading of an unverified document that rule 2 allows.
    2. It uses the handle only to sign the read token that it builds for `GetPolicy`, and it holds the handle in memory only, writing no file, until step 3 verifies the document. An authenticator refuses a credential ID that it did not create, so a forged handle fails at the key, and the laptop chose the challenge, so a valid handle signs nothing that an attacker picked.
    3. It fetches the policy head with that token. Before it signs or publishes anything else, it checks that the head's admin keys include the key that it now holds, and it verifies the document under the head's admin keys and runs the checks of rules 7 and 8.
    4. If a check fails, recovery stops and the laptop keeps no state from it, which includes the handle file, its `.pub` and the head that it fetched.

    (no vector: needs the tool's state; the fingerprint is the text that `ssh.FingerprintSHA256` writes)

### Example of a key handle document

This is the document for the label `backup-1` of the corpus's tenant, whose key is `testvectors/sshsig/pub/sk-ecdsa-sha512-authored.pub`. The salt and the encrypted section of its file are random bytes, because no reader decrypts them.

```json
{"handle":"-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABCXb9e/l2\nlv8SgiAfqjh5KOAAAAZAAAAAEAAAB/AAAAInNrLWVjZHNhLXNoYTItbmlzdHAyNTZAb3Bl\nbnNzaC5jb20AAAAIbmlzdHAyNTYAAABBBM4Urfytbcm9dT1MOPSmAgiJenLKQa4HhrXioK\nquatNBxZjNFv0Af2cdUY8WXFD6F35mow0Ho0+djWNAHRdCSV4AAAAEc3NoOgAAAQB/trfl\n79SVOh4uvKo2mW1Inr3/lGdXuPt/+Wcrbm9M9BtcblnuTLt8yNaLsz8M32XASRlWstYgWF\naljUEqmJE2yXNeCX3vpVJls6Tj4s6erplADy0344sFtN5K7yWNVlET8SaKRUsHNMXz4TDz\nmuQFjQzhDn/4pMzm0daETXistycF+uyP5thxBaOhyqHVI/b+zhHRJGdjF2Bc0dpwo1SukD\nB1kUbTUODc+cWvpCZdOBTEeUVp5FGKGECgcmemOaSFa3pDhazw9zvs6X8HplBSf3dR9zOa\ntH2X2A1puXW0jt4nup+t4A4a++kq6jK2WT59/HoQAsMV7J8CLiGvEHGA\n-----END OPENSSH PRIVATE KEY-----\n","key":"sk-ecdsa-sha2-nistp256@openssh.com AAAAInNrLWVjZHNhLXNoYTItbmlzdHAyNTZAb3BlbnNzaC5jb20AAAAIbmlzdHAyNTYAAABBBM4Urfytbcm9dT1MOPSmAgiJenLKQa4HhrXioKquatNBxZjNFv0Af2cdUY8WXFD6F35mow0Ho0+djWNAHRdCSV4AAAAEc3NoOg==","label":"backup-1","tenant":"0b1f4c9e-7a3d-4e52-9c86-3d2a1f0e5b74","ts":1700000000}
```

## Refusals

Each row is a reason that a reader gives, or that the owner's compile gives where the row says so, written as the name of the sentinel error without its `Err` prefix. This is also the `reason` code of a corpus case. The first 6 rows are the refusals of the decoder, which canonical-form.md describes in full.

| Reason | When a reader gives it |
|---|---|
| `NotCanonical` | The bytes are not the canonical form of what they say, or are not JSON at all. See canonical-form.md. [vector: policydoc/policy-refuse-not-canonical] |
| `DuplicateKey` | An object writes 1 key twice. See canonical-form.md. [vector: policydoc/policy-refuse-duplicate-key] |
| `UnknownField` | An object has a key that no field of its type has. See canonical-form.md. [vector: policydoc/policy-refuse-unknown-field] |
| `MissingField` | An object lacks a required field. See canonical-form.md. [vector: policydoc/policy-refuse-missing-field] |
| `FieldType` | A value has the wrong JSON type for its field. See canonical-form.md. [vector: policydoc/policy-refuse-wrong-type] |
| `Limit` | The document exceeds a limit of the decoder, or an array or object exceeds the cap of its field, or an anchor holds more than 16 keys, or a key handle document is over 12,288 bytes. See canonical-form.md. [vector: policydoc/policy-refuse-over-a-cap] |
| `Key` | A key field is not exactly 1 public key under the key line rules, a read key is not `ecdsa-sha2-nistp384` or `ecdsa-sha2-nistp256`, a sync key is not `ecdsa-sha2-nistp384`, a revoked host key is a FIDO key, or a key appears in 2 places, or 2 keys of an anchor are 1 secret, or a `seal_key` is not a P-256 point in its one spelling, is the seal key of 2 read keys, or is the point of a P-256 key, FIDO or not, or the `key` of a key handle document is not an `sk-ecdsa-sha2-nistp256@openssh.com` key, or is not the key that its `handle` embeds. [vector: policydoc/policy-refuse-admin-key-twice] |
| `Namespace` | The message was verified in a namespace other than `tlmaccess-policy`. [vector: policydoc/policy-refuse-other-namespace] |
| `Name` | A name, label, command, address, target or tenant is outside its grammar, which includes the `label` and the `tenant` of a key handle document, or 2 hosts share a name or an address. [vector: policydoc/policy-refuse-bad-tenant] |
| `Invalid` | The document is well formed and breaks a rule of the format, such as a threshold above the number of admin keys, a grant for an agent that the document does not declare, or an envelope under a vendor-run CA, or an anchor whose version and hash do not go together, or a follower whose store holds no anchor, whose anchor names no version, or whose record names another version than its head's, or a routine CA's first head that fails step 2, 3 or 4 of "An anchor at a version", the hosted CA's steps included, or a key handle document whose `handle` is not the text that ssh-keygen writes or holds a file that is not encrypted as rule 5 of the key handle document says, or whose `ts` is more than 10 minutes past the reader's clock. [vector: policydoc/policy-refuse-threshold-0] |
| `Chain` | The document does not follow the head it is checked against: another tenant, a version that is not the head's plus 1, a `previous` that is not the head's hash, or a first document that is not version 1 or not the version and hash that its anchor names, or a coordinator that serves another document, or none, as the version that a follower holds, or a follower's saved head below its anchor or at the anchor's version with another hash, or a routine CA's first head whose `expires` differs from its applied grants document's, or a save over a store that no longer holds the anchor and the head the follower held. A key list that names another tenant or a policy that is not the head's, or a policy whose bytes do not hash to the list's `policy`, is refused with it too. (no vector: a check against a head, which the corpus does not hold; pkg/policydoc's tests cover the document cases, and the key list cases wait for the reader in the CLI) |
| `Quorum` | Fewer distinct admin keys of the head signed than the change needs, no recovery key of the head signed a change that count 2 of check 5 holds to, which includes a document with a recovery key after a head with none, fewer of the document's own admin keys signed than its new threshold, or the anchor of a first document has a threshold under 1, above the number of its keys or above 15. (no vector: a check against a head or an anchor, which the corpus does not hold; pkg/policydoc's tests cover it) |
| `Expired` | The document's expiry has passed, or the delegation's has. (no vector: a check against the clock, which the corpus does not hold; pkg/policydoc's tests cover it) |
| `NotNewer` | The `version` of a key list is not above that of the list held for the same admin key, or the `ts` of a key handle document is not above the floor of its tenant and label. A resend of the held list or document is no refusal. (no vector: needs state) |
| `RootGroup` | A role joins a group that reaches root on the OS family that the owner's tool compiles for, as bundle.md defines, judged host by host. Only the owner's compile returns it, and a reader of a document never does. (no vector: the compile's check, outside the parse rules; pkg/policydoc's tests cover it) |
| `CannotClose` | A closure of a head can't meet its need (signin.md, "What a closure needs"): the closing keys, which are the admin keys whose kind is neither `recovery` nor `software`, number fewer than the threshold, so no set of its signers can close the account. Only a closure's check gives it. (no vector: a count over a parsed head, which pkg/policydoc's tests cover) |
| `Scope` | A certificate is outside what a delegation's scope allows, or names a delegation the document does not have, or a key handle document is for another tenant than the head's or for a key that is no admin key of the head under its label. (no vector: a lookup over a parsed document, which the corpus does not hold; pkg/policydoc's lookup and key handle tests cover it) |

## Security considerations

This file assumes a hostile coordinator, which serves the documents and can serve any bytes, a thief who holds some of the owner's keys, a hostile or compromised signer or delegate, a hostile network between a device and a service, and, for the routine CA, a vendor that holds it.

Against a hostile coordinator, the reader's order of operations ("Signing and verification") keeps a document's own keys from admitting it ("The chain and the quorum"). A reader refuses another tenant, a version that is not the head's plus 1, a `previous` that is not the head's hash, and a coordinator that serves other bytes for a version it served before ("Following the head" and "Following the chain"). The key list and the key handle document are signed by an admin key and checked against the head, so the coordinator cannot give a device that holds the head a list of another tenant, another key or an older version. What stays open is that a coordinator can withhold a newer version, and that a device with no held handle cannot tell an older handle from the current one. A reader then holds the head it has, and the expiry bounds that, because a reader refuses to give out an expired head. A routine CA that writes its own anchor ("An anchor at a version") takes only a first head whose `expires` equals its applied grants document's, so the coordinator can serve it only a head with that same `expires`. 2 heads share an `expires` only when 2 publishes set the same instant, which the coordinator can't cause, so in practice it is the head that compiled that document. What stays open is that the coordinator can withhold the heads newer than the first, which the CA's walk forward and the expiry bound as for any reader. The hosted CA takes only a head that its pending slot's anchor signed and that names its pending key and the vendor relay key, and that anchor is whatever a bind job carried, so a coordinator that makes a bind job of its own can make the hosted CA follow a chain that no owner signed. No host takes a certificate under such a chain, and what that costs the owner is hostedca.md's, "Security considerations". A store that an attacker can write decides the head, so the store is as trusted as the anchor.

Against a thief who holds fewer admin keys than the threshold, a change of the admin keys, the read keys, the break-glass keys, the owner's grants, the console or the threshold, and the removal of a revoked host key, needs the head's threshold, and a change against the recovery keys needs a recovery key's signature when the head has one ("How many signatures a change needs" and "Recovery keys"). What stays open is a thief who holds the threshold of owner devices when the head has no recovery key. A tenant whose first document designates none can't gain the protection without enrolling again. A recovery key alone is no help to an owner who holds fewer keys than the threshold.

Against a hostile signer or delegate, a delegate signs only within its scope and until its expiry, never signs a policy document, and signs a certificate for an account that reaches root only with a command ("What a delegate may sign"). Under a vendor-run routine CA, a document holds no envelope grant and no routine grant to a role whose account reaches root (rule 15 of "Rules a document satisfies on its own"), so root comes only from a per-request approval, and a routine grant of a document that names such a CA lives at most 3,600 seconds, which bounds a stolen certificate and not the vendor that holds the key. The `kind` of an admin key, other than `recovery`, is what the signer reported and nothing verifies it, so no check treats it as true. Under the signer's narrow root check ("The services object"), what stays open is that the signer can show and sign a document that every other reader refuses.

Against a hostile network, a device checks a service's certificate against its pin and takes no root that the pin does not name, so a leaf pin trusts no root and a root pin trusts the root whose exact bytes it names ("Checking a pin"). What stays open is a `sha256:` pin, which does not survive a renewal of the service's leaf. A stolen host key is held off by `revoked_host_keys`, and what stays open is that the field is read from v0.2 and no device writes it before a later release. The names, targets, key lines and addresses that this file allows are each 1 spelling at the byte level with no control character, so that no reader reads a target as an option, a host name as an address in another notation, or a key line as 2 keys.

The coordinator hands a key handle file to anyone who knows the key's fingerprint. The file holds its key under the owner's passphrase, and the work of each guess at the passphrase has a floor set by the rounds of the file's key derivation. What stays open is that an attacker who gets the file can guess the passphrase offline at that cost, although the handle alone gives nobody a signature, because the authenticator wraps the key under its own device secret.
