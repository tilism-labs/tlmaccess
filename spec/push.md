# The owner's push

A push is how the owner's device hands grants documents and revocation records to a host directly, over ssh, when the coordinator cannot deliver them. The device runs `sudo -n tlmaccess-apply receive` on the host, writes the push on its standard input, and reads 1 line of answer from its standard output. This file describes what the device writes, what the host does with it, and the answer. The client writes the format and the host reads it, so this text is the contract between them.

The words in capitals that mark a requirement are used as README.md describes. The envelope and the answer are canonical JSON, so the rules of canonical-form.md apply to their bytes and their fields, and this file does not repeat them. A push carries signed objects and adds no trust to them, and "What the host does with a push" says how the host verifies each.

## The channel

The device runs the verb `receive` of `tlmaccess-apply` through `sudo -n` over an ssh session to the host, with no argument. The ssh session and the sudo rule are what authenticate the caller as someone allowed to run the verb as root, and nothing in the push does. A host MUST exit with status 2 and read nothing when `receive` is given an argument. (no vector: the command line of a host process, which a corpus case cannot hold)

## Framing

A push is 1 to 16 lines. Each line is 1 envelope, followed by 1 LF (0x0A), and a writer MUST end every line with an LF, the last line included. [vector: push/accept-16-lines] [vector: push/refuse-no-final-lf] An envelope is canonical JSON, which has no white space outside a string and writes an LF inside a string as `\n`, so an LF ends a line and nothing else.

The whole push, with its line ends, is at most 8,912,912 bytes. That is 8.5 MiB (8,388,608 plus 524,288 bytes) for the envelopes, which is what 1 run of the host reads from its own inbox, plus the 16 line ends. A grants envelope at its cap fills more than half of that, so a push holds at most 1 such envelope, and a writer splits a larger set of objects into several pushes.

A host checks the push as a whole before it opens its state. It reads at most 1 byte past the cap, so a push over the cap costs it no more than that. A push that fails a check is refused whole: the host judges no line of it, changes nothing, writes no answer, and exits with status 1. A host MUST refuse a push whole in each of these cases, before it judges any line, and the order of the checks is not observable. (no vector: the state, the answer and the exit status of a process, which internal/host/spool's and internal/host/cmd's tests cover)

1. The push is over 8,912,912 bytes. It is refused whole. [vector: push/refuse-over-size]
2. The push is empty. It is refused whole. [vector: push/refuse-empty]
3. The last byte of the push is not an LF. It is refused whole, because the stream was cut short or was not written as this section says. [vector: push/refuse-no-final-lf]
4. The push holds more than 16 lines. It is refused whole. [vector: push/refuse-17-lines]

Each line of a push that passes is then judged on its own, as the host judges each file of its own inbox, and a line that fails the checks of the next section is not read any further and holds back no other line.

## The envelope

### The envelope object

Every field is required. The keys are written in the order of the table, which is ascending, as canonical-form.md requires.

| Field | Type | Presence | Limits | Meaning |
|---|---|---|---|---|
| `body` | object | required | a body object | The signed object and its signatures. |
| `build` | string | required | 1 to 128 bytes | The build ID of the program that wrote the envelope. The host carries it and never compares it, so it decides nothing. |
| `kind` | string | required | `grants` or `revocation` | What the object is. |
| `v` | unsigned integer | required | 1 | The version of the envelope. |

### The body object

| Field | Type | Presence | Limits | Meaning |
|---|---|---|---|---|
| `object` | string | required | standard base64 with padding and no line break, of 1 or more bytes | For `grants`, the exact signed bytes of 1 grants document (bundle.md). For `revocation`, the exact signed bytes of 1 revocation record (revocation.md). |
| `sigs` | array of strings | optional | at most 16, each standard base64 with padding and no line break, of 1 or more bytes | The armored SSHSIG signatures over the object (sshsig.md). Absent means none. |

A host MUST refuse a line whose envelope breaks the rules of canonical-form.md [vector: push/accept-line-no-envelope] or of these 2 tables, which include the following.

- A `v` other than 1. [vector: push/accept-line-version-2]
- A `build` that is empty or over 128 bytes. [vector: push/accept-line-build-129]
- A `kind` that the table does not list.
- A body field that the table does not list.
- An `object` that is empty.
- A signature that is empty.
- Base64 in any other spelling. [vector: push/accept-line-base64-line-break]

(no vector: the other refusals of the rule above and its list, which internal/host/spool's tests cover) The kind `sync`, which a host's own sync uses inside the host for a sync proof, is not a kind of a push, and a host MUST refuse a line of that kind, because a push carries no sync proof (syncproof.md). [vector: push/accept-line-sync-kind] An empty `sigs` is left out, as canonical-form.md says of an optional field, so an envelope has 1 spelling.

The envelope says nothing about the object's signers, its tenant or its server. The host reads those from the object after its signatures verify, and it takes the hash, the version and the `previous` of a grants document from the verified document and never from the envelope.

### The cap of a line

A line's envelope, without its LF, MUST be at most the cap of its kind, and a host MUST refuse a line over it. [vector: push/accept-line-at-cap] [vector: push/accept-line-over-cap] The cap of a kind is the base64 length of the largest object of that kind, plus room for 16 signatures of the largest length, plus the frame of the envelope. The base64 length of n bytes is the integer part of (n + 2) / 3, times 4.

| Part | grants | revocation |
|---|---|---|
| The largest object, as proto.md caps it | 4,194,304 bytes | 65,536 bytes |
| That object as base64 | 5,592,408 | 87,384 |
| 16 signatures of 4,096 bytes (proto.md), each 5,464 bytes as base64 plus 3 for its quotes and a comma | 87,472 | 87,472 |
| The frame: the 69 bytes of `{"body":{"object":"","sigs":[]},"build":"","kind":"revocation","v":1}`, and 128 for the longest `build` | 197 | 197 |
| The cap | 5,680,077 | 175,053 |

The frame counts the longer kind and a comma before the first signature, so each cap is an upper bound and holds every envelope whose object and signatures are within their own caps. The cap bounds the line. The object inside it is held to its own cap by bundle.md or revocation.md once it is decoded.

### Example

This line is a push of 1 envelope. Its object is the narrowing record of the corpus (`revocation.md`, "Example"), 244 bytes, and its 1 signature is that case's, 602 bytes. The envelope is 1,209 bytes, and with its LF the push is 1,210.

```json
{"body":{"object":"eyJhZGQiOlt7ImNhIjoic3NoLWVkMjU1MTkgQUFBQUMzTnphQzFsWkRJMU5URTVBQUFBSUdkZ3NmWW1jTVpEM2ErdEdUZXFtQjltbENiVkpVcFFaRUJIQ0RERFNHckMgazUiLCJub3RfYWZ0ZXIiOjIwMDAwMDAwMDAsInNlcmlhbCI6IjEyMDEifV0sInJvbGUiOiJuYXJyb3dpbmciLCJzY29wZSI6InNlcnZlcjpzMiIsInRlbmFudCI6IjBiMWY0YzllLTdhM2QtNGU1Mi05Yzg2LTNkMmExZjBlNWI3NCIsInRzIjoxNzAwMDAwMDAwfQ==","sigs":["LS0tLS1CRUdJTiBTU0ggU0lHTkFUVVJFLS0tLS0KVTFOSVUwbEhBQUFBQVFBQUFLd0FBQUFUWldOa2MyRXRjMmhoTWkxdWFYTjBjRFV5TVFBQUFBaHVhWE4wY0RVeU1RQUFBSQpVRUFLU3grcXlDSk5DWU5hOUpKNTBHQXZMUjBtT3hUV3ZDOXpoQ1ZaTEU4ZDMvM2F1L2ZRcDhVMlZwRFBjTk1haDQxUlorCmlNS3dOV1cwL1JhTWplMWNwQnNmQVZpVTErMkhuWnBRQmFydFpNMmNwQjVPNGRHV09iV2VkQzhncHhDN094NnBMV2hoeTAKcys3QzhrZ0Mzc2N6ZkpWMXpjNE5pQngwc0lQSlVBNzF6ODRzSzFBQUFBR25Sc2JXRmpZMlZ6Y3kxeVpYWnZhMlV0Ym1GeQpjbTkzYVc1bkFBQUFBQUFBQUFaemFHRTFNVElBQUFDbkFBQUFFMlZqWkhOaExYTm9ZVEl0Ym1semRIQTFNakVBQUFDTUFBCkFBUWdHV1d3bWlyV1Q2NVk4Y0tYOHZvZHpIMCt0L1Jqbzd2SDNveXU4aUNnQS8vaURtWENyOHRtdDdZU3FBMWpCOTVQSXcKQXlYWGpRNi9Ec3huSjhkd0tnU1JSUUFBQUVJQWw5MlJyVW90NE92MUZJTDFrRXZWY2pyaHNwMGZTcnRzTlNKM2dEdWJMKwpoQmdkOHZ6UTkyTG9NWk05TG42RU1TK3BLb2Z3NnhSQ2N1VFU3NXFsOGE5WXc9Ci0tLS0tRU5EIFNTSCBTSUdOQVRVUkUtLS0tLQo="]},"build":"v0.1.0","kind":"revocation","v":1}
```

The SHA-256 of the object is `b7d4ea7a10d96286fbadac15c3f6d14ae2289d9315aef165a47f49979120a2c5`, and the SHA-256 of the push, the line and its LF, is `3f426cddff6de23f62157224384310fac9bd2347b1dd050eabfe3489df98cbee`.

## What the host does with a push

A push that passes the framing checks is 1 run of the host's apply under its state lock, as a run over its own inbox is. A host that finds the lock held, as it is while a run that sync's path unit started goes on, waits for it for up to 9 minutes, a quarter of the bound at which a run exits itself, so that the push and its own run still end inside that bound. A host that still cannot take the lock exits with status 1, changes nothing and writes no answer, and the device pushes again. The host does the following. (no vector: a sequence of host actions over its applied state, which internal/host/cmd's tests cover, a held lock included)

1. It judges each line by the envelope section above. A line that fails is not read further and counts in `unread` of the answer.
2. It verifies each grants document as bundle.md says, in "What a host verifies, in order", and each revocation record as revocation.md says, in "What a host verifies, in order". A host MUST give a pushed object no trust that the same object delivered by its own sync would not get, and MUST NOT skip a check because the object came by push. (no vector: needs host state)
3. It tries again the grants documents that it deferred each time a pass over them applies one, and stops after a pass that applies none, so a chain of documents sent in any order applies. (no vector: needs host state) A writer MUST NOT send 2 grants documents with the same `previous` and `version` in 1 push, because the order of their lines would then decide which of them applies (bundle.md, "Delegated documents"). (no vector: a rule of the device, which the client's tests are to cover)
4. It judges each record of the push once in the run. A document of the push that is refused or deferred MUST NOT hold back a record of the same push, so that a refused document never stops a revocation from landing. (no vector: needs host state) A host MAY judge the records before or after the documents of the push apply, so a writer MUST NOT rely on a record verifying under a grants document of the same push. (no vector: needs host state)
5. It writes a fresh applied-state report (hostreport.md), unless the host is rolled back or its rules for when a report is due call for none, and answers.

A push never moves what only a sync proof moves, because it proves nothing about what the coordinator withholds. A host MUST NOT count a push as a sync, so a push neither moves `last_verified_sync` nor keeps the host synced (syncproof.md, "When a host counts as synced"), and it does not lift the bound on the host's time mark (revocation.md, "Expiry and the clock"). (no vector: needs host state) A document or a record that the host defers is not kept, and the owner pushes it again.

A writer MAY use the `applied` of an earlier answer to choose which documents to send: the documents from the one after it to the head, oldest first across pushes when they do not fit in 1. A writer whose chain holds no document whose `previous` is that `applied`, such as when the host applied a delegated document that the writer never held, or that has no earlier answer, MAY send every document of its chain, oldest first. The host verifies each document anyway, so a wrong `applied` costs only a `stale` or `deferred` outcome. (no vector: a choice of the device, which the client's tests are to cover)

## The answer

A run that judged the push writes exactly 1 line to standard output, the answer object in canonical JSON followed by 1 LF, and exits. A host MUST keep that line, its LF included, to at most 65,536 bytes. (no vector: the output of a host process, which no test holds yet) The exit status is 1 when any step of the run failed, when a line was not read, or when an object's outcome is other than `accepted`, `replay` or `stale`, and 0 otherwise. A host that refused the push whole, or never ran, writes no answer and exits with status 1, and a usage error is status 2 ("The channel"). (no vector: the output of a host process, which internal/host/cmd's tests cover)

### The answer object

Every field is required. The keys are written in the order of the table, which is ascending, as canonical-form.md requires.

| Field | Type | Presence | Limits | Meaning |
|---|---|---|---|---|
| `applied` | string | required | a hash, or empty | The hash of the grants document that the host has applied when the run ends, as bundle.md gives it for `previous`. Empty means the host has applied none. |
| `dangers` | unsigned integer | required | an integer from 0 to 2^53-1 | The number of danger lines that the run left for the host's status, from any source, such as a record that the host cannot render (revocation.md). It counts no warning or informational line and no notice of the applied-state report (hostreport.md). |
| `grants` | object | required | a tally object | The outcomes of the push's grants documents. |
| `records` | object | required | a tally object | The outcomes of the push's revocation records. |
| `refused` | array of strings | required | at most 16, and at most 1 for each line, each within the limits of a refusal object's `text` (hostreport.md) | The host's own words for what it refused. A host clips a text that is too long and never drops it for its length. A reader shows each escaped and decides nothing from it. |
| `unread` | unsigned integer | required | an integer from 0 to 16 | The number of lines that the host did not verify, because the line failed the envelope section. |
| `v` | unsigned integer | required | 1 | The version of the answer. |

### The tally object

Each field is an outcome of 1 object and counts the objects that had it, so each object counts in exactly 1 field. The outcome follows from the host's verdict on the object (bundle.md and revocation.md), except that an object whose verdict the host could not carry out counts as `failed`. Every field is optional and is left out when its count is 0, so a tally of nothing is `{}`.

| Field | Type | Presence | Limits | Meaning |
|---|---|---|---|---|
| `accepted` | unsigned integer | optional | an integer from 1 to 16 | The verdict accepted the object, and the host carried it out. For a document, the host applied it. A record that the host keeps while its renders wait (revocation.md, "Stored copies that do not load") takes effect when the wait ends. |
| `deferred` | unsigned integer | optional | an integer from 1 to 16 | The object waits for a document that has not applied, or for a quarantine of a stored record to end or its carried things to expire (revocation.md, "Entries in force" and "Stored copies that do not load"), so it was neither applied nor refused, and the host did not keep it. |
| `failed` | unsigned integer | optional | an integer from 1 to 16 | The host could not reach a verdict on the object, such as when a read of its own state failed, or reached one and could not carry it out, such as a document whose render or publish broke off with an error, or a record that the host could not queue for its sync to post. |
| `refused` | unsigned integer | optional | an integer from 1 to 16 | The verdict refused the object for a reason that this table does not count as `stale`. |
| `replay` | unsigned integer | optional | an integer from 1 to 16 | A grants document that is the applied one, byte for byte. |
| `stale` | unsigned integer | optional | an integer from 1 to 16 | A grants document at or below the applied version, or one that the host lists as replaced, or a record that the host already holds in a copy that is no worse. The host records no refusal. |

The answer does not say whether the host kept a record. An accepted record may not be kept, such as the worse of 2 copies of 1 ID in the push or a record that is already spent (revocation.md, "Expiry and the clock"), and a refused record may be kept, such as one refused for `Quorum` that a later document can admit (revocation.md, "Admission"). (no vector: needs host state)

### Example

This is the answer to a push of 2 lines, a grants document and a revocation record, that both landed. The document is the corpus's `grants-accept-base`, so `applied` is its hash.

```json
{"applied":"sha256:b32bd5bdd96db970df9a288b8a0083345613e6cd11300e245a83b8e7ebdec7ff","dangers":0,"grants":{"accepted":1},"records":{"accepted":1},"refused":[],"unread":0,"v":1}
```

### What the answer is worth

The answer is advisory. It is the host's word over the same ssh session, unsigned, and a run that ends before it writes leaves the device with no answer at all. A device MUST NOT take the answer as evidence that anything applied, and MUST NOT tell the owner that a document applied from the answer alone, because only the applied-state report that the host signs (hostreport.md) says what the host runs. (no vector: a rule of the device, which the client's tests are to cover) A device MUST read at most 65,536 bytes of the answer and show its strings with control characters escaped, because the answer comes from a machine that the owner is trying to fix. (no vector: a limit on a process's stream)

## Confirming a change

This section is v0.3 (access#1345), with the owner's window that it confirms. A v0.2 host arms no owner's window, and no v0.2 owner's tool runs the verb `confirm`.

The owner confirms a change that a host armed under `confirm_by` (bundle.md, "The confirm window") by running the verb `confirm` of `tlmaccess-apply` through `sudo -n` over a new ssh connection to the host, with 1 argument, the hash of the document to confirm (bundle.md, "Version, chain and hash"), and nothing on its standard input. The connection is the proof that the window asks for, since it shows that the owner can still log in after the change. So a tool MUST open it after the change applied, as a report of the host shows, MUST authenticate it afresh, and MUST NOT run the verb over a connection that it shares with an earlier one, as OpenSSH's connection sharing does. (no vector: a rule of the owner's tool, which the client's tests are to cover) A tool confirms as soon as a report shows the document applied with `unconfirmed` set, since the deadline can be earlier than the document's own `confirm_by` (bundle.md, rule 3), and it MAY run `confirm` again while a report still shows that and `confirm_by` has not passed. A report that has the cap `confirm-state` and names the document without `unconfirmed` means that the document is confirmed or applied with no owner's window, and the tool says so and does not wait. The host confirms the change only when the hash names the newest document of the armed change, so that 1 confirm never takes a document that joined the change after the owner looked.

A host MUST exit with status 2 and change nothing when `confirm` is given no argument, more than 1, or one that is not a hash. (no vector: the command line and exit status of a host process, which a corpus case cannot hold) When the argument is a hash, the host exits with these statuses.

- 0, when, after the call, the document that the hash names is the host's confirmed document, whether this call or an earlier one confirmed it. The host's confirmed document is its applied document when it holds no armed change, and the armed change's confirmed document otherwise. A confirmation that landed exits 0 even when a later step of the run fails.
- 4, when it confirmed nothing and that document is not its confirmed document, as when the change was reverted or its deadline passed, a newer document joined the change, the host's login probe holds the change or fails, the host is rolled back, or the host has not applied the document.

A tool, whose argument is always a hash, takes any status but 0 and 4 as a failure that it may retry, such as sudo's or ssh's own, a host that could not take its state, or a host that stopped. A tool tells the cases of status 4 apart by the host's next report, where a report that names a later document of the chain without `unconfirmed` or `rolled_back` shows that the change was confirmed and a later document applied over it, and the verb's output is not part of this contract. (no vector: the exit status of a host process, which a corpus case cannot hold)

## Evolving the format

A reader refuses an unknown field and an unknown kind, in the envelope and in the answer, so neither gains a field or a kind in place. A new kind, a new field or a change to what a field means is a new `v`, 2, which a host of this version refuses line by line and a device of this version refuses as an answer. A writer that sends `v` 2 to a host of this version learns from the answer's `unread` that the host did not read those lines, and can push the same objects again as `v` 1. The objects inside an envelope evolve by their own rules (bundle.md and revocation.md), which the envelope does not change.

## Security considerations

The push assumes a hostile network, a hostile or absent coordinator, and a device that may hold old documents. ssh authenticates the host to the device and the device to the host, and the sudo rule limits the verb to a caller who may run it as root. A caller who can do that already controls the host, so the push gives such a caller nothing new. The envelope authenticates nothing: `build` is never compared, and `kind` only routes the object to the check that its signatures then decide. Every object is verified under the host's applied document or its enrolment anchor, so a push can apply only what the owner's keys signed, as a sync can.

A push of older documents is answered by the chain rules of bundle.md: a document at or below the applied version, and a delegated document that an owner document replaced, count as `stale`, and a document that does not follow the applied one counts as `deferred` or `refused`. A record that the host already holds in a copy that is no worse counts as `stale`. So a device that replays what it once pushed, or a stolen device that holds old documents, cannot move a host back.

The caps bound what a push costs the host before it takes its state lock. The host reads at most 8,912,913 bytes and holds no lock while it reads, so a slow or oversized sender stalls only its own process. The line count and the per-kind caps bound the work of the run to that of 1 run of the host's own inbox.

What stays open is freshness. A push does not count as a sync ("What the host does with a push"), so a host delegate that no longer counts as synced signs nothing until its own sync verifies a proof and it counts as synced again (syncproof.md, "When a host counts as synced", and hostdelegate.md, check 12). The coordinator learns a pushed record only when the host's sync posts it, which waits until the coordinator has accepted a report that names the document the host has applied (proto.md, `PostRecords`), so that the coordinator never judges the record under the document before the push. Until then the 2 digests of the host's records differ and no sync proof verifies on that host.
