# Combining inventories

A cryptographic inventory (a CBOM) lists where cryptography is used and which algorithms. There are two ways to make one, and they see different things.

| | Sees | Misses |
|---|---|---|
| `quantumkit scan --cbom` | What your servers actually negotiate on the network: key exchange, cipher, certificate. | Anything that is not a TLS or SSH endpoint: hashing, stored data, keys in code. |
| A source-code scanner, such as [CBOMkit](https://github.com/cbomkit/cbomkit) | What your code calls: `MessageDigest.getInstance("SHA-256")`, key generation, signatures, with the file and line. | What a server negotiates in practice, and anything in front of your code, such as a load balancer. |

Both write CycloneDX 1.6. `quantumkit cbom merge` puts them in one file:

```sh
quantumkit scan --cbom --file hosts.txt > network.cdx.json
# source.cdx.json: made by CBOMkit from your repository
quantumkit cbom merge network.cdx.json source.cdx.json --out inventory.cdx.json
```

It takes two or more files, of at most 64 MiB each.

## What the merge does

- Every component and service from every input is in the output, unchanged. Evidence a source scanner recorded (file, line) is kept.
- An entry that appears in several inputs with the same reference (`bom-ref`) and the same content is listed once. Two `scan --cbom` runs that both saw X25519MLKEM768 give one entry for it.
- Dependencies are joined: if two inputs say what the same entry depends on, the output has both lists as one.
- The thing each input describes (`metadata.component`) becomes an ordinary entry, because the merged inventory describes several things.
- The output is a new document with its own serial number. It records what it was made from: a link to each input's serial number, and a `quantumkit:merged-from` property with the input's file name, date and the properties its own metadata carried. CBOMkit puts the repository and commit there, so they are not lost.
- The tools that made the inputs are listed next to QuantumKit.

## What it does not do

- It does not match by name. "SHA256" found by one tool and "SHA-256" found by another stay two entries. Deciding that two tools mean the same thing would be a guess, and an inventory should not contain guesses.
- It does not choose between conflicting entries. If two inputs use one reference for different content, nothing is merged and the reference is named. Two scans of the same server made at different times can do this: merge the newer one.
- It carries components, services and dependencies. Other sections (`vulnerabilities`, `compositions`, `annotations` and so on) are left out, and the command says which, on standard error.
- It reads CycloneDX 1.6 as JSON. Other versions and the XML form are refused.
- It checks that each input has the right shape. It does not validate it against the full CycloneDX schema, so an input that is wrong in some detail gives an output that is wrong in the same detail.

## How this was tested

Against the official CycloneDX 1.6 schema, and against a real inventory made by CBOMkit from the Apache Kafka source code (one of CBOMkit's published examples). CBOMkit itself was not run as part of QuantumKit's tests, and other source-code scanners were not tried.
