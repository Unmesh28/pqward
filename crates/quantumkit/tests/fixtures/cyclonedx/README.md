# CycloneDX schema fixture

`bom-1.6.schema.json` is the official CycloneDX 1.6 JSON schema, copied unchanged from
https://github.com/CycloneDX/specification (`schema/bom-1.6.schema.json`), which is
licensed under Apache-2.0.

It is used only by tests, to check that `quantumkit scan --cbom` produces a document
the schema accepts. It is not compiled into the binary.
