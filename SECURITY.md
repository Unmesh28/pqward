# Security policy

QuantumKit is a security tool. A flaw in it can give someone false assurance, so reports are taken seriously and handled privately until a fix is available.

## Reporting a vulnerability

Please do not open a public issue for a security problem.

Report it through GitHub's private vulnerability reporting: on this repository, open the **Security** tab and choose **Report a vulnerability**. Only the maintainers can see the report.

Include what you can of the following:

- the QuantumKit version (`quantumkit --version`) and how it was installed;
- what you did, what you expected and what happened;
- for a wrong scan result, the output with `--json`;
- for the proxy, the configuration with any secrets removed.

## What to expect

- An acknowledgement that the report was received.
- An assessment of whether it is a vulnerability, and how serious.
- A fix released before the details are made public, with credit to the reporter unless they ask otherwise.

## What counts

These are treated as vulnerabilities:

- `scan` or `doctor` reporting a server as protected when it is not, or stating as observed something that was not observed;
- the proxy completing a classical key exchange under `require`, or with a client that offered a post-quantum one under `prefer`;
- the proxy forwarding to an upstream it did not verify, or to an address other than the configured one;
- a way for a client to crash the proxy, hold its resources indefinitely, or make the upstream believe a request came from someone else;
- private key material appearing in logs, error messages or the admin port.

## Supported versions

Only the most recent release receives security fixes.

## What QuantumKit relies on

QuantumKit does not implement cryptography. It uses rustls and AWS-LC through aws-lc-rs. A flaw in those belongs with their maintainers; a flaw in how QuantumKit uses them belongs here.
