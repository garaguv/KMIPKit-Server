# Security policy

KMIPKit-Server is **not for production**: it is a laboratory server, with
no external audit and one maintainer, and nothing of it is released yet.
Do not put production keys behind it. What `kmipkit-server lab` starts has
test certificates and a test master key, and is not for a real key at all
([`docs/installation.md`](docs/installation.md)).

[`docs/threat-model.md`](docs/threat-model.md) says what the server protects, from
whom, and what it does not stop.

## If the certificate of a client is stolen

It is that client, for whoever has it and its key, until you deny it: the server
asks for no list of revoked certificates (CRL) and no OCSP.
[`docs/configuration.md`](docs/configuration.md#denied_certificates-a-stolen-certificate)
says how, without a restart. Whoever administers the machine or the database of
the server is not kept from anything.

## Reporting a vulnerability

**Do not open a public issue.** Report it privately with GitHub's
[private vulnerability reporting](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability):
on the repository's page, *Security*, then *Report a vulnerability*
(<https://github.com/garaguv/KMIPKit-Server/security/advisories/new>).

Say what you found, how to reproduce it, which commit you used, and what
you think an attacker gains.

## What to expect

The project has one maintainer and makes no promise of response times. The
maintainer will acknowledge the report, keep you informed of what is done
with it, and credit you in the fix unless you prefer otherwise.

There is no bug bounty and no fixed disclosure timetable.

## Supported versions

None yet: there is no release. Fixes go to `main`.
