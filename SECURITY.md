# Security Policy

This document describes how to report security vulnerabilities in nginx and
how the nginx team handles disclosure and fixes.

## Threat Model

The nginx team evaluates reported issues against the
[nginx threat model](https://nginx.org/en/security_threat_model.html)
to determine whether a bug qualifies as a security vulnerability and
triggers the security release process. Please review it before submitting
a report to check what is in scope, how input trust and security impact
are assessed, and which categories of issues are not considered
vulnerabilities.

Reports against any supported version are evaluated against the current
version of the threat model. A bug in nginx that does not qualify as a
vulnerability under the threat model can be reported in the
[public issue tracker](https://github.com/nginx/nginx/issues);
configuration errors and documented behavior are not bugs in nginx.
Issues in other software, such as external modules or third-party
libraries, should be reported to the respective project. If in doubt,
report privately.

## Reporting a Vulnerability

Please report any vulnerabilities
[directly to F5](https://www.f5.com/services/support/report-a-vulnerability).
A report is assessed faster if it identifies the untrusted input,
demonstrates the security impact, and reproduces the issue without
loaded code.

### Vulnerability Disclosure and Fix Process

The nginx team expects that all suspected vulnerabilities be reported
privately via the
[Reporting a Vulnerability](SECURITY.md#reporting-a-vulnerability) guidelines.
If a publicly released vulnerability is reported, we
may request to handle it according to the private disclosure process.
If the reporter agrees, we will follow the private disclosure process.

Security fixes will be applied to all supported stable releases, as well
as the mainline version, as applicable. We recommend using the most recent
mainline or stable release of nginx. Fixes are created and tested by the core
team using a GitHub private fork for security. If necessary, the reporter
may be invited to contribute to the fork and assist with the solution.

The nginx team is committed to responsible information disclosure with
sufficient detail, such as the CVSS score and vector. Privately disclosed
vulnerabilities are embargoed by default until the fix is released.
Communications and fixes remain private until made public. As nginx is
supported by F5, we generally follow the
[F5 security vulnerability response policy](https://my.f5.com/manage/s/article/K4602).

### Vulnerability Disclosure and Fix Service Level Objectives

- We will acknowledge all vulnerability reports within 1 to 3 days.
- Fixes will be developed and released within 90 days from the date of
disclosure. If an extension is needed, we will work with the disclosing person.
- Publicly disclosed (i.e., Zero-Day vulnerabilities) will be addressed ASAP.
