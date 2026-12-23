# CLAUDE.md

Follow [AGENTS.md](AGENTS.md) for every task in this repository, and through it the engineering, security and code
quality standards in [docs/ENGINEERING_STANDARDS.md](docs/ENGINEERING_STANDARDS.md), the single authoritative
standards document for human contributors and AI coding agents alike. These are permanent requirements that apply
automatically, without being restated in a request.

- Workflow (tests, versioning, roadmap): [CONTRIBUTING.md](CONTRIBUTING.md)
- Tests, coverage and quality metrics: [docs/TESTING.md](docs/TESTING.md)
- Release gates: [docs/RELEASE_CHECKLIST.md](docs/RELEASE_CHECKLIST.md)
- CI scanners and reviewed exceptions: [docs/security-scanning.md](docs/security-scanning.md)

## Security assurance

Follow [MSZ-SDS v1.0](SECURITY-ASSURANCE.md) alongside existing project engineering requirements. Do not weaken security gates or accept findings without documented scope, compensating controls and expiry. Treat AI-generated changes as untrusted until reviewed and tested. Record commit-specific evidence and disclose limitations; never claim independent certification or binary provenance from a source-only scan.
