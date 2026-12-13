# ZoneDiff

Deterministic network segmentation and cross-RFC reachability verification for regulated Jira Change Advisory Boards (CABs).

ZoneDiff runs natively inside Atlassian Cloud (`Runs on Atlassian`, zero external egress) and combines exact IPv4 CIDR/port algebra with Atlassian Teamwork Graph (`graph:connector` and `requestTeamworkGraph`) to catch direct, transitive multi-hop, and cross-ticket compositional firewall breaches before a Jira change request is approved.

## Why ZoneDiff

Static IaC linters evaluate individual files in isolation. In regulated healthcare (HIPAA), banking (PCI-DSS v4.0), and energy/industrial (Purdue Model OT/IT) environments, production segmentation breaches often happen across multiple concurrent change requests:

1. Team A opens `Partner DMZ -> Bastion Jump Tier` on TCP/443 (`RFC-A`). Safe alone.
2. Team B opens `10.10.0.0/16 -> EHR Patient DB` on TCP/5432 (`RFC-B`), unintentionally overlapping `Bastion Jump Tier (10.10.2.0/24)` inside the `/16` block.
3. Together across the project's Teamwork Graph, `RFC-A` and `RFC-B` create a 2-hop transitive path from external partners directly into the restricted database tier.

ZoneDiff detects this automatically inside Jira, renders the exact breach path on an interactive layered zone topology canvas, lets reviewers simulate narrowed CIDRs inline (`10.10.0.0/16` -> `10.10.20.14/32`), enforces an opt-in Jira workflow approval gate, and mirrors verification proofs back into Atlassian Teamwork Graph for Rovo Search.

## Key Capabilities

- **Exact IPv4 CIDR and Port Interval Solver (`packages/core`):** Unsigned 32-bit IPv4 prefix arithmetic, first-match DENY precedence, shadowed and redundant rule detection, CIDR-overlap zone expansion, cycle-safe multi-hop reachability BFS, and cross-RFC compositional counterfactual checks.
- **Multi-Format Real Configuration Parsers:** Auto-detects and parses AWS EC2 `describe-security-groups` JSON, Terraform `terraform show -json` plan JSON (AWS, Azure NSG, GCP Firewall), Palo Alto / Fortinet / generic firewall CSVs, and native ZoneDiff JSON bundles directly from file drops, pasted text, or Jira attachments.
- **Fail-Closed Dynamic Reference Handling:** AWS Managed Prefix Lists (`pl-*`), cross-account security group IDs, IPv6 ranges, Azure Service Tags, FQDN selectors, and Terraform `(known after apply)` fields are never marked safe. They transition the verdict to `MANUAL_REVIEW` until statically pinned or reviewed.
- **Regulatory Policy Packs:** Built-in rule packs for `HIPAA_CLINICAL` (45 CFR 164.312), `PCI_DSS_CDE` (PCI-DSS v4.0 Req 1.2/1.3), `PURDUE_OT` (IEC 62443 / NERC CIP-005), and `CUSTOM` Zero-Trust segmentation.
- **Dual Teamwork Graph Integration:**
  - **Write (`graph:connector` via `@forge/teamwork-graph`):** Mirrors non-regulated IT network topology metadata and CAB verification proofs (`atlassian:document`) linked to Jira keys (`issueIdOrKeys`) so Rovo Search indexes active segmentation verdicts with zero Rovo credit consumption.
  - **Read (`requestTeamworkGraph` curated queries):** Queries `jiraSpaceWorkItems`, `atlassianTeamsBySpace`, `jiraWorkItemLinkedExternalPullRequests`, and `jiraWorkItemLinkedExternalDeployments` with automatic Jira REST v3 fallback.
- **Opt-In Jira Workflow Validator (`jira:workflowValidator`):** Blocks approval transitions only on issues registered in ZoneDiff that remain `BLOCKED` or `MANUAL_REVIEW`. Ordinary Jira tasks and remediation sub-tasks pass through shared workflows unobstructed.
- **Tamper-Evident SHA-256 Proof & Accountable Waivers:** Every evaluation produces a canonical SHA-256 digest. Recorded CAB waivers bind cryptographically to that digest and automatically invalidate on any silent post-waiver rule change or expiration.

## Forge Architecture

| Forge Module | Role |
|---|---|
| `jira:issuePanel` | Interactive Zone Topology Studio, inline CIDR simulator, findings deck, Teamwork Graph telemetry, and Markdown proof exporter |
| `jira:projectPage` | CAB Segmentation Register, Cross-RFC collision banner, 1-click workspace seeder, and Teamwork Graph connector status |
| `jira:workflowValidator` | Opt-in CAB approval gate refusing transitions on unwaived segmentation breaches or unmodeled references |
| `graph:connector` | Ingests network zone metadata and CAB segmentation proof documents into Atlassian Teamwork Graph |
| `sql` | Forge SQL (MySQL/TiDB) tables for RFC rule snapshots, accountable CAB waivers, and connector lifecycle state |

All computation and persistence run strictly inside Atlassian Cloud with zero external fetch permissions (`Runs on Atlassian` eligible).

## Quick Start

```bash
npm install
npm --prefix static/ui install
npm test
npm run build
forge lint -e production
forge deploy --environment production
forge install --product jira --site <your-site>.atlassian.net --environment production
```

See [docs/WALKTHROUGH.md](docs/WALKTHROUGH.md) for workspace setup, Teamwork Graph connector activation, and workflow gate configuration.
