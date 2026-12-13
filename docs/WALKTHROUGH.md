# ZoneDiff Operational Walkthrough

## 1. Install on Jira Cloud

1. Install ZoneDiff onto a Jira Cloud site using the Forge installation link (or `forge install --product jira --site <site>.atlassian.net --environment production`).
2. Note on scopes: ZoneDiff requests granular Teamwork Graph read scopes (`read:graph:issue:jira`, `read:graph:team:atlassian`, `read:graph:user:atlassian`, `read:graph:pull-request:external`, `read:graph:deployment:external`), which require an Organization Administrator during installation. If tested on a site without Teamwork Graph indexing, ZoneDiff automatically falls back to Jira REST v3 for workspace context.

## 2. Enable Teamwork Graph Connector (Rovo Search Indexing)

1. Open **Atlassian Administration -> Apps -> Sites -> [Your Site] -> Connected apps -> ZoneDiff -> Connections**.
2. Click **Connect** for **ZoneDiff Network Topology**.
3. ZoneDiff handles the `onConnectionChange` lifecycle event automatically and begins mirroring non-regulated network topology zones and CAB verification proof documents (`atlassian:document`) associated with Jira issue keys (`issueIdOrKeys`).

## 3. Seed a Multi-RFC Regulated CAB Workspace

1. Open any Jira project and select **ZoneDiff CAB Register** in the left navigation.
2. Click **Seed Northstar Clinical CAB (3 RFCs)**.
3. ZoneDiff creates three real Jira issues representing concurrent network RFCs:
   - Integration Ops RFC (`Partner DMZ -> Bastion Jump Tier` TCP/443): safe in isolation.
   - Clinical Data Platform RFC (`10.10.0.0/16 -> EHR Patient DB` TCP/5432): overlaps `Bastion Jump Tier` (`10.10.2.0/24`) and composes with the Integration Ops RFC into a 2-hop HIPAA 164.312(a) breach, while also including a shadowed rule blocked by a baseline DENY.
   - Radiology Systems RFC (strict `/32` PACS health check): verified safe baseline.
4. Open the Clinical Data Platform RFC issue. Under the issue title, click the app actions (puzzle-piece) icon and choose **ZoneDiff Segmentation** to open the panel.
5. Toggle **Cross-RFC TWG Overlay** off and on to observe how concurrent open RFCs combine across the Teamwork Graph.
6. Click **Simulate Fix: 10.10.20.14/32** (or edit the Source CIDR inline in the Rule Simulator table) and watch the red multi-hop breach path clear and the verdict flip from `BLOCKED` to `VERIFIED SAFE`.
7. Click **Save & Sync TWG**, then click **Attach Proof (.md)** to attach the canonical SHA-256 Markdown proof directly to the Jira issue.

## 4. Import Real External Configurations

On any Jira issue, click the app actions (puzzle-piece) icon under the issue title, choose **ZoneDiff Segmentation**, and click **Import Config** (or use the empty-state quick presets) to test:
- AWS EC2 `describe-security-groups` JSON (including fail-closed AWS Managed Prefix Lists `pl-*` and cross-account SG references).
- Terraform `terraform show -json` plan output (AWS, Azure NSG, GCP Firewall, plus fail-closed `after_unknown` computed fields).
- Palo Alto / Fortinet / generic firewall CSV rulebases (first-match DENY precedence).
- Real `.json` or `.csv` files already attached to the Jira issue.

## 5. Enable the Opt-In CAB Workflow Validator

1. In Jira Project Settings, edit the workflow for your Change/RFC issue type.
2. Select the approval transition (for example, **CAB Review -> Approved** or **In Progress -> Done**).
3. Add Validator -> **ZoneDiff Segmentation Gate**.
4. Save the workflow. Unregistered tasks and remediation sub-tasks always pass through untouched; registered ZoneDiff RFCs with unwaived breaches or unresolved dynamic references are blocked with the exact control code and finding title.
