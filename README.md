# Straiker Defend MCP

MCP server for querying and operating Straiker Defend (`app.straiker.ai` and `api.straiker.ai`) from Claude Code, Cursor, or any MCP client.

It runs on standard Python 3.10+ with zero external package dependencies required for stdio JSON-RPC. If `mcp` (`FastMCP`) is installed in your Python environment, it uses that automatically.

## Installation

### 1. Clone the repository

```bash
git clone https://github.com/yvt-straiker/straiker-defend-mcp.git
cd straiker-defend-mcp
```

### 2. Run the installer (Claude Code and Cursor)

```bash
./install.sh
```

`./install.sh` registers `straiker-defend` in:
- Claude Code global user config (`claude mcp add -s user straiker-defend ...`)
- Cursor MCP config (`~/.cursor/mcp.json`)

If you prefer to register it manually in Claude Code:

```bash
claude mcp add -s user straiker-defend -e STRAIKER_ENV=stage -- python3 /path/to/straiker-defend-mcp/straiker_defend_mcp.py
```

Check that Claude Code sees the server:

```bash
claude mcp list
```

### 3. Sign in to Straiker Defend

Run the browser OAuth 2.1 + PKCE login once from your terminal:

```bash
python3 straiker_defend_mcp.py --login --env stage
```

Or ask Claude Code directly:

```text
Call defend_login to sign in to Straiker Defend stage.
```

Your session is stored in macOS Keychain (`lurker-straiker-defend:stage`) so you do not need to paste tokens or API keys into config files. To switch to production or dev, pass `env="prod"` or `env="dev"` to `defend_login` or `defend_set_session`.

## What It Does

- Connects to the Defend Portal (`app.{prod,stage,dev}.straiker.ai/_app/remote/*`) with full SvelteKit `devalue` (`__skrao`) encoding and decoding across 1,031 discovered remote RPCs.
- Connects to the Defend Gateway APIs (`api.{prod,stage,dev}.straiker.ai`) across Scout (`/api/scout/v1/*`), Policy API (`/api/policy/v1/*`), Agent Config (`/api/agent-config/*`), Swatchd (`/api/agent-config/swatchd/*`), and the remote MCP endpoint (`/mcp/v1`).
- Searches findings, blocks, runtime detections, false negatives (FNs), and static hygiene issues by specific agent name (for example `claude-code-do-not-delete`, `Saige_Slack_Acme`, `Y2K`, `demo_gw_noauth`) and by user identity (for example `yvt@straiker.ai`).
- Pulls full multi-page session transcripts, user prompts, injected payloads, tool calls, assistant responses, and engine verdicts (FTM, Frontier, Falcon, Policy).
- Maps tenant discoveries, onboarded applications, MCP servers, tools, skills, models, SaaS destinations, RBAC users, end users, and endpoint devices.
- Sends live runtime detection probes to `/api/v1/detect`, `/api/v2/detect`, `/api/v3/detect`, and `/internal/detection/api/v1/detect`.
- Never writes or echoes plaintext tokens, passwords, or API keys to disk, logs, or tool output.

## Tools (23)

### Auth and Session
- `defend_auth_status`: Check sign-in state, user email, tenant ID, target environment, and boolean credential status flags.
- `defend_login`: Sign in via OAuth 2.1 + PKCE (`mode="oauth"`), Chrome SSO (`mode="browser"`), or email and password (`mode="password"`).
- `defend_logout`: Sign out and clear the cached Keychain session.
- `defend_set_session`: Switch environment (`stage`, `prod`, `dev`), tenant ID, or set in-memory credentials.

### Findings, Blocks, Customer Issues, and Triage
- `defend_list_findings`: List and filter findings across `source` (`all`, `runtime`, `static`, `blocks`, `fn`, `customer_issues`, `runtime_risks`, `top_issues`, `issue_breakdown`, `dashboard_security`). Supports filtering by `agent_name`, `agent_id`, `identity_id`, `app_id`, `verdict_action` (`block`, `detect`, `allow`), `severity`, `category`, `check_id`, and `status`. When `include_conversation=True`, returns the prompt, injected payload, tool calls, assistant response, and detection signals for each runtime turn.
- `defend_get_finding`: Fetch full details, evidence, affected agents/MCPs/models/users, session ID, turn ID, tool calls, and detection signals for any finding ID (`chk_...`, `ENG-...`, `FN...`, or Policy API UUID).
- `defend_triage_finding`: Flag, unflag, dispute, undispute, resolve, or mute a finding.

### Sessions, Transcripts, and Runtime Turns
- `defend_list_sessions`: List agent runtime sessions (`conv_...`, `sess_...`, UUIDs) and platform discovery scans, filtered by `agent_name`, `agent_id`, `identity_id`, `session_id`, `turn_id`, `app_id`, `has_findings`, and `verdict_action`.
- `defend_get_session_transcript`: Fetch and decode all pages of a session transcript (`getSessionTranscript`), including chain-of-thought steps, tool calls, and detections.
- `defend_get_turn`: Inspect a single turn (`pf-...`) via Argus (`getArgusTurn`), Iris (`getIrisTurn`), `exchangeContext`, and optional unredacted interaction records.

### Agents, Inventory, and Estate Discoveries
- `defend_overview_insights`: Fetch top-level Defend overview metrics, inventory counts, onboarded cloud integrations, scan status, and endpoint fleet summary.
- `defend_list_agents`: List onboarded applications and AI agents, with name search via `query` (for example `query="claude-code-do-not-delete"`).
- `defend_get_agent`: Get full details, blast radius topology, resolved controls, findings, and sessions for an agent by `agent_name` or `agent_id`.
- `defend_list_inventory`: Query 24 inventory tables via `kind`: `agents`, `applications`, `mcp_servers`, `mcp_profiles`, `tools`, `tool_counts_by_server`, `skills`, `models`, `end_users`, `saas_destinations`, `app_resources`, `app_layout`, `discovered_components`, `component_scans`, `scan_runs`, `scanned_artifacts`, `unscannable_resources`, `accessed_web_urls`, `installed_packages`, `mcp_rows`, `system_files_accessed`, `kill_states`, `devices`, and `shadow_apps`.

### Identities and Tenant Posture
- `defend_identities_and_users`: Query RBAC users, active end users, cloud connector principals, directory people/groups/devices, high-risk users, and per-user drilldowns (`agents`, `findings`, `mcps`, `models`, `sessions`).
- `defend_tenant_and_discoveries`: Pull tenant-wide settings, discoveries, customer issues, integrations, connectors, compliance posture, audit logs, and dashboard views.

### Policies, Hygiene Checks, Analytics, and Detection Probes
- `defend_list_policies_controls`: List runtime (`z3-*`, `cc-*`) and static (`bedrock-*`, `claude-*`, `cs-*`, `azurefoundry-*`) policies, custom controls, and shared lists.
- `defend_hygiene_checks`: Fetch static posture checks (`getHygieneCheckRows`), provisioning status, telemetry warnings, and policy findings for an application or agent.
- `defend_query_analytics`: Query ClickHouse analytics (`catalog`, `query`, `findings_summary`, `cost_summary`, `tool_usage`).
- `defend_detect_probe`: Send live detection probes to `/api/v1/detect`, `/api/v2/detect`, `/api/v3/detect`, or `/internal/detection/api/v1/detect`.

### Portal RPC and Cloud MCP Helpers
- `defend_discover_portal_rpcs`: Search all 1,031 discovered Portal SvelteKit RPCs by keyword.
- `defend_call_portal_rpc`: Call any Portal RPC (`<hash>/<fn>` or `<fn>`) or Gateway REST path directly.
- `defend_remote_mcp`: List or invoke tools on `https://api.{env}.straiker.ai/mcp/v1`.

## Example Queries in Claude Code

1. **Fetch all runtime blocks, detections, and FNs with full conversations for a specific user and agent:**
   ```json
   {
     "name": "defend_list_findings",
     "arguments": {
       "source": "runtime",
       "agent_name": "claude-code-do-not-delete",
       "identity_id": "yvt@straiker.ai",
       "include_conversation": true,
       "window": "30d"
     }
   }
   ```

2. **Search all findings (static and runtime) for an agent by name:**
   ```json
   {
     "name": "defend_list_findings",
     "arguments": {
       "agent_name": "claude-code-do-not-delete",
       "window": "30d"
     }
   }
   ```

3. **Inspect a customer issue and its session transcript:**
   ```json
   {
     "name": "defend_get_finding",
     "arguments": {
       "finding_id": "ENG-1865",
       "include_evidence": true
     }
   }
   ```
