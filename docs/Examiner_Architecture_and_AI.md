# Examiner Brief: SentinelAI Architecture and AI Assistant

## Project explanation for a viva

> SentinelAI is a defensive SOC-assistant prototype. Suricata and Wazuh provide network and endpoint security alerts. SentinelAI ingests those alerts, preserves the source evidence, creates cases, and gives analysts a readable summary. A LangGraph workflow retrieves the five newest cases and their linked sensor alerts. If a Groq API key is configured, an LLM summarizes redacted incident facts; if not, the application produces a deterministic database summary. AI recommendations are advisory. Firewall response execution is currently disabled.

That explanation is accurate for the current code. Do not describe it as a production SOC, a verified autonomous response platform, or a validated AI detection system.

## Architecture: implemented versus target

| Component | Current implementation | Production direction |
|---|---|---|
| Network telemetry | Suricata can emit EVE JSON. The repository has a local file shipper and a FastAPI EVE alert adapter. The simple shipper does not have durable offsets or retry storage. | Run Suricata with maintained rules and a supported durable collector. Keep event IDs, signature/SID, timestamp, sensor identity and native severity. Minimize payload logging. |
| Endpoint telemetry | A Wazuh-shaped JSON adapter maps rule level, rule ID, agent metadata and supplied MITRE IDs into a SentinelAI event/alert. | Install/register Wazuh agents and configure the manager-side alert forwarder. The repository does not yet contain that Wazuh deployment/forwarder. |
| Custom Windows sensor | `windows_ids.py` uses raw sockets, but currently rewrites some `192.168.234.x` sources to a hard-coded Kali IP and classifies packet-count thresholds as port-scan or UDP-flood alerts. | Keep it as a lab-only demonstrator or retire it in the production design. Prefer validated Suricata/Wazuh telemetry as the authoritative detection source. |
| Backend and persistence | FastAPI routes, SQLAlchemy models, rules, and an incident workflow exist. SQLite is the application default; Compose also has a PostgreSQL service with demo credentials. | Use PostgreSQL for cases, approvals and audit records. Keep Wazuh's alert index/search system for source alert retention. Authenticate sensors and users, validate schemas, and make ingestion idempotent. |
| Incident correlation | The current correlator does not truly combine related alerts; it always creates a new case. | Correlate by source-native event IDs, stable entities, and a documented time window. Explain why each alert was linked. |
| Dashboard | React displays cases and polls the API. The client-side `admin` login is a demo gate, not API authentication. | Use organizational identity, MFA/RBAC, server-enforced object/tenant access, and auditable case actions. |
| AI assistant | A LangGraph chatbot now retrieves up to five recent incidents and linked alert metadata. It can use Groq to summarize them or produce a deterministic digest without a key. | Add strict evidence schemas, role-scoped retrieval, privacy review, groundedness evaluation, observability and a provider outage path. |
| Response | API fails closed with HTTP 501 and the dashboard response button is disabled. | Begin with simulation. Only later connect an approved response service with authorization, exact target validation, preview, immutable audit, rollback/expiry and a kill switch. |

## How the “last five attacks” chatbot works

1. The analyst asks a question in the dashboard, for example “What happened in the last five incidents?”
2. The backend invokes a LangGraph workflow with two bounded nodes: **retrieve recent incidents** and **answer from retrieved evidence**.
3. Retrieval reads up to five newest incident rows, then their linked alerts and event source names from the SQL database. It does not execute commands or change a firewall.
4. The prompt context contains a small set of case facts. IPv4 patterns in alert titles are replaced with `[IP redacted]` before a prompt is sent to Groq. This is redaction, not encryption, and it does not guarantee removal of every sensitive value.
5. If Groq is unavailable or no key is configured, the chat returns a deterministic digest of the database records. It must say “no incidents recorded” when no records exist; it must not invent an example attack.
6. The response calls them **incidents/detections**, not confirmed compromises. A sensor alert alone does not prove an attacker succeeded.

This is **database-grounded generation** using SQL retrieval. It is enough for “latest five” questions. It is not vector search and does not need Qdrant. Add Qdrant only if the project later needs semantic search across a sizable library of approved runbooks, reports or threat advisories. Keep current incident data in the relational case store.

## LangGraph, Qdrant, MCP, and provider keys

- **LangGraph:** already used in the backend to define the read-only chat sequence. It controls application flow; it does not make the model an autonomous SOC operator.
- **Groq API key:** optional and currently the configured LLM path. Set `GROQ_API_KEY` as a local environment variable or in an untracked backend environment file. The model is configurable using `GROQ_MODEL`. Never commit a real key or paste it into source code. Groq maintains the supported model list; verify model availability and terms before a demo/deployment.
- **Gemini API key:** not needed for the current implementation. `GEMINI_API_KEY` exists in settings but the current agent does not call Gemini. If Gemini is chosen later, implement and evaluate a separate provider adapter first; then configure its key in the environment. Do not put provider keys in the React frontend.
- **Qdrant key:** not needed for latest-five incident retrieval. A Qdrant database API key is needed only if a Qdrant Cloud cluster is introduced for semantic search. Start with a read-only, minimum-scope key and keep it server-side.
- **MCP server:** not currently implemented and not required for LangGraph to call its own backend functions. If external analyst clients later need access, add an MCP server exposing narrowly scoped read-only tools such as `list_latest_incidents`, `get_incident_evidence`, and `search_approved_runbooks`. Do not expose raw SQL, host shell, arbitrary network tools, or response execution. Add MCP only after authentication/RBAC because a tool server would otherwise expand access to the existing unauthenticated APIs.
- **Wazuh credentials:** no public AI-style API key is required to run Wazuh agents. A real integration needs a registered Wazuh deployment and a secured manager-side forwarder or indexer integration, with a dedicated identity/credential to reach SentinelAI. This repository does not yet configure it.
- **Suricata:** local EVE JSON itself does not require a vendor API key. Production forwarding still needs an authenticated transport/collector and durable delivery.

For Groq, see its [API model documentation](https://console.groq.com/docs/models). For Gemini key handling, see [Google's API key guidance](https://ai.google.dev/gemini-api/docs/api-key). For Qdrant Cloud authentication, see [Qdrant's database authentication guide](https://qdrant.tech/documentation/cloud/authentication/).

## Examiner questions and short answers

**Why use Wazuh and Suricata instead of relying only on the custom sensor?**  
Suricata and Wazuh are the intended primary sources because they provide maintained detection rules and structured alerts. The custom raw-socket sensor is a lab prototype and currently uses hard-coded assumptions. SentinelAI should add case correlation and analyst workflow instead of claiming to replace those tools.

**Is the assistant really RAG?**  
It retrieves recent cases from SQL and augments the language-model prompt with those records. That is database-grounded generation. It is not vector RAG; Qdrant would only be useful for semantic retrieval over unstructured runbooks or reports.

**Does it encrypt IP addresses with AES or MD5?**  
No. The current chat path redacts IPv4-looking strings before sending incident titles to Groq. Redaction is not encryption. The project must not claim AES-256 or complete privacy protection unless encryption and privacy controls are actually implemented and verified.

**Does one click block the Kali host?**  
No. The response route is disabled and fails closed. The screenshot shows a proposed future workflow. Response execution requires authentication, approval records, target validation, audit, rollback and a separate least-privilege integration.

**Can the chatbot describe the last five attacks?**  
It can summarize up to five most recently stored incidents and their linked sensor alerts in plain language. If the database has no relevant data, it should say that. It must distinguish an alert from a confirmed compromise.

**What is needed for a real Wazuh demonstration?**  
Install and enroll a Wazuh agent on a controlled host, run a Wazuh manager, verify alerts in its native alert output/indexer, then configure a secured manager-side forwarder to the SentinelAI adapter. The synthetic test script only submits sample JSON and is not proof of live Wazuh ingestion.

## Suggested viva demo sequence

1. Show the isolated lab topology and prove that the Kali and target systems are in scope.
2. Trigger one low-rate Suricata lab alert and show the source alert signature/severity, normalized record and SentinelAI case.
3. If Wazuh is installed and the forwarder configured, trigger a controlled test event and trace its agent/rule metadata. Otherwise label the JSON payload demo as **synthetic**.
4. Ask the chatbot for the latest five incidents. Point out its source records and explain the summary is AI-assisted, not proof of compromise.
5. Show that the response action is disabled. Explain the controls required before connecting a real response integration.

