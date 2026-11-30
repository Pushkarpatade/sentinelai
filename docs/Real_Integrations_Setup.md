# SentinelAI real integrations: setup guide

This guide connects real defensive telemetry and optional cloud services to the local SentinelAI application. It does not turn the current project into a production SOC by itself. Before any enterprise deployment, add analyst authentication/RBAC, TLS, audit trails, migrations, durable queues/idempotency, secrets management, monitoring, backups, and a security review. Keep the Kali exercise on an isolated host-only network and target only a disposable system you own.

## 1. Prepare secrets and local environment

1. Open `backend/.env` from the project root. If it does not exist, copy `.env.example` to `backend/.env` (PowerShell: `Copy-Item .env.example backend/.env`). If it already exists, edit it in place; do not overwrite existing values.
2. Edit `backend/.env` with a text editor. Do not put keys in React/frontend files, commit the file, send keys in chat, or take screenshots of it. `.gitignore` excludes it.
3. Keep `API_HOST=127.0.0.1` for a single-machine setup. Use a host-only adapter address only when another VM must connect; restrict Windows Firewall to that VM/subnet. Do not expose the API to the public internet.
4. Generate different long random values for `SURICATA_INGEST_TOKEN` and `WAZUH_INGEST_TOKEN`. The shipper/manager script must use the matching token for its own endpoint. Do not reuse a cloud API key as an ingest token.
5. Keep each optional integration blank until configured. A missing key should mean “not configured,” not a fabricated successful lookup.

## 2. Connect Suricata EVE alerts

1. Install/configure Suricata on the sensor VM or machine, and enable its EVE JSON `alert` output. Set `HOME_NET` and the capture interface to the isolated lab network.
2. Set `SURICATA_EVE_PATH` in `backend/.env` to the actual EVE JSON path (Windows example: `C:\\Suricata\\log\\eve.json`; Linux example: `/var/log/suricata/eve.json`). The default path is `<project>/suricata_logs/eve.json`.
3. Set `SURICATA_INGEST_TOKEN` to the random token made in step 1. Set `SENTINELAI_SURICATA_URL` only if the backend is not at the default local URL; it must end in `/api/v1/sensors/suricata`.
4. Start SentinelAI, then run `python suricata_shipper.py` from the project root. The shipper reads only alert records, retries temporary failures, and persists an offset checkpoint beside EVE. At-least-once delivery can duplicate an alert after a crash; receiver idempotency is still required for production.
5. Confirm the alert appears in the dashboard and its source is `suricata`. Do not use the synthetic alert helper as proof that live Suricata is connected.

## 3. Connect a real Wazuh manager and agent

Wazuh Agent is installed on the monitored endpoint and reports to a Wazuh Manager. SentinelAI receives selected manager alerts through the included custom integration script; it is not a Wazuh replacement and does not install/configure your Wazuh deployment.

1. Install a Wazuh Manager in the isolated lab and enroll a Wazuh Agent on the endpoint you own, following the official [Windows agent installation/enrollment guide](https://documentation.wazuh.com/current/installation-guide/wazuh-agent/wazuh-agent-package-windows.html) or the relevant OS guide. Verify the agent is active in the Wazuh dashboard before forwarding.
2. Run SentinelAI on a host reachable from the manager. If the manager is a separate VM, set `API_HOST` to the SentinelAI host-only adapter IP and configure Windows Firewall to accept TCP 8000 only from the manager VM. For cross-VM traffic use TLS via a reverse proxy; the integration script allows plaintext HTTP only for localhost lab use.
3. On the manager, copy `scripts/wazuh_integration.py` to `/var/ossec/integrations/custom-sentinelai` (the filename must match the integration name) and set executable ownership/permissions as required by the official [Wazuh external API integration guide](https://documentation.wazuh.com/current/user-manual/manager/integration-with-external-apis.html). Install Python 3 on the manager if it is not already available. The script reads Wazuh's documented positional arguments: alert JSON path, API key, webhook URL.
4. Add a block like this inside `<ossec_config>` in `/var/ossec/etc/ossec.conf`; replace the sample values. Keep the rule level appropriate for the lab and restrict access to the manager configuration because the token is stored there.

   ```xml
   <integration>
     <name>custom-sentinelai</name>
     <hook_url>https://SENTINEL_HOST/api/v1/sensors/wazuh</hook_url>
     <api_key>YOUR_WAZUH_INGEST_TOKEN</api_key>
     <level>7</level>
     <alert_format>json</alert_format>
   </integration>
   ```

   Wazuh requires the script under `/var/ossec/integrations/` with matching name, executable permissions, and `root:wazuh` ownership; the integration script receives the alert file, API key, and hook URL arguments. Follow the linked documentation for your installed Wazuh release.
5. Set matching `WAZUH_INGEST_TOKEN` in `backend/.env`; use `https://<sentinel-host>/api/v1/sensors/wazuh` as the webhook URL for a TLS-protected remote manager. Restart the Wazuh Manager after integration configuration.
6. Trigger a harmless, known Wazuh rule on the disposable endpoint and confirm the native Wazuh rule ID, agent name, timestamp, and alert appear in SentinelAI. The included `test_wazuh_alert.py` sends synthetic JSON only; it does not validate the Wazuh Agent/Manager path.

The Wazuh manager integration is currently a direct retrying webhook without a durable local spool. For production, add a message queue/outbox, alert deduplication keyed by Wazuh alert ID, monitoring for failed deliveries, certificate validation policy, and rotation of the manager-side token.

## 4. Connect an LLM to the LangGraph assistant

Choose one provider in `backend/.env`:

- **Groq:** set `LLM_PROVIDER=groq`, add your `GROQ_API_KEY` from the [Groq console](https://console.groq.com/keys), and choose a currently supported model in `GROQ_MODEL` using the [official model list](https://console.groq.com/docs/models).
- **Gemini:** set `LLM_PROVIDER=gemini`, add `GEMINI_API_KEY` created through [Google AI Studio](https://ai.google.dev/gemini-api/docs/api-key), and set `GEMINI_MODEL` to a model currently available to that key.

Restart the backend after editing `.env`. The incident assistant uses LangGraph to retrieve stored incident/alert records, optionally retrieve approved runbook passages from Qdrant, and then ask the selected provider for a grounded explanation. It does not execute response actions. The chat workflow currently redacts IPv4 literals from incident text before the LLM call, but that is not a complete privacy guarantee; review payloads and provider retention settings before sending operational data to any external service.

## 5. Connect threat-intelligence providers (optional)

1. Obtain API keys directly from VirusTotal and/or AbuseIPDB using their official accounts and terms.
2. Set `VIRUSTOTAL_API_KEY` and/or `ABUSEIPDB_API_KEY` in `backend/.env`.
3. Restart the backend and investigate an event with a public source IP. Private and non-global addresses are intentionally not sent to public providers.
4. Treat returned reputation as an enrichment signal. Rate limits, plan entitlements, errors, stale data, and false positives affect results; it is not proof of maliciousness or attribution.

## 6. Connect Qdrant Cloud for approved-knowledge retrieval (optional)

1. Create a Qdrant Cloud cluster and a database API key limited to that cluster/collection. Copy the cluster URL and key into `QDRANT_URL` and `QDRANT_API_KEY` in `backend/.env`.
2. Keep `QDRANT_COLLECTION=sentinelai_knowledge`. `QDRANT_EMBEDDING_MODEL=BAAI/bge-small-en-v1.5` uses FastEmbed locally; it may download model files on first use. No separate embedding API key is used.
3. Install backend dependencies in the Python environment used by the app: `python -m pip install -r backend/requirements.txt`.
4. From the project root run `python scripts/index_qdrant_knowledge.py`. This indexes project plans and Markdown guidance, not raw security events. Re-run it after approved documents change.
5. Restart the backend. The chat will use relevant retrieved passages when Qdrant is reachable. If Qdrant is unavailable, the incident/database summary still works.

Use an approved, reviewed knowledge corpus in a real organization. Do not index credentials, customer data, raw packet payloads, or incident evidence without an explicit retention/access policy.

## 7. LangSmith tracing (optional)

Tracing is disabled by default. After reviewing what incident data may leave the environment and the account's retention/access settings, set `LANGSMITH_API_KEY`, `LANGSMITH_TRACING=true`, and an appropriate `LANGSMITH_PROJECT`. Restart the backend. Do not enable this for sensitive data until the organization has approved the data handling.

## 8. PostgreSQL (optional for local demonstration)

To use the included local Postgres container, set a strong `POSTGRES_PASSWORD` and matching `DATABASE_URL` in `backend/.env`, then run `docker compose up -d db`. The database port is bound to localhost. Apply the project's supported schema/migration process before using it; do not assume the prototype's schema automatically migrates an existing database.

## 9. What the integration status means

The repository contains connector code and configuration points. No Wazuh manager, Suricata sensor, Qdrant cluster, LLM key, or threat-intel key is provisioned by this repository. “Connected” is established only after you configure the relevant service and observe its real event/response in logs and the dashboard. Inbound sensor endpoints use separate shared tokens, but analyst-facing API authentication/RBAC is not yet implemented. Keep this project in a private lab until that and the other production controls listed at the top are addressed.
