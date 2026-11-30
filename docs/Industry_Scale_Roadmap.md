# SentinelAI: Industry-Scale Project Blueprint

## 1. Project identity

**Synopsis/poster title:** *AI-Powered Autonomous Cyber Defence & Incident Response*  
**Subtitle:** *AI-Assisted Security Operations for Automated Threat Detection, Investigation and Response*  
**Industry-scale framing:** SentinelAI — Evidence-Grounded, Human-Approved Security Operations and Incident Triage Platform

**Project category:** Defensive cybersecurity / mini-SIEM-SOC platform / security analytics and AI-assisted incident response.

**Project objective:** Collect security events from a deliberately isolated lab, normalize and correlate them, detect suspicious behavior using deterministic rules and evaluated anomaly detection, and provide analysts with evidence-linked investigation summaries and recommendations. Any containment action remains simulated or requires explicit, authenticated human approval.

This is a scale-up plan based on the repository and the synopsis/poster text supplied in chat. The PDF binaries themselves were not inspected.

## 1.1 Alignment with the supplied synopsis and poster

The synopsis identifies alert volume, manual correlation and slow prioritization as the problem. The solution should therefore be demonstrated as an end-to-end pipeline: telemetry ingestion → detection → event correlation → risk-prioritized incident → evidence-based AI investigation → analyst-approved or simulated response → report/dashboard.

| Synopsis/poster item | Project plan and honest implementation status |
|---|---|
| AI threat detection and incident management | Keep deterministic rules; replace the current heuristic mock with a measured model only after dataset choice and evaluation. Current status: prototype. |
| AI investigation, correlation and risk assessment | Make correlation entity/time-window based and evidence-linked. LangGraph exists as a sequential investigation workflow; it is not currently a multi-agent autonomous SOC. |
| Threat intelligence and response recommendation | Provider lookups are optional enrichment, not proof of maliciousness. Record provider, timestamp, confidence and unavailable states. |
| Human-in-the-loop response and simulated defensive actions | Make dry-run/simulation the demonstrable response. The current endpoint is not safe approval; don't claim a working approval control until authentication, authorization, preview, audit and rollback exist. |
| Automatically generated incident reports | Generate a downloadable report from persisted evidence and the validated investigation schema; label AI interpretation separately from observed telemetry. |
| Public/synthetic datasets and controlled evaluation | Use public datasets for offline model evaluation plus sanitized lab captures/synthetic events for integration tests. Report dataset limitations and avoid mixing train/test data. |
| Modular, scalable, low-cost implementation | Present as design goals. Demonstrate a modular student-scale deployment; do not claim enterprise throughput/scalability without load and resilience measurements. |

Keep the official project title for the synopsis/poster, but use “AI-assisted” in technical descriptions until response execution is truly autonomous and governed. “Simulated automated response” is accurate for this project phase.

## 2. Current prototype assessment

| Area | Present in repository | Industry-scale gap |
|---|---|---|
| Ingestion | FastAPI event, Suricata, and Wazuh-shaped endpoints | Authentication, schema/version validation, rate limits, deduplication, durable queues, tenant boundaries |
| Detection | Python rules and a heuristic mock anomaly detector | A trained/evaluated model if justified, reproducible labeled evaluation, tuning, explainability, rule lifecycle and false-positive handling |
| Correlation | Incident and alert models | Current correlator is title-keyword based; entity/time-window correlation and deduplication are needed |
| Sensors | Suricata configuration, Windows sensor scripts, sample event injectors | Sensor health/status, exact interface/subnet configuration, production-grade deployment and payload minimization |
| AI | LangGraph incident workflow plus a read-only latest-five chatbot using SQL retrieval and optional Groq summary | Evidence citations, strict schemas, authorization-scoped retrieval, provider timeouts, robust error paths and evaluation |
| Response | Response endpoint can write a blocklist and invoke elevated Windows Firewall tooling | Endpoint is unauthenticated and derives an IP from the incident title; disable until approval, validation, audit and rollback controls exist |
| Application security | JWT settings appear in configuration | Settings alone do not provide security; enforce authentication/RBAC, secrets handling, secure CORS, audit and deployment hardening |
| Operations | PostgreSQL compose service and local dashboard | Backup/restore, migrations, monitoring, deployment profiles, CI/CD, retention and disaster recovery |

README language such as “autonomous” and “industry-grade” should be reserved for a later validated release. In the current phase, describe the AI as an analyst assistant and response as simulated or human-approved.

## 3. Target architecture

```mermaid
flowchart LR
  K[Kali test VM] -->|isolated lab traffic| S[Suricata / endpoint sensors]
  S --> C[Collector and schema validation]
  C --> Q[Durable queue / retry buffer]
  Q --> N[Normalize, deduplicate, enrich]
  N --> D[Rules + evaluated anomaly model]
  D --> I[Incident correlation and case store]
  I --> G[LangGraph investigation workflow]
  G --> H[Evidence-linked assessment]
  H --> A[Analyst dashboard and approval]
  A --> R[Simulated response / approved response service]
  C --> O[Audit, metrics, health, trace store]
  D --> O
  G --> O
  R --> O
```

For a student-scale deployment, use a single backend and PostgreSQL first. Add a message broker only when measured ingestion or resilience needs justify it. Keep the sensor/collector, API, database, dashboard and optional AI provider as separate deployment/configuration concerns.

## 4. Proposed multi-agent workflow

Use LangGraph as a **bounded workflow with specialist nodes**, not as unrestricted autonomous agents. Nodes may be separate prompts/functions but should share validated state and have a single investigation record.

1. **Evidence loader:** Fetch incident, linked alerts, event IDs, timestamps, sensor IDs and relevant raw fields. Enforce access control and redact sensitive fields.
2. **Normalizer/correlator:** Deterministic code groups events by stable entity keys and time windows, handles duplicates and records why events were grouped.
3. **Threat-intelligence analyst:** Optionally query configured providers for public routable IPs only; use caching, timeouts, rate limits and explicit “no result/provider unavailable” values. Do not submit private lab IPs or packet payloads.
4. **Detection analyst:** Combine rule matches and ML features. Keep observed facts, model outputs and hypotheses in separate fields. Record rule/model version and confidence.
5. **Report writer:** LLM generates a schema-validated short assessment and remediation suggestions with references to event/alert IDs. It cannot create facts, execute commands, or call response APIs.
6. **Safety/quality validator:** Reject malformed or unsupported claims, ensure every factual assertion references evidence, redact secrets and mark low-confidence/provider-failure cases for human review.
7. **Persistence and approval:** Store inputs, model/provider/prompt versions, outputs, timestamps, errors and analyst feedback. Present suggested actions for approval; the graph ends before execution.

**LangGraph state:** `incident_id`, `event_refs`, `observations`, `rule_results`, `ml_results`, `threat_intel`, `assessment`, `recommendations`, `evidence_refs`, `confidence`, `provider_status`, `review_status`, `audit_metadata`.

**LangSmith:** Optional for development tracing. Send sanitized prompts and synthetic data only; do not capture raw IPs, credentials, packet payloads, tokens or student/personally identifiable data.

## 5. Safe local live-traffic test lab

The Kali test source must be a VM you control. Use a host-only/internal virtual network with Kali, a dedicated target VM, and the sensor/backend. Do not bridge this lab to a campus, home, workplace, or public network. Keep the target disposable, take a snapshot, use dummy accounts/data, and record the exact lab subnet and target address before testing. Do not scan the broader LAN.

### Lab topology

- **Kali VM:** tester, one lab interface only for this exercise.
- **Target VM:** intentionally exposed local test services on the same host-only/internal segment; do not use a personal workstation as the victim.
- **SentinelAI sensor/backend:** the current machine or a dedicated lab VM, configured for the lab interface and exact lab subnet.
- **No bridged adapter or internet route** on the attack/test interface. If internet is required for setup, disconnect it before the exercise.

### Repeatable sequence

1. Record date/time, VM snapshot IDs, Kali IP, target IP, lab subnet, sensor interface, and expected services. Confirm these addresses are inside the lab-only segment.
2. Start the backend/database and the sensor. Confirm health endpoints, sensor log output, and dashboard are available. Verify the capture interface and `HOME_NET` cover the test subnet only.
3. Run a low-rate TCP connect scan against the **single known target** and a small set of ports you intentionally exposed:

   ```bash
   nmap -sT -Pn -p 22,80,8000,5173 --max-rate 10 <LAB_TARGET_IP>
   ```

   Skip ports that are not part of your lab. Do not use broad subnet discovery, `-A`, exploit scripts, evasion, or high-rate scans.

4. For an authentication-failure scenario, enable a disposable SSH test account on the target and make only a few manual incorrect password attempts. Do not run Hydra or password-wordlist attacks. Confirm Wazuh (or the selected endpoint logger) is actually installed and configured; the current webhook does not itself create Wazuh endpoint telemetry.
5. For an HTTP alert scenario, run a local intentionally vulnerable training application on the target. Use passive observation or a gentle baseline check against that training app only. Do not actively fuzz the SentinelAI dashboard/backend or test real services.
6. Correlate the test timestamp with Suricata `eve.json`, the shipper/API response, persisted event and alert IDs, incident ID, and dashboard record. If any stage is missing, record it as a detection/ingestion gap.
7. Stop the sensor and test services, export sanitized evidence, then revert the target snapshot and remove temporary lab accounts/data.

Current `simulate_kali_attack.py` and `test_suricata_alert.py` submit fabricated JSON events; they are useful pipeline smoke inputs but are **not live packet tests**. The local lab procedure above is the separate live-traffic path.

### Evidence to capture

- Scenario ID, start/end time, source and target VM IDs, and exact in-scope IP/ports.
- Sanitized command and result summary.
- Suricata/Wazuh event reference and sensor health at test time.
- API event/alert/incident identifiers and timestamps.
- Dashboard screenshot and time-to-alert.
- Expected detection, actual detection, false-positive/negative note, and cleanup confirmation.

Avoid retaining packet payloads unless the test explicitly requires them. The current Suricata EVE configuration enables payload logging; disable payload and printable payload capture for routine testing, and restrict access/retention if a controlled test needs them.

## 6. Delivery roadmap

### Phase A — Make the prototype safe and reproducible

- Remove the unsafe Hydra and broad aggressive scan instructions from the test guide.
- **Completed in this workspace:** response execution now fails closed; the API cannot change host firewall rules or resolve incidents, and the dashboard action is disabled.
- Replace demo/mock incident claims with explicit “no data/provider unavailable” responses.
- Restrict CORS, move credentials to environment/secrets, remove default production secrets, and bind local services to the lab interface.
- Make capture interface, `HOME_NET`, API URL and retention configurable; minimize payload capture.

### Phase B — Data and detection foundations

- Define versioned Pydantic schemas and a canonical event envelope; validate IPs, timestamps, size limits and source identity.
- Add idempotency keys, event deduplication, ingestion authentication, rate limits and API audit records.
- Replace title-based correlation with entity/time-window correlation and explicit linkage reasons.
- Version rules and model artifacts; build a labeled benign/attack dataset from safe lab captures and synthetic events.
- Report precision, recall, F1, false positives per hour, detection latency and confusion matrix by scenario.

### Phase C — Analyst-grade case management

- Add users, roles (viewer/analyst/admin), JWT/session controls, password handling, RBAC and audit trails.
- Add incident lifecycle, assignment, comments, severity rationale, evidence references, status history and exportable case report.
- Add sensor inventory, health heartbeat, last-seen time and ingestion lag/error dashboards.
- Add retention, backup/restore drills and database migration policy.

### Phase D — Reliable AI assistance

- Refactor LLM and threat-intel calls to async clients with timeouts, retry policy, caching and circuit breakers.
- Replace prompt-only outputs with typed JSON schemas; cite event/alert IDs for claims and separate observation from inference.
- Use privacy-preserving redaction/tokenization; MD5 is not suitable anonymization for IPs.
- Add prompt-injection defenses for untrusted log text, token/cost limits, model/provider version logging and analyst feedback.
- Evaluate groundedness, citation coverage, hallucination rate, latency and cost on a fixed test set; compare against a non-LLM baseline.

### Phase E — Controlled response and deployment

- Keep a dry-run/simulated response as the default demonstration.
- If real containment is later included: require authenticated analyst role, explicit per-action confirmation, exact validated target, preview, allowlist/ownership checks, idempotency, independent response service, immutable audit, expiry/rollback and a tested recovery path.
- Package with pinned dependencies, non-root services, TLS for non-local deployment, secrets management, health/metrics, backups and CI security checks.
- Document threat model, data-flow diagram, trust boundaries, failure modes, operator runbook and recovery plan.

## 7. Acceptance criteria for the final-year demonstration

- Three repeatable lab scenarios (port discovery, controlled failed login, safe training-app web request) have documented scope and evidence.
- Each scenario can be traced from sensor event to normalized event, detection result, incident, dashboard and audit record.
- No event or AI summary is presented as a confirmed compromise without supporting evidence.
- AI provider outage still yields a truthful deterministic status; no fabricated incident data is returned.
- The AI cannot invoke response execution. Response demo is simulation-only unless a separately authenticated, approved and audited workflow is implemented.
- Evaluation reports detection precision/recall/F1 and latency on a disclosed labeled dataset, plus AI grounding/citation metrics.
- Lab network is isolated; test cleanup and snapshot restoration are demonstrated.

## 8. Industry-style report / synopsis format

Use the poster's title and team details on the cover page: Sanchit Agalave, Pushkar Patade, Sarang Bele; Faculty Guide: Prof. Rohidas Sangore; MIT School of Computing; Class TYCSF2; Group BCCSAF21. Confirm spelling and institutional formatting with the department template.

1. Abstract and keywords
2. Problem statement and motivation
3. Existing system and limitations
4. Objectives, scope and explicit exclusions
5. Requirements (functional, security, performance, privacy)
6. Related work and standards mapping (MITRE ATT&CK for technique labels; NIST CSF 2.0 / SP 800-61 Rev. 3 as organizational references)
7. Proposed architecture, data flow and trust boundaries
8. Methodology: collection, normalization, correlation, detection and AI workflow
9. Implementation: stack, APIs, schema, UI and deployment
10. Lab design, authorization boundary and repeatable scenarios
11. Results and evaluation metrics
12. Threat model, privacy, safety and limitations
13. Deployment, operations and incident-response governance
14. Conclusion and future work
15. References and appendices (test matrix, API schema, sanitized logs, setup/runbook)

## 9. Poster updates

Show the problem, defensible objectives, architecture/data flow, actual prototype modules, isolated lab topology, three test scenarios, measured results, safety boundary and future work. Label features as **implemented**, **prototype**, or **planned**. Do not claim autonomous containment, Wazuh endpoint detection, production scalability or a specific detection accuracy until the relevant behavior is implemented and measured.

## 10. Important current code review findings

- `backend/api/endpoints/events.py` still exposes incident and event operations without authorization dependencies. The earlier response endpoint could modify the host firewall based on free-form title text; that behavior has now been removed and the route fails closed with HTTP 501.
- The canonical `/api/v1/sensors/wazuh` adapter now creates a source-linked event and alert using Wazuh's native level, rule ID, agent metadata and supplied MITRE IDs. A configured Wazuh manager forwarder is still missing, and adapter authentication is still required.
- `backend/main.py` allows every CORS origin while also enabling credentials.
- `backend/core/incident_correlator.py` queries a possible match but deliberately always creates a new incident.
- `backend/core/agent.py` still has synchronous LLM/threat-intel calls in the incident-investigation path and extracts threat-intel IPs from alert titles. The new chat path runs its LLM request off the async event loop and uses a deterministic database digest when AI is unavailable. IPv4 text redaction is not complete privacy protection.
- `suricata_sentinel.yaml` logs packet payloads and hard-codes capture interface GUIDs and a wide private-address `HOME_NET`.
- `docker-compose.yml` currently starts PostgreSQL only; it does not provide an isolated Kali/target lab or deploy the full platform.

These observations come from the repository review and should be distinguished from the broader proposed capabilities in the supplied synopsis/poster text.

## 11. Reference list aligned to the supplied synopsis

Use one citation style consistently (IEEE is suitable) and cite each source in the background or methodology. Apply these updates before submitting:

1. **Replace the old primary incident-response citation with the current revision:** Alexander Nelson, Sanjay Rekhi, Murugiah Souppaya, and Karen Scarfone, *Incident Response Recommendations and Considerations for Cybersecurity Risk Management: A CSF 2.0 Community Profile*, NIST SP 800-61 Rev. 3, April 2025. DOI: [10.6028/NIST.SP.800-61r3](https://doi.org/10.6028/NIST.SP.800-61r3). The poster's Cichonski et al. SP 800-61 Rev. 2 (2012) is a valid historical reference, but NIST marks it as superseded.
2. Elham Tabassi, *Artificial Intelligence Risk Management Framework (AI RMF 1.0)*, NIST AI 100-1, 2023. DOI: [10.6028/NIST.AI.100-1](https://doi.org/10.6028/NIST.AI.100-1). Cite it for AI risk lifecycle/governance; note NIST says the framework is being revised. For generative AI-specific risks, add NIST AI 600-1, *Generative AI Profile* (2024).
3. European Union Agency for Cybersecurity (ENISA), *Artificial Intelligence Cybersecurity Challenges*, December 2020. [ENISA publication page](https://www.enisa.europa.eu/publications/artificial-intelligence-cybersecurity-challenges).
4. John Emanuello et al., *AI/ML for Cybersecurity: Challenges, Solutions, and Novel Ideas*, proceedings of the 2021 SIAM International Conference on Data Mining Workshop on AI/ML for Cybersecurity, 2021. [arXiv:2104.13254](https://arxiv.org/abs/2104.13254).
5. Tobias Becher and Simon Torka, *Exploring AI-Enabled Cybersecurity Frameworks: Deep-Learning Techniques, GPU Support, and Future Enhancements*, 2024 preprint. [arXiv:2412.12648](https://arxiv.org/abs/2412.12648). Identify it as a preprint unless you verify a peer-reviewed publication.
6. Hardik Manocha et al., *Security Assessment Rating Framework for Enterprises using MITRE ATT&CK Matrix*, 2021 preprint. [arXiv:2108.06559](https://arxiv.org/abs/2108.06559).
7. MITRE, [ATT&CK knowledge base](https://attack.mitre.org/). Add the version/date accessed if mapping techniques in results; ATT&CK is a living knowledge base.
8. CISA, [Known Exploited Vulnerabilities (KEV) Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog). Treat the catalog as a changing operational source and record the retrieval date for any analysis.
9. NIST, *The NIST Cybersecurity Framework (CSF) 2.0*, NIST CSWP 29, February 2024. [Official publication](https://doi.org/10.6028/NIST.CSWP.29).
10. Replace the broad “NIST CSRC” reference with the exact NIST publication/page used. Avoid citing a resource homepage as support for a specific technical claim.
11. Smita Verma, “AI-Driven Autonomous Incident Response: Revolutionizing Cybersecurity Operations with Real-Time Threat Mitigation,” *International Journal of Communication Networks and Information Security*, 17(7), 69–78, 2025, DOI: [10.48047/IJCNIS.17.7.78](https://doi.org/10.48047/IJCNIS.17.7.78). Verify journal quality and source suitability with the faculty guide before making it a central reference.
12. Jibrilla A. Tanimu, Gueltoum Bendiab, Aikaterini Kanta, and Stavros Shiaeles, “AI-Driven Threat Detection and Automated Incident Response for Enhancing Network Security,” *Network*, 6(2), Article 32, 2026. DOI: [10.3390/network6020032](https://doi.org/10.3390/network6020032). Treat reported metrics as that paper's experimental results; do not transfer them to SentinelAI.

For a compact final bibliography, prioritize current NIST SP 800-61 Rev. 3, NIST CSF 2.0, NIST AI RMF 1.0 / GenAI Profile, MITRE ATT&CK, and a small number of directly relevant research papers. Cite standards for governance and process, papers for related-work claims, and your own measured results for SentinelAI performance.

## 12. Production operating target

“Production-ready” means an organization can safely deploy, operate, monitor, recover, and audit the service under a defined threat model and service commitment. It is not achieved by adding AI, Docker, or a cloud logo. The following is a target design; none of these controls should be described as implemented until verified in the running system.

### Product boundary and deployment model

- Select one initial customer/environment and supported telemetry sources. Define data ownership, retention, region, privacy obligations, and what the product explicitly does not support.
- Start with a **modular monolith** for the API, ingestion, detection, cases, and AI workflow. Split services only when load, isolation, or team ownership requires it.
- Separate sensor/collector, API/worker, database, queue, dashboard, and optional model-provider boundaries. Use a durable queue when measured event volume or outage buffering requires it; acknowledge and deduplicate events with idempotency keys.
- Deploy in isolated development, staging, and production accounts/namespaces. Use infrastructure-as-code, reviewed change control, immutable release artifacts, staged rollout, health checks, and a tested rollback path.
- Keep external AI and threat-intelligence services optional. A provider outage must not stop event ingestion or deterministic detections.

### Security controls required before production data

- Enforce OIDC or equivalent identity, MFA for privileged users, short-lived sessions, role and tenant authorization on every API and object, and service-to-service identities. Network location alone must not grant trust.
- Remove demo credentials, static secrets, wildcard credentialed CORS, unauthenticated webhooks, and arbitrary direct response endpoints. Store secrets in a managed secret store and rotate them.
- Apply TLS in transit and managed encryption at rest; define key ownership/rotation. Restrict and redact sensitive telemetry, minimize payload collection, enforce retention/deletion, and audit access to raw events.
- Validate schemas, payload sizes and timestamps; rate-limit and quota ingestion; authenticate sensors; apply replay protection, idempotency, bounded retries and dead-letter handling.
- Protect audit events from ordinary operators; record actor, target, decision, approval, execution result, timestamps and correlation ID. Alert on audit pipeline failure.
- Maintain an application threat model and secure development gates. Use [OWASP ASVS 5.0](https://asvs.owasp.org/) as a testable web/API control baseline and map relevant organizational controls to NIST SP 800-53 Rev. 5 / CSF 2.0 rather than claiming blanket compliance.

### Reliability and service operations

- Define service-level indicators and objectives with the owning organization: ingest acceptance/error rate, event-to-alert latency, API availability, queue age, sensor coverage, and investigation-provider latency. Publish measured results and exclusions.
- Decide capacity from workload data: events per second, peak bursts, event size, retention, tenants, query concurrency and growth. Load test ingestion and dashboards with representative sanitized events before sizing infrastructure.
- Use database migrations, point-in-time recovery where supported, encrypted backups, restore drills, retention/partition policies, and documented recovery point/time objectives (RPO/RTO).
- Implement structured logs, metrics, traces, health/readiness checks, alerting, on-call ownership and runbooks. Keep security/audit logs separate from debug logs; ensure monitoring does not leak secrets or packet payloads.
- Document degraded modes: queue full, sensor disconnected, database outage, model-provider timeout, threat-intel outage, clock skew and failed response execution. Detection should fail visibly and safely.

### AI and response governance

- Limit AI to evidence retrieval and read-only analysis by default. Treat logs, alerts, CTI text and user messages as untrusted input; isolate instructions from data and constrain retrieval to authorized tenant/case scope.
- Never let an LLM choose arbitrary commands, IPs, URLs or infrastructure targets for execution. Map validated detection outcomes to versioned deterministic playbooks with allowlisted parameters.
- Require policy checks and a named human approver for material changes. Use two-person approval for high-impact actions where the organization requires it. Preview the action, make it idempotent, time-bound, reversible and auditable; provide a kill switch.
- Canary new rules/models in shadow mode, compare with the existing baseline, review false positives and regressions, then use a documented promotion/rollback process. Track model, prompt, rule, dataset and provider versions.
- Define privacy review for any third-party LLM/CTI use: allowed fields, region, retention/training terms, redaction, opt-out, and failure behavior. Do not send raw production logs to external services by default.

### Production release gates

Do not label a release production-ready until all applicable gates pass:

1. **Product/security:** threat model, data-flow map, access-control tests, tenant isolation tests, secrets review, dependency/container scanning, and an independent application security assessment.
2. **Detection quality:** versioned dataset and replay corpus; precision/recall, false-positive rate, detection latency, drift monitoring, and documented limitations for every supported scenario.
3. **AI quality:** groundedness/citation review, adversarial log/prompt-injection tests, privacy review, provider outage test, cost/latency limits and a human escalation path.
4. **Reliability:** peak/burst load test, backpressure/outage recovery, backup restoration, migration/rollback rehearsal, and RPO/RTO evidence.
5. **Response safety:** simulated playbook tests, authorization and approval tests, allowlist enforcement, rollback/expiry tests, immutable audit verification and documented emergency stop.
6. **Operations:** named service owner, on-call path, dashboards/alerts, runbooks, support escalation, release notes, change approval and customer communications.

Standards that support this target include NIST CSF 2.0, NIST SP 800-61 Rev. 3 for incident-response integration, NIST SP 800-53 Rev. 5 (including its 5.2.0 update) for control selection, NIST SP 800-207 for zero-trust concepts, NIST AI RMF for AI risk governance, and OWASP ASVS 5.0 for application verification. These are reference frameworks; their mention does not mean the project is certified or compliant.
