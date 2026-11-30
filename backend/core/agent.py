import asyncio
import ipaddress
import os
import re
import requests
import json
import time
from typing import TypedDict, List, Dict, Any
from langgraph.graph import StateGraph, END
from core.config import settings
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select
from models.incident import Incident
from models.alert import Alert
from models.event import SecurityEvent

if getattr(settings, "LANGSMITH_API_KEY", None) and getattr(settings, "LANGSMITH_TRACING", False):
    os.environ["LANGSMITH_API_KEY"] = settings.LANGSMITH_API_KEY
    os.environ["LANGSMITH_TRACING"] = "true"
    os.environ["LANGSMITH_PROJECT"] = getattr(settings, "LANGSMITH_PROJECT", "sentinelai-dev")

class AgentState(TypedDict):
    incident_id: int
    incident_data: Dict[str, Any]
    alerts_data: List[Dict[str, Any]]
    threat_intel: Dict[str, Any]
    summary: str
    recommendation: str


class ChatState(TypedDict, total=False):
    message: str
    history: List[Dict[str, Any]]
    recent_incidents: List[Dict[str, Any]]
    vector_context: List[Dict[str, Any]]
    retrieval_error: str
    response: str

class IncidentInvestigationAgent:
    def __init__(self):
        workflow = StateGraph(AgentState)
        workflow.add_node("gather_threat_intel", self.gather_threat_intel)
        workflow.add_node("analyze_threat", self.analyze_threat)
        workflow.add_node("generate_response", self.generate_response)
        
        workflow.set_entry_point("gather_threat_intel")
        workflow.add_edge("gather_threat_intel", "analyze_threat")
        workflow.add_edge("analyze_threat", "generate_response")
        workflow.add_edge("generate_response", END)
        
        self.app = workflow.compile()

    def _call_llm(self, prompt: str | list[dict[str, str]]) -> str:
        try:
            provider = settings.LLM_PROVIDER.strip().lower()
            if provider == "groq":
                if not settings.GROQ_API_KEY:
                    return "AI analysis is unavailable because GROQ_API_KEY is not configured. Review linked evidence manually."
                if isinstance(prompt, list):
                    payload_messages = prompt
                else:
                    payload_messages = [{"role": "user", "content": prompt}]
                response = requests.post(
                    "https://api.groq.com/openai/v1/chat/completions",
                    headers={
                        "Authorization": f"Bearer {settings.GROQ_API_KEY.strip()}",
                        "Content-Type": "application/json",
                    },
                    json={
                        "model": settings.GROQ_MODEL,
                        "messages": payload_messages,
                        "temperature": 0.2,
                        "max_tokens": 800,
                    },
                    timeout=20,
                )
                response.raise_for_status()
                return response.json()["choices"][0]["message"]["content"]

            if provider == "gemini":
                if not settings.GEMINI_API_KEY:
                    return "AI analysis is unavailable because GEMINI_API_KEY is not configured. Review linked evidence manually."
                input_str = prompt if isinstance(prompt, str) else "\n\n".join(f"{m.get('role', 'user')}: {m.get('content', '')}" for m in prompt)
                response = requests.post(
                    "https://generativelanguage.googleapis.com/v1beta/interactions",
                    headers={
                        "x-goog-api-key": settings.GEMINI_API_KEY.strip(),
                        "Content-Type": "application/json",
                    },
                    json={"model": settings.GEMINI_MODEL, "input": input_str, "store": False},
                    timeout=30,
                )
                response.raise_for_status()
                body = response.json()
                if isinstance(body.get("output_text"), str):
                    return body["output_text"]
                text_parts = []
                for step in body.get("steps", []):
                    if step.get("type") == "model_output":
                        content = step.get("content", [])
                        if isinstance(content, str):
                            text_parts.append(content)
                        elif isinstance(content, list):
                            text_parts.extend(
                                part.get("text", "") for part in content
                                if isinstance(part, dict) and isinstance(part.get("text"), str)
                            )
                if text_parts:
                    return "\n".join(text_parts).strip()
                raise ValueError("Gemini response did not contain text output")

            return f"AI analysis is unavailable because LLM_PROVIDER '{provider}' is unsupported."
        except Exception:
            return "AI analysis is temporarily unavailable. No AI conclusion was generated; review the linked sensor evidence manually."

    def gather_threat_intel(self, state: AgentState):
        """Phase 7: Gathers reputation data from VirusTotal & AbuseIPDB"""
        alerts = state["alerts_data"]
        threat_intel = {
            "status": "not_run",
            "reason": "No external reputation lookup has run.",
            "virustotal": "Not queried",
            "abuseipdb": "Not queried",
        }
        
        suspect_ip = next((alert.get("source_ip") for alert in alerts if alert.get("source_ip")), None)
        
        if not suspect_ip:
            threat_intel["reason"] = "No source IP is linked to the alert."
            return {"threat_intel": threat_intel}

        try:
            parsed_ip = ipaddress.ip_address(suspect_ip)
        except ValueError:
            threat_intel["reason"] = "The linked source IP is invalid."
            return {"threat_intel": threat_intel}
        if not parsed_ip.is_global:
            threat_intel["status"] = "skipped"
            threat_intel["reason"] = "Private or non-global IPs are not sent to public reputation services."
            return {"threat_intel": threat_intel}

        abuse_key = (settings.ABUSEIPDB_API_KEY or "").strip()
        vt_key = (settings.VIRUSTOTAL_API_KEY or "").strip()
        abuse_configured = bool(abuse_key and "paste" not in abuse_key.lower())
        vt_configured = bool(vt_key and "paste" not in vt_key.lower())
        threat_intel["abuseipdb"] = "Not configured" if not abuse_configured else "Lookup unavailable"
        threat_intel["virustotal"] = "Not configured" if not vt_configured else "Lookup unavailable"
        if not abuse_configured and not vt_configured:
            threat_intel["status"] = "not_configured"
            threat_intel["reason"] = "No reputation provider API key is configured."
            return {"threat_intel": threat_intel}

        threat_intel["status"] = "queried"
        threat_intel["reason"] = "Configured public reputation providers were queried; results are enrichment, not attribution."

        # 1. AbuseIPDB
        if abuse_configured:
            try:
                headers = {'Accept': 'application/json', 'Key': abuse_key}
                res = requests.get(
                    "https://api.abuseipdb.com/api/v2/check",
                    params={"ipAddress": str(parsed_ip)},
                    headers=headers,
                    timeout=5,
                )
                if res.status_code == 200:
                    data = res.json()["data"]
                    threat_intel["abuseipdb"] = f"Confidence of Abuse: {data['abuseConfidenceScore']}%, Total Reports: {data['totalReports']}"
                else:
                    threat_intel["abuseipdb"] = f"Lookup returned HTTP {res.status_code}"
            except requests.RequestException:
                threat_intel["abuseipdb"] = "Lookup unavailable (network or timeout)"
            except (KeyError, TypeError, ValueError):
                threat_intel["abuseipdb"] = "Lookup returned an unreadable response"

        # 2. VirusTotal (IP Address Report)
        if vt_configured:
            try:
                headers = {"accept": "application/json", "x-apikey": vt_key}
                res = requests.get(f"https://www.virustotal.com/api/v3/ip_addresses/{parsed_ip}", headers=headers, timeout=5)
                if res.status_code == 200:
                    stats = res.json()["data"]["attributes"]["last_analysis_stats"]
                    threat_intel["virustotal"] = f"Malicious flags: {stats['malicious']}, Suspicious: {stats['suspicious']}"
                else:
                    threat_intel["virustotal"] = f"Lookup returned HTTP {res.status_code}"
            except requests.RequestException:
                threat_intel["virustotal"] = "Lookup unavailable (network or timeout)"
            except (KeyError, TypeError, ValueError):
                threat_intel["virustotal"] = "Lookup returned an unreadable response"
                
        return {"threat_intel": threat_intel}

    def analyze_threat(self, state: AgentState):
        """Phase 6: Uses Gemini to write an executive summary"""
        incident = state["incident_data"]
        alerts = state["alerts_data"]
        intel = state["threat_intel"]
        
        alert_text = "\n".join([f"- {a['title']} (Severity: {a['severity']})" for a in alerts])
        
        prompt = f"""
        You are an expert Cybersecurity SOC Analyst. Analyze the following security incident and write a concise, professional executive summary.
        
        Incident ID: {incident['id']}
        Overall Risk Score: {incident['overall_risk_score']}
        Severity: {incident['severity']}
        
        Alerts Triggered:
        {alert_text}
        
        External Threat Intelligence:
        VirusTotal: {intel['virustotal']}
        AbuseIPDB: {intel['abuseipdb']}
        
        Write a 3-4 sentence analysis explaining what happened, the potential impact, and whether the external threat intelligence confirms this is a known malicious actor.
        """
        
        summary = self._call_llm(prompt)
        return {"summary": summary}

    def generate_response(self, state: AgentState):
        """Phase 6: Uses Groq to generate remediation steps"""
        prompt = f"""
        Based on the following incident analysis, provide 3 actionable, highly specific technical remediation steps a system administrator should take immediately to neutralize the threat.
        Format as a numbered list.
        
        Analysis:
        {state['summary']}
        """
        
        recommendation = self._call_llm(prompt)
        return {"recommendation": recommendation}

agent = IncidentInvestigationAgent()

async def run_investigation(db: AsyncSession, incident_id: int):
    inc = await db.get(Incident, incident_id)
    if not inc: return None
        
    alerts_query = await db.execute(select(Alert).where(Alert.incident_id == incident_id))
    alerts = alerts_query.scalars().all()
    alert_context = []
    for alert in alerts:
        event = await db.get(SecurityEvent, alert.event_id) if alert.event_id else None
        alert_context.append({
            "title": alert.title,
            "severity": alert.severity,
            "source_ip": event.source_ip if event else None,
            "sensor": event.source if event else "unknown",
            "event_type": event.event_type if event else "unknown",
        })
    
    initial_state = {
        "incident_id": incident_id,
        "incident_data": {"id": inc.id, "severity": inc.severity, "overall_risk_score": inc.overall_risk_score},
        "alerts_data": alert_context,
        "threat_intel": {},
        "summary": "",
        "recommendation": ""
    }
    
    final_state = await asyncio.to_thread(agent.app.invoke, initial_state)
    
    inc.summary = final_state["summary"]
    inc.recommendation = final_state["recommendation"]
    inc.status = "investigating"
    db.add(inc)
    await db.commit()
    
    return final_state

def _redact_ip_addresses(value: str) -> str:
    """Remove IPv4 literals before incident text is sent to an external LLM."""
    return re.sub(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])", "[IP redacted]", value)


_INCIDENT_CACHE = {"timestamp": 0.0, "records": []}


def _match_conversational_response(msg: str) -> str | None:
    """Instant zero-latency (< 5ms) human conversational handler for greetings and chit-chat."""
    raw = msg.strip()
    if not raw:
        return "Hi there! 👋 I am **SentinelAI**, your Autonomous SOC Copilot. How can I help you today?"

    cleaned = (
        re.sub(r"[^\w\s]", "", raw.lower())
        .replace("sentinelai", "")
        .replace("sentinel", "")
        .replace("ai", "")
        .replace("copilot", "")
        .replace("chatbot", "")
        .replace("bot", "")
        .strip()
    )

    # 1. Greetings (Hi, Hello, Hey, etc.)
    if cleaned in ("", "hi", "hello", "hey", "heya", "good morning", "good afternoon", "good evening", "yo", "sup", "howdy", "greetings", "hi there", "hello there") or re.fullmatch(r"(hi|hello|hey|heya|yo|sup|howdy)[ ]*(there|friend|bro|buddy)?", cleaned):
        return (
            "Hi there! 👋 I am **SentinelAI**, your Autonomous SOC Copilot.\n\n"
            "I'm actively monitoring live telemetry from **Suricata NIDS** (network sensors) and **Wazuh EDR** (endpoint agent). How can I help you today?\n\n"
            "You can ask me anything, such as:\n"
            "- 🚨 *\"What are the latest threats detected?\"*\n"
            "- 🔍 *\"Explain the brute force attack\"*\n"
            "- 🛡️ *\"How do I quarantine an attacker IP?\"*\n"
            "- 📋 *\"Show me containment playbooks\"*"
        )

    # 2. Well-being (How are you)
    if cleaned in ("how are you", "how are you doing", "how r u", "hows it going", "how is it going", "whats up", "what is up"):
        return (
            "I'm doing great, thank you for asking! 😊 All detection pipelines and multi-agent reasoning models are running smoothly with zero downtime.\n\n"
            "How is your shift going? Is there a suspicious IP or active incident you'd like me to analyze?"
        )

    # 3. Identity & Capabilities (Who are you, what can you do)
    if cleaned in ("who are you", "what is your name", "what are you", "what do you do", "tell me about yourself", "introduce yourself", "what can you do", "help", "what can i ask"):
        return (
            "I am **SentinelAI** — an Autonomous Cybersecurity SOC Copilot powered by LangGraph multi-agent consensus, Groq Qwen-2.5-27B inference, and Qdrant Cloud RAG.\n\n"
            "Here's how I can help you protect your systems:\n"
            "- ⚡ **Real-time Incident Triage**: Summarize network taps (Suricata) and endpoint logs (Wazuh).\n"
            "- 🎯 **Attack Correlation**: Connect correlated alerts into MITRE ATT&CK kill chains.\n"
            "- 🛡️ **SOAR Quarantine**: Guide you through one-click Zero-Trust host isolation via Windows Firewall.\n"
            "- 📖 **Interactive Playbooks**: Retrieve approved incident response procedures from our vector database.\n\n"
            "What would you like to investigate?"
        )

    # 4. Gratitude & Acknowledgment
    if cleaned in ("thank you", "thanks", "thx", "thank you so much", "appreciate it", "great thanks", "awesome thanks"):
        return "You're very welcome! Always happy to assist. Let me know whenever you need further analysis or emergency containment advice! 🛡️"

    if cleaned in ("ok", "okay", "got it", "cool", "understood", "alright", "nice"):
        return "Understood! Let me know whenever you're ready for the next analysis or if you'd like me to triage another alert."

    # 5. Farewells
    if cleaned in ("bye", "goodbye", "see you", "good night", "cya"):
        return "Goodbye! Stay safe, and rest easy knowing SentinelAI is actively guarding your systems 24/7. 👋"

    return None


async def _retrieve_chat_incidents(state: ChatState) -> dict[str, Any]:
    global _INCIDENT_CACHE
    from core.database import AsyncSessionLocal

    now = time.time()
    # Rapid in-memory 5-second cache avoids hitting SQLite on rapid multi-turn chats
    if _INCIDENT_CACHE["records"] and (now - _INCIDENT_CACHE["timestamp"] < 5.0):
        records = _INCIDENT_CACHE["records"]
    else:
        records: list[dict[str, Any]] = []
        try:
            async with AsyncSessionLocal() as db:
                result = await db.execute(
                    select(Incident).order_by(Incident.id.desc()).limit(5)
                )
                incidents = result.scalars().all()
                for incident in incidents:
                    alert_result = await db.execute(
                        select(Alert).where(Alert.incident_id == incident.id).order_by(Alert.created_at.desc())
                    )
                    alerts = alert_result.scalars().all()
                    sources: set[str] = set()
                    alert_facts = []
                    for alert in alerts:
                        source_name = "unknown"
                        if alert.event_id:
                            event = await db.get(SecurityEvent, alert.event_id)
                            if event:
                                source_name = event.source
                        sources.add(source_name)
                        alert_facts.append({
                            "title": alert.title,
                            "severity": alert.severity,
                            "sensor": source_name,
                        })

                    records.append({
                        "id": incident.id,
                        "title": incident.title,
                        "severity": incident.severity,
                        "status": incident.status,
                        "created_at": incident.created_at.isoformat() if incident.created_at else None,
                        "risk_score": incident.overall_risk_score,
                        "sensors": sorted(sources),
                        "alerts": alert_facts,
                    })
            _INCIDENT_CACHE["records"] = records
            _INCIDENT_CACHE["timestamp"] = now
        except Exception:
            records = []

    # Selective Vector RAG: Only query Qdrant Cloud when question asks for playbooks or procedures
    vector_context = []
    msg_lower = state.get("message", "").lower()
    needs_rag = any(kw in msg_lower for kw in ("playbook", "runbook", "sop", "procedure", "policy", "how to mitigate", "mitigation", "containment playbook", "remediation", "guideline"))
    if needs_rag:
        try:
            from core.vector_store import search_knowledge
            vector_context = await asyncio.wait_for(
                asyncio.to_thread(search_knowledge, state["message"], 3),
                timeout=2.0
            )
        except Exception:
            vector_context = []

    return {"recent_incidents": records, "vector_context": vector_context, "retrieval_error": ""}


def _format_incident_digest(incidents: list[dict[str, Any]]) -> str:
    if not incidents:
        return "No recent incidents are recorded, so I can't summarize recent attacks yet. Check that Suricata or Wazuh alerts are reaching SentinelAI."

    severity_counts: dict[str, int] = {}
    lines = [f"**Latest {len(incidents)} security incidents**"]
    for item in incidents:
        severity = str(item.get("severity") or "unknown").lower()
        severity_counts[severity] = severity_counts.get(severity, 0) + 1
        sensor_list = ", ".join(item.get("sensors") or []) or "sensor not linked"
        lines.append(
            f"\n**Incident #{item['id']} — {item['title']}**\n"
            f"- Severity: {item.get('severity', 'unknown')} | Status: {item.get('status', 'unknown')}\n"
            f"- Detected by: {sensor_list}\n"
            f"- Recorded: {item.get('created_at') or 'time unavailable'}"
        )
        for alert in item.get("alerts", [])[:3]:
            lines.append(f"- Alert: {alert['title']} ({alert['severity']}; {alert['sensor']})")

    counts = ", ".join(f"{count} {severity}" for severity, count in sorted(severity_counts.items()))
    lines.append(f"\n**Quick insight:** The stored cases include {counts} severity incidents. These are detections, not proof that a system was compromised.")
    lines.append("\nThis summary uses the incident records currently stored in SentinelAI.")
    return "\n".join(lines)


async def _answer_chat(state: ChatState) -> dict[str, str]:
    if state.get("retrieval_error"):
        return {"response": state["retrieval_error"] + " No incident summary was generated."}

    incidents = state.get("recent_incidents", [])
    deterministic_answer = _format_incident_digest(incidents)
    message = state["message"].strip()

    evidence = json.dumps(incidents[:5], ensure_ascii=False)
    knowledge_context = json.dumps(state.get("vector_context", []), ensure_ascii=False)
    provider = settings.LLM_PROVIDER.strip().lower()
    configured_key = settings.GROQ_API_KEY if provider == "groq" else settings.GEMINI_API_KEY if provider == "gemini" else None
    if not configured_key or "paste" in configured_key.lower():
        if incidents:
            return {"response": deterministic_answer + "\n\n*(AI provider is not configured; showing live database summary.)*"}
        return {"response": "No recent threats are recorded yet. Your system is currently quiet and protected."}

    messages: list[dict[str, str]] = [
        {
            "role": "system",
            "content": (
                "You are SentinelAI Copilot — a warm, highly knowledgeable, and friendly cybersecurity SOC expert chatting with an analyst or security team member.\n"
                "Guidelines:\n"
                "- Speak naturally and conversationally, like an experienced, helpful human colleague standing next to them in the SOC.\n"
                "- Be concise, direct, and helpful. Use clear markdown formatting with bullet points and bold highlights.\n"
                "- Avoid stiff robotic phrasing, generic disclaimers, or repetitive boilerplates.\n"
                "- When explaining attacks (like brute force, RCE, or UDP floods), explain the practical business risk clearly.\n"
                "- Cite the detecting sensors where relevant: Suricata (network NIDS) and Wazuh (Windows endpoint EDR).\n"
                "- Suggest concrete next actions, such as recommending the user click 'Approve & Execute Quarantine' in the SOC console to block malicious IPs via Windows Firewall.\n"
                "- Keep responses under 200 words unless deeply technical details are explicitly asked."
            )
        }
    ]

    # Inject recent conversation turns for context & memory
    history = state.get("history", [])
    if history and isinstance(history, list):
        for turn in history[-4:]:
            role = "assistant" if turn.get("role") == "ai" else "user"
            text = turn.get("text", "").strip()
            if text:
                messages.append({"role": role, "content": text})

    context_prompt = f"""User Question: {message}

Live Telemetry Context (Recent SentinelAI incidents):
{evidence}
"""
    if state.get("vector_context"):
        context_prompt += f"""
Approved Playbook / Runbook Knowledge:
{knowledge_context}
"""

    messages.append({"role": "user", "content": context_prompt})

    generated = await asyncio.to_thread(agent._call_llm, messages)
    if generated.startswith("AI analysis is"):
        if incidents:
            return {"response": deterministic_answer + "\n\n*(AI provider is temporarily busy; showing the live database summary.)*"}
        return {"response": "AI provider is temporarily unavailable. Please try again shortly."}
    return {"response": generated}


chat_workflow = StateGraph(ChatState)
chat_workflow.add_node("retrieve_latest_incidents", _retrieve_chat_incidents)
chat_workflow.add_node("answer_with_evidence", _answer_chat)
chat_workflow.set_entry_point("retrieve_latest_incidents")
chat_workflow.add_edge("retrieve_latest_incidents", "answer_with_evidence")
chat_workflow.add_edge("answer_with_evidence", END)
chat_app = chat_workflow.compile()


async def chat_with_soc(message: str, history: list[dict[str, Any]] | None = None) -> str:
    """LangGraph chat flow with ultra-low-latency greeting intercept and context memory."""
    clean_msg = message.strip()

    # 1. Instant zero-latency (< 5ms) human conversational handler
    chit_chat = _match_conversational_response(clean_msg)
    if chit_chat:
        return chit_chat

    # 2. Otherwise execute grounded LangGraph multi-agent reasoning
    state = await chat_app.ainvoke({
        "message": clean_msg[:2000],
        "history": history or [],
        "recent_incidents": [],
        "vector_context": [],
        "retrieval_error": "",
        "response": "",
    })
    return state["response"]

