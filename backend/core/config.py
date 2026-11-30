from pydantic_settings import BaseSettings, SettingsConfigDict
from pathlib import Path

BACKEND_ENV_FILE = Path(__file__).resolve().parents[1] / ".env"

class Settings(BaseSettings):
    PROJECT_NAME: str = "SentinelAI"
    API_V1_STR: str = "/api/v1"
    API_HOST: str = "0.0.0.0"
    API_PORT: int = 8000
    CORS_ORIGINS: str = "*"
    DATABASE_URL: str = "sqlite+aiosqlite:///./sentinel.db"
    
    SECRET_KEY: str = "super_secret_key_change_in_production"
    AES_MASTER_KEY: str = "SentinelAI-2.0-AES256-GCM-ZeroTrust-Vault-Key"
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 120

    # Email OTP MFA Settings (Supports Resend API, Brevo API, or Gmail SMTP)
    RESEND_API_KEY: str | None = None
    RESEND_FROM_EMAIL: str = "SentinelAI Security <onboarding@resend.dev>"
    BREVO_API_KEY: str | None = None
    SMTP_HOST: str = "smtp.gmail.com"
    SMTP_PORT: int = 587
    SMTP_EMAIL: str | None = None
    SMTP_PASSWORD: str | None = None
    MFA_DEV_FALLBACK: bool = True

    GEMINI_API_KEY: str | None = None
    GEMINI_MODEL: str = "gemini-3.8-flash"
    LLM_PROVIDER: str = "groq"
    GROQ_API_KEY: str | None = None
    GROQ_MODEL: str = "qwen/qwen3.8-27b"
    VIRUSTOTAL_API_KEY: str | None = None
    ABUSEIPDB_API_KEY: str | None = None
    WAZUH_INGEST_TOKEN: str | None = None
    SURICATA_INGEST_TOKEN: str | None = None
    QDRANT_URL: str | None = None
    QDRANT_API_KEY: str | None = None
    QDRANT_COLLECTION: str = "sentinelai_knowledge"
    QDRANT_EMBEDDING_MODEL: str = "BAAI/bge-small-en-v1.5"
    LANGSMITH_API_KEY: str | None = None
    LANGSMITH_TRACING: bool = False
    LANGSMITH_PROJECT: str = "sentinelai-dev"

    # Neo4j Aura Cloud Integration
    NEO4J_URI: str | None = "neo4j+ssc://148ac84f.databases.neo4j.io"
    NEO4J_USERNAME: str | None = "148ac84f"
    NEO4J_PASSWORD: str | None = "HiZEPGCqPaj-jREAIqrjRLoI5NWY3s9J4mCRvx375sg"
    NEO4J_DATABASE: str | None = "neo4j"
    AURA_INSTANCE_ID: str | None = "148ac84f"

    model_config = SettingsConfigDict(env_file=BACKEND_ENV_FILE, env_file_encoding="utf-8", extra="ignore")

settings = Settings()
