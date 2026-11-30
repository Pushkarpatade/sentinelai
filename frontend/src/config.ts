// Centralized configuration for SentinelAI Frontend
// Dynamically reads from VITE_API_URL in production (Vercel) or falls back to local backend.
const rawApiUrl = import.meta.env.VITE_API_URL as string | undefined;

function resolveApiBase(url?: string): string {
  if (!url || !url.trim()) {
    return 'http://127.0.0.1:8000/api/v1';
  }
  const clean = url.trim().replace(/\/+$/, '');
  if (clean.endsWith('/api/v1')) {
    return clean;
  }
  return `${clean}/api/v1`;
}

export const API_BASE = resolveApiBase(rawApiUrl);
