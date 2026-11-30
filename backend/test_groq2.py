import requests
from core.config import settings

url = "https://api.groq.com/openai/v1/chat/completions"
headers = {
    "Authorization": f"Bearer {settings.GROQ_API_KEY.strip()}",
    "Content-Type": "application/json"
}
data = {
    "model": "llama-3.1-8b-instant",
    "messages": [{"role": "user", "content": "hi"}]
}

response = requests.post(url, headers=headers, json=data)
print("Status:", response.status_code)
print("Response:", response.text)
