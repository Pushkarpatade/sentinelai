import requests
from core.config import settings

url = "https://api.groq.com/openai/v1/models"
headers = {
    "Authorization": f"Bearer {settings.GROQ_API_KEY.strip()}"
}

response = requests.get(url, headers=headers)
for model in response.json().get("data", []):
    print(model["id"])
