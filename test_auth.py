import requests
from bs4 import BeautifulSoup

def perform_login(auth_data):
    session = requests.Session()
    login_url = auth_data.get("loginUrl")
    username = auth_data.get("username")
    password = auth_data.get("password")
    user_field = auth_data.get("userField")
    pass_field = auth_data.get("passField")
    method = auth_data.get("method", "POST").upper()

    try:
        # Step 1: initial GET
        response = session.get(login_url, timeout=10)
        soup = BeautifulSoup(response.text, "html.parser")

        payload = {}
        for input_tag in soup.find_all("input"):
            name = input_tag.get("name")
            value = input_tag.get("value", "")
            if name:
                payload[name] = value

        payload[user_field] = username
        payload[pass_field] = password

        if method == "GET":
            session.get(login_url, params=payload, timeout=10)
        else:
            session.post(login_url, data=payload, timeout=10)

        cookies = session.cookies.get_dict()
        return cookies
    except Exception as e:
        return str(e)

auth_data = {
    "loginUrl": "http://127.0.0.1:5001/login",
    "username": "admin",
    "password": "password123",
    "userField": "username",
    "passField": "password",
    "method": "GET"
}

print(f"Testing login to {auth_data['loginUrl']}...")
cookies = perform_login(auth_data)
print(f"Captured Cookies: {cookies}")
