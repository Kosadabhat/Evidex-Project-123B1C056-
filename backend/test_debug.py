"""Quick diagnostic test to see actual error messages"""
import requests
import json

BASE_URL = "http://127.0.0.1:8000"

# Register and login
print("1. Registering admin user...")
register_data = {
    "username": "debug_admin",
    "email": "debug@test.com",
    "full_name": "Debug User",
    "password": "SecurePass123!",
    "role": "admin"
}
response = requests.post(f"{BASE_URL}/users/register", json=register_data)
print(f"   Status: {response.status_code}")
if response.status_code != 201:
    print(f"   Error: {response.text}")

print("\n2. Logging in...")
login_data = {"username": "debug_admin", "password": "SecurePass123!"}
response = requests.post(f"{BASE_URL}/auth/login", json=login_data)
if response.status_code == 200:
    token = response.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}
    print(f"   Token: {token[:20]}...")
    
    print("\n3. Testing Audit Logs endpoint...")
    response = requests.get(f"{BASE_URL}/audit/logs", headers=headers)
    print(f"   Status: {response.status_code}")
    if response.status_code != 200:
        print(f"   Error: {response.text}")
    else:
        print(f"   Success: {response.json()}")
    
    print("\n4. Testing Evidence Upload...")
    files = {"file": ("test.txt", b"Test evidence content", "text/plain")}
    response = requests.post(f"{BASE_URL}/evidence/upload", files=files, headers=headers)
    print(f"   Status: {response.status_code}")
    if response.status_code != 201:
        print(f"   Error: {response.text}")
    else:
        print(f"   Success: Evidence ID = {response.json()['id']}")
else:
    print(f"   Login failed: {response.text}")
