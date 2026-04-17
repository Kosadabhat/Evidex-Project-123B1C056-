"""
API Endpoint Testing Script for Evidex

Tests all major endpoints to verify system functionality.
Run this script after starting the server to validate the backend.
"""

import requests
import json
import sys
from datetime import datetime
from typing import Dict, Optional

# Configuration
BASE_URL = "http://127.0.0.1:8000"
TEST_USERNAME = f"testuser_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
TEST_EMAIL = f"test_{datetime.now().strftime('%Y%m%d_%H%M%S')}@example.com"
TEST_PASSWORD = "SecurePassword123!"

# Test results
results = {
    "passed": 0,
    "failed": 0,
    "tests": []
}

# Global variables for test data
admin_token = None
user_token = None
evidence_id = None
case_id = None


def print_test(name: str, passed: bool, message: str = ""):
    """Print test result and update counters"""
    status = "✅ PASS" if passed else "❌ FAIL"
    print(f"{status} - {name}")
    if message:
        print(f"       {message}")
    
    results["tests"].append({
        "name": name,
        "passed": passed,
        "message": message
    })
    
    if passed:
        results["passed"] += 1
    else:
        results["failed"] += 1


def test_health_check():
    """Test: Health check endpoint"""
    try:
        response = requests.get(f"{BASE_URL}/")
        passed = response.status_code == 200
        message = response.json() if passed else f"Status: {response.status_code}"
        print_test("Health Check", passed, str(message))
        return passed
    except Exception as e:
        print_test("Health Check", False, str(e))
        return False


def test_register_user(role: str = "user") -> Optional[Dict]:
    """Test: User registration"""
    try:
        username = f"{TEST_USERNAME}_{role}"
        email = f"{role}_{TEST_EMAIL}"
        
        response = requests.post(
            f"{BASE_URL}/users/register",
            json={
                "username": username,
                "email": email,
                "password": TEST_PASSWORD,
                "role": role
            }
        )
        
        passed = response.status_code == 201
        data = response.json() if passed else None
        message = f"User: {username}" if passed else f"Status: {response.status_code}"
        
        print_test(f"Register User ({role})", passed, message)
        return data
    except Exception as e:
        print_test(f"Register User ({role})", False, str(e))
        return None


def test_login(username: str, password: str) -> Optional[str]:
    """Test: User login"""
    try:
        response = requests.post(
            f"{BASE_URL}/auth/login",
            json={
                "username": username,
                "password": password
            }
        )
        
        passed = response.status_code == 200
        token = response.json().get("access_token") if passed else None
        message = "Token received" if passed else f"Status: {response.status_code}"
        
        print_test(f"Login ({username})", passed, message)
        return token
    except Exception as e:
        print_test(f"Login ({username})", False, str(e))
        return None


def test_get_current_user(token: str):
    """Test: Get current user info"""
    try:
        response = requests.get(
            f"{BASE_URL}/users/me",
            headers={"Authorization": f"Bearer {token}"}
        )
        
        passed = response.status_code == 200
        data = response.json() if passed else None
        message = f"User: {data.get('username')}" if passed else f"Status: {response.status_code}"
        
        print_test("Get Current User", passed, message)
        return passed
    except Exception as e:
        print_test("Get Current User", False, str(e))
        return False


def test_evidence_upload(token: str) -> Optional[str]:
    """Test: Evidence upload"""
    try:
        # Create a test file with unique content (includes timestamp to avoid duplicates)
        unique_content = f'This is test evidence content - {datetime.now().isoformat()}'.encode()
        files = {
            'file': ('test_evidence.txt', unique_content, 'text/plain')
        }
        
        response = requests.post(
            f"{BASE_URL}/evidence/upload",
            files=files,
            headers={"Authorization": f"Bearer {token}"}
        )
        
        passed = response.status_code == 201
        evidence_id = response.json().get("id") if passed else None
        message = f"Evidence ID: {evidence_id}" if passed else f"Status: {response.status_code}"
        
        print_test("Evidence Upload", passed, message)
        return evidence_id
    except Exception as e:
        print_test("Evidence Upload", False, str(e))
        return None


def test_get_evidence(token: str, evidence_id: str):
    """Test: Get evidence metadata"""
    try:
        response = requests.get(
            f"{BASE_URL}/evidence/{evidence_id}",
            headers={"Authorization": f"Bearer {token}"}
        )
        
        passed = response.status_code == 200
        data = response.json() if passed else None
        message = f"Filename: {data.get('filename')}" if passed else f"Status: {response.status_code}"
        
        print_test("Get Evidence Metadata", passed, message)
        return passed
    except Exception as e:
        print_test("Get Evidence Metadata", False, str(e))
        return False


def test_verify_evidence(token: str, evidence_id: str):
    """Test: Verify evidence integrity"""
    try:
        response = requests.post(
            f"{BASE_URL}/evidence/{evidence_id}/verify",
            headers={"Authorization": f"Bearer {token}"}
        )
        
        passed = response.status_code == 200
        data = response.json() if passed else None
        message = f"Status: {data.get('integrity_status')}" if passed else f"Status: {response.status_code}"
        
        print_test("Verify Evidence Integrity", passed, message)
        return passed
    except Exception as e:
        print_test("Verify Evidence Integrity", False, str(e))
        return False


def test_custody_chain(token: str, evidence_id: str):
    """Test: Get custody chain"""
    try:
        response = requests.get(
            f"{BASE_URL}/evidence/{evidence_id}/custody",
            headers={"Authorization": f"Bearer {token}"}
        )
        
        passed = response.status_code == 200
        data = response.json() if passed else None
        message = f"Chain valid: {data.get('chain_valid')}" if passed else f"Status: {response.status_code}"
        
        print_test("Get Custody Chain", passed, message)
        return passed
    except Exception as e:
        print_test("Get Custody Chain", False, str(e))
        return False


def test_create_case(token: str) -> Optional[str]:
    """Test: Create case"""
    try:
        response = requests.post(
            f"{BASE_URL}/cases",
            json={
                "title": "Test Investigation Case",
                "description": "This is a test case for endpoint validation"
            },
            headers={"Authorization": f"Bearer {token}"}
        )
        
        passed = response.status_code == 201
        case_id = response.json().get("id") if passed else None
        message = f"Case ID: {case_id}" if passed else f"Status: {response.status_code}"
        
        print_test("Create Case", passed, message)
        return case_id
    except Exception as e:
        print_test("Create Case", False, str(e))
        return None


def test_link_evidence_to_case(token: str, case_id: str, evidence_id: str):
    """Test: Link evidence to case"""
    try:
        response = requests.post(
            f"{BASE_URL}/cases/{case_id}/evidence/{evidence_id}",
            headers={"Authorization": f"Bearer {token}"}
        )
        
        passed = response.status_code == 201
        message = "Evidence linked successfully" if passed else f"Status: {response.status_code}"
        
        print_test("Link Evidence to Case", passed, message)
        return passed
    except Exception as e:
        print_test("Link Evidence to Case", False, str(e))
        return False


def test_get_cases(token: str):
    """Test: Get all cases"""
    try:
        response = requests.get(
            f"{BASE_URL}/cases",
            headers={"Authorization": f"Bearer {token}"}
        )
        
        passed = response.status_code == 200
        cases = response.json() if passed else []
        message = f"Cases found: {len(cases)}" if passed else f"Status: {response.status_code}"
        
        print_test("Get All Cases", passed, message)
        return passed
    except Exception as e:
        print_test("Get All Cases", False, str(e))
        return False


def test_get_audit_logs(token: str):
    """Test: Get audit logs"""
    try:
        response = requests.get(
            f"{BASE_URL}/audit/logs",
            headers={"Authorization": f"Bearer {token}"}
        )
        
        passed = response.status_code == 200
        logs = response.json() if passed else []
        message = f"Logs found: {len(logs)}" if passed else f"Status: {response.status_code}"
        
        print_test("Get Audit Logs", passed, message)
        return passed
    except Exception as e:
        print_test("Get Audit Logs", False, str(e))
        return False


def test_get_alerts(token: str):
    """Test: Get security alerts"""
    try:
        response = requests.get(
            f"{BASE_URL}/alerts",
            headers={"Authorization": f"Bearer {token}"}
        )
        
        passed = response.status_code == 200
        alerts = response.json() if passed else []
        message = f"Alerts found: {len(alerts)}" if passed else f"Status: {response.status_code}"
        
        print_test("Get Security Alerts", passed, message)
        return passed
    except Exception as e:
        print_test("Get Security Alerts", False, str(e))
        return False


def test_custody_report(token: str, evidence_id: str):
    """Test: Generate custody report"""
    try:
        response = requests.get(
            f"{BASE_URL}/reports/evidence/{evidence_id}/custody",
            headers={"Authorization": f"Bearer {token}"}
        )
        
        passed = response.status_code == 200
        data = response.json() if passed else None
        message = "Report generated" if passed else f"Status: {response.status_code}"
        
        print_test("Generate Custody Report", passed, message)
        return passed
    except Exception as e:
        print_test("Generate Custody Report", False, str(e))
        return False


def test_integrity_certificate(token: str, evidence_id: str):
    """Test: Generate integrity certificate"""
    try:
        response = requests.get(
            f"{BASE_URL}/reports/evidence/{evidence_id}/integrity",
            headers={"Authorization": f"Bearer {token}"}
        )
        
        passed = response.status_code == 200
        data = response.json() if passed else None
        message = "Certificate generated" if passed else f"Status: {response.status_code}"
        
        print_test("Generate Integrity Certificate", passed, message)
        return passed
    except Exception as e:
        print_test("Generate Integrity Certificate", False, str(e))
        return False


def test_zero_trust_config(token: str):
    """Test: Get zero trust configuration"""
    try:
        response = requests.get(
            f"{BASE_URL}/zero-trust/config",
            headers={"Authorization": f"Bearer {token}"}
        )
        
        passed = response.status_code == 200
        data = response.json() if passed else None
        message = "Config retrieved" if passed else f"Status: {response.status_code}"
        
        print_test("Get Zero Trust Config", passed, message)
        return passed
    except Exception as e:
        print_test("Get Zero Trust Config", False, str(e))
        return False


def print_summary():
    """Print test summary"""
    print("\n" + "="*60)
    print("TEST SUMMARY")
    print("="*60)
    print(f"Total Tests: {results['passed'] + results['failed']}")
    print(f"✅ Passed: {results['passed']}")
    print(f"❌ Failed: {results['failed']}")
    print(f"Success Rate: {(results['passed'] / (results['passed'] + results['failed']) * 100):.1f}%")
    print("="*60)
    
    if results['failed'] > 0:
        print("\nFailed Tests:")
        for test in results['tests']:
            if not test['passed']:
                print(f"  - {test['name']}: {test['message']}")


def main():
    """Run all tests"""
    global admin_token, user_token, evidence_id, case_id
    
    print("\n" + "="*60)
    print("EVIDEX API ENDPOINT TEST SUITE")
    print("="*60)
    print(f"Base URL: {BASE_URL}")
    print(f"Timestamp: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("="*60 + "\n")
    
    # Test health check
    print("[PUBLIC ENDPOINTS]")
    if not test_health_check():
        print("\n❌ Server is not running. Please start the server first.")
        sys.exit(1)
    
    # Test user registration
    print("\n[USER MANAGEMENT]")
    admin_data = test_register_user("admin")
    investigator_data = test_register_user("investigator")
    
    if not admin_data or not investigator_data:
        print("\n❌ User registration failed. Cannot continue tests.")
        sys.exit(1)
    
    # Test login
    print("\n[AUTHENTICATION]")
    admin_token = test_login(f"{TEST_USERNAME}_admin", TEST_PASSWORD)
    investigator_token = test_login(f"{TEST_USERNAME}_investigator", TEST_PASSWORD)
    
    if not admin_token or not investigator_token:
        print("\n❌ Login failed. Cannot continue tests.")
        sys.exit(1)
    
    test_get_current_user(admin_token)
    
    # Test evidence management
    print("\n[EVIDENCE MANAGEMENT]")
    evidence_id = test_evidence_upload(investigator_token)
    
    if evidence_id:
        test_get_evidence(investigator_token, evidence_id)
        test_verify_evidence(investigator_token, evidence_id)
        test_custody_chain(admin_token, evidence_id)
    
    # Test case management
    print("\n[CASE MANAGEMENT]")
    case_id = test_create_case(admin_token)  # Case creation requires admin role
    
    if case_id and evidence_id:
        test_link_evidence_to_case(admin_token, case_id, evidence_id)
    
    test_get_cases(investigator_token)
    
    # Test audit and security
    print("\n[AUDIT & SECURITY]")
    test_get_audit_logs(admin_token)
    test_get_alerts(admin_token)
    
    # Test reporting
    print("\n[LEGAL REPORTING]")
    if evidence_id:
        test_custody_report(admin_token, evidence_id)
        test_integrity_certificate(admin_token, evidence_id)
    
    # Test zero trust
    print("\n[ZERO TRUST SECURITY]")
    test_zero_trust_config(admin_token)
    
    # Print summary
    print_summary()
    
    # Exit with appropriate code
    sys.exit(0 if results['failed'] == 0 else 1)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\nTests cancelled by user.")
        sys.exit(1)
    except Exception as e:
        print(f"\n❌ Unexpected error: {e}")
        sys.exit(1)
