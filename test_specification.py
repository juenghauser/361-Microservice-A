#!/usr/bin/env python3
"""
====================================================================================
test_specification.py - Test Script for Authorization Web Service
====================================================================================

Course: CS361
Author: Justin Enghauser

Purpose:
  - Tests all endpoints of the Authorization Web Service according to the specification
  - Verifies functionality for user registration, authentication, token validation, and more
  - Ensures compliance with expected behaviors and error handling

Major Functions:
  - test_register_user: Tests user registration endpoint
  - test_register_invalid_password: Tests registration with invalid password
  - test_authenticate_user: Tests user authentication endpoint
  - test_authenticate_invalid: Tests authentication with invalid credentials
  - test_validate_token: Tests token validation endpoint
  - test_validate_invalid_token: Tests validation with invalid token
  - test_list_users: Tests user listing endpoint
  - test_revoke_token: Tests token revocation endpoint
  - test_revoke_invalid_token: Tests revocation with invalid token
  - test_health_check: Tests health check endpoint

Usage:
  - Run this script to test the Authorization Web Service
  - Default port: 5000 (can be customized via command-line argument)
  - Example: python test_specification.py 7005

====================================================================================
"""

import requests
import json
import sys

# Allow custom port via command line argument
if len(sys.argv) > 1:
    PORT = sys.argv[1]
else:
    PORT = "5000"

BASE_URL = f"http://127.0.0.1:{PORT}"

def test_register_user():
    """Test user registration - POST /register

    This function tests the user registration endpoint by sending a POST request
    with valid user data. It verifies the response for successful registration
    or appropriate error messages if the user already exists.

    Returns:
        bool: True if the test passes, False otherwise.
    """
    print("\n1. Testing User Registration (POST /register)")
    
    # Test successful registration
    try:
        data = {
            "username": "testuser123",
            "password": "SecurePass123!",
            "email": "testuser@example.com"
        }
        response = requests.post(f"{BASE_URL}/register", json=data)
        print(f"Register Status: {response.status_code}")
        result = response.json()
        print(f"Response: {json.dumps(result, indent=2)}")
        
        if response.status_code == 201 and result.get('success'):
            print("✅ Registration successful")
            return True
        elif response.status_code == 400 and 'already exists' in result.get('message', ''):
            print("✅ Registration test passed (user already exists)")
            return True
        else:
            print("❌ Registration failed")
            return False
            
    except Exception as e:
        print(f"❌ Registration failed: {e}")
        return False

def test_register_invalid_password():
    """Test registration with invalid password - POST /register

    This function tests the user registration endpoint with an invalid password.
    It verifies that the server rejects the request with a 400 status code and
    an appropriate error message.

    Returns:
        bool: True if the test passes, False otherwise.
    """
    print("\n2. Testing Registration with Invalid Password")
    
    try:
        data = {
            "username": "testuser456",
            "password": "weak",
            "email": "testuser456@example.com"
        }
        response = requests.post(f"{BASE_URL}/register", json=data)
        result = response.json()
        print(f"Status: {response.status_code}")
        print(f"Response: {json.dumps(result, indent=2)}")
        
        if response.status_code == 400 and not result.get('success'):
            print("✅ Password validation working correctly")
            return True
        else:
            print("❌ Password validation failed")
            return False
            
    except Exception as e:
        print(f"❌ Test failed: {e}")
        return False

def test_authenticate_user():
    """Test user authentication - POST /authenticate

    This function tests the user authentication endpoint by sending a POST request
    with valid credentials. It verifies the response for a success status and
    the presence of a token.

    Returns:
        str: The authentication token if the test passes, None otherwise.
    """
    print("\n3. Testing User Authentication (POST /authenticate)")
    
    try:
        data = {
            "username": "testuser123",
            "password": "SecurePass123!"
        }
        response = requests.post(f"{BASE_URL}/authenticate", json=data)
        result = response.json()
        print(f"Status: {response.status_code}")
        print(f"Response: {json.dumps(result, indent=2)}")
        
        if response.status_code == 200 and result.get('success') and result.get('token'):
            print("✅ Authentication successful")
            return result.get('token')
        else:
            print("❌ Authentication failed")
            return None
            
    except Exception as e:
        print(f"❌ Authentication failed: {e}")
        return None

def test_authenticate_invalid():
    """Test authentication with invalid credentials - POST /authenticate

    This function tests the user authentication endpoint with invalid credentials.
    It verifies that the server rejects the request with a 401 status code and
    an appropriate error message.

    Returns:
        bool: True if the test passes, False otherwise.
    """
    print("\n4. Testing Authentication with Invalid Credentials")
    
    try:
        data = {
            "username": "testuser123",
            "password": "WrongPassword"
        }
        response = requests.post(f"{BASE_URL}/authenticate", json=data)
        result = response.json()
        print(f"Status: {response.status_code}")
        print(f"Response: {json.dumps(result, indent=2)}")
        
        if response.status_code == 401 and not result.get('success'):
            print("✅ Invalid credential handling working correctly")
            return True
        else:
            print("❌ Invalid credential handling failed")
            return False
            
    except Exception as e:
        print(f"❌ Test failed: {e}")
        return False

def test_validate_token(token):
    """Test token validation - POST /validate-token

    This function tests the token validation endpoint by sending a POST request
    with a valid token. It verifies the response for a success status and the
    associated username.

    Args:
        token (str): The authentication token to validate.

    Returns:
        bool: True if the test passes, False otherwise.
    """
    print("\n5. Testing Token Validation (POST /validate-token)")
    
    try:
        data = {
            "token": token
        }
        response = requests.post(f"{BASE_URL}/validate-token", json=data)
        result = response.json()
        print(f"Status: {response.status_code}")
        print(f"Response: {json.dumps(result, indent=2)}")
        
        if response.status_code == 200 and result.get('success') and result.get('username'):
            print("✅ Token validation successful")
            return True
        else:
            print("❌ Token validation failed")
            return False
            
    except Exception as e:
        print(f"❌ Token validation failed: {e}")
        return False

def test_validate_invalid_token():
    """Test validation with invalid token - POST /validate-token

    This function tests the token validation endpoint with an invalid token.
    It verifies that the server rejects the request with a 401 status code and
    an appropriate error message.

    Returns:
        bool: True if the test passes, False otherwise.
    """
    print("\n6. Testing Validation with Invalid Token")
    
    try:
        data = {
            "token": "invalid_token_12345"
        }
        response = requests.post(f"{BASE_URL}/validate-token", json=data)
        result = response.json()
        print(f"Status: {response.status_code}")
        print(f"Response: {json.dumps(result, indent=2)}")
        
        if response.status_code == 401 and not result.get('success'):
            print("✅ Invalid token handling working correctly")
            return True
        else:
            print("❌ Invalid token handling failed")
            return False
            
    except Exception as e:
        print(f"❌ Test failed: {e}")
        return False

def test_list_users():
    """Test listing users - GET /users

    This function tests the user listing endpoint by sending a GET request.
    It verifies the response for a success status and the presence of a list
    of users.

    Returns:
        bool: True if the test passes, False otherwise.
    """
    print("\n7. Testing List Users (GET /users)")
    
    try:
        response = requests.get(f"{BASE_URL}/users")
        result = response.json()
        print(f"Status: {response.status_code}")
        print(f"Response: {json.dumps(result, indent=2)}")
        
        if response.status_code == 200 and result.get('success') and 'users' in result:
            print("✅ User listing successful")
            return True
        else:
            print("❌ User listing failed")
            return False
            
    except Exception as e:
        print(f"❌ User listing failed: {e}")
        return False

def test_revoke_token(token):
    """Test token revocation - POST /revoke-token

    This function tests the token revocation endpoint by sending a POST request
    with a valid token. It verifies the response for a success status.

    Args:
        token (str): The authentication token to revoke.

    Returns:
        bool: True if the test passes, False otherwise.
    """
    print("\n8. Testing Token Revocation (POST /revoke-token)")
    
    try:
        data = {
            "token": token
        }
        response = requests.post(f"{BASE_URL}/revoke-token", json=data)
        result = response.json()
        print(f"Status: {response.status_code}")
        print(f"Response: {json.dumps(result, indent=2)}")
        
        if response.status_code == 200 and result.get('success'):
            print("✅ Token revocation successful")
            return True
        else:
            print("❌ Token revocation failed")
            return False
            
    except Exception as e:
        print(f"❌ Token revocation failed: {e}")
        return False

def test_revoke_invalid_token():
    """Test revocation with invalid token - POST /revoke-token

    This function tests the token revocation endpoint with an invalid token.
    It verifies that the server rejects the request with a 404 status code and
    an appropriate error message.

    Returns:
        bool: True if the test passes, False otherwise.
    """
    print("\n9. Testing Revocation with Invalid Token")
    
    try:
        data = {
            "token": "invalid_token_12345"
        }
        response = requests.post(f"{BASE_URL}/revoke-token", json=data)
        result = response.json()
        print(f"Status: {response.status_code}")
        print(f"Response: {json.dumps(result, indent=2)}")
        
        if response.status_code == 404 and not result.get('success'):
            print("✅ Invalid token revocation handling working correctly")
            return True
        else:
            print("❌ Invalid token revocation handling failed")
            return False
            
    except Exception as e:
        print(f"❌ Test failed: {e}")
        return False

def test_health_check():
    """Test health check endpoint - GET /health

    This function tests the health check endpoint by sending a GET request.
    It verifies the response for a 200 status code, indicating that the service
    is running.

    Returns:
        bool: True if the test passes, False otherwise.
    """
    print("\n10. Testing Health Check (GET /health)")
    
    try:
        response = requests.get(f"{BASE_URL}/health")
        result = response.json()
        print(f"Status: {response.status_code}")
        print(f"Response: {json.dumps(result, indent=2)}")
        
        if response.status_code == 200:
            print("✅ Health check passed")
            return True
        else:
            print("❌ Health check failed")
            return False
            
    except Exception as e:
        print(f"❌ Health check failed: {e}")
        return False

def main():
    """Run all tests according to specification

    This function orchestrates the execution of all test cases in the script.
    It ensures that each test passes before proceeding to the next. If any test
    fails, the script exits with an error message.
    """
    print("Testing Authorization Web Service - Full Specification")
    print("=" * 60)
    
    # Test health check first
    if not test_health_check():
        print("❌ Service not responding - is it running?")
        sys.exit(1)
    
    # Test user registration
    if not test_register_user():
        print("❌ Basic registration test failed")
        sys.exit(1)
    
    # Test registration validation
    if not test_register_invalid_password():
        print("❌ Registration validation test failed")
        sys.exit(1)
    
    # Test authentication
    token = test_authenticate_user()
    if not token:
        print("❌ Authentication test failed")
        sys.exit(1)
    
    # Test invalid authentication
    if not test_authenticate_invalid():
        print("❌ Invalid authentication test failed")
        sys.exit(1)
    
    # Test token validation
    if not test_validate_token(token):
        print("❌ Token validation test failed")
        sys.exit(1)
    
    # Test invalid token validation
    if not test_validate_invalid_token():
        print("❌ Invalid token validation test failed")
        sys.exit(1)
    
    # Test user listing
    if not test_list_users():
        print("❌ User listing test failed")
        sys.exit(1)
    
    # Test token revocation
    if not test_revoke_token(token):
        print("❌ Token revocation test failed")
        sys.exit(1)
    
    # Test invalid token revocation
    if not test_revoke_invalid_token():
        print("❌ Invalid token revocation test failed")
        sys.exit(1)
    
    print("\n" + "=" * 60)
    print("🎉 ALL TESTS PASSED SUCCESSFULLY!")
    print("The Authorization Web Service is fully compliant with the specification.")
    print("=" * 60)

if __name__ == "__main__":
    main()
