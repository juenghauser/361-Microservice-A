"""
====================================================================================
routes.py - API Route Handlers for Authorization Web Service
====================================================================================

Course: CS361
Author: Justin Enghauser

Purpose:
  - Implements all API endpoints as specified in the authorization service document
  - Handles user registration, authentication, and session management
  - Provides secure request validation and response formatting
  - Integrates with models for data persistence and business logic

API Endpoints:
  - POST /register: User account registration with validation
  - POST /authenticate: User login with password verification
  - POST /validate-token: Session token validation and refresh
  - GET /users: List all registered users (admin functionality)
  - POST /revoke-token: Token revocation for logout functionality

Security Features:
  - Input validation and sanitization on all endpoints
  - Rate limiting to prevent brute force attacks
  - Account lockout mechanism for failed authentication attempts
  - Secure session token generation and management
  - Error handling without information disclosure

Request/Response Format:
  - All endpoints accept JSON payloads with standardized structure
  - Consistent response format with success/failure indicators
  - Appropriate HTTP status codes for different scenarios
  - Error messages designed to prevent enumeration attacks

Usage:
  - Registered as Flask blueprint with no URL prefix (root level)
  - Integrates with UserManager and SessionManager for data operations
  - Uses utility functions for validation, rate limiting, and sanitization

====================================================================================
"""

from flask import request, jsonify, Blueprint
from .models import UserManager, SessionManager
from .utils import validate_input, require_session, rate_limiter, sanitize_html

auth = Blueprint('auth', __name__, url_prefix='')

@auth.route('/register', methods=['POST'])
@validate_input(['username', 'password', 'email'])
def register_user(data):
    """
    User registration endpoint - POST /register
    
    Creates a new user account with username, email, and password validation.
    Implements rate limiting to prevent abuse and provides detailed error messages
    for validation failures.
    
    Args:
        data (dict): JSON payload containing user registration data
            - username (str): Unique username (3-50 chars, alphanumeric + underscore)
            - password (str): Password meeting complexity requirements  
            - email (str): Valid email address format
    
    Returns:
        JSON Response:
            Success (201): {'success': True, 'message': 'User registered successfully.'}
            Validation Error (400): {'success': False, 'message': '<error_details>'}
            Rate Limited (429): {'success': False, 'message': '<rate_limit_message>'}
            Server Error (500): {'success': False, 'message': 'Internal server error'}
    
    Security:
        - Rate limiting per client IP address
        - Input sanitization for username and email
        - Password strength validation
        - Duplicate username/email prevention
    """
    # Rate limiting check
    client_ip = request.environ.get('HTTP_X_FORWARDED_FOR', request.environ.get('REMOTE_ADDR', 'unknown'))
    
    if rate_limiter.is_rate_limited(client_ip):
        return jsonify({
            'success': False,
            'message': 'Too many registration attempts. Please try again later.'
        }), 429
    
    try:
        username = sanitize_html(data['username'])
        email = sanitize_html(data['email'])
        password = data['password']  # Don't sanitize password as it may contain special chars
        
        user_manager = UserManager()
        result = user_manager.create_user(username, email, password)
        
        if isinstance(result, str):  # Error message
            rate_limiter.record_attempt(client_ip)
            return jsonify({
                'success': False,
                'message': result
            }), 400
        
        # Successful registration
        return jsonify({
            'success': True,
            'message': 'User registered successfully.'
        }), 201
        
    except Exception as e:
        rate_limiter.record_attempt(client_ip)
        return jsonify({
            'success': False,
            'message': 'Internal server error'
        }), 500

@auth.route('/authenticate', methods=['POST'])
@validate_input(['username', 'password'])
def authenticate_user(data):
    """
    User authentication endpoint - POST /authenticate
    
    Authenticates user credentials and generates session token for API access.
    Implements account lockout protection and rate limiting to prevent brute force attacks.
    
    Args:
        data (dict): JSON payload containing authentication credentials
            - username (str): Username for account lookup
            - password (str): Plain text password for verification
    
    Returns:
        JSON Response:
            Success (200): {'success': True, 'message': 'Authentication successful.', 'token': '<session_token>'}
            Invalid Credentials (401): {'success': False, 'message': 'Invalid username or password.'}
            Account Locked (423): {'success': False, 'message': 'Account temporarily locked due to failed attempts'}
            Rate Limited (429): {'success': False, 'message': '<rate_limit_message>'}
            Server Error (500): {'success': False, 'message': 'Internal server error'}
    
    Security:
        - Bcrypt password verification with constant-time comparison
        - Account lockout after MAX_LOGIN_ATTEMPTS failed attempts
        - Rate limiting per client IP address
        - Failed attempt tracking and reset on success
        - Session token generation for authenticated access
    """
    # Rate limiting check
    client_ip = request.environ.get('HTTP_X_FORWARDED_FOR', request.environ.get('REMOTE_ADDR', 'unknown'))
    
    if rate_limiter.is_rate_limited(client_ip):
        return jsonify({
            'success': False,
            'message': 'Too many authentication attempts. Please try again later.'
        }), 429
    
    try:
        username = sanitize_html(data['username'])
        password = data['password']
        
        user_manager = UserManager()
        user = user_manager.get_user_by_username(username)
        
        if not user:
            rate_limiter.record_attempt(client_ip)
            return jsonify({
                'success': False,
                'message': 'Invalid username or password.'
            }), 401
        
        # Check if account is locked
        if user.is_locked():
            return jsonify({
                'success': False,
                'message': 'Account temporarily locked due to failed attempts'
            }), 423
        
        # Verify password
        if not user.verify_password(password):
            user.increment_failed_attempts()
            user_manager.update_user(user)
            rate_limiter.record_attempt(client_ip)
            return jsonify({
                'success': False,
                'message': 'Invalid username or password.'
            }), 401
        
        # Successful authentication
        user.reset_failed_attempts()
        user_manager.update_user(user)
        
        # Generate authentication token
        session_manager = SessionManager()
        session = session_manager.create_session(user.user_id)
        
        return jsonify({
            'success': True,
            'message': 'Authentication successful.',
            'token': session.session_id
        }), 200
        
    except Exception as e:
        rate_limiter.record_attempt(client_ip)
        return jsonify({
            'success': False,
            'message': 'Internal server error'
        }), 500

@auth.route('/validate-token', methods=['POST'])
@validate_input(['token'])
def validate_auth_token(data):
    """
    Token validation endpoint - POST /validate-token
    
    Validates session token and returns associated username if valid.
    Automatically extends session expiration time on successful validation.
    
    Args:
        data (dict): JSON payload containing session token
            - token (str): Session token to validate
    
    Returns:
        JSON Response:
            Success (200): {'success': True, 'message': 'Token is valid.', 'username': '<username>'}
            Invalid Token (401): {'success': False, 'message': 'Token invalid or expired.'}
            Server Error (500): {'success': False, 'message': 'Internal server error'}
    
    Security:
        - Session expiration time checking
        - Automatic session extension on valid access
        - User lookup verification for token integrity
        - Expired session cleanup
    """
    try:
        token = data['token']
        
        session_manager = SessionManager()
        user_id = session_manager.validate_session(token)
        
        if not user_id:
            return jsonify({
                'success': False,
                'message': 'Token invalid or expired.'
            }), 401
        
        # Get username for response
        user_manager = UserManager()
        user = user_manager.get_user_by_id(user_id)
        
        if not user:
            return jsonify({
                'success': False,
                'message': 'Token invalid or expired.'
            }), 401
        
        return jsonify({
            'success': True,
            'message': 'Token is valid.',
            'username': user.username
        }), 200
        
    except Exception as e:
        return jsonify({
            'success': False,
            'message': 'Internal server error'
        }), 500

@auth.route('/users', methods=['GET'])
def list_users():
    """
    List all users endpoint - GET /users
    
    Retrieves all registered users with basic information.
    Excludes sensitive data like password hashes and security details.
    
    Args:
        None - GET request with no parameters
    
    Returns:
        JSON Response:
            Success (200): {
                'success': True, 
                'message': 'Users retrieved successfully.',
                'users': [{'id': '<user_id>', 'username': '<username>', 'email': '<email>'}, ...]
            }
            Server Error (500): {'success': False, 'message': 'Internal server error'}
    
    Security:
        - Excludes sensitive information (password hashes, failed attempts, etc.)
        - Returns only public user profile data
        - No authentication required per specification
    
    Note:
        In production, this endpoint would typically require admin authentication
    """
    try:
        user_manager = UserManager()
        users = user_manager.get_all_users()
        
        # Format users for response (exclude sensitive information)
        user_list = []
        for user in users:
            user_list.append({
                'id': user.user_id,
                'username': user.username,
                'email': user.email
            })
        
        return jsonify({
            'success': True,
            'message': 'Users retrieved successfully.',
            'users': user_list
        }), 200
        
    except Exception as e:
        return jsonify({
            'success': False,
            'message': 'Internal server error'
        }), 500

@auth.route('/revoke-token', methods=['POST'])
@validate_input(['token'])
def revoke_auth_token(data):
    """
    Token revocation endpoint - POST /revoke-token
    
    Revokes (invalidates) a session token for logout functionality.
    Permanently removes the session from storage.
    
    Args:
        data (dict): JSON payload containing session token to revoke
            - token (str): Session token to invalidate
    
    Returns:
        JSON Response:
            Success (200): {'success': True, 'message': 'Token revoked successfully.'}
            Not Found (404): {'success': False, 'message': 'Token not found or already revoked.'}
            Server Error (500): {'success': False, 'message': 'Internal server error'}
    
    Security:
        - Permanent session removal from storage
        - Safe to call multiple times (idempotent)
        - No sensitive information in error responses
    
    Usage:
        Used for user logout functionality to invalidate session tokens
    """
    try:
        token = data['token']
        
        session_manager = SessionManager()
        success = session_manager.delete_session(token)
        
        if success:
            return jsonify({
                'success': True,
                'message': 'Token revoked successfully.'
            }), 200
        else:
            return jsonify({
                'success': False,
                'message': 'Token not found or already revoked.'
            }), 404
        
    except Exception as e:
        return jsonify({
            'success': False,
            'message': 'Internal server error'
        }), 500
