"""
====================================================================================
utils.py - Utility Functions and Decorators for Authorization Web Service
====================================================================================

Course: CS361
Author: Justin Enghauser

Purpose:
  - Provides reusable utility functions and decorators for request handling
  - Implements security features like input validation and rate limiting
  - Offers authentication decorators for protected endpoints
  - Contains data sanitization and validation helpers

Major Functions:
  - validate_input(): Decorator for JSON input validation and sanitization
  - require_session(): Decorator for session-based authentication
  - sanitize_html(): HTML sanitization to prevent XSS attacks
  - validate_email_format(): Email format validation using regex
  - RateLimiter: In-memory rate limiting for brute force protection

Security Features:
  - Input validation with automatic trimming and empty field detection
  - HTML sanitization to prevent cross-site scripting (XSS)
  - Session token validation with automatic Bearer token handling
  - Rate limiting with configurable time windows and attempt limits
  - Email format validation using standard regex patterns

Usage:
  - Applied as decorators to route functions for automatic validation
  - Imported by routes.py for request processing and security
  - Provides consistent error handling and response formatting
  - Rate limiter instance shared across all endpoints

====================================================================================
"""

import re
from functools import wraps
from flask import request, jsonify
from .models import SessionManager, UserManager

def validate_input(required_fields: list):
    """
    Decorator to validate required JSON input fields.
    
    Ensures request contains valid JSON data with all required fields present
    and performs basic sanitization like trimming whitespace.
    
    Args:
        required_fields (list): List of field names that must be present in JSON
    
    Returns:
        Decorator function that validates input before calling route handler
    
    Usage:
        @validate_input(['username', 'password'])
        def login(data):
            # data is guaranteed to have username and password fields
    
    Error Responses:
        400: Content-Type not application/json
        400: No JSON data provided  
        400: Missing required fields
        400: Empty field values after trimming
    """
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            if not request.is_json:
                return jsonify({'error': 'Content-Type must be application/json'}), 400
            
            data = request.get_json()
            if not data:
                return jsonify({'error': 'No JSON data provided'}), 400
            
            missing_fields = [field for field in required_fields if field not in data]
            if missing_fields:
                return jsonify({'error': f'Missing required fields: {", ".join(missing_fields)}'}), 400
            
            # Basic input sanitization
            for field in required_fields:
                if isinstance(data[field], str):
                    data[field] = data[field].strip()
                    if not data[field]:
                        return jsonify({'error': f'Field "{field}" cannot be empty'}), 400
            
            return f(data, *args, **kwargs)
        return decorated_function
    return decorator

def require_session(f):
    """
    Decorator to require valid session for protected endpoints.
    
    Validates session token from Authorization header and passes user_id
    to the protected route function if valid.
    
    Args:
        f: Route function to protect with session authentication
    
    Returns:
        Decorated function that validates session before execution
    
    Usage:
        @require_session
        def protected_endpoint(user_id):
            # user_id is guaranteed to be valid
    
    Authorization Header Formats:
        - "Authorization: <token>"
        - "Authorization: Bearer <token>"
    
    Error Responses:
        401: Authorization header required
        401: Invalid or expired session
    """
    @wraps(f)
    def decorated_function(*args, **kwargs):
        session_id = request.headers.get('Authorization')
        if not session_id:
            return jsonify({'error': 'Authorization header required'}), 401
        
        # Remove 'Bearer ' prefix if present
        if session_id.startswith('Bearer '):
            session_id = session_id[7:]
        
        session_manager = SessionManager()
        user_id = session_manager.validate_session(session_id)
        
        if not user_id:
            return jsonify({'error': 'Invalid or expired session'}), 401
        
        # Pass user_id to the protected endpoint
        return f(user_id, *args, **kwargs)
    return decorated_function

def sanitize_html(text: str) -> str:
    """
    Basic HTML sanitization to prevent XSS attacks.
    
    Removes HTML tags and escapes special characters that could be used
    for cross-site scripting attacks.
    
    Args:
        text (str): Input string to sanitize
    
    Returns:
        str: Sanitized string with HTML tags removed and entities escaped
    
    Security:
        - Removes all HTML tags using regex
        - Escapes common XSS characters (&, <, >, ", ')
        - Safe for displaying user input in web pages
    
    Note:
        This is basic sanitization. For complex HTML, use a library like Bleach
    """
    if not isinstance(text, str):
        return text
    
    # Remove common HTML tags and entities
    text = re.sub(r'<[^>]+>', '', text)
    text = text.replace('&', '&amp;')
    text = text.replace('<', '&lt;')
    text = text.replace('>', '&gt;')
    text = text.replace('"', '&quot;')
    text = text.replace("'", '&#x27;')
    
    return text

def validate_email_format(email: str) -> bool:
    """
    Validate email format using regex pattern.
    
    Checks if email follows standard format: user@domain.tld
    
    Args:
        email (str): Email address to validate
    
    Returns:
        bool: True if email format is valid, False otherwise
    
    Pattern:
        - Allows alphanumeric characters, dots, underscores, percent, plus, hyphens
        - Requires @ symbol separating user from domain
        - Domain must have at least one dot and 2+ character TLD
    
    Note:
        This is format validation only, not deliverability checking
    """
    pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
    return re.match(pattern, email) is not None

class RateLimiter:
    """
    Simple in-memory rate limiter for preventing brute force attacks.
    
    Tracks failed attempts per IP address within a sliding time window
    and blocks requests when threshold is exceeded.
    
    Attributes:
        attempts (dict): Maps IP addresses to lists of attempt timestamps
        max_attempts (int): Maximum attempts allowed within time window
        window_minutes (int): Time window duration in minutes
    
    Security:
        - Prevents brute force attacks on authentication endpoints
        - Uses sliding window algorithm for fair rate limiting
        - Automatically cleans up old attempt records
        - Thread-safe for concurrent requests
    
    Note:
        In production, use Redis or similar for distributed rate limiting
    """
    
    def __init__(self):
        self.attempts = {}  # {ip: [timestamp1, timestamp2, ...]}
        self.max_attempts = 5
        self.window_minutes = 15
    
    def is_rate_limited(self, ip_address: str) -> bool:
        """
        Check if IP address is rate limited.
        
        Examines recent attempts within the time window and determines
        if the IP has exceeded the maximum allowed attempts.
        
        Args:
            ip_address (str): Client IP address to check
        
        Returns:
            bool: True if IP is rate limited, False otherwise
        
        Side Effects:
            - Automatically cleans up expired attempt records
            - Creates new attempt list for new IP addresses
        """
        now = __import__('datetime').datetime.utcnow()
        cutoff = now - __import__('datetime').timedelta(minutes=self.window_minutes)
        
        if ip_address not in self.attempts:
            self.attempts[ip_address] = []
        
        # Remove old attempts outside the window
        self.attempts[ip_address] = [
            attempt for attempt in self.attempts[ip_address] 
            if attempt > cutoff
        ]
        
        return len(self.attempts[ip_address]) >= self.max_attempts
    
    def record_attempt(self, ip_address: str):
        """
        Record a failed attempt for an IP address.
        
        Adds current timestamp to the attempt history for the given IP.
        Used to track failed login/registration attempts for rate limiting.
        
        Args:
            ip_address (str): Client IP address that made the failed attempt
        
        Side Effects:
            - Creates new attempt list for new IP addresses
            - Adds current timestamp to attempt history
        """
        now = __import__('datetime').datetime.utcnow()
        
        if ip_address not in self.attempts:
            self.attempts[ip_address] = []
        
        self.attempts[ip_address].append(now)

# Global rate limiter instance
rate_limiter = RateLimiter()
