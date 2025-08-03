"""
====================================================================================
config.py - Configuration Management for Authorization Web Service
====================================================================================

Course: CS361
Author: Justin Enghauser

Purpose:
  - Centralized configuration management using environment variables
  - Defines security settings for password requirements and rate limiting
  - Manages file paths for JSON data storage
  - Provides secure defaults while allowing environment customization

Major Classes:
  - Config: Main configuration class containing all application settings
    - Loads environment variables with secure defaults
    - Defines password complexity requirements
    - Sets rate limiting and lockout parameters
    - Configures file storage paths

Security Features:
  - Uses environment variables for sensitive configuration
  - Sets strong password requirements by default
  - Configures account lockout and rate limiting
  - Provides secure session timeout defaults

Usage:
  - Imported by Flask app for configuration loading
  - Environment variables override defaults for production
  - Used by models and utilities for security parameters

====================================================================================
"""

import os
from dotenv import load_dotenv

# Load environment variables from .env file
load_dotenv()

class Config:
    """
    Application configuration class.
    
    Loads configuration from environment variables with secure defaults.
    Provides centralized access to all application settings including
    security parameters, file paths, and feature flags.
    
    Environment Variables:
        SECRET_KEY: Flask secret key (required for sessions)
        FLASK_DEBUG: Enable/disable debug mode
        SESSION_TIMEOUT: Session expiration time in seconds
        MAX_LOGIN_ATTEMPTS: Maximum failed login attempts before lockout
        LOCKOUT_DURATION: Account lockout duration in seconds
        
    Security Settings:
        - Strong password requirements enforced by default
        - Rate limiting configured to prevent brute force attacks
        - Account lockout mechanism for failed authentication attempts
    """
    
    # Core Flask settings
    SECRET_KEY = os.environ.get('SECRET_KEY') or 'dev-key-change-in-production'
    DEBUG = os.environ.get('FLASK_DEBUG', 'False').lower() in ['true', '1', 'yes']
    
    # Session management
    SESSION_TIMEOUT = int(os.environ.get('SESSION_TIMEOUT', 3600))  # 1 hour default
    
    # File storage paths - using absolute paths for security
    USERS_FILE = os.path.join(os.path.dirname(__file__), 'data', 'users.json')
    SESSIONS_FILE = os.path.join(os.path.dirname(__file__), 'data', 'sessions.json')
    
    # Rate limiting configuration for brute force protection
    MAX_LOGIN_ATTEMPTS = int(os.environ.get('MAX_LOGIN_ATTEMPTS', 5))
    LOCKOUT_DURATION = int(os.environ.get('LOCKOUT_DURATION', 900))  # 15 minutes default
    
    # Password security requirements
    MIN_PASSWORD_LENGTH = 8
    REQUIRE_SPECIAL_CHARS = True  # Require special characters in passwords
    REQUIRE_NUMBERS = True        # Require numeric characters in passwords
    REQUIRE_UPPERCASE = True      # Require uppercase letters in passwords
