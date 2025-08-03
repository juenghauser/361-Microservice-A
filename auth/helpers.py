"""
====================================================================================
helpers.py - Core Helper Functions for Authorization Web Service
====================================================================================

Course: CS361
Author: Justin Enghauser

Purpose:
  - Provides core utility functions as specified in the authorization service document
  - Implements low-level file operations for user and session data persistence
  - Offers password hashing and comparison utilities using bcrypt
  - Contains data validation and response formatting helpers

Major Functions:
  - File Operations: read_users_from_file(), write_users_to_file(), read_sessions_from_file(), write_sessions_to_file()
  - Password Security: hash_password(), compare_password()
  - User Management: find_user_by_username(), update_user_password()
  - Session Management: generate_auth_token(), cleanup_expired_sessions()
  - Data Validation: validate_input_data()
  - Response Formatting: format_error_response(), format_success_response()

Security Features:
  - Atomic file operations to prevent data corruption
  - Bcrypt password hashing with automatic salt generation
  - Cryptographically secure token generation using secrets module
  - Automatic expired session cleanup functionality
  - Safe error handling for file operations

Storage Design:
  - JSON file-based persistence with atomic write operations
  - Temporary file creation for safe write operations
  - Error handling for file corruption and I/O failures
  - UTF-8 encoding for international character support

Usage:
  - Used by models.py for low-level data operations
  - Imported by routes.py for response formatting
  - Provides building blocks for higher-level authentication functions
  - Supports both default file paths from config and custom paths

====================================================================================

Utility and helper functions for the Authorization Web Service
These functions support the core functionalities as specified in the document.
"""

import json
import os
import bcrypt
from typing import List, Dict, Any, Optional
from config import Config

def read_users_from_file(file_path: str) -> List[Dict[str, Any]]:
    """
    Read all user data from the designated file.
    
    Args:
        file_path (str): Path to the users file
        
    Returns:
        List[Dict]: Array of user objects
    """
    if not os.path.exists(file_path):
        return []
    
    try:
        with open(file_path, 'r', encoding='utf-8') as f:
            return json.load(f)
    except (json.JSONDecodeError, IOError) as e:
        print(f"Error reading users file: {e}")
        return []

def write_users_to_file(file_path: str, users_data: List[Dict[str, Any]]) -> bool:
    """
    Write (or rewrite) all user data back to the file.
    
    Args:
        file_path (str): Path to the users file
        users_data (List[Dict]): Array of user objects
        
    Returns:
        bool: True on success, False on failure
    """
    temp_file_path = f"{file_path}.tmp"
    
    try:
        with open(temp_file_path, 'w', encoding='utf-8') as f:
            json.dump(users_data, f, indent=2, ensure_ascii=False)
        
        # Atomic move on Windows
        if os.path.exists(file_path):
            os.remove(file_path)
        os.rename(temp_file_path, file_path)
        return True
        
    except IOError as e:
        print(f"Error writing users file: {e}")
        if os.path.exists(temp_file_path):
            os.remove(temp_file_path)
        return False

def hash_password(password: str) -> str:
    """
    Encapsulates the password hashing logic.
    Uses bcrypt with salt for secure password storage.
    
    Args:
        password (str): Plain text password
        
    Returns:
        str: Hashed password string
    """
    salt = bcrypt.gensalt()
    return bcrypt.hashpw(password.encode('utf-8'), salt).decode('utf-8')

def compare_password(password: str, hashed_password: str) -> bool:
    """
    Encapsulates the password comparison logic.
    Uses bcrypt's secure comparison function.
    
    Args:
        password (str): Plain text password
        hashed_password (str): Stored hashed password
        
    Returns:
        bool: True if passwords match, False otherwise
    """
    try:
        return bcrypt.checkpw(password.encode('utf-8'), hashed_password.encode('utf-8'))
    except Exception as e:
        print(f"Error comparing passwords: {e}")
        return False

def find_user_by_username(username: str, file_path: str = None) -> Optional[Dict[str, Any]]:
    """
    Retrieve a user's data based on their username.
    
    Args:
        username (str): Username to search for
        file_path (str): Optional file path, uses default if not provided
        
    Returns:
        Dict or None: User object if found, None otherwise
    """
    if file_path is None:
        file_path = Config.USERS_FILE
    
    users = read_users_from_file(file_path)
    for user in users:
        if user.get('username') == username.strip():
            return user
    return None

def update_user_password(username: str, new_password: str, file_path: str = None) -> bool:
    """
    Allow a user to change their password.
    
    Args:
        username (str): Username of the user
        new_password (str): New password to set
        file_path (str): Optional file path, uses default if not provided
        
    Returns:
        bool: True on success, False on failure
    """
    if file_path is None:
        file_path = Config.USERS_FILE
    
    users = read_users_from_file(file_path)
    
    for user in users:
        if user.get('username') == username.strip():
            # Hash the new password
            user['password_hash'] = hash_password(new_password)
            # Write back to file
            return write_users_to_file(file_path, users)
    
    return False  # User not found

def generate_auth_token() -> str:
    """
    Generate a unique, cryptographically secure authentication token.
    
    Returns:
        str: Secure authentication token
    """
    import secrets
    return secrets.token_urlsafe(32)

def read_sessions_from_file(file_path: str) -> List[Dict[str, Any]]:
    """
    Read all session/token data from the designated file.
    
    Args:
        file_path (str): Path to the sessions file
        
    Returns:
        List[Dict]: Array of session objects
    """
    if not os.path.exists(file_path):
        return []
    
    try:
        with open(file_path, 'r', encoding='utf-8') as f:
            return json.load(f)
    except (json.JSONDecodeError, IOError) as e:
        print(f"Error reading sessions file: {e}")
        return []

def write_sessions_to_file(file_path: str, sessions_data: List[Dict[str, Any]]) -> bool:
    """
    Write all session data back to the file.
    
    Args:
        file_path (str): Path to the sessions file
        sessions_data (List[Dict]): Array of session objects
        
    Returns:
        bool: True on success, False on failure
    """
    temp_file_path = f"{file_path}.tmp"
    
    try:
        with open(temp_file_path, 'w', encoding='utf-8') as f:
            json.dump(sessions_data, f, indent=2, ensure_ascii=False)
        
        # Atomic move on Windows
        if os.path.exists(file_path):
            os.remove(file_path)
        os.rename(temp_file_path, file_path)
        return True
        
    except IOError as e:
        print(f"Error writing sessions file: {e}")
        if os.path.exists(temp_file_path):
            os.remove(temp_file_path)
        return False

def cleanup_expired_sessions(file_path: str = None) -> int:
    """
    Remove expired sessions from storage.
    
    Args:
        file_path (str): Optional file path, uses default if not provided
        
    Returns:
        int: Number of sessions cleaned up
    """
    if file_path is None:
        file_path = Config.SESSIONS_FILE
    
    from datetime import datetime
    
    sessions = read_sessions_from_file(file_path)
    current_time = datetime.utcnow()
    initial_count = len(sessions)
    
    active_sessions = []
    for session in sessions:
        try:
            expires_at = datetime.fromisoformat(session.get('expires_at', ''))
            if expires_at > current_time:
                active_sessions.append(session)
        except (ValueError, TypeError):
            # Skip malformed session entries
            continue
    
    write_sessions_to_file(file_path, active_sessions)
    return initial_count - len(active_sessions)

def validate_input_data(data: Dict[str, Any], required_fields: List[str]) -> Optional[str]:
    """
    Validate that required fields are present and not empty.
    
    Args:
        data (Dict): Input data to validate
        required_fields (List[str]): List of required field names
        
    Returns:
        str or None: Error message if validation fails, None if valid
    """
    if not data:
        return "No data provided"
    
    missing_fields = []
    empty_fields = []
    
    for field in required_fields:
        if field not in data:
            missing_fields.append(field)
        elif isinstance(data[field], str) and not data[field].strip():
            empty_fields.append(field)
    
    if missing_fields:
        return f"Missing required fields: {', '.join(missing_fields)}"
    
    if empty_fields:
        return f"Empty fields not allowed: {', '.join(empty_fields)}"
    
    return None

def format_error_response(message: str, success: bool = False) -> Dict[str, Any]:
    """
    Format a standardized error response.
    
    Args:
        message (str): Error message
        success (bool): Success status (default: False)
        
    Returns:
        Dict: Formatted error response
    """
    return {
        "success": success,
        "message": message
    }

def format_success_response(message: str, **kwargs) -> Dict[str, Any]:
    """
    Format a standardized success response.
    
    Args:
        message (str): Success message
        **kwargs: Additional fields to include in response
        
    Returns:
        Dict: Formatted success response
    """
    response = {
        "success": True,
        "message": message
    }
    response.update(kwargs)
    return response
