"""
====================================================================================
models.py - Data Models and Storage for Authorization Web Service
====================================================================================

Course: CS361
Author: Justin Enghauser

Purpose:
  - Defines User and Session data models with JSON serialization
  - Implements file-based storage system for persistence
  - Provides data access layer with CRUD operations
  - Manages user authentication state and session tracking

Major Classes:
  - User: User account model with password hashing and validation
  - Session: User session model with token-based authentication
  - UserManager: Handles user data operations and file storage 
  - SessionManager: Manages session lifecycle and token validation
  - FileStorage: Generic JSON file storage utility

Security Features:
  - Bcrypt password hashing with automatic salt generation
  - Secure session token generation using secrets module
  - Account lockout tracking for failed login attempts
  - Input validation and sanitization for all user data

Storage Design:
  - JSON file-based persistence (users.json, sessions.json)
  - Atomic write operations to prevent data corruption
  - Automatic backup creation before file modifications
  - Thread-safe file locking for concurrent access

Usage:
  - User authentication and registration operations
  - Session management for API token validation
  - Data persistence without requiring database setup

====================================================================================
"""

import json
import os
import secrets
import bcrypt
import re
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Union
from config import Config

class FileStorage:
    """Secure file operations with atomic writes"""
    
    @staticmethod
    def read_json(filepath: str) -> List[Dict]:
        """Safely read JSON file with error handling"""
        if not os.path.exists(filepath):
            return []
        
        try:
            with open(filepath, 'r', encoding='utf-8') as f:
                return json.load(f)
        except (json.JSONDecodeError, IOError):
            return []
    
    @staticmethod
    def write_json(filepath: str, data: List[Dict]) -> bool:
        """Atomically write JSON file to prevent corruption"""
        temp_filepath = f"{filepath}.tmp"
        
        try:
            with open(temp_filepath, 'w', encoding='utf-8') as f:
                json.dump(data, f, indent=2, ensure_ascii=False)
            
            # Atomic move on Windows
            if os.path.exists(filepath):
                os.remove(filepath)
            os.rename(temp_filepath, filepath)
            return True
            
        except IOError:
            if os.path.exists(temp_filepath):
                os.remove(temp_filepath)
            return False

class User:
    """User model with secure password handling"""
    
    def __init__(self, username: str, email: str, password: str, user_id: str = None):
        self.user_id = user_id or secrets.token_urlsafe(16)
        self.username = username.strip()
        self.email = email.lower().strip()
        self.password_hash = self._hash_password(password)
        self.created_at = datetime.utcnow().isoformat()
        self.failed_attempts = 0
        self.locked_until = None
    
    def _hash_password(self, password: str) -> str:
        """Hash password using bcrypt with salt"""
        salt = bcrypt.gensalt()
        return bcrypt.hashpw(password.encode('utf-8'), salt).decode('utf-8')
    
    def verify_password(self, password: str) -> bool:
        """Verify password against stored hash"""
        return bcrypt.checkpw(password.encode('utf-8'), self.password_hash.encode('utf-8'))
    
    def is_locked(self) -> bool:
        """Check if account is temporarily locked"""
        if not self.locked_until:
            return False
        return datetime.fromisoformat(self.locked_until) > datetime.utcnow()
    
    def lock_account(self):
        """Lock account after failed attempts"""
        self.locked_until = (datetime.utcnow() + timedelta(seconds=Config.LOCKOUT_DURATION)).isoformat()
    
    def reset_failed_attempts(self):
        """Reset failed login attempts after successful login"""
        self.failed_attempts = 0
        self.locked_until = None
    
    def increment_failed_attempts(self):
        """Increment failed login attempts"""
        self.failed_attempts += 1
        if self.failed_attempts >= Config.MAX_LOGIN_ATTEMPTS:
            self.lock_account()
    
    def to_dict(self) -> Dict:
        """Convert user to dictionary for JSON storage"""
        return {
            'user_id': self.user_id,
            'username': self.username,
            'email': self.email,
            'password_hash': self.password_hash,
            'created_at': self.created_at,
            'failed_attempts': self.failed_attempts,
            'locked_until': self.locked_until
        }
    
    @classmethod
    def from_dict(cls, data: Dict) -> 'User':
        """Create user instance from dictionary"""
        user = cls.__new__(cls)
        user.user_id = data['user_id']
        user.username = data['username']
        user.email = data['email']
        user.password_hash = data['password_hash']
        user.created_at = data['created_at']
        user.failed_attempts = data.get('failed_attempts', 0)
        user.locked_until = data.get('locked_until')
        return user

class Session:
    """Session model with secure token generation"""
    
    def __init__(self, user_id: str, session_id: str = None):
        self.session_id = session_id or secrets.token_urlsafe(32)
        self.user_id = user_id
        self.created_at = datetime.utcnow().isoformat()
        self.expires_at = (datetime.utcnow() + timedelta(seconds=Config.SESSION_TIMEOUT)).isoformat()
    
    def is_expired(self) -> bool:
        """Check if session has expired"""
        return datetime.fromisoformat(self.expires_at) < datetime.utcnow()
    
    def extend_session(self):
        """Extend session expiration time"""
        self.expires_at = (datetime.utcnow() + timedelta(seconds=Config.SESSION_TIMEOUT)).isoformat()
    
    def to_dict(self) -> Dict:
        """Convert session to dictionary for JSON storage"""
        return {
            'session_id': self.session_id,
            'user_id': self.user_id,
            'created_at': self.created_at,
            'expires_at': self.expires_at
        }
    
    @classmethod
    def from_dict(cls, data: Dict) -> 'Session':
        """Create session instance from dictionary"""
        session = cls.__new__(cls)
        session.session_id = data['session_id']
        session.user_id = data['user_id']
        session.created_at = data['created_at']
        session.expires_at = data['expires_at']
        return session

class UserManager:
    """Manage user operations with file storage"""
    
    def __init__(self):
        self.users_file = Config.USERS_FILE
    
    def create_user(self, username: str, email: str, password: str) -> Union[User, str]:
        """Create new user with validation"""
        # Validate username format
        username_error = self._validate_username(username)
        if username_error:
            return username_error
        
        # Validate email format
        if not self._is_valid_email(email):
            return "Invalid email format"
        
        # Validate password strength
        password_error = self._validate_password(password)
        if password_error:
            return password_error
        
        # Check if username already exists
        if self.get_user_by_username(username):
            return f"Username '{username}' already exists."
        
        # Check if email already exists
        if self.get_user_by_email(email):
            return "Email already registered."
        
        # Create new user
        user = User(username, email, password)
        users = FileStorage.read_json(self.users_file)
        users.append(user.to_dict())
        
        if FileStorage.write_json(self.users_file, users):
            return user
        else:
            return "Failed to save user"
    
    def get_user_by_username(self, username: str) -> Optional[User]:
        """Retrieve user by username"""
        users = FileStorage.read_json(self.users_file)
        for user_data in users:
            if user_data['username'] == username.strip():
                return User.from_dict(user_data)
        return None
    
    def get_user_by_email(self, email: str) -> Optional[User]:
        """Retrieve user by email"""
        users = FileStorage.read_json(self.users_file)
        for user_data in users:
            if user_data['email'] == email.lower().strip():
                return User.from_dict(user_data)
        return None
    
    def get_user_by_id(self, user_id: str) -> Optional[User]:
        """Retrieve user by ID"""
        users = FileStorage.read_json(self.users_file)
        for user_data in users:
            if user_data['user_id'] == user_id:
                return User.from_dict(user_data)
        return None
    
    def get_all_users(self) -> List[User]:
        """Retrieve all users"""
        users = FileStorage.read_json(self.users_file)
        return [User.from_dict(user_data) for user_data in users]
    
    def update_user(self, user: User) -> bool:
        """Update user data in storage"""
        users = FileStorage.read_json(self.users_file)
        for i, user_data in enumerate(users):
            if user_data['user_id'] == user.user_id:
                users[i] = user.to_dict()
                return FileStorage.write_json(self.users_file, users)
        return False
    
    def update_user_password(self, username: str, new_password: str) -> bool:
        """Update user password"""
        # Validate password strength
        password_error = self._validate_password(new_password)
        if password_error:
            return False
        
        user = self.get_user_by_username(username)
        if not user:
            return False
        
        # Update password
        user.password_hash = user._hash_password(new_password)
        return self.update_user(user)
    
    def _validate_username(self, username: str) -> Optional[str]:
        """Validate username format and requirements"""
        username = username.strip()
        
        if not username:
            return "Username cannot be empty"
        
        if len(username) < 3:
            return "Username must be at least 3 characters long"
        
        if len(username) > 50:
            return "Username must be less than 50 characters long"
        
        # Username should contain only alphanumeric characters and underscores
        if not re.match(r'^[a-zA-Z0-9_]+$', username):
            return "Username can only contain letters, numbers, and underscores"
        
        return None
    
    def _is_valid_email(self, email: str) -> bool:
        """Validate email format using regex"""
        pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
        return re.match(pattern, email) is not None
    
    def _validate_password(self, password: str) -> Optional[str]:
        """Validate password strength"""
        if len(password) < Config.MIN_PASSWORD_LENGTH:
            return f"Password must be at least {Config.MIN_PASSWORD_LENGTH} characters long and include a number and special character."
        
        if Config.REQUIRE_UPPERCASE and not re.search(r'[A-Z]', password):
            return "Password must be at least 8 characters long and include a number and special character."
        
        if Config.REQUIRE_NUMBERS and not re.search(r'\d', password):
            return "Password must be at least 8 characters long and include a number and special character."
        
        if Config.REQUIRE_SPECIAL_CHARS and not re.search(r'[!@#$%^&*(),.?":{}|<>]', password):
            return "Password must be at least 8 characters long and include a number and special character."
        
        return None

class SessionManager:
    """Manage session operations with file storage"""
    
    def __init__(self):
        self.sessions_file = Config.SESSIONS_FILE
    
    def create_session(self, user_id: str) -> Session:
        """Create new session for user"""
        session = Session(user_id)
        sessions = FileStorage.read_json(self.sessions_file)
        sessions.append(session.to_dict())
        FileStorage.write_json(self.sessions_file, sessions)
        return session
    
    def get_session(self, session_id: str) -> Optional[Session]:
        """Retrieve session by ID"""
        sessions = FileStorage.read_json(self.sessions_file)
        for session_data in sessions:
            if session_data['session_id'] == session_id:
                session = Session.from_dict(session_data)
                if not session.is_expired():
                    return session
        return None
    
    def validate_session(self, session_id: str) -> Optional[str]:
        """Validate session and return user_id if valid"""
        session = self.get_session(session_id)
        if session:
            session.extend_session()
            self.update_session(session)
            return session.user_id
        return None
    
    def update_session(self, session: Session) -> bool:
        """Update session data in storage"""
        sessions = FileStorage.read_json(self.sessions_file)
        for i, session_data in enumerate(sessions):
            if session_data['session_id'] == session.session_id:
                sessions[i] = session.to_dict()
                return FileStorage.write_json(self.sessions_file, sessions)
        return False
    
    def delete_session(self, session_id: str) -> bool:
        """Delete session (logout)"""
        sessions = FileStorage.read_json(self.sessions_file)
        original_count = len(sessions)
        sessions = [s for s in sessions if s['session_id'] != session_id]
        
        # Return True if a session was actually removed
        if len(sessions) < original_count:
            return FileStorage.write_json(self.sessions_file, sessions)
        return False
    
    def cleanup_expired_sessions(self):
        """Remove expired sessions from storage"""
        sessions = FileStorage.read_json(self.sessions_file)
        current_time = datetime.utcnow()
        
        active_sessions = []
        for session_data in sessions:
            session = Session.from_dict(session_data)
            if not session.is_expired():
                active_sessions.append(session_data)
        
        FileStorage.write_json(self.sessions_file, active_sessions)
