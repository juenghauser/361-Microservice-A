#!/usr/bin/env python3
"""
====================================================================================
run.py - Startup Script for Authorization Web Service
====================================================================================

Course: CS361
Author: Justin Enghauser

Purpose:
  - Main entry point for starting the Flask authorization web service
  - Handles application initialization and data directory setup
  - Configures development server settings with security considerations
  - Provides startup information and endpoint documentation

Major Functions:
  - Application bootstrapping with proper Python path configuration
  - Data directory creation with restricted file permissions (0o700)
  - Flask application factory pattern initialization
  - Development server startup with security-focused settings

Security Features:
  - Restricted data directory permissions (owner read/write/execute only)
  - Debug mode disabled for security (should never be enabled in production)
  - Localhost binding (127.0.0.1) to prevent external access during development
  - Threaded server for handling concurrent requests safely

Server Configuration:
  - Host: 127.0.0.1 (localhost only for security)
  - Port: 5000 (standard Flask development port)
  - Debug: False (disabled for security)
  - Threaded: True (enables concurrent request handling)

Available Endpoints:
  - POST /register: User account registration
  - POST /authenticate: User login and token generation
  - POST /validate-token: Session token validation
  - GET /users: List all registered users
  - POST /revoke-token: Token revocation (logout)
  - GET /health: Service health check

Usage:
  Execute this script directly to start the authorization service:
    python run.py
  
  The service will be available at http://127.0.0.1:5000

====================================================================================

Authorization Web Service Startup Script
Run this script to start the Flask authorization service
"""

import os
import sys

# Add project root to Python path
project_root = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, project_root)

from app import create_app

if __name__ == '__main__':
    # Ensure data directory exists with proper permissions
    data_dir = os.path.join(project_root, 'data')
    if not os.path.exists(data_dir):
        os.makedirs(data_dir, mode=0o700)  # Restricted permissions
    
    # Create Flask app
    app = create_app()
    
    # Development server settings
    print("Starting Authorization Service...")
    print("Available endpoints:")
    print("  POST /register      - User registration")
    print("  POST /authenticate  - User authentication") 
    print("  POST /validate-token - Token validation")
    print("  GET  /users         - List all users")
    print("  POST /revoke-token  - Token revocation (logout)")
    print("  GET  /health        - Health check")
    print("\nService running on http://127.0.0.1:7005")
    
    app.run(
        debug=False,  # Never enable debug in production
        host='127.0.0.1',
        port=7005,
        threaded=True
    )
