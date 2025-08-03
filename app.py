"""
====================================================================================
app.py - Flask Application Factory for Authorization Web Service
====================================================================================

Course: CS361
Author: Justin Enghauser

Purpose:
  - Creates Flask application instance using factory pattern
  - Configures security headers and CORS middleware for web integration
  - Registers authentication blueprint with API endpoints
  - Sets up global error handlers for consistent responses
  - Provides root endpoint with service information

Major Functions:
  - create_app: Application factory function
    - Loads configuration from Config class
    - Sets up data directory with secure permissions
    - Registers auth blueprint for API endpoints
    - Configures security headers middleware
    - Sets up error handlers for 404, 405, 500
    - Creates root endpoint and health check

Security:
  - Implements comprehensive security headers (CSP, HSTS, X-Frame-Options)
  - Configures CORS for web-based testing and integration (restrict in production)
  - Sets restricted file permissions on data directory (700)
  - Uses environment variables for configuration
  - Disables debug mode in production

Usage:
  - Entry point for running the authorization microservice
  - Used by Flask CLI: flask run --port=7005
  - Used by WSGI servers in production deployment

====================================================================================
"""

from flask import Flask, jsonify, request, make_response
import os
from config import Config
from auth.routes import auth

def create_app():
    """
    Application factory pattern for Flask app.
    
    Creates and configures Flask application instance with all necessary
    middleware, blueprints, and error handlers.
    
    Returns:
        Flask: Configured Flask application instance
        
    Security Features:
        - Security headers middleware for XSS/clickjacking protection
        - CORS support for web-based testing and frontend integration
        - Restricted data directory permissions
        - Global error handlers to prevent information leakage
    """
    app = Flask(__name__)
    app.config.from_object(Config)
    
    # Ensure data directory exists with proper permissions
    data_dir = os.path.join(os.path.dirname(__file__), 'data')
    if not os.path.exists(data_dir):
        os.makedirs(data_dir, mode=0o700)  # Restricted permissions
    
    # Register blueprints
    app.register_blueprint(auth)
    
    # Security headers middleware
    @app.after_request
    def add_security_headers(response):
        """
        Add security headers to all responses.
        
        Args:
            response: Flask response object
            
        Returns:
            Flask response object with security headers
            
        Security Headers Added:
            - X-Content-Type-Options: Prevents MIME sniffing
            - X-Frame-Options: Prevents clickjacking
            - X-XSS-Protection: Enables XSS filtering
            - Strict-Transport-Security: Enforces HTTPS
            - Content-Security-Policy: Restricts resource loading
            - Access-Control-Allow-Origin: CORS support for development
            - Access-Control-Allow-Methods: Allowed HTTP methods
            - Access-Control-Allow-Headers: Allowed request headers
        """
        response.headers['X-Content-Type-Options'] = 'nosniff'
        response.headers['X-Frame-Options'] = 'DENY'
        response.headers['X-XSS-Protection'] = '1; mode=block'
        response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
        response.headers['Content-Security-Policy'] = "default-src 'self'"
        
        # CORS headers for development (restrict in production)
        response.headers['Access-Control-Allow-Origin'] = '*'
        response.headers['Access-Control-Allow-Methods'] = 'GET, POST, PUT, DELETE, OPTIONS'
        response.headers['Access-Control-Allow-Headers'] = 'Content-Type, Authorization'
        
        return response
    
    # CORS preflight handler
    @app.before_request
    def handle_preflight():
        """
        Handle CORS preflight OPTIONS requests.
        
        Returns:
            Empty response with CORS headers for OPTIONS requests
        """
        if request.method == "OPTIONS":
            response = make_response()
            response.headers.add("Access-Control-Allow-Origin", "*")
            response.headers.add('Access-Control-Allow-Headers', "*")
            response.headers.add('Access-Control-Allow-Methods', "*")
            return response
    
    # Global error handlers
    @app.errorhandler(404)
    def not_found(error):
        """Handle 404 Not Found errors with JSON response."""
        return jsonify({'error': 'Endpoint not found'}), 404
    
    @app.errorhandler(405)
    def method_not_allowed(error):
        """Handle 405 Method Not Allowed errors with JSON response."""
        return jsonify({'error': 'Method not allowed'}), 405
    
    @app.errorhandler(500)
    def internal_error(error):
        """Handle 500 Internal Server Error with generic JSON response."""
        return jsonify({'error': 'Internal server error'}), 500
    
    # Root endpoint
    @app.route('/')
    def index():
        """
        Root endpoint providing service information and available endpoints.
        
        Returns:
            JSON response with service metadata and endpoint list
        """
        return jsonify({
            'service': 'Authorization Service',
            'version': '1.0.0',
            'endpoints': {
                'register': '/register',
                'authenticate': '/authenticate',
                'validate-token': '/validate-token',
                'users': '/users',
                'revoke-token': '/revoke-token',
                'health': '/health'
            }
        })
    
    # Root-level health check endpoint
    @app.route('/health')
    def root_health():
        """
        Health check endpoint for service monitoring.
        
        Returns:
            JSON response with service health status and timestamp
        """
        return jsonify({
            'status': 'healthy',
            'service': 'authorization-service',
            'timestamp': __import__('datetime').datetime.utcnow().isoformat(),
            'auth_service': '/auth/health'
        }), 200
    
    return app

# Create app instance for flask run command
app = create_app()

if __name__ == '__main__':
    # Direct execution fallback
    app.run(debug=False, host='127.0.0.1', port=5000)
