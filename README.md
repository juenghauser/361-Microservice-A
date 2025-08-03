# Authorization Microservice

**Course:** CS361  
**Author:** Justin Enghauser

A secure Flask-based authorization microservice providing user registration, authentication, and token management functionality with file-based storage.

## Communication Contract

This microservice provides a stable API contract for user authentication and authorization. The interface is designed for programmatic integration and will remain consistent for reliable teammate integration.

### Service Endpoint
- **Base URL:** `http://localhost:7005`
- **Protocol:** HTTP/HTTPS
- **Data Format:** JSON
- **Authentication:** Token-based (where required)

---

## API Specification

### 1. User Registration

**Endpoint:** `POST /register`

**Purpose:** Register a new user account with username, password, and email.

**Request Format:**
```json
{
    "username": "string (required, unique)",
    "password": "string (required, 8+ chars, must include number and special character)",
    "email": "string (required, valid email format)"
}
```

**Response Format:**
```json
{
    "success": boolean,
    "message": "string (descriptive message)"
}
```

**Example Success Response:**
```json
{
    "success": true,
    "message": "User registered successfully."
}
```

**Example Error Response:**
```json
{
    "success": false,
    "message": "Username 'testuser' already exists."
}
```

### 2. User Authentication

**Endpoint:** `POST /authenticate`

**Purpose:** Authenticate user credentials and receive an authorization token.

**Request Format:**
```json
{
    "username": "string (required)",
    "password": "string (required)"
}
```

**Response Format:**
```json
{
    "success": boolean,
    "message": "string (descriptive message)",
    "token": "string (only present on successful authentication)"
}
```

**Example Success Response:**
```json
{
    "success": true,
    "message": "Authentication successful.",
    "token": "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9..."
}
```

### 3. Token Validation

**Endpoint:** `POST /validate-token`

**Purpose:** Validate an authentication token and retrieve associated username.

**Request Format:**
```json
{
    "token": "string (required, token from authentication)"
}
```

**Response Format:**
```json
{
    "success": boolean,
    "message": "string (descriptive message)",
    "username": "string (only present if token is valid)"
}
```

### 4. Token Revocation

**Endpoint:** `POST /revoke-token`

**Purpose:** Invalidate an authentication token (logout functionality).

**Request Format:**
```json
{
    "token": "string (required)"
}
```

**Response Format:**
```json
{
    "success": boolean,
    "message": "string (descriptive message)"
}
```

### 5. List Users

**Endpoint:** `GET /users`

**Purpose:** Retrieve list of all registered users (excludes sensitive data).

**Request:** No request body required for GET request.

**Response Format:**
```json
{
    "success": boolean,
    "message": "string (descriptive message)",
    "users": [
        {
            "id": "string (user ID)",
            "username": "string",
            "email": "string"
        }
    ]
}
```

---

## How to REQUEST Data from the Microservice

### Prerequisites
- Ensure the microservice is running on `http://localhost:7005`
- Use HTTP client library in your programming language
- Send requests with `Content-Type: application/json` header

### Example: User Registration Request

**Python Example:**
```python
import requests
import json

def register_user(username, password, email):
    url = "http://localhost:7005/register"
    headers = {"Content-Type": "application/json"}
    data = {
        "username": username,
        "password": password,
        "email": email
    }
    
    response = requests.post(url, headers=headers, json=data)
    return response.json()

# Usage
result = register_user("johndoe", "SecurePass123!", "john@example.com")
print(f"Registration successful: {result['success']}")
print(f"Message: {result['message']}")
```

**JavaScript Example:**
```javascript
async function registerUser(username, password, email) {
    const url = "http://localhost:7005/register";
    const headers = {"Content-Type": "application/json"};
    const data = {
        username: username,
        password: password,
        email: email
    };
    
    const response = await fetch(url, {
        method: 'POST',
        headers: headers,
        body: JSON.stringify(data)
    });
    
    return await response.json();
}

// Usage
registerUser("johndoe", "SecurePass123!", "john@example.com")
    .then(result => {
        console.log(`Registration successful: ${result.success}`);
        console.log(`Message: ${result.message}`);
    });
```

### Example: Authentication Request

**Python Example:**
```python
import requests

def authenticate_user(username, password):
    url = "http://localhost:7005/authenticate"
    headers = {"Content-Type": "application/json"}
    data = {
        "username": username,
        "password": password
    }
    
    response = requests.post(url, headers=headers, json=data)
    return response.json()

# Usage
auth_result = authenticate_user("johndoe", "SecurePass123!")
if auth_result['success']:
    token = auth_result['token']
    print(f"Authentication successful. Token: {token}")
else:
    print(f"Authentication failed: {auth_result['message']}")
```

---

## How to RECEIVE Data from the Microservice

### Response Handling

All endpoints return JSON responses with a consistent structure:
- `success`: Boolean indicating if the operation succeeded
- `message`: Human-readable description of the result
- Additional fields based on the specific endpoint

### Example: Processing Authentication Response

**Python Example:**
```python
import requests

def handle_authentication_response():
    # Make authentication request
    url = "http://localhost:7005/authenticate"
    data = {"username": "johndoe", "password": "SecurePass123!"}
    
    response = requests.post(url, json=data)
    result = response.json()
    
    # Handle response data
    if result['success']:
        # Authentication successful - extract token
        token = result['token']
        username = result.get('username', 'Unknown')
        print(f"Login successful for user: {username}")
        print(f"Received token: {token}")
        
        # Store token for future API calls
        return token
    else:
        # Authentication failed - handle error
        error_message = result['message']
        print(f"Login failed: {error_message}")
        return None

# Usage
auth_token = handle_authentication_response()
if auth_token:
    # Use token for subsequent requests
    print("Ready to make authenticated requests")
```

### Example: Processing User List Response

**Python Example:**
```python
import requests

def get_and_process_users():
    url = "http://localhost:7005/users"
    
    response = requests.get(url)
    result = response.json()
    
    if result['success']:
        users = result['users']
        print(f"Found {len(users)} registered users:")
        
        for user in users:
            user_id = user['id']
            username = user['username']
            email = user['email']
            print(f"  - {username} ({email}) [ID: {user_id}]")
        
        return users
    else:
        print(f"Failed to retrieve users: {result['message']}")
        return []

# Usage
user_list = get_and_process_users()
```

---

## UML Sequence Diagram

The following sequence diagram shows the typical flow for requesting and receiving data from the Authorization Microservice:

```
Client Application    Authorization Microservice    File Storage (JSON)
        |                        |                         |
        |                        |                         |
    [1] |--- POST /register ---->|                         |
        |    {username, password,|                         |
        |     email}             |                         |
        |                        |                         |
        |                        |[2] Validate input       |
        |                        |    (password strength,  |
        |                        |     email format)       |
        |                        |                         |
        |                        |[3] Check username ----->|
        |                        |    uniqueness           |
        |                        |<----- user data --------|
        |                        |                         |
        |                        |[4] Hash password        |
        |                        |    (bcrypt + salt)      |
        |                        |                         |
        |                        |[5] Save user data ----->|
        |                        |                         |
        |<-- {success: true} ----|                         |
    [6] |    message: "User      |                         |
        |    registered"}        |                         |
        |                        |                         |
        |                        |                         |
    [7] |--- POST /authenticate->|                         |
        |    {username, password}|                         |
        |                        |                         |
        |                        |[8] Find user by ------->|
        |                        |    username             |
        |                        |<----- user data --------|
        |                        |                         |
        |                        |[9] Verify password      |
        |                        |    (bcrypt compare)     |
        |                        |                         |
        |                        |[10] Generate secure     |
        |                        |     session token       |
        |                        |                         |
        |                        |[11] Save session ------>|
        |                        |     token               |
        |                        |                         |
        |<-- {success: true,  ---|                         |
   [12] |    message: "Auth      |                         |
        |    successful",        |                         |
        |    token: "abc123"}    |                         |
        |                        |                         |
        |                        |                         |
   [13] |--- POST /validate----->|                         |
        |    -token              |                         |
        |    {token: "abc123"}   |                         |
        |                        |                         |
        |                        |[14] Lookup session ---->|
        |                        |     by token            |
        |                        |<-- session data --------|
        |                        |                         |
        |                        |[15] Check expiration    |
        |                        |     and validity        |
        |                        |                         |
        |<-- {success: true,  ---|                         |
   [16] |    message: "Token     |                         |
        |    is valid",          |                         |
        |    username: "johndoe"}|                         |
        |                        |                         |
        |                        |                         |
   [17] |--- POST /revoke------->|                         |
        |    -token              |                         |
        |    {token: "abc123"}   |                         |
        |                        |                         |
        |                        |[18] Remove session ---->|
        |                        |     from storage        |
        |                        |                         |
        |<-- {success: true,  ---|                         |
   [19] |    message: "Token     |                         |
        |    revoked"}           |                         |
        |                        |                         |
```

### Sequence Diagram Explanation

1. **Registration Flow (Steps 1-6):**
   - Client sends registration data
   - Service validates input and checks uniqueness
   - Password is securely hashed and user data is stored
   - Success confirmation returned to client

2. **Authentication Flow (Steps 7-12):**
   - Client sends login credentials
   - Service verifies credentials against stored data
   - Upon success, generates secure session token
   - Token returned to client for future requests

3. **Token Validation Flow (Steps 13-16):**
   - Client sends token for validation
   - Service checks token existence and expiration
   - Returns validation result with associated username

4. **Token Revocation Flow (Steps 17-19):**
   - Client requests token invalidation
   - Service removes token from active sessions
   - Confirmation returned to client

---

## Installation and Setup

### Prerequisites
- Python 3.8 or higher
- pip package manager

### Installation Steps

1. **Clone or download the project files to your local machine**

2. **Create and activate virtual environment:**

   **Windows (Command Prompt):**
   ```cmd
   python -m venv .venv
   .venv\Scripts\activate
   ```

   **macOS/Linux (Terminal):**
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   ```

3. **Install dependencies:**
   ```cmd
   pip install -r requirements.txt
   ```

4. **Configure environment variables:**
   Update the `.env` file with secure configuration:
   ```env
   SECRET_KEY=your-super-secret-key-change-this-in-production-32-bytes-minimum
   SESSION_TIMEOUT=3600
   MAX_LOGIN_ATTEMPTS=5
   LOCKOUT_DURATION=900
   FLASK_APP=app.py
   FLASK_ENV=production
   FLASK_DEBUG=false
   ```

5. **Start the service:**
   ```cmd
   flask run --port=7005
   ```

The service will be available at `http://localhost:7005`

### Verify Installation

Test the service health endpoint:

**Windows (Command Prompt):**
```cmd
curl http://localhost:7005/health
```

**macOS/Linux (Terminal):**
```bash
curl http://localhost:7005/health
```

Expected response:
```json
{
    "status": "healthy",
    "service": "authorization-service",
    "timestamp": "2025-07-28T12:00:00Z"
}
```

---

## Testing

### Automated Testing
Run the comprehensive test suite:
```cmd
python test_specification.py
```

### Interactive Web Interface
Open `test_specification_UI.html` in a web browser for interactive testing of all endpoints. This provides:

- **Visual API Testing**: Interactive forms for all endpoints
- **Real-time Request/Response Display**: See exactly what's being sent and received
- **Token Management**: Automatic token handling after authentication
- **Professional UI**: Clean, responsive interface using Tailwind CSS

To use the web interface:
1. Start the Flask service: `flask run --port=7005`
2. Open `test_specification_UI.html` in a web browser
3. Test all endpoints through the interactive forms

### Manual API Testing Examples

**User Registration:**

**Windows (Command Prompt):**
```cmd
curl -X POST http://localhost:7005/register -H "Content-Type: application/json" -d "{\"username\": \"testuser\", \"password\": \"SecurePass123!\", \"email\": \"test@example.com\"}"
```

**macOS/Linux (Terminal):**
```bash
curl -X POST http://localhost:7005/register \
  -H "Content-Type: application/json" \
  -d '{"username": "testuser", "password": "SecurePass123!", "email": "test@example.com"}'
```

**User Authentication:**

**Windows (Command Prompt):**
```cmd
curl -X POST http://localhost:7005/authenticate -H "Content-Type: application/json" -d "{\"username\": \"testuser\", \"password\": \"SecurePass123!\"}"
```

**macOS/Linux (Terminal):**
```bash
curl -X POST http://localhost:7005/authenticate \
  -H "Content-Type: application/json" \
  -d '{"username": "testuser", "password": "SecurePass123!"}'
```

**Token Validation:**

**Windows (Command Prompt):**
```cmd
curl -X POST http://localhost:7005/validate-token -H "Content-Type: application/json" -d "{\"token\": \"YOUR_TOKEN_HERE\"}"
```

**macOS/Linux (Terminal):**
```bash
curl -X POST http://localhost:7005/validate-token \
  -H "Content-Type: application/json" \
  -d '{"token": "YOUR_TOKEN_HERE"}'
```

**List Users:**
```cmd
curl -X GET http://localhost:7005/users
```

**Revoke Token:**

**Windows (Command Prompt):**
```cmd
curl -X POST http://localhost:7005/revoke-token -H "Content-Type: application/json" -d "{\"token\": \"YOUR_TOKEN_HERE\"}"
```

**macOS/Linux (Terminal):**
```bash
curl -X POST http://localhost:7005/revoke-token \
  -H "Content-Type: application/json" \
  -d '{"token": "YOUR_TOKEN_HERE"}'
```

---

## Security Features

- **Password Security:** bcrypt hashing with salt
- **Password Requirements:** 8+ characters with uppercase, number, and special character
- **Rate Limiting:** Prevents brute force attacks (5 attempts per 15-minute window)
- **Account Lockout:** Temporary lockout after failed login attempts
- **Session Management:** Secure token generation and validation
- **Input Validation:** Comprehensive data sanitization
- **CORS Support:** Configurable cross-origin request handling
- **Security Headers:** HSTS, CSP, and other protective headers

### CORS Configuration

The service includes CORS (Cross-Origin Resource Sharing) support for web-based testing and integration:

- **Development Mode**: Allows requests from any origin (`Access-Control-Allow-Origin: *`)
- **Supported Methods**: GET, POST, PUT, DELETE, OPTIONS
- **Allowed Headers**: Content-Type, Authorization
- **Preflight Handling**: Automatic OPTIONS request handling

**Security Note**: In production, restrict CORS origins to specific domains:
```python
response.headers['Access-Control-Allow-Origin'] = 'https://yourdomain.com'
```

---

## Error Handling

All API endpoints follow consistent error response format:

```json
{
    "success": false,
    "message": "Descriptive error message"
}
```

Common HTTP status codes:
- `200`: Success
- `400`: Bad Request (invalid input)
- `401`: Unauthorized (invalid credentials)
- `404`: Not Found (resource doesn't exist)
- `429`: Too Many Requests (rate limited)
- `500`: Internal Server Error

---

## File Structure

```
361_auth_service/
├── app.py                 # Flask application factory
├── config.py             # Configuration management
├── run.py                # Development server startup
├── requirements.txt      # Python dependencies
├── .env                  # Environment variables
├── README.md            # This documentation
├── DEMO_SCRIPT.md       # Demonstration script for presentations
├── test_specification_UI.html  # Interactive web testing interface
├── auth/
│   ├── __init__.py      # Blueprint initialization
│   ├── routes.py        # API endpoint handlers
│   ├── models.py        # Data models and storage
│   ├── utils.py         # Utility functions and decorators
│   └── helpers.py       # Core helper functions
├── data/
│   ├── users.json       # User storage (created automatically)
│   └── sessions.json    # Session storage (created automatically)
└── test_specification.py # Automated test suite
```

---

## Implementation Details

### Core Functions Implemented

**User Management Functions:**
- `registerUser(username, password, email)` - Creates new user accounts
- `findUserByUsername(username)` - Retrieves user data by username  
- `updateUserPassword(username, newPassword)` - Updates user passwords
- `listUsers()` - Retrieves all registered users (excluding sensitive data)

**Authentication and Authorization Functions:**
- `authenticateUser(username, password)` - Verifies user credentials
- `generateAuthToken(username)` - Creates secure authentication tokens
- `validateAuthToken(authToken)` - Verifies token validity
- `revokeAuthToken(authToken)` - Invalidates tokens during logout

**Utility and Helper Functions:**
- `readUsersFromFile(filePath)` - Reads user data from storage
- `writeUsersToFile(filePath, usersData)` - Writes user data to storage
- `hashPassword(password)` - Securely hashes passwords with bcrypt
- `comparePassword(password, hashedPassword)` - Compares passwords securely

### Architecture

The service follows a modular architecture with clear separation of concerns:

```
auth/
├── models.py      # User, Session, and Manager classes with business logic
├── routes.py      # Flask route handlers implementing the API specification
├── utils.py       # Authentication decorators and security utilities  
├── helpers.py     # Core utility functions as specified in the document
└── __init__.py    # Blueprint configuration
```

---

## File Storage

The service uses JSON files for data persistence:

- `data/users.json` - User account information (username, email, hashed password)
- `data/sessions.json` - Active user sessions (tokens and expiration)

Files are created with restricted permissions and use atomic writes to prevent corruption.

---

## Support and Troubleshooting

### Common Issues

1. **Port Already in Use:**
   - Change port: `flask run --port=8005`
   - Or kill existing process using the port

2. **CORS Errors:**
   - Service includes CORS headers for development
   - For production, configure specific allowed origins

3. **Permission Errors:**
   - Ensure write permissions for `data/` directory
   - Check file system permissions for JSON storage files

4. **Python Virtual Environment Issues:**
   - Ensure virtual environment is activated before running commands
   - Reinstall dependencies if needed: `pip install -r requirements.txt`

### Development Mode
To enable debug mode for development, update `.env`:
```env
FLASK_ENV=development
FLASK_DEBUG=true
```

---

## Security Considerations

- **Never run with debug=True in production**
- **Use HTTPS in production environments**
- **Regularly rotate the SECRET_KEY**
- **Monitor and adjust rate limiting settings**
- **Restrict CORS origins in production** (currently set to `*` for development)
- **Implement proper logging and monitoring**
- **Consider using a proper database for production use**

---

## Production Deployment

For production deployment:

1. Use a proper WSGI server (Gunicorn, uWSGI)
2. Set up HTTPS with proper SSL certificates
3. Configure proper logging and monitoring
4. Set up alerting for security events
5. Consider using a database instead of file storage
6. Implement backup and recovery procedures
7. Configure firewall and network security

---

## License

This project is for educational purposes as part of CS361 coursework.
