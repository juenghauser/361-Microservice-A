# Authorization Web Service Project Structure

```
361_auth_service/
├── .env                    # Environment variables (keep secure!)
├── .github/
│   └── copilot-instructions.md
├── app.py                  # Main Flask application
├── config.py              # Configuration settings
├── requirements.txt       # Python dependencies
├── run.py                 # Service startup script
├── test_specification.py  # Complete API specification tests
├── README.md              # Project documentation
├── auth/                  # Authentication module
│   ├── __init__.py        # Blueprint configuration
│   ├── models.py          # User, Session, and Manager classes
│   ├── routes.py          # Flask route handlers
│   └── utils.py           # Utility functions and decorators
├── data/                  # JSON file storage
│   ├── users.json         # User account data
│   └── sessions.json      # Active sessions data
└── documentation/         # Additional documentation
```

## Key Security Features Implemented

### 🔐 Authentication Security
- **bcrypt password hashing** with salt for secure password storage
- **Strong password requirements** (8+ chars, uppercase, numbers, special chars)
- **Account lockout** after 5 failed attempts for 15 minutes
- **Cryptographically secure session tokens** (32 bytes)

### 🛡️ Protection Against Common Attacks
- **Rate limiting** to prevent brute force attacks (5 attempts per IP per 15 minutes)
- **Input sanitization** to prevent XSS attacks
- **SQL injection prevention** (not applicable with JSON storage)
- **Session fixation protection** with secure token generation

### 🔒 Web Security Headers
- **Content Security Policy (CSP)** to prevent XSS
- **Strict Transport Security (HSTS)** to enforce HTTPS
- **X-Content-Type-Options** to prevent MIME sniffing
- **X-Frame-Options** to prevent clickjacking

### 📁 File Security
- **Atomic file operations** to prevent data corruption
- **Restricted file permissions** on data directory (700)
- **Safe JSON parsing** with error handling

## Next Steps

1. **Install dependencies** in virtual environment:
   ```powershell
   python -m venv .venv
   .venv\Scripts\activate
   pip install -r requirements.txt
   ```

2. **Update environment variables** in `.env` with secure values

3. **Start the service**:
   ```powershell
   python run.py
   ```

4. **Test the endpoints** using the provided test script (after installing requests):
   ```powershell
   pip install requests
   python test_specification.py
   ```

The service follows OWASP security guidelines and implements defense-in-depth security measures appropriate for an authorization service handling sensitive user credentials.
