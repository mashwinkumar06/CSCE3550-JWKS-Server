
# CSCE 3550 - Project 3: Bulking Up Our JWKS Server

## Student Information

- Name: Ashwin Kumar Mandaloju
- EUID: am3712
- Course: CSCE 3550 - Cybersecurity
- Semester: Fall 2026

## Project Overview

This project extends the previous JWKS server by adding
private key encryption, user registration, authentication
logging, and rate limiting.

The server is implemented using Python, Flask, and SQLite.

## Features

- RSA-signed JWT generation using RS256.
- JWKS endpoint for public key retrieval.
- AES-256-GCM encryption of private keys.
- Encryption key loaded from the NOT_MY_KEY environment variable.
- Secure UUIDv4 password generation.
- Argon2id password hashing.
- User registration and duplicate user handling.
- Authentication request logging with IP address,
  timestamp, and user ID.
- Rate limiting of 10 requests per second.
- HTTP 429 response when the rate limit is exceeded.
- SQLite database connection management.

## Technologies Used

- Python
- Flask
- SQLite
- PyJWT
- Cryptography
- Argon2
- Pytest
- Pytest-cov

## Installation

Clone the repository:

```bash
git clone https://github.com/mashwinkumar06/CSCE3550-JWKS-Server.git
cd CSCE3550-JWKS-Server
```

Install dependencies:

```bash
python -m pip install -r requirements.txt
```

## Configure Encryption Key

In Windows PowerShell:

```powershell
$env:NOT_MY_KEY = (python -c "import secrets; print(secrets.token_hex(32))")
```

Use the same encryption key when reopening an existing
encrypted database.

The encryption key is never hardcoded or committed to GitHub.

## Running the Server

```bash
python app.py
```

Default server address:

http://127.0.0.1:8080

## API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | /.well-known/jwks.json | Retrieve valid public keys |
| POST | /auth | Generate a signed JWT |
| POST | /auth?expired=true | Generate an expired JWT |
| POST | /register | Register a new user |

## Database Tables

- keys: Stores encrypted RSA private keys and expiration times.
- users: Stores user information and Argon2 password hashes.
- auth_logs: Stores successful authentication request details.

## Security Implementation

Private keys are encrypted using AES-256-GCM with random
nonces. User passwords are generated using UUIDv4 and
hashed using Argon2id.

The server uses parameterized SQL queries and properly
closes database connections.

Requests exceeding the rate limit receive HTTP 429 and
are not recorded as successful authentication requests.

This server follows the course's JWT issuance requirements
and is not intended for production authentication.

## Automated Testing

Run the test suite:

```bash
python -m pytest test_app.py --cov=app --cov-report=term-missing -v
```

Results:

- Total tests: 17
- Passed: 17
- Failed: 0
- Code coverage: 95%
- Warnings: 0

## Gradebot Results

| Requirement | Points Earned |
|-------------|---------------|
| Create users table | 5/5 |
| Registration endpoint | 20/20 |
| Private key encryption | 25/25 |
| Create auth_logs table | 5/5 |
| Authentication logging | 10/10 |
| Rate limiter | 25/25 |
| Code quality | 4.25/5 |
| Total | 94.25/95 |

Gradebot score: 99.21%

## Screenshots

### Gradebot Results

![Gradebot Results](screenshots/project3_gradebot.png)

### Test Coverage

![Test Coverage](screenshots/project3_test_coverage.png)

## Conclusion

Project 3 successfully enhances the JWKS server with
AES encryption, secure password hashing, user registration,
authentication logging, and rate limiting.

All 17 automated tests passed with 95% code coverage,
and Gradebot awarded a score of 99.21%.
