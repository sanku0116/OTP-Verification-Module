# SMS OTP Verification Web Application

A Python Flask web application demonstrating phone-number verification using SMS one-time passwords (OTP), SQLite, and Twilio.

## Features

- User registration with an international-format phone number (`+919876543210`)
- Password-based login followed by SMS OTP verification
- Six-digit cryptographically generated OTP
- Five-minute OTP expiry (configurable)
- One-time OTP consumption
- OTP attempt limit and resend cooldown
- Per-phone hourly OTP sending limit
- Password hashing with Werkzeug
- OTP HMAC digest storage (plaintext OTP is not stored)
- CSRF protection with Flask-WTF
- SQLite database initialized automatically
- Responsive HTML/CSS interface

## Technology stack

| Layer | Technology |
|---|---|
| Backend | Python, Flask |
| Database | SQLite |
| SMS gateway | Twilio Programmable Messaging |
| Security | `secrets`, HMAC-SHA256, Werkzeug password hashing, Flask-WTF CSRF |
| Frontend | HTML, CSS |

## Repository layout

```text
otp-verification-module/
├── app.py
├── requirements.txt
├── .env.example
├── .gitignore
├── README.md
├── LICENSE
├── templates/
│   ├── base.html
│   ├── register.html
│   ├── login.html
│   ├── verify.html
│   └── dashboard.html
└── static/
    └── style.css
```

The SQLite database file is created on first run and is intentionally excluded from Git.

## Requirements

- Windows 10/11, macOS, or Linux
- Python 3.11 or 3.12 recommended
- Twilio account and SMS-capable sender
- Internet access for sending SMS

## Setup: Windows PowerShell

1. Download or clone this repository.
2. Open PowerShell in the project folder.
3. Create a virtual environment:

   ```powershell
   py -3.12 -m venv .venv
   ```

4. Activate it:

   ```powershell
   .\.venv\Scripts\Activate.ps1
   ```

   If script execution is restricted, use Command Prompt:

   ```cmd
   .venv\Scripts\activate.bat
   ```

5. Install dependencies:

   ```powershell
   python -m pip install --upgrade pip
   pip install -r requirements.txt
   ```

6. Create the local environment file:

   ```powershell
   Copy-Item .env.example .env
   ```

7. Generate two independent secrets. Run this command twice and use different outputs:

   ```powershell
   python -c "import secrets; print(secrets.token_urlsafe(48))"
   ```

8. Edit `.env` and configure:
   - `FLASK_SECRET_KEY`
   - `OTP_PEPPER`
   - `TWILIO_ACCOUNT_SID`
   - `TWILIO_AUTH_TOKEN`
   - `TWILIO_PHONE_NUMBER`

9. Start the application:

   ```powershell
   python app.py
   ```

10. Open <http://127.0.0.1:5000> in your browser.

## Twilio configuration

1. Create/sign in to a Twilio account.
2. Obtain the Account SID and Auth Token from the Twilio Console.
3. Configure an SMS-enabled Twilio sender number.
4. Add the values to `.env`.
5. Use phone numbers in E.164 format, such as `+919876543210`.

Twilio trial accounts may restrict delivery to verified recipient numbers and may include trial-message limitations. Check the current Twilio account and destination-country requirements before testing.

## Environment variables

| Variable | Default | Description |
|---|---:|---|
| `FLASK_SECRET_KEY` | Required | Flask session signing secret |
| `OTP_PEPPER` | Required | Secret key used for OTP HMAC digests |
| `DATABASE_PATH` | `otp_app.db` | SQLite database path |
| `OTP_TTL_SECONDS` | `300` | OTP validity in seconds |
| `OTP_RESEND_SECONDS` | `60` | Minimum wait between OTP sends |
| `OTP_MAX_ATTEMPTS` | `5` | Maximum incorrect verification attempts |
| `OTP_MAX_SENDS_PER_HOUR` | `5` | Per-phone OTP send limit per hour |
| `FLASK_DEBUG` | `false` | Enables Flask debug mode only for local development |
| `TWILIO_ACCOUNT_SID` | Required | Twilio account identifier |
| `TWILIO_AUTH_TOKEN` | Required | Twilio API credential |
| `TWILIO_PHONE_NUMBER` | Required | Configured Twilio sender number |

## Functional flow

### Registration
1. User submits phone number and password.
2. Server validates the phone number and password length.
3. Password is hashed before it is stored in SQLite.
4. A registration OTP challenge is created and sent by SMS.
5. User submits the OTP.
6. On successful verification, the user session is authenticated.

### Login
1. User submits phone number and password.
2. Server checks the stored password hash.
3. A login OTP challenge is created and sent.
4. User submits the OTP.
5. On successful verification, the authenticated session is created.

### OTP verification
- OTP is six digits and generated using Python's cryptographically secure `secrets` module.
- The database stores an HMAC-SHA256 digest, not the plaintext OTP.
- The challenge expires after the configured time.
- Incorrect attempts are counted.
- A successful OTP is marked as consumed and cannot be reused.
- Sending is throttled by phone number.

## Test plan

| ID | Test | Expected result |
|---|---|---|
| TC-01 | Register with valid phone and password | Registration challenge created and SMS sent |
| TC-02 | Enter correct registration OTP | Phone verified; dashboard opens |
| TC-03 | Enter incorrect OTP | Verification rejected; attempt count increases |
| TC-04 | Enter OTP after expiry | Verification rejected |
| TC-05 | Submit incorrect OTP five times | Challenge stops accepting attempts |
| TC-06 | Request resend before cooldown | Request rejected with wait message |
| TC-07 | Exceed hourly send limit | Further sends rejected |
| TC-08 | Reuse a consumed OTP | Verification rejected |
| TC-09 | Login with incorrect password | Login rejected |
| TC-10 | Login with correct password and OTP | Dashboard opens |
| TC-11 | Open dashboard without login | Redirected to login |
| TC-12 | Submit form without valid CSRF token | Request rejected |

## Security considerations and known limitations

This repository is an educational starter project. It is not certified for banking, regulated payments, or production-grade authentication.

Before production use:
- Serve the application only over HTTPS.
- Use a production WSGI server; do not expose Flask's development server.
- Set secure, HTTP-only, SameSite session-cookie settings.
- Add IP/device-level rate limiting and abuse monitoring.
- Use atomic database transactions for OTP verification and consumption.
- Consider Twilio Verify or another managed verification provider.
- Avoid revealing whether an account/phone number exists in public-facing responses.
- Add phone-number verification ownership/consent, retention policies, audit logs, backups, and monitoring.
- Use a transaction-specific confirmation flow for payments, clearly binding the authorization to amount and beneficiary.
- Never log OTPs, credentials, or secrets.
- Review applicable telecom, privacy, and payment regulations for the deployment country.

The starter implementation uses SQLite and a simple per-phone send limit. It is suitable for local learning and controlled demos, not high-volume multi-instance deployment.

## GitHub publishing checklist

- [ ] Review all source files.
- [ ] Confirm `.env` is not included.
- [ ] Confirm the SQLite database is not included.
- [ ] Replace placeholder values in `.env.example` only with placeholders, never real secrets.
- [ ] Add your project description and screenshots if desired.
- [ ] Choose a license appropriate for your use.
- [ ] Push the repository to GitHub.

## License

See [LICENSE](LICENSE).
