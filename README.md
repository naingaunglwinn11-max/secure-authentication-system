# Flask Authentication Prototype

A University of Sunderland cybersecurity coursework project demonstrating account registration and authentication with Flask, SQLite and bcrypt. The application runs locally and stores synthetic demonstration users in memory for the lifetime of one process.

## Run locally

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python app.py
```

Open `http://127.0.0.1:5000`. Register a synthetic account and complete the arithmetic prompt, then sign in. A randomly generated session key is used by default. An optional `FLASK_SECRET_KEY` can be exported before running.

## Portfolio review

This copy removes the embedded session key, sensitive console output and simulated recovery flow. It adds POST form protection, a real logout action, validated password changes with current-password confirmation, and password policy enforcement. SQLite queries continue to use bound parameters. The demo rejects immediate password reuse and retains its single-process lockout mechanism.

Run `python -m unittest -v` to execute the added Flask test-client checks. The local session, simplified validation, arithmetic prompt and in-memory lockout are coursework design constraints. Treat the project as a local teaching prototype and use synthetic accounts.

## Technical walkthrough

![Architecture and verification diagram](docs/architecture.png)

[Read the implementation and verification notes](docs/technical-notes.md).

### Local sign-in screen

![Secure Authentication sign-in form with empty fields](docs/screenshots/sign-in.png)

## Coursework and portfolio edition

My coursework implementation covers registration, sign-in and password changes with Flask and SQLite. The published [test suite](test_app.py) passed seven smoke tests for the sanitized edition. Historical account screenshots and configuration evidence from the full assessment report remain private.

The [selected original report pages](docs/academic-report-excerpts.pdf) preserve the design introduction and academic conclusion. The historical coursework discusses simplified recovery and second-factor simulations. The sanitized public source omits those simulations.
