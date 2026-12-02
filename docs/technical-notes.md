# Authentication verification notes

## Local application flow

Flask validates registration and sign-in requests. The prototype stores users and bcrypt password hashes in the demonstration SQLite store, checks session state before showing the dashboard, and clears the session on logout. The hardening changes removed sample recovery routes and logging of submitted account data.

## Demonstration

Use a fictional account to register, sign in, view the dashboard and sign out. Execute `python -m unittest -v` from the repository root. The existing seven passing smoke tests cover the main account flows and form-token checks. The app binds to loopback, and the academic demo is not configured for multi-user production operation.
