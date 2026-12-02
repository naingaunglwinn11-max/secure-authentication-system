from flask import Flask, abort, render_template, request, redirect, url_for, session
import bcrypt
import os
import secrets
import random
import time
import sqlite3

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(32)
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

failed_attempts = {}
locked_accounts = {}

# in-memory SQLite (demo)
memory_conn = sqlite3.connect(":memory:", check_same_thread=False)
memory_conn.row_factory = sqlite3.Row

with memory_conn:
    memory_conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE,
            email TEXT UNIQUE,
            phone TEXT,
            password TEXT
        )
    """)

def get_db():
    return memory_conn

def check_password_strength(password):
    if len(password) < 8:
        return "Weak"
    elif any(char.isdigit() for char in password) and any(char.isalpha() for char in password):
        return "Strong"
    else:
        return "Medium"

def check_lockout(email_or_username):
    if email_or_username in locked_accounts:
        lock_time = locked_accounts[email_or_username]
        if time.time() - lock_time < 900:
            return True
        else:
            del locked_accounts[email_or_username]
    return False

def generate_captcha():
    num1 = random.randint(1, 10)
    num2 = random.randint(1, 10)
    captcha_answer = num1 + num2
    return f"What is {num1} + {num2}?", captcha_answer

@app.context_processor
def form_security():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    return {"csrf_token": session["csrf_token"]}


@app.before_request
def protect_forms():
    if request.method == "POST":
        token = session.get("csrf_token")
        submitted = request.form.get("csrf_token", "")
        if not token or not secrets.compare_digest(token.encode(), submitted.encode()):
            abort(400)


@app.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))


@app.route('/', methods=['POST', 'GET'])
def index():
    if request.method == 'POST':
        email_or_username = request.form['email_or_username']
        password = request.form['password']

        if check_lockout(email_or_username):
            return render_template('index.html', message="Your account has been temporarily locked. Try again later.")

        with get_db() as conn:
            cur = conn.execute(
                "SELECT * FROM users WHERE username = ? OR email = ?",
                (email_or_username, email_or_username)
            )
            row = cur.fetchone()

        if row:
            if len(password.encode('utf-8')) <= 72 and bcrypt.checkpw(password.encode('utf-8'), row['password'].encode('utf-8')):
                session.clear()
                session['email_or_username'] = row['email']
                failed_attempts[email_or_username] = 0
                return redirect(url_for('dashboard'))
            else:
                failed_attempts[email_or_username] = failed_attempts.get(email_or_username, 0) + 1
                remaining = 5 - failed_attempts[email_or_username]
                if remaining <= 0:
                    locked_accounts[email_or_username] = time.time()
                    return render_template('index.html', message="Account temporarily locked due to multiple failed attempts.")
                return render_template('index.html', message=f"Invalid credentials, {remaining} attempts left.")
        else:
            return render_template('index.html', message="No account found with that email or username.")

    return render_template('index.html')

@app.route('/dashboard')
def dashboard():
    if 'email_or_username' not in session:
        return redirect(url_for('index'))

    user_identifier = session['email_or_username']
    with get_db() as conn:
        cur = conn.execute(
            "SELECT username, email, phone FROM users WHERE email = ?",
            (user_identifier,)
        )
        row = cur.fetchone()

    if row:
        user = {'username': row['username'], 'email': row['email'], 'phone_number': row['phone']}
        return render_template('dashboard.html', email=user['email'], username=user['username'])
    return redirect(url_for('index'))

def registration_error(message):
    question, answer = generate_captcha()
    session["captcha_answer"] = str(answer)
    return render_template("register.html", message=message, captcha_question=question)


@app.route('/register', methods=['POST', 'GET'])
def register():
    if request.method == 'GET':
        q, a = generate_captcha()
        session['captcha_question'] = q
        session['captcha_answer'] = str(a)
        return render_template('register.html', captcha_question=q, message=None)

    username = request.form['username']
    email = request.form['email']
    phone_number = request.form['phone_number']
    password = request.form['password']
    confirm_password = request.form['confirm_password']
    captcha_input = request.form.get('captcha', '').strip()

    expected = session.pop('captcha_answer', None)
    if expected is None or captcha_input != expected:
        q, a = generate_captcha()
        session['captcha_question'] = q
        session['captcha_answer'] = str(a)
        return render_template('register.html', message="Incorrect CAPTCHA.", captcha_question=q)

    if password != confirm_password:
        q, a = generate_captcha()
        session['captcha_question'] = q
        session['captcha_answer'] = str(a)
        return render_template('register.html', message="Passwords do not match.", captcha_question=q)

    if not username.strip() or "@" not in email:
        return registration_error("Enter a username and email.")
    if check_password_strength(password) != "Strong" or len(password.encode("utf-8")) > 72:
        return registration_error("Use at least eight characters with letters and numbers, up to 72 bytes.")
    hashed_password = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')

    try:
        with get_db() as conn:
            conn.execute(
                "INSERT INTO users (username, email, phone, password) VALUES (?, ?, ?, ?)",
                (username, email, phone_number, hashed_password)
            )
    except sqlite3.IntegrityError:
        q, a = generate_captcha()
        session['captcha_question'] = q
        session['captcha_answer'] = str(a)
        return render_template("register.html", message="Username or Email already exists", captcha_question=q)

    return redirect(url_for('index'))

@app.route('/change_password', methods=['GET', 'POST'])
def change_password():
    email_or_username = session.get('email_or_username')
    if not email_or_username:
        return redirect(url_for('index'))

    if request.method == 'POST':
        new_password = request.form['new_password']
        confirm_password = request.form['confirm_password']

        with get_db() as conn:
            cur = conn.execute("SELECT * FROM users WHERE username = ? OR email = ?", (email_or_username, email_or_username))
            row = cur.fetchone()
            if not row:
                return render_template('change_password.html', message="User not found.")

        if check_password_strength(new_password) != "Strong" or len(new_password.encode("utf-8")) > 72:
            return render_template("change_password.html", message="Choose a stronger password, up to 72 bytes.")

        old_hashed = row["password"]
        current_password = request.form.get("current_password", "").encode("utf-8")
        if len(current_password) > 72 or not bcrypt.checkpw(current_password, old_hashed.encode("utf-8")):
            return render_template("change_password.html", message="Current password is incorrect.")

        if new_password != confirm_password:
            return render_template('change_password.html', message="Passwords do not match.")

        if bcrypt.checkpw(new_password.encode('utf-8'), old_hashed.encode('utf-8')):
            return render_template('change_password.html', message="You cannot reuse your old password.")

        hashed_password = bcrypt.hashpw(new_password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')

        with get_db() as conn:
            conn.execute("UPDATE users SET password = ? WHERE username = ? OR email = ?", (hashed_password, email_or_username, email_or_username))

        failed_attempts[email_or_username] = 0
        return redirect(url_for('index'))

    return render_template('change_password.html')

if __name__ == '__main__':
    app.run(host="127.0.0.1")
