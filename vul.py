from flask import Flask, request, session, redirect, url_for, make_response
import sqlite3
import os

app = Flask(__name__)
app.secret_key = "super_secret_cyber_key" # Required for sessions

# -----------------------------
# Initialize Database
# -----------------------------
def init_db():
    conn = sqlite3.connect("test.db")
    cursor = conn.cursor()
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY,
        username TEXT,
        password TEXT
    )
    """)
    cursor.execute("INSERT OR IGNORE INTO users VALUES (1,'admin','admin123')")
    cursor.execute("INSERT OR IGNORE INTO users VALUES (2,'guest','guest123')")
    conn.commit()
    conn.close()

init_db()

# -----------------------------
# UI Helpers
# -----------------------------
def get_layout(content):
    return f"""
    <html>
    <head>
        <title>VulnApp | Auth Testbed</title>
        <style>
            body {{ font-family: 'Segoe UI', sans-serif; background: #0a0e14; color: #f1f5f9; padding: 40px; }}
            .card {{ background: #1e293b; padding: 30px; border-radius: 12px; border: 1px solid #334155; box-shadow: 0 4px 20px rgba(0,0,0,0.5); max-width: 600px; margin: auto; }}
            input {{ background: #0f172a; border: 1px solid #334155; color: white; padding: 10px; margin: 10px 0; border-radius: 4px; width: 100%; box-sizing: border-box; }}
            button {{ background: #00ff7f; color: black; font-weight: bold; border: none; padding: 12px 20px; border-radius: 4px; cursor: pointer; width: 100%; margin-top: 10px; }}
            a {{ color: #00ff7f; text-decoration: none; }}
            pre {{ background: #0f172a; padding: 15px; border-radius: 8px; border: 1px solid #334155; color: #00ff7f; overflow-x: auto; }}
        </style>
    </head>
    <body>
        <div class="card">
            {content}
        </div>
    </body>
    </html>
    """

# -----------------------------
# Routes
# -----------------------------
@app.route("/")
def home():
    if "user" in session:
        return get_layout(f"<h2>Welcome, {session['user']}!</h2><p>You are now logged in. Your session is active.</p><p>Go to <a href='/secure-data?id=1'>Vulnerable Protected Endpoint</a></p><br><a href='/logout' style='color:#ff4757'>Logout</a>")
    return get_layout("<h2>VulnApp: Restricted Area</h2><p>This page requires authentication to access sensitive data endpoints.</p><br><a href='/login-page'>Go to Login Page</a>")

@app.route("/login-page")
def login_page():
    # CSRF Simulator: Hidden field to test automated extraction
    csrf_sim = "cyber_token_998877"
    return get_layout(f"""
        <h2>System Authentication</h2>
        <p class='small'>Authentication required for session assignment.</p>
        <form action="/login" method="POST">
            <input type="hidden" name="csrf_token" value="{csrf_sim}">
            <label>Username</label>
            <input name="username" placeholder="e.g. admin">
            <label>Password</label>
            <input name="password" type="password" placeholder="e.g. admin123">
            <button type="submit">LOGIN</button>
        </form>
    """)

@app.route("/login", methods=["GET", "POST"])
def login():
    # Supports both GET/POST to test configuration flexibility
    username = request.form.get("username") or request.args.get("username")
    password = request.form.get("password") or request.args.get("password")

    if not username or not password:
        return "Missing credentials", 400

    conn = sqlite3.connect("test.db")
    cursor = conn.cursor()
    # 🔴 SQL Injection vulnerability on login
    # You can bypass this with ' OR '1'='1
    query = f"SELECT username FROM users WHERE username='{username}' AND password='{password}'"
    result = cursor.execute(query).fetchone()
    conn.close()

    if result:
        session["user"] = result[0]
        return redirect(url_for("home"))
    return "Login Failed. <a href='/login-page'>Try again</a> <br><br> (Hint: use admin / admin123)"

@app.route("/logout")
def logout():
    session.pop("user", None)
    return redirect(url_for("home"))

@app.route("/secure-data")
def secure_data():
    # 🛡️ PROTECTED ROUTE
    if "user" not in session:
        return get_layout("<h2>Access Denied!</h2><p style='color:#ff4757'>403 Forbidden: No active session found. SQLMap must be authenticated to see this data.</p><br><a href='/login-page'>Login here</a>"), 403

    # 🔴 VULNERABLE DATA EXTRACTION POINT (Requires Session)
    id_param = request.args.get("id")
    if not id_param:
        return redirect(url_for("secure_data", id=1))

    conn = sqlite3.connect("test.db")
    cursor = conn.cursor()
    # 🔴 Union-based/Error-based SQL Injection point
    query = f"SELECT * FROM users WHERE id = {id_param}"
    
    try:
        result = cursor.execute(query).fetchall()
        conn.close()
        return get_layout(f"""
            <h3>Authenticated Data Access</h3>
            <p>Active User: <b>{session['user']}</b></p>
            <pre>{str(result)}</pre>
            <p class='small' style='color:grey'>Note: This endpoint is protected by a session cookie but remains vulnerable to SQLi on the 'id' parameter.</p>
            <br><a href='/'>Back to Home</a>
        """)
    except Exception as e:
        return get_layout(f"<h3>Database Error</h3><pre>{str(e)}</pre>")

if __name__ == "__main__":
    app.run(port=5001, debug=True)