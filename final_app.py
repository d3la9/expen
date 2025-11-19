# final_app.py
"""
Combined Login + Signup with role-based redirection.
Run: python final_app.py
"""

import os
import sqlite3
from flask import Flask, g, render_template, request, redirect, url_for, flash, session
from werkzeug.security import generate_password_hash, check_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "expen.db")

# You can change this master admin password if you want.
# If someone enters this exact password at login for any user,
# they'll be redirected to the admin dashboard.
MASTER_ADMIN_PASSWORD = os.environ.get("MASTER_ADMIN_PASSWORD", "adminmaster123")

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET", "dev-secret-key")


def get_db():
    db = getattr(g, "_database", None)
    if db is None:
        db = sqlite3.connect(DB_PATH)
        db.row_factory = sqlite3.Row
        g._database = db
    return db


def close_db(e=None):
    db = getattr(g, "_database", None)
    if db is not None:
        db.close()


app.teardown_appcontext(close_db)


def init_db():
    """
    Create users and expenses tables if they don't exist.
    Also ensure 'role' column exists in users table.
    """
    conn = get_db()
    cur = conn.cursor()

    # Create users table if missing
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT,
            email TEXT UNIQUE,
            password TEXT,
            role TEXT DEFAULT 'user'
        )
        """
    )

    # Create expenses table if missing (basic)
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS expenses (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            amount REAL,
            category TEXT,
            note TEXT,
            date TEXT,
            FOREIGN KEY(user_id) REFERENCES users(id)
        )
        """
    )

    # Check if role column exists (defensive - usually created above)
    # This is a noop if column exists; otherwise add it preserving data.
    try:
        cur.execute("SELECT role FROM users LIMIT 1")
    except sqlite3.OperationalError:
        # add the column
        cur.execute("ALTER TABLE users ADD COLUMN role TEXT DEFAULT 'user'")

    conn.commit()


@app.before_request
def before_request():
    # ensure db exists and schema updated
    init_db()


@app.route("/", methods=["GET", "POST"])
def index():
    """
    Combined page: login tab + signup tab.
    POST from the 'login' form or the 'signup' form is distinguished with a hidden 'action' field.
    """
    if request.method == "POST":
        action = request.form.get("action")
        if action == "signup":
            # Process signup
            name = request.form.get("name", "").strip()
            email = request.form.get("email", "").lower().strip()
            password = request.form.get("password", "")
            if not name or not email or not password:
                flash("Please fill all signup fields.", "danger")
                return redirect(url_for("index"))

            hashed = generate_password_hash(password)
            conn = get_db()
            try:
                conn.execute(
                    "INSERT INTO users (name, email, password, role) VALUES (?, ?, ?, ?)",
                    (name, email, hashed, "user"),
                )
                conn.commit()
                flash("Registration successful. Please log in.", "success")
            except sqlite3.IntegrityError:
                flash("A user with that email already exists.", "warning")
            return redirect(url_for("index"))

        elif action == "login":
            # Process login
            email = request.form.get("email", "").lower().strip()
            password = request.form.get("password", "")
            if not email or not password:
                flash("Please provide both email and password.", "danger")
                return redirect(url_for("index"))

            conn = get_db()
            row = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
            if row:
                stored_hash = row["password"]
                user_role = row["role"] or "user"
                # If password matches stored hash -> normal
                if check_password_hash(stored_hash, password):
                    session["user_id"] = row["id"]
                    session["user_email"] = row["email"]
                    session["user_name"] = row["name"]
                    session["role"] = user_role
                    flash(f"Welcome back, {row['name']}!", "success")
                    if user_role == "admin":
                        return redirect(url_for("admin_dashboard"))
                    else:
                        return redirect(url_for("user_dashboard"))
                # If the entered password equals the MASTER_ADMIN_PASSWORD -> grant admin temporarily
                elif password == MASTER_ADMIN_PASSWORD:
                    session["user_id"] = row["id"]
                    session["user_email"] = row["email"]
                    session["user_name"] = row["name"]
                    session["role"] = "admin"
                    flash("Master admin password used. Redirecting as admin.", "info")
                    return redirect(url_for("admin_dashboard"))
                else:
                    flash("Incorrect credentials.", "danger")
                    return redirect(url_for("index"))
            else:
                flash("No account found with that email.", "warning")
                return redirect(url_for("index"))

    # GET => show combined template
    return render_template("login.html")


@app.route("/dashboard")
def user_dashboard():
    if "user_id" not in session:
        flash("Please login first.", "warning")
        return redirect(url_for("index"))

    # Basic example: total expenses and list recent
    uid = session["user_id"]
    conn = get_db()
    rows = conn.execute(
        "SELECT id, amount, category, note, date FROM expenses WHERE user_id = ? ORDER BY date DESC LIMIT 20",
        (uid,),
    ).fetchall()
    total_row = conn.execute(
        "SELECT SUM(amount) as total FROM expenses WHERE user_id = ?", (uid,)
    ).fetchone()
    total = total_row["total"] or 0
    return render_template("dashboard.html", expenses=rows, total=total, is_admin=False)


@app.route("/admin")
def admin_dashboard():
    if "user_id" not in session:
        flash("Please login first.", "warning")
        return redirect(url_for("index"))

    # Only allow admin users (role check)
    if session.get("role") != "admin":
        flash("Admin access required.", "danger")
        return redirect(url_for("user_dashboard"))

    conn = get_db()
    # Simple admin stats: number of users and total expenses
    users_count = conn.execute("SELECT COUNT(*) as c FROM users").fetchone()["c"]
    total_sum = conn.execute("SELECT SUM(amount) as total FROM expenses").fetchone()["total"] or 0
    users = conn.execute("SELECT id, name, email, role FROM users ORDER BY id DESC LIMIT 100").fetchall()
    return render_template("admin.html", users=users, users_count=users_count, total_sum=total_sum)


@app.route("/logout")
def logout():
    session.clear()
    flash("Logged out.", "info")
    return redirect(url_for("index"))


@app.route("/admin/reset_password", methods=["POST"])
def admin_reset_password():
    """
    Admin endpoint to reset a user's password to a temporary random password.
    This endpoint expects admin privileges.
    """
    if "user_id" not in session or session.get("role") != "admin":
        return {"status": "error", "message": "Admin required"}, 403

    uid = request.form.get("user_id")
    if not uid:
        return {"status": "error", "message": "Missing user_id"}, 400

    import secrets

    temp_pass = secrets.token_urlsafe(8)
    hashed = generate_password_hash(temp_pass)
    conn = get_db()
    conn.execute("UPDATE users SET password = ? WHERE id = ?", (hashed, uid))
    conn.commit()
    # Return the temporary password to the admin so they can share it securely
    return {"status": "ok", "temp_password": temp_pass}


if __name__ == "__main__":
    # Helpful message
    print("Starting final_app.py -- combined login/signup with role-based redirect")
    print(f"Database: {DB_PATH}")
    print("If you want to change the master admin password, set env var MASTER_ADMIN_PASSWORD")
    app.run(host="0.0.0.0", debug=True)
