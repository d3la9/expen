from flask import Flask, render_template, request, redirect, url_for, session, flash, jsonify, Response
import sqlite3
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime
import os
import re
import csv
from io import StringIO
from collections import defaultdict

APP_DB = "expen.db"

app = Flask(__name__)
app.secret_key = "replace_with_a_secure_random_key"  # change this in production

# ------------------ DB helpers ------------------
def get_db_connection():
    conn = sqlite3.connect(APP_DB)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db_connection()
    # create tables if they don't exist
    conn.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE,
            password TEXT NOT NULL,
            is_admin INTEGER DEFAULT 0,
            created_at TEXT
        );
    ''')
    conn.execute('''
        CREATE TABLE IF NOT EXISTS expenses (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            amount REAL,
            category TEXT,
            note TEXT,
            created_at TEXT
        );
    ''')
    conn.commit()
    # Ensure is_admin column exists (for older DBs)
    try:
        cols = [c[1] for c in conn.execute("PRAGMA table_info(users)").fetchall()]
        if 'is_admin' not in cols:
            conn.execute("ALTER TABLE users ADD COLUMN is_admin INTEGER DEFAULT 0")
            conn.commit()
    except Exception as e:
        pass

    # create default admin if not exists
    admin_email = "admin@gmail.com"
    cur = conn.execute("SELECT * FROM users WHERE email = ?", (admin_email,)).fetchone()
    if not cur:
        from werkzeug.security import generate_password_hash
        pw = generate_password_hash("admin123")
        conn.execute("INSERT INTO users (username, email, password, is_admin, created_at) VALUES (?,?,?,?,?)",
                     ("admin", admin_email, pw, 1, datetime.utcnow().isoformat()))
        conn.commit()
    conn.close()


init_db()

# ------------------ Auth helpers ------------------
def get_user_by_username(username):
    conn = get_db_connection()
    row = conn.execute('SELECT * FROM users WHERE username = ?', (username,)).fetchone()
    conn.close()
    return row

def require_login():
    return 'user_id' in session

# ------------------ Auth routes ------------------
@app.route('/signup', methods=['GET', 'POST'])
def signup():
    if request.method == 'POST':
        username = request.form['username'].strip()
        password = request.form['password']
        email = request.form.get('email', None)

        if not username or not password:
            flash("Username and password required.", "warning")
            return redirect(url_for('signup'))

        if get_user_by_username(username):
            flash("Username already exists.", "danger")
            return redirect(url_for('signup'))

        hashed = generate_password_hash(password)
        now = datetime.utcnow().isoformat()

        conn = get_db_connection()
        try:
            conn.execute('INSERT INTO users (username, email, password, created_at) VALUES (?, ?, ?, ?)',
                         (username, email, hashed, now))
            conn.commit()
        except sqlite3.IntegrityError:
            flash("Email already in use.", "danger")
            conn.close()
            return redirect(url_for('signup'))
        conn.close()
        flash("Account created successfully! Please log in.", "success")
        return redirect(url_for('login'))

    return render_template('signup.html')


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username'].strip()
        password = request.form['password']
        user = get_user_by_username(username)
        if user and check_password_hash(user['password'], password):
            session['user_id'] = user['id']
            session['username'] = user['username']
            session['is_admin'] = bool(user.get('is_admin', 0))
            flash(f"Welcome back, {user['username']}!", "success")
            if session.get('is_admin'):
                return redirect(url_for('admin_dashboard'))
            return redirect(url_for('dashboard'))
        flash("Invalid credentials.", "danger")
    return render_template('login.html')


@app.route('/logout')
def logout():
    session.clear()
    flash("Logged out successfully.", "info")
    return redirect(url_for('login'))

# ------------------ Expense routes ------------------
@app.route('/')
def root():
    if not require_login():
        return redirect(url_for('login'))
    return redirect(url_for('dashboard'))


@app.route('/dashboard')
def dashboard():
    if not require_login():
        return redirect(url_for('login'))

    uid = session['user_id']
    conn = get_db_connection()
    expenses = conn.execute('SELECT * FROM expenses WHERE user_id = ? ORDER BY date DESC', (uid,)).fetchall()
    total = sum(e['amount'] for e in expenses)

    # ⚠️ Spending Alert
    THRESHOLD = 30000
    if total > THRESHOLD:
        flash(f"⚠️ Alert: You’ve spent {total:.2f} KES — exceeding your limit of {THRESHOLD} KES!", "warning")

    categories = defaultdict(float)
    for e in expenses:
        categories[e['category']] += e['amount']

    # last 6 months trend
    month_totals = defaultdict(float)
    for e in expenses:
        dt = datetime.fromisoformat(e['date'])
        key = dt.strftime("%Y-%m")
        month_totals[key] += e['amount']
    months_sorted = sorted(month_totals.items())[-6:]
    month_labels = [m for m, _ in months_sorted]
    month_values = [v for _, v in months_sorted]
    conn.close()

    return render_template('dashboard.html',
                           username=session.get('username'),
                           expenses=expenses,
                           total=total,
                           categories=categories,
                           month_labels=month_labels,
                           month_values=month_values)


@app.route('/add', methods=['POST'])
def add_expense():
    if not require_login():
        return redirect(url_for('login'))

    title = request.form.get('title', 'Untitled').strip()
    amount = float(request.form.get('amount', 0) or 0)
    category = request.form.get('category', 'Other').strip()
    date_str = request.form.get('date') or datetime.utcnow().isoformat()

    conn = get_db_connection()
    conn.execute('INSERT INTO expenses (user_id, title, amount, category, date) VALUES (?, ?, ?, ?, ?)',
                 (session['user_id'], title, amount, category, date_str))
    conn.commit()
    conn.close()
    flash("Expense added successfully!", "success")
    return redirect(url_for('dashboard'))


@app.route('/edit/<int:eid>', methods=['GET', 'POST'])
def edit(eid):
    if not require_login():
        return redirect(url_for('login'))

    conn = get_db_connection()
    expense = conn.execute('SELECT * FROM expenses WHERE id = ? AND user_id = ?', (eid, session['user_id'])).fetchone()

    if not expense:
        conn.close()
        flash("Expense not found.", "warning")
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        title = request.form.get('title', expense['title']).strip()
        amount = float(request.form.get('amount', expense['amount']))
        category = request.form.get('category', expense['category']).strip()
        date_str = request.form.get('date', expense['date'])
        conn.execute('UPDATE expenses SET title=?, amount=?, category=?, date=? WHERE id=?',
                     (title, amount, category, date_str, eid))
        conn.commit()
        conn.close()
        flash("Expense updated successfully!", "info")
        return redirect(url_for('dashboard'))

    conn.close()
    return render_template('edit.html', expense=expense)


@app.route('/delete/<int:eid>', methods=['POST'])
def delete(eid):
    if not require_login():
        return redirect(url_for('login'))
    conn = get_db_connection()
    conn.execute('DELETE FROM expenses WHERE id = ? AND user_id = ?', (eid, session['user_id']))
    conn.commit()
    conn.close()
    flash("Expense deleted.", "danger")
    return redirect(url_for('dashboard'))


@app.route('/summary')
def summary():
    if not require_login():
        return redirect(url_for('login'))

    conn = get_db_connection()
    rows = conn.execute('SELECT category, SUM(amount) as total FROM expenses WHERE user_id = ? GROUP BY category',
                        (session['user_id'],)).fetchall()
    conn.close()
    summary_data = [{'category': r['category'], 'total': r['total']} for r in rows]
    return render_template('summary.html', summary_data=summary_data)

# ------------------ Chart Data ------------------
@app.route('/chart-data')
def chart_data():
    if not require_login():
        return jsonify({}), 401

    conn = get_db_connection()
    rows = conn.execute('SELECT category, SUM(amount) as total FROM expenses WHERE user_id = ? GROUP BY category',
                        (session['user_id'],)).fetchall()
    categories = [r['category'] for r in rows]
    cat_values = [r['total'] for r in rows]

    rows2 = conn.execute('SELECT date, amount FROM expenses WHERE user_id = ?', (session['user_id'],)).fetchall()
    month_counter = defaultdict(float)
    for r in rows2:
        dt = datetime.fromisoformat(r['date'])
        key = dt.strftime("%Y-%m")
        month_counter[key] += r['amount']
    months_sorted = sorted(month_counter.items())[-6:]
    month_labels = [m for m, _ in months_sorted]
    month_values = [v for _, v in months_sorted]
    conn.close()

    return jsonify({
        'categories': categories,
        'cat_values': cat_values,
        'month_labels': month_labels,
        'month_values': month_values
    })

# ------------------ CSV Download ------------------
@app.route('/download-csv')
def download_csv():
    if not require_login():
        return redirect(url_for('login'))

    conn = get_db_connection()
    rows = conn.execute(
        'SELECT title, amount, category, date FROM expenses WHERE user_id = ? ORDER BY date DESC',
        (session['user_id'],)
    ).fetchall()
    conn.close()

    output = StringIO()
    writer = csv.writer(output)
    writer.writerow(['Title', 'Amount (KES)', 'Category', 'Date'])
    for r in rows:
        writer.writerow([r['title'], f"{r['amount']:.2f}", r['category'], r['date']])
    output.seek(0)

    return Response(
        output,
        mimetype='text/csv',
        headers={'Content-Disposition': 'attachment; filename=expenses.csv'}
    )


# ------------------ Admin routes ------------------
def require_admin():
    return session.get('is_admin')

@app.route('/admin')
def admin_dashboard():
    if not require_login() or not require_admin():
        flash("Admin access required.", "danger")
        return redirect(url_for('login'))
    # simple stats
    conn = get_db_connection()
    user_count = conn.execute("SELECT COUNT(*) as cnt FROM users").fetchone()['cnt']
    exp_count = conn.execute("SELECT COUNT(*) as cnt FROM expenses").fetchone()['cnt']
    total = conn.execute("SELECT SUM(amount) as tot FROM expenses").fetchone()['tot'] or 0
    conn.close()
    return render_template('admin_dashboard.html', user_count=user_count, exp_count=exp_count, total=total)

# manage users
@app.route('/admin/users')
def admin_users():
    if not require_login() or not require_admin():
        flash("Admin access required.", "danger")
        return redirect(url_for('login'))
    conn = get_db_connection()
    users = conn.execute("SELECT id, username, email, is_admin, created_at FROM users").fetchall()
    conn.close()
    return render_template('admin_users.html', users=users)

@app.route('/admin/user/add', methods=['GET','POST'])
def admin_add_user():
    if not require_login() or not require_admin():
        flash("Admin access required.", "danger")
        return redirect(url_for('login'))
    if request.method=='POST':
        username = request.form['username'].strip()
        email = request.form.get('email','').strip()
        pwd = request.form['password']
        is_admin = 1 if request.form.get('is_admin')=='on' else 0
        conn = get_db_connection()
        try:
            conn.execute("INSERT INTO users (username,email,password,is_admin,created_at) VALUES (?,?,?,?,?)",
                         (username,email,generate_password_hash(pwd),is_admin,datetime.utcnow().isoformat()))
            conn.commit()
            flash("User added.", "success")
        except Exception as e:
            flash("Error adding user: "+str(e), "danger")
        conn.close()
        return redirect(url_for('admin_users'))
    return render_template('admin_add_user.html')

@app.route('/admin/user/edit/<int:user_id>', methods=['GET','POST'])
def admin_edit_user(user_id):
    if not require_login() or not require_admin():
        flash("Admin access required.", "danger")
        return redirect(url_for('login'))
    conn = get_db_connection()
    if request.method=='POST':
        username = request.form['username'].strip()
        email = request.form.get('email','').strip()
        is_admin = 1 if request.form.get('is_admin')=='on' else 0
        conn.execute("UPDATE users SET username=?, email=?, is_admin=? WHERE id=?", (username,email,is_admin,user_id))
        conn.commit()
        flash("User updated.", "success")
        conn.close()
        return redirect(url_for('admin_users'))
    user = conn.execute("SELECT id, username, email, is_admin FROM users WHERE id=?", (user_id,)).fetchone()
    conn.close()
    return render_template('admin_edit_user.html', user=user)

@app.route('/admin/user/delete/<int:user_id>', methods=['POST'])
def admin_delete_user(user_id):
    if not require_login() or not require_admin():
        flash("Admin access required.", "danger")
        return redirect(url_for('login'))
    conn = get_db_connection()
    conn.execute("DELETE FROM users WHERE id=?", (user_id,))
    conn.commit()
    conn.close()
    flash("User deleted.", "info")
    return redirect(url_for('admin_users'))

# manage expenses
@app.route('/admin/expenses')
def admin_expenses():
    if not require_login() or not require_admin():
        flash("Admin access required.", "danger")
        return redirect(url_for('login'))
    conn = get_db_connection()
    rows = conn.execute("SELECT e.id, e.amount, e.category, e.note, e.created_at, u.username FROM expenses e LEFT JOIN users u ON e.user_id=u.id ORDER BY e.created_at DESC").fetchall()
    conn.close()
    return render_template('admin_expenses.html', expenses=rows)

@app.route('/admin/expense/delete/<int:exp_id>', methods=['POST'])
def admin_delete_expense(exp_id):
    if not require_login() or not require_admin():
        flash("Admin access required.", "danger")
        return redirect(url_for('login'))
    conn = get_db_connection()
    conn.execute("DELETE FROM expenses WHERE id=?", (exp_id,))
    conn.commit()
    conn.close()
    flash("Expense deleted.", "info")
    return redirect(url_for('admin_expenses'))

@app.route('/admin/report')
def admin_report():
    if not require_login() or not require_admin():
        flash("Admin access required.", "danger")
        return redirect(url_for('login'))
    conn = get_db_connection()
    by_user = conn.execute("SELECT u.username, SUM(e.amount) as total FROM expenses e LEFT JOIN users u ON e.user_id=u.id GROUP BY e.user_id").fetchall()
    by_month = conn.execute("SELECT strftime('%Y-%m', created_at) as month, SUM(amount) as total FROM expenses GROUP BY month ORDER BY month DESC").fetchall()
    conn.close()
    return render_template('admin_report.html', by_user=by_user, by_month=by_month)
# ------------------ Chatbot ------------------
@app.route('/chatbot')
def chatbot():
    if not require_login():
        return redirect(url_for('login'))
    return render_template('chatbot.html')

def parse_amount(text):
    m = re.search(r'(?P<amt>\d+(\.\d{1,2})?)', text)
    return float(m.group('amt')) if m else None

def parse_category(text, categories_hint=None):
    common = ['food', 'transport', 'groceries', 'shopping', 'bills', 'rent', 'entertainment', 'other']
    for word in common + (categories_hint or []):
        if re.search(r'\b' + re.escape(word) + r'\b', text, re.I):
            return word.capitalize()
    return None

@app.route('/chatbot-api', methods=['POST'])
def chatbot_api():
    if not require_login():
        return jsonify({'reply': 'Please login first.'}), 401

    data = request.json or {}
    text = (data.get('message') or "").strip()
    if not text:
        return jsonify({'reply': "Say something — try 'help' to see what I can do."})

    text_l = text.lower()
    conn = get_db_connection()

    if 'help' in text_l:
        msg = ("I can help you view totals, spending by category/month, or add new expenses like "
               "'Add 250 for food titled lunch'.")
        return jsonify({'reply': msg})

    if any(word in text_l for word in ['add', 'spent', 'pay', 'record']):
        amt = parse_amount(text_l)
        cat = parse_category(text_l)
        title_match = re.search(r'titled\s+([a-zA-Z0-9\s]+)', text, re.I)
        title = title_match.group(1).strip() if title_match else 'Chat Expense'
        if amt is None:
            return jsonify({'reply': "I couldn’t find an amount. Try 'Add 250 for food'."})
        if cat is None:
            cat = 'Other'
        conn.execute('INSERT INTO expenses (user_id, title, amount, category, date) VALUES (?, ?, ?, ?, ?)',
                     (session['user_id'], title, amt, cat, datetime.utcnow().isoformat()))
        conn.commit()
        conn.close()
        return jsonify({'reply': f"Added {amt:.2f} KES for {cat} as '{title}'."})

    if 'total' in text_l or 'how much' in text_l:
        total = conn.execute('SELECT SUM(amount) AS total FROM expenses WHERE user_id = ?', (session['user_id'],)).fetchone()['total'] or 0
        conn.close()
        return jsonify({'reply': f"Your total spending is {total:.2f} KES."})

    if 'category' in text_l:
        rows = conn.execute('SELECT category, SUM(amount) as total FROM expenses WHERE user_id = ? GROUP BY category',
                            (session['user_id'],)).fetchall()
        conn.close()
        if not rows:
            return jsonify({'reply': "No expenses yet."})
        msg = "Category totals: " + "; ".join([f"{r['category']}: {r['total']:.2f}" for r in rows])
        return jsonify({'reply': msg})

    conn.close()
    return jsonify({'reply': "Sorry, I didn’t understand that. Try: 'add 250 for food', 'total', 'top category', or 'help'."})


if __name__ == "__main__":
    app.run(debug=True)
