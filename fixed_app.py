
from flask import Flask, render_template, request, redirect, url_for, session, flash, send_file
import sqlite3, os, csv, io
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime

BASE_DIR = os.path.dirname(__file__)
DB_PATH = os.path.join(BASE_DIR, 'expen.db')

app = Flask(__name__)
app.secret_key = os.environ.get('FLASK_SECRET', 'dev-secret-change-me')

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def get_user_by_username(username):
    cur = get_db().execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    return cur

def require_login():
    return 'user_id' in session

@app.route('/')
def index():
    if require_login():
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))

@app.route('/login', methods=['GET','POST'])
def login():
    if request.method == 'POST':
        username = request.form['username'].strip()
        password = request.form['password']
        user = get_user_by_username(username)
        if user and check_password_hash(user['password'], password):
            session['user_id'] = user['id']
            session['username'] = user['username']
            session['is_admin'] = bool(user['is_admin'])
            flash('Logged in successfully.', 'success')
            return redirect(url_for('dashboard'))
        flash('Invalid credentials', 'danger')
    return render_template('login.html')

@app.route('/logout')
def logout():
    session.clear()
    flash('Logged out', 'info')
    return redirect(url_for('login'))

@app.route('/dashboard')
def dashboard():
    if not require_login():
        return redirect(url_for('login'))
    if session.get('is_admin'):
        return redirect(url_for('admin_dashboard'))
    return redirect(url_for('user_dashboard'))

# ----- User views -----
@app.route('/user')
def user_dashboard():
    if not require_login() or session.get('is_admin'):
        return redirect(url_for('login'))
    uid = session['user_id']
    conn = get_db()
    expenses = conn.execute("SELECT id, title, amount, category, date FROM expenses WHERE user_id = ? ORDER BY date DESC", (uid,)).fetchall()
    total = sum([e['amount'] for e in expenses]) if expenses else 0
    conn.close()
    return render_template('user_dashboard.html', expenses=expenses, total=total)

@app.route('/user/add', methods=['GET','POST'])
def add_expense():
    if not require_login() or session.get('is_admin'):
        return redirect(url_for('login'))
    if request.method == 'POST':
        title = request.form['title'][:200]
        amount = float(request.form['amount'] or 0)
        category = request.form['category'][:100]
        date = request.form['date'] or datetime.utcnow().date().isoformat()
        conn = get_db()
        conn.execute("INSERT INTO expenses (user_id, title, amount, category, date) VALUES (?,?,?,?,?)",
                     (session['user_id'], title, amount, category, date))
        conn.commit(); conn.close()
        flash('Expense added', 'success')
        return redirect(url_for('user_dashboard'))
    return render_template('add_expense.html')

@app.route('/user/edit/<int:exp_id>', methods=['GET','POST'])
def edit_expense(exp_id):
    if not require_login() or session.get('is_admin'):
        return redirect(url_for('login'))
    conn = get_db()
    e = conn.execute("SELECT * FROM expenses WHERE id = ? AND user_id = ?", (exp_id, session['user_id'])).fetchone()
    if not e:
        conn.close(); flash("Expense not found", "warning"); return redirect(url_for('user_dashboard'))
    if request.method == 'POST':
        title = request.form['title'][:200]
        amount = float(request.form['amount'] or 0)
        category = request.form['category'][:100]
        date = request.form['date'] or e['date']
        conn.execute("UPDATE expenses SET title=?, amount=?, category=?, date=? WHERE id=?",
                     (title, amount, category, date, exp_id))
        conn.commit(); conn.close()
        flash('Expense updated', 'success')
        return redirect(url_for('user_dashboard'))
    conn.close()
    return render_template('edit_expense.html', e=e)

@app.route('/user/delete/<int:exp_id>', methods=['POST'])
def delete_expense(exp_id):
    if not require_login() or session.get('is_admin'):
        return redirect(url_for('login'))
    conn = get_db()
    conn.execute("DELETE FROM expenses WHERE id=? AND user_id=?", (exp_id, session['user_id']))
    conn.commit(); conn.close()
    flash('Expense removed', 'info')
    return redirect(url_for('user_dashboard'))

# CSV export for user
@app.route('/user/export')
def export_user_csv():
    if not require_login() or session.get('is_admin'): return redirect(url_for('login'))
    conn = get_db()
    rows = conn.execute("SELECT id, title, amount, category, date FROM expenses WHERE user_id = ? ORDER BY date DESC", (session['user_id'],)).fetchall()
    conn.close()
    si = io.StringIO()
    writer = csv.writer(si)
    writer.writerow(['id','title','amount','category','date'])
    for r in rows:
        writer.writerow([r['id'], r['title'], r['amount'], r['category'], r['date']])
    mem = io.BytesIO()
    mem.write(si.getvalue().encode('utf-8'))
    mem.seek(0)
    return send_file(mem, as_attachment=True, download_name='expenses.csv', mimetype='text/csv')

# ----- Admin views -----
@app.route('/admin')
def admin_dashboard():
    if not require_login() or not session.get('is_admin'):
        return redirect(url_for('login'))
    conn = get_db()
    users = conn.execute("SELECT id, username, email, is_admin, created_at FROM users ORDER BY id").fetchall()
    expenses = conn.execute("SELECT e.id, e.title, e.amount, e.category, e.date, u.username FROM expenses e LEFT JOIN users u ON u.id = e.user_id ORDER BY e.date DESC").fetchall()
    conn.close()
    return render_template('admin_dashboard.html', users=users, expenses=expenses)

@app.route('/admin/user/add', methods=['GET','POST'])
def admin_add_user():
    if not require_login() or not session.get('is_admin'): return redirect(url_for('login'))
    if request.method == 'POST':
        username = request.form['username'].strip()
        email = request.form.get('email','').strip()
        password = request.form['password'] or 'password123'
        is_admin = 1 if request.form.get('is_admin')=='on' else 0
        pwd = generate_password_hash(password)
        conn = get_db()
        try:
            conn.execute("INSERT INTO users (username, email, password, created_at, is_admin) VALUES (?,?,?,?,?)",
                         (username, email, pwd, datetime.utcnow().isoformat(), is_admin))
            conn.commit()
            flash('User created', 'success')
        except Exception as e:
            flash('Could not create user: ' + str(e), 'danger')
        conn.close()
        return redirect(url_for('admin_dashboard'))
    return render_template('admin_add_user.html')

@app.route('/admin/user/delete/<int:uid>', methods=['POST'])
def admin_delete_user(uid):
    if not require_login() or not session.get('is_admin'): return redirect(url_for('login'))
    conn = get_db()
    conn.execute("DELETE FROM users WHERE id = ?", (uid,))
    conn.execute("DELETE FROM expenses WHERE user_id = ?", (uid,))
    conn.commit(); conn.close()
    flash('User and their expenses deleted', 'info')
    return redirect(url_for('admin_dashboard'))

@app.route('/admin/expense/delete/<int:exp_id>', methods=['POST'])
def admin_delete_expense(exp_id):
    if not require_login() or not session.get('is_admin'): return redirect(url_for('login'))
    conn = get_db()
    conn.execute("DELETE FROM expenses WHERE id = ?", (exp_id,))
    conn.commit(); conn.close()
    flash('Expense deleted', 'info')
    return redirect(url_for('admin_dashboard'))

# Export all expenses csv
@app.route('/admin/export')
def admin_export():
    if not require_login() or not session.get('is_admin'): return redirect(url_for('login'))
    conn = get_db()
    rows = conn.execute("SELECT e.id, u.username, e.title, e.amount, e.category, e.date FROM expenses e LEFT JOIN users u ON u.id = e.user_id ORDER BY e.date DESC").fetchall()
    conn.close()
    si = io.StringIO(); writer = csv.writer(si)
    writer.writerow(['id','username','title','amount','category','date'])
    for r in rows:
        writer.writerow([r['id'], r['username'], r['title'], r['amount'], r['category'], r['date']])
    mem = io.BytesIO(); mem.write(si.getvalue().encode('utf-8')); mem.seek(0)
    return send_file(mem, as_attachment=True, download_name='all_expenses.csv', mimetype='text/csv')

if __name__ == '__main__':
    app.run(debug=True, port=5000)
