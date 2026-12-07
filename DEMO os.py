import os
import sqlite3
import time
import secrets
from functools import wraps

from flask import (Flask, render_template_string, request, redirect,
                   url_for, session, flash, abort)
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "change-this-to-a-long-random-string")
DB = "articles.db"
ALLOWED_EXTENSIONS = {"txt", "md", "markdown"}

# ------------------------------------------------------------------ database
def get_db():
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    return con

def init_db():
    con = get_db()
    con.executescript("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        created_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS articles (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL REFERENCES users(id),
        title TEXT NOT NULL,
        content TEXT NOT NULL,
        created_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS comments (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        article_id INTEGER NOT NULL REFERENCES articles(id),
        user_id INTEGER NOT NULL REFERENCES users(id),
        content TEXT NOT NULL,
        created_at INTEGER NOT NULL
    );
    """)
    con.commit()
    con.close()

init_db()

# ------------------------------------------------------------------ security (CSRF)
@app.before_request
def csrf_protect():
    if request.method == "POST":
        token = session.get("_csrf_token")
        if not token or token != request.form.get("_csrf_token"):
            abort(400, description="CSRF token missing or invalid.")

def csrf_token():
    if "_csrf_token" not in session:
        session["_csrf_token"] = secrets.token_hex(16)
    return session["_csrf_token"]

# ------------------------------------------------------------------ helpers
@app.template_filter("ts")
def format_ts(ts):
    return time.strftime("%d %b %Y, %H:%M", time.localtime(ts))

def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in first.", "error")
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)
    return wrapped

def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS

def csrf_input():
    return f'<input type="hidden" name="_csrf_token" value="{csrf_token()}">'

def page(title, body_template, **ctx):
    ctx.setdefault("csrf_input", csrf_input())
    body = render_template_string(body_template, **ctx)
    return render_template_string(BASE, title=title, body=body)

# ------------------------------------------------------------------ layout
BASE = """<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{{ title }} · Group 1</title>
  <style>
    * { box-sizing: border-box; }
    body { font-family: system-ui, sans-serif; margin: 0; background: #f6f7f9; color: #222; }
    nav { display: flex; justify-content: space-between; align-items: center;
          background: #2d3e50; padding: 12px 24px; }
    nav a { color: #fff; text-decoration: none; margin-left: 16px; }
    nav .logo { font-weight: 700; font-size: 1.1rem; margin-left: 0; }
    main { max-width: 760px; margin: 32px auto; padding: 0 16px; }
    .card { background: #fff; border-radius: 8px; padding: 16px 20px; margin: 16px 0;
            box-shadow: 0 1px 3px rgba(0,0,0,.08); }
    .card a { text-decoration: none; color: #2d6cdf; }
    .row { display: flex; justify-content: space-between; align-items: center; gap: 12px; }
    .meta { color: #888; font-size: .85rem; }
    label { display: block; margin: 12px 0; font-weight: 600; }
    input, textarea { width: 100%; padding: 10px; margin-top: 4px;
            border: 1px solid #ccc; border-radius: 6px; font-size: 1rem; font-family: inherit; }
    button, .btn { background: #2d6cdf; color: #fff; border: 0; border-radius: 6px;
            padding: 10px 18px; cursor: pointer; font-size: 1rem; text-decoration: none;
            display: inline-block; }
    .danger { background: #d64545; color: #fff; border: 0; border-radius: 6px;
            padding: 8px 14px; cursor: pointer; }
    .flash { max-width: 760px; margin: 16px auto 0; padding: 10px 16px; border-radius: 6px; }
    .flash.success { background: #dcf5e3; color: #1d6b38; }
    .flash.error { background: #fbe0e0; color: #a02222; }
    .article-body { white-space: pre-wrap; line-height: 1.6; }
    .comment { border-top: 1px solid #eee; padding: 12px 0; }
    .search { display: flex; gap: 8px; margin: 16px 0; }
    .search input { flex: 1; margin-top: 0; }
  </style>
</head>
<body>
  <nav>
    <a class="logo" href="{{ url_for('index') }}">📄 Group 1</a>
    <div>
      {% if session.get('user_id') %}
        <a href="{{ url_for('new_article') }}">+ New article</a>
        <a href="{{ url_for('dashboard') }}">My articles</a>
        <a href="{{ url_for('logout') }}">Log out ({{ session['username'] }})</a>
      {% else %}
        <a href="{{ url_for('login') }}">Log in</a>
        <a href="{{ url_for('register') }}">Sign up</a>
      {% endif %}
    </div>
  </nav>

  {% with messages = get_flashed_messages(with_categories=true) %}
    {% for category, message in messages %}
      <div class="flash {{ category }}">{{ message }}</div>
    {% endfor %}
  {% endwith %}

  <main>{{ body|safe }}</main>
</body>
</html>"""

# ------------------------------------------------------------------ auth
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        if not username or not password:
            flash("Username and password are required.", "error")
        elif len(password) < 6:
            flash("Password must be at least 6 characters.", "error")
        else:
            try:
                con = get_db()
                con.execute("INSERT INTO users (username, password_hash, created_at) VALUES (?,?,?)",
                            (username, generate_password_hash(password), int(time.time())))
                con.commit(); con.close()
                flash("Account created! You can log in now.", "success")
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:
                flash("That username is already taken.", "error")
    return page("Sign up", """
        <h1>Create your account</h1>
        <form method="post" class="card">
          {{ csrf_input|safe }}
          <label>Username <input name="username" required></label>
          <label>Password <input type="password" name="password" required minlength="6"></label>
          <button type="submit">Sign up</button>
        </form>
        <p>Already have an account? <a href="{{ url_for('login') }}">Log in</a></p>""")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        con = get_db()
        user = con.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        con.close()
        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["_csrf_token"] = secrets.token_hex(16)
            flash(f"Welcome back, {user['username']}!", "success")
            return redirect(request.args.get("next") or url_for("dashboard"))
        flash("Invalid username or password.", "error")
    return page("Log in", """
        <h1>Log in</h1>
        <form method="post" class="card">
          {{ csrf_input|safe }}
          <label>Username <input name="username" required></label>
          <label>Password <input type="password" name="password" required></label>
          <button type="submit">Log in</button>
        </form>
        <p>No account yet? <a href="{{ url_for('register') }}">Sign up</a></p>""")

@app.route("/logout")
def logout():
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("index"))

# ------------------------------------------------------------------ articles
@app.route("/")
def index():
    q = request.args.get("q", "").strip()
    con = get_db()
    if q:
        articles = con.execute("""
            SELECT articles.id, articles.title, articles.created_at, users.username
            FROM articles JOIN users ON users.id = articles.user_id
            WHERE articles.title LIKE ? OR articles.content LIKE ?
            ORDER BY articles.created_at DESC LIMIT 100
        """, (f"%{q}%", f"%{q}%")).fetchall()
    else:
        articles = con.execute("""
            SELECT articles.id, articles.title, articles.created_at, users.username
            FROM articles JOIN users ON users.id = articles.user_id
            ORDER BY articles.created_at DESC LIMIT 100
        """).fetchall()
    con.close()
    return page("Latest articles", """
        <h1>Latest articles</h1>
        <form class="search" method="get" action="{{ url_for('index') }}">
          <input name="q" placeholder="Search articles…" value="{{ q }}">
          <button type="submit">Search</button>
        </form>
        {% if q %}<p class="meta">{{ articles|length }} result(s) for “{{ q }}”</p>{% endif %}
        {% if articles %}
          {% for a in articles %}
            <div class="card">
              <a href="{{ url_for('article', article_id=a['id']) }}"><h2>{{ a['title'] }}</h2></a>
              <p class="meta">by {{ a['username'] }} · {{ a['created_at']|ts }}</p>
            </div>
          {% endfor %}
        {% else %}
          <p>No articles found. <a href="{{ url_for('new_article') }}">Publish one!</a></p>
        {% endif %}""", articles=articles, q=q)

@app.route("/article/<int:article_id>")
def article(article_id):
    con = get_db()
    art = con.execute("""
        SELECT articles.*, users.username
        FROM articles JOIN users ON users.id = articles.user_id
        WHERE articles.id = ?
    """, (article_id,)).fetchone()
    if art is None:
        con.close()
        abort(404)
    comments = con.execute("""
        SELECT comments.*, users.username
        FROM comments JOIN users ON users.id = comments.user_id
        WHERE comments.article_id = ? ORDER BY comments.created_at ASC
    """, (article_id,)).fetchall()
    con.close()
    return page(art["title"], """
        <article class="card">
          <div class="row">
            <h1>{{ art['title'] }}</h1>
            {% if session.get('user_id') == art['user_id'] %}
              <a class="btn" href="{{ url_for('edit_article', article_id=art['id']) }}">Edit</a>
            {% endif %}
          </div>
          <p class="meta">by {{ art['username'] }} · {{ art['created_at']|ts }}</p>
          <div class="article-body">{{ art['content'] }}</div>
        </article>

        <section class="card">
          <h2>Comments ({{ comments|length }})</h2>
          {% for c in comments %}
            <div class="comment">
              <p>{{ c['content'] }}</p>
              <p class="meta">— {{ c['username'] }}, {{ c['created_at']|ts }}</p>
            </div>
          {% else %}
            <p class="meta">No comments yet.</p>
          {% endfor %}
          {% if session.get('user_id') %}
            <form method="post" action="{{ url_for('add_comment', article_id=art['id']) }}">
              {{ csrf_input|safe }}
              <label>Add a comment
                <textarea name="content" rows="3" required></textarea>
              </label>
              <button type="submit">Post comment</button>
            </form>
          {% else %}
            <p><a href="{{ url_for('login', next=request.path) }}">Log in</a> to leave a comment.</p>
          {% endif %}
        </section>
        <p><a href="{{ url_for('index') }}">← Back to all articles</a></p>""",
        art=art, comments=comments)

@app.route("/article/<int:article_id>/comment", methods=["POST"])
@login_required
def add_comment(article_id):
    content = request.form.get("content", "").strip()
    if not content:
        flash("Comment cannot be empty.", "error")
    else:
        con = get_db()
        con.execute(
            "INSERT INTO comments (article_id, user_id, content, created_at) VALUES (?,?,?,?)",
            (article_id, session["user_id"], content, int(time.time())))
        con.commit(); con.close()
        flash("Comment posted!", "success")
    return redirect(url_for("article", article_id=article_id))

@app.route("/new", methods=["GET", "POST"])
@login_required
def new_article():
    if request.method == "POST":
        title = request.form.get("title", "").strip()
        content = request.form.get("content", "")
        file = request.files.get("file")
        if file and file.filename:
            if not allowed_file(file.filename):
                flash("Only .txt, .md or .markdown files are allowed.", "error")
                return page("New article", ARTICLE_FORM, heading="Publish a new article")
            content = file.read().decode("utf-8", errors="replace")
        if not title or not content.strip():
            flash("A title and some content are required.", "error")
        else:
            con = get_db()
            cur = con.execute(
                "INSERT INTO articles (user_id, title, content, created_at) VALUES (?,?,?,?)",
                (session["user_id"], title, content, int(time.time())))
            con.commit(); con.close()
            flash("Article published!", "success")
            return redirect(url_for("article", article_id=cur.lastrowid))
    return page("New article", ARTICLE_FORM, heading="Publish a new article")

ARTICLE_FORM = """
    <h1>{{ heading }}</h1>
    <form method="post" enctype="multipart/form-data" class="card">
      {{ csrf_input|safe }}
      <label>Title <input name="title" value="{{ art['title'] if art else '' }}" required></label>
      <label>Content <textarea name="content" rows="12">{{ art['content'] if art else '' }}</textarea></label>
      <p class="meta">…or upload a file (.txt / .md) instead:</p>
      <input type="file" name="file" accept=".txt,.md,.markdown">
      <p><button type="submit">{{ 'Save changes' if art else 'Publish' }}</button></p>
    </form>"""

@app.route("/edit/<int:article_id>", methods=["GET", "POST"])
@login_required
def edit_article(article_id):
    con = get_db()
    art = con.execute("SELECT * FROM articles WHERE id = ? AND user_id = ?",
                      (article_id, session["user_id"])).fetchone()
    if art is None:
        con.close()
        abort(404)
    if request.method == "POST":
        title = request.form.get("title", "").strip()
        content = request.form.get("content", "")
        if not title or not content.strip():
            flash("A title and some content are required.", "error")
        else:
            con.execute("UPDATE articles SET title = ?, content = ? WHERE id = ?",
                        (title, content, article_id))
            con.commit(); con.close()
            flash("Article updated!", "success")
            return redirect(url_for("article", article_id=article_id))
        con.close()
    return page("Edit article", ARTICLE_FORM, heading="Edit article", art=art)

@app.route("/dashboard")
@login_required
def dashboard():
    con = get_db()
    articles = con.execute(
        "SELECT id, title, created_at FROM articles WHERE user_id = ? ORDER BY created_at DESC",
        (session["user_id"],)).fetchall()
    con.close()
    return page("My articles", """
        <h1>My articles</h1>
        <p><a class="btn" href="{{ url_for('new_article') }}">+ New article</a></p>
        {% if articles %}
          {% for a in articles %}
            <div class="card row">
              <div>
                <a href="{{ url_for('article', article_id=a['id']) }}"><h2>{{ a['title'] }}</h2></a>
                <p class="meta">{{ a['created_at']|ts }}</p>
              </div>
              <div>
                <a class="btn" href="{{ url_for('edit_article', article_id=a['id']) }}">Edit</a>
                <form method="post" action="{{ url_for('delete_article', article_id=a['id']) }}"
                      style="display:inline" onsubmit="return confirm('Delete this article?');">
                  {{ csrf_input|safe }}
                  <button class="danger" type="submit">Delete</button>
                </form>
              </div>
            </div>
          {% endfor %}
        {% else %}
          <p>You haven't published anything yet.</p>
        {% endif %}""", articles=articles)

@app.route("/delete/<int:article_id>", methods=["POST"])
@login_required
def delete_article(article_id):
    con = get_db()
    con.execute("DELETE FROM comments WHERE article_id = ?", (article_id,))
    con.execute("DELETE FROM articles WHERE id = ? AND user_id = ?",
                (article_id, session["user_id"]))
    con.commit(); con.close()
    flash("Article deleted.", "success")
    return redirect(url_for("dashboard"))

if __name__ == "__main__":
    app.run(debug=True)   # set debug=False in production