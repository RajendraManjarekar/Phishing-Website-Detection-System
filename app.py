import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from flask import Flask, flash, redirect, render_template, request, url_for

from detector import analyze_url

BASE_DIR = Path(__file__).resolve().parent
DATABASE = BASE_DIR / "scans.db"

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "change-this-development-key")


def get_db():
    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row
    return connection


def initialize_database():
    with get_db() as connection:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL,
                verdict TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                scanned_at TEXT NOT NULL
            )
            """
        )


@app.route("/", methods=["GET", "POST"])
def index():
    result = None

    if request.method == "POST":
        submitted_url = request.form.get("url", "").strip()

        if not submitted_url:
            flash("Please enter a website URL.", "error")
            return redirect(url_for("index"))

        result = analyze_url(submitted_url)

        # Store only validly parsed URLs. The analyzer returns an error otherwise.
        if not result["error"]:
            with get_db() as connection:
                connection.execute(
                    """
                    INSERT INTO scans (url, verdict, risk_score, scanned_at)
                    VALUES (?, ?, ?, ?)
                    """,
                    (
                        result["url"],
                        result["verdict"],
                        result["risk_score"],
                        datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
                    ),
                )

    return render_template("index.html", result=result)


@app.route("/history")
def history():
    with get_db() as connection:
        scans = connection.execute(
            "SELECT * FROM scans ORDER BY id DESC LIMIT 50"
        ).fetchall()
    return render_template("history.html", scans=scans)


@app.route("/history/clear", methods=["POST"])
def clear_history():
    with get_db() as connection:
        connection.execute("DELETE FROM scans")
    flash("Scan history cleared.", "success")
    return redirect(url_for("history"))


@app.route("/about")
def about():
    return render_template("about.html")


initialize_database()

if __name__ == "__main__":
    app.run(debug=True)
