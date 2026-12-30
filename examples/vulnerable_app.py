"""Deliberately vulnerable code for trying out the scanner. Never deploy it."""
import hashlib
import pickle
import sqlite3
from os import system as run_command
from pathlib import Path

import requests
import yaml
from flask import Flask, abort, request

app = Flask(__name__)
DB_PASSWORD = "hunter2-demo"


@app.route("/ping")
def ping():
    run_command("ping -c 1 " + request.args["host"])
    return "ok"


@app.route("/user")
def user():
    query = f"SELECT * FROM users WHERE name = '{request.args['name']}'"
    return str(sqlite3.connect("app.db").execute(query).fetchall())


@app.route("/restore", methods=["POST"])
def restore():
    return str(pickle.loads(request.data))


@app.route("/download")
def download():
    with open("files/" + request.args["name"], "rb") as f:
        return f.read()


@app.route("/safe-download")
def safe_download():
    """Not reported: the final path is checked before use."""
    folder = Path("files").resolve()
    path = (folder / request.args["name"]).resolve()
    if not path.is_relative_to(folder):
        abort(404)
    return path.read_bytes()


def safe_examples(config, user_id, db):
    """None of these should be reported."""
    yaml.load(config, Loader=yaml.SafeLoader)
    db.execute("SELECT * FROM users WHERE id = ?", (user_id,))
    hashlib.md5(config, usedforsecurity=False)


requests.get("https://internal.example", verify=False)

if __name__ == "__main__":
    app.run(debug=True)
