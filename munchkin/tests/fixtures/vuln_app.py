import os, pickle, sqlite3, subprocess, yaml, requests
from flask import Flask, request
app = Flask(__name__)

@app.route("/user")
def user():
    uid = request.args["id"]
    db = sqlite3.connect("app.db")
    return str(db.execute(f"SELECT * FROM users WHERE id = {uid}").fetchall())

@app.route("/ping")
def ping():
    host = request.args.get("host")
    return subprocess.check_output("ping -c1 " + host, shell=True)

@app.route("/load", methods=["POST"])
def load():
    return str(pickle.loads(request.data))

def fetch(url):
    return requests.get(url, verify=False).text

cfg = yaml.load(open("cfg.yml"))
AWS_KEY = "AKIAQ3J7ZNWB4K2PLX9R"
api_password = "S3cr3t-Pr0d-9f8a7Zq1"

if __name__ == "__main__":
    app.run(debug=True)
