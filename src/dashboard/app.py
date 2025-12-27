from flask import Flask, render_template, redirect, url_for, request
from src.storage.db import init_db, insert_event, recent_events, stats, clear_events
from src.dashboard.runners import run_offline_scan, run_live_sniff

app = Flask(__name__)

init_db()

TEAM = {
    "project": "Intelligent Intrusion Detection System (IDS)",
    "subtitle": "AbuseIPDB + Local Threat Intelligence",
    "members": [
        {"name": "Mohamed Yacoub (Leader)", "id": "2220834"},
        {"name": "Rami Ahmad Khatatbeh", "id": "0218647"},
        {"name": "Mahmoud Khaled Atiya", "id": "0225845"},
        {"name": "Yahya Amjad Hussein", "id": "2220349"},
        {"name": "Omar Berawi", "id": "2212295"},
    ]
}

@app.get("/")
def home():
    return render_template("home.html", team=TEAM)

@app.get("/dashboard")
def dashboard():
    flt = request.args.get("filter", "ALL")
    s = stats()
    events = recent_events(limit=200, alert_filter=flt)
    return render_template("dashboard.html", team=TEAM, stats=s, events=events, flt=flt)

@app.post("/run/offline")
def run_offline():
    events = run_offline_scan()
    for e in events:
        insert_event(e)
    return redirect(url_for("dashboard"))


@app.post("/run/live")
def run_live():
    events = run_live_sniff(interface="enp0s3", duration_sec=30)
    for e in events:
        insert_event(e)
    return redirect(url_for("dashboard"))

@app.post("/clear")
def clear_db():
    clear_events()
    return redirect(url_for("dashboard"))

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
