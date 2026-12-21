import ipaddress
import os
import socket

import phonenumbers
from phonenumbers import carrier, geocoder
from flask import Flask, jsonify, render_template, request
from werkzeug.middleware.proxy_fix import ProxyFix

from antivirus_engine import scan_payload
from firewall import init_firewall
from games import games_bp

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 64 * 1024
# Dietro un proxy (Render, Heroku...) impostare TRUST_PROXY=1
if os.environ.get("TRUST_PROXY") == "1":
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)
init_firewall(app)
app.register_blueprint(games_bp)


def page(tab, **ctx):
    return render_template("index.html", active_tab=tab, client_ip=request.remote_addr, **ctx)


@app.route("/")
def index():
    return page(request.args.get("tab", "phone"))


@app.route("/phone", methods=["GET", "POST"])
def analyze_phone():
    raw = request.form.get("phone", "").strip()[:30]
    if not raw:
        return page("phone")
    try:
        num = phonenumbers.parse(raw, None)
    except phonenumbers.NumberParseException:
        return page("phone", result="Formato non valido. Usa il prefisso internazionale, es. +39...")
    if not phonenumbers.is_valid_number(num):
        return page("phone", result="Il numero non risulta valido.")
    kinds = {0: "Fisso", 1: "Mobile", 2: "Fisso o mobile", 3: "Numero verde", 4: "A pagamento", 6: "VoIP"}
    result = "\n".join([
        f"Formato: {phonenumbers.format_number(num, phonenumbers.PhoneNumberFormat.INTERNATIONAL)}",
        f"Area: {geocoder.description_for_number(num, 'it') or 'non disponibile'}",
        f"Tipo: {kinds.get(phonenumbers.number_type(num), 'Altro')}",
        f"Operatore di assegnazione: {carrier.name_for_number(num, 'it') or 'non disponibile'}",
    ])
    return page("phone", result=result)


@app.route("/ip", methods=["GET", "POST"])
def scan_ip():
    raw = request.form.get("ip", "").strip()[:45]
    if not raw:
        return page("ip")
    try:
        ip = ipaddress.ip_address(raw)
    except ValueError:
        return page("ip", result="Indirizzo IP non valido.")
    host = "non disponibile"
    if ip.is_global:
        try:
            host = socket.gethostbyaddr(str(ip))[0]
        except OSError:
            pass
    return page("ip", result=f"Indirizzo: {ip}\nVersione: IPv{ip.version}\n"
                             f"Ambito: {'pubblico' if ip.is_global else 'privato o riservato'}\n"
                             f"Nome host: {host}")


@app.route("/ping")
def ping():
    return jsonify(status="ok")


@app.route("/antivirus_scan", methods=["GET", "POST"])
def antivirus_scan():
    target = request.form.get("target", "").strip()[:5000]
    if not target:
        return page("antivirus")
    r = scan_payload(target)
    return page("antivirus", result=f"Esito: {r['status']}\nPunteggio: {r['risk_score']}/100\n"
                                    f"SHA-256 del testo: {r['sha256']}\n{r['details']}")


@app.route("/termini")
def terms():
    return render_template("legal.html", doc="termini")


@app.route("/privacy")
def privacy():
    return render_template("legal.html", doc="privacy")


@app.route("/cookie")
def cookie():
    return render_template("legal.html", doc="cookie")


@app.route("/copyright")
def copyright_page():
    return render_template("legal.html", doc="copyright")


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=os.environ.get("FLASK_DEBUG") == "1")
