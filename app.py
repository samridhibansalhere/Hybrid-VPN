from flask import Flask, request, jsonify, send_file, Response
import psycopg2
import os
import pandas as pd
import joblib
from feature_extractor import extract_features
from scapy.all import PcapReader, IP
from io import StringIO
import csv
from agent import run_agent
app = Flask(__name__)
os.makedirs("uploads", exist_ok=True)

# DB
conn = psycopg2.connect(
    dbname="ip_intelligence",
    user="postgres",
    password="Technical@259",
    host="localhost",
    port="5432"
)
cursor = conn.cursor()

# MODEL
model = joblib.load("model.pkl")

@app.route("/")
def home():
    return send_file("index.html")

# -------------------------
# IP LOOKUP
# -------------------------
@app.route("/ip_lookup/<ip>")
def ip_lookup(ip):
    cursor.execute("SELECT * FROM ip_data WHERE ipaddr=%s LIMIT 1;", (ip,))
    row = cursor.fetchone()

    if not row:
        return jsonify({"status": "not_found"})

    columns = [desc[0] for desc in cursor.description]
    data = dict(zip(columns, row))
    data["status"] = "found"
    return jsonify(data)

# -------------------------
# EXTRACT IPS
# -------------------------
def extract_ips(pcap):
    ips = set()
    with PcapReader(pcap) as packets:
        for pkt in packets:
            if IP in pkt:
                ips.add(pkt[IP].src)
                ips.add(pkt[IP].dst)
    return list(ips)

# -------------------------
# PCAP ANALYSIS
# -------------------------

@app.route("/analyze_pcap", methods=["POST"])
def analyze_pcap():
    try:
        file = request.files["file"]

        if not file:
            return jsonify({"error": "No file uploaded"}), 400

        path = f"uploads/{file.filename}"
        file.save(path)

        result = run_agent(path)

        return jsonify(result)

    except Exception as e:
        print("❌ ERROR:", str(e))
        return jsonify({"error": str(e)}), 500
# -------------------------
# FILTER IPS
# -------------------------
@app.route("/filter_ips", methods=["GET"])
def filter_ips():

    country = request.args.get("country")
    city = request.args.get("city")

    vpn = request.args.get("vpn")
    tor = request.args.get("tor")
    proxy = request.args.get("proxy")
    relay = request.args.get("relay")
    missing = request.args.get("missing")

    base_query = "FROM ip_data WHERE 1=1"
    params = []

    if country:
        base_query += " AND country = %s"
        params.append(country)

    if city:
        base_query += " AND city = %s"
        params.append(city)

    if vpn == "true":
        base_query += " AND vpn = true"

    if tor == "true":
        base_query += " AND tor = true"

    if proxy == "true":
        base_query += " AND proxy = true"

    if relay == "true":
        base_query += " AND relay = true"

    if missing == "true":
        base_query += """
        AND (
            city IS NULL OR country IS NULL OR
            latitude IS NULL OR longitude IS NULL OR timezone IS NULL OR
            asn IS NULL OR asorg IS NULL OR networkblock IS NULL
        )
        """

    cursor.execute("SELECT COUNT(*) " + base_query, tuple(params))
    total_count = cursor.fetchone()[0]

    cursor.execute("SELECT * " + base_query + " LIMIT 10", tuple(params))
    rows = cursor.fetchall()

    columns = [desc[0] for desc in cursor.description]

    return jsonify({
        "count": total_count,
        "data": [dict(zip(columns, row)) for row in rows]
    })


# -------------------------
# CITIES (UPDATED)
# -------------------------
@app.route("/countries")
def get_countries():
    cursor.execute("""
        SELECT DISTINCT country
        FROM ip_data
        WHERE country IS NOT NULL
        ORDER BY country
    """)
    return jsonify([r[0] for r in cursor.fetchall()])
@app.route("/cities")
def get_cities():
    country = request.args.get("country")

    if country:
        cursor.execute("""
            SELECT DISTINCT city 
            FROM ip_data
            WHERE country=%s AND city IS NOT NULL
            ORDER BY city
        """, (country,))
    else:
        cursor.execute("""
            SELECT DISTINCT city 
            FROM ip_data
            WHERE city IS NOT NULL
            ORDER BY city
        """)

    return jsonify([r[0] for r in cursor.fetchall()])


# -------------------------
# EXPORT CSV
# -------------------------
@app.route("/export_csv", methods=["GET"])
def export_csv():

    country = request.args.get("country")
    city = request.args.get("city")

    vpn = request.args.get("vpn")
    tor = request.args.get("tor")
    proxy = request.args.get("proxy")
    relay = request.args.get("relay")
    missing = request.args.get("missing")

    query = "SELECT * FROM ip_data WHERE 1=1"
    params = []

    if country:
        query += " AND country = %s"
        params.append(country)

    if city:
        query += " AND city = %s"
        params.append(city)

    if vpn == "true":
        query += " AND vpn = true"

    if tor == "true":
        query += " AND tor = true"

    if proxy == "true":
        query += " AND proxy = true"

    if relay == "true":
        query += " AND relay = true"

    if missing == "true":
        query += """
        AND (
            city IS NULL OR country IS NULL OR
            latitude IS NULL OR longitude IS NULL OR timezone IS NULL OR
            asn IS NULL OR asorg IS NULL OR networkblock IS NULL
        )
        """

    cursor.execute(query, tuple(params))
    rows = cursor.fetchall()
    columns = [desc[0] for desc in cursor.description]

    si = StringIO()
    writer = csv.writer(si)

    writer.writerow(columns)
    writer.writerows(rows)

    return Response(
        si.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=filtered_ips.csv"}
    )

# -------------------------
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
