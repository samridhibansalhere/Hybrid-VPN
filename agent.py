import pandas as pd
import joblib
import psycopg2
from feature_extractor import extract_features
from scapy.all import PcapReader, IP

# -------------------------
# LOAD MODEL + DB
# -------------------------
model = joblib.load("model.pkl")

conn = psycopg2.connect(
    dbname="ip_intelligence",
    user="postgres",
    password="Technical@259",
    host="localhost",
    port="5432"
)
cursor = conn.cursor()

# -------------------------
# TOOL 1: Extract IPs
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
# TOOL 2: DB Lookup
# -------------------------
def db_lookup(ip):
    cursor.execute("SELECT * FROM ip_data WHERE ipaddr=%s LIMIT 1;", (ip,))
    row = cursor.fetchone()

    if not row:
        return None

    columns = [desc[0] for desc in cursor.description]
    data = dict(zip(columns, row))

    if data.get("tor"):
        return "TOR"
    elif data.get("vpn"):
        return "VPN"
    return "NORMAL"

# -------------------------
# TOOL 3: ML
# -------------------------
def ml_predict(path, ip):

    features = extract_features(path, ip)
    if features is None:
        return None

    feature_names = [
        "packet_count","byte_count","avg","std","min","max",
        "duration","pps",
        "fwd","bwd","fwd_bytes","bwd_bytes","ratio"
    ]

    df = pd.DataFrame([features], columns=feature_names)

    pred = model.predict(df)[0]

    return "TOR" if pred == 2 else ("VPN" if pred == 1 else "NORMAL")

# -------------------------
# AGENT (Decision Logic)
# -------------------------
def run_agent(pcap_path):

    ips = extract_ips(pcap_path)
    results = []

    for ip in ips:

        # Step 1: Try DB
        db_result = db_lookup(ip)

        if db_result:
            results.append({
                "ip": ip,
                "method": "DATABASE",
                "label": db_result
            })
            continue

        # Step 2: Use ML
        ml_result = ml_predict(pcap_path, ip)

        if ml_result:
            results.append({
                "ip": ip,
                "method": "ML",
                "label": ml_result
            })

    return results