import os
import re
import sys
import time
import requests
from requests.exceptions import RequestException, Timeout
import psycopg2

# ==============================
# DATABASE CONNECTION
# ==============================

conn = psycopg2.connect(
    dbname="ip_intelligence",
    user="postgres",
    password="root",
    host="localhost",
    port="5432"
)

conn.autocommit = False
cursor = conn.cursor()

# ==============================
# CONFIGURATION
# ==============================

API_KEYS = [
    "23e2b667d7bc4d30ad92a93978466491",
    "99df9822d770452aa28239ec3ecb0f7e",
    "e266d3a2b1d2412286eb329ab805b18c",
    "ddc83cbcfdd3401d8dfb6e9fdab6938f",
    "dcd01226cb6e4c8888c6deebead8fcfe",
    "5179c6a7a67a4228ad1086a3915ecefd",
    "00a3e12f2a0741e688e65a24fc5926c3",
    "105c9ec741bb474b921e18712910fcbd",
    "509f023bcba6418fa41923899c186f90",
    "d024e2482b0a4d73989f04943182ea8b",
    "533c884bb01f4522ad41adc2ada4ace6",
    "667bd91acb6e4f8f9508e94076e3993a",
    "7b1b282bdd714eca92c838ef3e1490d9",
    "076ece28d6024ad4a7335396438ca09c",
    "df655bccaa734c4b9a92defb44332f7b",
    "907a01454f1d44e69ae20532c38d323b",
    "c0c1f9e4055a47709fd63bac7eacb776",
    "9afd4d3bbb24405892bc3631e76a1bc0",
    "344889f9cbe943428467b2ec123540e0",
    "eb595bcec41742c09b789148f8881818",
    "c855020e1c6f487794c7e67da034be16",
    "92b81b600e0d4a6ca529d8bf28fa5d57",
    "811c667029e449fba72962b9d4b12784",
    "7c43f45a9cf54312b3d8eaabe1977dd8",
    "178f7ffd228e4f358ada34187ca201dc",
    "050a1bd9ea06425ab495552653e55d8c",
    "a91f00a9d5cd4f02b41b91a8ed593b73",
    "e01afc0330e84f7aadf323d5165110c1",
    "128361c967794b84a7c88673a81631c7",
    "cf8ad6b077ab41449de254123d7ea6dd",
    "82f278e72160445a82040708bdf3bcdf",
    "17e268461e104af298e1c482f21f3d49",
    "bd39440c0bc1450884b158b9bb46b904",
    "6613d1c967ae4982a5308406e975da82",
    "ea61b98ff33d40b0b68734a3e8e39bef",
    "2d7364d8fbae43c0b9cffda601ee9fab",
    "1fcf6b5d62e642c085a320e1437ca9ae",
    "eb637b5c23f8486d9b98da612d7fd632",
    "f00f3d70e944455caac6ebd5c3c0b97a",
    "7c8263abdd264957888c8d29539da001",
    "3e86850f739c4c28bbaf2a2b1218e1c9",
    "38c43b306d5a4254917ac441fb47d461",
    "f7b07f8e11a14fbb8b764fca68439b39",
    "5179c6a7a67a4228ad1086a3915ecefd",
    "5179c6a7a67a4228ad1086a3915ecefd",
    "5179c6a7a67a4228ad1086a3915ecefd",
    "5179c6a7a67a4228ad1086a3915ecefd",
    "5179c6a7a67a4228ad1086a3915ecefd",
    "cd7624cb20e346d9adab5383e4040cba",
    "50c6220901094d9dba9b8cc4cf3635b6",
    "9d9eef24bbdf43f7945caa2b037e9556",
    "907c50dba4d649dd9626acb1b6ca0f76",
    "a34f3e95e9824accb729dae151292927",
    "01d3900c165543babc272a12e0aaac17",###
    "9d6db27a30844b6ab89ba5d426430e90",
    "87b21df8e8274afeae8e03002f306c55",
    "d61ae82cf8614625ab5de8a9b0d9e8a9",
    "1b151940d1394f198084471844d19982",
    "b8a184a89c4449ddb42ed77637850e01",
    "f5732f9248834ed98c53d770431e8457",
    "6f5f34361d76447e829976719414bcab",
    "3127429927394dae9483e56d958f1d8b",
    "5a1dda1bc264452c97273d4fa9f15169",
    "ff4d03e5ae204c68a5b44f823c91e8c4",
    "6d5a3b2a9d7446cfb59f9fd92d03e67a",
]

INPUT_DIR = r"E:\IP_DATASET\blocklist-ipsets-master"

MAX_REQUESTS_PER_KEY = 1000
REQUEST_DELAY = 1.0
MAX_RETRIES = 3

# ==============================
# DB CHECK (NO API WASTE)
# ==============================

def ip_exists(ip):
    cursor.execute("SELECT 1 FROM ip_data WHERE ipaddr = %s LIMIT 1;", (ip,))
    return cursor.fetchone() is not None

# ==============================
# INSERT INTO DB
# ==============================

def insert_into_db(ip, filename, data):
    try:
        cursor.execute("""
            INSERT INTO ip_data (
                ipaddr, filename, vpn, proxy, tor, relay,
                city, region, country, continent,
                countrycode, regioncode, continentcode,
                latitude, longitude, timezone,
                asn, asorg, networkblock,
                collected_at
            )
            VALUES (%s, %s, %s, %s, %s, %s,
                    %s, %s, %s, %s,
                    %s, %s, %s,
                    %s, %s, %s,
                    %s, %s, %s,
                    NOW())
            ON CONFLICT (ipaddr) DO NOTHING;
        """, (
            ip,
            filename,
            data["VPN"] == "TRUE",
            data["Proxy"] == "TRUE",
            data["Tor"] == "TRUE",
            data["Relay"] == "TRUE",
            data["City"],
            data["Region"],
            data["Country"],
            data["Continent"],
            data["CountryCode"],
            data["RegionCode"],
            data["ContinentCode"],
            float(data["Latitude"]) if data["Latitude"] else None,
            float(data["Longitude"]) if data["Longitude"] else None,
            data["TimeZone"],
            data["ASN"],
            data["ASOrg"],
            data["NetworkBlock"]
        ))

        conn.commit()  # ✅ commit after every insert

    except Exception as e:
        conn.rollback()
        print(f"❌ DB Error for {ip}: {e}")

# ==============================
# KEY ROTATION
# ==============================

current_key_index = 0
requests_used_with_current_key = 0

def get_current_key():
    global current_key_index, requests_used_with_current_key

    if requests_used_with_current_key >= MAX_REQUESTS_PER_KEY:
        current_key_index += 1
        requests_used_with_current_key = 0

        if current_key_index >= len(API_KEYS):
            print("❌ All API keys exhausted!")
            sys.exit(1)

    key = API_KEYS[current_key_index]
    requests_used_with_current_key += 1
    return key

# ==============================
# API QUERY
# ==============================

def query_vpnapi(ip):
    global requests_used_with_current_key

    key = get_current_key()

    for attempt in range(MAX_RETRIES):
        url = f"https://vpnapi.io/api/{ip}?key={key}"

        try:
            r = requests.get(url, timeout=10)

            if r.status_code == 200:
                data = r.json()

                sec = data.get("security") or {}
                loc = data.get("location") or {}
                net = data.get("network") or {}

                return {
                    "VPN": "TRUE" if sec.get("vpn") else "FALSE",
                    "Proxy": "TRUE" if sec.get("proxy") else "FALSE",
                    "Tor": "TRUE" if sec.get("tor") else "FALSE",
                    "Relay": "TRUE" if sec.get("relay") else "FALSE",

                    "City": loc.get("city", ""),
                    "Region": loc.get("region", ""),
                    "Country": loc.get("country", ""),
                    "Continent": loc.get("continent", ""),

                    "CountryCode": loc.get("country_code", ""),
                    "RegionCode": loc.get("region_code", ""),
                    "ContinentCode": loc.get("continent_code", ""),

                    "Latitude": loc.get("latitude", ""),
                    "Longitude": loc.get("longitude", ""),
                    "TimeZone": loc.get("time_zone", ""),

                    "ASN": net.get("autonomous_system_number", ""),
                    "ASOrg": net.get("autonomous_system_organization", ""),
                    "NetworkBlock": net.get("network", "")
                }

            elif r.status_code in [401, 403, 429]:
                print("⏳ Key limit hit → switching key")
                requests_used_with_current_key = MAX_REQUESTS_PER_KEY
                return None

        except (Timeout, RequestException, ValueError):
            print(f"⚠️ Request failed for {ip}")

    return None

# ==============================
# MAIN PROCESS
# ==============================

if not os.path.exists(INPUT_DIR):
    print(f"❌ Directory not found: {INPUT_DIR}")
    sys.exit(1)

ipset_files = [
    os.path.join(INPUT_DIR, f)
    for f in os.listdir(INPUT_DIR)
    if f.endswith(".ipset") or f.endswith(".netset")
]

print(f"[+] Found {len(ipset_files)} files")

ip_pattern = re.compile(r"^\d+\.\d+\.\d+\.\d+$")

for IPSET_FILE in ipset_files:

    FILE_NAME = os.path.basename(IPSET_FILE).replace(".ipset", "").replace(".netset", "")
    print(f"\n🚀 Processing: {FILE_NAME}")

    with open(IPSET_FILE, "r", encoding="utf-8", errors="ignore") as f:
        for i, line in enumerate(f, start=1):

            ip = line.strip()

            if not ip_pattern.match(ip):
                continue

            print(f"[{i}] {ip}")

            # ✅ CHECK DB FIRST
            if ip_exists(ip):
                print(f"⏩ Skipping (exists): {ip}")
                continue

            data = query_vpnapi(ip)

            if not data:
                continue

            insert_into_db(ip, FILE_NAME, data)

            time.sleep(REQUEST_DELAY)

print("\n[✔] ALL FILES PROCESSED")

