import streamlit as st
import whois
import dns.resolver
import requests
import socket
import ssl
import pandas as pd
import io
from urllib.parse import urlparse
from datetime import datetime, timezone
from difflib import SequenceMatcher

st.set_page_config(page_title="OSINT Investigation Suite", layout="wide")
st.title("🕵️ OSINT Investigation & Digital Truth Suite")
st.write("Verify website legitimacy and detect coordinated social media bot campaigns.")

tab1, tab2 = st.tabs([
    "🌐 1. Website & Domain 'Truth' Inspector",
    "🤖 2. Social Media Bot & Campaign Detector"
])

# ==========================================
# TAB 1: WEBSITE & DOMAIN TRUTH INSPECTOR
# ==========================================
with tab1:
    def clean_domain(url_input):
        url_input = url_input.strip().lower()
        if not url_input.startswith(("http://", "https://")):
            url_input = "https://" + url_input
        parsed = urlparse(url_input)
        domain = parsed.netloc or parsed.path
        if domain.startswith("www."):
            domain = domain[4:]
        return domain.split(":")[0]

    def get_ssl_info(domain):
        try:
            context = ssl.create_default_context()
            with socket.create_connection((domain, 443), timeout=5) as sock:
                with context.wrap_socket(sock, server_hostname=domain) as ssock:
                    cert = ssock.getpeercert()
                    issuer = dict(x[0] for x in cert.get('issuer', []))
                    subject = dict(x[0] for x in cert.get('subject', []))
                    return {
                        "Issued To": subject.get("commonName", "Unknown"),
                        "Issued By (CA)": issuer.get("organizationName", issuer.get("commonName", "Unknown")),
                        "Valid From": cert.get("notBefore", "Unknown"),
                        "Valid Until": cert.get("notAfter", "Unknown")
                    }
        except Exception as e:
            return {"Error": f"Could not retrieve SSL certificate ({e})"}

    def get_ip_and_geo(domain):
        try:
            ip = socket.gethostbyname(domain)
            api_url = "/".join(["https:/", "ipwho.is", ip])
            geo_res = requests.get(api_url, timeout=5).json()
            conn = geo_res.get("connection", {})
            return {
                "IP Address": ip,
                "Hosting Provider / ISP": conn.get("isp", "Unknown"),
                "Organization": conn.get("org", "Unknown"),
                "Country": geo_res.get("country", "Unknown"),
                "City": geo_res.get("city", "Unknown")
            }
        except Exception as e:
            return {"Error": f"Could not resolve IP/Location ({e})"}

    def get_dns_records(domain):
        records = {}
        for rtype in ["A", "MX", "NS", "TXT"]:
            try:
                answers = dns.resolver.resolve(domain, rtype, lifetime=4)
                records[rtype] = [rdata.to_text() for rdata in answers]
            except Exception:
                records[rtype] = ["None found"]
        return records

    url_input = st.text_input("Enter Website URL or Domain (e.g., nation.africa or suspicious-shop.com):", placeholder="example.com")

    if st.button("🔍 Investigate Domain") and url_input:
        domain = clean_domain(url_input)
        st.info(f"Investigating target domain: **{domain}**")

        st.subheader("1. Domain Registration & Age (WHOIS)")
        try:
            w = whois.whois(domain)
            creation = w.creation_date[0] if isinstance(w.creation_date, list) else w.creation_date
            expiration = w.expiration_date[0] if isinstance(w.expiration_date, list) else w.expiration_date

            if isinstance(creation, datetime):
                if creation.tzinfo is None:
                    creation = creation.replace(tzinfo=timezone.utc)
                age_days = (datetime.now(timezone.utc) - creation).days
                col1, col2, col3 = st.columns(3)
                col1.metric("Domain Age", f"{age_days} days")
                col2.metric("Created On", creation.strftime("%Y-%m-%d"))
                col3.metric("Registrar", str(w.registrar or "Hidden/Unknown"))

                if age_days < 30:
                    st.error("🚨 HIGH RISK: Registered less than 30 days ago! Be cautious of fake stores or scams.")
                elif age_days < 180:
                    st.warning("⚠️ MODERATE CAUTION: Less than 6 months old.")
                else:
                    st.success("✅ ESTABLISHED DOMAIN: Registered for over 6 months.")
            else:
                st.warning("Creation date hidden or unavailable for this TLD.")

            with st.expander("View Raw WHOIS Details"):
                st.json({
                    "Domain Name": str(w.domain_name),
                    "Registrar": str(w.registrar),
                    "Creation Date": str(creation),
                    "Expiration Date": str(expiration),
                    "Name Servers": str(w.name_servers),
                    "Country": str(w.country)
                })
        except Exception as e:
            st.warning(f"WHOIS lookup restricted or unavailable for {domain}: {e}")

        col_a, col_b = st.columns(2)
        with col_a:
            st.subheader("2. Server & Hosting Infrastructure")
            st.json(get_ip_and_geo(domain))

        with col_b:
            st.subheader("3. SSL Security Certificate")
            st.json(get_ssl_info(domain))

        st.subheader("4. DNS Records (Mail & Name Servers)")
        st.json(get_dns_records(domain))

        st.subheader("5. Live HTTP Response & Redirect Chain")
        try:
            resp = requests.get(f"https://{domain}", timeout=6, allow_redirects=True)
            if resp.history:
                st.warning(f"Redirected through {len(resp.history)} hop(s) -> Final URL: **{resp.url}**")
            else:
                st.write(f"Direct connection (Status Code: **{resp.status_code}**) -> **{resp.url}**")
            st.json({k: v for k, v in list(resp.headers.items())[:10]})
        except Exception as e:
            st.error(f"Could not connect over HTTPS: {e}")

# ==========================================
# TAB 2: SOCIAL MEDIA BOT & CAMPAIGN DETECTOR
# ==========================================
with tab2:
    st.subheader("Detect Coordinated Inauthentic Behavior (CIB)")
    st.write("Upload a CSV export of social media posts/comments (with columns: `username`, `timestamp`, `text`, `account_created`) or test with built-in sample data.")

    use_sample = st.checkbox("🧪 Use Sample Bot Campaign Dataset (for testing & demo)", value=True)
    uploaded_csv = st.file_uploader("Or upload your own CSV file", type=["csv"])

    sample_csv = """username,timestamp,text,account_created
user_ke991,2026-12-10 10:01:02,Amazing service! Best investment platform in Nairobi right now click link!,2026-12-08
user_ke992,2026-12-10 10:01:05,Amazing service! Best investment platform in Nairobi today click link!,2026-12-08
user_ke993,2026-12-10 10:01:09,Amazing service! Best investment platform in Nairobi right now click link!,2026-12-09
real_jane,2026-12-10 10:14:22,Has anyone actually verified if this site is legit? Looks suspicious.,2021-04-15
user_ke994,2026-12-10 10:01:12,Amazing service! Best investment platform in Nairobi right now click link!,2026-12-08
kamau_dev,2026-12-10 11:05:40,Checked their domain age and it was registered 2 days ago. Stay safe guys.,2019-11-02
user_ke995,2026-12-10 10:01:15,Amazing service! Best investment platform in Nairobi today click link!,2026-12-09
"""

    df = None
    if uploaded_csv:
        df = pd.read_csv(uploaded_csv)
    elif use_sample:
        df = pd.read_csv(io.StringIO(sample_csv))

    if df is not None:
        st.write("### Raw Dataset Preview")
        st.dataframe(df, use_container_width=True)

        if all(col in df.columns for col in ["username", "timestamp", "text"]):
            df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")
            df = df.dropna(subset=["timestamp"]).sort_values("timestamp")

            # Check 1: Burst Posting (posts within 15 seconds of each other)
            df["seconds_since_prev"] = df["timestamp"].diff().dt.total_seconds()
            burst_posts = df[df["seconds_since_prev"] <= 15]

            # Check 2: Copy-Paste Text Similarity
            texts = df["text"].astype(str).tolist()
            copy_paste_count = 0
            for i in range(len(texts)):
                for j in range(i + 1, len(texts)):
                    ratio = SequenceMatcher(None, texts[i], texts[j]).ratio()
                    if ratio > 0.80:
                        copy_paste_count += 1
                        break

            # Check 3: Freshly Created Accounts (if column exists)
            new_accounts = 0
            if "account_created" in df.columns:
                df["account_created"] = pd.to_datetime(df["account_created"], errors="coerce")
                df["account_age_days"] = (df["timestamp"] - df["account_created"]).dt.days
                new_accounts = len(df[df["account_age_days"] <= 14])

            m1, m2, m3 = st.columns(3)
            m1.metric("Rapid Burst Posts (≤15s apart)", len(burst_posts))
            m2.metric("Copy-Paste / Scripted Texts (>80% match)", copy_paste_count)
            m3.metric("Newly Created Accounts (≤14 days old)", new_accounts)

            if len(burst_posts) >= 2 or copy_paste_count >= 2:
                st.error("🚨 COORDINATED CAMPAIGN DETECTED: High concentration of rapid burst posting and near-identical scripted text from newly created accounts.")
            else:
                st.success("✅ ORGANIC ACTIVITY: No major bot burst or copy-paste coordination detected.")

            st.write("### Posting Activity Timeline (Posts per Minute)")
            timeline = df.set_index("timestamp").resample("1min").size()
            st.bar_chart(timeline)
        else:
