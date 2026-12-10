import streamlit as st
import whois
import dns.resolver
import requests
import socket
import ssl
from urllib.parse import urlparse
from datetime import datetime, timezone

st.set_page_config(page_title="OSINT Domain Truth Inspector", layout="wide")
st.title("🕵️ OSINT Website & Domain 'Truth' Inspector")
st.write("Run a digital forensic background check on any website to spot fake stores, newly registered scam domains, and hidden hosting infrastructure.")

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

url_input = st.text_input("Enter Website URL or Domain (e.g., safaricom.co.ke or suspicious-shop.com):", placeholder="example.com")

if st.button("🔍 Investigate Domain") and url_input:
    domain = clean_domain(url_input)
    st.info(f"Investigating target domain: **{domain}**")

    # 1. WHOIS & Domain Age Risk Assessment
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
                st.error("🚨 HIGH RISK: This domain was registered less than 30 days ago! Be extremely cautious of online stores or financial offers.")
            elif age_days < 180:
                st.warning("⚠️ MODERATE CAUTION: This domain is less than 6 months old.")
            else:
                st.success("✅ ESTABLISHED DOMAIN: Registered for over 6 months.")
        else:
            st.warning("Creation date hidden or unavailable for this TLD (common with some local country domains like .co.ke).")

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

    # 2. Hosting & SSL Forensics
    col_a, col_b = st.columns(2)
    with col_a:
        st.subheader("2. Server & Hosting Infrastructure")
        st.json(get_ip_and_geo(domain))

    with col_b:
        st.subheader("3. SSL Security Certificate")
        st.json(get_ssl_info(domain))

    # 3. DNS & Redirect Trace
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
