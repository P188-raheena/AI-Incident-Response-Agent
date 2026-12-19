import streamlit as st
import re
import csv
import io
import json
import plotly.express as px
import pandas as pd

from auth import (
    create_users_table,
    register_user,
    login_user,
    get_user_info,
    change_password
)

from ai_engine import analyze_incident

from memory import (
    create_database,
    save_incident,
    get_incidents,
    save_threat_scan,
    get_threat_scans
)

from pdf_generator import generate_pdf
from threat_intelligence import analyze_threat


# ==========================================
# PAGE CONFIGURATION
# ==========================================

st.set_page_config(
    page_title="AI Security Operations Center",
    page_icon="🛡️",
    layout="wide"
)

create_database()
create_users_table()


# ==========================================
# PROFESSIONAL DESIGN
# ==========================================

st.markdown("""
<style>

.stApp {
    background-color: #0b1120;
    color: #e5e7eb;
}

[data-testid="stSidebar"] {
    background-color: #111827;
    border-right: 1px solid #263449;
}

[data-testid="stMainBlockContainer"] {
    max-width: 100%;
    padding-left: 2rem;
    padding-right: 2rem;
}

h1 {
    color: #38bdf8 !important;
    font-weight: 800 !important;
}

h2, h3 {
    color: #e2e8f0 !important;
}

.stMetric {
    background: linear-gradient(145deg, #172033, #1e293b);
    border: 1px solid #263449;
    padding: 18px;
    border-radius: 12px;
    min-height: 115px;
}

.stMetric label {
    color: #94a3b8 !important;
}

.stMetric [data-testid="stMetricValue"] {
    color: #38bdf8 !important;
    font-weight: bold;
}

div[data-testid="stAlert"] {
    border-radius: 10px;
}

.stButton > button {
    background-color: #0284c7;
    color: white;
    border: none;
    border-radius: 8px;
    font-weight: 600;
    min-height: 42px;
}

.stButton > button:hover {
    background-color: #0369a1;
    color: white;
    border: 1px solid #38bdf8;
}

.stDownloadButton > button {
    background-color: #075985;
    color: white;
    border-radius: 8px;
}

div[data-testid="stExpander"] {
    background-color: #111c2e;
    border: 1px solid #263449;
    border-radius: 10px;
}

input, textarea {
    border-radius: 8px !important;
}

hr {
    border-color: #263449;
}

[data-testid="stPlotlyChart"] {
    width: 100%;
}

@media (max-width: 768px) {
    [data-testid="stMainBlockContainer"] {
        padding-left: 1rem;
        padding-right: 1rem;
    }
}

</style>
""", unsafe_allow_html=True)


# ==========================================
# LOGIN SESSION
# ==========================================

if "logged_in" not in st.session_state:
    st.session_state.logged_in = False

if "username" not in st.session_state:
    st.session_state.username = ""


# ==========================================
# LOGIN AND REGISTRATION
# ==========================================

def show_auth_page():

    st.title("🛡️ AI Security Operations Center")

    st.subheader("Welcome to AI SOC")

    st.write(
        "AI-powered cybersecurity incident monitoring, "
        "analysis and threat intelligence."
    )

    login_tab, register_tab = st.tabs(
        ["🔐 Login", "📝 Create Account"]
    )

    with login_tab:

        with st.form("login_form"):

            login_username = st.text_input("Username")

            login_password = st.text_input(
                "Password",
                type="password"
            )

            login_button = st.form_submit_button(
                "Login",
                use_container_width=True
            )

        if login_button:

            if not login_username.strip() or not login_password:

                st.warning("Enter both username and password.")

            elif login_user(
                login_username.strip(),
                login_password
            ):

                st.session_state.logged_in = True
                st.session_state.username = login_username.strip()

                st.success("Login successful!")
                st.rerun()

            else:

                st.error("Invalid username or password.")

    with register_tab:

        with st.form("register_form"):

            new_username = st.text_input("Choose a username")

            new_password = st.text_input(
                "Choose a password",
                type="password"
            )

            confirm_password = st.text_input(
                "Confirm password",
                type="password"
            )

            register_button = st.form_submit_button(
                "Create Account",
                use_container_width=True
            )

        if register_button:

            username = new_username.strip()

            if not username or not new_password or not confirm_password:

                st.warning("Please complete all fields.")

            elif len(username) < 3:

                st.warning(
                    "Username must contain at least 3 characters."
                )

            elif len(new_password) < 8:

                st.warning(
                    "Password must contain at least 8 characters."
                )

            elif len(new_password.encode("utf-8")) > 72:

                st.warning(
                    "Password must not exceed 72 UTF-8 bytes."
                )

            elif new_password != confirm_password:

                st.error("Passwords do not match.")

            else:

                success, message = register_user(
                    username,
                    new_password
                )

                if success:

                    st.success(
                        "Account created successfully! Please log in."
                    )

                else:

                    st.error(message)


# ==========================================
# APPLICATION PROTECTION
# ==========================================

if not st.session_state.logged_in:

    show_auth_page()
    st.stop()


# ==========================================
# SIDEBAR
# ==========================================

st.sidebar.title("🛡️ AI SOC")

st.sidebar.caption("SECURITY OPERATIONS CENTER")

st.sidebar.write(
    f"👤 Logged in as **{st.session_state.username}**"
)

if st.sidebar.button("🚪 Logout", use_container_width=True):

    st.session_state.logged_in = False
    st.session_state.username = ""

    st.rerun()

st.sidebar.divider()

page = st.sidebar.radio(
    "Navigation",
    [
        "Dashboard",
        "Analyse Incident",
        "Incident History",
        "Threat Intelligence",
        "My Profile"
    ]
)

st.sidebar.divider()

st.sidebar.caption("AI SOC | Security Monitoring")


# ==========================================
# DATABASE STATISTICS
# ==========================================

incidents = get_incidents()

total = len(incidents)

critical = sum(
    1 for i in incidents
    if (i[2] or "").lower() == "critical"
)

high = sum(
    1 for i in incidents
    if (i[2] or "").lower() == "high"
)

medium = sum(
    1 for i in incidents
    if (i[2] or "").lower() == "medium"
)

low = sum(
    1 for i in incidents
    if (i[2] or "").lower() == "low"
)


# ==========================================
# DASHBOARD
# ==========================================

if page == "Dashboard":

    st.title("🛡️ AI Security Operations Center")

    st.caption(
        "Real-time incident monitoring and cybersecurity analysis dashboard."
    )

    st.divider()

    # SECURITY ALERT CENTER

    st.subheader("🚨 Security Alert Center")

    if critical > 0:

        st.error(
            f"🔴 CRITICAL ALERT: {critical} critical incidents detected."
        )

    if high > 0:

        st.warning(
            f"🟠 HIGH ALERT: {high} high-severity incidents detected."
        )

    if medium > 0:

        st.info(
            f"🟡 MEDIUM ALERT: {medium} medium-severity incidents detected."
        )

    if total == 0:

        st.success("🟢 No security incidents recorded.")

    elif critical == 0 and high == 0 and medium == 0:

        st.success("🟢 No high-risk incidents currently recorded.")

    st.divider()

    # SECURITY OVERVIEW

    st.subheader("📊 Security Overview")

    # Three cards per row to prevent horizontal overflow.

    c1, c2, c3 = st.columns(3)

    c1.metric("📋 Total Incidents", total)
    c2.metric("🔴 Critical Incidents", critical)
    c3.metric("🟠 High Incidents", high)

    c4, c5 = st.columns(2)

    c4.metric("🟡 Medium Incidents", medium)
    c5.metric("🟢 Low Incidents", low)

    st.divider()

    # CHARTS

    st.subheader("📈 Security Analytics")

    left, right = st.columns(2)

    with left:

        st.markdown("### Severity Distribution")

        severity_data = pd.DataFrame({
            "Severity": [
                "Critical",
                "High",
                "Medium",
                "Low"
            ],
            "Count": [
                critical,
                high,
                medium,
                low
            ]
        })

        severity_data = severity_data[
            severity_data["Count"] > 0
        ]

        if not severity_data.empty:

            fig = px.pie(
                severity_data,
                names="Severity",
                values="Count",
                hole=0.55,
                color="Severity",
                color_discrete_map={
                    "Critical": "#ef4444",
                    "High": "#f97316",
                    "Medium": "#eab308",
                    "Low": "#22c55e"
                }
            )

            fig.update_layout(
                template="plotly_dark",
                paper_bgcolor="#0b1120",
                plot_bgcolor="#0b1120",
                font_color="white",
                margin=dict(t=25, b=25, l=10, r=10),
                legend_title_text="Severity"
            )

            st.plotly_chart(
                fig,
                use_container_width=True,
                theme=None
            )

        else:

            st.info("No severity data available.")

    with right:

        st.markdown("### Attack Type Distribution")

        attack_counts = {}

        for item in incidents:

            attack = item[5] or "Unknown"

            attack_counts[attack] = (
                attack_counts.get(attack, 0) + 1
            )

        if attack_counts:

            attack_data = pd.DataFrame({
                "Attack Type": list(attack_counts.keys()),
                "Count": list(attack_counts.values())
            })

            fig2 = px.bar(
                attack_data,
                x="Attack Type",
                y="Count",
                text="Count",
                color="Count",
                color_continuous_scale="Blues"
            )

            fig2.update_layout(
                template="plotly_dark",
                paper_bgcolor="#0b1120",
                plot_bgcolor="#0b1120",
                font_color="white",
                margin=dict(t=25, b=70, l=10, r=10),
                xaxis_title="Attack Type",
                yaxis_title="Number of Incidents",
                coloraxis_showscale=False
            )

            fig2.update_traces(
                textposition="outside"
            )

            st.plotly_chart(
                fig2,
                use_container_width=True,
                theme=None
            )

        else:

            st.info("No attack data available.")

    st.divider()

    # INCIDENT ACTIVITY TREND

    st.subheader("📅 Incident Activity Trend")

    if incidents:

        trend_data = []

        for item in incidents:

            try:

                incident_date = pd.to_datetime(
                    item[4]
                ).date()

                trend_data.append({
                    "Date": incident_date,
                    "Incident Count": 1
                })

            except (ValueError, TypeError):

                continue

        if trend_data:

            df = pd.DataFrame(trend_data)

            trend = (
                df.groupby("Date")["Incident Count"]
                .sum()
                .reset_index()
            )

            fig3 = px.line(
                trend,
                x="Date",
                y="Incident Count",
                markers=True,
                title="Daily Security Incidents"
            )

            fig3.update_traces(
                line=dict(width=3),
                marker=dict(size=9)
            )

            fig3.update_layout(
                template="plotly_dark",
                paper_bgcolor="#0b1120",
                plot_bgcolor="#0b1120",
                font_color="white",
                margin=dict(t=50, b=30, l=10, r=10)
            )

            st.plotly_chart(
                fig3,
                use_container_width=True,
                theme=None
            )

        else:

            st.info("No valid incident dates available.")

    else:

        st.info("Incident activity will appear here.")

    st.divider()

    # RECENT INCIDENTS

    st.subheader("🕒 Recent Security Incidents")

    if incidents:

        for item in incidents[:5]:

            with st.expander(
                f"Incident #{item[0]} | {item[2]} | {item[5] or 'Unknown'}"
            ):

                st.write("**Description:**", item[1])
                st.write("**Attack Type:**", item[5] or "Unknown")
                st.write("**Severity:**", item[2])
                st.write("**Date:**", item[4])

    else:

        st.info("No recent incidents available.")


# ==========================================
# ANALYSE INCIDENT
# ==========================================

elif page == "Analyse Incident":

    st.title("🔍 AI Incident Analysis")

    st.caption(
        "Use AI to classify and investigate cybersecurity incidents."
    )

    incident = st.text_area(
        "Enter Security Incident",
        height=180,
        placeholder="Describe the suspicious activity or security incident..."
    )

    if st.button(
        "🔎 Analyse Security Incident",
        use_container_width=True
    ):

        if not incident.strip():

            st.warning("Enter an incident description.")

        else:

            with st.spinner("AI analysing incident..."):

                try:

                    result = analyze_incident(incident)

                    formatted_result = re.sub(
                        r"<br\s*/?>",
                        "\n\n",
                        result,
                        flags=re.IGNORECASE
                    )

                    severity_match = re.search(
                        r"^SEVERITY:\s*(Critical|High|Medium|Low)\s*$",
                        formatted_result,
                        re.IGNORECASE | re.MULTILINE
                    )

                    severity = (
                        severity_match.group(1).capitalize()
                        if severity_match
                        else "Medium"
                    )

                    attack_match = re.search(
                        r"^ATTACK TYPE:\s*(.+?)\s*$",
                        formatted_result,
                        re.IGNORECASE | re.MULTILINE
                    )

                    attack_type = (
                        attack_match.group(1).strip()
                        if attack_match
                        else "Other"
                    )

                    save_incident(
                        incident,
                        severity,
                        formatted_result,
                        attack_type
                    )

                    st.success(
                        "Incident analysed successfully!"
                    )

                    c1, c2 = st.columns(2)

                    c1.metric("Attack Type", attack_type)
                    c2.metric("Severity", severity)

                    st.subheader("AI Security Analysis")

                    st.markdown(formatted_result)

                    pdf_file = generate_pdf(
                        incident,
                        severity,
                        formatted_result
                    )

                    with open(pdf_file, "rb") as file:

                        st.download_button(
                            "📄 Download PDF Report",
                            data=file,
                            file_name="incident_report.pdf",
                            mime="application/pdf"
                        )

                except Exception as e:

                    st.error(f"Analysis error: {e}")


# ==========================================
# INCIDENT HISTORY
# ==========================================

elif page == "Incident History":

    st.title("📋 Incident History")

    st.caption(
        "Review and download previously analysed incidents."
    )

    if incidents:

        search = st.text_input(
            "🔎 Search incidents"
        )

        severity_filter = st.selectbox(
            "Filter Severity",
            ["All", "Critical", "High", "Medium", "Low"]
        )

        filtered = []

        for item in incidents:

            description = item[1] or ""
            attack_type = item[5] or ""

            matches_search = (
                search.lower() in description.lower()
                or search.lower() in attack_type.lower()
            )

            matches_severity = (
                severity_filter == "All"
                or item[2] == severity_filter
            )

            if matches_search and matches_severity:

                filtered.append(item)

        st.write(
            f"Showing {len(filtered)} of {len(incidents)} incidents."
        )

        for item in filtered:

            with st.expander(
                f"Incident #{item[0]} | {item[2]} | {item[5] or 'Unknown'}"
            ):

                st.write("**Description:**", item[1])
                st.write("**Severity:**", item[2])
                st.write("**Attack Type:**", item[5] or "Unknown")
                st.write("**Date:**", item[4])

                st.markdown(item[3])

                pdf_file = generate_pdf(
                    item[1],
                    item[2],
                    item[3]
                )

                with open(pdf_file, "rb") as file:

                    st.download_button(
                        "📄 Download PDF",
                        data=file,
                        file_name=f"incident_{item[0]}.pdf",
                        mime="application/pdf",
                        key=f"pdf_{item[0]}"
                    )

        output = io.StringIO()

        writer = csv.writer(output)

        writer.writerow([
            "ID",
            "Incident",
            "Severity",
            "Report",
            "Date",
            "Attack Type"
        ])

        writer.writerows(filtered)

        st.download_button(
            "📥 Download CSV",
            output.getvalue(),
            "incident_history.csv",
            "text/csv"
        )

    else:

        st.info("No incidents available.")


# ==========================================
# THREAT INTELLIGENCE
# ==========================================

elif page == "Threat Intelligence":

    st.title("🌐 AI Threat Intelligence Center")

    st.caption(
        "Investigate IP addresses, URLs and suspicious security indicators."
    )

    st.info(
        "VirusTotal provides external reputation information. "
        "Local keyword analysis is also performed."
    )

    threat_text = st.text_area(
        "Enter IP addresses, URLs or incident details",
        height=180,
        placeholder="Enter suspicious IP addresses, URLs or incident information..."
    )

    if st.button(
        "🔎 Analyse Threat Indicators",
        use_container_width=True
    ):

        if not threat_text.strip():

            st.warning("Please enter information.")

        else:

            with st.spinner("Checking threat indicators..."):

                try:

                    results = analyze_threat(threat_text)

                    save_threat_scan(
                        threat_text,
                        results
                    )

                    st.success("Threat analysis completed!")

                    st.subheader("Local Threat Assessment")

                    threat_level = results["threat_level"]

                    st.metric(
                        "Threat Level",
                        threat_level
                    )

                    if threat_level == "Critical":

                        st.error("🔴 CRITICAL THREAT")

                    elif threat_level == "High":

                        st.warning("🟠 HIGH THREAT")

                    elif threat_level == "Medium":

                        st.info("🟡 MEDIUM THREAT")

                    else:

                        st.success("🟢 LOW THREAT")

                    st.divider()

                    col1, col2 = st.columns(2)

                    with col1:

                        st.subheader("📍 IP Addresses")

                        if results["ip_addresses"]:

                            for ip in results["ip_addresses"]:
                                st.code(ip)

                        else:

                            st.info("No IP addresses found.")

                    with col2:

                        st.subheader("🔗 URLs")

                        if results["urls"]:

                            for url in results["urls"]:
                                st.code(url)

                        else:

                            st.info("No URLs found.")

                    st.divider()

                    st.subheader("🛡️ VirusTotal Reputation Results")

                    api_results = results.get(
                        "api_results",
                        []
                    )

                    if api_results:

                        for result in api_results:

                            with st.expander(
                                f"Reputation: {result.get('value', 'Unknown')}",
                                expanded=True
                            ):

                                if "error" in result:

                                    st.warning(result["error"])

                                else:

                                    a, b, c, d = st.columns(4)

                                    a.metric(
                                        "Malicious",
                                        result.get("malicious", 0)
                                    )

                                    b.metric(
                                        "Suspicious",
                                        result.get("suspicious", 0)
                                    )

                                    c.metric(
                                        "Harmless",
                                        result.get("harmless", 0)
                                    )

                                    d.metric(
                                        "Undetected",
                                        result.get("undetected", 0)
                                    )

                                    st.write(
                                        "**Indicator Type:**",
                                        result.get("type", "Unknown")
                                    )

                                    if result.get("malicious", 0) > 0:

                                        st.error(
                                            "VirusTotal reports malicious detections."
                                        )

                                    elif result.get("suspicious", 0) > 0:

                                        st.warning(
                                            "Potentially suspicious reputation."
                                        )

                                    else:

                                        st.success(
                                            "No malicious detections reported."
                                        )

                    else:

                        st.info(
                            "No VirusTotal results available. "
                            "Check API configuration or provide a public IP address or URL."
                        )

                    st.divider()

                    st.subheader("🚨 Suspicious Indicators")

                    if results["threat_indicators"]:

                        for indicator in results["threat_indicators"]:
                            st.warning(indicator)

                    else:

                        st.info("No suspicious keywords detected.")

                    st.subheader("✅ Recommended Actions")

                    for recommendation in results["recommendations"]:
                        st.write("✔️", recommendation)

                except Exception as e:

                    st.error(
                        f"Threat analysis error: {e}"
                    )

    # THREAT SCAN HISTORY - SINGLE SECTION

    st.divider()

    st.subheader("📜 Threat Scan History")

    scans = get_threat_scans()

    if scans:

        st.write(
            f"Total scans saved: {len(scans)}"
        )

        for scan in scans:

            with st.expander(
                f"Scan #{scan[0]} | {scan[5]} | {scan[7]}"
            ):

                st.write("**Scanned Text:**", scan[1])
                st.write("**Threat Level:**", scan[5])

                st.write("**IP Addresses:**")

                for ip in json.loads(scan[2]):
                    st.code(ip)

                st.write("**URLs:**")

                for url in json.loads(scan[3]):
                    st.code(url)

                st.write("**Threat Indicators:**")

                for indicator in json.loads(scan[4]):
                    st.write(indicator)

                st.write("**Recommendations:**")

                for recommendation in json.loads(scan[6]):
                    st.write(recommendation)

                st.write("**Date:**", scan[7])

    else:

        st.info("No previous threat scans available.")


# ==========================================
# MY PROFILE
# ==========================================

elif page == "My Profile":

    st.title("👤 My Profile")

    st.caption(
        "Manage your account information and password."
    )

    st.divider()

    st.subheader("📋 Account Information")

    user_info = get_user_info(
        st.session_state.username
    )

    if user_info:

        col1, col2 = st.columns(2)

        col1.metric(
            "Username",
            user_info[0]
        )

        col2.metric(
            "Account Created",
            user_info[1]
        )

    else:

        st.error("Unable to retrieve account information.")

    st.divider()

    st.subheader("🔐 Change Password")

    with st.form("change_password_form"):

        current_password = st.text_input(
            "Current Password",
            type="password"
        )

        new_password = st.text_input(
            "New Password",
            type="password"
        )

        confirm_new_password = st.text_input(
            "Confirm New Password",
            type="password"
        )

        change_button = st.form_submit_button(
            "Update Password",
            use_container_width=True
        )

    if change_button:

        if not current_password or not new_password or not confirm_new_password:

            st.warning("Please fill in all password fields.")

        elif len(new_password) < 8:

            st.warning(
                "New password must contain at least 8 characters."
            )

        elif len(new_password.encode("utf-8")) > 72:

            st.warning(
                "Password must not exceed 72 UTF-8 bytes."
            )

        elif new_password != confirm_new_password:

            st.error("New passwords do not match.")

        elif current_password == new_password:

            st.warning(
                "New password must be different from current password."
            )

        else:

            success, message = change_password(
                st.session_state.username,
                current_password,
                new_password
            )

            if success:

                st.success(message)

            else:

                st.error(message)


# ==========================================
# FOOTER
# ==========================================

st.divider()

st.caption(
    "🛡️ AI Security Operations Center | "
    "Powered by Python, Streamlit, Groq AI and VirusTotal"
)