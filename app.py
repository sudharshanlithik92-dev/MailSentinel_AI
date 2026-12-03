
import streamlit as st
import uuid
import csv
import io
import json

from modules.email_parser import extract_email
from modules.predictor import predict_email
from modules.url_analyzer import analyze_url
from modules.header_analyzer import analyze_headers

from database import (
    initialize_database,
    save_investigation,
    get_all_investigations
)


# ==========================================
# PAGE CONFIGURATION
# ==========================================

st.set_page_config(
    page_title="MailSentinel AI",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

initialize_database()


# ==========================================
# CUSTOM DESIGN
# ==========================================

st.markdown("""
<style>

.stApp {
    background: #080f1e;
    color: #e8f0ff;
}

[data-testid="stSidebar"] {
    background: #101b30;
    border-right: 1px solid #243653;
}

[data-testid="stSidebar"] * {
    color: #e8f0ff;
}

.main-title {
    font-size: 34px;
    font-weight: 800;
    color: #ffffff;
}

.subtitle {
    color: #91a9c9;
    font-size: 15px;
}

.section-card {
    background: #101b30;
    border: 1px solid #243653;
    border-radius: 14px;
    padding: 20px;
}

div.stButton > button {
    background: #1769e0;
    color: white;
    border-radius: 9px;
    border: none;
    padding: 10px 20px;
}

div.stButton > button:hover {
    background: #2586ff;
    color: white;
}

</style>
""", unsafe_allow_html=True)


# ==========================================
# HELPER FUNCTIONS
# ==========================================

def safe_number(value):
    try:
        return float(value or 0)
    except (ValueError, TypeError):
        return 0.0


def create_csv(records):

    output = io.StringIO()

    fields = [
        "case_id",
        "filename",
        "sender",
        "receiver",
        "subject",
        "email_hash",
        "ml_classification",
        "phishing_probability",
        "url_risk_score",
        "header_risk_score",
        "investigation_date"
    ]

    writer = csv.DictWriter(
        output,
        fieldnames=fields,
        extrasaction="ignore"
    )

    writer.writeheader()

    for record in records:
        writer.writerow(record)

    return output.getvalue()


def create_case_report(case):

    return f"""
MAILSENTINEL AI
EMAIL INVESTIGATION REPORT
=====================================

CASE INFORMATION

Case ID: {case.get('case_id')}
Filename: {case.get('filename')}
Investigation Date: {case.get('investigation_date')}

EMAIL DETAILS

Sender: {case.get('sender')}
Receiver: {case.get('receiver')}
Subject: {case.get('subject')}

AI CLASSIFICATION

Classification: {case.get('ml_classification')}
Phishing Probability: {case.get('phishing_probability')}%

SECURITY ANALYSIS

URL Risk Score: {case.get('url_risk_score')}/100
Header Risk Score: {case.get('header_risk_score')}/100

DIGITAL EVIDENCE

SHA-256:
{case.get('email_hash')}

=====================================

DISCLAIMER:
This report contains the results recorded by MailSentinel AI.
ML predictions and heuristic risk scores are indicators and
do not independently prove that an email is malicious or safe.
"""


# ==========================================
# SIDEBAR
# ==========================================

with st.sidebar:

    st.markdown("# 🛡️ MailSentinel AI")
    st.caption("DETECT • INVESTIGATE • PROTECT")
    st.divider()

    page = st.radio(
        "NAVIGATION",
        [
            "Command Centre",
            "Email Investigation",
            "AI Intelligence",
            "Digital Forensics",
            "Threat Graph",
            "Case History",
            "Reports Centre"
        ]
    )

    st.divider()

    st.caption("MAILSENTINEL AI")
    st.caption("Email Threat Investigation Platform")


# Load saved cases

all_cases = get_all_investigations()


# ==========================================
# COMMAND CENTRE
# ==========================================

if page == "Command Centre":

    st.markdown(
        '<div class="main-title">Command Centre</div>',
        unsafe_allow_html=True
    )

    st.markdown(
        '<div class="subtitle">'
        'AI-powered email threat investigation and intelligence'
        '</div>',
        unsafe_allow_html=True
    )

    st.write("")

    total_cases = len(all_cases)

    phishing_cases = sum(
        1 for case in all_cases
        if case.get("ml_classification") == "Phishing"
    )

    safe_cases = sum(
        1 for case in all_cases
        if case.get("ml_classification") == "Safe"
    )

    col1, col2, col3, col4 = st.columns(4)

    col1.metric("Emails Analysed", total_cases)
    col2.metric("Phishing Classified", phishing_cases)
    col3.metric("Safe Classified", safe_cases)
    col4.metric(
        "Average URL Risk",
        (
            f"{sum(safe_number(c.get('url_risk_score')) for c in all_cases) / total_cases:.1f}/100"
            if total_cases else "0/100"
        )
    )

    st.write("")

    st.markdown(
        '<div class="section-card">'
        '<h3>Welcome to MailSentinel AI</h3>'
        '<p>Investigate email threats using machine learning, '
        'URL analysis, header checks and digital evidence.</p>'
        '</div>',
        unsafe_allow_html=True
    )

    st.write("")

    col1, col2 = st.columns(2)

    with col1:
        st.subheader("Classification Overview")

        if total_cases:

            st.bar_chart({
                "Number of Cases": {
                    "Phishing": phishing_cases,
                    "Safe": safe_cases
                }
            })

        else:
            st.info("No saved classification data available.")

    with col2:
        st.subheader("Investigation Status")

        if total_cases:

            st.metric("Total Saved Cases", total_cases)

            st.metric(
                "Cases with URL Indicators",
                sum(
                    1 for c in all_cases
                    if safe_number(c.get("url_risk_score")) > 0
                )
            )

            st.metric(
                "Cases with Header Warnings",
                sum(
                    1 for c in all_cases
                    if safe_number(c.get("header_risk_score")) > 0
                )
            )

        else:
            st.info("No investigation records available.")

    st.subheader("Recent Investigations")

    if all_cases:

        st.dataframe(
            [
                {
                    "Case ID": c.get("case_id"),
                    "Sender": c.get("sender"),
                    "Subject": c.get("subject"),
                    "Classification": c.get("ml_classification"),
                    "Date": c.get("investigation_date")
                }
                for c in all_cases[:10]
            ],
            use_container_width=True
        )

    else:

        st.info("No investigations yet. Upload an email to begin.")


# ==========================================
# EMAIL INVESTIGATION
# ==========================================

elif page == "Email Investigation":

    st.title("📩 Email Investigation")

    st.caption("Upload an authorised .eml file for analysis.")

    uploaded_file = st.file_uploader(
        "Drag and drop your email here",
        type=["eml"]
    )

    if uploaded_file:

        file_bytes = uploaded_file.getvalue()

        try:

            result = extract_email(file_bytes)

            details = result["details"]
            body = result["body"]
            urls = result["urls"]
            attachments = result["attachments"]
            file_hash = result["sha256"]

            st.success("Email successfully parsed.")

            prediction_label = "Not analyzed"
            phishing_probability = 0.0
            url_risk_score = 0

            # EMAIL INFORMATION

            st.subheader("Email Information")

            col1, col2 = st.columns(2)

            with col1:

                st.write("**Sender**")
                st.write(details.get("Sender", "Not available"))

                st.write("**Receiver**")
                st.write(details.get("Receiver", "Not available"))

                st.write("**Subject**")
                st.write(details.get("Subject", "Not available"))

                st.write("**Date**")
                st.write(details.get("Date", "Not available"))

            with col2:

                st.write("**Reply-To**")
                st.write(details.get("Reply-To", "Not available"))

                st.write("**Return-Path**")
                st.write(details.get("Return-Path", "Not available"))

                st.write("**Message-ID**")
                st.write(details.get("Message-ID", "Not available"))

            st.divider()

            # EMAIL BODY

            st.subheader("Extracted Email Content")

            st.text_area(
                "Email body",
                body,
                height=200
            )

            # AI THREAT DETECTION

            st.subheader("🤖 AI Threat Assessment")

            if body and body.strip():

                prediction_result = predict_email(body)

                prediction_label = prediction_result["label"]

                phishing_probability = prediction_result[
                    "phishing_probability"
                ]

                col1, col2 = st.columns(2)

                with col1:

                    st.write("**AI Classification**")

                    if prediction_label == "Phishing":
                        st.error("⚠️ Potential Phishing Email")
                    else:
                        st.success("✅ Classified as Safe")

                with col2:

                    st.metric(
                        "Phishing Probability",
                        f"{phishing_probability:.2f}%"
                    )

                st.progress(
                    min(max(phishing_probability / 100, 0.0), 1.0)
                )

                if prediction_label == "Phishing":

                    st.warning(
                        "The ML model identified suspicious patterns "
                        "in the email content. Further investigation "
                        "is recommended."
                    )

                else:

                    st.info(
                        "The ML model classified this email as Safe. "
                        "This does not guarantee that the email is genuine."
                    )

                st.caption(
                    "Classification uses email body text with TF-IDF "
                    "and Logistic Regression. Headers, URLs and "
                    "attachments are not included in this prediction."
                )

            else:

                st.warning("Email body is empty. AI classification cannot be performed.")

            st.divider()

            # URL EXTRACTION

            st.subheader("Extracted URLs")

            if urls:

                for url in urls:
                    st.code(url)

            else:

                st.info("No URLs were found.")

            st.divider()

            # URL ANALYSIS

            st.subheader("🔗 URL Threat Analysis")

            if urls:

                for url in urls:

                    analysis = analyze_url(url)

                    url_risk_score = max(
                        url_risk_score,
                        analysis["risk_score"]
                    )

                    st.code(url)

                    col1, col2 = st.columns(2)

                    with col1:

                        st.metric(
                            "URL Risk Score",
                            f'{analysis["risk_score"]}/100'
                        )

                    with col2:

                        if analysis["risk_level"] == "High":
                            st.error("🔴 High Risk")

                        elif analysis["risk_level"] == "Medium":
                            st.warning("🟠 Medium Risk")

                        else:
                            st.success("🟢 Low Risk")

                    if analysis["indicators"]:

                        for indicator in analysis["indicators"]:
                            st.write(f"• {indicator}")

                    else:

                        st.info("No suspicious URL patterns detected.")

                    st.divider()

            else:

                st.info("No URLs were found in this email.")

            # HEADER EVIDENCE

            st.subheader("Email Header Evidence")

            with st.expander("View Received headers"):

                received_headers = details.get("Received", [])

                if received_headers:

                    for item in received_headers:
                        st.text(item)

                else:

                    st.info("No Received headers found.")

            with st.expander("View Authentication Results"):

                st.text(
                    details.get(
                        "Authentication-Results",
                        "Not available"
                    )
                )

            # HEADER ANALYSIS

            st.subheader("🛡️ Header Security Analysis")

            header_analysis = analyze_headers(details)

            col1, col2 = st.columns(2)

            with col1:

                st.metric(
                    "Header Risk Score",
                    f'{header_analysis["risk_score"]}/100'
                )

            with col2:

                if header_analysis["risk_level"] == "High":
                    st.error("🔴 High Risk")

                elif header_analysis["risk_level"] == "Medium":
                    st.warning("🟠 Medium Risk")

                else:
                    st.success("🟢 Low Risk")

            st.write("**Security Checks**")

            for check, status in header_analysis["checks"].items():
                st.write(f"• **{check}:** {status}")

            for indicator in header_analysis["indicators"]:
                st.warning(indicator)

            st.divider()

            # ATTACHMENTS

            st.subheader("Attachment Information")

            if attachments:

                for attachment in attachments:

                    filename = attachment.get(
                        "Filename",
                        attachment.get("filename", "Unknown")
                    )

                    content_type = attachment.get(
                        "Content Type",
                        attachment.get("content_type", "Unknown")
                    )

                    size = attachment.get(
                        "Size (bytes)",
                        attachment.get(
                            "size",
                            attachment.get("byte_size", "Unknown")
                        )
                    )

                    st.write("**Filename:**", filename)
                    st.write("**Content Type:**", content_type)
                    st.write("**File Size:**", size)

                    st.divider()

            else:

                st.info("No attachments found.")

            # DIGITAL EVIDENCE

            st.subheader("Digital Evidence")

            st.code(file_hash)

            st.caption(
                "SHA-256 file hash generated from the uploaded email."
            )

            # SAVE INVESTIGATION

            st.divider()

            st.subheader("💾 Save Investigation")

            if st.button("Save Investigation Case"):

                case_id = "MS-" + uuid.uuid4().hex[:8].upper()

                investigation_data = {
                    "case_id": case_id,
                    "filename": uploaded_file.name,
                    "sender": details.get("Sender"),
                    "receiver": details.get("Receiver"),
                    "subject": details.get("Subject"),
                    "email_hash": file_hash,
                    "ml_classification": prediction_label,
                    "phishing_probability": phishing_probability,
                    "url_risk_score": url_risk_score,
                    "header_risk_score": header_analysis["risk_score"]
                }

                try:

                    save_investigation(investigation_data)

                    st.success("Investigation saved successfully!")

                    st.write("**Generated Case ID:**")
                    st.code(case_id)

                except Exception as save_error:

                    st.error("Unable to save investigation.")
                    st.code(str(save_error))

        except Exception as error:

            st.error("Unable to analyse this email.")
            st.code(str(error))

    else:

        st.info("Waiting for an email file to be uploaded.")


# ==========================================
# AI INTELLIGENCE
# ==========================================

elif page == "AI Intelligence":

    st.title("🤖 AI Intelligence Centre")

    st.caption(
        "Machine learning classification statistics "
        "from saved email investigations."
    )

    if all_cases:

        total = len(all_cases)

        phishing = sum(
            1 for c in all_cases
            if c.get("ml_classification") == "Phishing"
        )

        safe = sum(
            1 for c in all_cases
            if c.get("ml_classification") == "Safe"
        )

        probabilities = [
            safe_number(c.get("phishing_probability"))
            for c in all_cases
            if c.get("ml_classification") in ["Safe", "Phishing"]
        ]

        average_probability = (
            sum(probabilities) / len(probabilities)
            if probabilities else 0
        )

        col1, col2, col3 = st.columns(3)

        col1.metric("Total Analysed", total)
        col2.metric("Phishing Classified", phishing)
        col3.metric("Safe Classified", safe)

        st.divider()

        st.subheader("Classification Distribution")

        st.bar_chart({
            "Cases": {
                "Phishing": phishing,
                "Safe": safe
            }
        })

        st.subheader("Phishing Probability Overview")

        st.metric(
            "Average Phishing Probability",
            f"{average_probability:.2f}%"
        )

        st.progress(
            min(max(average_probability / 100, 0.0), 1.0)
        )

        st.subheader("Individual AI Results")

        st.dataframe(
            [
                {
                    "Case ID": c.get("case_id"),
                    "Classification": c.get("ml_classification"),
                    "Phishing Probability": c.get("phishing_probability")
                }
                for c in all_cases
            ],
            use_container_width=True
        )

        st.info(
            "These statistics describe the saved model predictions. "
            "They are not independent model accuracy measurements."
        )

    else:

        st.info(
            "No saved AI predictions are available yet. "
            "Complete an email investigation first."
        )


# ==========================================
# DIGITAL FORENSICS
# ==========================================

elif page == "Digital Forensics":

    st.title("🔬 Digital Forensics Centre")

    st.caption(
        "Review stored email evidence and investigation metadata."
    )

    if all_cases:

        st.metric("Available Evidence Records", len(all_cases))

        st.subheader("Evidence Register")

        st.dataframe(
            [
                {
                    "Case ID": c.get("case_id"),
                    "Filename": c.get("filename"),
                    "SHA-256": c.get("email_hash"),
                    "Investigation Date": c.get("investigation_date")
                }
                for c in all_cases
            ],
            use_container_width=True
        )

        st.divider()

        st.subheader("Inspect Evidence Record")

        case_ids = [c["case_id"] for c in all_cases]

        selected_case = st.selectbox(
            "Select Case ID",
            case_ids,
            key="forensic_case"
        )

        record = next(
            c for c in all_cases
            if c["case_id"] == selected_case
        )

        st.write("**File Name**")
        st.write(record.get("filename"))

        st.write("**SHA-256 Hash**")
        st.code(record.get("email_hash") or "Not available")

        st.write("**Sender**")
        st.write(record.get("sender") or "Not available")

        st.write("**Receiver**")
        st.write(record.get("receiver") or "Not available")

        st.write("**Subject**")
        st.write(record.get("subject") or "Not available")

        st.write("**Investigation Date**")
        st.write(record.get("investigation_date") or "Not available")

        st.write("**ML Classification**")
        st.write(record.get("ml_classification") or "Not available")

        st.write("**URL Risk Score**")
        st.write(f'{record.get("url_risk_score")}/100')

        st.write("**Header Risk Score**")
        st.write(f'{record.get("header_risk_score")}/100')

        st.info(
            "This page displays evidence stored during investigation. "
            "It does not independently verify the authenticity of "
            "the original email or prove chain of custody."
        )

    else:

        st.info("No forensic evidence records are available.")


# ==========================================
# THREAT GRAPH
# ==========================================

elif page == "Threat Graph":

    st.title("🕸️ Threat Relationship Graph")

    st.caption(
        "Visual representation of sender, receiver and saved "
        "investigation case relationships."
    )

    if all_cases:

        st.metric("Cases Represented", len(all_cases))

        selected_cases = st.multiselect(
            "Select cases to display",
            [c["case_id"] for c in all_cases],
            default=[c["case_id"] for c in all_cases[:10]]
        )

        if selected_cases:

            dot = """
            digraph MailSentinel {
                rankdir=LR;
                graph [
                    bgcolor="#080f1e",
                    fontcolor="white",
                    label="MailSentinel AI - Investigation Relationships",
                    labelloc="t"
                ];
                node [
                    style="filled",
                    fontcolor="white",
                    color="#29466e"
                ];
                edge [color="#5c83b5"];
            """

            for case in all_cases:

                if case["case_id"] not in selected_cases:
                    continue

                case_id = case["case_id"]

                sender = case.get("sender") or "Unknown sender"
                receiver = case.get("receiver") or "Unknown receiver"

                sender_node = "sender_" + case_id
                receiver_node = "receiver_" + case_id
                case_node = "case_" + case_id

                dot += (
                    f'{json.dumps(sender_node)} '
                    f'[label={json.dumps(sender)}, shape=ellipse, fillcolor="#1769a8"];\n'
                )

                dot += (
                    f'{json.dumps(receiver_node)} '
                    f'[label={json.dumps(receiver)}, shape=ellipse, fillcolor="#1769a8"];\n'
                )

                dot += (
                    f'{json.dumps(case_node)} '
                    f'[label={json.dumps(case_id)}, shape=box, fillcolor="#7b3fb2"];\n'
                )

                dot += (
                    f'{json.dumps(sender_node)} -> '
                    f'{json.dumps(case_node)};\n'
                )

                dot += (
                    f'{json.dumps(case_node)} -> '
                    f'{json.dumps(receiver_node)};\n'
                )

            dot += "\n}"

            st.graphviz_chart(dot, use_container_width=True)

            st.caption(
                "Edges represent sender-to-case-to-receiver relationships "
                "extracted from saved records. They do not prove that "
                "the sender and receiver are connected in a real threat network."
            )

        else:

            st.info("Select at least one case to display the graph.")

    else:

        st.info(
            "No saved investigation records are available "
            "to construct the relationship graph."
        )


# ==========================================
# CASE HISTORY
# ==========================================

elif page == "Case History":

    st.title("📁 Case History")

    if all_cases:

        st.success(
            f"{len(all_cases)} investigation case(s) found."
        )

        st.dataframe(
            [
                {
                    "Case ID": c.get("case_id"),
                    "Filename": c.get("filename"),
                    "Sender": c.get("sender"),
                    "Subject": c.get("subject"),
                    "ML Classification": c.get("ml_classification"),
                    "Phishing Probability": c.get("phishing_probability"),
                    "URL Risk Score": c.get("url_risk_score"),
                    "Header Risk Score": c.get("header_risk_score"),
                    "Investigation Date": c.get("investigation_date")
                }
                for c in all_cases
            ],
            use_container_width=True
        )

        st.subheader("View Investigation Details")

        case_ids = [c["case_id"] for c in all_cases]

        selected_case = st.selectbox(
            "Select a Case ID",
            case_ids,
            key="history_case"
        )

        selected_record = next(
            c for c in all_cases
            if c["case_id"] == selected_case
        )

        st.json(selected_record)

    else:

        st.info("No saved investigation cases found.")


# ==========================================
# REPORTS CENTRE
# ==========================================

elif page == "Reports Centre":

    st.title("📄 Reports Centre")

    st.caption(
        "Generate downloadable reports from saved investigations."
    )

    if all_cases:

        st.metric("Available Investigation Reports", len(all_cases))

        st.subheader("Export All Investigation Records")

        csv_data = create_csv(all_cases)

        st.download_button(
            label="⬇️ Download All Cases (CSV)",
            data=csv_data,
            file_name="mailsentinel_investigations.csv",
            mime="text/csv"
        )

        st.divider()

        st.subheader("Generate Individual Case Report")

        case_ids = [c["case_id"] for c in all_cases]

        selected_case = st.selectbox(
            "Select Investigation Case",
            case_ids,
            key="report_case"
        )

        selected_record = next(
            c for c in all_cases
            if c["case_id"] == selected_case
        )

        report_text = create_case_report(selected_record)

        with st.expander("Preview Investigation Report"):

            st.text(report_text)

        st.download_button(
            label="⬇️ Download Case Report (TXT)",
            data=report_text,
            file_name=f"{selected_case}_report.txt",
            mime="text/plain"
        )

        st.info(
            "Reports are generated from saved database records. "
            "They contain the results recorded during the original "
            "investigation."
        )

    else:

        st.info(
            "No saved investigations are available. "
            "Upload and save an email before generating reports."
        )
