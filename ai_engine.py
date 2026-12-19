import os
import streamlit as st
from groq import Groq
from dotenv import load_dotenv

load_dotenv()

api_key = os.getenv("GROQ_API_KEY")

if not api_key:
    try:
        api_key = st.secrets["GROQ_API_KEY"]
    except (KeyError, FileNotFoundError):
        api_key = None

if not api_key:
    raise ValueError("Groq API key not configured.")

client = Groq(api_key=api_key)


def analyze_incident(incident):

    prompt = f"""
You are an expert Cybersecurity Incident Response Analyst.

Analyse this security incident:

{incident}

Your report MUST start with exactly these two lines:

ATTACK TYPE: [Choose one category]
SEVERITY: [Critical/High/Medium/Low]

Choose the attack type from:

1. Phishing
2. Brute Force Attack
3. Malware
4. Ransomware
5. Network Intrusion
6. Data Breach
7. Insider Threat
8. Credential Theft
9. Denial of Service (DoS)
10. Suspicious Activity
11. Other

Severity guidelines:

Critical:
Confirmed ransomware, major data breach or active system compromise.

High:
Malware infection, privilege compromise or serious suspicious activity.

Medium:
Suspicious login attempts or phishing attempts without confirmed compromise.

Low:
Minor security events with no evidence of compromise.

Provide the following sections:

1. Incident Summary
2. Attack Type Explanation
3. Severity Explanation
4. Possible Causes
5. Security Risks
6. Recommended Solutions
7. Prevention Measures

IMPORTANT:
- Do not invent missing incident details.
- Clearly distinguish confirmed facts from assumptions.
- Provide practical cybersecurity recommendations.
- Return the report in a clear and professional format.
"""

    response = client.chat.completions.create(
        model="openai/gpt-oss-120b",
        messages=[
            {
                "role": "system",
                "content": "You are a professional cybersecurity incident response analyst."
            },
            {
                "role": "user",
                "content": prompt
            }
        ],
        temperature=0.3
    )

    return response.choices[0].message.content