# AI-Incident-Response-Agent
# 🛡️ AI Incident Response Agent

An AI-powered cybersecurity incident analysis and threat intelligence platform designed to help identify, analyse and manage potential security incidents.

## 🚀 Features

- **AI Incident Analysis:** Analyses security incidents using the Groq AI API.
- **Threat Intelligence:** Extracts suspicious IP addresses, URLs and threat indicators.
- **VirusTotal Integration:** Checks available IP and URL reputation information.
- **Incident History:** Stores previous incident reports using SQLite.
- **Threat Scan History:** Maintains records of previous threat scans.
- **PDF Reports:** Generates downloadable incident analysis reports.
- **User Authentication:** Secure registration and login using bcrypt password hashing.
- **User Profile:** View account information and change passwords.
- **Security Dashboard:** Displays incident statistics and interactive charts.

## 🛠️ Technologies Used

- Python
- Streamlit
- Groq API
- VirusTotal API
- SQLite
- Pandas
- Plotly
- Bcrypt
- ReportLab

## 📂 Project Structure

```text
AI-Incident-Response-Agent/
│
├── app.py
├── ai_engine.py
├── auth.py
├── memory.py
├── pdf_generator.py
├── threat_intelligence.py
├── incident_analyzer.py
├── test_ai.py
├── requirements.txt
├── .env
├── .gitignore
└── README.md
```

## ⚙️ Installation

1. Clone the repository.
2. Create and activate a Python virtual environment.
3. Install dependencies:

```bash
pip install -r requirements.txt
```

4. Create a `.env` file and configure:

```text
GROQ_API_KEY=your_groq_api_key
VIRUSTOTAL_API_KEY=your_virustotal_api_key
```

5. Start the application:

```bash
streamlit run app.py
```

## 🔐 Security

API keys are stored in environment variables and should never be committed to GitHub.

Passwords are protected using bcrypt hashing.

## ⚠️ Disclaimer

This project is intended for educational and cybersecurity analysis purposes. AI-generated assessments and threat intelligence results should be verified before taking security-related actions.

## 👩‍💻 Project

**AI Incident Response Agent**

Developed using Python and AI-powered cybersecurity technologies.
