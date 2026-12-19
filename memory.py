import sqlite3
import json
from datetime import datetime

DB_NAME = "incident_history.db"


# CREATE DATABASE

def create_database():

    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()

    # Existing incident table

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS incidents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            incident TEXT,
            severity TEXT,
            report TEXT,
            created_at TEXT
        )
    """)

    # Check existing columns

    cursor.execute("PRAGMA table_info(incidents)")

    columns = [
        column[1] for column in cursor.fetchall()
    ]

    # Add attack type safely

    if "attack_type" not in columns:

        cursor.execute("""
            ALTER TABLE incidents
            ADD COLUMN attack_type TEXT DEFAULT 'Unknown'
        """)

    # New threat scan history table

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS threat_scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scanned_text TEXT,
            ip_addresses TEXT,
            urls TEXT,
            threat_indicators TEXT,
            threat_level TEXT,
            recommendations TEXT,
            created_at TEXT
        )
    """)

    conn.commit()
    conn.close()


# SAVE INCIDENT

def save_incident(
    incident,
    severity,
    report,
    attack_type="Unknown"
):

    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()

    cursor.execute("""
        INSERT INTO incidents
        (incident, severity, report, created_at, attack_type)
        VALUES (?, ?, ?, ?, ?)
    """, (
        incident,
        severity,
        report,
        datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        attack_type
    ))

    conn.commit()
    conn.close()


# GET INCIDENTS

def get_incidents():

    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()

    cursor.execute("""
        SELECT
            id,
            incident,
            severity,
            report,
            created_at,
            attack_type
        FROM incidents
        ORDER BY id DESC
    """)

    data = cursor.fetchall()

    conn.close()

    return data


# SAVE THREAT SCAN

def save_threat_scan(scanned_text, results):

    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()

    cursor.execute("""
        INSERT INTO threat_scans (
            scanned_text,
            ip_addresses,
            urls,
            threat_indicators,
            threat_level,
            recommendations,
            created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?)
    """, (
        scanned_text,
        json.dumps(results["ip_addresses"]),
        json.dumps(results["urls"]),
        json.dumps(results["threat_indicators"]),
        results["threat_level"],
        json.dumps(results["recommendations"]),
        datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    ))

    conn.commit()
    conn.close()


# GET THREAT SCAN HISTORY

def get_threat_scans():

    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()

    cursor.execute("""
        SELECT
            id,
            scanned_text,
            ip_addresses,
            urls,
            threat_indicators,
            threat_level,
            recommendations,
            created_at
        FROM threat_scans
        ORDER BY id DESC
    """)

    data = cursor.fetchall()

    conn.close()

    return data