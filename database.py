import sqlite3
import json
from datetime import datetime

def init_db():
    conn = sqlite3.connect('scams.db')
    c = conn.cursor()
    c.execute('''
        CREATE TABLE IF NOT EXISTS investigations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            message TEXT,
            risk_level TEXT,
            score INTEGER,
            ai_type TEXT
        )
    ''')
    conn.commit()
    conn.close()

def save_investigation(message, risk_level, score, ai_data):
    conn = sqlite3.connect('scams.db')
    c = conn.cursor()
    
    # Extract the scam type if AI was successful, otherwise log as Unknown
    ai_type = ai_data.get("scam_type", "Unknown") if isinstance(ai_data, dict) else "Error"
    
    c.execute('''
        INSERT INTO investigations (timestamp, message, risk_level, score, ai_type)
        VALUES (?, ?, ?, ?, ?)
    ''', (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), message, risk_level, score, ai_type))
    
    conn.commit()
    conn.close()

def get_recent_investigations():
    conn = sqlite3.connect('scams.db')
    c = conn.cursor()
    c.execute('SELECT timestamp, risk_level, score, ai_type FROM investigations ORDER BY id DESC LIMIT 5')
    rows = c.fetchall()
    conn.close()
    
    return [{"time": r[0], "risk": r[1], "score": r[2], "type": r[3]} for r in rows]

# Initialize the database the first time this file is imported
init_db()