from flask import Flask, render_template, request, jsonify
import json
from main import analyze_message
from url_analyzer import investigate_urls
from risk_engine import calculate_final_score, get_risk_level
from threat_intel import check_url_virustotal
from ai_analyzer import analyze_with_ai

# ADD THIS NEW IMPORT RIGHT HERE:
from database import save_investigation, get_recent_investigations

app = Flask(__name__)

@app.route('/')
def home():
    return render_template('index.html')

@app.route('/analyze', methods=['POST'])
def analyze():
    data = request.json
    message = data.get("message", "")
    raw_message = message 
    lower_message = message.lower()
    
    # 1. Rules
    score, reasons = analyze_message(lower_message)
    
    # 2. URLs
    url_results = investigate_urls(raw_message)
    
    # 3. Final Score
    final_score = calculate_final_score(score, url_results)
    risk_level = get_risk_level(final_score)
    
    # 4. Threat Intel (VirusTotal)
    vt_results = []
    if url_results:
        for r in url_results:
            vt_data = check_url_virustotal(r["url"])
            vt_results.append({"url": r["url"], "data": vt_data})
            
    # 5. AI Analysis
    ai_raw = analyze_with_ai(lower_message)
    try:
        ai_data = json.loads(ai_raw)
    except:
        ai_data = {"error": "AI response was not valid JSON", "raw": ai_raw}
        
    # ADD THE SAVE FUNCTION RIGHT HERE:
    save_investigation(raw_message, risk_level, final_score, ai_data)
        
    # Send everything to the frontend
    return jsonify({
        "final_score": final_score,
        "risk_level": risk_level,
        "reasons": reasons,
        "urls": url_results,
        "virustotal": vt_results,
        "ai": ai_data
    })

if __name__ == '__main__':
    app.run(debug=True)