import os
import json
from dotenv import load_dotenv
from groq import Groq

load_dotenv()

api_key = os.getenv("GROQ_API_KEY")

client = Groq(api_key=api_key)


def analyze_with_ai(message):

    try:

        response = client.chat.completions.create(
            model="openai/gpt-oss-120b",

            messages=[
                {
                    "role": "system",
                    "content": """
You are a cybersecurity scam investigator.

Analyze the message carefully and determine whether
it may be a scam, phishing attempt, fraud attempt,
or legitimate message.

Return ONLY valid JSON.

Use exactly this structure:

{
    "scam_type": "Phishing",
    "risk_level": "HIGH",
    "confidence": 95,
    "tactics": [
        "Urgency",
        "Sensitive information request",
        "Suspicious link"
    ],
    "explanation": "Short explanation of why the message is suspicious.",
    "recommendation": "What the user should do."
}

Possible scam_type values include:

- Phishing
- Financial Scam
- Prize Scam
- Impersonation
- Account Scam
- Job Scam
- Delivery Scam
- Investment Scam
- Romance Scam
- Malware Scam
- Other
- Likely Legitimate

risk_level must be:

- LOW
- MEDIUM
- HIGH

confidence must be a number between 0 and 100.

Do not assume something is a scam simply because
it contains words such as bank, OTP, urgent or prize.

Consider the context of the entire message.

Do not claim 100% certainty.
"""
                },
                {
                    "role": "user",
                    "content": message
                }
            ],

            temperature=0.2
        )

        result = response.choices[0].message.content

        return result

    except Exception as error:

        return json.dumps({
            "error": str(error)
        })