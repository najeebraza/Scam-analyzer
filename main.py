import re
from ai_analyzer import analyze_with_ai
from url_analyzer import investigate_urls
from risk_engine import calculate_final_score, get_risk_level


# ==========================================
# 1. DETECT SUSPICIOUS WORDS
# ==========================================

def detect_suspicious_words(message):

    suspicious_words = {
        "urgent": 8,
        "immediately": 8,
        "won": 15,
        "prize": 15,
        "reward": 12,
        "click": 10,
        "password": 20,
        "otp": 20,
        "pin": 20,
        "cvv": 20,
        "bank": 8,
        "verify": 10,
        "blocked": 12,
        "account": 5
    }

    score = 0
    reasons = []

    for word, points in suspicious_words.items():

        if word in message:
            score += points
            reasons.append(
                "Suspicious word detected: " + word
            )

    return score, reasons


# ==========================================
# 2. DETECT URGENCY / THREATS
# ==========================================

def detect_urgency(message):

    urgency_patterns = [
        "act now",
        "act immediately",
        "within 10 minutes",
        "within 30 minutes",
        "account will be blocked",
        "account will be closed",
        "last warning",
        "final warning",
        "do it now",
        "respond immediately"
    ]

    for pattern in urgency_patterns:

        if pattern in message:
            return 15, [
                "⏰ Urgency or threat detected"
            ]

    return 0, []


# ==========================================
# 3. DETECT SENSITIVE INFORMATION REQUEST
# ==========================================

def detect_sensitive_requests(message):

    sensitive_patterns = [
        "send your otp",
        "share your otp",
        "give me your otp",
        "enter your otp",
        "send your password",
        "share your password",
        "send your pin",
        "share your pin",
        "enter your cvv",
        "share your cvv"
    ]

    for pattern in sensitive_patterns:

        if pattern in message:
            return 25, [
                "🔐 Sensitive information request detected"
            ]

    return 0, []


# ==========================================
# 4. DETECT FINANCIAL MANIPULATION
# ==========================================

def detect_financial_scam(message):

    financial_patterns = [
        "send money",
        "transfer money",
        "pay to receive",
        "pay a fee",
        "processing fee",
        "claim your prize",
        "receive your reward",
        "pay now",
        "make a payment"
    ]

    for pattern in financial_patterns:

        if pattern in message:
            return 20, [
                "💰 Possible financial manipulation detected"
            ]

    return 0, []


# ==========================================
# 5. DETECT IMPERSONATION
# ==========================================

def detect_impersonation(message):

    organizations = [
        "sbi",
        "hdfc",
        "icici",
        "axis bank",
        "income tax",
        "amazon",
        "flipkart",
        "paytm",
        "phonepe",
        "google",
        "microsoft"
    ]

    for organization in organizations:

        if organization in message:

            return 15, [
                "🎭 Possible organization impersonation detected: "
                + organization
            ]

    return 0, []


# ==========================================
# 6. DETECT URLS
# ==========================================

def detect_urls(message):

    url_pattern = r"https?://\S+|www\.\S+"

    urls = re.findall(url_pattern, message)

    if urls:

        return 20, [
            "🔗 Link detected"
        ]

    return 0, []


# ==========================================
# 7. DETECT PHONE NUMBERS
# ==========================================

def detect_phone_numbers(message):

    phone_pattern = r"\b\d{10}\b"

    numbers = re.findall(
        phone_pattern,
        message
    )

    if numbers:

        return 10, [
            "📱 Phone number detected"
        ]

    return 0, []


# ==========================================
# 8. DETECT EMAIL
# ==========================================

def detect_emails(message):

    email_pattern = (
        r"\b[A-Za-z0-9._%+-]+"
        r"@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
    )

    emails = re.findall(
        email_pattern,
        message
    )

    if emails:

        return 10, [
            "📧 Email address detected"
        ]

    return 0, []


# ==========================================
# 9. DETECT MONEY
# ==========================================

def detect_money(message):

    money_pattern = r"(₹|rs\.?|inr|\$)\s?\d+"

    money = re.findall(
        money_pattern,
        message
    )

    if money:

        return 10, [
            "💰 Money amount detected"
        ]

    return 0, []


# ==========================================
# 10. MAIN ANALYZER
# ==========================================

def analyze_message(message):

    score = 0
    reasons = []

    detectors = [
        detect_suspicious_words,
        detect_urgency,
        detect_sensitive_requests,
        detect_financial_scam,
        detect_impersonation,
        detect_urls,
        detect_phone_numbers,
        detect_emails,
        detect_money
    ]

    for detector in detectors:

        points, detected = detector(message)

        score += points
        reasons.extend(detected)

    if score > 100:
        score = 100

    return score, reasons


# ==========================================
# 11. DISPLAY REPORT
# ==========================================

def display_report(score, reasons):

    print("\n")
    print("==========================================")
    print("       🕵️ SCAM INVESTIGATION REPORT")
    print("==========================================")

    print("\nRISK SCORE:", score, "/ 100")

    if score >= 60:

        print("RISK LEVEL: 🚨 HIGH RISK")

    elif score >= 30:

        print("RISK LEVEL: ⚠️ MEDIUM RISK")

    else:

        print("RISK LEVEL: ✅ LOW RISK")

    print("\n🔍 DETECTED INDICATORS")
    print("------------------------------------------")

    if reasons:

        for reason in reasons:
            print(reason)

    else:

        print("No major warning signs detected.")

    print("\n🛡️ RECOMMENDATION")
    print("------------------------------------------")

    if score >= 60:

        print("Do NOT click links.")
        print("Do NOT share OTPs, passwords or PINs.")
        print("Verify the message through the organization's")
        print("official website or application.")

    elif score >= 30:

        print("Be careful before responding.")
        print("Verify the sender and any links.")

    else:

        print("No major warning signs were detected.")
        print("Still avoid sharing sensitive information.")


# ==========================================
# 12. PROGRAM START
# ==========================================

if __name__ == "__main__":
    print("==========================================")
    print("       🕵️ DIGITAL SCAM INVESTIGATOR")
    print("==========================================")

    # 1. Get Input
    raw_message = input("\nEnter a suspicious message: ")
    message = raw_message.lower()

    # 2. Run Local Engines
    score, reasons = analyze_message(message)
    url_results = investigate_urls(raw_message)

    final_score = calculate_final_score(score, url_results)
    risk_level = get_risk_level(final_score)

    # 3. Display Main Report
    display_report(final_score, reasons)

    # 4. Display Local URL Investigation
    print("\n🔗 URL INVESTIGATION")
    print("------------------------------------------")
    if url_results:
        for result in url_results:
            print("\nURL:", result["url"])
            print("Domain:", result["domain"])
            print("URL Risk Score:", result["score"], "/ 100")
            
            if result["reasons"]:
                for reason in result["reasons"]:
                    print(reason)
            else:
                print("No obvious URL problems detected.")
    else:
        print("No URLs found.")

    # 5. Display AI Analysis
    ai_result = analyze_with_ai(message)
    print("\n🤖 AI ANALYSIS")
    print("------------------------------------------")
    print(ai_result)