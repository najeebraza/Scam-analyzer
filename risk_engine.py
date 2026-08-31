def calculate_final_score(rule_score, url_results):

    # Start with the rule-based score
    final_score = rule_score

    # Add URL risk
    for result in url_results:
        final_score += result["score"]

    # Maximum score
    if final_score > 100:
        final_score = 100

    return final_score


def get_risk_level(score):

    if score >= 70:
        return "HIGH"

    elif score >= 40:
        return "MEDIUM"

    else:
        return "LOW"