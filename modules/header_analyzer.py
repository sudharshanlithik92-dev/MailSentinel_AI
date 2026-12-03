
def analyze_headers(details):
    """
    Performs basic email header security checks.
    These indicators are not proof of spoofing.
    """

    result = {
        "risk_score": 0,
        "risk_level": "Low",
        "indicators": [],
        "checks": {}
    }

    def clean_header(value):
        value = (value or "").strip().lower()

        if value in ["unavailable", "not available", "none", ""]:
            return ""

        return value

    sender = clean_header(details.get("Sender"))
    reply_to = clean_header(details.get("Reply-To"))
    return_path = clean_header(details.get("Return-Path"))
    auth_results = clean_header(
        details.get("Authentication-Results")
    )

    # Check 1: From and Reply-To
    if not reply_to:
        result["checks"]["From / Reply-To"] = "Reply-To unavailable"

    elif sender and sender != reply_to:
        result["risk_score"] += 25
        result["indicators"].append(
            "Sender and Reply-To addresses do not match"
        )
        result["checks"]["From / Reply-To"] = "Mismatch detected"

    else:
        result["checks"]["From / Reply-To"] = "No mismatch detected"

    # Check 2: From and Return-Path
    if not return_path:
        result["checks"]["Return-Path"] = "Return-Path unavailable"

    elif sender and sender != return_path:
        result["risk_score"] += 20
        result["indicators"].append(
            "Sender and Return-Path addresses do not match"
        )
        result["checks"]["Return-Path"] = "Mismatch detected"

    else:
        result["checks"]["Return-Path"] = "No mismatch detected"

    # Check 3: Authentication evidence
    if not auth_results:
        result["risk_score"] += 15
        result["indicators"].append(
            "Authentication-Results header is missing"
        )
        result["checks"]["Email Authentication"] = "Evidence unavailable"

    else:
        result["checks"]["Email Authentication"] = "Evidence present"

    # Determine risk level
    if result["risk_score"] >= 40:
        result["risk_level"] = "High"

    elif result["risk_score"] >= 20:
        result["risk_level"] = "Medium"

    return result
