"""High-cyclomatic-complexity fixture for Radon benchmarking."""


def evaluate_transaction_risk(user, tx, country, device):
    """Score payment transaction risk across multiple nested rules."""
    score = 0
    if user.get("is_new"):
        if tx.get("amount", 0) > 5000:
            score += 40
        elif tx.get("amount", 0) > 1000:
            score += 20
        else:
            score += 5
    if country not in ("IN", "US", "UK"):
        if tx.get("currency") == "USD":
            score += 25
        elif tx.get("currency") == "EUR":
            score += 20
        else:
            score += 15
    if device.get("vpn"):
        score += 30
    if device.get("rooted") or device.get("emulator"):
        score += 35
    if tx.get("hour", 12) < 5 or tx.get("hour", 12) > 23:
        score += 15
    if user.get("failed_logins", 0) > 3:
        score += 25
    if tx.get("chargebacks", 0) > 0:
        score += 45
    if score >= 80:
        return "BLOCK"
    if score >= 45:
        return "REVIEW"
    return "ALLOW"
