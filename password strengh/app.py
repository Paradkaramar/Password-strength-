from __future__ import annotations

import io
import math
import re
from dataclasses import dataclass, asdict
from datetime import datetime
from typing import List, Tuple

from flask import Flask, jsonify, request, render_template
from flask.helpers import send_file

from reportlab.lib.pagesizes import letter  # type: ignore[import-untyped]
from reportlab.pdfgen import canvas  # type: ignore[import-untyped]

app = Flask(__name__)


COMMON_PASSWORDS = {
    "123456",
    "password",
    "qwerty",
}


@dataclass
class AnalysisResult:
    password_length: int
    has_uppercase: bool
    has_lowercase: bool
    has_numbers: bool
    has_special: bool
    is_common_password: bool
    entropy_bits: float
    strength_score: int  # 0-100
    strength_level: str
    recommendations: List[str]


def _classify_password(pw: str) -> Tuple[bool, bool, bool, bool]:
    has_upper = bool(re.search(r"[A-Z]", pw))
    has_lower = bool(re.search(r"[a-z]", pw))
    has_number = bool(re.search(r"[0-9]", pw))
    has_special = bool(re.search(r"[^A-Za-z0-9]", pw))
    return has_upper, has_lower, has_number, has_special


def _estimate_entropy_bits(pw: str) -> float:
    # Shannon-style approximation based on character pool size.
    if not pw:
        return 0.0

    pool = 0
    if re.search(r"[a-z]", pw):
        pool += 26
    if re.search(r"[A-Z]", pw):
        pool += 26
    if re.search(r"[0-9]", pw):
        pool += 10
    if re.search(r"[^A-Za-z0-9]", pw):
        pool += 33  # rough special character bucket

    if pool <= 1:
        return 0.0

    # Basic log2(pool^len) = len * log2(pool)
    return len(pw) * math.log2(pool)


def _strength_from_features(
    length: int,
    has_upper: bool,
    has_lower: bool,
    has_number: bool,
    has_special: bool,
    entropy_bits: float,
    is_common: bool,
) -> Tuple[int, str, List[str]]:
    # Recommendations
    recs: List[str] = []

    if not has_upper:
        recs.append("Add uppercase letters")
    if not has_lower:
        recs.append("Add lowercase letters")
    if not has_number:
        recs.append("Add numbers")
    if not has_special:
        recs.append("Add special characters")
    if length < 12:
        recs.append("Increase length")

    # Score composition (heuristic, tuned for reasonable UX)
    score = 0.0

    # Length: up to 40 points
    if length <= 0:
        score += 0
    elif length < 6:
        score += (length / 6) * 20
    elif length < 12:
        score += 20 + ((length - 6) / 6) * 20
    else:
        score += 40

    # Character variety: up to 40 points
    variety = sum([has_upper, has_lower, has_number, has_special])
    score += (variety / 4) * 40

    # Entropy: up to 20 points (map entropy 0..~80 bits to 0..20)
    score += min(20.0, max(0.0, (entropy_bits / 80.0) * 20.0))

    # Penalize common passwords heavily
    if is_common:
        score = score * 0.25

    score_int = max(0, min(100, round(score)))

    # Strength level thresholds
    if score_int < 20:
        level = "Very Weak"
    elif score_int < 40:
        level = "Weak"
    elif score_int < 60:
        level = "Medium"
    elif score_int < 80:
        level = "Strong"
    else:
        level = "Very Strong"

    # Keep recommendations concise: no duplicates, cap
    dedup: List[str] = []
    for r in recs:
        if r not in dedup:
            dedup.append(r)
    if is_common and "Use a different password" not in dedup:
        dedup.insert(0, "Use a different password")

    return score_int, level, dedup[:6]


def analyze_password(pw: str) -> AnalysisResult:
    pw = pw or ""
    length = len(pw)
    has_upper, has_lower, has_number, has_special = _classify_password(pw)
    is_common = pw.lower() in COMMON_PASSWORDS
    entropy_bits = _estimate_entropy_bits(pw)

    score, level, recs = _strength_from_features(
        length=length,
        has_upper=has_upper,
        has_lower=has_lower,
        has_number=has_number,
        has_special=has_special,
        entropy_bits=entropy_bits,
        is_common=is_common,
    )

    return AnalysisResult(
        password_length=length,
        has_uppercase=has_upper,
        has_lowercase=has_lower,
        has_numbers=has_number,
        has_special=has_special,
        is_common_password=is_common,
        entropy_bits=round(entropy_bits, 2),
        strength_score=score,
        strength_level=level,
        recommendations=recs,
    )


@app.get("/")
def index():
    return render_template("index.html")


@app.post("/api/analyze")
def api_analyze():
    data = request.get_json(silent=True) or {}
    pw = data.get("password", "")

    result = analyze_password(pw)

    # Also provide a normalized breakdown for graph/UX.
    breakdown = {
        "length": min(40, max(0, (result.password_length / 12) * 40 if result.password_length else 0)),
        "variety": (sum([
            result.has_uppercase,
            result.has_lowercase,
            result.has_numbers,
            result.has_special,
        ]) / 4) * 40,
        "entropy": min(20, max(0, (result.entropy_bits / 80.0) * 20.0)),
    }

    return jsonify({
        "result": asdict(result),
        "breakdown": {k: round(v, 1) for k, v in breakdown.items()},
    })


@app.post("/api/report")
def api_report():
    data = request.get_json(silent=True) or {}
    pw = data.get("password", "")

    result = analyze_password(pw)

    # Build a simple PDF using reportlab
    buffer = io.BytesIO()
    c = canvas.Canvas(buffer, pagesize=letter)
    width, height = letter

    y = height - 50
    c.setFont("Helvetica-Bold", 16)
    c.drawString(50, y, "Password Security Report")

    y -= 25
    c.setFont("Helvetica", 10)
    c.drawString(50, y, f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")

    y -= 35
    c.setFont("Helvetica-Bold", 12)
    c.drawString(50, y, "Analysis")

    y -= 18
    c.setFont("Helvetica", 10)

    lines = [
        f"Strength Score: {result.strength_score}%",
        f"Strength Level: {result.strength_level}",
        f"Entropy (bits): {result.entropy_bits}",
        f"Length: {result.password_length}",
        f"Contains Uppercase: {'Yes' if result.has_uppercase else 'No'}",
        f"Contains Lowercase: {'Yes' if result.has_lowercase else 'No'}",
        f"Contains Numbers: {'Yes' if result.has_numbers else 'No'}",
        f"Contains Special Characters: {'Yes' if result.has_special else 'No'}",
        f"Common Password: {'Yes' if result.is_common_password else 'No'}",
    ]

    for line in lines:
        c.drawString(50, y, line)
        y -= 14

    y -= 10
    c.setFont("Helvetica-Bold", 12)
    c.drawString(50, y, "Recommendations")

    y -= 18
    c.setFont("Helvetica", 10)

    if result.recommendations:
        for rec in result.recommendations:
            c.drawString(50, y, f"- {rec}")
            y -= 14
            if y < 80:
                c.showPage()
                y = height - 50
                c.setFont("Helvetica", 10)
    else:
        c.drawString(50, y, "- No recommendations")

    c.showPage()
    c.save()

    buffer.seek(0)

    return send_file(
        buffer,
        as_attachment=True,
        download_name="password_security_report.pdf",
        mimetype="application/pdf",
    )


if __name__ == "__main__":
    # For local dev
    app.run(debug=True)

