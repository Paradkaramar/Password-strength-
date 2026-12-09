# Password Strength Analyzer

A web app (HTML/CSS/JS + Bootstrap) with a Flask backend that analyzes password strength.

## Features
- Strength score (0–100%)
- Detect length, uppercase, lowercase, numbers, special characters
- Checks common passwords (123456, password, qwerty)
- Entropy estimation
- Strength levels: Very Weak → Very Strong
- Recommendations
- Password visibility toggle
- Strength meter graph
- Download security report (PDF)

## Setup & Run (Flask)

1. Create a virtual environment:
   ```bash
   python -m venv .venv
   ```

2. Activate it:
   - Windows (cmd):
     ```bat
     .venv\Scripts\activate
     ```

3. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```

4. Run the server:
   ```bash
   python app.py
   ```

5. Open in browser:
   - http://127.0.0.1:5000

## Project Structure
- `app.py` - Flask backend
- `requirements.txt` - Python dependencies
- `templates/index.html` - Frontend UI
- `static/` - CSS/JS assets

