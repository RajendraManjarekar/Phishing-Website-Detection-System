# PhishGuard – Phishing Website Detection System

An educational Flask web application that checks submitted URLs for common warning indicators and explains its rule-based risk score.

## Features
- URL input and analysis
- Explainable checks for common URL warning signs
- Risk score and result category
- Local scan history stored in SQLite
- Cybersecurity awareness information page
- Responsive interface

## Requirements
- Python 3.9 or newer
- pip

## Setup on Windows

Open Command Prompt or the VS Code terminal in this project folder.

```bash
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
python app.py
```

Open the local address printed in the terminal (usually `http://127.0.0.1:5000`).

If `python` is not recognized, try using `py` instead:
```bash
py -m venv venv
py -m pip install -r requirements.txt
py app.py
```

## Project structure

```text
PhishingWebsiteDetection/
├── app.py
├── detector.py
├── requirements.txt
├── README.md
├── .gitignore
├── templates/
│   ├── base.html
│   ├── index.html
│   ├── history.html
│   └── about.html
└── static/
    ├── css/style.css
    └── js/app.js
```

## Important security and accuracy note
This is a learning project. It does not open submitted websites, fetch page contents, or check live threat-intelligence feeds. Its rules are simple indicators and can produce false positives and false negatives. A low score does not prove a website is safe. Do not enter passwords, payment details, or other sensitive information into suspicious websites.

For a production deployment, configure a strong random `SECRET_KEY`, disable Flask debug mode, add CSRF protection, apply rate limiting, and use a maintained threat-intelligence service.
