🛡️ PhishGuard – Phishing Website Detector

PhishGuard is a web-based phishing detection system that helps users identify potentially malicious websites before entering sensitive information.

The application analyzes website URLs using multiple security checks such as WHOIS lookup, HTTPS validation, heuristic analysis, and suspicious keyword detection to determine whether a website is safe or potentially fraudulent.

🌐 Live Demo

Access the deployed application:

CloudFront URL: https://d2gbpvzgv1piw3.cloudfront.net/

🚨 Problem Statement

Phishing attacks are one of the most common cybersecurity threats today.
Attackers create fake websites that mimic legitimate services to steal user credentials, financial information, and personal data.

Many users cannot easily differentiate between legitimate and malicious websites.
This project provides a simple tool to analyze URLs and detect phishing indicators in real time.

⚙️ How It Works

User Input
The user enters a website URL into the system.

Security Analysis
The backend performs multiple checks including:

WHOIS domain lookup

HTTPS security verification

Suspicious keyword detection

URL structure and heuristic analysis

Risk Evaluation
Based on the analysis, the system classifies the website as:

Result	Meaning
✅ Safe	Website appears legitimate
⚠️ Suspicious	Some phishing indicators detected
🚨 Warning	High probability of phishing

History Tracking
Previously scanned URLs are stored for user reference.

🧰 Technology Stack

Frontend

HTML

CSS

Jinja2 Templates

Backend

Python

Flask

Libraries

whois

requests

socket

ssl

re

concurrent.futures

☁️ Cloud Deployment

The application is deployed using AWS cloud services:

Amazon EC2 – Hosting the Flask backend

Amazon CloudFront – Secure global content delivery

This setup ensures reliable access and improved performance.

✨ Key Features

Real-time URL phishing detection

WHOIS domain analysis

HTTPS security validation

Suspicious keyword detection

Heuristic URL inspection

Scan history tracking

Cloud deployment with AWS

🔮 Future Improvements

AI-based phishing detection

Browser extension integration

Real-time phishing database updates

Community reporting system for suspicious URLs

👨‍💻 Author

Vaishnavi 

Cybersecurity Student
