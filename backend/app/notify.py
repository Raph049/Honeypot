import os
import smtplib
from email.message import EmailMessage
import requests

SLACK_WEBHOOK = os.environ.get("SLACK_WEBHOOK", "")
SMTP_HOST = os.environ.get("SMTP_HOST", "")
SMTP_PORT = int(os.environ.get("SMTP_PORT", "587"))
SMTP_USER = os.environ.get("SMTP_USER", "")
SMTP_PASS = os.environ.get("SMTP_PASS", "")
EMAIL_TO = os.environ.get("EMAIL_TO", "")
EMAIL_FROM = os.environ.get("EMAIL_FROM", SMTP_USER or "honeypot@example.com")


def notify_slack(text: str) -> None:
	if not SLACK_WEBHOOK:
		return
	try:
		requests.post(SLACK_WEBHOOK, json={"text": text}, timeout=3)
	except Exception:
		pass


def notify_email(subject: str, body: str) -> None:
	if not (SMTP_HOST and EMAIL_TO):
		return
	try:
		msg = EmailMessage()
		msg["From"] = EMAIL_FROM
		msg["To"] = EMAIL_TO
		msg["Subject"] = subject
		msg.set_content(body)
		with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=5) as s:
			if SMTP_USER:
				s.starttls()
				s.login(SMTP_USER, SMTP_PASS)
			s.send_message(msg)
	except Exception:
		pass
