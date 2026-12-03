
import re
import hashlib

from email import policy
from email.parser import BytesParser
from bs4 import BeautifulSoup


def extract_email(file_bytes):

    # Read original email
    message = BytesParser(
        policy=policy.default
    ).parsebytes(file_bytes)

    # Extract basic information
    details = {
        "Sender": str(message.get("From", "Unavailable")),
        "Receiver": str(message.get("To", "Unavailable")),
        "Subject": str(message.get("Subject", "No subject")),
        "Date": str(message.get("Date", "Unavailable")),
        "Reply-To": str(message.get("Reply-To", "Unavailable")),
        "Return-Path": str(message.get("Return-Path", "Unavailable")),
        "Message-ID": str(message.get("Message-ID", "Unavailable")),
        "Received": message.get_all("Received", []),
        "Authentication-Results": message.get_all(
            "Authentication-Results", []
        )
    }

    body_text = ""
    body_html = ""
    attachments = []

    # Extract email parts
    for part in message.walk():

        content_type = part.get_content_type()
        filename = part.get_filename()
        disposition = part.get_content_disposition()

        # Attachment metadata only
        if filename or disposition == "attachment":

            payload = part.get_payload(decode=True)

            attachments.append({
                "filename": filename or "Unnamed attachment",
                "content_type": content_type,
                "size": len(payload) if payload else 0
            })

            continue

        # Extract plain text
        if content_type == "text/plain":

            try:
                content = part.get_content()

                if isinstance(content, str):
                    body_text += content

            except Exception:
                pass

        # Extract HTML text
        elif content_type == "text/html":

            try:
                content = part.get_content()

                if isinstance(content, str):
                    body_html += content

            except Exception:
                pass

    # Use HTML as fallback if plain text is unavailable
    if not body_text and body_html:

        soup = BeautifulSoup(body_html, "html.parser")

        body_text = soup.get_text(
            separator=" ",
            strip=True
        )

    # Extract URLs from email text and HTML
    urls = re.findall(
        r'https?://[^\s<>"\']+',
        body_text + " " + body_html
    )

    if body_html:
        soup = BeautifulSoup(body_html, "html.parser")

        for tag in soup.find_all("a", href=True):
            urls.append(tag["href"])

    # Remove duplicate URLs
    urls = list(dict.fromkeys(urls))

    # Calculate original file hash
    file_hash = hashlib.sha256(
        file_bytes
    ).hexdigest()

    return {
        "details": details,
        "body": body_text,
        "urls": urls,
        "attachments": attachments,
        "sha256": file_hash
    }
