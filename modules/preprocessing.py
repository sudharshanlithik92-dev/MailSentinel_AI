
import re
import html


def preprocess_email(text):

    if not isinstance(text, str):
        return ""

    # Decode HTML entities
    text = html.unescape(text)

    # Convert text to lowercase
    text = text.lower()

    # Remove extra spaces and newlines
    text = re.sub(r'\s+', ' ', text)

    # Remove unwanted control characters
    text = re.sub(r'[\x00-\x08\x0b-\x1f\x7f]', '', text)

    return text.strip()
