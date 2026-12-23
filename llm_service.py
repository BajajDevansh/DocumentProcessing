import os

from google import genai
from google.genai import types

DEFAULT_MODEL = "gemini-3.5-flash-lite"

REPORT_PROMPT = (
    "Analyze the attached PDF document and generate a clear, structured report "
    "with the following sections:\n"
    "1. Executive Summary\n"
    "2. Key Findings / Main Points\n"
    "3. Important Details (dates, figures, names, or obligations if present)\n"
    "4. Conclusion / Recommended Actions"
)


def generate_pdf_report(pdf_data: bytes | bytearray, filename: str = "document.pdf") -> str:
    """Process a PDF with the Gemini API and return a generated report."""
    api_key = "[ENCRYPTION_KEY]"
    if not api_key:
        raise RuntimeError("GEMINI_API_KEY environment variable is not set")

    model = os.getenv("GEMINI_MODEL", DEFAULT_MODEL)
    client = genai.Client(api_key=api_key)

    response = client.models.generate_content(
        model=model,
        contents=[
            types.Part.from_bytes(
                data=bytes(pdf_data),
                mime_type="application/pdf",
            ),
            f"{REPORT_PROMPT}\n\nDocument filename: {filename}",
        ],
    )

    if not response.text:
        raise RuntimeError("Gemini API returned an empty report")

    return response.text
