"""PhishLens: Arabic/English phishing URL and message analyzer.

Offline, deterministic heuristics. Nothing is fetched, resolved, or
looked up: a URL or message goes in, a 0-100 risk score with named
evidence comes out.
"""

from .models import Evidence, Report
from .text_analyzer import analyze_text, extract_urls
from .url_analyzer import analyze_url

__version__ = "1.0.0"

__all__ = [
    "Evidence",
    "Report",
    "analyze_text",
    "analyze_url",
    "extract_urls",
    "__version__",
]
