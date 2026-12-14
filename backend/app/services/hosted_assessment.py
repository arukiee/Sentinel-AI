"""Optional Groq assessment over indicator names and local guidance."""

import json
import logging
import os
from urllib.request import Request, urlopen

from backend.app.schemas.threat import Evidence, HostedAssessment


LOGGER = logging.getLogger(__name__)
SUPPORT = {
    "credential_phishing": {"Sensitive request"},
    "payment_fraud": {"Payment request"},
    "suspicious_link": {"HTTP URL", "IP address URL", "URL user information"},
    "inconclusive": set(),
}


def assess_with_groq(evidence: list[Evidence]) -> HostedAssessment | None:
    key = os.getenv("SENTINEL_GROQ_API_KEY")
    model = os.getenv("SENTINEL_GROQ_MODEL")
    if not key or not model or not evidence:
        return None
    # Only controlled indicator names and local guidance are sent to the provider.
    indicators = {item.indicator: item.guidance for item in evidence}
    request_body = {
        "model": model,
        "response_format": {"type": "json_object"},
        "messages": [
            {
                "role": "system",
                "content": (
                    "Choose one tentative hypothesis using only the supplied indicators and guidance. "
                    "Return a JSON object with hypothesis (credential_phishing, payment_fraud, "
                    "suspicious_link, or inconclusive) and indicators (a list of exact indicator names). "
                    "Credential phishing needs Sensitive request, and payment fraud needs Payment request. "
                    "Suspicious link needs HTTP URL, IP address URL, or URL user information. "
                    "Use inconclusive if the evidence is insufficient."
                ),
            },
            {"role": "user", "content": json.dumps(indicators)},
        ],
        "max_completion_tokens": 500,
    }
    request = Request(
        "https://api.groq.com/openai/v1/chat/completions",
        data=json.dumps(request_body).encode(),
        headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
    )
    try:
        with urlopen(request, timeout=8) as response:
            completion = json.loads(response.read(65536))
        result = HostedAssessment.model_validate_json(completion["choices"][0]["message"]["content"])
        cited = set(result.indicators)
        required = SUPPORT[result.hypothesis]
        if cited <= indicators.keys() and (not required or cited & required):
            return result
    except (OSError, ValueError, KeyError, IndexError, TypeError):
        LOGGER.warning("The hosted assessment was unavailable")
    return None
