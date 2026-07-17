"""
core/llm_analyzer.py — Semantic analysis via a locally hosted Ollama LLM.

The LLM is queried only when rule-based analysis finds some signal (risk_score > 0),
to avoid unnecessary inference on clean files.
"""

import json
import requests
from config import OLLAMA_URL, OLLAMA_MODEL, LLM_SENSITIVITY


_SYSTEM_PROMPT = """You are a Data Loss Prevention (DLP) security analyst.
Your job is to decide whether the provided text contains sensitive, confidential, or
personally identifiable information that should NOT leave an organization.

Respond ONLY with valid JSON in this exact format (no markdown, no explanation):
{
  "is_sensitive": true or false,
  "confidence": 0.0 to 1.0,
  "reason": "one sentence explanation",
  "categories": ["list", "of", "detected", "categories"]
}

Categories to check: passwords, financial_data, personal_identifiers, confidential_documents,
credentials, medical_records, intellectual_property, legal_documents, source_code_secrets.
"""


def analyze_with_llm(text: str, max_chars: int = 3000) -> dict:
    """
    Send text to local Ollama LLM for semantic analysis.
    Returns a dict with keys: is_sensitive, confidence, reason, categories, error.
    """
    # Trim to avoid huge prompts
    snippet = text[:max_chars]

    payload = {
        "model": OLLAMA_MODEL,
        "messages": [
            {"role": "system", "content": _SYSTEM_PROMPT},
            {"role": "user",   "content": f"Analyze this text:\n\n{snippet}"},
        ],
        "stream": False,
    }

    try:
        resp = requests.post(
            f"{OLLAMA_URL}/api/chat",
            json=payload,
            timeout=60,
        )
        resp.raise_for_status()
        raw = resp.json()
        content = raw.get("message", {}).get("content", "")

        # Parse JSON response from LLM
        result = json.loads(content)

        # Apply sensitivity threshold — override is_sensitive if confidence is too low
        if result.get("confidence", 1.0) < LLM_SENSITIVITY:
            result["is_sensitive"] = False

        result["error"] = None
        return result

    except requests.exceptions.ConnectionError:
        return {
            "is_sensitive": False,
            "confidence": 0.0,
            "reason": "Ollama not reachable — LLM analysis skipped",
            "categories": [],
            "error": "connection_error",
        }
    except json.JSONDecodeError:
        return {
            "is_sensitive": False,
            "confidence": 0.0,
            "reason": "LLM returned non-JSON response",
            "categories": [],
            "error": "parse_error",
        }
    except Exception as e:
        return {
            "is_sensitive": False,
            "confidence": 0.0,
            "reason": str(e),
            "categories": [],
            "error": "unknown_error",
        }
