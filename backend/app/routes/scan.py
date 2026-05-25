from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from ..parser import parse_env_content
from ..scanner import run_scan
import anthropic
import os
from dotenv import load_dotenv

load_dotenv()

router = APIRouter(prefix="/api", tags=["scan"])


class ScanRequest(BaseModel):
    content: str


class RemediationRequest(BaseModel):
    var_name: str
    key_name: str
    service: str
    severity: str
    leak_sources: list[str]


@router.post("/scan")
async def scan_env(request: ScanRequest):
    if not request.content.strip():
        raise HTTPException(status_code=400, detail="No content provided.")

    if len(request.content) > 100_000:
        raise HTTPException(status_code=400, detail="Content too large (max 100KB).")

    detected_keys = parse_env_content(request.content)

    if not detected_keys:
        return {
            "keys_detected": 0,
            "leaks_found": 0,
            "critical_count": 0,
            "results": [],
        }

    scan_results = await run_scan(detected_keys)

    serialized = []
    for r in scan_results:
        serialized.append({
            "var_name": r.var_name,
            "key_name": r.key_name,
            "service": r.service,
            "severity": r.severity,
            "masked_value": r.masked_value,
            "revoke_url": r.revoke_url,
            "description": r.description,
            "entropy": r.entropy,
            "confidence": r.confidence,
            "leaked": r.leaked,
            "leak_count": len(r.leak_sources),
            "leak_sources": [
                {
                    "site": s.site,
                    "url": s.url,
                    "snippet": s.snippet,
                    "file_path": s.file_path,
                    "found_at": s.found_at,
                }
                for s in r.leak_sources
            ],
            "sources_checked": r.sources_checked,
        })

    leaked = [r for r in serialized if r["leaked"]]

    return {
        "keys_detected": len(serialized),
        "leaks_found": len(leaked),
        "critical_count": sum(1 for r in leaked if r["severity"] == "critical"),
        "results": serialized,
    }


@router.post("/remediation")
async def get_remediation(request: RemediationRequest):
    try:
        client = anthropic.Anthropic(api_key=os.getenv("ANTHROPIC_API_KEY"))

        sources_str = ", ".join(request.leak_sources) if request.leak_sources else "the public internet"

        message = client.messages.create(
            model="claude-opus-4-5",
            max_tokens=600,
            system=(
                "You are a senior application security engineer. "
                "Provide concise numbered remediation steps for a leaked API key. "
                "Structure as: 1) Revoke immediately with exact URL. "
                "2) Assess damage. 3) Rotate and replace. 4) Prevent recurrence. "
                "Be specific to the service. Under 250 words. No markdown."
            ),
            messages=[{
                "role": "user",
                "content": (
                    f"A {request.key_name} for {request.service} "
                    f"(env var: {request.var_name}, severity: {request.severity}) "
                    f"was found leaked on: {sources_str}. "
                    f"Give exact remediation steps."
                )
            }]
        )

        return {"remediation": message.content[0].text}

    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/health")
async def health():
    return {"status": "ok", "version": "1.0.0"}