import asyncio
import os
from dataclasses import dataclass, field
from typing import Optional
import httpx
from .parser import DetectedKey

GITHUB_TOKEN = os.getenv("GITHUB_TOKEN", "")
GITHUB_HEADERS = {
    "Accept": "application/vnd.github+json",
    "X-GitHub-Api-Version": "2022-11-28",
    **({"Authorization": f"Bearer {GITHUB_TOKEN}"} if GITHUB_TOKEN else {}),
}


@dataclass
class LeakSource:
    site: str
    url: str
    snippet: str
    file_path: str
    found_at: str


@dataclass
class ScanResult:
    var_name: str
    key_name: str
    service: str
    severity: str
    masked_value: str
    revoke_url: str
    description: str
    entropy: float
    confidence: str
    leaked: bool
    leak_sources: list[LeakSource] = field(default_factory=list)
    sources_checked: list[str] = field(default_factory=list)


async def search_github(client: httpx.AsyncClient, key_value: str, var_name: str) -> list[LeakSource]:
    results = []

    if len(key_value) < 12:
        return results

    query_value = key_value[:32] if len(key_value) > 32 else key_value

    try:
        resp = await client.get(
            "https://api.github.com/search/code",
            params={"q": f'"{query_value}"', "per_page": 5},
            headers=GITHUB_HEADERS,
            timeout=10,
        )

        if resp.status_code == 403:
            print("GitHub rate limit hit")
            return results
        if resp.status_code == 422:
            return results
        if resp.status_code != 200:
            return results

        data = resp.json()

        for item in data.get("items", [])[:3]:
            repo = item.get("repository", {})
            repo_name = repo.get("full_name", "")
            file_path = item.get("path", "")
            html_url = item.get("html_url", "")

            if any(x in repo_name.lower() for x in ["example", "test", "demo", "sample"]):
                continue

            results.append(LeakSource(
                site="GitHub",
                url=html_url,
                snippet=f"{var_name}=****** in {file_path}",
                file_path=f"{repo_name}/{file_path}",
                found_at=repo.get("updated_at", ""),
            ))

        await asyncio.sleep(0.5)

    except (httpx.TimeoutException, httpx.RequestError) as e:
        print(f"GitHub scan error: {e}")

    return results


async def search_grep_app(client: httpx.AsyncClient, key_value: str, var_name: str) -> list[LeakSource]:
    results = []

    if len(key_value) < 16:
        return results

    query_value = key_value[:40] if len(key_value) > 40 else key_value

    try:
        resp = await client.get(
            "https://grep.app/api/search",
            params={"q": query_value, "regexp": "false"},
            headers={"User-Agent": "KeyGuard Security Scanner"},
            timeout=10,
        )

        if resp.status_code != 200:
            return results

        data = resp.json()

        for hit in data.get("hits", {}).get("hits", [])[:3]:
            source = hit.get("_source", {})
            repo = source.get("repo", {}).get("raw", "")
            path = source.get("path", {}).get("raw", "")
            content = source.get("content", {}).get("snippet", "")

            results.append(LeakSource(
                site="grep.app",
                url=f"https://grep.app/search?q={query_value[:20]}",
                snippet=content[:100] if content else f"{var_name}=***",
                file_path=f"{repo}/{path}",
                found_at="",
            ))

    except (httpx.TimeoutException, httpx.RequestError) as e:
        print(f"grep.app scan error: {e}")

    return results


async def scan_key(client: httpx.AsyncClient, key: DetectedKey) -> ScanResult:
    sources_checked = []
    all_sources = []

    if key.entropy < 2.5 or len(key.value) < 10:
        return ScanResult(
            var_name=key.var_name,
            key_name=key.key_name,
            service=key.service,
            severity=key.severity,
            masked_value=key.masked_value,
            revoke_url=key.revoke_url,
            description=key.description,
            entropy=key.entropy,
            confidence=key.confidence,
            leaked=False,
            sources_checked=["Skipped — low entropy"],
        )

    sources_checked.append("GitHub Code Search")
    all_sources.extend(await search_github(client, key.value, key.var_name))

    if key.pattern_id:
        sources_checked.append("grep.app")
        all_sources.extend(await search_grep_app(client, key.value, key.var_name))

    seen_urls = set()
    unique_sources = []
    for src in all_sources:
        if src.url not in seen_urls:
            seen_urls.add(src.url)
            unique_sources.append(src)

    return ScanResult(
        var_name=key.var_name,
        key_name=key.key_name,
        service=key.service,
        severity=key.severity,
        masked_value=key.masked_value,
        revoke_url=key.revoke_url,
        description=key.description,
        entropy=key.entropy,
        confidence=key.confidence,
        leaked=len(unique_sources) > 0,
        leak_sources=unique_sources,
        sources_checked=sources_checked,
    )


async def run_scan(keys: list[DetectedKey]) -> list[ScanResult]:
    limits = httpx.Limits(max_connections=5, max_keepalive_connections=3)

    async with httpx.AsyncClient(limits=limits, follow_redirects=True) as client:
        results = []
        batch_size = 3

        for i in range(0, len(keys), batch_size):
            batch = keys[i:i + batch_size]
            batch_results = await asyncio.gather(
                *[scan_key(client, key) for key in batch],
                return_exceptions=True,
            )
            for r in batch_results:
                if isinstance(r, Exception):
                    continue
                results.append(r)

            if i + batch_size < len(keys):
                await asyncio.sleep(1.0)

    return results