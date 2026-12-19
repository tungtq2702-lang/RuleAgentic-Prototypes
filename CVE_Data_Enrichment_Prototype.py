import asyncio
import json

import aiohttp
import os


EPSS_URL = "https://api.first.org/data/v1/epss"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
GITHUB_SEARCH_URL = "https://api.github.com/search/repositories"


async def fetch_json(session, url, params):
    """Gửi HTTP GET bất đồng bộ và trả về JSON."""
    async with session.get(url, params=params) as response:
        response.raise_for_status()
        return await response.json()


async def get_epss_score(session, cve_id):
    """Lấy EPSS score của CVE."""
    data = await fetch_json(
        session,
        EPSS_URL,
        {"cve": cve_id},
    )

    records = data.get("data") or []

    if not records:
        return None

    score = records[0].get("epss")
    return float(score) if score is not None else None


async def get_nvd_info(session, cve_id):
    """Lấy mô tả và trạng thái KEV từ một request NVD."""
    data = await fetch_json(
        session,
        NVD_URL,
        {"cveId": cve_id},
    )

    vulnerabilities = data.get("vulnerabilities") or []

    if not vulnerabilities:
        return {
            "description": None,
            "in_kev": False,
        }

    cve = vulnerabilities[0].get("cve") or {}

    # Ưu tiên mô tả tiếng Anh.
    descriptions = cve.get("descriptions") or []
    description = next(
        (
            item.get("value")
            for item in descriptions
            if item.get("lang") == "en"
        ),
        descriptions[0].get("value") if descriptions else None,
    )

    return {
        "description": description,
        "in_kev": cve.get("cisaExploitAdd") is not None,
    }


async def get_git_pocs(session, cve_id):
    """Tìm repository GitHub liên quan đến CVE."""
    headers = {
        "Accept": "application/vnd.github+json"
        #"X-GitHub-Api-Version": "2022-11-28",
    }

    token = os.getenv("GITHUB_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"

    params = {
        "q": cve_id,
        "sort": "stars",
        "order": "desc",
        "per_page": 15,
    }

    async with session.get(
        GITHUB_SEARCH_URL,
        params=params,
        headers=headers,
    ) as response:
        response.raise_for_status()
        data = await response.json()

    pocs = []

    for repo in data.get("items", []):
        pocs.append({
            "url": repo.get("html_url"),
            "stars": repo.get("stargazers_count", 0),
        })

    return pocs


async def get_cve_data(cve_id):
    """Truy vấn EPSS và NVD song song."""
    timeout = aiohttp.ClientTimeout(total=15)

    async with aiohttp.ClientSession(timeout=timeout) as session:
        epss_result, nvd_result, git_result = await asyncio.gather(
            get_epss_score(session, cve_id),
            get_nvd_info(session, cve_id),
            get_git_pocs(session, cve_id),
        )

    return {
        "cve_id": cve_id,
        "description": nvd_result["description"],
        "cwe_ids": [],
        "cvss": {},
        "epss_score": epss_result,
        "in_kev": nvd_result["in_kev"],
        "pocs": git_result,
    }


async def main():
    test_cve = "CVE-2021-44228"

    data = await get_cve_data(test_cve)

    print(json.dumps(data, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    asyncio.run(main())

