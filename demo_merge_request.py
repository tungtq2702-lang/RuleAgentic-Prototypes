"""Tạo branch, commit Sigma rule và mở Merge Request trên GitLab."""

from __future__ import annotations

import argparse
import base64
import binascii
import json
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol, cast
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode
from urllib.request import Request, urlopen

DEFAULT_GITLAB_URL = "https://gitcs.cmccybersecurity.com"
DEFAULT_PROJECT_PATH = "phong-phat-trien-giai-phap-anm/ai-security/detection-rules"
DEFAULT_CVE_ID = "CVE-2023-22528"
DEFAULT_SOURCE_BRANCH = "main"
DEFAULT_RULE_FILE = Path(__file__).with_name("merge_request_test_rule.yaml")
REQUEST_TIMEOUT_SECONDS = 30
CVE_ID_PATTERN = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")


class GitLabAPIError(RuntimeError):
    """Lỗi khi GitLab API từ chối hoặc không thể xử lý yêu cầu."""

    def __init__(self, message: str, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class GitLabTransport(Protocol):
    @property
    def api_project_path(self) -> str: ...

    def request(
        self,
        method: str,
        path: str,
        payload: dict[str, object] | None = None,
    ) -> Any: ...


@dataclass(frozen=True)
class PublishResult:
    branch_name: str
    file_path: str
    commit_sha: str | None
    merge_request_url: str


def normalize_cve_id(value: str) -> str:
    """Chuẩn hoá và kiểm tra CVE ID."""
    cve_id = value.strip().upper()
    if not CVE_ID_PATTERN.fullmatch(cve_id):
        raise ValueError("CVE ID phải có dạng CVE-YYYY-NNNN.")
    return cve_id


def rule_path_for(cve_id: str) -> str:
    """Suy ra đường dẫn và tên file rule theo quy ước của repo."""
    year = cve_id.split("-")[1]
    filename = f"sample_{cve_id.lower().replace('-', '_')}.yml"
    return f"rules/{year}/{cve_id}/{filename}"


def _mapping(value: Any, context: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise GitLabAPIError(f"GitLab trả dữ liệu không hợp lệ cho {context}.")
    raw_mapping = cast(dict[object, object], value)
    result: dict[str, Any] = {}
    for key, item in raw_mapping.items():
        if not isinstance(key, str):
            raise GitLabAPIError(f"GitLab trả key không hợp lệ cho {context}.")
        result[key] = item
    return result


def _list(value: Any, context: str) -> list[Any]:
    if not isinstance(value, list):
        raise GitLabAPIError(f"GitLab trả danh sách không hợp lệ cho {context}.")
    raw_list = cast(list[object], value)
    result: list[Any] = []
    for item in raw_list:
        result.append(item)
    return result


@dataclass(frozen=True)
class GitLabConfig:
    base_url: str
    project_path: str
    token: str

    @property
    def api_project_path(self) -> str:
        return f"/projects/{quote(self.project_path, safe='')}"


class GitLabClient:
    """HTTP client tối thiểu cho GitLab REST API."""

    def __init__(self, config: GitLabConfig) -> None:
        self._config = config
        self._api_url = f"{config.base_url.rstrip('/')}/api/v4"

    @property
    def api_project_path(self) -> str:
        return self._config.api_project_path

    def request(
        self,
        method: str,
        path: str,
        payload: dict[str, object] | None = None,
    ) -> Any:
        body = json.dumps(payload).encode("utf-8") if payload is not None else None
        request = Request(
            f"{self._api_url}{path}",
            data=body,
            headers={
                "PRIVATE-TOKEN": self._config.token,
                "Content-Type": "application/json",
            },
            method=method,
        )
        try:
            with urlopen(request, timeout=REQUEST_TIMEOUT_SECONDS) as response:
                response_body = response.read()
        except HTTPError as exc:
            response_body = exc.read()
            detail = response_body.decode("utf-8", errors="replace")[:500]
            try:
                parsed_error = json.loads(detail)
            except json.JSONDecodeError:
                parsed_error = None
            if isinstance(parsed_error, dict):
                error_data = _mapping(parsed_error, "error")
                detail = str(error_data.get("message", detail))
            raise GitLabAPIError(
                f"GitLab API trả HTTP {exc.code}: {detail}",
                status_code=exc.code,
            ) from exc
        except URLError as exc:
            raise GitLabAPIError(f"Không thể kết nối GitLab: {exc.reason}") from exc

        if not response_body:
            return {}
        try:
            return json.loads(response_body)
        except json.JSONDecodeError as exc:
            raise GitLabAPIError("GitLab API trả JSON không hợp lệ.") from exc


class GitLabPublisher:
    """Đăng một file rule lên branch và Merge Request theo CVE."""

    def __init__(
        self,
        client: GitLabTransport,
        source_branch: str = DEFAULT_SOURCE_BRANCH,
        target_branch: str = DEFAULT_SOURCE_BRANCH,
    ) -> None:
        self._client = client
        self._project_path = client.api_project_path
        self._source_branch = source_branch
        self._target_branch = target_branch

    def _ensure_branch(self, branch_name: str) -> None:
        endpoint = f"{self._project_path}/repository/branches"
        try:
            self._client.request(
                "POST",
                endpoint,
                {"branch": branch_name, "ref": self._source_branch},
            )
        except GitLabAPIError as create_error:
            branch_endpoint = f"{endpoint}/{quote(branch_name, safe='')}"
            try:
                self._client.request("GET", branch_endpoint)
            except GitLabAPIError as check_error:
                if check_error.status_code == 404:
                    raise create_error from check_error
                raise

    def _read_existing_file(self, branch_name: str, file_path: str) -> bytes | None:
        encoded_path = quote(file_path, safe="")
        query = urlencode({"ref": branch_name})
        endpoint = f"{self._project_path}/repository/files/{encoded_path}?{query}"
        try:
            response = self._client.request("GET", endpoint)
        except GitLabAPIError as exc:
            if exc.status_code == 404:
                return None
            raise

        file_data = _mapping(response, "repository file")
        content = file_data.get("content")
        encoding = file_data.get("encoding")
        if not isinstance(content, str) or encoding != "base64":
            raise GitLabAPIError("GitLab trả nội dung file không đúng định dạng base64.")
        try:
            return base64.b64decode(content, validate=True)
        except binascii.Error as exc:
            raise GitLabAPIError("GitLab trả nội dung file base64 không hợp lệ.") from exc

    def _commit_file(self, branch_name: str, file_path: str, content: str, action: str) -> str:
        response = self._client.request(
            "POST",
            f"{self._project_path}/repository/commits",
            {
                "branch": branch_name,
                "commit_message": f"feat: thêm Sigma rule cho {branch_name}",
                "actions": [
                    {
                        "action": action,
                        "file_path": file_path,
                        "content": content,
                    }
                ],
            },
        )
        commit_data = _mapping(response, "commit")
        commit_sha = commit_data.get("id")
        if not isinstance(commit_sha, str):
            raise GitLabAPIError("GitLab không trả commit ID hợp lệ.")
        return commit_sha

    def _find_open_merge_request(self, branch_name: str) -> str | None:
        query = urlencode(
            {
                "state": "opened",
                "source_branch": branch_name,
                "target_branch": self._target_branch,
                "per_page": 100,
            }
        )
        response = self._client.request(
            "GET",
            f"{self._project_path}/merge_requests?{query}",
        )
        merge_requests = _list(response, "Merge Request")
        if len(merge_requests) > 1:
            raise GitLabAPIError(f"Có nhiều Merge Request đang mở cho branch {branch_name}.")
        if not merge_requests:
            return None
        merge_request = _mapping(merge_requests[0], "Merge Request")
        web_url = merge_request.get("web_url")
        if not isinstance(web_url, str):
            raise GitLabAPIError("GitLab trả URL Merge Request không hợp lệ.")
        return web_url

    def _create_merge_request(self, cve_id: str, branch_name: str) -> str:
        description = (
            f"Đề xuất Sigma rule cho [{cve_id}]"
            f"(https://nvd.nist.gov/vuln/detail/{cve_id}).\n\n"
            "Rule hiện tại là placeholder: nội dung nguồn ghi rõ không phát "
            "hiện gì và không được deploy."
        )
        response = self._client.request(
            "POST",
            f"{self._project_path}/merge_requests",
            {
                "source_branch": branch_name,
                "target_branch": self._target_branch,
                "title": f"[{cve_id}] Sigma detection rule",
                "description": description,
            },
        )
        merge_request = _mapping(response, "Merge Request")
        web_url = merge_request.get("web_url")
        if not isinstance(web_url, str):
            raise GitLabAPIError("GitLab không trả URL Merge Request hợp lệ.")
        return web_url

    def publish(self, cve_id: str, file_path: str, content: str) -> PublishResult:
        cve_id = normalize_cve_id(cve_id)
        if cve_id.casefold() not in content.casefold():
            raise ValueError(f"Nội dung rule không tham chiếu tới {cve_id}.")

        branch_name = cve_id
        self._ensure_branch(branch_name)

        existing_content = self._read_existing_file(branch_name, file_path)
        commit_sha: str | None = None
        if existing_content != content.encode("utf-8"):
            action = "update" if existing_content is not None else "create"
            commit_sha = self._commit_file(branch_name, file_path, content, action)

        merge_request_url = self._find_open_merge_request(branch_name)
        if merge_request_url is None:
            merge_request_url = self._create_merge_request(cve_id, branch_name)
        return PublishResult(
            branch_name=branch_name,
            file_path=file_path,
            commit_sha=commit_sha,
            merge_request_url=merge_request_url,
        )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Đưa Sigma rule lên branch CVE và mở GitLab Merge Request."
    )
    parser.add_argument("--cve-id", default=DEFAULT_CVE_ID)
    parser.add_argument("--rule-file", type=Path, default=DEFAULT_RULE_FILE)
    parser.add_argument(
        "--source-branch",
        default=os.getenv("GITLAB_SOURCE_BRANCH", DEFAULT_SOURCE_BRANCH),
    )
    parser.add_argument(
        "--target-branch",
        default=os.getenv("GITLAB_TARGET_BRANCH", DEFAULT_SOURCE_BRANCH),
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Chỉ in kế hoạch, không gọi GitLab.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        cve_id = normalize_cve_id(args.cve_id)
        content = args.rule_file.read_text(encoding="utf-8")
        if cve_id.casefold() not in content.casefold():
            raise ValueError(f"Nội dung rule không tham chiếu tới {cve_id}.")
        file_path = rule_path_for(cve_id)

        if args.dry_run:
            project_path = os.getenv("GITLAB_PROJECT_PATH", DEFAULT_PROJECT_PATH)
            print(f"Project: {project_path}")
            print(f"Branch: {cve_id} (from {args.source_branch})")
            print(f"Rule: {args.rule_file} -> {file_path}")
            print(f"Merge Request target: {args.target_branch}")
            return 0

        token = os.getenv("GITLAB_TOKEN")
        if not token:
            raise ValueError(
                "Thiếu biến môi trường GITLAB_TOKEN; không truyền token qua "
                "command-line hoặc lưu trong source code."
            )
        config = GitLabConfig(
            base_url=os.getenv("GITLAB_URL", DEFAULT_GITLAB_URL),
            project_path=os.getenv("GITLAB_PROJECT_PATH", DEFAULT_PROJECT_PATH),
            token=token,
        )
        client = GitLabClient(config)
        publisher = GitLabPublisher(
            client,
            source_branch=args.source_branch,
            target_branch=args.target_branch,
        )
        result = publisher.publish(cve_id, file_path, content)
    except (GitLabAPIError, OSError, ValueError) as exc:
        print(f"Lỗi publishing: {exc}", file=sys.stderr)
        return 1

    if result.commit_sha is None:
        print(f"Rule đã giống nội dung trên branch {result.branch_name}.")
    else:
        print(f"Đã commit rule: {result.commit_sha}")
    print(f"Merge Request: {result.merge_request_url}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
