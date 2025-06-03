import os
import time
from datetime import datetime

import requests
import subprocess
import re
from unidiff import PatchSet
import difflib
from pathlib import Path
from config import patch_path, repo_dir, github_token
from packaging.version import Version, InvalidVersion
def get_repo_url(commit_url):
    """
    Extracts the repository URL from a GitHub commit URL.
    """
    url = commit_url.split('/commit')[0]
    return url

def clone_repo(url):
    """
    Clones the repository from the given URL.
    """
    os.makedirs(repo_dir, exist_ok=True)  # Ensure the directory exists

    repo_name = url.split('/')[-1]
    if os.path.exists(os.path.join(repo_dir, repo_name)):
        print(f"Repository {repo_name} already exists in {repo_dir}.")
        return os.path.join(repo_dir, repo_name)
    cwd = os.getcwd()
    os.chdir(repo_dir)
    os.system(f"git clone {url}")
    os.chdir(cwd)
    return os.path.join(repo_dir, repo_name)



def save_commit_diff_as_file(commit_url, cve):
    """
    Fetches the .diff for a given GitHub commit URL and saves it to a file.

    Args:
    - commit_url (str): The URL of the GitHub commit.
    - cve (str): The CVE ID to be used in the filename.

    Returns:
    None
    """
    if os.path.exists(patch_path+cve+'.patch'):
        # print(f"Patch file for {cve} already exists. Skipping download.")
        return
    os.makedirs(patch_path, exist_ok=True)  # Ensure the directory exists

    # Try local search first
    local = safe_save_patch(commit_url, patch_path + cve + '.patch')
    if local:
        return local


    # Append .diff to the commit URL to get the diff format
    diff_url = commit_url + '.patch'

    headers = {
        "Authorization": f"token {github_token}",
        "Accept": "application/vnd.github.v3.diff"
    }

    delay = 10  # initial backoff
    max_retries = 10


    for attempt in range(max_retries):
        try:
            response = requests.get(diff_url, headers=headers)

            # Rate limit handling
            remaining = int(response.headers.get("X-RateLimit-Remaining", -1))
            reset_time = int(response.headers.get("X-RateLimit-Reset", 0))
            reset_dt = datetime.utcfromtimestamp(reset_time).strftime('%Y-%m-%d %H:%M:%S')

            if response.status_code == 200:
                with open(patch_path + cve + '.patch', 'w') as file:
                    file.write(response.text)
                print(f"✅ Commit diff saved to {patch_path + cve + '.patch'}")
                return True

            elif response.status_code == 429 or remaining == 0:
                wait_seconds = max(reset_time - int(time.time()), delay)
                print(f"⏳ Rate limited (remaining: {remaining}). Waiting until {reset_dt} ({wait_seconds}s)...")
                time.sleep(wait_seconds)
                delay *= 2
            elif response.status_code == 404:
                print(f"❌ Commit not found or no diff available: {diff_url}")
                return False
            else:
                print(f"⚠️ HTTP {response.status_code}: {response.reason} ({diff_url})")
                time.sleep(delay)
                delay *= 2

        except requests.RequestException as e:
            print(f"❌ Network error: {e}")
            time.sleep(delay)
            delay *= 2

    print("❌ All retries failed.")
    return False

def parse_diff_to_patch_format(diff_path):
    """
    Parse a unified diff file into:
    {
        'relative/file/path.java': [(line_number, context_line), ...],
        ...
    }
    """
    diff_content = Path(diff_path).read_text(encoding="utf-8")
    patch = PatchSet(diff_content)

    patch_files = {}

    for patched_file in patch:
        file_path = patched_file.path
        hunks = []

        for hunk in patched_file:
            for line in hunk:
                if line.is_added or line.is_context:
                    if line.source_line_no is not None:
                        hunks.append((line.source_line_no, line.value.rstrip()))

        if hunks:
            patch_files[file_path] = hunks

    return patch_files
import os
import difflib


def extract_numbers(s):
    """Extract all numeric components from a string (e.g., 'v1.2.3-beta' → [1, 2, 3])"""
    return [int(n) for n in re.findall(r'\d+', s)]

def get_best_matching_git_tag(maven_version: str, repo_path: str) -> str:
    """
    Match Maven version to Git tag by comparing extracted version numbers.
    """
    maven_nums = extract_numbers(maven_version)

    # Get all Git tags
    result = subprocess.run(
        ["git", "tag"],
        cwd=repo_path,
        capture_output=True,
        text=True,
        check=True
    )
    all_tags = result.stdout.splitlines()

    best_tag = None
    best_score = float("inf")

    for tag in all_tags:
        tag_nums = extract_numbers(tag)
        if not tag_nums:
            continue

        # Score: 0 = exact match, low = better prefix/suffix match, high = unrelated
        if tag_nums == maven_nums:
            return tag  # Exact match
        elif tag_nums[:len(maven_nums)] == maven_nums:
            score = 0.5  # Prefix match
        else:
            score = sum(abs(a - b) for a, b in zip(tag_nums, maven_nums))
            score += abs(len(tag_nums) - len(maven_nums)) * 5  # Penalize length mismatch

        if score < best_score:
            best_score = score
            best_tag = tag

    return best_tag
def is_comment_line(line: str) -> bool:
    """Return True if the line is a comment or blank."""
    stripped = line.strip()
    return (
        not stripped or
        stripped.startswith("//") or
        stripped.startswith("/*") or
        stripped.startswith("*") or
        stripped.startswith("*/")
    )

def classify_patch_type_from_diff(diff_path: str, commit_url: str, version: str) -> str:
    """
    Classify patch difficulty: Type I / Type II / Other.
    Ignores non-Java files and comment-only line changes.
    """
    target_root = clone_repo(get_repo_url(commit_url))

    # Step 1: checkout the target version
    tag = get_best_matching_git_tag(version, target_root)
    if tag == None:
        print(f"Cannot find a matching tag for version {version} in {target_root}")
        return "Failure"
    cwd = os.getcwd()
    os.chdir(target_root)
    os.system(f"git checkout {tag}")
    os.chdir(cwd)

    patch_files = parse_diff_to_patch_format(diff_path)

    type_i_ok = True
    type_ii_needed = False

    for file_rel_path, hunks in patch_files.items():
        # Skip non-Java files
        if not file_rel_path.endswith(".java"):
            continue

        target_file_path = os.path.join(target_root, file_rel_path)

        if not os.path.exists(target_file_path):
            return "Other"

        with open(target_file_path, "r", encoding="utf-8") as f:
            target_lines = f.readlines()

        for lineno, ctx_line in hunks:
            if is_comment_line(ctx_line):
                continue  # Ignore comment-only context lines

            if lineno - 1 < len(target_lines):
                target_line = target_lines[lineno - 1].strip()

                # Also skip if target line is comment
                if is_comment_line(target_line):
                    continue

                if target_line != ctx_line.strip():
                    nearby = target_lines# [max(0, lineno - 5): lineno + 5]
                    match_found = any(
                        difflib.SequenceMatcher(None, ctx_line.strip(), l.strip()).ratio() > 0.9
                        and not is_comment_line(l)
                        for l in nearby
                    )
                    if match_found:
                        type_i_ok = False
                        type_ii_needed = True
                    else:
                        return "Other"
            # else:
            #     return "Other"

    if type_i_ok:
        return "Type I"
    elif type_ii_needed:
        return "Type II"
    else:
        return "Other"



import subprocess
import os

def resolve_to_patch_commit(repo_path: str, commit_sha: str) -> str:
    """
    If the given commit is a merge commit, return the second parent.
    Otherwise, return the original commit SHA.
    """
    try:
        result = subprocess.run(
            ["git", "rev-list", "--parents", "-n", "1", commit_sha],
            cwd=repo_path,
            capture_output=True,
            text=True,
            check=True
        )
        parts = result.stdout.strip().split()
        if len(parts) > 2:
            print(f"🔀 Merge commit detected. Using second parent: {parts[2]}")
            return parts[2]
        return commit_sha
    except subprocess.CalledProcessError as e:
        print(f"❌ Failed to resolve commit parents: {e.stderr.strip()}")
        return commit_sha

def safe_save_patch(commit_url: str, output_path: str) -> bool:
    """
    Save the diff of a commit (resolving merge if needed) to a patch file.

    Args:
        repo_path: Path to the cloned git repository.
        commit_sha: Commit SHA (can be merge).
        output_path: Full path to save the .patch file.

    Returns:
        True if successful, False otherwise.
    """
    repo_path = clone_repo(get_repo_url(commit_url))
    commit_sha = commit_url.split('/')[-1]
    resolved_sha = resolve_to_patch_commit(repo_path, commit_sha)
    try:
        result = subprocess.run(
            ["git", "show", resolved_sha, "--format=", "--unified=3"],
            cwd=repo_path,
            capture_output=True,
            text=True,
            check=True
        )
        if not result.stdout.strip():
            print("⚠️ Resolved commit has no diff content.")
            return False

        with open(output_path, "w", encoding="utf-8") as f:
            f.write(result.stdout)

        print(f"✅ Patch saved to {output_path} from commit {resolved_sha}")
        return True

    except subprocess.CalledProcessError as e:
        print(f"❌ Failed to save patch: {e.stderr.strip()}")
        return False
    except UnicodeDecodeError:
        print("⚠️ Unicode error while saving patch. Skipping...")
        return False
# safe_save_patch('https://github.com/h2database/h2database/commit/581ed18ff9d6b3761d851620ed88a3994a351a0d', 'patch.diff')
# commit_url = 'https://github.com/h2database/h2database/commit/581ed18ff9d6b3761d851620ed88a3994a351a0d'
# # version = 'version-1.4.181'
# version = '1.4.181'
# save_commit_diff_as_file(commit_url, 'CVE-2022-45868')
# print(classify_patch_type_from_diff("patches/CVE-2022-45868.patch", commit_url, version))