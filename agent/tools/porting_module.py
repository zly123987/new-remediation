import os
import difflib
import re
from typing import List, Tuple, Dict
from config import patch_path
from structures.dependencyGraph import DependencyGraph
from utils.patching_difficulty import classify_patch_type_from_diff, get_repo_url, clone_repo


def porting_unpatched_cves(project, c):
    cve_patches_coll = c['remediation']['cve_patches']
    # read remediation results pkl
    depGraph = DependencyGraph.load_from_pickle(f"remediation_results/{project}.pkl")
    for node in depGraph.get_nodes().values():
        ss = node.get_selected_strategies()
        preferred = node.get_preferred()
        candidates = node.get_candidates()
        if preferred in candidates:
            continue
        if ss == {}:
            if node.get_cve_strategies() == {}:
                continue
            else:
                for cve_id, cve_data in node.get_cve_strategies().items():
                    followed_strategy_flag = False
                    for strategy_option in cve_data:
                        s = strategy_option["strategy"]
                        if preferred in s:
                            followed_strategy_flag = True
                            continue
                    if not followed_strategy_flag:
                        for strategy_option in cve_data:
                            s = strategy_option["strategy"]
                            if 'patch' in s.lower():
                                cve = s.lower().replace('patch ', '')
                                url = cve_patches_coll.find_one({"cve": cve})['Patches'][0]
                                patch = patch_path+cve + '.patch'
                                target_root = clone_repo(get_repo_url(url))
                                # classify_patch_type_from_diff(patch, url, preferred)
        else:
            print(node.get_cve_strategies())
            for cve_id, strategy in ss.items():
                cve = cve_id
                url = cve_patches_coll.find_one({"cve": cve})['Patches'][0]
                patch = patch_path + cve + '.patch'
                target_root = clone_repo(get_repo_url(url))
                modified = apply_patch(patch, target_root)
                print(f"Modified files for {cve}: {modified}")




def is_comment_or_empty(line: str) -> bool:
    stripped = line.strip()
    return (
        not stripped or
        stripped.startswith("//") or
        stripped.startswith("/*") or
        stripped.startswith("*") or
        stripped.startswith("*/")
    )

def parse_diff_to_patch_format(diff_path: str) -> Dict[str, List[Tuple[int, str]]]:
    """
    Parses a unified diff file and returns a dictionary mapping file paths to
    lists of tuples (line number, context line). Ignores:
      - hunks that only add/remove comment/empty lines
      - test files (paths containing 'test' or 'Test')
      - comment or empty context lines
    """
    patch_files = {}
    current_file = None
    current_hunks = []
    lineno_offset = 0
    in_hunk = False
    temp_hunk = []
    has_real_change = False

    with open(diff_path, "r", encoding="utf-8") as f:
        lines = f.readlines()

    for i, line in enumerate(lines):
        if line.startswith("diff --git"):
            # Commit previous hunk if valid
            if current_file and current_hunks:
                patch_files[current_file] = current_hunks
            # Reset
            match = re.match(r'diff --git a/(.*) b/(.*)', line)
            if match:
                file_path = match.group(2)
                if 'test' in file_path.lower():
                    current_file = None
                    continue
                current_file = file_path
                current_hunks = []
            in_hunk = False
        elif line.startswith("@@"):
            # Finalize previous hunk if it had real changes
            if in_hunk and has_real_change and current_file:
                current_hunks.extend(temp_hunk)
            # Start a new hunk
            in_hunk = True
            temp_hunk = []
            has_real_change = False
            match = re.match(r'@@ -\d+(,\d+)? \+(\d+)(,(\d+))? @@', line)
            if match:
                lineno_offset = int(match.group(2))
        elif in_hunk and current_file:
            if line.startswith(" "):
                code_line = line[1:]
                if not is_comment_or_empty(code_line):
                    temp_hunk.append((lineno_offset, code_line.strip()))
                lineno_offset += 1
            elif line.startswith("+") or line.startswith("-"):
                code_line = line[1:]
                if not is_comment_or_empty(code_line):
                    has_real_change = True
                if line.startswith("+"):
                    lineno_offset += 1

    # Finalize last hunk and file
    if in_hunk and has_real_change and current_file:
        current_hunks.extend(temp_hunk)
    if current_file and current_hunks:
        patch_files[current_file] = current_hunks

    return patch_files

def find_matching_line_indices(context_lines: List[str], target_lines: List[str]) -> int:
    """
    Finds the best match position for a list of context lines in the target file.
    Returns the starting index if found, otherwise -1.
    """
    for i in range(len(target_lines) - len(context_lines) + 1):
        window = [line.strip() for line in target_lines[i:i+len(context_lines)]]
        if window == [line.strip() for line in context_lines]:
            return i
    return -1

def apply_patch(diff_path: str, target_repo: str, output_suffix="_ported.java") -> List[str]:
    """
    Applies Type I and II patch from a diff to the target repo.
    Returns the list of modified files.
    """
    patch_hunks = parse_diff_to_patch_format(diff_path)
    modified_files = []

    for rel_path, hunks in patch_hunks.items():
        target_file_path = os.path.join(target_repo, rel_path)
        if not target_file_path.endswith(".java") or not os.path.exists(target_file_path):
            continue

        with open(target_file_path, "r", encoding="utf-8") as f:
            target_lines = f.readlines()

        context_lines = [line for _, line in hunks]
        match_index = find_matching_line_indices(context_lines, target_lines)
        if match_index == -1:
            continue  # skip if no match found

        # Create a ported file
        ported_path = target_file_path.replace(".java", output_suffix)
        with open(ported_path, "w", encoding="utf-8") as f:
            for i, line in enumerate(target_lines):
                f.write(line)
                if i == match_index + len(context_lines) - 1:
                    # Apply hunk lines (e.g. just re-add additions for simplicity)
                    for hunk_line in hunks:
                        if hunk_line[1] not in target_lines:
                            f.write(hunk_line[1] + "\n")
        modified_files.append(ported_path)
    return modified_files
