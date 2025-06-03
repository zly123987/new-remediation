from typing import Dict, Any, List, Optional, Union

from agent.states import ProjectState


def prepare_planner_input(state: ProjectState) -> Dict[str, Any]:
    dep_info = {}
    adjacency = {}

    for gav in state["dependencies"]:
        group, artifact, version = gav.split("|")
        node = state["depGraph"].get_node_by_gav(gav)
        if not node:
            continue

        # Dependents and dependencies
        deps = state["depGraph"].get_direct_dependencies(gav)  # list of GAVs
        parents = state["depGraph"].get_direct_parents(gav)    # list of GAVs

        # Evidence and reasoning
        evidence = state["evidence"].get(gav, {})
        reasoning = state["reasoning"].get(gav, [])

        # Optional: metadata
        metadata = {
            "current_version": version,
            "available_versions": node.get_available_versions() if hasattr(node, "get_available_versions") else [],
            "is_deprecated": node.is_deprecated() if hasattr(node, "is_deprecated") else False
        }

        dep_info[gav] = {
            "evidence": evidence,
            "reasoning": reasoning,
            "dependencies": deps,
            "dependents": parents,
            "metadata": metadata
        }

        # Build adjacency list
        adjacency[gav] = deps

    # Example objective (you can customize this)
    objective = {
        "minimize_cvss": True,
        "avoid_breaking_changes": True,
        "prefer_patching": False
    }

    planner_input = {
        "dependencies": dep_info,
        "adjacency": adjacency,
        "objective": objective
    }

    return planner_input