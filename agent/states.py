import json
import os
from typing import TypedDict, Dict, List, Optional, Union

from structures.dependencyGraph import DependencyGraph


class DependencyState(TypedDict):
    current_dependency: str
    evidence: Dict[str, dict]  # dep -> partial evidence collected
    reasoning: list
    done: bool  # to signal end of loop

class ProjectState(TypedDict):
    dependencies: List[str]  # list of all dependency GAVs
    evidence: Dict[str, Dict[str, Dict[str, Union[str, float, bool]]]]  # same format as in DependencyState
    reasoning: Dict[str, List[Dict[str, str]]]  # per-dependency reasoning
    decisions: Dict[str, str]  # e.g., {"io.netty|netty|3.10.6.Final": "Upgrade to 3.10.7.Final"}
    current_index: int  # which dependency to process next
    depGraph: DependencyGraph
    current_level: int  # current level in the dependency graph
    done: bool  # whether the overall reasoning is complete


def save_state(depGraph, result):
    # save states to json
    project_name = depGraph.get_project_name()
    os.makedirs('saved_states', exist_ok=True)
    result = result.copy()
    result.pop('depGraph', None)
    with open(f"saved_states/{project_name}_1_state.json", "w") as f:
        json.dump(result, f, indent=2)
    depGraph.save_to_pickle(f"saved_depGraphs/{project_name}.pkl")

def read_state(depGraph, stage):
    # read states from json
    project_name = depGraph.get_project_name()
    with open(f"saved_states/{project_name}_{stage}_state.json", "r") as f:
        result = json.load(f)
    # add back depGraph
    result['depGraph'] = depGraph
    return result