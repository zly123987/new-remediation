import csv
import os
import json


from agent.planning import prepare_planner_input
from agent.preprocess import preprocess_depgraph
from agent.prioritization_and_individual_suggestion import run_prioriztion_agent
from agent.tools.cluster import cluster_and_solve
from agent.tools.porting_module import porting_unpatched_cves
from structures.dependencyGraph import DependencyGraph
from agent.states import ProjectState, DependencyState

# Define state
def read_projects():
    projects = []
    with open('data/maven_modules.csv') as f:
        for line in csv.reader(f):
            if line[0]=='GAV':
                continue
            projects.append({
                'project': line[0],
                'project_path': line[1],
                'jar_path': line[2],
                'tool_applied_path': line[1].replace('/original/', '/tool/'),
            })
    return projects


def main():
    projects = read_projects()

    for project in projects:
        if os.path.exists(f"remediation_results/{project['project']}.pkl"):
            print(f"DepGraph for {project['project']} already exists, skipping...")
            continue
        depGraph = preprocess_depgraph(project)
        if depGraph == None:
            print(f"DepGraph for {project['project']} is None, skipping...")
            continue
        state = run_prioriztion_agent(depGraph)
        prepare_planner_input(state)
        cluster_and_solve(depGraph)
        # save final depGraph to final results
        os.makedirs('remediation_results', exist_ok=True)
        depGraph.save_to_pickle(f"remediation_results/{project['project']}.pkl")

        # porting the unpatched cves
        # porting_unpatched_cves(project['project'])

