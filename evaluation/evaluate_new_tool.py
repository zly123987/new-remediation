import os
import pickle
from time import time

import pymongo

from agent.main import read_projects
from bom_evaluation import read_local_call_graph, get_reachable_cves, calculate_cvss, save_benchmark_metrics, \
    evaluate_algo, get_libvers
from config import mongodb_host, mongodb_port, check_reachabiliity, working_dir
from evaluation.get_dep_tree import get_mvn_dep_tree, supplement_edges, get_cves, get_cves_dict
from utils.pom_modifier import update_pom


def benchmark_tool(project, project_path, jar_path, tool_applied_path, old_edges):
    print('[INFO] Evaluating tool')
    # if not os.path.exists(working_dir+'remediation_results/' + project.replace('/', '_')):
    #     connection = pymongo.MongoClient(mongodb_host, port=mongodb_port)
    #     # unset 'size' to mark the doc is invalid
    #     connection['remediation']['benchmark_metrics'].update_one({'order': 'Tool', 'project': project}, {'$unset': {
    #         'size':1
    #     }})

    if os.path.exists(working_dir+f"remediation_results/{project}.pkl"):
        with open(working_dir+f"remediation_results/{project}.pkl", 'rb') as handle:
            depGraph = pickle.load(handle)

        depGraph.check_preferred()
        # project_path[project] = normalize_test_path(project_path[project])
        evaluate_algo(project, depGraph, jar_path, old_edges, tool_applied_path)

def evaluate_original_for_benchmark(project, path, root_jar):
    connection = pymongo.MongoClient(mongodb_host,
                            port=mongodb_port)
    # if connection['remediation']['benchmark_metrics'].find_one({'project': project, 'order': '0'}) and connection['remediation']['benchmark_metrics'].find_one({'project': project, 'order': 'Tool'}):
    #     print('Project already evaluated')
    #     connection.close()
    #     return None, None


    # get original deps
    cwd = os.getcwd()
    deps, edges, root = get_mvn_dep_tree(path)

    edges = supplement_edges(connection, deps, edges)
    os.chdir(cwd)

    # visualize(edges, deps)


    # evaluation
    start_time = time()
    # root = next(iter(deps))
    old_cves = get_cves_dict(deps, connection)
    if check_reachabiliity:
        one_time_graph = read_local_call_graph(project, edges, root, root_jar)
    else:
        one_time_graph = dict()
    print('Call graph took:', "%.2f" % (time() - start_time), 's')

    start_time2 = time()
    reachable_cves, unreachable_cves, unsure_cves = get_reachable_cves(one_time_graph, old_cves, connection)
    cvss = calculate_cvss(old_cves, connection)
    print('Reachable CVE took:', "%.2f" % (time() - start_time2), 's')
    save_benchmark_metrics(project, '0', reachable_cves, unreachable_cves, unsure_cves, 0, cvss, 0, 0, 0, 0, len(deps), connection)
    print('Pre-evaluation took:', "%.2f" % (time() - start_time), 's')
    connection.close()
    return edges, root


def apply_one(project, test_path):
    if not os.path.exists(working_dir +f"remediation_results/{project}.pkl"):
        # print(project)
        return
    # else:
    #     continue
    with open(working_dir + f"remediation_results/{project}.pkl", 'rb') as handle:
        depGraph = pickle.load(handle)

    depGraph.check_preferred()
    new_libvers = get_libvers(depGraph.get_edges())

    if '/tool/' not in test_path:
        raise ValueError('Test path is not a tool path')
    cwd = os.getcwd()
    os.chdir(test_path)
    os.system('git stash push pom.xml')
    for k, ver in new_libvers.items():
        update_pom(os.path.join(test_path, 'pom.xml'), [k + '|' + ver], {k: ver})
    os.chdir(cwd)

def evaluate_tool():
    for project in read_projects():
        project_name = project['project']
        project_path = project['project_path']
        jar_path = project['jar_path']
        tool_applied_path = project['tool_applied_path']
        edges, root = evaluate_original_for_benchmark(project_name, project_path, jar_path)
        if edges == None:
            return
        apply_one(project_name, tool_applied_path)
        benchmark_tool(project_name, project_path, jar_path, tool_applied_path, edges)


