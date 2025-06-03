import os

import pymongo

from benchmark.benchmark import clear_placeHolder
from bom_evaluation import read_local_call_graph, pre_compute_subgraphs
from config import MONGO_HOST, MONGO_PORT
from evaluation.get_dep_tree import get_subgraphs_from_deptree
from structures.dependencyGraph import DependencyGraph
from config import working_dir, project_path as paths, mongodb_host, mongodb_port

def preprocess_depgraph(project_dict, real_pr_flag=False, large_scale=False):
    project = project_dict['project']
    print('######', project, '#######')

    if os.path.exists(f"saved_depGraphs/{project}.pkl"):
        print(f"DepGraph for {project} already exists, skipping...")
        depGraph = DependencyGraph.load_from_pickle(f"saved_depGraphs/{project}.pkl")
        return depGraph
    # project_path = clear_placeHolder(paths, project, real_pr_flag)
    original_path = project_dict['project_path']
    jar_path = project_dict['jar_path']
    c = pymongo.MongoClient(MONGO_HOST, port=MONGO_PORT)
    subgraphs = pre_compute_subgraphs(c, original_path, large_scale)
    if subgraphs == None:
        return None
    depGraph = DependencyGraph(subgraphs, project, jar_path)
    depGraph.calculate_usage()
    call_graph = read_local_call_graph(project, subgraphs['edges'], subgraphs['root'], jar_path)
    depGraph.get_root().set_preferred(depGraph.get_root().get_original_version())

    depGraph.set_callgraph(call_graph)
    # for subgraph in subgraphs:
    #     if len(subgraph['cves'])==0:
    #         continue
    # out_graph, in_graph = dictionarize_graph(subgraph['subgraph'])
    depGraph.set_lvls(subgraphs['root'])
    breadth = depGraph.root.get_sons()#out_graph[subgraph['root']]

    # Initialize flattened
    depGraph.update_flattened_callee_graph()

    # depGraph.link_cves_for_nodes(c)

    os.makedirs('saved_depGraphs', exist_ok=True)
    # save depGraph to pickle
    depGraph.save_to_pickle(f"saved_depGraphs/{project}.pkl")
    c.close()
    return depGraph

