import json
import os
from collections import defaultdict

import pymongo
from langgraph.graph import StateGraph, END
from langchain.agents import Tool, initialize_agent
from langchain.agents.agent_types import AgentType
from langchain_openai import ChatOpenAI

from functools import partial

from agent.states import save_state, read_state, ProjectState
from agent.tools.prioritization_evidence_collector import get_vulenrabilities_for_gav, get_reachable_cves, \
    get_patch_info, get_clean_version, get_cleaner_version, get_vulenrabilities_from_depGraph, check_patch_presence, \
    get_patch_link
from config import openai_token, MONGO_HOST, MONGO_PORT, LLM_model
from structures.dependencyGraph import DependencyGraph
from utils.db_utils import get_new_versions
from utils.patching_difficulty import save_commit_diff_as_file, classify_patch_type_from_diff

os.environ["OPENAI_API_KEY"] = openai_token



def run_prioriztion_agent(depGraph):

    # Initialize
    tools = [
        Tool.from_function(
            func=partial(get_vulenrabilities_from_depGraph, depGraph=depGraph),
            name="get_vulnerabilities_from_depGraph",
            description="Get vulnerabilities for a dependency from the internal depGraph. Input: dependency_gav (str)"
        ),
        Tool.from_function(
            func=partial(get_reachable_cves, depGraph=depGraph),
            name="get_reachability",
            description="Check if a dependency is reachable using the callgraph return reachable CVE list. Input: dep_gav (str)"
        ),
        Tool.from_function(
            func=get_patch_info,
            name="get_patch_info",
            description="Get patch existence in boolean of a CVE. Input: CVE_ID (str)"
        ),
        Tool.from_function(
            func=get_clean_version,
            name="get_clean_version",
            description="Get other non-vulnerable versions of a dependency. Input: dependency_gav (str)"
        ),
        Tool.from_function(
            func=get_cleaner_version,
            name="get_cleaner_version",
            description="Get alternative cleaner versions of a dependency. Input: dependency_gav (str)"
        )
    ]

    llm = ChatOpenAI(model=LLM_model, temperature=0)

    agent = initialize_agent(
        tools=tools,
        llm=llm,
        agent=AgentType.OPENAI_FUNCTIONS,
        verbose=True
    )



    # --- Central agent ---
    def coordinator_agent(state: ProjectState) -> ProjectState:
        # save states to json
        save_state(depGraph, state)


        # this while is only for non-vulnerable nodes, if vulenrable, the loop breaks and the function is returned
        while True:
            if state["current_level"] > 10:
                state["done"] = True
                save_state(depGraph, state)
                return state
            current_level = state["current_level"]
            current_nodes = depGraph.get_nodes_gav_by_level(current_level)
            current_index = state["current_index"]
            state["dependencies"] = current_nodes
            dependencies = state["dependencies"]

            if current_index >= len(dependencies) or not current_nodes:
                state["current_level"] += 1
                state["current_index"] = 0
                continue

            current_dep = dependencies[current_index]
            cves = depGraph.get_cves(current_dep)

            if len(cves) == 0:
                # state["current_index"] += 1
                state["reasoning"][current_dep] = [{"role": "assistant", "content": "No CVEs so no action needed."}]
                state["current_index"] += 1
                clean_versions = get_clean_version(current_dep)
                new_versions = get_new_versions(current_dep, c)
                new_and_clean_versions = [current_dep.split('|')[-1]]
                new_and_clean_versions.extend(list(set(clean_versions).intersection(set(new_versions))))

                # set candidates as overlapping of new and clean
                depGraph.get_node(current_dep).set_candidates(new_and_clean_versions)
                continue
            else:
                reachable = get_reachable_cves(current_dep, depGraph)
                clean_version = get_clean_version(current_dep)
                cleaner_versions = get_cleaner_version(current_dep)
                depGraph.get_node(current_dep).set_candidates(clean_version)
                depGraph.get_node(current_dep).set_cleaner_versions(cleaner_versions)
                # Prepare evidence for single agent
                for cve in cves:
                    porting_type = "Not applicable"
                    has_patch, patch_info = check_patch_presence(cve, c)
                    if has_patch:
                        # patch_info = get_patch_info(cve, c)
                        patch_link = get_patch_link(patch_info)
                        if patch_link:
                            save_commit_diff_as_file(patch_link[0], cve)
                            try:
                                porting_type = classify_patch_type_from_diff("patches/"+cve+".patch", patch_link[0], current_dep.split('|')[2])
                            except Exception as e:
                                print(f"Error classifying patch type for {cve}: {e}")
                                porting_type = "Other"
                            if porting_type == 'Failure':
                                has_patch = False
                                porting_type = "Not applicable"




                    state["evidence"].setdefault(current_dep, {})[cve] = {
                        "reachable": reachable,
                        "has_patch": has_patch,
                        "porting_type": porting_type,
                        "clean_version": clean_version,
                        "cleaner_versions": cleaner_versions,
                    }
                # if current dep is vulnerable, send to single dep agent for reasoning
                break
        return state  # Central prepares the evidence and lets single agent reason next

    def single_dep_agent(state: ProjectState) -> ProjectState:
        dep = state["dependencies"][state["current_index"]]
        dep_evidence = state["evidence"].get(dep, {})
        if not dep_evidence:
            state["reasoning"][dep] = [{"role": "assistant", "content": "No CVEs so no action needed."}]
            state["current_index"] += 1
            return state
        evidence_lines = []
        for cve_id, data in dep_evidence.items():
            reachable_data = data.get('reachable', 'Unknown')
            if reachable_data:
                reachable_data = "Reachable at "+", ".join(reachable_data)
            else:
                reachable_data = "Not reachable"
            line = f"- {cve_id}: CVSS={data.get('cvss', 'N/A')}, Reachable={reachable_data}, Patch Available={data.get('has_patch', 'Unknown')}, Patch Porting Type={data.get('porting_type', 'Unknown')}, Clean Version={data.get('clean_version', 'N/A')}"
            evidence_lines.append(line)
        evidence_summary = "\n".join(evidence_lines) if evidence_lines else "No CVE evidence collected yet."

        prompt = f"""You are deciding how to prioritize remediation for the dependency '{dep}'.
        Here is the vulnerability evidence for this dependency:
        
        {evidence_summary}
        
        Your task is to output a prioritized list of remediation strategies in strict JSON format.
        Each item in the list should include:
        - a `strategy` field (i.e., "upgrade to version 2.3.1", "patch CVE-2022-12345", "migrate to library xyz", "ignore")
        - a `justification` field (brief reason for prioritization)
        - a `cost` field (a float between 0 and 10, where 1 is most desirable for one or more strategies if they must be conducted together. The cost is 3 is secondary)
        
        Guidelines:
        - Prioritize reachable or high-severity CVEs, but do no ignore unreachable or no patch CVE. If no patch available, try upgrades.
        - If a single upgrade can resolve multiple CVEs, prefer it over multiple patch actions.
        - Patching a single CVE is acceptable if the porting type is `Type I` or `Type II`. `Other` means the patch porting is difficult thus not recommended.
        - Migration should be last resort due to high effort unless strongly justified.
        - Only select the given strategy. Ignoring vulnerabilities is the least preferred. 
        - The primary strategy always has cost as 1.
        - One vulnerability should have all potential strategy listed, e.g. upgrades first and patch with higher cost.
        Strictly return only a JSON array with no additional explanation.
        Example output format:
        [
          {{
            "strategy": "upgrade to version 2.3.1",
            "justification": "Resolves 3 reachable CVEs with minimal change",
            "cost": 1.0
          }},
          {{
            "strategy": "patch CVE-2022-12345",
            "justification": "Patch available and the vulnerability is reachable",
            "cost": 3.0
          }}
        ]
        """

        result = agent.run(prompt)

        # Save the result into central reasoning
        state["reasoning"][dep] = [{"role": "assistant", "content": str(result)}]
        state["current_index"] += 1
        return state

    c = pymongo.MongoClient(MONGO_HOST, port=MONGO_PORT)
    # --- Graph wiring ---
    graph = StateGraph(ProjectState)
    graph.add_node("coordinator_agent", coordinator_agent)
    graph.add_node("single_dep_agent", single_dep_agent)

    graph.set_entry_point("coordinator_agent")

    graph.add_conditional_edges(
        "coordinator_agent",
        lambda state: "end" if state["done"] else "single_dep_agent",
        {
            "single_dep_agent": "single_dep_agent",
            "end": END
        }
    )

    graph.add_conditional_edges(
        "single_dep_agent",
        lambda state: "coordinator_agent" if not state["done"] else "end",
        {
            "coordinator_agent": "coordinator_agent",
            "end": END
        }
    )

    app = graph.compile()

    if os.path.exists("saved_states") and os.path.exists(f"saved_states/{depGraph.get_project_name()}_1_state.json"):
        initial_state: ProjectState = read_state(depGraph, "1")
    else:
    # if True:
        initial_state: ProjectState = {
            "dependencies": [],
            "evidence": {},
            "reasoning": {},
            "decisions": {},
            "current_index": 0,
            "depGraph": depGraph,
            "current_level": 1,
            "done": False,
        }
    if initial_state['done'] == False:
        result = app.invoke(initial_state, config={"recursion_limit": 500})
    else:
        result = initial_state

    print("\n🧠 Final Reasoning Summary:")
    for dep, logs in result["reasoning"].items():
        print(f"\n[{dep}]")
        for log in logs:
            print(log["content"])
    evidence = result["evidence"]
    # Populate the strategy in to nodes.
    for dep, logs in result["reasoning"].items():
        try:
            if 'No CVEs so no action needed.' in logs[0]["content"]:
                continue
            strategies = json.loads(logs[0]["content"])
            depGraph.get_node(dep).set_strategy(strategies)

            # create another dict of strategies for each cve
            cve_dict_strategies = defaultdict(list)
            cves = depGraph.get_cves(dep)
            for cve in cves:
                for strategy in strategies:
                    if cve.lower() in strategy['strategy'].lower() and 'patch' in strategy['strategy'].lower():
                        cve_dict_strategies[cve].append(strategy)
                    elif strategy['strategy'].lower().startswith('upgrade to version'):
                        cve_dict_strategies[cve].append(strategy)
                    elif strategy['strategy'].lower().startswith('migrate to'):
                        cve_dict_strategies[cve].append(strategy)
                    elif strategy['strategy'].lower().startswith('ignore'):
                        continue
                    else:
                        # If the strategy is not recognized, we can choose to ignore it or handle it differently.
                        cve_dict_strategies[cve].append(strategy)
            # Save the strategies into the node
            depGraph.get_node(dep).set_cve_strategies(cve_dict_strategies)
        except Exception as e:
            print(f"Error parsing JSON for {dep}: {e}")



    c.close()
    return result