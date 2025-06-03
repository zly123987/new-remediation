from collections import deque, defaultdict

import pymongo

from config import MONGO_HOST, MONGO_PORT
from utils.db_utils import get_default_version
from utils.incompatibility_calculation import is_compatible_static
from utils.points_to_analysis import pta_usage, downstream_usage

from z3 import *

def list_all_solver_variables(solver):
    """
    Inspects all variables and their appearances in assertions of a Z3 Optimize solver.
    """
    print("📌 Extracting all variables from solver assertions...")

    all_vars = set()
    asserted_vars = set()

    # Traverse all constraints in the solver
    for assertion in solver.assertions():
        vars_in_this = set()

        def collect_vars(expr):
            if is_const(expr) and expr.decl().kind() == Z3_OP_UNINTERPRETED:
                vars_in_this.add(expr)
            for child in expr.children():
                collect_vars(child)

        collect_vars(assertion)
        asserted_vars |= vars_in_this

    print(f"\n🧮 Total unique variables used in assertions: {len(asserted_vars)}")
    for var in sorted(asserted_vars, key=lambda x: str(x)):
        print(f"  • {var}")

    # Now scan solver internal variables via all objectives
    try:
        objectives = solver.objectives()
    except:
        objectives = []

    for obj in objectives:
        def collect_all_vars(expr):
            if is_const(expr) and expr.decl().kind() == Z3_OP_UNINTERPRETED:
                all_vars.add(expr)
            for child in expr.children():
                collect_all_vars(child)
        collect_all_vars(obj)

    print(f"\n🧩 Total variables in objectives: {len(all_vars)}")
    for var in sorted(all_vars, key=lambda x: str(x)):
        print(f"  • {var}")

    # Show those in objectives but not in assertions
    unasserted = all_vars - asserted_vars
    if unasserted:
        print("\n⚠️ Variables used in objectives but missing from any assertion:")
        for var in sorted(unasserted, key=lambda x: str(x)):
            print(f"  ❗ {var}")
    else:
        print("\n✅ All objective variables are used in assertions.")

def debug_solver(solver):
    print("\n=== 🔍 Solver Diagnostics ===")

    # 1. All hard constraints
    print("\n📌 Constraints (assertions):")
    for i, constraint in enumerate(solver.assertions(), 1):
        print(f"  [{i}] {constraint}")

    # 2. All optimization goals
    try:
        print("\n💰 Optimization objectives:")
        for obj in solver.objectives():
            print(f"  - {obj}")
    except:
        print("  (No objectives or not an Optimize instance)")


    # list_all_solver_variables(solver)
    print("\n=== End of Diagnostics ===\n")

def cluster_and_solve(depGraph):
    """
    Extracts the first remediation cluster from the depGraph
    based on PTA usage and semantic dependency conditions.
    """
    c = pymongo.MongoClient(MONGO_HOST, port=MONGO_PORT)
    for level in range(1, 10):
        # Get nodes in a sequence
        sons = depGraph.get_nodes_by_level(level)
        # initial usage graph
        visited = [depGraph.root]

        for son in sons:
            cluster = [son]
            next_ = [son]
            while len(next_):
                current = next_.copy()
                next_ = []
                for son in current:
                    if son in visited:
                        break
                    deps = son.get_sons()
                    for dep in deps:
                        if dep in visited:
                            continue
                        if include_for_same_group(son, dep) and dep not in cluster:
                            cluster.append(dep)
                            visited.append(dep)
                        elif dep.get_usage() != set() and include_for_potential_conflict(son, dep) and dep not in cluster:
                            cluster.append(dep)
                            visited.append(dep)

                        # for next round
                        if len(dep.get_parents())>1:
                            parents = dep.get_parents()
                            for parent in parents:
                                if parent.get_ga() == son.get_ga():
                                    continue
                                if parent in visited:
                                    continue
                                if parent.get_usage() == set():
                                    continue
                                else:
                                    if include_for_potential_conflict(son, parent) and parent not in cluster:
                                        cluster.append(parent)
                                        visited.append(parent)
                                        next_.append(parent)

            # Derive a cluster
            solve_cluster_by_cve(cluster, c)


            # update the call graph and usage graph accordingly
            for node in cluster:
                depGraph.update_call_graph(node, c)
            depGraph.update_flattened_callee_graph()
            depGraph.calculate_usage()

            # save depgraph
            depGraph.save_to_pickle(f"saved_depGraphs_cluster/{depGraph.get_project_name()}.pkl")









    c.close()
    return depGraph


def include_for_potential_conflict(u, v):
    """Cluster inclusion logic for potential conflicts."""
    # Check if u and v share a common parent or child
    if len(v.get_parents())>2:
        return True
    # Check if u and v have the same group id
    if u.get_ga().split('|')[0] == v.get_ga().split('|')[0]:
        return True
    return False

def include_for_same_group(u, v):
    """Cluster inclusion logic for same group."""
    # Check if u and v have the same group id
    if u.get_ga().split('|')[0] == v.get_ga().split('|')[0]:
        return True
    return False

def should_include(u, v):
    """Cluster inclusion logic between two nodes (u, v)."""
    # potential conflict
    if len(v.get_parents())>2:
        return True
    # if depGraph.share_common_parent_or_child(u, v):
    #     return True
    # same group id
    if u.get_ga().split('|')[0] == v.get_ga().split('|')[0]:
        return True
    return False



def solve_cluster_by_cve(cluster_nodes, c):
    solver = Optimize()

    version_vars = {}      # (node_id, cve_id, version) -> Bool
    strategy_vars = {}     # (node_id, cve_id, strategy) -> Bool
    cve_cost_terms = []

    for node in cluster_nodes:
        node_id = node.get_ga()
        # if node.get_ga() != 'io.netty|netty-all':
        #     continue
        versions = node.get_candidates()
        cve_dict = node.get_cve_strategies()
        affected_versions = node.get_cleaner_versions()
        # remove non-vulnerable versions
        if isinstance(affected_versions, dict):
            affected_versions = {v: cves for v, cves in affected_versions.items() if len(cves) > 0}

        # === Extract preferred costs from agent/planner output ===
        strategies = node.get_strategy()
        preferred_upgrade_costs = {}
        preferred_patch_costs = {}
        preferred_migration_costs = {}






        for item in strategies:
            strategy = item["strategy"]
            cost = item["cost"]
            if strategy.lower().startswith("upgrade to version"):
                version = strategy.replace("upgrade to version", "").strip()
                preferred_upgrade_costs[version] = cost
            elif strategy.lower().startswith("patch cve-"):
                cve_id = strategy.split("patch")[1].strip().upper()
                preferred_patch_costs[cve_id] = cost
            elif strategy.lower().startswith("migrate to"):
                preferred_migration_costs[strategy] = cost

        # === Generate incremental version costs
        incremental_upgrade_costs = {}
        base_cost = 2.1
        step = 0.02
        max_cost = 2.9
        for i, v in enumerate(versions):
            if v == node.get_original_version():
                cost = 0
                incremental_upgrade_costs[v] = cost
                continue
            cost = min(base_cost + i * step, max_cost)
            incremental_upgrade_costs[v] = round(cost, 2)

        # Track upgrade version usage per node (for global upgrade consistency)
        upgrade_vars_all = []

        # === Initialize version marker vars (shared per node) ===
        version_marker_vars = {}  # (node_id, version) -> Bool
        for v in versions:
            v_marker = Bool(f"vsel_{node_id}_{v}")
            version_marker_vars[(node_id, v)] = v_marker

        for v in affected_versions:
            v_marker = Bool(f"vsel_{node_id}_{v}")
            version_marker_vars[(node_id, v)] = v_marker

        # === Version option variables per VULNERABLE node ===
        for cve_id, cve_data in cve_dict.items():
            s_vars = []
            upgrade_vars = []

            # === Version option variables per CVE
            for v in versions:

                x_var = Bool(f"x_{node_id}_{cve_id}_{v}")
                if (node_id, cve_id, v) not in version_vars:
                    version_vars[(node_id, cve_id, v)] = x_var
                upgrade_cost = preferred_upgrade_costs.get(v, incremental_upgrade_costs.get(v, 2.0))
                if not isinstance(upgrade_cost, float):
                    upgrade_cost = 2.0
                cve_cost_terms.append(If(x_var, RealVal(upgrade_cost), RealVal(0)))
                upgrade_vars.append(x_var)
                s_vars.append(x_var)

                # === Link x_var to version marker
                v_marker = version_marker_vars[(node_id, v)]
                solver.add(Implies(x_var, v_marker))

            # === Strategy option variables per CVE
            for strategy_option in cve_data:
                strategy = strategy_option["strategy"]
                if strategy.lower() == "ignore":
                    continue
                if strategy.lower().startswith("patch") and cve_id.lower() in strategy.lower():
                    s_var = Bool(f"s_{node_id}_{cve_id}_{strategy}")
                    strategy_vars[(node_id, cve_id, strategy)] = s_var
                    s_vars.append(s_var)
                    cost = preferred_patch_costs.get(cve_id, 3.0)
                    if not isinstance(cost, float):
                        cost = 3.0
                    cve_cost_terms.append(If(s_var, RealVal(cost), RealVal(0)))
                elif strategy.lower().startswith("migrate") and cve_id.lower() in strategy.lower():
                    s_var = Bool(f"s_{node_id}_{cve_id}_{strategy}")
                    strategy_vars[(node_id, cve_id, strategy)] = s_var
                    s_vars.append(s_var)
                    cost = preferred_migration_costs.get(strategy.lower(), 5.0)
                    if not isinstance(cost, float):
                        cost = 5.0
                    cve_cost_terms.append(If(s_var, RealVal(cost), RealVal(0)))

                else:
                    cost = 2.0





            # === Constraint: strategy applies only if vulnerable version selected
            if isinstance(affected_versions, dict):
                sorted_affected = sorted(affected_versions.items(), key=lambda item: len(item[1]))  # sort by # of CVEs
                for i, (v, _) in enumerate(sorted_affected):
                    x_var = Bool(f"x_{node_id}_{cve_id}_{v}")
                    if (node_id, cve_id, v) not in version_vars:
                        version_vars[(node_id, cve_id, v)] = x_var
                    fallback_cost = round(4.0 + i * 0.2, 2)  # starts at 4.0+, increasing
                    if not isinstance(fallback_cost, float):
                        fallback_cost = 4.0
                    cve_cost_terms.append(If(x_var, RealVal(fallback_cost), RealVal(0)))
                    upgrade_vars.append(x_var)
                    s_vars.append(x_var)

                    # Also link fallback version to version marker
                    v_marker = version_marker_vars[(node_id, v)]
                    solver.add(Implies(x_var, v_marker))
            else:
                allowed_version_bools = [version_vars[(node_id, cve_id, v)] for v in affected_versions]
                if allowed_version_bools:
                    solver.add(Implies(Sum([If(version_vars[(node_id, cve_id, v)], 1, 0) for v in affected_versions]) >= 1,
                                       Sum([If(vb, 1, 0) for vb in allowed_version_bools]) >= 1))

            # === Constraint: One strategy (including upgrade) must be selected
            solver.add(Sum([If(sv, 1, 0) for sv in s_vars]) == 1)
            upgrade_vars_all.extend(upgrade_vars)


            # === Constraint: One strategy (including upgrade) must be selected
            if len(s_vars) > 0:
                solver.add(Sum([If(sv, 1, 0) for sv in s_vars]) <= 1)
        # === Version option variables per NON-VULNERABLE node ===
        # === Version option variables per CVE
        if len(cve_dict) ==0:
            s_vars = []
            upgrade_vars = []
            for v in versions:
                x_var = Bool(f"x_{node_id}_dummy_{v}")
                if (node_id, 'dummy', v) not in version_vars:
                    version_vars[(node_id, 'dummy', v)] = x_var
                upgrade_cost = preferred_upgrade_costs.get(v, incremental_upgrade_costs.get(v, 2.0))
                if not isinstance(upgrade_cost, float) and not isinstance(upgrade_cost, int):
                    upgrade_cost = 2.0
                cve_cost_terms.append(If(x_var, RealVal(upgrade_cost), RealVal(0)))
                upgrade_vars.append(x_var)
                s_vars.append(x_var)

                # === Link x_var to version marker
                v_marker = version_marker_vars[(node_id, v)]
                solver.add(Implies(x_var, v_marker))

            upgrade_vars_all.extend(upgrade_vars)

        # === Final Constraint: At most one version selected for upgrade across CVEs
        solver.add(Sum([If(vm, 1, 0) for vm in version_marker_vars.values()]) == 1)

        # === Constraint: Only one upgrade version per node (across CVEs)
        # solver.add(Sum([If(v, 1, 0) for v in upgrade_vars_all]) == 1)

        # Filter candidate versions based on compatibility
        # === Static compatibility constraints per node ===
        parents = node.get_parents()
        for parent in parents:
            if parent in cluster_nodes:
                parent_id = parent.get_ga()
                for parent_candidate_version in parent.get_candidates():
                    # get parent of parent's usage
                    pp_usage = set()
                    for pp in parent.get_parents():
                        pp_usage = pp_usage.union(pp.get_usage())
                    # set parent usage
                    parent_usage = downstream_usage(pp_usage, parent.get_jar(parent_candidate_version))


                    breaking_index = -1
                    for i, v in enumerate(versions):
                        # get parent's usage
                        node_usage = downstream_usage(parent_usage, node.get_jar(v))
                        node.set_temp_usage(node_usage)
                        this_version = get_default_version(parent.get_ga()+'|'+parent_candidate_version, node.get_ga(), c)
                        if not is_compatible_static(node, v, c, this_version):
                            breaking_index = i
                            break
                    # get v and the rest versions
                    rest_versions = versions[breaking_index:]
                    for v in rest_versions:
                        if v==node.get_original_version() and parent_candidate_version==parent.get_original_version():
                            continue
                        node_cves = node.get_node_cves()
                        if len(node_cves) > 0:
                            for cve_id in node_cves:
                                var_key = (node_id, cve_id, v)
                                parent_cves = parent.get_node_cves()
                                if parent_cves:
                                    for parent_cve in parent_cves:
                                        if parent_cve in node_cves:
                                            # Block this pair only if parent selects incompatible version
                                            solver.add(Not(And(version_vars.get(var_key), version_vars.get((parent_id, parent_cve, parent_candidate_version), Bool(f"x_{parent_id}_{parent_cve}_{parent_candidate_version}")))))
                                else:
                                    # No parent CVEs, but still need to block this pair
                                    solver.add(Not(And(version_vars.get(var_key), version_vars.get((parent_id, 'dummy', parent_candidate_version), Bool(f"x_{parent_id}_dummy_{parent_candidate_version}")))))
                        else:
                            # meaning this node is clean but we still need to set up a dummy cve
                            var_key = (node_id, "dummy", v)
                            if var_key in version_vars:
                                parent_cves = parent.get_node_cves()
                                if parent_cves:
                                    for parent_cve in parent_cves:
                                        if parent_cve in node_cves:
                                            # Block this pair only if parent selects incompatible version
                                            solver.add(Not(And(version_vars.get(var_key), version_vars.get((parent_id, parent_cve, parent_candidate_version)))))
                                else:
                                    # No parent CVEs, but still need to block this pair
                                    solver.add(Not(And(version_vars.get(var_key), version_vars.get((parent_id, 'dummy', parent_candidate_version), Bool(f"x_{parent_id}_dummy_{parent_candidate_version}")))))


                    # reset temp usage
                    node.set_temp_usage(set())

            else:
                # If the parent is out of reach, then just rule out the incompatible
                breaking_index = -1
                for i, v in enumerate(versions):
                    # get parent's usage
                    if not is_compatible_static(node, v, c):
                       breaking_index = i
                       break

                rest_versions = versions[breaking_index:]
                for v in rest_versions:
                    if v==node.get_original_version():
                        continue
                    node_cves = node.get_node_cves()
                    if len(node_cves) > 0:
                        for cve_id in node_cves:
                            var_key = (node_id, cve_id, v)
                            if var_key in version_vars:
                                solver.add(Not(version_vars[var_key]))
                    else:
                        var_key = (node_id, "dummy", v)
                        if var_key in version_vars:
                            solver.add(Not(version_vars[var_key]))


    # debug solver

    for i, term in enumerate(cve_cost_terms):
        if not hasattr(term, "as_ast"):
            print(f"❌ Invalid Z3 expression at index {i}: {term} ({type(term)})")
    if len(cve_cost_terms) == 0:
        for node in cluster_nodes:
            node.set_preferred(node.get_original_version())
            return True
    # === Objective: minimize total remediation cost ===
    solver.minimize(Sum(cve_cost_terms))

    # debug_solver(solver)
    # === Solve and update ===
    if solver.check() == sat:
        model = solver.model()
        for node in cluster_nodes:
            node.selected_version = None
            selected_versions = {}

            for v in node.get_candidates():
                node_cves = node.get_node_cves()
                if len(node_cves) == 0:
                    # If no CVEs, just select the version
                    if model.evaluate(version_vars.get((node.get_ga(), 'dummy', v)), model_completion=True):
                        selected_versions[v] = selected_versions.get(v, 0) + 1
                for cve_id in node_cves:
                    if (node.get_ga(), cve_id, v) not in version_vars:
                        continue
                    if model.evaluate(version_vars.get((node.get_ga(), cve_id, v)), model_completion=True):
                        selected_versions[v] = selected_versions.get(v, 0) + 1

            if selected_versions:
                # Use most selected version (only one should exist)
                preferred_version = max(selected_versions.items(), key=lambda x: x[1])[0]
                node.set_preferred(preferred_version)
            else:
                # Fallback: use original version if nothing selected
                preferred_version = node.get_original_version()
                node.set_preferred(preferred_version)

            ss = node.get_selected_strategies()
            cve_dict = node.get_cve_strategies()
            for cve_id, cve_data in cve_dict.items():
                for strategy_option in cve_data:
                    s = strategy_option["strategy"]
                    if (node.get_ga(), cve_id, s) in strategy_vars and \
                       model.evaluate(strategy_vars[(node.get_ga(), cve_id, s)], model_completion=True):
                        ss[cve_id] = s
            node.set_selected_strategies(ss)

        return True
    else:
        print("❌ No valid remediation plan found.")
        return False
