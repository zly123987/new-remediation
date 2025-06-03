import json
from config import patch_info
from evaluation.get_dep_tree import get_cve_from_file
from utils.miscellaneous import get_vulnerable_class
from structures.dependencyGraph import DependencyGraph
from utils.db_utils import get_all_versions, get_clean_versions, get_cleaner_versions, get_cvss_from_mongo
from langchain_core.tools import tool


def get_vulenrabilities_for_gav(dependency_gav):
    """
    dependency_gav is a string in the format of group:artifact:version or group|artifact|version
    """
    return get_cve_from_file(dependency_gav)


def get_vulenrabilities_from_depGraph(dependency_gav, depGraph):
    """
    dependency_gav is a string in the format of group:artifact:version or group|artifact|version
    """
    return depGraph.get_cves(dependency_gav)


def get_reachable_cves(depdendency_gav: str, depGraph) -> bool:
    """
    dependency_gav is a string in the format of group:artifact:version or group|artifact|version
    """
    cg = depGraph.get_callgraph()
    if ':' in depdendency_gav:
        methods = cg.get(depdendency_gav.split(':')[0]+'|'+depdendency_gav.split(':')[1], [])
    if '|' in depdendency_gav:
        methods = cg.get(depdendency_gav.split('|')[0]+'|'+depdendency_gav.split('|')[1], [])
    cves = get_vulenrabilities_from_depGraph(depdendency_gav, depGraph)
    reachable_cve = []
    for cve in cves:
        vulnerable_methods = get_vulnerable_class([cve])
        if any([method in vulnerable_methods for method in methods]):
            reachable_cve.append(cve)

    return reachable_cve


def check_patch_presence(CVE_ID: str, c=None):
    if c is None:
        with open(patch_info) as f:
            if CVE_ID in json.load(f):
                return True, json.load(f)[CVE_ID]
    else:
        coll = c['remediation']['cve_patches']
        doc = coll.find_one({"cve": CVE_ID})
        if doc:
            return True, doc
    return False, {}

def get_patch_link(info):
    """
    get only commits
    """
    links = info['Patches']
    ret = []
    for link in links:
        if '/commit/' in link:
            ret.append(link)
    return ret

def get_patch_info(CVE_ID: str, c=None):
    if c is None:
        with open(patch_info) as f:
            d = json.load(f)
            if CVE_ID in d:
                return d[CVE_ID]
    else:
        coll = c['remediation']['cve_patches']
        doc = coll.find_one({"cve": CVE_ID})
        if doc:
            return doc
    return {}

def get_clean_version(dependency_gav):
    """
    dependency_gav is a string in the format of group:artifact:version or group|artifact|version
    """
    return get_clean_versions(dependency_gav)


def get_cleaner_version(dependency_gav):
    """
    dependency_gav is a string in the format of group:artifact:version or group|artifact|version
    """
    return get_cleaner_versions(dependency_gav)

def get_cvss(CVE_ID: str) -> float:
    return get_cvss_from_mongo(CVE_ID)



def tools_unit_tests():
    # --------------------------
    # Create test input data
    # --------------------------

    test_gavs = [
        "com.fasterxml.jackson.core|jackson-databind|2.9.9",
        "org.springframework|spring-core|5.2.3.RELEASE"
    ]

    subgraphs = {
        "edges": [
            (test_gavs[0], "org.test|example|1.0"),
            (test_gavs[1], "org.test|example|1.0")
        ],
        "root": "org.test|example|1.0"
    }

    depGraph = DependencyGraph(subgraphs, "test_project")
    depGraph.set_callgraph({
        "com.fasterxml.jackson.core|jackson-databind": ["Databind.readValue"],
        "org.springframework|spring-core": ["SpringHandler.handle"]
    })

    # --------------------------
    # Run Tests
    # --------------------------

    for gav in test_gavs:
        print(f"\n🧪 Testing: {gav}")
        vulns = get_vulenrabilities_for_gav(gav)
        vulns_graph = depGraph.get_cves(gav)
        reachable = get_reachable_cves(gav, depGraph)
        patch_info = {cve: get_patch_info(cve) for cve in vulns}
        cvss = {cve: get_cvss(cve) for cve in vulns}
        clean = get_clean_version(gav)
        cleaner = get_cleaner_version(gav)

        print(f"  • Vulns from file: {vulns}")
        print(f"  • Vulns from graph: {vulns_graph}")
        print(f"  • Reachable CVEs: {reachable}")
        print(f"  • Patch info: {patch_info}")
        print(f"  • CVSS: {cvss}")
        print(f"  • Clean versions: {clean}")
        print(f"  • Cleaner versions: {cleaner}")

