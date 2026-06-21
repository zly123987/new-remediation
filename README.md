# Beyond Upgrades: Agent-Based Automated Remediation for Vulnerabilities in Maven Projects
This is an agent-based remediation framework incoporating the upgrades and patch porting.


## CVEs assocaited with Maven artifact database file
The file is at `data/maven_nvd_cves.db.zip`.

## Runtime environment setup
1. This project relies on Python 3.9.6 with maven 3.9.9 with Java 8-22. To properly reproduce the results, please prepare the necessary components.
2. Setup Python by run `pip install -r requirements.txt`.
3. Setup Java for used libraries for this project to V22 for the compiled jar files to be loaded.
4. Config the GitHub token for patch crawling and the openai token for LangGraph in `config.py`.
5. This project relies on mongodb to store temporary data for acceleration. Please config the mongodb instance and set it at localhost:27017. Or you can config in the mongohost and mongoport in `config.py`.


## Inputs
1. The namelist of target projects is at `data/maven_modules.csv`. You can config which module to be run at `entry_agent.py` or let it run from the first by default.
2. The repos of target projects are by default at `../maven_repos/original/`. The projects snapshot on the date of submission can be accessed at [Zenodo](https://doi.org/10.5281/zenodo.20782332) due to the size limiation of GitHub repo.
3. This project relies on the complete Maven metadata and dependency relationships stored in mongodb. The bson files can be accessed at [Zenodo](https://doi.org/10.5281/zenodo.20782332).


## Get started
Run `entry_agent.py` to begin to iterate over the target Maven projects.



## File structures
```
├── agent                                  # Main directory for agent logic
│   ├── main.py                            # Entry point or main logic for the agent
│   ├── planning.py                        # Handles planning or decision-making for the agent
│   ├── preprocess.py                      # Preprocessing input data or setup for the agent
│   ├── prioritization_and_individual_suggestion.py  # Suggests priorities and actions
│   ├── states.py                          # Defines various states for the agent
│   └── tools                              # Helper tools for agent tasks
│       ├── cluster.py                     # Code for clustering related functionalities
│       ├── porting_module.py              # Tool/module for porting code or data
│       └── prioritization_evidence_collector.py # Collects evidence/data for prioritization
├── bom_evaluation.py                      # Evaluates Bill of Materials (BOM) for projects
├── bom_remediation.py                     # Suggests/remediates issues in BOM
├── call_graph                             # Directory for call graph generation
│   └── construct_call_graphs.py           # Code to build function/method call graphs
├── callgraph_normalization.py             # Normalizes/standardizes call graphs
├── compatibility                          # Directory for compatibility checks/tools
│   ├── get_break.py                       # Finds breaking changes between versions
│   └── text_successive_versions.py        # Analyzes text between successive versions
├── config.py                              # Configuration settings for the project
├── data                                   # Data directory
│   └── maven_modules.csv                  # List of Maven modules (input data)
├── download_all_jar.py                    # Script to download all required JAR files
├── download_pom.py                        # Script to download POM files
├── entry_agent.py                         # Entry point to run the agent
├── entry_evaluation.py                    # Entry point for evaluation logic
├── evaluation                             # Directory for evaluation scripts
│   ├── evaluate_new_tool.py               # Script to evaluate a new tool or method
│   ├── get_dep_tree.py                    # Gets dependency tree for projects
│   └── testing_compilation_n_unit_tests.py# Runs compilation and unit tests for evaluation
├── exceptions                             # Custom exception definitions
│   ├── DependencyNotFound.py              # Exception for missing dependencies
│   ├── DependencyVersionNotMatch.py       # Exception for dependency version mismatch
│   └── NoSolutionFound.py                 # Exception when no solution/remediation is found
├── libs                                   # Third-party and local Java libraries
│   ├── apiGetter.jar                      # JAR for API extraction/getting
│   ├── callGraphGeneration.jar            # JAR for generating call graphs
│   ├── PTA                                # Java project for program analysis Points-To Analysis)
│   │   ├── pom.xml                        # Maven build configuration for PTA
│   │   ├── sootOutput                     # Output directory from Soot (static analysis tool)
│   │   ├── src                            # Java source code
│   │   │   ├── main
│   │   │   │   ├── java
│   │   │   │   │   └── org
│   │   │   │   │       └── remediation
│   │   │   │   │           └── ClassUsageExtractor.java    # Extracts class usage in Java code
│   │   │   │   └── resources              # Project resources
│   │   │   └── test
│   │   │       └── java                   # Java test source code
│   ├── soot-4.2.0-jar-with-dependencies.jar # Soot static analysis tool (with dependencies)
│   ├── soot.jar                           # Soot static analysis tool (base)
│   └── sootTest-1.0-SNAPSHOT-jar-with-dependencies.jar # Custom Soot test JAR
├── README.md                              # This file
├── requirements.txt                       # Python dependencies for the project
├── structures                             # Data structures used in the project
│   ├── dependencyGraph.py                 # Implements graph data structure for dependencies
│   └── Node.py                            # Defines node objects for dependency graphs
└── utils                                  # Utility/helper scripts for various tasks
    ├── change_mvn_settings.py             # Script to change Maven settings.xml
    ├── check_compilation.py               # Checks if code compiles
    ├── class_method_parser.py             # Parses class/method information
    ├── count_remediated_data.py           # Counts/analyses remediation data
    ├── cve_func_importer.py               # Imports CVE-related functions/data
    ├── db_utils.py                        # Database utility functions
    ├── find_reachable_path.py             # Finds reachable paths in graphs
    ├── get_violin_graph_data.py           # Prepares data for violin graph plotting
    ├── graph_api.py                       # Graph API helper functions
    ├── incompatibility_calculation.py     # Calculates incompatibilities
    ├── miscellaneous.py                   # Miscellaneous utilities
    ├── networkx.py                        # Utility functions using networkx library
    ├── parse_baseline_raw.py              # Parses raw baseline data
    ├── parse_japi-compliance.py           # Parses japi-compliance checker output
    ├── parse_japicmp.py                   # Parses japicmp output (Java API compare tool)
    ├── parse_patch.py                     # Parses patch files
    ├── parse_scantist_raw.py              # Parses raw output from Scantist
    ├── parse_snyk_raw.py                  # Parses Snyk raw output
    ├── parse_steady_raw.py                # Parses raw output from Steady
    ├── parse_tool_raw.py                  # Parses raw output from generic tools
    ├── patching_difficulty.py             # Assesses difficulty of patching
    ├── points_to_analysis.py              # Handles points-to analysis tasks
    ├── pom_modifier.py                    # Modifies Maven pom.xml files
    ├── prune_graph_methods_for_reachability.py # Prunes graph methods for reachability analysis
    ├── prune_new_cve_functions.py         # Removes/prunes newly identified CVE functions
    ├── steady_cve_parser.py               # Parses CVEs from Steady output
    ├── sum_benchmark_to_csv.py            # Summarizes benchmarks and exports to CSV
    ├── version_utils.py                   # Utility functions for version handling
    └── visualization.py                   # Visualization utilities (plots, graphs, etc.)
```


## PoC-Based Security-Correctness Validation (50 CVEs)

The `pocs/` folder contains an end-to-end PoC validation of 50 CVEs sampled from the ported patches. For each CVE, a public PoC payload is replayed against (a) the vulnerable dependency JAR and (b) the remediated dependency JAR; the patch is considered effective if the exploit path is reached on (a) and blocked on (b).

### One-line reproduction (Docker)

```bash
cd pocs/
docker build -t remediation-pocs .
docker run --rm remediation-pocs                # prints "Final: 50 pass, 0 fail"
```

Builds on both `linux/amd64` and `linux/arm64`. The image bundles JDK 17 + Zulu JDK 8 + Maven + all 56 dependency JARs + 4 locally-rebuilt patched JARs + 47 PoC payloads + 8 harness Maven projects. Total image size ≈ 800 MB. See `pocs/DOCKER.md` for buildx multi-arch instructions and interactive use.

### Local reproduction (host JDK)

Requires JDK 17 and a JDK 8 install. Point `JAVA8_HOME` at your JDK 8 root, then:

```bash
cd pocs/
# 1. Build the 8 harness JARs
for h in jackson snakeyaml snappy xstream commons_beanutils fastjson spel shiro; do
  (cd harnesses/$h && mvn -q clean package -DskipTests)
done
# 2. Rebuild gadget stubs
cd gadgets && rm -rf classes && mkdir -p classes && \
  find src -name '*.java' | xargs javac -d classes -source 1.8 -target 1.8 && \
  (cd classes && jar cf ../gadget-stubs.jar .) && cd ..
# 3. Run the audit
bash scripts/run_audit.sh
```

### Layout

```
pocs/
├── Dockerfile                # Multi-arch reproduction container
├── DOCKER.md                 # Container usage instructions
├── README.md                 # PoC methodology overview
├── results/results.csv       # 50 CVEs × {library, version, type, vulnerable→patched outcome, gadget, notes}
├── harnesses/                # 8 Maven harness projects (one per library family)
├── gadgets/                  # 36 stub gadget classes (compiled into gadget-stubs.jar)
├── payloads/                 # 47 PoC payload files (.json / .yaml / .xml)
├── deps/                     # 56 vulnerable + fixed library JARs + real gadget JARs
├── patched_jars/             # 4 locally-rebuilt patched JARs (jackson 2.9.8 / 2.12.6)
├── scripts/run_audit.sh      # Runs all 50 PoCs, reports pass/fail
└── targets.csv               # Candidate CVE shortlist used to drive sample selection
```

### Sample composition

- **Type distribution:** 34 / 12 / 4 (Type I / II / III+)
- **Libraries (8):** jackson-databind, snakeyaml, snappy-java, xstream, commons-beanutils, fastjson, apache-shiro, spring-expression
- **PoC provenance:** 22 reused from public sources (14 from third-party security-researcher GitHub repos surfaced via Exploit-DB / GHSA / NVD / `trickest/CVE` / `nomi-sec/PoC-in-GitHub`; 8 from upstream-authored test cases bundled in the security-fix commit itself); 28 curated by reading the advisory and instantiating the library's documented exploit template with the gadget FQN taken verbatim from the patch diff.
