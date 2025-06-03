import logging
logging.getLogger("root").setLevel(logging.WARNING)
logging.basicConfig(level=logging.ERROR)
total_jobs = 80
LLM_model = "gpt-4.1" #"gpt-4.1-mini"
MONGO_HOST = 'localhost'
MONGO_PORT = 27017

mongodb_host = MONGO_HOST
mongodb_port = MONGO_PORT
joern_cli_path = ''
repo_dir = 'repos/'
# Project Path for benchmark
target_project_path = '../maven_repos/original/'
data_path = 'data/'

# Soot
soot_path = "./soot-parser-1.0.0-jar-with-dependencies.jar "
pta_jar_path="libs/PTA/target/pta-1.0.0-uber.jar"
jar_repo = "jars/"
japicmp_path = ''
japicmp_mod_path = ''
repos_string = ''
# Working Dir
working_dir = './'
testcases_dir = './'
openai_token = ''
github_token = ''
refactoringMiner_path = './libs/RefactoringMiner/build/distributions/RefactoringMiner-3.0.9/bin/RefactoringMiner'

# semantic version
semver_host = 'localhost'#'155.69.151.221'
semver_port = 8090

# Graph API
graph_api_host = 'localhost'#'155.69.145.245'#'155.69.151.221'##'ec2-13-250-81-217.ap-southeast-1.compute.amazonaws.com'
graph_api_port = '8090'#'8085'

jar_timeout_default = 600
jar_timeout_short = 120
timeout_flag = "subprocess.TimeoutExpired"

time_difference_in_seconds = 60*60*12


regenerate = True
from_pom = False
small_task = True
pom_path = 'pom_dep_extractor/'
download_path = "jars/"
m2_path = ''
gav_info_json = "./maven_info_filter.json"
patch_path = "patches/"
patch_info = 'vulnerabilities/merged_cve_entries.json'
