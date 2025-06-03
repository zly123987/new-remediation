import json
import subprocess

from sqlalchemy.ext.automap import automap_base
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
import pymongo
from datetime import datetime

from config import mongodb_host, mongodb_port, User, Password, Host, DB
from exceptions.DependencyNotFound import DependencyNotFoundError
from pom_dep_extractor.extract_pom_dep import populate_dep


c = pymongo.MongoClient(mongodb_host,
                        port=mongodb_port)
maven_deps = c['library-crawler']['maven_deps']
maven = c['library-crawler']['maven']
def update_cvss(collection, cvss_col):
    timestamp = collection.find_one({'key': 'timestamp'})['timestamp']
    cvss_col.create_index('cve')
    Base = automap_base()
    # Create engine, session
    engine = create_engine(f'postgresql+psycopg2://{User}:{Password}@{Host}:5432/{DB}',
                          client_encoding='utf-8')
    session = Session(engine)
    # Reflect the tables
    Base.prepare(engine, reflect=True)
    # Mapped classes are now created with names by default
    # matching that of the table name.
    si = Base.classes.scantist_securityissue
    cvss = Base.classes.scantist_cvssv3
    # TODO: get only specific columns
    vul_query_result = (session
                              .query(cvss, si)
                              .filter(si.id==cvss.vulnerability_id,cvss.created>timestamp)
                              .with_entities(si.public_id, cvss.score, cvss.created))
    count =0
    print('Populating')
    for each in vul_query_result:
        print(count)
        cvss_col.update_one({'cve': each[0]}, {'$set':{'cve':each[0], 'cvss': each[1], 'created': each[2]}}, upsert=True)
        count +=1

    collection.update_one({'key':'timestamp'}, {'$set':{'timestamp': datetime.now(tz=None)}})
def get_cvss(cves, cvss_col):
    ret = {}
    for cve in cves:
        doc = cvss_col.find_one({'cve': cve})
        if doc:
            ret[cve] = doc['cvss']
        else:
            ret[cve] = 0
    return ret

def generate_dep_now(gav):
    gav = gav.replace('|', ':')
    open('tmp/gavs.json', 'w').write(json.dumps([gav]))
    subprocess.call(['java', '-jar', './utils/dependency/maven-resolver-provider-3.6.3-jar-with-dependencies.jar', 'tmp/gavs.json'])


def get_default_version(parent_gav, dep_ga, c):
    maven_deps = c['library-crawler']['maven_deps']
    populate_dep(parent_gav, c)
    doc = maven_deps.find_one(
        {'parent': parent_gav.replace('|', ':')})
    default_version = ''
    if doc:
        for dep in doc['dependencies']:
            dep_ga_in_doc = dep['dep'].replace(':' + dep['dep'].split(':')[-1], '')
            if dep_ga_in_doc == dep_ga.replace('|', ':'):
                default_version = dep['dep'].split(':')[-1]
    # else:
        # raise DependencyNotFoundError("Cannot find deps for: " + parent_gav.replace('|', ':'))
        # print("Cannot find deps for: " + parent_gav.replace('|', ':'))
    if default_version == '':
        # raise DependencyNotFoundError("Cannot find deps for: " + parent_gav.replace('|', ':')+'-->'+dep_ga.replace('|', ':'))
        # print("Cannot find deps for: " + parent_gav.replace('|', ':')+'-->'+dep_ga.replace('|', ':'))
        return None
    return default_version

def dictize_deps(doc):
    ret = {}
    for dep in doc['dependencies']:
        if dep['dScope']!= 'compile' and dep['dScope']!='runtime':
            continue
        if dep['isoptional']== "true":
            continue
        g,a,v = dep['dep'].split(':')
        ret[g+'|'+a] = v
    return ret


def get_new_versions(gav, c):
    g, a, v = gav.split('|')
    maven = c['library-crawler']['maven']

    ret = []
    for doc in maven.find({'group': g, 'artifact': a}):
        ret.append(doc['version'])
    if '' in ret:
        ret.remove('')
    # sort ret semantically
    from utils.version_utils import _sort  as sort_maven_versions
    ret = sort_maven_versions(ret)
    if v in ret:
        return ret[ret.index(v):]
    return ret

def get_all_versions(ga, maven):
    g, a = ga.split('|')
    ret = []
    for doc in maven.find({'group': g, 'artifact': a}):
        ret.append(doc['version'])
    if '' in ret:
        ret.remove('')
    return ret

def get_cve_from_mongo(gav, c):
    cve_mapping_coll = c['remediation']['cve_mapping']
    if ':' in gav:
        gav = gav.replace(':', '|')
    cve_mapping_coll.create_index([("gav")])
    doc = cve_mapping_coll.find_one({'gav': gav})
    if doc:
        cves = doc['cves']
        if len(cves) > 0:
            return list(set(each for each in cves if 'SEC' not in each))
    else:
        cves = []
    return cves

def get_clean_versions(gav):
    if ':' in gav:
        gav = gav.replace(':', '|')
    if gav.count('|') ==1:
        g, a = gav.split('|')
        v = ''
    elif gav.count('|') == 2:
        g, a, v = gav.split('|')
    c = pymongo.MongoClient(mongodb_host, port=mongodb_port)
    maven = c['library-crawler']['maven']
    maven.create_index([("group", pymongo.ASCENDING), ("artifact", pymongo.ASCENDING)])
    maven.create_index([("group", pymongo.ASCENDING), ("artifact", pymongo.ASCENDING), ("version", pymongo.ASCENDING)])
    all_versions = get_all_versions(g+'|'+a, maven)

    ret = []
    for ver in all_versions:
        if ver == v:
            continue
        cves = get_cve_from_mongo(g+'|'+a+'|'+ver, c)
        if len(cves)==0:
            ret.append(ver)
    c.close()
    return ret

def get_cleaner_versions(gav):
    if ':' in gav:
        gav = gav.replace(':', '|')
    g, a, v = gav.split('|')
    c = pymongo.MongoClient(mongodb_host, port=mongodb_port)
    maven = c['library-crawler']['maven']
    all_versions = get_all_versions(g+'|'+a, maven)

    current_cves = get_cve_from_mongo(gav, c)
    ret = {v: current_cves}
    for ver in all_versions:
        if ver == v:
            continue
        cves = get_cve_from_mongo(g+'|'+a+'|'+ver, c)
        if len(cves)<len(current_cves):
            ret[ver] = cves
    c.close()
    return ret

def get_cvss_from_mongo(cve):
    c = pymongo.MongoClient(mongodb_host, port=mongodb_port)
    cves_coll = c['remediation']['cves']
    doc = cves_coll.find_one({'cve_id': cve})
    cvss = 0
    if doc:
        cvss = doc.get('impact',{}).get('baseMetricV3',{}).get('cvssV3',{}).get('baseScore', 0)
        if cvss == 0:
            cvss = doc.get('impact',{}).get('baseMetricV2',{}).get('cvssV2',{}).get('baseScore', 0)
    c.close()
    return cvss

