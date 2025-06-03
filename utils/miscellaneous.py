import csv
import functools
import os
import time

from config import m2_path
from download_all_jar import download_one_jar
from jar_config import jar_path

cve_cls_mapping = 'cve_func_10_22.csv'
def get_vulnerable_class(cves=[]):
    classes = {}
    methods = {}
    cveset = set()
    with open(cve_cls_mapping) as f:
        cve_funcs = csv.reader(f)
        for index, line in enumerate(cve_funcs):
            if index==0:
                continue
            if line[0] not in cves:
                continue
            if line[17]:
                methods[line[17]] = line[0]
                cveset.add(line[0])
            classes[line[3]] = line[0]
            cveset.add(line[0])
    return classes, methods, cveset
def get_attributes(s):
    if ':' in s:
        cl, method, = s.split(':')
        clss = cl.split('.')[-1]
        pkg = cl.replace(clss, '')
        method_name = ""
        arguments = ""
        method_match = re.search('(.*)\((.*)\)$', method)
        if method_match:
            method_name = method_match.group(1)
            arguments = method_match.group(2)
        return pkg, clss, method_name, arguments
    else:
        print(s)
        exit()
        return "", "", "", ""
def timer(func):
    """Print the runtime of the decorated function"""

    @functools.wraps(func)
    def wrapper_timer(*args, **kwargs):
        start_time = time.perf_counter()  # 1
        print(f"Running {func.__name__!r}")
        value = func(*args, **kwargs)
        end_time = time.perf_counter()  # 2
        run_time = end_time - start_time  # 3
        print(f"Finished {func.__name__!r} in {run_time:.4f} secs")
        return value

    return wrapper_timer

def get_jar_path(gav1):
    g, a, v = gav1.split('|')
    if os.path.exists(m2_path + '/' + g.replace('.', '/') + '/' + a + '/' + v + '/' + a + '-' + v + '.jar'):
        jar1 = m2_path + '/' + g.replace('.', '/') + '/' + a + '/' + v + '/' + a + '-' + v + '.jar'
    elif os.path.exists(os.path.join(jar_path, a + '-' + v + '.jar')):
        jar1 = os.path.join(jar_path, a + '-' + v + '.jar')
    else:
        print('Downloading ' + gav1, '\r', end='', flush=True)
        download_one_jar(gav1)
        jar1 = os.path.join(jar_path, a + '-' + v + '.jar')
    return jar1