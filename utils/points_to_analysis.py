import csv
import os
import subprocess
from collections import defaultdict

from config import pta_jar_path


def pta_usage(jar1, jar2):
    """
    Compare two jars and return the usage pairs.
    """
    os.makedirs('pta_tmp', exist_ok=True)
    name = jar1.split('/')[-1].split('.')[0]
    out1 = set()
    in1 = defaultdict(set)
    try:
        # Step 2: Run the PTA JAR
        subprocess.run([
            "java", "-jar", pta_jar_path,
            jar1,
            "pta_tmp/"+name+'.csv',
        ], check=True)

        # Step 3: Parse the CSV into usage pairs

        with open("pta_tmp/"+name+'.csv', newline='', encoding='utf-8') as csvfile:
            for row in csv.reader(csvfile):
                out1.add(row[1].strip())


    except subprocess.CalledProcessError as e:
        print(f"❌ Failed to run PTA JAR: {e}, {jar1}")
        return set()
    finally:
        if os.path.exists("pta_tmp/" + name + '.csv'):
            os.remove("pta_tmp/" + name + '.csv')
    try:
        # Step 4: Run the PTA JAR
        subprocess.run([
            "java", "-jar", pta_jar_path,
            jar2,
            "pta_tmp/"+name+'.csv',
        ], check=True)

        # Step 5: Parse the CSV into usage pairs

        with open("pta_tmp/"+name+'.csv', newline='', encoding='utf-8') as csvfile:
            for row in csv.reader(csvfile):
                in1[row[0].strip()].add(row[1].strip())


        return [v for k, v in in1.items() if k in out1]
    except subprocess.CalledProcessError as e:
        print(f"❌ Failed to run PTA JAR: {e}, {jar2}")
        return set()
    finally:
        if os.path.exists("pta_tmp/"+name+'.csv'):
            os.remove("pta_tmp/"+name+'.csv')

def downstream_usage(usage, jar, is_root=False):
    if len(usage) ==0 and not is_root:
        return set()
    if jar is None:
        return set()
    os.makedirs('pta_tmp', exist_ok=True)
    name = jar.split('/')[-1].replace('.jar', '').replace('.war', '')
    in1 = defaultdict(set)
    try:
        if not os.path.exists("pta_tmp/" + name + '.csv'):
            # Step 2: Run the PTA JAR
            subprocess.run([
                "java", "-jar", pta_jar_path,
                jar,
                "pta_tmp/" + name + '.csv',
            ], check=True)

        # Step 3: Parse the CSV into usage pairs

        with open("pta_tmp/" + name + '.csv', newline='', encoding='utf-8') as csvfile:
            for row in csv.reader(csvfile):
                in1[row[0].strip()].add(row[1].strip())
        if is_root:
            ret = set()
            for each in in1.values():
                ret = ret.union(each)
            return ret
        else:
            ret = set()
            for each in usage:
                ret = ret.union(in1[each])
            return ret
    except subprocess.CalledProcessError as e:
        print(f"❌ Failed to run PTA JAR: {e}, {jar}")
        return set()
    except Exception as e:
        print(f"❌ Failed to run PTA JAR: {e}, {jar}")
        return set()
    finally:
        pass
        # if os.path.exists("pta_tmp/" + name + '.csv'):
        #     os.remove("pta_tmp/" + name + '.csv')