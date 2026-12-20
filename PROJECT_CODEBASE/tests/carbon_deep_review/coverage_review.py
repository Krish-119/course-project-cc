"""W1, S8-19. Reconcile individual test references with implementation evidence."""
from pathlib import Path
import csv
import ast
import re
import json

reports = Path("reports")
review = reports/"carbon_deep_review"
package = reports/"final_engineering_package"
def rows(path):
    with path.open(encoding="utf-8-sig") as stream:
        return list(csv.DictReader(stream))

parents = {r["stable_id"]:r for r in rows(package/"05_REQUIREMENTS_TRACEABILITY.csv")}
cases = {r["case_id"]:r for r in rows(package/"05_FAILURE_SUBCASES.csv")}
status = rows(reports/"REQUIREMENTS_TRACEABILITY_STATUS.csv")
assert {r["item_id"] for r in status} == parents.keys() | cases.keys()
tests = {}
for path in Path("tests").rglob("*.py"):
    if "carbon_deep_review" not in path.parts:
        for label in set(re.findall(r'(?<![\w-])(?:G-)?[A-Z0-9-]+-\d+(?:\.\d+)?(?![\w.-])',path.read_text(encoding="utf8"))):
            tests.setdefault(label,[]).append(str(path))
with (review/"06_coverage.csv").open("w",newline="",encoding="utf8") as stream:
    writer=csv.writer(stream)
    writer.writerow(["id","requirement","expected_check","existing_test_text_mentions","missing_evidence_paths","review_status"])
    for row in status:
        key=row["item_id"]
        parent=parents.get(key) or parents[row["parent_id"]]
        case=cases.get(key)
        label=case["candidate_or_control"] if case else parent["requirement_or_registry_excerpt"]
        oracle=case["expected_positive_discriminator"]+" / "+case["expected_negative_discriminator"] if case else parent["acceptance_oracle_or_source_mapping"]
        matches=sorted(set(tests.get(key,[])+tests.get("G-"+key,[])))
        missing=[x for x in row["evidence_paths"].split(";") if not Path(x).exists()]
        finding="Literal reference only" if matches else "No literal reference found"
        if key in ["BR-013","BR-014","FR-037","FR-036"]:
            finding="Review C01/C04 for recovery or notification gaps"
        writer.writerow([key,label,oracle," | ".join(matches),",".join(missing),finding])
routes=[]
for path in Path("platform/api").rglob("*.py"):
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8-sig"))):
        if not isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef)):
            continue
        for dec in node.decorator_list:
            if isinstance(dec,ast.Call) and ast.unparse(dec.func).split(".")[-1] in ["post","get","delete","patch","put"]:
                routes.append([str(path),node.lineno,ast.unparse(dec),[ast.unparse(x) for x in node.args.defaults if "Depends" in ast.unparse(x)]])
(review/"02_route_contracts.json").write_text(json.dumps(routes,indent=2))
print(len(status),len(routes))
registry = Path("contracts/registries")
catalogue = json.loads((registry/"failure_catalogue_v2.json").read_text())["entries"]
actions = json.loads((registry/"action_registry_v2.json").read_text())["actions"]
evidence = {}
for entry in catalogue:
    evidence[entry["catalogue_id"]] = "Registered family. See 04 for learned coverage. Live observation unqualified."
    for case in entry["subcases"]:
        key = case["case_id"]
        assert all(case[field] == cases[key][field] for field in case)
        evidence[key] = "Source discriminator matches registry. Rule-derived inputs do not independently test actual collection."
for action in actions:
    assert action["operational_dispatch"]=="DISABLED"
    evidence[action["action_id"]] = f"{action['disposition']} / executable contract {action['executable_contract_supported']} / {action['qualification_status']}"
for number in range(1,9):
    evidence[f"FND-{number:02}"] = "Physical retest pending. See 03 and 05."
data=rows(review/"06_coverage.csv")
with (review/"06_coverage.csv").open("w",newline="",encoding="utf8") as stream:
    output = csv.DictWriter(stream, fieldnames=[*data[0],"implementation_binding","independent_assessment"])
    output.writeheader()
    for row in data:
        key=row["id"]
        parent=parents.get(key) or parents[cases[key]["parent_id"]]
        row["implementation_binding"]=parent["implementation_and_action_mapping"]
        row["independent_assessment"]=evidence.get(key,"Requires behavioral evidence against the individual oracle.")
        output.writerow(row)
print("registry links",len(evidence),"executable",sum(a["executable_contract_supported"] for a in actions))
