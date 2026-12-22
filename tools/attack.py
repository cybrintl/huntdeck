"""Reduces MITRE's ATT&CK STIX bundle to the names the site needs.

    python3 tools/attack.py enterprise-attack.json knowledge/attack.json

The bundle is at https://github.com/mitre-attack/attack-stix-data.
"""
import json
import sys

objects = json.load(open(sys.argv[1], encoding="utf-8"))["objects"]
live = [o for o in objects if not o.get("revoked") and not o.get("x_mitre_deprecated")]
code = lambda o: next(r["external_id"] for r in o["external_references"] if r["source_name"] == "mitre-attack")
tactics = {o["id"]: (o["x_mitre_shortname"], o["name"]) for o in live if o["type"] == "x-mitre-tactic"}
matrix = next(o for o in live if o["type"] == "x-mitre-matrix")
result = {
    "version": next((o["x_mitre_version"] for o in live if o["type"] == "x-mitre-collection"), ""),
    "tactics": [list(tactics[ref]) for ref in matrix["tactic_refs"] if ref in tactics],
    "techniques": {code(o): {"name": o["name"], "tactics": [p["phase_name"] for p in o["kill_chain_phases"]]}
                   for o in sorted((o for o in live if o["type"] == "attack-pattern"), key=code)},
}
with open(sys.argv[2], "w", encoding="utf-8") as out:
    json.dump(result, out, ensure_ascii=False, indent=0)
    out.write("\n")
print(result["version"], len(result["tactics"]), len(result["techniques"]))
