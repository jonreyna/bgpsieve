"""Count each statement once, including coverage from other packages."""
import sys
from collections import defaultdict
from pathlib import Path

module = Path("go.mod").read_text().split()[1] + "/"
mains = {}
for command in ("bgpsieve", "bgpsieved"):
    source = Path("cmd", command, "main.go")
    lines = source.read_text().splitlines()
    start = lines.index("func main() {")
    mains[str(source)] = range(start + 1, lines.index("}", start) + 2)

blocks = {}
with open(sys.argv[1]) as profile:
    next(profile)
    for row in profile:
        location, count, hits = row.split()
        path, span = location.removeprefix(module).rsplit(":", 1)
        package = str(Path(path).parent)
        if package == "irrd/irrdtest" or int(span.split(".")[0]) in mains.get(path, ()):
            continue
        blocks[location] = package, int(count), int(hits) > 0 or blocks.get(location, (0, 0, False))[2]

totals = defaultdict(lambda: [0, 0])
for package, count, covered in blocks.values():
    for scope in (package, "Overall"):
        totals[scope][0] += count * covered
        totals[scope][1] += count

failed = not totals
print("| Package | Statements | Coverage | Minimum |\n|---|---:|---:|---:|")
for scope, (covered, total) in sorted(totals.items()):
    if total:
        minimum = {"Overall": 888, "rpki": 950}.get(scope, 800)
        print(f"| {scope} | {covered}/{total} | {covered/total:.2%} | {minimum/1000:.1%} |")
        if covered * 1000 < minimum * total:
            print(f"Coverage below minimum for {scope}", file=sys.stderr)
            failed = True
if failed or not totals["rpki"][1] or not totals["Overall"][1]:
    sys.exit(1)
