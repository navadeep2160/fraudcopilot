"""Generate a standalone SVG of measured historical LAMDA trajectories."""

import csv
from collections import defaultdict
from pathlib import Path
from xml.etree.ElementTree import Element, SubElement, ElementTree


def plot(source, dest):
    with source.open(newline="") as f:
        rows = [r for r in csv.DictReader(f) if r["seed"] == "0" and r["model"] == "RF"]
    curves = defaultdict(list)
    for r in rows:
        curves[r["policy"]].append((int(r["year"]), float(r["pr_auc"])))
    years = sorted({y for c in curves.values() for y, _ in c})
    if len(years) < 2:
        raise ValueError("Too few observed years")
    root = Element(
        "svg",
        xmlns="http://www.w3.org/2000/svg",
        width="760",
        height="400",
        viewBox="0 0 760 400",
    )

    def label(x, y, s):
        node = SubElement(
            root,
            "text",
            x=str(x),
            y=str(y),
            fill="#19252c",
            attrib={"font-family": "sans-serif", "font-size": "14"},
        )
        node.text = str(s)

    def xpos(year):
        return 65 + 630 * (year - years[0]) / (years[-1] - years[0])

    label(
        25,
        28,
        "Historical LAMDA malware classification · random forest · archived seed 0",
    )
    label(18, 58, "PR-AUC")
    for i in range(5):
        y = 310 - 240 * i / 4
        SubElement(
            root, "line", x1="65", x2="705", y1=str(y), y2=str(y), stroke="#d2d9dd"
        )
        label(18, y + 4, format(i / 4, ".2f"))
    for year in years:
        label(xpos(year) - 15, 336, year)
    for i, (name, points) in enumerate(sorted(curves.items())):
        color = ["#12645c", "#a14322", "#334e98"][i % 3]
        SubElement(
            root,
            "polyline",
            points=" ".join(
                f"{xpos(y):.2f},{310 - 240 * p:.2f}" for y, p in sorted(points)
            ),
            fill="none",
            stroke=color,
            attrib={"stroke-width": "3"},
        )
        SubElement(
            root,
            "line",
            x1=str(64 + 220 * i),
            x2=str(89 + 220 * i),
            y1="367",
            y2="367",
            stroke=color,
            attrib={"stroke-width": "3"},
        )
        label(95 + 220 * i, 372, name)
    ElementTree(root).write(dest, encoding="utf-8", xml_declaration=True)
