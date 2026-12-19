# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""Small layout + routing engine for the SecLoop diagrams (draw.io + SVG preview).

Nodes are cards (AWS icon + title + subtitle) stacked in columns; edges are orthogonal paths that attach to card sides
with an arrowhead. Long edges use separate lanes in the gutters between columns and in a bus above the columns, so lines
never run through a card or on top of each other. `check()` fails the build if a line crosses a card, two lines overlap,
text does not fit, or anything leaves its frame.
"""
import base64
import math
import os
from html import escape as _html_escape


def escape(s, entities=None):
    """Escape &, < and > (plus any extra entities) for SVG / draw.io text, like xml.sax.saxutils.escape."""
    s = _html_escape(s, quote=False)
    for k, v in (entities or {}).items():
        s = s.replace(k, v)
    return s


ICON_DIR = os.environ.get("AWS_ICON_DIR", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "vendor", "aws-icons", "svg"))
BG, FRAME, CARD, ORANGE, BLUE, TXT, SUB, GREY = "#1e2430", "#262d3c", "#323a4d", "#f5a623", "#5b8def", "#e8ecf3", "#a9b2c3", "#8a93a6"
FONT = "Noto Sans SC, PingFang SC, Microsoft YaHei, sans-serif"
CARD_W, ICON, CPAD, ROW_GAP, PAD, TITLE_H = 236, 34, 10, 30, 16, 40
TITLE_SIZE, SUB_SIZE = 12, 10.5
LANE = 11      # spacing between parallel lanes
_uri = {}


def icon_uri(key):
    if key not in _uri:
        with open(os.path.join(ICON_DIR, key + ".svg"), "rb") as f:
            _uri[key] = base64.b64encode(f.read()).decode()
    return _uri[key]


def lines_of(s, width, size):
    n = 0
    for para in s.split("\n"):
        w = sum(size if ord(ch) > 0x2E80 else size * 0.58 for ch in para)
        n += max(1, math.ceil(w / max(1, width)))
    return n


class Diagram:
    def __init__(self, title, subtitle="", col_gap=78, x0=36, y0=160):
        self.title, self.subtitle = title, subtitle
        self.cols, self.rows_extra, self.nodes, self.edges, self.frames, self.texts = [], [], {}, [], [], []
        self.col_gap, self.x0, self.y0 = col_gap, x0, y0

    # ------------------------------------------------------------ content
    def column(self, title, cards):
        """cards: list of (id, icon_key or None, title, subtitle)"""
        self.cols.append((title, cards))

    def band(self, title, cards, note="", stroke=ORANGE, dashed=False):
        """full-width horizontal row of cards below the columns (edges only between neighbours)"""
        self.rows_extra.append((title, cards, note, stroke, dashed))

    def edge(self, a, b, dashed=False):
        self.edges.append({"a": a, "b": b, "dashed": dashed})

    # ------------------------------------------------------------ layout
    def _card(self, nid, key, title, sub, x, y, w=CARD_W):
        tx = CPAD + (ICON + 10 if key else 0)
        tw = w - tx - CPAD
        th = lines_of(title, tw, TITLE_SIZE) * TITLE_SIZE * 1.35 + (lines_of(sub, tw, SUB_SIZE) * SUB_SIZE * 1.4 if sub else 0)
        h = max(ICON + 2 * CPAD, math.ceil(th + 2 * CPAD + 4))
        n = {"id": nid, "key": key, "title": title, "sub": sub, "x": x, "y": y, "w": w, "h": h, "tx": tx, "tw": tw, "th": th}
        self.nodes[nid] = n
        return n

    def layout(self):
        fw = CARD_W + 2 * PAD
        self.bus_lanes = 0
        heights = []
        for ci, (title, cards) in enumerate(self.cols):
            x = self.x0 + ci * (fw + self.col_gap)
            y = self.y0 + TITLE_H
            for ri, (nid, key, t, s) in enumerate(cards):
                n = self._card(nid, key, t, s, x + PAD, y)
                n["col"], n["row"] = ci, ri
                y += n["h"] + ROW_GAP
            heights.append(y - ROW_GAP + PAD - self.y0)
        self.col_h = max(heights)
        for ci, (title, _) in enumerate(self.cols):
            self.frames.append({"x": self.x0 + ci * (fw + self.col_gap), "y": self.y0, "w": fw, "h": self.col_h, "s": title, "stroke": ORANGE})
        self.W = self.x0 * 2 + len(self.cols) * fw + (len(self.cols) - 1) * self.col_gap
        y = self.y0 + self.col_h + 34
        for title, cards, note, stroke, dashed in self.rows_extra:
            k = len(cards)
            inner = self.W - 2 * self.x0 - 2 * PAD
            gap = 46
            cw = (inner - (k - 1) * gap) / k
            row = [self._card(nid, key, t, s, self.x0 + PAD + i * (cw + gap), y + TITLE_H, w=cw) for i, (nid, key, t, s) in enumerate(cards)]
            for i, n in enumerate(row):
                n["band"], n["bi"] = len(self.frames), i
            h = max(n["h"] for n in row)
            for n in row:      # same height in a band
                n["h"] = h
            nh = 0
            if note:
                nh = lines_of(note, inner, SUB_SIZE) * SUB_SIZE * 1.45 + 8
                self.texts.append({"x": self.x0 + PAD, "y": y + TITLE_H + h + 10, "w": inner, "h": nh, "s": note, "size": SUB_SIZE, "color": SUB})
            fh = TITLE_H + h + (nh + 10 if note else 0) + PAD
            self.frames.append({"x": self.x0, "y": y, "w": self.W - 2 * self.x0, "h": fh, "s": title, "stroke": stroke, "dashed": dashed})
            y += fh + 30
        self.H = y + 4
        self._route()

    # ------------------------------------------------------------ routing
    def _route(self):
        fw = CARD_W + 2 * PAD
        gutter_lanes, bus = {}, [0]
        side_count = {}

        def gx(ci):            # left edge of the gutter right of column ci
            return self.x0 + ci * (fw + self.col_gap) + fw

        def lane_x(ci):
            k = gutter_lanes.get(ci, 0)
            gutter_lanes[ci] = k + 1
            return gx(ci) + 14 + k * LANE

        plan = []
        for e in self.edges:
            a, b = self.nodes[e["a"]], self.nodes[e["b"]]
            if "band" in a or "band" in b:
                kind = "band"
            elif a["col"] == b["col"]:
                kind = "down" if b["row"] == a["row"] + 1 else "up" if b["row"] == a["row"] - 1 else "same"
            elif b["col"] == a["col"] + 1:
                kind = "next"
            elif b["col"] > a["col"] + 1:
                kind = "bus"
            else:
                raise ValueError(f"backward edge not supported: {e['a']} -> {e['b']}")
            e["kind"] = kind
            ins = {"band": "left", "down": "top", "up": "bottom", "same": "right", "next": "left", "bus": "left"}[kind]
            outs = {"band": "right", "down": "bottom", "up": "top", "same": "right", "next": "right", "bus": "right"}[kind]
            e["out"], e["in"] = outs, ins
            side_count.setdefault((e["a"], outs), []).append(e)
            side_count.setdefault((e["b"], ins), []).append(e)
            plan.append(e)

        def port(n, side, e):
            lst = side_count[(n["id"], side)]
            i, k = lst.index(e), len(lst)
            if side in ("left", "right"):
                return (n["x"] if side == "left" else n["x"] + n["w"], n["y"] + n["h"] * (i + 1) / (k + 1))
            return (n["x"] + n["w"] * (i + 1) / (k + 1), n["y"] if side == "top" else n["y"] + n["h"])

        hsegs = []   # horizontal segments placed so far: (y, x1, x2)

        def free(y, x1, x2):
            lo, hi = min(x1, x2), max(x1, x2)
            return all(abs(y - yy) >= 6 or min(hi, b2) - max(lo, b1) <= 1 for yy, b1, b2 in hsegs)

        def nudge(n, side, p, x_to):
            """move a left/right port along its card side until its horizontal run to x_to is free"""
            if side not in ("left", "right"):
                return p
            for k in [0, 1, -1, 2, -2, 3, -3, 4, -4]:
                y = p[1] + k * 8
                if n["y"] + 5 <= y <= n["y"] + n["h"] - 5 and free(y, p[0], x_to):
                    return (p[0], y)
            return p

        # order edges into a gutter / the bus by target height so lanes do not cross needlessly
        for e in sorted(plan, key=lambda e: (self.nodes[e["b"]]["y"], self.nodes[e["a"]]["y"])):
            a, b = self.nodes[e["a"]], self.nodes[e["b"]]
            p0, p1 = port(a, e["out"], e), port(b, e["in"], e)
            if e["kind"] in ("same", "next", "bus"):
                lx_guess = gx(a["col"]) + 14 + gutter_lanes.get(a["col"], 0) * LANE
                p0 = nudge(a, e["out"], p0, lx_guess)
                gl = a["col"] if e["kind"] != "bus" else b["col"] - 1
                lx2 = gx(gl) + 14 + (gutter_lanes.get(gl, 0) + (1 if e["kind"] == "bus" and gl == a["col"] else 0)) * LANE
                p1 = nudge(b, e["in"], p1, lx2 if e["kind"] != "same" else lx_guess)
            if e["kind"] in ("down", "up", "band"):
                pts = [p0, p1] if abs(p0[1] - p1[1]) < 0.5 or e["kind"] != "band" else [p0, ((p0[0] + p1[0]) / 2, p0[1]), ((p0[0] + p1[0]) / 2, p1[1]), p1]
                if e["kind"] in ("down", "up") and abs(p0[0] - p1[0]) > 0.5:
                    my = (p0[1] + p1[1]) / 2
                    pts = [p0, (p0[0], my), (p1[0], my), p1]
            elif e["kind"] == "same":
                lx = lane_x(a["col"])
                pts = [p0, (lx, p0[1]), (lx, p1[1]), p1]
            elif e["kind"] == "next":
                lx = lane_x(a["col"])
                pts = [p0, (lx, p0[1]), (lx, p1[1]), p1]
            else:   # bus above the columns
                l1, l2 = lane_x(a["col"]), lane_x(b["col"] - 1)
                by = self.y0 - 14 - bus[0] * LANE
                bus[0] += 1
                pts = [p0, (l1, p0[1]), (l1, by), (l2, by), (l2, p1[1]), p1]
            e["pts"] = [(round(x, 1), round(y, 1)) for x, y in pts]
            for i in range(len(pts) - 1):
                if abs(pts[i][1] - pts[i + 1][1]) < 0.01:
                    hsegs.append((pts[i][1], min(pts[i][0], pts[i + 1][0]), max(pts[i][0], pts[i + 1][0])))
        self.bus_used = bus[0]

    # ------------------------------------------------------------ checks
    def check(self):
        probs = []

        def r(n):
            return (n["x"], n["y"], n["x"] + n["w"], n["y"] + n["h"])

        def seg_hits(p, q, rect, shrink=0.6):
            x1, y1, x2, y2 = rect[0] + shrink, rect[1] + shrink, rect[2] - shrink, rect[3] - shrink
            if abs(p[0] - q[0]) < 0.01:      # vertical
                return x1 < p[0] < x2 and min(p[1], q[1]) < y2 and max(p[1], q[1]) > y1
            return y1 < p[1] < y2 and min(p[0], q[0]) < x2 and max(p[0], q[0]) > x1

        rects = {nid: r(n) for nid, n in self.nodes.items()}
        texts = [(t["x"], t["y"], t["x"] + t["w"], t["y"] + t["h"]) for t in self.texts]
        frame_titles = [(f["x"], f["y"], f["x"] + f["w"], f["y"] + TITLE_H - 6) for f in self.frames]
        segs = []
        for e in self.edges:
            pts = e["pts"]
            for i in range(len(pts) - 1):
                p, q = pts[i], pts[i + 1]
                if abs(p[0] - q[0]) > 0.01 and abs(p[1] - q[1]) > 0.01:
                    probs.append(f"diagonal segment {e['a']}->{e['b']}")
                for nid, rc in rects.items():
                    if seg_hits(p, q, rc):
                        probs.append(f"edge {e['a']}->{e['b']} crosses card {nid}")
                for rc in texts + frame_titles:
                    if seg_hits(p, q, rc):
                        probs.append(f"edge {e['a']}->{e['b']} crosses text")
                segs.append((e, p, q))
        for i, (e1, p1, q1) in enumerate(segs):           # collinear overlap between different edges
            for e2, p2, q2 in segs[i + 1:]:
                if e1 is e2:
                    continue
                if abs(p1[0] - q1[0]) < 0.01 and abs(p2[0] - q2[0]) < 0.01 and abs(p1[0] - p2[0]) < 3:
                    if min(max(p1[1], q1[1]), max(p2[1], q2[1])) - max(min(p1[1], q1[1]), min(p2[1], q2[1])) > 1:
                        probs.append(f"overlapping vertical lines {e1['a']}->{e1['b']} / {e2['a']}->{e2['b']}")
                if abs(p1[1] - q1[1]) < 0.01 and abs(p2[1] - q2[1]) < 0.01 and abs(p1[1] - p2[1]) < 3:
                    if min(max(p1[0], q1[0]), max(p2[0], q2[0])) - max(min(p1[0], q1[0]), min(p2[0], q2[0])) > 1:
                        probs.append(f"overlapping horizontal lines {e1['a']}->{e1['b']} / {e2['a']}->{e2['b']}")
        ids = list(rects)
        for i, a in enumerate(ids):
            for b in ids[i + 1:]:
                ra, rb = rects[a], rects[b]
                if ra[0] < rb[2] and rb[0] < ra[2] and ra[1] < rb[3] and rb[1] < ra[3]:
                    probs.append(f"cards overlap {a} / {b}")
        for n in self.nodes.values():
            if n["th"] > n["h"] - 2 * CPAD + 4:
                probs.append(f"text does not fit in {n['id']}")
            if not any(f["x"] <= n["x"] and f["y"] <= n["y"] and n["x"] + n["w"] <= f["x"] + f["w"] and n["y"] + n["h"] <= f["y"] + f["h"] for f in self.frames):
                probs.append(f"card outside frame {n['id']}")
        if self.y0 - 14 - (self.bus_used - 1) * LANE < 90:
            probs.append("bus lanes run into the title")
        if probs:
            raise SystemExit("diagram check failed:\n  " + "\n  ".join(sorted(set(probs))))

    # ------------------------------------------------------------ output
    def svg(self):
        o = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{self.W:.0f}" height="{self.H:.0f}" font-family="{FONT}">',
             f'<defs><marker id="ah" viewBox="0 0 10 10" refX="10" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">'
             f'<path d="M0 0L10 5L0 10z" fill="{ORANGE}"/></marker></defs>', f'<rect width="100%" height="100%" fill="{BG}"/>',
             f'<text x="{self.x0}" y="44" font-size="24" font-weight="bold" fill="{ORANGE}">{escape(self.title)}</text>',
             f'<text x="{self.x0}" y="72" font-size="13" fill="{SUB}">{escape(self.subtitle)}</text>']

        def fo(x, y, w, h, html, size, color, bold=False, align="left"):
            return (f'<foreignObject x="{x:.1f}" y="{y:.1f}" width="{w:.1f}" height="{h:.1f}"><div xmlns="http://www.w3.org/1999/xhtml" '
                    f'style="font-size:{size}px;color:{color};font-weight:{"bold" if bold else "normal"};text-align:{align};line-height:1.35;'
                    f'overflow-wrap:anywhere">{html}</div></foreignObject>')
        for f in self.frames:
            o.append(f'<rect x="{f["x"]}" y="{f["y"]}" width="{f["w"]}" height="{f["h"]}" rx="10" fill="{FRAME}" stroke="{f["stroke"]}" stroke-width="1.5"'
                     + (' stroke-dasharray="7 5"' if f.get("dashed") else "") + "/>")
            o.append(f'<text x="{f["x"] + 14}" y="{f["y"] + 27}" font-size="17" font-weight="bold" fill="{f["stroke"]}">{escape(f["s"])}</text>')
        for e in self.edges:
            pts = " ".join(f"{x},{y}" for x, y in e["pts"])
            o.append(f'<polyline points="{pts}" fill="none" stroke="{ORANGE}" stroke-width="1.6" stroke-linejoin="round"'
                     + (' stroke-dasharray="5 4"' if e["dashed"] else "") + ' marker-end="url(#ah)"/>')
        for n in self.nodes.values():
            o.append(f'<rect x="{n["x"]:.1f}" y="{n["y"]:.1f}" width="{n["w"]:.1f}" height="{n["h"]:.1f}" rx="7" fill="{CARD}" stroke="#4a5470"/>')
            if n["key"]:
                o.append(f'<image x="{n["x"] + CPAD:.1f}" y="{n["y"] + (n["h"] - ICON) / 2:.1f}" width="{ICON}" height="{ICON}" href="data:image/svg+xml;base64,{icon_uri(n["key"])}"/>')
            html = f'<b style="font-size:{TITLE_SIZE}px;color:{TXT}">{escape(n["title"])}</b>' + (
                f'<div style="font-size:{SUB_SIZE}px;color:{SUB};margin-top:2px;line-height:1.4">{escape(n["sub"]).replace(chr(10), "<br/>")}</div>' if n["sub"] else "")
            o.append(fo(n["x"] + n["tx"], n["y"] + (n["h"] - n["th"]) / 2 - 2, n["tw"] + 2, n["th"] + 6, html, TITLE_SIZE, TXT))
        for t in self.texts:
            o.append(fo(t["x"], t["y"], t["w"], t["h"], escape(t["s"]).replace("\n", "<br/>"), t["size"], t["color"]))
        o.append("</svg>")
        return "".join(o)

    def drawio(self, name):
        q = lambda s: escape(s, {'"': "&quot;"})  # noqa: E731
        cells, nid = [], [1]

        def new():
            nid[0] += 1
            return f"c{nid[0]}"
        for f in self.frames:
            st = (f"rounded=1;arcSize=2;html=1;whiteSpace=wrap;fillColor={FRAME};strokeColor={f['stroke']};strokeWidth=1.5;fontColor={f['stroke']};fontSize=17;"
                  f"fontStyle=1;align=left;verticalAlign=top;spacingLeft=12;spacingTop=4;" + ("dashed=1;" if f.get("dashed") else ""))
            cells.append(f'<mxCell id="{new()}" value="{q(f["s"])}" style="{st}" vertex="1" parent="1"><mxGeometry x="{f["x"]:.0f}" y="{f["y"]:.0f}" width="{f["w"]:.0f}" height="{f["h"]:.0f}" as="geometry"/></mxCell>')
        ids = {}
        for n in self.nodes.values():
            ids[n["id"]] = cid = new()
            val = f'<b>{escape(n["title"])}</b>' + (f'<br><font style="font-size:{SUB_SIZE}px" color="{SUB}">{escape(n["sub"]).replace(chr(10), "<br>")}</font>' if n["sub"] else "")
            st = (f"rounded=1;arcSize=6;html=1;whiteSpace=wrap;fillColor={CARD};strokeColor=#4a5470;fontColor={TXT};fontSize={TITLE_SIZE};align=left;"
                  f"verticalAlign=middle;spacingLeft={n['tx']};spacingRight={CPAD};")
            cells.append(f'<mxCell id="{cid}" value="{q(val)}" style="{st}" vertex="1" parent="1"><mxGeometry x="{n["x"]:.1f}" y="{n["y"]:.1f}" width="{n["w"]:.1f}" height="{n["h"]:.1f}" as="geometry"/></mxCell>')
            if n["key"]:
                st = f"shape=image;html=1;imageAspect=0;aspect=fixed;image=data:image/svg+xml,{icon_uri(n['key'])};"
                cells.append(f'<mxCell id="{new()}" value="" style="{st}" vertex="1" parent="1"><mxGeometry x="{n["x"] + CPAD:.1f}" y="{n["y"] + (n["h"] - ICON) / 2:.1f}" width="{ICON}" height="{ICON}" as="geometry"/></mxCell>')
        for t in self.texts:
            st = f"text;html=1;whiteSpace=wrap;fontSize={t['size']};fontColor={t['color']};align=left;verticalAlign=top;"
            cells.append(f'<mxCell id="{new()}" value="{q(escape(t["s"]).replace(chr(10), "<br>"))}" style="{st}" vertex="1" parent="1"><mxGeometry x="{t["x"]:.0f}" y="{t["y"]:.0f}" width="{t["w"]:.0f}" height="{t["h"]:.0f}" as="geometry"/></mxCell>')
        for e in self.edges:
            p0, p1 = e["pts"][0], e["pts"][-1]
            pts = "".join(f'<mxPoint x="{x}" y="{y}"/>' for x, y in e["pts"][1:-1])
            st = (f"edgeStyle=none;html=1;rounded=1;strokeColor={ORANGE};strokeWidth=1.6;endArrow=block;endFill=1;endSize=7;" + ("dashed=1;" if e["dashed"] else ""))
            cells.append(f'<mxCell id="{new()}" style="{st}" edge="1" parent="1" source="{ids[e["a"]]}" target="{ids[e["b"]]}"><mxGeometry relative="1" as="geometry">'
                         f'<mxPoint x="{p0[0]}" y="{p0[1]}" as="sourcePoint"/><mxPoint x="{p1[0]}" y="{p1[1]}" as="targetPoint"/><Array as="points">{pts}</Array></mxGeometry></mxCell>')
        title = (f'<mxCell id="{new()}" value="{q(self.title)}" style="text;html=1;fontSize=24;fontStyle=1;fontColor={ORANGE};" vertex="1" parent="1">'
                 f'<mxGeometry x="{self.x0}" y="18" width="{self.W - 2 * self.x0:.0f}" height="34" as="geometry"/></mxCell>'
                 f'<mxCell id="{new()}" value="{q(self.subtitle)}" style="text;html=1;fontSize=13;fontColor={SUB};" vertex="1" parent="1">'
                 f'<mxGeometry x="{self.x0}" y="56" width="{self.W - 2 * self.x0:.0f}" height="24" as="geometry"/></mxCell>')
        return (f'<mxfile host="app.diagrams.net"><diagram id="{name}" name="{name}"><mxGraphModel grid="1" gridSize="10" guides="1" tooltips="1" connect="1" '
                f'arrows="1" fold="1" page="1" pageScale="1" pageWidth="{self.W:.0f}" pageHeight="{self.H:.0f}" background="{BG}" math="0" shadow="0">'
                f'<root><mxCell id="0"/><mxCell id="1" parent="0"/>{title}{"".join(cells)}</root></mxGraphModel></diagram></mxfile>')
