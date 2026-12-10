"""Collapse thousands of similar log lines into a few templates with counts (Drain3).

A model summarizing raw lines wastes its context on repeats; templates keep the shape, the counts and
a few evidence keys back to the real documents.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from drain3 import TemplateMiner
from drain3.masking import MaskingInstruction
from drain3.template_miner_config import TemplateMinerConfig

from ..zinc import LogDoc

_LEVEL_WEIGHT = {"fatal": 5, "critical": 5, "panic": 5, "error": 4, "err": 4, "warn": 3, "warning": 3, "info": 1, "debug": 0}
_ERRORISH = re.compile(
    r"\b(?:(?:error|fail(?:ed|ure)?)(?!\s*[:=]\s*\"?(?:false|0|<nil>|nil|null|none)(?![\w-]))"
    r"|exception|panic|fatal|denied|refused|timeout|oom|killed|crash|back-?off|unauthori[sz]ed|forbidden|invalid)\b",
    re.I,
)
SAMPLES_PER_CLUSTER = 5


@dataclass
class Cluster:
    id: int
    template: str
    count: int = 0
    first: str = ""
    last: str = ""
    levels: dict[str, int] = field(default_factory=dict)
    namespaces: set[str] = field(default_factory=set)
    pods: set[str] = field(default_factory=set)
    evidence: list[str] = field(default_factory=list)  # keys of real documents

    @property
    def weight(self) -> float:
        lvl = max((_LEVEL_WEIGHT.get(l, 1) for l in self.levels), default=1)
        return lvl * 1000 + (500 if _ERRORISH.search(self.template) else 0) + min(self.count, 499)


def _miner() -> TemplateMiner:
    cfg = TemplateMinerConfig()
    cfg.drain_sim_th = 0.45
    cfg.drain_depth = 4
    cfg.drain_max_clusters = 500
    cfg.masking_instructions = [
        MaskingInstruction(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", "UUID"),
        MaskingInstruction(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b", "IP"),
        MaskingInstruction(r"\b0x[0-9a-fA-F]+\b", "HEX"),
        MaskingInstruction(r"\b[0-9a-f]{12,}\b", "ID"),
        MaskingInstruction(r"(?<![\w.-])\d+(?:\.\d+)?(?![\w.-])", "NUM"),
    ]
    return TemplateMiner(config=cfg)


def cluster(docs: list[LogDoc], max_clusters: int = 60) -> list[Cluster]:
    """Group documents by template; most important first (level, error-looking text, volume)."""
    miner = _miner()
    by_id: dict[int, Cluster] = {}
    for d in docs:
        msg = d.message.strip()
        if not msg:
            continue
        res = miner.add_log_message(msg[:1000])
        cid = int(res["cluster_id"])
        c = by_id.get(cid)
        if c is None:
            c = by_id[cid] = Cluster(id=cid, template=res["template_mined"])
        c.template = res["template_mined"]
        c.count += 1
        if d.timestamp:
            c.first = min(c.first, d.timestamp) if c.first else d.timestamp
            c.last = max(c.last, d.timestamp)
        if d.level:
            c.levels[d.level] = c.levels.get(d.level, 0) + 1
        if d.namespace:
            c.namespaces.add(d.namespace)
        if d.pod:
            c.pods.add(d.pod)
        if len(c.evidence) < SAMPLES_PER_CLUSTER and d.doc_id:
            c.evidence.append(d.key)
    ranked = sorted(by_id.values(), key=lambda c: -c.weight)
    return ranked[:max_clusters]
