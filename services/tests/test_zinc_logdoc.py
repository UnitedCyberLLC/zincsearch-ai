"""How a stored log line becomes a document the summarizer reads."""

from kubesearch.zinc import to_logdoc


def hit(src: dict) -> dict:
    return {"_index": "k8s-logs", "_id": "x1", "_source": src}


def test_level_from_a_merged_json_line():
    # Fluent Bit merges a JSON log line under log_processed; the level lives there, not at the top.
    d = to_logdoc("k8s-logs", hit({"@timestamp": "2026-10-25T03:50:00Z", "log": '{"level":"error"}', "log_processed": {"level": "ERROR", "message": "boom"}}))
    assert d.level == "error"


def test_plain_text_line_has_no_level():
    d = to_logdoc("k8s-logs", hit({"@timestamp": "2026-10-25T03:50:00Z", "log": "listening on :8080", "kubernetes": {"namespace_name": "shop", "pod_name": "api-1"}}))
    assert d.level == "" and d.namespace == "shop" and d.message == "listening on :8080"
