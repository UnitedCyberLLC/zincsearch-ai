from kubesearch import repo
from kubesearch.drift import classify, compare, show
from kubesearch.ingest import parse_report

DECLARED = {
    "kind": "Deployment", "metadata": {"name": "core", "labels": {"app": "core"}},
    "spec": {"replicas": 2, "template": {"spec": {"containers": [
        {"name": "core", "image": "registry/core@sha256:aaa", "env": [{"name": "MODE", "value": "prod"}, {"name": "API_TOKEN", "value": "s3cret"}],
         "resources": {"limits": {"memory": "512Mi"}}}]}}},
}


def live(**over):
    obj = {
        "kind": "Deployment", "metadata": {"name": "core", "labels": {"app": "core"}, "uid": "x", "resourceVersion": "9"},
        "spec": {"replicas": 2, "revisionHistoryLimit": 10, "template": {"spec": {"dnsPolicy": "ClusterFirst", "containers": [
            {"name": "core", "image": "registry/core@sha256:aaa", "imagePullPolicy": "IfNotPresent",
             "env": [{"name": "API_TOKEN", "value": "s3cret"}, {"name": "MODE", "value": "prod"}],
             "resources": {"limits": {"memory": "512Mi"}}}]}}},
        "status": {"readyReplicas": 2},
    }
    for path, value in over.items():
        node = obj
        *head, last = path.split("/")
        for h in head:
            node = node[int(h)] if h.isdigit() else node[h]
        node[int(last) if last.isdigit() else last] = value
    return obj


def test_a_manifest_applied_unchanged_has_no_drift_even_with_server_defaults_and_reordered_env():
    assert compare(DECLARED, live()) == []


def test_changed_image_replicas_and_a_missing_field_are_found_with_their_path():
    out = compare(DECLARED, live(**{"spec/replicas": 1, "spec/template/spec/containers/0/image": "registry/core@sha256:bbb"}))
    assert {(d.path, d.declared, d.live) for d in out} == {
        ("spec.replicas", 2, 1), ("spec.template.spec.containers[core].image", "registry/core@sha256:aaa", "registry/core@sha256:bbb")}
    gone = live()
    del gone["spec"]["template"]["spec"]["containers"][0]["resources"]
    assert [(d.path, d.change) for d in compare(DECLARED, gone)] == [("spec.template.spec.containers[core].resources", "missing")]


def test_checks_rank_an_image_above_a_label_and_sensitive_values_are_hidden():
    assert classify("spec.template.spec.containers[core].image", "changed") == ("image", "high")
    assert classify("metadata.labels.app", "changed") == ("metadata", "low")
    assert show("spec.template.spec.containers[core].env[API_TOKEN].value", "s3cret") == "(hidden)"
    assert show("spec.replicas", 2) == "2" and len(show("x", "y" * 500)) <= 160


def test_credentials_in_free_text_values_are_hidden_by_value_and_on_the_server_too():
    assert show("data.DATABASE_URL", "postgres://app:hunter2@db:5432/x") == "(hidden)"
    assert show("spec.template.spec.containers[a].env[MODE].value", "AbCdEf0123456789AbCdEf0123456789") == "(hidden)"
    assert show("spec.template.spec.containers[a].args[0]", "--api-key=abc") == "(hidden)"
    assert show("data.KUBESEARCH_OLLAMA_URL", "http://192.168.10.50:11434") == "http://192.168.10.50:11434"
    image = "registry/core@sha256:" + "a" * 64  # a long digest is not a secret: an image path is not free text
    assert show("spec.template.spec.containers[a].image", image) == image
    # a report made by other tooling is redacted when it is parsed
    r = parse_report("drift", {"drift": [{"object": "ns/ConfigMap/c", "path": "data.DB", "declared": "x", "live": "mysql://root:pw@h/db", "change": "changed"}]})
    assert r.findings[0].data["live"] == "(hidden)" and "pw" not in (r.findings[0].title or "")


def test_equal_quantities_written_differently_are_not_drift():
    d = {"resources": {"limits": {"memory": "2048Mi", "cpu": "500m"}}}
    assert compare(d, {"resources": {"limits": {"memory": "2Gi", "cpu": "0.5"}}}) == []
    assert [x.path for x in compare(d, {"resources": {"limits": {"memory": "1Gi", "cpu": "500m"}}})] == ["resources.limits.memory"]


def report(*items):
    return {"source": "k8s/", "checked": 3, "drift": list(items)}


def test_a_drift_report_becomes_findings_and_a_fixed_drift_is_resolved_by_the_next_report(db):
    first = parse_report("drift", report(
        {"object": "zincsearch/Deployment/core", "path": "spec.replicas", "declared": "2", "live": "1", "change": "changed"},
        {"object": "zincsearch/Deployment/mcp", "change": "object-missing"}))
    assert [f.kind for f in first.findings] == ["drift", "drift"] and {f.severity for f in first.findings} == {"medium", "high"}
    first.cluster = "microk8s"
    with db.transaction():
        repo.upsert_report(db, first, "t")
    assert repo.list_findings(db, scanner="drift", kind="drift")["total"] == 2
    # the replicas are fixed; the object is still missing
    second = parse_report("drift", report({"object": "zincsearch/Deployment/mcp", "change": "object-missing"}))
    second.cluster = "microk8s"
    with db.transaction():
        res = repo.upsert_report(db, second, "t")
    assert res["resolved"] == 1 and repo.list_findings(db, scanner="drift", kind="drift")["total"] == 1
    # drift never counts as a vulnerability
    assert repo.findings_summary(db)["open_by_severity"]["high"] == 0


def test_rbac_rule_lists_are_compared_as_sets():
    from kubesearch.drift import compare

    declared = {"rules": [{"resources": ["ingressclasses", "ingresses"], "verbs": ["get", "list"]}]}
    live = {"rules": [{"resources": ["ingresses", "ingressclasses"], "verbs": ["list", "get"]}]}
    assert compare(declared, live) == []
    assert compare({"rules": [{"resources": ["a"]}]}, {"rules": [{"resources": ["b"]}]})
    # container args keep their order
    assert compare({"args": ["--a", "--b"]}, {"args": ["--b", "--a"]})
