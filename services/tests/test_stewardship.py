"""Automatic housekeeping: stale images are retired, accepted-with-a-fix goes back to open, and the record is kept."""

from kubesearch import stewardship

IMG_OLD = "localhost:32000/kubesearch-keep-ui@sha256:" + "a" * 64
IMG_NEW = "localhost:32000/kubesearch-keep-ui@sha256:" + "b" * 64


def put(db, fp, target, status="open", fixed="", scanner="trivy", cluster="microk8s"):
    db.execute(
        "INSERT INTO findings (fingerprint, scanner, kind, target, component, version, vuln_id, severity, fixed_version, title, status, source, cluster) "
        "VALUES (%s,%s,'vulnerability',%s,'pkg','1.0','CVE-2026-0001','high',%s,'t',%s,'ingest',%s)", (fp, scanner, target, fixed, status, cluster))


def test_is_image_ignores_scan_targets_that_are_not_images():
    assert stewardship.is_image(IMG_OLD) and stewardship.is_image("busybox:1.37")
    assert not any(stewardship.is_image(t) for t in ("cis:cluster", "source:web", "k8s:cluster", "repo:x"))


def test_canonical_spells_out_the_registry_tag_and_digest():
    assert stewardship.canonical("busybox") == ("docker.io/library/busybox", "latest", None)
    assert stewardship.canonical("docker.io/library/busybox:1.37") == ("docker.io/library/busybox", "1.37", None)
    assert stewardship.canonical("quay.io/calico/whisker:v3.33.1") == ("quay.io/calico/whisker", "v3.33.1", None)
    assert stewardship.canonical(IMG_NEW) == ("localhost:32000/kubesearch-keep-ui", None, "sha256:" + "b" * 64)


def test_still_running_says_false_only_when_it_is_certain():
    running = {IMG_NEW, "busybox:1.37"}
    assert stewardship.still_running(IMG_NEW, running) and stewardship.still_running("busybox:1.37", running)
    assert stewardship.still_running("docker.io/library/busybox:1.37", running), "another spelling of a running image"
    assert not stewardship.still_running(IMG_OLD, running), "an old digest of a repository whose running copy has a known digest"
    assert stewardship.still_running("localhost:32000/kubesearch-keep-ui:20261218", running), "a tag-form scan of a digest-pinned image is kept"
    assert not stewardship.still_running("busybox:1.36", running)
    assert not stewardship.still_running("quay.io/other/thing:1", running)


def test_a_digest_that_differs_is_kept_when_a_running_copy_has_no_known_digest():
    running = {"localhost:32000/kubesearch-keep-ui:20261218"}  # a tag-form pod whose imageID was not read
    assert stewardship.still_running(IMG_OLD, running), "cannot tell, so it is not retired"


def test_every_docker_hub_spelling_is_one_repository():
    names = ["busybox:1", "library/busybox:1", "docker.io/busybox:1", "docker.io/library/busybox:1", "index.docker.io/library/busybox:1", "registry-1.docker.io/busybox:1", "DOCKER.IO/library/BusyBox:1"]
    assert {stewardship.canonical(n) for n in names} == {("docker.io/library/busybox", "1", None)}
    assert stewardship.canonical("bitnami/redis:7")[0] == "docker.io/bitnami/redis" == stewardship.canonical("docker.io/bitnami/redis:7")[0]
    assert stewardship.still_running("index.docker.io/library/busybox:1", {"busybox:1"})


def test_stale_images_are_retired_with_an_audit_entry_and_running_ones_are_kept(db):
    put(db, "old", IMG_OLD); put(db, "new", IMG_NEW); put(db, "cis", "cis:cluster")
    out = stewardship.retire_stale_images(db, {IMG_NEW}, "microk8s")
    assert out["retired"] == [{"image": IMG_OLD, "findings": 1}]
    st = {r["fingerprint"]: r["status"] for r in db.execute("SELECT fingerprint, status FROM findings")}
    assert st == {"old": "resolved", "new": "open", "cis": "open"}
    assert db.execute("SELECT count(*) AS n FROM audit_log WHERE action='inventory.retire_stale' AND actor='agent:steward'").fetchone()["n"] == 1


def test_nothing_is_retired_when_the_cluster_could_not_be_read(db):
    put(db, "old", IMG_OLD)
    assert "skipped" in stewardship.retire_stale_images(db, set(), "microk8s")
    assert db.execute("SELECT status FROM findings").fetchone()["status"] == "open"


def test_another_cluster_is_never_touched(db):
    put(db, "other", IMG_OLD, cluster="prod-east")
    stewardship.retire_stale_images(db, {IMG_NEW}, "microk8s")
    assert db.execute("SELECT status FROM findings").fetchone()["status"] == "open"


def test_accepted_with_a_fix_goes_back_to_open_and_no_fix_stays_accepted(db):
    put(db, "fixable", IMG_NEW, status="accepted", fixed="2.0"); put(db, "nofix", IMG_NEW, status="accepted", fixed="")
    out = stewardship.reopen_fixable_accepted(db)
    assert out == {"reopened": 1}
    st = {r["fingerprint"]: r["status"] for r in db.execute("SELECT fingerprint, status FROM findings")}
    assert st == {"fixable": "open", "nofix": "accepted"}


def test_the_inventory_lists_images_only(db):
    from kubesearch import repo
    put(db, "img", IMG_NEW); put(db, "cis", "cis:cluster"); put(db, "src", "source:web")
    assert [i["target"] for i in repo.inventory(db)["items"]] == [IMG_NEW]
