"""Generic identity profile mechanics, independent of a domain plugin."""
from uuid import uuid4

from node_agent.plugins.managed_docker_identity import ManagedDockerIdentityProfile


def test_profile_exact_labels_name_and_scope():
    profile = ManagedDockerIdentityProfile(
        owner="fixture-runner", owner_label="example.owner",
        job_label="example.job", project_label="example.project",
        execution_label="example.execution", generation_label="example.generation",
        container_name_prefix="example-", log_capacity_config_key="example_capacity",
    )
    job, project = str(uuid4()), str(uuid4())
    values = dict(job_id=job, project_id=project, exec_handle_id="dispatch-" + "a"*64, generation=7)
    labels = profile.execution_labels(**values)
    assert labels == {"example.owner": "fixture-runner", "example.job": job,
                      "example.project": project, "example.execution": values["exec_handle_id"],
                      "example.generation": "7"}
    assert profile.identifies(labels) and profile.matches_execution(labels, **values)
    assert profile.has_canonical_execution(labels)
    assert profile.label_filters(job_id=job, require_execution=True) == [
        "example.owner=fixture-runner", "example.job=" + job, "example.execution"]
    assert profile.container_name(job) == "example-" + job
    assert profile.output_action == "plugin:fixture-runner:output_frame"
    assert not profile.identifies(labels | {"example.owner": "other-runner"})
    assert not profile.matches_execution(labels, **(values | {"generation": 8}))
    assert not profile.has_canonical_execution(labels | {"example.execution": "invalid"})
