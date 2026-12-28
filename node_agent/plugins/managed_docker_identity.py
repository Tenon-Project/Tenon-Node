"""Host-owned identity contract for managed Docker executions.

Legacy containers retain their exact labels, deterministic names, private
owner directory and output action. The mechanism consumes an immutable
profile instead of assuming that a signed plugin capability authorizes any
other owner's container. New profiles require a separate host review.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from uuid import UUID

from utils.security import SecurityError


@dataclass(frozen=True)
class ManagedDockerIdentityProfile:
    owner: str
    owner_label: str
    job_label: str
    project_label: str
    execution_label: str
    generation_label: str
    container_name_prefix: str
    log_capacity_config_key: str

    def identifies(self, labels: object) -> bool:
        return isinstance(labels, dict) and labels.get(self.owner_label) == self.owner and bool(labels.get(self.execution_label))

    def execution_labels(self, *, job_id: str, project_id: str, exec_handle_id: str, generation: int | None = None) -> dict[str, str]:
        values = {self.owner_label:self.owner, self.job_label:job_id, self.project_label:project_id,
                  self.execution_label:exec_handle_id}
        if generation is not None:
            values[self.generation_label] = str(generation)
        return values

    def matches_execution(self, labels: object, **execution) -> bool:
        return isinstance(labels, dict) and all(
            labels.get(key) == value for key, value in self.execution_labels(**execution).items())

    def has_canonical_execution(self, labels: object) -> bool:
        if not self.identifies(labels):
            return False
        if re.fullmatch(r"dispatch-[0-9a-f]{64}", str(labels.get(self.execution_label, ""))) is None:
            return False
        try:
            return all(str(UUID(str(labels.get(key, "")))) == labels.get(key)
                       for key in (self.job_label, self.project_label))
        except (ValueError, TypeError, AttributeError):
            return False

    def label_filters(self, *, job_id: str | None = None, require_execution: bool = False) -> list[str]:
        result = [f"{self.owner_label}={self.owner}"]
        if job_id is not None:
            result.append(f"{self.job_label}={job_id}")
        if require_execution:
            result.append(self.execution_label)
        return result

    def container_name(self, job_id: str) -> str:
        return self.container_name_prefix + job_id

    @property
    def output_action(self) -> str:
        return f"plugin:{self.owner}:output_frame"



def profile_for_owner(owner: str) -> ManagedDockerIdentityProfile:
    from node_agent.plugins.identity_policy import current_identity_policy
    return current_identity_policy().profile_for_owner(owner)


def profile_for_labels(labels: object) -> ManagedDockerIdentityProfile | None:
    """Recognize an exact existing persisted identity; not an operation admission."""
    from node_agent.plugins.identity_policy import current_identity_policy
    return current_identity_policy().recognizes(labels)


def profile_for_operation(labels: object, *, name: str | None = None) -> ManagedDockerIdentityProfile | None:
    """Fail closed if policy is missing or reserved labels/name are spoofed."""
    from node_agent.plugins.identity_policy import current_identity_policy
    policy = current_identity_policy()
    profile = policy.classify_for_operation(labels)
    if type(name) is str:
        reserved = [p for p in policy.docker_profiles if name.startswith(p.container_name_prefix)]
        if reserved and (len(reserved)!=1 or profile!=reserved[0]):
            raise SecurityError("invalid reserved managed Docker name")
    return profile


def protected_workload_owners() -> frozenset[str]:
    from node_agent.plugins.identity_policy import current_identity_policy
    return current_identity_policy().protected_workload_owners
