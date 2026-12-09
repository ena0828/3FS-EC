"""Convert local, revalidated FILE SDK observations into one publication signal per repair."""
from dataclasses import dataclass
from enum import IntEnum
from uuid import UUID


class RepairState(IntEnum):
    PLANNED = 1
    PUBLISHED = 2
    ABORTED = 3


@dataclass(frozen=True)
class RepairBinding:
    """Associate a policy action with the parent and child recorded at dispatch."""
    file_id: int | str
    operation: UUID
    child: UUID

    def __post_init__(self):
        valid_id = (type(self.file_id) is int and self.file_id >= 0) or (type(self.file_id) is str and bool(self.file_id))
        if not valid_id or not self.operation.int or not self.child.int or self.operation == self.child:
            raise ValueError("incomplete repair binding")


class PublicationFeedback:
    """Fold observations for the same immutable repair record in local observation order."""

    def __init__(self, binding):
        self.binding = binding
        self.terminal = None

    def observe(self, observation):
        """Return the file ID only on the first confirmed publication for this binding."""
        if (UUID(observation["operation"]), UUID(observation["child"])) != (self.binding.operation, self.binding.child):
            raise ValueError("observation belongs to a different repair")
        if type(observation["error"]) is not int:
            raise ValueError("invalid SDK error")
        if observation["error"] != 0:
            return None
        if observation["revalidated"] is not True or observation["record_matches"] is not True:
            return None
        if type(observation["state"]) is not int:
            raise ValueError("invalid Meta repair state")
        state = RepairState(observation["state"])
        if state == RepairState.PLANNED:
            return None
        if self.terminal is not None:
            if self.terminal != state:
                raise ValueError("conflicting terminal states for the same repair")
            return None
        self.terminal = state
        return self.binding.file_id if state == RepairState.PUBLISHED else None
