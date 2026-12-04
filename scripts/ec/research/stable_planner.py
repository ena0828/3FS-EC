"""Require single-observation stability before changing the next equal-page repair."""
from collections import Counter
from copy import copy
import math

if __package__:
    from .planner import Planner
else:
    from planner import Planner


class StablePlanner(Planner):
    """Plan four candidate repairs using the number of healthy prefix pages."""

    def __init__(self, reference, prior_counts, *, start_ns):
        if type(self)._expected_depths is not Planner._expected_depths:
            raise TypeError("the stability rule requires the equal-page objective")
        super().__init__(reference, prior_counts, start_ns=start_ns)
        self.initial_order = ()

    def _next_without(self, path):
        # Categorical observations are exchangeable. Undo the update as if an
        # occurrence of this path had arrived last, without changing live state.
        alternative = copy(self)
        alternative.inflight = None
        alternative.since_fault = self.since_fault.copy()
        alternative.since_fault[path] -= 1
        alternative.observations -= 1
        last_update = math.log(alternative._adaptive(path)) - math.log(self.baseline[path])
        alternative.log_odds -= last_update
        return Planner.decide(alternative, self.boundary)["selected"]

    def decide(self, now_ns):
        decision = super().decide(now_ns)
        if not self.completed:
            self.initial_order = tuple(decision["order"])
        reference = next(file for file in self.initial_order if file not in self.completed)
        proposed = decision["selected"]
        votes = Counter()
        if proposed != reference:
            for path, count in self.since_fault.items():
                votes[self._next_without(path)] += count
        if any(file != proposed for file in votes):
            candidates = [item for item in decision["candidates"] if item["order"][0] == reference]
            best = max(item["score"] for item in candidates)
            # Preserve the planner's historical tie order for the remaining files.
            choice = next(item for item in candidates if best - item["score"] <= 1e-12)
            decision.update(selected=reference, order=choice["order"], score=choice["score"])
            self.inflight = reference
        decision.update(initial_next=reference, proposed=proposed, deletion_votes=dict(votes))
        return decision
