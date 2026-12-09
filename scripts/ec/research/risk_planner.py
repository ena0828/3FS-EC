"""Order legal two-erasure repairs by prefix readability during a later, temporary outage."""
from functools import lru_cache
import math

if __package__:
    from .planner import Planner
else:
    from planner import Planner


def scenario_masks(profile, phases):
    """Build common-domain read masks for the registered short/full RS(10,2) layouts."""
    if len(profile) != 4 or any(code not in ("S", "F") for code in profile):
        raise ValueError("expected four S (short) or F (full) physical types")
    phases = tuple(phases)
    if not phases or any(type(step) is not int or not 0 <= step < 10 for step in phases):
        raise ValueError("expected one or more cyclic phase steps in [0, 10)")
    masks = []
    for step in phases:
        for domain in range(10):
            readable = 0
            for i, code in enumerate(profile):
                slot = 1 + (domain + step * i) % 10
                # With slots 0 and 11 already missing, a 160 KiB shortened
                # stripe needs both its remaining informative rows (1 and 10).
                if code == "S" and slot not in (1, 10):
                    readable |= 1 << i
            masks.append(readable)
    return tuple(masks)


@lru_cache(maxsize=64)
def _coverage(scenarios):
    """For each completed set, probability of covering each joint page requirement."""
    return tuple(tuple(sum((before | done) & required == required for before in scenarios) / len(scenarios)
                       for required in range(16)) for done in range(16))


class RiskPlanner(Planner):
    """Score shared read scenarios while retaining the four-file demand and completion API."""

    def __init__(self, reference, prior_counts, *, start_ns, scenarios):
        super().__init__(reference, prior_counts, start_ns=start_ns)
        scenarios = tuple(scenarios)
        if not scenarios or any(type(mask) is not int or not 0 <= mask < 16 for mask in scenarios):
            raise ValueError("expected nonempty, equally weighted four-bit read masks")
        self._coverage = _coverage(scenarios)
        self._bits = {f: 1 << i for i, f in enumerate(sorted(self.reference))}
        self._first = [(p, self._bits[p[0]]) for p in self.paths if p]
        self._second = [(p, self._bits[p[0]] | self._bits[p[1]]) for p in self.paths if len(p) == 2]
        self._last_mixture = None
        self._scores = {}

    def _expected_depths(self, mixture, healthy):
        if mixture is not self._last_mixture:
            self._last_mixture = mixture
            self._scores.clear()
        done = sum(self._bits[f] for f in healthy)
        if done not in self._scores:
            probs = self._coverage[done]
            first = math.fsum(mixture[p] * probs[mask] for p, mask in self._first)
            second = math.fsum(mixture[p] * probs[mask] for p, mask in self._second)
            self._scores[done] = first, second
        return self._scores[done]
